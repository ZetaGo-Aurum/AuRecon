# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Content nobody links to: hidden paths and files that should not be public.

Many servers answer "200 OK" to anything. Before guessing, AuRecon asks each
site for things that cannot exist and learns what its "not found" looks like.
Exposed files only count when their content proves what they are.
"""

from __future__ import annotations

import asyncio
import functools
import json
import re
import secrets
from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

from aurecon.core.http import Response
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.paths import cache_dir, package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context, shuffled
from aurecon.core.targets import is_ip, registrable
from aurecon.core.text import human_bytes
from aurecon.modules.crawl import DOCUMENT, LISTING, Crawler, normal
from aurecon.modules.scripts import path_words

# A guessed name must never set something off, however unlikely that is.
DESTRUCTIVE = re.compile(r"delete|remove|destroy|drop|purge|wipe|truncate|shutdown|reboot|restart|uninstall|hapus|(?:^|[/_-])(?:rm|kill)(?:$|[./_-])", re.IGNORECASE)
MISSING = (0, 404, 410, 400, 414, 421, 502, 503, 504, 520, 521, 522, 523, 525, 526, 530)
EXTENSIONS = {"PHP": (".php",), "ASP.NET": (".aspx",), "Java": (".jsp",), "ASP.NET Core": (), "ColdFusion": (".cfm",), "Perl": (".pl", ".cgi")}
SPARE = ("~", ".bak", ".old", ".orig", ".save", ".swp", ".txt", ".1", "_bak", ".zip")
SOFT = re.compile(r"\b(?:404|not found|page (?:does ?n.t|cannot)|tidak ditemukan|halaman tidak ada|no encontrad)", re.IGNORECASE)


def token() -> str:
    return "au" + secrets.token_hex(secrets.choice((4, 6, 8)))


class Missing:
    """Learns how one folder of one server says "there is nothing here"."""

    def __init__(self, base: str) -> None:
        self.base = base  # ends with a slash
        self.known: dict[str, list[tuple[Response, str]]] = defaultdict(list)

    @staticmethod
    def style(path: str) -> str:
        """Servers treat dotfiles, folders and each extension differently."""
        last = path.split("?")[0]
        if last.endswith("/"):
            return "/"
        last = last.rsplit("/", 1)[-1]
        if last.startswith("."):
            return ".x"
        return f".{last.rsplit('.', 1)[1].lower()}" if "." in last else ""

    @staticmethod
    def sample(style: str, name: str) -> str:
        return {"/": f"{name}/", ".x": f".{name}", "": name}.get(style, name + style)

    def questions(self, styles: Iterable[str]) -> list[tuple[str, str]]:
        """(url, name) pairs that cannot exist, two per style."""
        return [(self.base + self.sample(style, name), name) for style in styles for name in (token(), token())]

    def learn(self, r: Response, name: str) -> None:
        self.known[self.style(r.url[len(self.base) :])].append((r, name))

    @staticmethod
    def _location(r: Response, name: str) -> str:
        target = unquote(r.location or (r.final if r.final != r.url else ""))
        return target.replace(name, "{}").split("?")[0].rstrip("/")

    def is_missing(self, r: Response) -> bool:
        if r.error or r.status in MISSING:
            return True
        path = r.url[len(self.base) :]
        name = unquote(path.split("?")[0].strip("/")).rsplit("/", 1)[-1]
        if (r.status in (200, 203) and SOFT.search(r.title)) or (r.status == 200 and r.length == 0 and not r.location):
            return True
        for style in {self.style(path), "", "/"} if not self.known.get(self.style(path)) else {self.style(path)}:
            for other, word in self.known.get(style, ()):
                if other.status != r.status:
                    continue
                if 300 <= r.status < 400:
                    if self._location(r, name.split(".")[0] if style != ".x" else name) == self._location(other, word):
                        return True
                    continue
                if r.hash == other.hash or (r.words, r.lines) == (other.words, other.lines):
                    return True
                # The page repeats the address: the difference in length is the name.
                grow = len(name) - len(word)
                if r.lines == other.lines and any(abs(r.length - other.length - k * grow) <= 2 for k in range(1, 5)):
                    return True
        return False


@functools.lru_cache(maxsize=1)
def sections() -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    current = out.setdefault("any", [])
    for line in (package_data() / "paths.txt").read_text("utf-8").splitlines():
        if line.startswith("[") and line.endswith("]"):
            current = out.setdefault(line[1:-1], [])
        elif line and not line.startswith("#"):
            current.append(line)
    return out


LEAVE = re.compile(r"log-?_?(?:out|off)|sign-?_?(?:out|off)|keluar", re.IGNORECASE)


def technologies(site: Asset) -> set[str]:
    return {str(t) for t in site.data.get("tech", {})}


def word_list(ctx: Context, site: Asset, limit: int) -> list[str]:
    """What to try on this site: its own words, its technology, then the usual."""
    if own := ctx.options.get("paths_file"):
        with open(str(own), encoding="utf-8", errors="replace") as f:
            words = [w.strip().lstrip("/") for w in f if w.strip() and not w.startswith("#")]
    else:
        table, tech = sections(), {t.lower() for t in technologies(site)}
        words = path_words(ctx)[:300]
        for name, extra in table.items():
            if name in tech or (name == "apache" and "apache tomcat" not in tech and "apache" in tech):
                words += extra
        words += table["any"]
        big = cache_dir() / "paths-big.txt"
        if limit > 5000:
            words += [w for extra in table.values() for w in extra]
            if big.exists():
                words += big.read_text("utf-8", "replace").split()
    # With the user's own session in the headers, a guessed /logout would end it.
    signed_in = any(h.lower() in ("cookie", "authorization") for h in ctx.http.extra)
    return [w for w in dict.fromkeys(words) if not DESTRUCTIVE.search(w) and not (signed_in and LEAVE.search(w))][:limit]


class Digger:
    """Guesses paths on one site."""

    def __init__(self, ctx: Context, site: Asset, tally: Counter[str]) -> None:
        self.ctx, self.site, self.tally = ctx, site, tally
        own = [e if e.startswith(".") else f".{e}" for e in str(ctx.options.get("extensions") or "").split(",") if e]
        self.extensions = own or [e for name, group in EXTENSIONS.items() if name in technologies(site) for e in group]
        self.pages: list[str] = []
        self.folders: list[str] = []

    async def folder(self, base: str, words: list[str], depth: int) -> None:
        """Tries every word in one folder, then goes into the folders it found."""
        ctx = self.ctx
        urls = [base + w for w in words]
        if self.extensions:
            plain = [w for w in words if "." not in w and "/" not in w]
            urls += [f"{base}{w}{e}" for w in (plain if ctx.profile.level == 3 else plain[:400]) for e in self.extensions]
        urls = list(dict.fromkeys(urls))
        missing = Missing(base)
        questions = missing.questions(sorted({missing.style(u[len(base) :]) for u in urls} | {"", "/"}, key=len)[:14])
        names = dict(questions)
        async for r in ctx.engine.fetch(ctx.http, [u for u, _ in questions], retries=1):
            if not r.error:
                missing.learn(r, names[r.url])
        if not missing.known:
            return
        self.tally["total"] += len(urls)
        hits: list[Response] = []
        async for r in ctx.engine.fetch(ctx.http, shuffled(urls), retries=0, max_body=512 << 10):
            self.tally["done"] += 1
            if self.tally["done"] % 100 == 0:
                ctx.progress(self.tally["done"], self.tally["total"], tr(f"{self.tally['found']} found", f"{self.tally['found']} ditemukan"))
            if not missing.is_missing(r):
                hits.append(r)
        # Many answers of exactly the same shape are one rule of the server, not many pages.
        shapes = Counter((r.status, r.words, r.lines) if r.status < 300 or r.status >= 400 else (r.status, urlsplit(urljoin(r.url, r.location)).path) for r in hits)
        below: list[str] = []
        for r in sorted(hits, key=lambda r: r.url):
            shape = (r.status, r.words, r.lines) if r.status < 300 or r.status >= 400 else (r.status, urlsplit(urljoin(r.url, r.location)).path)
            if shapes[shape] > (12 if r.status == 200 else 6):
                continue
            self._record(r, below)
        if depth > 1:
            for path in below[: 5 if ctx.profile.level < 3 else 40]:
                await self.folder(path, words[: 400 if ctx.profile.level < 3 else 5000], depth - 1)

    def _record(self, r: Response, below: list[str]) -> None:
        ctx = self.ctx
        target = urljoin(r.url, r.location) if r.location else ""
        folder = r.url if r.url.endswith("/") else f"{r.url}/"
        is_folder = bool(target) and urlsplit(target).path == urlsplit(folder).path
        known = ctx.result.get("url", r.url)
        ctx.add(
            "url", r.url, self.site, source="guess", status=r.status, length=r.length, title=r.title, type=r.ctype,
            redirect=target or None, folder=is_folder or r.url.endswith("/") or None, guessed=True if known is None else None,
        )  # fmt: skip
        self.tally["found"] += known is None
        if is_folder or (r.url.endswith("/") and r.status in (200, 403)):
            below.append(folder)
            self.folders.append(folder)
        if (r.status == 200 and "html" in r.ctype) or r.status >= 500:  # errors may leak something
            self.pages.append(r.url)
        elif is_folder:
            self.pages.append(folder)


def parents(ctx: Context, site: Asset) -> list[str]:
    """Every folder above the pages that are known already."""
    root = f"{site.value}/"
    out: dict[str, None] = {}
    for asset in (*ctx.result.of("url"), *ctx.result.of("script"), *ctx.result.of("document")):
        if asset.value.startswith(root):
            parts = urlsplit(asset.value).path.split("/")[1:-1]
            for i in range(1, min(len(parts), 6) + 1):
                out[root + "/".join(parts[:i]) + "/"] = None
    return list(out)


async def listings(ctx: Context, site: Asset, folders: list[str]) -> None:
    """Opens folders to see whether the server lists their files."""
    todo = [f for f in dict.fromkeys(folders) if not DESTRUCTIVE.search(f)][: 60 if ctx.profile.level < 3 else 600]
    async for r in ctx.engine.fetch(ctx.http, todo, body=200_000, retries=0):
        if r.status != 200 or not LISTING.search(r.text[:20_000]):
            continue
        links = [urljoin(r.url, h) for h in re.findall(r"<a[^>]+href=[\"']?([^\"'>\s]+)", r.text, re.IGNORECASE)]
        inside = [u for u in dict.fromkeys(links) if u.startswith(r.url) and u != r.url and "?" not in u]
        page = ctx.add("url", r.url, site, source="listing", status=200, title=r.title, folder=True, files=len(inside))
        ctx.find("directory-listing", page, ", ".join(unquote(u[len(r.url) :]) for u in inside[:15]))
        for u in inside[:500]:
            ctx.add("document" if DOCUMENT.search(u) else "url", u, site, source="listing", found_on=r.url)


@module(
    "dirs",
    T("Hidden paths", "Path tersembunyi"),
    T("Guesses folders and files and learns each site's own 'not found' page", "Menebak folder dan berkas, sambil mempelajari halaman 'tidak ditemukan' tiap situs"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    after=("probe", "webports", "tech", "crawl", "js", "history"),
    needs=("tech", "crawl", "js"),
)
async def dirs(ctx: Context) -> None:
    sites = [s for s in ctx.result.of("site") if not s.data.get("twin") and int(s.data.get("status", 0)) < 500][: ctx.limit("sites")]
    tally: Counter[str] = Counter()
    crawler = Crawler(ctx)

    async def one(i: int, site: Asset) -> None:
        digger = Digger(ctx, site, tally)
        limit = ctx.limit("paths") if i == 0 or ctx.profile.level == 3 else ctx.limit("paths") // 3
        await digger.folder(f"{site.value}/", word_list(ctx, site, limit), ctx.limit("dirs"))
        await listings(ctx, site, parents(ctx, site) + digger.folders)
        await Inspector(ctx).linked(site)
        fresh = [u for u in digger.pages if (a := ctx.result.get("url", normal(u))) is None or "depth" not in a.data]
        if fresh:  # pages nobody links to often link to more of their kind
            await crawler.site(site, min(len(fresh) * 3, max(20, ctx.limit("pages") // 4)), fresh)

    gate = asyncio.Semaphore(3)

    async def gated(i: int, site: Asset) -> None:
        async with gate:
            await one(i, site)

    await asyncio.gather(*(gated(i, s) for i, s in enumerate(sites)))
    ctx.progress(tally["total"], tally["total"], tr(f"{tally['found']} new paths, {tally['done']} tried", f"{tally['found']} path baru, {tally['done']} dicoba"))


# ---- files that should not be public ----------------------------------------------------


class Rule:
    __slots__ = ("body", "confidence", "ctype", "find", "guard", "keys", "no", "paths", "severity", "show", "status", "tech", "vars")

    def __init__(self, raw: dict[str, Any]) -> None:
        pattern = lambda k: re.compile(raw[k]) if k in raw else None
        self.paths: list[str] = raw["paths"]
        self.find: str = raw["find"]
        self.vars: dict[str, str] = raw.get("vars", {})
        self.status: list[int] = raw.get("status", [200, 206])
        self.body, self.no, self.ctype, self.show = pattern("body"), pattern("not"), pattern("ctype"), pattern("show")
        self.severity = Severity.of(raw["severity"]) if "severity" in raw else None
        self.confidence: str = raw.get("confidence", "certain")
        self.keys, self.guard, self.tech = bool(raw.get("keys")), bool(raw.get("guard")), raw.get("tech")

    def proves(self, r: Response) -> bool:
        if r.error or r.status not in self.status or (self.ctype and not self.ctype.search(r.ctype)):
            return False
        text = r.text
        if self.no and self.no.search(text[:4000].lower()):
            return False
        return bool(self.body and self.body.search(text))


@functools.lru_cache(maxsize=1)
def exposures() -> tuple[list[Rule], dict[str, list[str]]]:
    raw = json.loads((package_data() / "exposures.json").read_text("utf-8"))
    return [Rule(r) for r in raw["rules"]], raw["backups"]


def size_of(r: Response) -> int:
    """The size of the whole file, even when only its first bytes were read."""
    if m := re.search(r"/(\d+)\s*$", r.header("content-range")):
        return int(m.group(1))
    length = r.header("content-length")
    return int(length) if length.isdigit() and r.status == 200 else r.length


MAGIC = (
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"\x1f\x8b", "gzip"), (b"Rar!\x1a\x07", "rar"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"BZh", "bzip2"), (b"\xfd7zXZ\x00", "xz"), (b"SQLite format 3\x00", "sqlite"),
)  # fmt: skip
SQL = re.compile(rb"(?:CREATE TABLE|INSERT INTO|DROP TABLE|-- MySQL dump|-- PostgreSQL database dump|-- MariaDB dump|-- phpMyAdmin SQL Dump)", re.IGNORECASE)


def what_is(body: bytes) -> str:
    for magic, name in MAGIC:
        if body.startswith(magic):
            return name
    if body[257:262] == b"ustar":
        return "tar"
    return "sql" if SQL.search(body[:8192]) else ""


# Files that are rarely meant for visitors: data dumps, editor copies, and archives named like a backup.
LEFTOVER = re.compile(
    r"\.(?:sql|sqlite3?|db|mdb|dump|bak|old|orig|save|swp)(?:\.(?:gz|zip|bz2|xz))?$|"
    r"(?:backup|cadangan|bak|dump|old|lama|source|src|situs|web(?:site)?|www|htdocs|public_html|database|db)[\w.\-]*\.(?:zip|rar|7z|tar|t?gz|tar\.gz|bz2|xz)$",
    re.IGNORECASE,
)


def expand(names: Iterable[str], host: str) -> list[str]:
    """{host} -> shop.example.co.id, {domain} -> example.co.id, {name} -> example."""
    domain = registrable(host)
    words = {"host": host, "domain": domain, "name": domain.split(".")[0] if not is_ip(domain) else ""}
    out = [n.format(**words) if "{" in n else n for n in names]
    return [n for n in dict.fromkeys(out) if n]


class Inspector:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.tally: Counter[str] = Counter()

    def _tick(self) -> None:
        self.tally["done"] += 1
        if self.tally["done"] % 50 == 0:
            self.ctx.progress(self.tally["done"], self.tally["total"])

    async def rules(self, site: Asset, bases: list[str]) -> None:
        ctx = self.ctx
        host = urlsplit(site.value).hostname or ""
        table: dict[str, list[Rule]] = defaultdict(list)
        guard = f"{site.value}/{token()}"
        for rule in exposures()[0]:
            if rule.tech and rule.tech not in technologies(site):
                continue
            for path in expand(rule.paths, host):
                for base in bases if not path.startswith(("/.well-known", "/+")) else bases[:1]:
                    table[base + path].append(rule)
        self.tally["total"] += len(table)
        odd = await ctx.http.get(f"{guard}.php", limit=65536)
        # One finding per kind of leak, however many files prove it. Answers come in any
        # order, so the first path of the table speaks for the rest.
        proofs: dict[tuple[str, str], list[tuple[Rule, Response]]] = defaultdict(list)
        async for r in ctx.engine.fetch(ctx.http, shuffled([*table]), body=65536, max_body=65536, retries=0, follow=1):
            self._tick()
            for rule in table.get(r.url, ()):
                if rule.proves(r) and not rule.proves(odd):
                    ctx.add("url", r.url, site, status=r.status, length=r.length, type=r.ctype, title=r.title, exposed=True)
                    proofs[rule.find, rule.vars.get("name") or rule.vars.get("kind") or r.url].append((rule, r))
        order = {url: i for i, url in enumerate(table)}
        for found in proofs.values():
            found.sort(key=lambda x: order.get(x[1].url, 0))
            self._report(site, *found[0], [r.url for _, r in found[1:]])

    def _report(self, site: Asset, rule: Rule, r: Response, others: list[str]) -> None:
        ctx = self.ctx
        page = ctx.add("url", r.url, site)
        facts: dict[str, Any] = {"size": human_bytes(size_of(r)), **rule.vars}
        evidence = ", ".join([r.url, *dict.fromkeys(others)][:6])
        if rule.keys:
            keys = re.findall(r"(?m)^\s*(?:export )?([A-Z][A-Z0-9_]{2,60})\s*=", r.text)
            facts["keys"] = ", ".join(list(dict.fromkeys(keys))[:12])
        elif rule.show and (m := rule.show.search(r.text)):
            evidence += f" ({re.sub(r'//[^/@]+@', '//***@', m.group(1))})"
        ctx.find(rule.find, page, evidence, severity=rule.severity, confidence=rule.confidence, **facts)

    async def backups(self, site: Asset) -> None:
        ctx = self.ctx
        host, spec = urlsplit(site.value).hostname or "", exposures()[1]
        names, databases = expand(spec["names"], host), expand(spec["databases"], host)
        if ctx.profile.level < 3:
            names, databases = names[:14], databases[:10]
        paths = [f"{n}.{e}" for n in names for e in spec["extensions"][: 4 if ctx.profile.level < 3 else 9]]
        paths += [f"{n}.{e}" for n in databases for e in spec["database_extensions"][: 4 if ctx.profile.level < 3 else 9]]
        if ctx.profile.level == 3:
            paths = [f"{d}{p}" for d in ("", "backup/", "backups/", "db/", "old/") for p in paths]
        urls = [f"{site.value}/{p}" for p in dict.fromkeys(paths)]
        # Copies that editors and people leave next to real files.
        dynamic = [u.value for u in ctx.result.of("url") if u.value.startswith(f"{site.value}/") and re.search(r"\.(?:php|aspx?|jsp|py|rb|inc|cfm)$", u.value)]
        for url in dynamic[: 25 if ctx.profile.level < 3 else 400]:
            head, _, last = url.rpartition("/")
            urls += [f"{head}/.{last}.swp", *(url + s for s in SPARE[: 6 if ctx.profile.level < 3 else 10])]
        self.tally["total"] += len(urls)
        await self._open(site, urls)

    async def linked(self, site: Asset) -> None:
        """Dumps and backups that a page or a directory listing points to."""
        have = {f.asset for f in self.ctx.result.findings.values()}
        urls = [u.value for u in self.ctx.result.of("url") if u.value.startswith(f"{site.value}/") and u.key not in have and LEFTOVER.search(u.value)]
        self.tally["total"] += len(urls)
        await self._open(site, urls[:200])

    async def _open(self, site: Asset, urls: list[str]) -> None:
        """Reads the first bytes of each address and reports what is really a dump, an archive or source code."""
        ctx = self.ctx
        candidates = []
        async for r in ctx.engine.fetch(ctx.http, shuffled(urls), max_body=4096, retries=0, headers={**ctx.http.extra, "range": "bytes=0-4095"}):
            self._tick()
            if r.status in (200, 206) and "html" not in r.ctype and r.length > 0:
                candidates.append(r.url)
        shapes = 0
        for url in sorted(candidates):
            if shapes >= 25:
                break
            r = await ctx.http.get(url, limit=8192, headers={"range": "bytes=0-8191"})
            kind = what_is(r.body)
            source = not kind and re.search(rb"<\?php|<%@|<\?=|b0VIM", r.body[:4096])
            if r.status not in (200, 206) or not (kind or source):
                continue
            shapes += 1
            size = human_bytes(size_of(r))
            page = ctx.add("url", url, site, status=r.status, length=size_of(r), type=r.ctype or kind, exposed=True)
            is_data = kind in ("sql", "sqlite") or re.search(r"\.(?:sql|db|dump)(?:\.|$)", url)
            ctx.find("exposed-database" if is_data else "exposed-backup", page, f"{url} ({kind or 'source'})", confidence="certain", size=size)

    async def wordpress(self, site: Asset) -> None:
        """The REST API lists authors unless somebody turned that off."""
        ctx = self.ctx
        if "WordPress" not in technologies(site):
            return
        r = await ctx.http.get(f"{site.value}/wp-json/wp/v2/users?per_page=100")
        people = r.json() if r.status == 200 else None
        names = [str(p.get("slug", "")) for p in people if isinstance(p, dict)] if isinstance(people, list) else []
        names = [n for n in names if n]
        if names:
            ctx.find("exposed-info", site, ", ".join(names[:30]), name=tr("WordPress user list", "Daftar pengguna WordPress"))
            for n in names:
                ctx.add("account", f"{site.value}/author/{n}", site, network="WordPress", user=n)


@module(
    "exposure",
    T("Exposed files", "Berkas terekspos"),
    T("Repositories, credentials, backups, debug pages and admin panels", "Repositori, kredensial, cadangan, halaman debug, dan panel admin"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    after=("probe", "webports", "tech", "crawl"),
    needs=("tech",),
)
async def exposure(ctx: Context) -> None:
    sites = [s for s in ctx.result.of("site") if not s.data.get("twin") and int(s.data.get("status", 0)) < 500][: ctx.limit("sites")]
    inspector = Inspector(ctx)
    gate = asyncio.Semaphore(4)

    async def one(site: Asset) -> None:
        async with gate:
            landing = urlsplit(str(site.data.get("landing") or site.value)).path.rsplit("/", 1)[0].rstrip("/")
            bases = [site.value, f"{site.value}{landing}"] if landing and landing.count("/") <= 3 else [site.value]
            await inspector.rules(site, bases)
            await inspector.backups(site)
            await inspector.wordpress(site)

    await asyncio.gather(*(one(s) for s in sites))
    done = inspector.tally["done"]
    ctx.progress(done, done, tr(f"{ctx.state.findings} exposed, {done} checked", f"{ctx.state.findings} terekspos, {done} dicek"))
