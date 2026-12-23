# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""JavaScript: hidden endpoints, keys, source maps, libraries.

A modern site often is one empty page and a pile of scripts. Everything it can
do is written down in there: API paths, client-side routes, further chunks.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import json
import re
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from aurecon.core.aio import Crew
from aurecon.core.http import Response
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.paths import package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context, scratch
from aurecon.core.text import entropy, mask
from aurecon.modules.crawl import EMAIL, NOT_EMAIL, REDIRECT_PARAM, normal
from aurecon.modules.history import STATIC
from aurecon.modules.subdomains import late

METHODS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "fetch": ""}
# Quoted strings that look like a path and are none.
NOISE = re.compile(
    r"^/?(?:application|text|image|audio|video|font|multipart|model)/[\w.+-]+$|^/?[MDYHhmsAa]{1,4}(?:/[MDYHhmsAa]{1,4})+$|^//|^/[^\w]*$|"
    r"node_modules/|^\./(?:locale|src|lib)/|^/(?:div|span|p|a|b|i|li|ul|td|tr|table|script|style|svg|g|br|body|html|head|h[1-6]|strong|em)$|"
    r"^/[gimsuy]{1,4}$|^/\w{1,2}$|^/(?:\d+/?)+$|^/?\.?(?:\$?\{[^}]*\}/?)+$|,$|\$\{?$|^/\.\*|\\",
    re.IGNORECASE,
)
STANDARD = re.compile(
    r"^https?://(?:www\.w3\.org|schemas?\.|xmlns\.|purl\.org|json-schema\.org|localhost|127\.|0\.0\.0\.0|example\.|reactjs\.org|react\.dev|fb\.me|"
    r"angular\.(?:io|dev|love)|g\.co/ng|vuejs\.org|nextjs\.org|github\.com/|developer\.mozilla|mui\.com|bit\.ly|jquery\.(?:com|org)|getbootstrap|npms?\.io|errors\.)",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(r"\$\{[^}]*\}|\{\{[^}]*\}\}|\{[\w.]+\}|:[A-Za-z_]\w*(?=/|$)|%7B\w+%7D", re.IGNORECASE)
WORDLIKE = re.compile(r"^[A-Za-z][a-z]*(?:[ _-][A-Za-z]?[a-z]*)*[.!?]?$")
FAKE = re.compile(r"your|example|change.?me|xxxx|1234567|password|placeholder|required|invalid|undefined|test(?:ing)?key|dummy|sample|insert|\*\*\*|\.\.\.", re.IGNORECASE)
BUCKETS = (
    ("Amazon S3", re.compile(r"(?:https?:)?//([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com", re.IGNORECASE)),
    ("Amazon S3", re.compile(r"(?:https?:)?//s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])", re.IGNORECASE)),
    ("Google Cloud Storage", re.compile(r"(?:https?:)?//storage\.googleapis\.com/([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])", re.IGNORECASE)),
    ("Google Cloud Storage", re.compile(r"(?:https?:)?//([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\.storage\.googleapis\.com", re.IGNORECASE)),
    ("Firebase Storage", re.compile(r"[\"'/]([a-z0-9\-]{4,60}\.(?:appspot\.com|firebasestorage\.app))", re.IGNORECASE)),
    ("Azure Blob", re.compile(r"(?:https?:)?//([a-z0-9]{3,24})\.blob\.core\.windows\.net", re.IGNORECASE)),
    ("DigitalOcean Spaces", re.compile(r"(?:https?:)?//([a-z0-9][a-z0-9.\-]{1,61}\.[a-z]{3}\d)\.(?:cdn\.)?digitaloceanspaces\.com", re.IGNORECASE)),
    ("Alibaba OSS", re.compile(r"(?:https?:)?//([a-z0-9][a-z0-9\-]{1,61}\.oss-[a-z0-9\-]+)\.aliyuncs\.com", re.IGNORECASE)),
    ("Cloudflare R2", re.compile(r"(?:https?:)?//(pub-[0-9a-f]{32})\.r2\.dev", re.IGNORECASE)),
    ("Biznet Gio NOS", re.compile(r"(?:https?:)?//([a-z0-9][a-z0-9.\-]{1,61})\.nos\.(?:wjv-1|jkt-1)\.neo\.id", re.IGNORECASE)),
)  # fmt: skip


@functools.lru_cache(maxsize=1)
def rules() -> dict[str, Any]:
    return json.loads((package_data() / "scripts.json").read_text("utf-8"))


def claims(token: str) -> dict[str, Any]:
    """The readable middle part of a JWT."""
    part = token.split(".")[1]
    try:
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return data if isinstance(data, dict) else {}
    except (ValueError, IndexError):
        return {}


def judge(rule: dict[str, Any], value: str) -> tuple[str, bool, Severity | None, str] | None:
    """(name, public, severity, confidence) of a hit, or None for a false alarm."""
    name, public = rule["name"], bool(rule.get("public"))
    severity = Severity.of(rule["severity"]) if "severity" in rule else None
    confidence = rule.get("confidence", "firm")
    secret = value
    if rule["id"] == "generic":
        key, _, secret = re.sub(r"[\"'`]", "", value).partition(":" if ":" in value.split("=")[0] else "=")
        secret, key = secret.strip(), key.strip()
        if FAKE.search(secret) or WORDLIKE.match(secret) or not re.search(r"\d", secret) or re.match(r"^(?:https?:|/|\.|#|\w+\.\w+\()", secret):
            return None
        name = f"{name} ({key[:40]})"
    elif rule["id"] == "jwt":
        data = claims(value)
        if not data:
            return None
        if data.get("iss") == "supabase":
            return (("Supabase service key", False, Severity.CRITICAL, "firm") if data.get("role") == "service_role" else ("Supabase anon key", True, None, "firm"))
        confidence = "tentative"
        severity = Severity.MEDIUM
    elif (rule["id"] in ("database-url", "url-login") and FAKE.search(value.split("@")[0].rsplit(":", 1)[-1])) or (rule["id"] == "sentry-dsn" and "sentry" not in value and "/api" in value):
        return None
    if entropy(secret) < rule.get("entropy", 2.5):
        return None
    return name, public, severity, confidence


def tidy(path: str) -> str:
    """`/api/users/${id}?x=` -> `/api/users/{}`."""
    return PLACEHOLDER.sub("{}", path).rstrip("?&=").strip()


class Miner:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.folder = Path(scratch())
        self.files: dict[str, tuple[str, str]] = {}  # file name -> (script url, site url)
        self.seen: set[str] = set()
        self.names: set[str] = set()
        self.endpoints = 0
        self.analysed = 0
        self.rules = self.folder / "rules.json"
        table = rules()
        self.secrets = {f"s:{r['id']}": r for r in table["secrets"]}
        self.libraries = {f"l:{i}": r for i, r in enumerate(table["libraries"])}
        merged = [
            *({"id": f"p:{r['id']}", "re": r["re"], "group": r["group"]} for r in table["paths"]),
            *({"id": k, "re": r["re"], "group": r["group"]} for k, r in self.secrets.items()),
            *({"id": k, "re": r["re"], "group": r["group"]} for k, r in self.libraries.items()),
        ]
        self.rules.write_text(json.dumps(merged), "utf-8")

    def close(self) -> None:
        shutil.rmtree(self.folder, ignore_errors=True)

    def _store(self, url: str, site: str, text: str) -> str:
        name = str(self.folder / f"{len(self.files)}.js")
        Path(name).write_text(text, "utf-8", "replace")
        self.files[name] = (url, site)
        return name

    async def analyse(self, items: list[tuple[str, str, str]]) -> set[tuple[str, str]]:
        """items: (url, site, text). Returns further scripts as (url, site)."""
        files = [self._store(*item) for item in items if item[2]]
        more: set[tuple[str, str]] = set()
        for _, site, text in items:
            self._buckets(site, text)
        async for e in self.ctx.engine.run("extract", {"rules": str(self.rules)}, files):
            if e["t"] != "match":
                continue
            url, site = self.files[e["file"]]
            kind, _, name = e["id"].partition(":")
            if kind == "p":
                self._path(name, e["m"], url, site, more)
            elif kind == "s":
                self._secret(self.secrets[e["id"]], e["m"], url, site)
            else:
                self._library(self.libraries[e["id"]], e["m"], url, site)
        await asyncio.to_thread(lambda: [Path(name).unlink(missing_ok=True) for name in files])
        self.analysed += len(files)
        return more

    # ---- what a match means --------------------------------------------------

    def _path(self, kind: str, value: str, url: str, site: str, more: set[tuple[str, str]]) -> None:
        ctx = self.ctx
        if kind == "map":
            return  # handled by source_map(), which sees the whole file
        if kind == "email":
            if EMAIL.fullmatch(value) and not NOT_EMAIL.search(value):
                ctx.add("email", value.lower(), ctx.root, page=url)
            return
        if kind == "route":
            route = "/" + value.strip("/")
            if route != "/" and "**" not in route:
                self._endpoint(site, f"{site}{route}" if "#" not in route else route, url, "route", "")
            return
        if kind == "chunk":
            full = normal(urljoin(url if value.startswith(".") else f"{site}/", value.lstrip("/") if not value.startswith(".") else value))
            if full and ctx.scope.url(full):
                more.add((full, site))
                # Bundlers write chunk names relative to the bundle's own folder.
                if "/" not in value.lstrip("./"):
                    more.add((normal(urljoin(url, value)), site))
            return
        if kind in ("url", "socket"):
            if STANDARD.search(value):
                return
            host = urlsplit(value.replace("${", "{")).hostname or "" if value.count("[") == value.count("]") else ""
            if not host or not re.fullmatch(r"[a-z0-9.\-]+\.[a-z]{2,24}|\d+(?:\.\d+){3}", host):
                return
            if ctx.scope.host(host):
                self.names.add(host)
                self._endpoint(site, value, url, "socket" if kind == "socket" else "js", "")
            else:
                ctx.add("external", host, ctx.root, script=url)
            return
        if NOISE.search(value) or len(value) < 3:
            return
        if kind == "relative":
            value = "/" + value.removeprefix("./")
        elif kind == "file" and not value.startswith("/"):
            if value.count("/") == 0 and value.endswith((".json", ".xml", ".yml", ".yaml")):
                return
            value = "/" + value.removeprefix("./")
        if value.startswith(("http://", "https://")):
            if ctx.scope.url(value) and not STANDARD.search(value):
                self._endpoint(site, value, url, "js", METHODS.get(kind, ""))
            return
        if not value.startswith("/"):
            if kind not in METHODS or not re.match(r"^[A-Za-z0-9_-]+/", value):
                return
            value = f"/{value}"
        self._endpoint(site, site + value, url, "js", METHODS.get(kind, ""))

    def _endpoint(self, site: str, raw: str, script: str, via: str, method: str) -> None:
        ctx = self.ctx
        value = tidy(raw)
        path = urlsplit(value.replace("{}", "0")).path if "[" not in value else ""
        if STATIC.search(path) or path.endswith((".js", ".mjs", ".map", ".css", ".html.twig", ".tsx", ".jsx", ".vue", ".ts")) or len(value) > 400:
            return
        before = len(ctx.result.assets)
        asset = ctx.add("endpoint", value, f"site:{site}", source=via, via=via, script=script)
        self.endpoints += len(ctx.result.assets) - before
        if method:
            methods = asset.data.setdefault("methods", [])
            if method not in methods:
                methods.append(method)
        for name, _ in parse_qsl(urlsplit(value).query, keep_blank_values=True) if "[" not in value else ():
            if re.fullmatch(r"[\w.\[\]$-]{1,60}", name):
                param = ctx.add("param", name, ctx.root)
                urls = param.data.setdefault("urls", [])
                if len(urls) < 5 and value not in urls:
                    urls.append(value)
                if REDIRECT_PARAM.match(name):
                    param.data["redirect"] = True

    def _secret(self, rule: dict[str, Any], value: str, url: str, site: str) -> None:
        verdict = judge(rule, value)
        if not verdict:
            return
        ctx = self.ctx
        name, public, severity, confidence = verdict
        shown = mask(value) if ctx.cfg.get("scan.mask_secrets") else value
        asset = ctx.add("secret", f"{name}: {shown}", f"site:{site}", type=rule["id"], name=name, value=shown, public=public or None, file=url)
        ctx.find("public-key" if public else "secret", asset, f"{shown} @ {url}", severity=severity, confidence=confidence, name=name)

    def _library(self, rule: dict[str, Any], version: str, url: str, site: str) -> None:
        self.ctx.add("tech", rule["id"], f"site:{site}", category="js", version=version, npm=rule["npm"], evidence=url)
        holder = self.ctx.result.get("site", site)
        if holder:
            holder.data.setdefault("tech", {})[rule["id"]] = version

    def _buckets(self, site: str, text: str) -> None:
        for provider, pattern in BUCKETS:
            for name in set(pattern.findall(text)):
                self.ctx.add("bucket", f"{provider}: {name.lower()}", f"site:{site}", provider=provider, name=name.lower(), via="script")

    # ---- source maps ------------------------------------------------------------

    async def source_map(self, r: Response, site: str) -> list[tuple[str, str, str]]:
        """Fetches the map that belongs to a script and returns its sources."""
        ctx = self.ctx
        tail = re.findall(r"//[#@]\s*sourceMappingURL=([^\s'\"*]+)", r.text[-4000:])
        ref = tail[-1] if tail else r.header("sourcemap")
        if not ref:
            if ctx.contact < Contact.ACTIVE:
                return []
            ref = urlsplit(r.final).path.rsplit("/", 1)[-1] + ".map"
        if ref.startswith("data:"):
            try:
                body = base64.b64decode(ref.partition("base64,")[2])
            except ValueError:
                return []
            url = r.final
        else:
            url = urljoin(r.final, ref)
            if not ctx.scope.url(url):
                return []
            answer = await ctx.http.get(url, limit=30 << 20, timeout=30)
            if answer.status != 200 or "html" in answer.ctype:
                return []
            body = answer.body
        try:
            data = json.loads(body.lstrip(b")]}'\n"))
            sources = [str(s) for s in data["sources"]]
        except (ValueError, KeyError, TypeError):
            return []
        contents = [c if isinstance(c, str) else "" for c in data.get("sourcesContent") or []]
        own = [i for i, s in enumerate(sources) if "node_modules" not in s and "webpack/" not in s]
        if any(contents):
            script = ctx.add("script", normal(r.url) or r.url, f"site:{site}", map=url, sources=[sources[i] for i in own][:500])
            ctx.find("source-map", script, url, count=len(own))
        texts = [(f"{url}#{sources[i]}", site, contents[i]) for i in own if i < len(contents) and contents[i]]
        return texts[:4000]


@module(
    "js",
    T("JavaScript", "JavaScript"),
    T("Endpoints, routes, keys, source maps and libraries in scripts", "Endpoint, rute, kunci, source map, dan pustaka di skrip"),
    kinds=("web", "ip"),
    needs=("crawl",),
)
async def js(ctx: Context) -> None:
    miner = Miner(ctx)
    limit = ctx.limit("scripts")
    started: set[str] = set()
    hashes: set[str] = set()
    gate = asyncio.Semaphore(8)

    def plan(url: str, site: str) -> bool:
        if url in started or len(started) >= limit or not ctx.scope.url(url):
            return False
        started.add(url)
        return True

    async def one(url: str, site: str, guess: bool = False) -> None:
        async with gate:
            r = await ctx.http.get(url, limit=12 << 20, timeout=30)
            if r.status != 200 or "html" in r.ctype or r.text.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
                return
            asset = ctx.add("script", url, f"site:{site}", status=200, length=r.length, chunk=guess or None)
            asset.data["length"] = r.length
            if r.hash in hashes:
                return
            hashes.add(r.hash)
            text = r.text
            more = await miner.analyse([(url, site, text)])
            if sources := await miner.source_map(r, site):
                await miner.analyse(sources)
        ctx.progress(miner.analysed, len(started), tr(f"{miner.endpoints} endpoints", f"{miner.endpoints} endpoint"))
        fresh = [(u, s) for u, s in sorted(more) if plan(u, s)]
        await asyncio.gather(*(one(u, s, True) for u, s in fresh))

    try:
        async with Crew() as crew:
            async for asset in ctx.each("script", "crawl"):
                if asset.data.get("chunk") or not asset.data.get("page"):
                    continue
                page = str(asset.data["page"])
                site = "/".join(page.split("/")[:3])
                if plan(asset.value, site):
                    crew.start(one(asset.value, site))
        inline = [(url, "/".join(url.split("/")[:3]), code) for url, code in ctx.shared.get("inline", ())]
        for i in range(0, len(inline), 200):
            for url, site in sorted(await miner.analyse(inline[i : i + 200])):
                if plan(url, site):
                    await one(url, site, True)
        await late(ctx, miner.names, "script")
        ctx.progress(len(started), len(started), tr(f"{miner.analysed} files, {miner.endpoints} endpoints", f"{miner.analysed} berkas, {miner.endpoints} endpoint"))
        if len(started) >= limit:
            ctx.log("info", tr(f"script limit of {limit} reached", f"batas {limit} skrip tercapai"))
    finally:
        miner.close()


# ---- known weaknesses in libraries ----------------------------------------------------

BY_NAME = {
    "jQuery": "jquery", "jQuery UI": "jquery-ui", "jQuery Migrate": "jquery-migrate", "Bootstrap": "bootstrap", "AngularJS": "angular", "Angular": "@angular/core",
    "Vue.js": "vue", "React": "react", "Next.js": "next", "Lodash": "lodash", "Moment.js": "moment", "Axios": "axios", "Swiper": "swiper", "Select2": "select2",
    "DataTables": "datatables.net", "Chart.js": "chart.js", "Highcharts": "highcharts", "Three.js": "three", "TinyMCE": "tinymce", "Leaflet": "leaflet",
    "SweetAlert": "sweetalert2", "Socket.IO": "socket.io-client", "Alpine.js": "alpinejs", "htmx": "htmx.org", "D3": "d3", "Slick": "slick-carousel",
}  # fmt: skip


def number(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", version.split("-")[0])[:4])


def _fixed_in(advisory: dict[str, Any], package: str, version: str) -> str:
    """The first fixed release above the version in use."""
    best: list[str] = []
    for affected in advisory.get("affected", ()):
        if affected.get("package", {}).get("name") == package:
            for r in affected.get("ranges", ()):
                best += [e["fixed"] for e in r.get("events", ()) if "fixed" in e and number(e["fixed"]) > number(version)]
    return min(best, key=number) if best else ""


@module(
    "advisories",
    T("Known weaknesses", "Kelemahan yang diketahui"),
    T("Looks up the libraries that were found in the OSV database", "Mencari pustaka yang ditemukan di database OSV"),
    kinds=("web", "ip"),
    contact=Contact.PASSIVE,
    level=1,
    after=("tech", "js"),
    needs=("tech", "js"),
)
async def advisories(ctx: Context) -> None:
    wanted: dict[tuple[str, str], tuple[Asset, str]] = {}
    for site in ctx.result.of("site"):
        for name, version in dict(site.data.get("tech", {})).items():
            if (package := BY_NAME.get(name)) and re.fullmatch(r"\d+\.\d+(?:\.\d+)?", str(version)):
                wanted.setdefault((package, version if version.count(".") == 2 else f"{version}.0"), (site, name))
    gate = asyncio.Semaphore(6)

    async def look(package: str, version: str, site: Asset, name: str) -> None:
        async with gate:
            r = await ctx.http.api("https://api.osv.dev/v1/query", method="POST", data={"version": version, "package": {"name": package, "ecosystem": "npm"}}, timeout=15, retries=1)
        found = (r.json() or {}).get("vulns", []) if r.status == 200 else None
        if found is None:
            known = [x for x in rules()["offline"].get(package, ()) if number(version) < number(x[0])]
            if known:
                fixed, cve, level = known[0]
                ctx.find("library-old", site, f"{name} {version}", severity=Severity.of(level), library=name, version=version, issue=f"{cve}.", fixed=fixed, name=f"{name} {version}")
            return
        found = [v for v in found if not v.get("withdrawn")]
        if not found:
            return
        order = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
        rank = lambda v: order.get(str(v.get("database_specific", {}).get("severity", "")).upper(), 2)
        found.sort(key=rank, reverse=True)
        ids = [next((a for a in v.get("aliases", ()) if a.startswith("CVE-")), v["id"]) for v in found]
        fixes = [f for v in found if (f := _fixed_in(v, package, version))]
        summary = str(found[0].get("summary") or ids[0]).rstrip(". ")
        site.data.setdefault("advisories", {})[f"{name} {version}"] = ids
        # A browser library rarely is as dangerous as the score made for servers says.
        level = Severity(min(rank(found[0]), 3))
        ctx.find(
            "library-old", site, ", ".join(ids[:20]), severity=level, library=name, version=version, name=f"{name} {version}",
            issue=f"{summary} ({ids[0]}{tr(f', and {len(ids) - 1} more', f', dan {len(ids) - 1} lainnya') if len(ids) > 1 else ''}).",
            fixed=max(fixes, key=number) if fixes else tr("no release yet", "belum ada rilis"),
        )  # fmt: skip

    await asyncio.gather(*(look(p, v, s, n) for (p, v), (s, n) in wanted.items()))
    ctx.note(tr(f"{len(wanted)} libraries checked", f"{len(wanted)} pustaka dicek"))


def path_words(ctx: Context) -> list[str]:
    """Path segments this site uses, as seeds for content discovery."""
    words: dict[str, None] = {}
    for kind in ("url", "endpoint", "form"):
        for asset in ctx.result.of(kind):
            value = asset.value.split(" ", 1)[-1]
            if "[" in value:
                continue
            for part in unquote(urlsplit(value).path).split("/")[:4]:
                if re.fullmatch(r"[A-Za-z][\w-]{1,30}", part):
                    words[part] = None
    return list(words)
