# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The crawler: walks a site page by page and writes down its structure.

It behaves like a careful visitor. It follows robots.txt unless told otherwise,
never opens links that look like logout or delete, never submits a form, and
recognises templates so that a calendar cannot trap it.
"""

from __future__ import annotations

import asyncio
import re
import zlib
from collections import Counter, deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit

from aurecon.core.aio import Crew
from aurecon.core.http import Response
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip, registrable
from aurecon.modules.history import STATIC, shape
from aurecon.modules.subdomains import late

DANGER = re.compile(
    r"(?:log|sign)[-_]?(?:out|off)|keluar(?:$|[/?])|delete|remove|destroy|unsubscribe|cancel|deactivate|disable|revoke|purge|wipe|reset|"
    r"hapus|batal|checkout|add[-_]?to[-_]?cart|(?:^|[/?&=_-])(?:rm|del|drop|kill|shutdown|reboot|restart)(?:$|[/?&=_-])",
    re.IGNORECASE,
)
DOCUMENT = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|od[tsp]|rtf|csv|epub)$", re.IGNORECASE)
BINARY = re.compile(r"\.(?:zip|rar|7z|t?gz|bz2|xz|tar|exe|msi|dmg|apk|ipa|iso|bin|deb|rpm|jar|war)$", re.IGNORECASE)
TRACKING = re.compile(r"^(?:utm_\w+|fbclid|gclid|gbraid|wbraid|msclkid|mc_[ce]id|_ga|ref_src|igshid|yclid)$", re.IGNORECASE)
SESSION_IN_PATH = re.compile(r";jsessionid=[^/?#]*", re.IGNORECASE)
REDIRECT_PARAM = re.compile(r"^(?:url|uri|redirect(?:_?ur[il]|_?to)?|next|return(?:_?(?:url|to))?|dest(?:ination)?|goto|continue|callback|forward|target|rurl|out|view|link)$", re.IGNORECASE)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,5}[a-z]{2,24}(?![\w-])", re.IGNORECASE)
NOT_EMAIL = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|css|js|woff2?)$|@(?:example|domain|email|test|sentry|yourdomain|company)\.|^(?:name|email|user|you|nama)@", re.IGNORECASE)
PRIVATE_IP = re.compile(r"(?<![\d.])(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?![\d.])")
COMMENT_HINT = re.compile(r"todo|fixme|hack|bug|passw|kata sandi|secret|token|api[_ -]?key|user(?:name)?\s*[:=]|debug|staging|internal|admin|deprecated|sementara|jangan", re.IGNORECASE)

SOCIAL = {
    "facebook.com": "Facebook", "instagram.com": "Instagram", "x.com": "X", "twitter.com": "X", "linkedin.com": "LinkedIn", "youtube.com": "YouTube",
    "tiktok.com": "TikTok", "github.com": "GitHub", "gitlab.com": "GitLab", "t.me": "Telegram", "wa.me": "WhatsApp", "api.whatsapp.com": "WhatsApp",
    "pinterest.com": "Pinterest", "threads.net": "Threads", "medium.com": "Medium", "discord.gg": "Discord", "discord.com": "Discord",
    "play.google.com": "Google Play", "apps.apple.com": "App Store", "tokopedia.com": "Tokopedia", "shopee.co.id": "Shopee", "linktr.ee": "Linktree",
    "bsky.app": "Bluesky", "reddit.com": "Reddit", "vimeo.com": "Vimeo", "snapchat.com": "Snapchat", "line.me": "LINE",
}  # fmt: skip
SHARE = re.compile(r"/(?:sharer?|intent|share-?offsite|dialog|plugins|embed|pin/create|tr)\b|share\?|/p/|/status/|/watch|/hashtag/", re.IGNORECASE)

# Text that only appears when an application breaks: (kind, pattern).
LEAKS = (
    ("PHP", re.compile(r"<b>(?:Fatal error|Warning|Parse error|Notice|Deprecated)</b>:\s.{5,300}? on line <b>\d+</b>|PHP (?:Fatal error|Warning):\s+.{5,200} on line \d+", re.DOTALL)),
    ("SQL", re.compile(r"You have an error in your SQL syntax|SQLSTATE\[\w+\]|ORA-\d{5}: |Unclosed quotation mark after the character string|PG::\w+Error|SQLite3?::\w*Exception|mysqli?_(?:query|fetch_\w+)\(\)")),
    ("Python", re.compile(r"Traceback \(most recent call last\):|<title>\w+(?:Error|Exception) at /")),
    ("Java", re.compile(r"(?:java|javax|org\.(?:springframework|apache|hibernate))\.[\w.]+(?:Exception|Error)(?::|\s+at )")),
    (".NET", re.compile(r"Server Error in '[^']*' Application|System\.[\w.]+Exception: |<b>\s*Stack Trace:")),
    ("Ruby", re.compile(r"<title>Action Controller: Exception caught|\w+Error in \w+Controller#")),
    ("Node.js", re.compile(r"at (?:async |new )?[\w.<>$\[\] ]{1,80} \((?:/|[A-Z]:\\|node:|file:)[^)<>]{3,200}:\d+:\d+\)")),
    ("Laravel", re.compile(r"Whoops, looks like something went wrong|Illuminate\\\\?\w+\\\\?\w*Exception|<title>[^<]*Ignition")),
)  # fmt: skip


LISTING = re.compile(r"<title>\s*(?:Index of|Directory listing for|listing directory) ?/|<h1>\s*Index of /|\[To Parent Directory\]", re.IGNORECASE)


def normal(url: str) -> str:
    """One spelling per page: no fragment, tracking, session id or default port."""
    try:
        parts = urlsplit(SESSION_IN_PATH.sub("", url.strip()))
        host, port = (parts.hostname or "").lower(), parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not host:
        return ""
    if port and port != (443 if parts.scheme == "https" else 80):
        host = f"{host}:{port}"
    elif ":" in host:
        host = f"[{host}]"
    query = parts.query
    if query:
        pairs = [(k, v) for k, v in parse_qsl(query, keep_blank_values=True) if not TRACKING.match(k)]
        query = urlencode(pairs) if len(pairs) != query.count("&") + 1 else query
    path = re.sub(r"/\./|//+", "/", parts.path) or "/"
    return parts._replace(netloc=host, path=path, query=query, fragment="").geturl()


class Page(HTMLParser):
    """Collects everything a page refers to."""

    def __init__(self, base: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: list[str] = []
        self.assets: list[tuple[str, str, bool]] = []  # tag, url, has integrity
        self.scripts: list[str] = []
        self.inline: list[str] = []
        self.forms: list[dict[str, object]] = []
        self.comments: list[str] = []
        self.routes: list[str] = []
        self._form: dict[str, object] | None = None
        self._code: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.base, a["href"])
        elif tag in ("a", "area") and "href" in a:
            self.links.append(a["href"])
            if "#/" in a["href"] or a["href"].startswith("#!"):
                self.routes.append(a["href"].split("#", 1)[1])
        elif tag == "link" and a.get("href"):
            rel = a.get("rel", "").lower()
            if rel in ("alternate", "canonical", "next", "prev", "shortlink", "author", "help", "search"):
                self.links.append(a["href"])
            else:
                self.assets.append((tag, a["href"], "integrity" in a or "stylesheet" not in rel))
                if "modulepreload" in rel or a.get("as") == "script":
                    self.scripts.append(a["href"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
                self.assets.append((tag, a["src"], "integrity" in a))
            else:
                self._code = []
        elif tag in ("iframe", "frame", "embed") and a.get("src"):
            self.links.append(a["src"])
            self.assets.append((tag, a["src"], True))
        elif tag in ("img", "source", "video", "audio", "track", "object"):
            for name in ("src", "data", "poster"):
                if a.get(name):
                    self.assets.append((tag, a[name], True))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            if m := re.search(r"url\s*=\s*['\"]?([^'\">\s]+)", a.get("content", ""), re.IGNORECASE):
                self.links.append(m.group(1))
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper()[:7], "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea", "button") and self._form is not None and a.get("name"):
            kind = a.get("type", "text" if tag == "input" else tag).lower()
            self._form["inputs"].append({"name": a["name"][:80], "type": kind[:20]})  # type: ignore[attr-defined]
        for name, value in a.items():
            if name in ("data-url", "data-href", "data-src", "data-api", "data-endpoint", "data-action", "hx-get", "hx-post") and value:
                self.links.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
        elif tag == "script" and self._code is not None:
            self.inline.append("".join(self._code))
            self._code = None

    def handle_data(self, data: str) -> None:
        if self._code is not None:
            self._code.append(data)

    def handle_comment(self, data: str) -> None:
        text = " ".join(data.split())
        if 6 < len(text) < 2000 and COMMENT_HINT.search(text) and not text.startswith("[if"):
            self.comments.append(text[:300])


class Robots:
    def __init__(self, text: str) -> None:
        self.rules: list[tuple[int, bool, re.Pattern[str]]] = []
        self.paths: list[str] = []
        self.sitemaps: list[str] = []
        groups: dict[str, list[tuple[bool, str]]] = {}
        agents: list[str] = []
        fresh = False
        for line in text.splitlines()[:5000]:
            name, _, value = line.split("#", 1)[0].partition(":")
            name, value = name.strip().lower(), value.strip()
            if name == "user-agent":
                agents = [*agents, value.lower()] if fresh else [value.lower()]
                fresh = True
            elif name in ("disallow", "allow"):
                fresh = False
                if value:
                    if name == "disallow" and value not in self.paths:
                        self.paths.append(value)
                    for agent in agents:
                        groups.setdefault(agent, []).append((name == "allow", value))
            elif name == "sitemap":
                self.sitemaps.append(value)
        for allow, path in groups.get("aurecon", groups.get("*", [])):
            pattern = re.escape(path).replace(r"\*", ".*")
            pattern = pattern[:-2] + "$" if pattern.endswith(r"\$") else pattern
            self.rules.append((len(path), allow, re.compile(pattern)))
        self.rules.sort(key=lambda r: (-r[0], not r[1]))

    def allowed(self, url: str) -> bool:
        parts = urlsplit(url)
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        return next((allow for _, allow, pattern in self.rules if pattern.match(path)), True)


SENSITIVE_PATH = re.compile(r"admin|backup|private|secret|intern|config|staging|dev|test|old|db|sql|login|wp-|cgi|tmp|log|api|user|account", re.IGNORECASE)


class Crawler:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.fetched = 0
        self.planned = 0
        self.names: set[str] = set()
        self.external: Counter[str] = Counter()
        self.per_shape = 40 if ctx.profile.level == 3 else 10
        ctx.shared.setdefault("inline", [])
        self.images: dict[str, None] = ctx.shared.setdefault("images", {})
        self.bodies: dict[str, str] = ctx.shared.setdefault("bodies", {})  # hash -> first page that looked like this

    # ---- one site ------------------------------------------------------------

    async def _entrances(self, site: Asset, budget: int) -> tuple[Robots, list[str]]:
        """What the site itself says about its pages, plus what archives remember."""
        ctx, root = self.ctx, f"{site.value}/"
        r = await ctx.http.get(f"{site.value}/robots.txt", limit=512_000)
        plain = r.status == 200 and "html" not in r.ctype and not r.text.lstrip().startswith("<")
        robots = Robots(r.text if plain else "")
        if plain:
            ctx.add("url", f"{site.value}/robots.txt", site, status=200, type="text/plain", length=r.length)
            hints = [p for p in robots.paths if SENSITIVE_PATH.search(p)]
            if hints:
                ctx.find("robots-hint", site, ", ".join(hints[:20]))
            for path in robots.paths[:300]:
                if not re.search(r"[*$]", path):
                    ctx.add("endpoint", urljoin(root, path), site, source="robots.txt", via="robots.txt")
        await self._security_txt(site)
        start = [root, str(site.data.get("landing") or root)]
        if ctx.options.get("url") and str(ctx.options["url"]).startswith(root):
            start.append(str(ctx.options["url"]))
        start += await self._sitemaps(site, robots)
        start += [u.value for u in ctx.result.of("url") if u.data.get("archived") and u.value.startswith(root)][: budget // 3]
        ctx.shared.setdefault("robots", {})[site.value] = robots
        return robots, start

    async def site(self, site: Asset, budget: int, seeds: list[str] | None = None) -> None:
        """Walks one site. With `seeds` it is a second round from pages found later."""
        ctx = self.ctx
        root = f"{site.value}/"
        obey = bool(ctx.cfg.get("scan.robots")) and not ctx.options.get("ignore_robots")
        queue: deque[tuple[str, int, str]] = deque()
        seen: set[str] = set()
        if seeds is None:
            robots, start = await self._entrances(site, budget)
        else:
            robots, start = ctx.shared.get("robots", {}).get(site.value) or Robots(""), seeds
            seen = {u.value for u in ctx.result.of("url") if "depth" in u.data}
        shapes: Counter[str] = Counter()
        self.planned += budget

        def push(url: str, depth: int, origin: str) -> None:
            url = normal(url)
            if not url or url in seen or not url.startswith(root) or depth > ctx.limit("depth"):
                return
            path = unquote(urlsplit(url).path)
            if STATIC.search(path) or DOCUMENT.search(path) or BINARY.search(path) or path.endswith((".js", ".mjs", ".map")):
                return
            if DANGER.search(url[len(root) - 1 :]):
                ctx.add("url", url, site, skipped=tr("looks like an action", "tampak seperti aksi"), found_on=origin)
                return
            if obey and not robots.allowed(url):
                ctx.add("url", url, site, skipped="robots.txt", found_on=origin)
                return
            key = shape(url)
            shapes[key] += 1
            if shapes[key] > self.per_shape or path.count("/") > 25:
                return
            seen.add(url)
            queue.append((url, depth, origin))

        for url in dict.fromkeys(start):
            push(url, 0, "start")
        running: set[asyncio.Task[None]] = set()
        used = 0

        async def visit(url: str, depth: int, origin: str) -> None:
            page = await self._visit(site, url, depth, origin)
            for link in page:
                push(link, depth + 1, url)

        try:
            while queue or running:
                while queue and used < budget and len(running) < 10:
                    used += 1
                    running.add(asyncio.create_task(visit(*queue.popleft())))
                if not running:
                    break
                done, running = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
                self.fetched += len(done)
                ctx.progress(self.fetched, self.planned, tr(f"{self.fetched} pages, {len(queue)} waiting", f"{self.fetched} halaman, {len(queue)} antre"))
        finally:
            for task in running:
                task.cancel()
            await asyncio.gather(*running, return_exceptions=True)
            self.planned -= budget - used
        if queue:
            ctx.log("info", tr(f"{site.value}: page limit reached, {len(queue)} not visited", f"{site.value}: batas halaman tercapai, {len(queue)} tidak dikunjungi"))

    async def _security_txt(self, site: Asset) -> None:
        if site.parent != self.ctx.root and site.value.split("://")[-1] != self.ctx.target:
            return
        r = await self.ctx.http.get(f"{site.value}/.well-known/security.txt", limit=65536)
        if r.status == 200 and re.search(r"(?im)^contact\s*:", r.text):
            self.ctx.add("url", f"{site.value}/.well-known/security.txt", site, status=200, type="text/plain", contacts=re.findall(r"(?im)^contact\s*:\s*(\S+)", r.text)[:5])
        elif site.value.startswith("https"):
            self.ctx.find("security-txt", site)

    async def _sitemaps(self, site: Asset, robots: Robots) -> list[str]:
        ctx = self.ctx
        todo = [urljoin(site.value + "/", s) for s in robots.sitemaps] or [f"{site.value}/sitemap.xml"]
        seen: set[str] = set()
        urls: list[str] = []
        while todo and len(seen) < (60 if ctx.profile.level == 3 else 12):
            url = todo.pop(0)
            if url in seen:
                continue
            seen.add(url)
            r = await ctx.http.get(url, limit=20 << 20)
            if r.status != 200 or not r.body:
                continue
            body = r.body
            if body[:2] == b"\x1f\x8b":
                try:
                    body = zlib.decompressobj(31).decompress(body, 50 << 20)
                except zlib.error:
                    continue
            found = [x.replace("&amp;", "&") for x in re.findall(r"<loc>\s*(?:<!\[CDATA\[)?\s*([^<\]\s]+)", body.decode("utf-8", "replace"))]
            if b"<sitemapindex" in body[:2000]:
                todo += found
            else:
                urls += found
            if found:
                ctx.add("url", url, site, status=200, type="sitemap", count=len(found))
        most = ctx.limit("history")
        for u in urls[:most]:
            if (clean_url := normal(urljoin(f"{site.value}/", u))) and ctx.scope.url(clean_url):
                self._note_host(clean_url)
                if not STATIC.search(urlsplit(clean_url).path):
                    ctx.add("url", clean_url, self._parent(clean_url, site), source="sitemap")
        # Pages from all over the site instead of the first thousand news articles.
        step = max(1, len(urls) // 300)
        return urls[::step]

    # ---- one page --------------------------------------------------------------

    def _parent(self, url: str, site: Asset) -> str:
        base = "/".join(url.split("/")[:3])
        return f"site:{base}" if f"site:{base}" in self.ctx.result.assets else site.key

    def _note_host(self, url: str) -> None:
        host = urlsplit(url).hostname or ""
        if host != self.ctx.target and self.ctx.scope.host(host) and not is_ip(host):
            self.names.add(host)

    async def _visit(self, site: Asset, url: str, depth: int, origin: str) -> list[str]:
        ctx = self.ctx
        r = await ctx.http.get(url, limit=3 << 20)
        if r.error:
            return []
        final = normal(r.final) or url
        title = r.title or None
        data = {"status": r.status, "type": r.ctype, "length": r.length, "title": title, "depth": depth, "ms": r.ms}
        if final != normal(url):
            ctx.add("url", url, site, status=r.chain[0][1] if r.chain else r.status, redirect=final, depth=depth)
        page_asset = ctx.add("url", final, self._parent(final, site), found_on=origin if origin != "start" else None, **data)
        self._params(final, page_asset)
        if r.status == 404 or not r.is_text:
            return []
        first = self.bodies.setdefault(f"{site.value} {r.hash}", final)
        if first != final:  # single-page apps answer every address with the same shell
            page_asset.data["same_as"] = first
            return []
        return self.read(site, page_asset, final, r)

    def _params(self, url: str, page: Asset) -> None:
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if re.fullmatch(r"[\w.\[\]$-]{1,60}", name):
                param = self.ctx.add("param", name, self.ctx.root)
                examples = param.data.setdefault("urls", [])
                if len(examples) < 5 and url not in examples:
                    examples.append(url)
                if REDIRECT_PARAM.match(name) and re.match(r"https?:|%2f|/", value, re.IGNORECASE):
                    self.ctx.find("redirect-param", page, url, confidence="tentative", name=name)

    def read(self, site: Asset, page: Asset, url: str, r: Response) -> list[str]:
        """Takes one page apart. Returns the links worth following."""
        ctx = self.ctx
        text = r.text
        for kind, pattern in LEAKS:
            if m := pattern.search(text):
                ctx.find("error-leak", page, re.sub(r"<[^>]+>", "", m.group(0))[:300], kind=kind)
                break
        for ip in dict.fromkeys(PRIVATE_IP.findall(text)):
            if not is_ip(ctx.target) and all(int(x) < 256 for x in ip.split(".")):
                ctx.find("internal-address", site, url, value=ip, name=ip)
        for mail in dict.fromkeys(EMAIL.findall(text)):
            if not NOT_EMAIL.search(mail):
                ctx.add("email", mail.lower(), ctx.root, page=url)
        if "html" not in r.ctype and not text.lstrip()[:200].lower().startswith(("<!doctype", "<html")):
            return []
        parsed = Page(url)
        try:
            parsed.feed(text)
            parsed.close()
        except (AssertionError, ValueError):  # hopelessly broken markup
            pass
        if LISTING.search(text[:20_000]):
            page.data["folder"] = True
            ctx.find("directory-listing", page, url)
        if parsed.comments:
            page.data["comments"] = parsed.comments[:10]
        for route in dict.fromkeys(parsed.routes):
            ctx.add("endpoint", f"{site.value}/#{route}"[:300], site, source="html", via="route")
        inline = [c for c in parsed.inline if len(c) > 30]
        if inline and sum(len(c) for _, c in ctx.shared["inline"]) < 30 << 20:
            ctx.shared["inline"].append((url, "\n;\n".join(inline)[: 1 << 20]))
        self._forms(site, page, url, parsed)
        self._assets(site, page, url, parsed)
        return self._links(site, page, parsed)

    def _links(self, site: Asset, page: Asset, parsed: Page) -> list[str]:
        ctx, out = self.ctx, []
        for raw in parsed.links:
            raw = raw.strip()
            low = raw[:12].lower()
            if low.startswith("mailto:"):
                mail = unquote(raw[7:]).split("?")[0].strip().lower()
                if EMAIL.fullmatch(mail) and not NOT_EMAIL.search(mail):
                    ctx.add("email", mail, ctx.root, page=page.value)
                continue
            if low.startswith("tel:"):
                number = re.sub(r"[^\d+]", "", unquote(raw[4:]))
                if 7 <= len(number) <= 16:
                    ctx.add("phone", number, ctx.root, page=page.value)
                continue
            if not raw or low.startswith(("javascript:", "data:", "#", "about:", "blob:")):
                continue
            if raw.startswith("?") and page.data.get("folder"):
                continue  # the sort links of a directory listing
            try:
                url = normal(urljoin(parsed.base, raw))
                host = urlsplit(url).hostname or ""
            except ValueError:
                continue
            if not url:
                continue
            if not ctx.scope.host(host):
                self._outside(url, host)
                continue
            self._note_host(url)
            self._params(url, page)
            path = unquote(urlsplit(url).path)
            if DOCUMENT.search(path):
                ctx.add("document", url, self._parent(url, site), page=page.value)
            elif BINARY.search(path):
                ctx.add("url", url, self._parent(url, site), type="download", found_on=page.value)
            elif not STATIC.search(path) and url.startswith(f"{site.value}/"):
                out.append(url)
            elif not STATIC.search(path):
                ctx.add("url", url, self._parent(url, site), found_on=page.value)
        return out

    def _outside(self, url: str, host: str) -> None:
        ctx = self.ctx
        owner = host.removeprefix("www.").removeprefix("id.").removeprefix("m.")
        name = SOCIAL.get(owner) or SOCIAL.get(registrable(host))
        path = urlsplit(url).path
        if name and not SHARE.search(url) and (len(path) > 2 or name in ("WhatsApp",)):
            ctx.add("account", url.split("?")[0].rstrip("/") if name not in ("WhatsApp", "Google Play") else url, ctx.root, network=name)
            if name == "WhatsApp" and (m := re.search(r"(?:wa\.me/|phone=)\+?(\d{8,15})", url)):
                ctx.add("phone", f"+{m.group(1)}", ctx.root, network="WhatsApp")
        self.external[host] += 1
        ctx.add("external", host, ctx.root, count=self.external[host])

    def _forms(self, site: Asset, page: Asset, url: str, parsed: Page) -> None:
        for form in parsed.forms:
            target = normal(urljoin(parsed.base, str(form["action"]))) or url
            inputs: list[dict[str, str]] = form["inputs"]  # type: ignore[assignment]
            kinds = {i["type"] for i in inputs}
            asset = self.ctx.add("form", f"{form['method']} {target}", site, inputs=inputs[:60], page=url, login="password" in kinds or None, upload="file" in kinds or None)
            if "password" in kinds and (url.startswith("http://") or target.startswith("http://")):
                self.ctx.find("login-plain", asset, f"{url} -> {target}")
            for i in inputs:
                if re.fullmatch(r"[\w.\[\]$-]{1,60}", i["name"]):
                    self.ctx.add("param", i["name"], self.ctx.root, form=target)

    def _assets(self, site: Asset, page: Asset, url: str, parsed: Page) -> None:
        ctx = self.ctx
        insecure, foreign = 0, {}
        for tag, raw, protected in parsed.assets:
            try:
                full = urljoin(parsed.base, raw.strip())
                host = (urlsplit(full).hostname or "").lower()
            except ValueError:
                continue
            if url.startswith("https://") and full.startswith("http://"):
                insecure += 1
            if host and ctx.scope.host(host):
                self._note_host(full)
                if tag in ("img", "source") and len(self.images) < 2000 and re.search(r"\.(?:jpe?g|heic|tiff?)$", urlsplit(full).path, re.IGNORECASE):
                    self.images[full] = None
            elif host:
                self.external[host] += 1
                ctx.add("external", host, ctx.root, count=self.external[host], resource=tag)
                if tag in ("script", "link") and not protected:
                    foreign[host] = foreign.get(host, 0) + 1
        if insecure:
            ctx.find("mixed-content", site, url, count=insecure)
        if foreign:
            ctx.find("sri-missing", site, url, count=sum(foreign.values()), hosts=", ".join(sorted(foreign)[:4]))
        for raw in dict.fromkeys(parsed.scripts):
            full = normal(urljoin(parsed.base, raw))
            if full:
                ctx.add("script", full, site, page=url)


@module(
    "crawl",
    T("Crawler", "Crawler"),
    T("Pages, forms, parameters, documents, contacts and links", "Halaman, formulir, parameter, dokumen, kontak, dan tautan"),
    kinds=("web", "ip"),
    needs=("probe", "webports"),
)
async def crawl(ctx: Context) -> None:
    crawler = Crawler(ctx)
    async with Crew() as crew:
        async for site in ctx.each("site", "probe", "webports"):
            if site.data.get("twin") or len(crew) >= ctx.limit("sites") or int(site.data.get("status", 0)) >= 500:
                continue
            crew.start(crawler.site(site, ctx.limit("pages") if not len(crew) else max(10, ctx.limit("pages") // 4)))
    await late(ctx, crawler.names, "page")
    ctx.note(tr(f"{crawler.fetched} pages", f"{crawler.fetched} halaman"))
