# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Web servers: find them, identify them, grade their configuration."""

from __future__ import annotations

import asyncio
import functools
import json
import re
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urljoin, urlsplit

from aurecon.core.aio import Crew
from aurecon.core.http import Response
from aurecon.core.i18n import T, tr
from aurecon.core.mmh3 import favicon
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.paths import package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip

WEB_PORTS = (80, 443, 8080, 8443, 3000, 5000, 8000, 8081, 8888, 9000)
NOT_WEB = {"mysql", "postgresql", "redis", "ssh", "ftp", "smtp", "imap", "imaps", "pop3", "pop3s", "smtps", "mongodb", "memcached", "rdp", "vnc", "telnet"}


def origin(url: str) -> str:
    parts = urlsplit(url)
    port = parts.port
    host = f"[{parts.hostname}]" if ":" in (parts.hostname or "") else parts.hostname
    return f"{parts.scheme}://{host}" + ("" if port in (None, 443 if parts.scheme == "https" else 80) else f":{port}")


def record_site(ctx: Context, r: Response) -> Asset | None:
    """Turns one answer into a site, or into a note that the host redirects."""
    asked, final = origin(r.url), origin(r.final)
    host = urlsplit(asked).hostname or ""
    if asked != final:
        ctx.add(*ctx.host_key(host).split(":", 1), redirect=final)
        if asked.startswith("http://") and final == "https" + asked[4:]:
            ctx.shared.setdefault("https_only", set()).add(final)
    if r.location and origin(urljoin(r.final, r.location)) != final:  # leaves the scope
        ctx.add(*ctx.host_key(host).split(":", 1), redirect=urljoin(r.final, r.location)[:300])
        ctx.add("external", urlsplit(urljoin(r.final, r.location)).hostname or "", ctx.host_key(host), via="redirect")
    known = ctx.result.get("site", final)
    pages: dict[str, Response] = ctx.shared.setdefault("pages", {})
    if known and final in pages:
        return known
    pages[final] = r
    home = urlsplit(final).hostname or ""
    parent = f"ip:{home}" if is_ip(home) else ctx.host_key(home)
    # Hosts that show the very same page are aliases; one of them is analysed in full.
    twins: dict[tuple[int, str], str] = ctx.shared.setdefault("twins", {})
    twin = twins.setdefault((r.status, r.hash), final)
    return ctx.add(
        "site", final, parent, status=r.status, title=r.title, server=r.header("server"), ip=r.ip, landing=r.final if r.final.rstrip("/") != final else None,
        length=r.length, ms=r.ms, ctype=r.ctype, twin=twin if twin != final else None,
    )  # fmt: skip


@module(
    "probe",
    T("Web servers", "Server web"),
    T("Which hosts answer over HTTP and HTTPS", "Host mana yang menjawab lewat HTTP dan HTTPS"),
    kinds=("web",),
)
async def probe(ctx: Context) -> None:
    limit = 400_000
    first = [str(ctx.options["url"])] if ctx.options.get("url") else []
    first += [f"https://{ctx.target}/", f"http://{ctx.target}/"] if not (first and urlsplit(first[0]).port) else []
    shown = [u.replace(ctx.target, f"[{ctx.target}]") if ":" in ctx.target else u for u in first]
    for r in await asyncio.gather(*(ctx.http.get(u, limit=limit) for u in shown)):
        if not r.error:
            record_site(ctx, r)
    asked = done = 0

    async def urls() -> AsyncIterator[str]:
        nonlocal asked
        async for asset in ctx.each("live", "resolve"):
            if asked < ctx.limit("hosts") * 2:
                asked += 2
                yield f"https://{asset.value}/"
                yield f"http://{asset.value}/"

    async for r in ctx.engine.fetch(ctx.http, urls(), body=limit, follow=5, retries=0, connect_timeout=5000, concurrency=60):
        done += 1
        if done % 10 == 0:
            ctx.progress(done, asked)
        if not r.error:
            record_site(ctx, r)
    sites = len(ctx.result.of("site"))
    ctx.progress(asked, asked, tr(f"{sites} sites", f"{sites} situs"))
    if not sites and not asked:
        ctx.log("warn", tr(f"{ctx.target} does not answer over HTTP or HTTPS", f"{ctx.target} tidak menjawab lewat HTTP maupun HTTPS"))


@module(
    "webports",
    T("Web servers on other ports", "Server web di port lain"),
    kinds=("web", "ip", "net"),
    after=("ports", "sweep", "probe"),
    needs=("ports", "sweep"),
)
async def webports(ctx: Context) -> None:
    urls: dict[str, None] = {}
    if ctx.options.get("url"):
        urls[str(ctx.options["url"])] = None
    ports = [p for p in ctx.result.of("port") if p.data.get("confirmed")]
    for p in ports:
        service, number = str(p.data.get("service", "")), int(p.data.get("port", 0))
        if service in NOT_WEB or p.value.endswith("/udp") or (p.data.get("banner") and "http" not in service):
            continue
        ip = p.value.rpartition(":")[0]
        name = str(p.data.get("name") or "") or ip
        if "http" in service or p.data.get("tls") or p.data.get("guessed"):
            scheme = "https" if p.data.get("tls") else "http"
            urls[f"{scheme}://{f'[{name}]' if ':' in name else name}:{number}/"] = None
    if not ports and ctx.result.kind == "ip":  # no port scan at this depth: knock on the usual doors
        host = f"[{ctx.target}]" if ":" in ctx.target else ctx.target
        urls.update(dict.fromkeys(f"{'https' if n in (443, 8443) else 'http'}://{host}:{n}/" for n in WEB_PORTS))
    async for r in ctx.engine.fetch(ctx.http, list(urls), body=400_000, follow=5, retries=0, connect_timeout=5000):
        if not r.error:
            record_site(ctx, r)
    sites = len(ctx.result.of("site"))
    ctx.note(tr(f"{sites} sites", f"{sites} situs"))


# ---- fingerprints ---------------------------------------------------------------


class Signature:
    """One product and everything that gives it away. See data/tech.json."""

    __slots__ = ("body", "category", "cookies", "headers", "implies", "meta", "name", "scripts")

    def __init__(self, raw: dict[str, Any]) -> None:
        many = lambda v: [v] if isinstance(v, str) else v
        ci = re.IGNORECASE
        self.name, self.category = raw["name"], raw["cat"]
        self.headers = {k.lower(): re.compile(v, ci) for k, v in raw.get("headers", {}).items()}
        self.cookies = [re.compile(p, ci) for p in many(raw.get("cookies", []))]
        self.body = [re.compile(p, ci) for p in many(raw.get("body", []))]
        self.scripts = [re.compile(p, ci) for p in many(raw.get("scripts", []))]
        self.meta = re.compile(raw["generator"], ci) if "generator" in raw else None
        self.implies = many(raw.get("implies", []))

    def match(self, headers: dict[str, str], cookies: list[str], body: str, scripts: list[str], generators: list[str]) -> tuple[str, str] | None:
        """(evidence, version) of the first clue; keeps looking for a version."""
        hit: tuple[str, str] | None = None

        def note(where: str, m: re.Match[str]) -> bool:
            nonlocal hit
            version = next((g for g in m.groups() if g), "") if m.groups() else ""
            if hit is None or (version and not hit[1]):
                hit = (f"{where}: {m.group(0)[:80]}", version)
            return bool(version)

        for name, pattern in self.headers.items():
            if (value := headers.get(name)) is not None and (m := pattern.search(value)) and note(name, m):
                return hit
        for pattern in self.cookies:
            for cookie in cookies:
                if m := pattern.match(cookie):
                    note("cookie", m)
        if self.meta:
            for text in generators:
                if (m := self.meta.search(text)) and note("generator", m):
                    return hit
        for pattern in self.scripts:
            for src in scripts:
                if (m := pattern.search(src)) and note("script", m):
                    return hit
        for pattern in self.body:
            if (m := pattern.search(body)) and note("html", m):
                return hit
        return hit


@functools.lru_cache(maxsize=1)
def signatures() -> list[Signature]:
    return [Signature(x) for x in json.loads((package_data() / "tech.json").read_text("utf-8"))["products"]]


_SCRIPT = re.compile(r"<script[^>]+src\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
_LINK = re.compile(r"<link[^>]+href\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
_GENERATOR = re.compile(r"<meta[^>]+name\s*=\s*[\"']?generator[\"']?[^>]+content\s*=\s*[\"']([^\"']+)|<meta[^>]+content\s*=\s*[\"']([^\"']+)[\"'][^>]+name\s*=\s*[\"']?generator", re.IGNORECASE)


def identify(r: Response) -> dict[str, tuple[str, str, str]]:
    """{product: (category, evidence, version)} for one page."""
    headers: dict[str, str] = {}
    for k, v in r.headers:
        headers[k.lower()] = f"{headers[k.lower()]}, {v}" if k.lower() in headers else v
    cookies = [c.split("=", 1)[0].strip() for c in r.all("set-cookie")]
    text = r.text[:400_000] if r.is_text else ""
    assets = _SCRIPT.findall(text) + _LINK.findall(text)
    generators = [a or b for a, b in _GENERATOR.findall(text)]
    table = {s.name: s for s in signatures()}
    found = {s.name: (s.category, *hit) for s in signatures() if (hit := s.match(headers, cookies, text, assets, generators))}
    todo = list(found)
    while todo:
        name = todo.pop()
        for other in table[name].implies if name in table else ():
            if other not in found:
                found[other] = (table[other].category if other in table else "other", tr(f"implied by {name}", f"tersirat dari {name}"), "")
                todo.append(other)
    return found


_ICON = re.compile(r"<link[^>]+rel\s*=\s*[\"'][^\"']*icon[^\"']*[\"'][^>]*>", re.IGNORECASE)


@module(
    "tech",
    T("Technology", "Teknologi"),
    T("Products and versions from headers, cookies, HTML and scripts", "Produk dan versi dari header, cookie, HTML, dan skrip"),
    kinds=("web", "ip", "net"),
    needs=("probe", "webports"),
)
async def tech(ctx: Context) -> None:
    names: set[str] = set()

    async def one(site: Asset) -> None:
        r = ctx.shared["pages"][site.value]
        for name, (category, evidence, version) in identify(r).items():
            names.add(name)
            ctx.add("tech", name, site, category=category, version=version, evidence=evidence)
            site.data.setdefault("tech", {})[name] = version
            ctx.link(site, "uses", f"tech:{name}")
        if site.data.get("twin"):
            return
        text = r.text if r.is_text else ""
        tag = _ICON.search(text)
        href = _LINK.search(tag.group(0)) if tag else None
        icon = urljoin(r.final, href.group(1)) if href else f"{site.value}/favicon.ico"
        if icon.startswith("data:") or not ctx.scope.url(icon):
            icon = f"{site.value}/favicon.ico"
        f = await ctx.http.get(icon, limit=1 << 20)
        if f.status == 200 and f.body and "html" not in f.ctype:
            ctx.add("site", site.value, favicon=favicon(f.body), favicon_url=icon)

    async with Crew() as crew:
        async for site in ctx.each("site", "probe", "webports"):
            crew.start(one(site))
    ctx.note(tr(f"{len(names)} products", f"{len(names)} produk"))


# ---- configuration ---------------------------------------------------------------

SESSION = re.compile(r"sess|sesi|sid$|^sid|auth|token|jwt|login|remember|^connect\.|phpsessid|jsessionid|asp\.net", re.IGNORECASE)
CSRF = re.compile(r"csrf|xsrf", re.IGNORECASE)
VERSIONED = re.compile(r"[a-z][\w .-]*/\d+\.\d+|^\d+\.\d+(\.\d+)*$|PHP/\d", re.IGNORECASE)


def check_csp(policy: str) -> str:
    """What is wrong with a policy, empty when nothing obvious is."""
    rules = {p.split()[0].lower(): [s.lower() for s in p.split()[1:]] for p in policy.split(";") if p.split()}
    scripts = rules.get("script-src", rules.get("default-src"))
    if scripts is None:
        return tr("scripts are not restricted", "skrip tidak dibatasi")
    strict = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts) or "'strict-dynamic'" in scripts
    weak = [s for s in scripts if s in ("*", "http:", "https:", "data:", "'unsafe-eval'") or (s == "'unsafe-inline'" and not strict)]
    return ", ".join(weak)


def check_headers(ctx: Context, site: Asset, r: Response) -> None:
    secure = site.value.startswith("https://")
    page = "html" in r.ctype and r.status < 400
    if secure:
        hsts = r.header("strict-transport-security")
        age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
        if not hsts or not age or age.group(1) == "0":
            ctx.find("hsts-missing", site, hsts)
        elif int(age.group(1)) < 15_552_000:
            ctx.find("hsts-short", site, hsts, age=int(age.group(1)))
    policy = "; ".join(r.all("content-security-policy"))
    if page:
        if not policy:
            only = r.header("content-security-policy-report-only")
            ctx.find("csp-missing", site, f"report-only: {only}" if only else "")
        elif weak := check_csp(policy):
            ctx.find("csp-weak", site, policy, detail=weak)
        if not r.header("x-frame-options") and "frame-ancestors" not in policy.lower():
            ctx.find("frame-missing", site)
        if "referrer-policy" not in {k.lower() for k, _ in r.headers} and not re.search(r"<meta[^>]+name=[\"']?referrer", r.text[:20_000], re.IGNORECASE):
            ctx.find("referrer-missing", site)
    if "nosniff" not in r.header("x-content-type-options").lower() and r.status < 400:
        ctx.find("nosniff-missing", site)
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        value = r.header(name)
        if value and VERSIONED.search(value):
            ctx.find("server-version", site, f"{name}: {value}", banner=value, name=name)
    for raw in r.all("set-cookie"):
        name, _, rest = raw.partition("=")
        name, flags = name.strip()[:60], {p.strip().split("=")[0].lower() for p in rest.split(";")[1:]}
        session = bool(SESSION.search(name)) and not CSRF.search(name)
        shown = f"{name}=...; " + "; ".join(p.strip() for p in rest.split(";")[1:])
        if secure and "secure" not in flags:
            ctx.find("cookie-secure", site, shown, severity=None if session else Severity.LOW, name=name)
        if session and "httponly" not in flags:
            ctx.find("cookie-httponly", site, shown, name=name)
        if session and "samesite" not in flags:
            ctx.find("cookie-samesite", site, shown, name=name)


@module(
    "headers",
    T("Configuration check", "Cek konfigurasi"),
    T("Security headers, cookies, CORS, HTTPS redirect", "Header keamanan, cookie, CORS, pengalihan HTTPS"),
    kinds=("web", "ip"),
    needs=("probe", "webports"),
)
async def headers(ctx: Context) -> None:
    async def one(site: Asset) -> None:
        r = ctx.shared["pages"][site.value]
        check_headers(ctx, site, r)
        if site.data.get("twin"):
            return
        origin_url = "https://aurecon-cors-check.example"
        cors, nothing = await asyncio.gather(ctx.http.get(r.final, headers={"origin": origin_url}, limit=65536), ctx.http.get(r.final, headers={"origin": "null"}, limit=65536))
        if cors.header("access-control-allow-credentials").lower() == "true":
            if cors.header("access-control-allow-origin") == origin_url:
                ctx.find("cors-reflect", site, f"Origin: {origin_url} -> Access-Control-Allow-Origin: {origin_url}")
        if nothing.header("access-control-allow-credentials").lower() == "true" and nothing.header("access-control-allow-origin") == "null":
            ctx.find("cors-null", site, "Access-Control-Allow-Origin: null")
        if ctx.contact == Contact.ACTIVE:
            trace = await ctx.http.request(f"{site.value}/", "TRACE", headers={"x-aurecon": "trace"}, limit=65536, follow=0)
            if trace.status == 200 and "x-aurecon: trace" in trace.text.lower():
                ctx.find("trace-enabled", site, "TRACE / -> 200")

    async with Crew() as crew:
        async for site in ctx.each("site", "probe", "webports"):
            crew.start(one(site))
    redirected: set[str] = ctx.shared.get("https_only", set())
    sites = {s.value for s in ctx.result.of("site")}
    for site in ctx.result.of("site"):
        if site.value.startswith("http://") and int(site.data.get("status", 0)) < 400:
            twin = "https" + site.value[4:]
            if twin in sites and twin not in redirected:
                ctx.find("http-no-redirect", site)
            elif twin not in sites:
                ctx.find("http-plain", site)


@module(
    "waf",
    T("Web firewall", "Firewall web"),
    T("Compares a normal and a suspicious request", "Membandingkan request normal dan request mencurigakan"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    needs=("probe", "webports"),
)
async def waf(ctx: Context) -> None:
    """Nothing is bypassed or exploited: one request that filters love to block."""
    async for site in ctx.each("site", "probe", "webports"):
        if site.data.get("twin"):
            continue
        probe_url = f"{site.value}/?aurecon=<script>alert(1)</script>&id=1'+OR+'1'='1&f=../../../../etc/passwd"
        normal, odd = await asyncio.gather(ctx.http.get(f"{site.value}/?aurecon=1", follow=2), ctx.http.get(probe_url, follow=2))
        blocked = (odd.status in (403, 405, 406, 409, 418, 429, 493, 501, 503, 999) or odd.error == "reset") and odd.status != normal.status and not normal.error
        known = [n for n, (category, *_) in identify(odd).items() if category == "waf"]
        for name in known:
            ctx.add("tech", name, site, category="waf", evidence=tr("answer to a suspicious request", "jawaban atas request mencurigakan"))
        if blocked:
            ctx.add("site", site.value, waf=known[0] if known else tr("unknown filter", "filter tak dikenal"), waf_status=odd.status or odd.error)
            if not known:
                ctx.add("tech", tr("Request filter (WAF)", "Penyaring request (WAF)"), site, category="waf", evidence=f"{normal.status} -> {odd.status or odd.error}")
