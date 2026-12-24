# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""HTTP for everything that is not bulk work (bulk goes to the engine).

Two separate clients. The one for targets accepts broken certificates, because
a broken certificate is a result and not a reason to stop, and it never leaves
the scope. The one for third-party APIs carries API keys and always verifies.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import re
import ssl
import sys
import time
import warnings
from collections import defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import anyio
import httpx

from aurecon import USER_AGENT
from aurecon.core.aio import TIMEOUTS, Pace
from aurecon.core.loose import digits, join, parse, split
from aurecon.core.proxy import Proxies, ProxyTransport
from aurecon.core.targets import is_ip

if TYPE_CHECKING:
    from aurecon.core.config import Config
    from aurecon.core.dns import Resolver
    from aurecon.core.scope import Scope

# Every pattern here and elsewhere has short, bounded repeats: a page must not be able
# to keep the program busy (tests/test_patterns.py tries).
_TITLE = re.compile(r"<title[^<>]{0,300}>", re.IGNORECASE)
_TITLE_END = re.compile(r"</title", re.IGNORECASE)
_CHARSET = re.compile(rb"""charset=["']?([\w-]{1,40})""", re.IGNORECASE)
# The encodings browsers read. Python knows more, and some of those take minutes for a long page.
_ON_THE_WEB = re.compile(
    r"utf-?(8|16(le|be)?)|(us-)?ascii|latin-?1|iso-?8859-?\d{1,2}|(windows|cp)-?(125\d|874|93[26]|949|950)|(ibm|cp)?866|koi8-?[ru]|mac(-?roman|-?cyrillic|intosh)"
    r"|gb(2312|k|18030)|big5(-?hkscs)?|euc-?(jp|kr)|iso-2022-jp|s(hift[_-]?)?jis|ks_c_5601-1987|tis-620",
    re.IGNORECASE,
)
TEXT_TYPES = ("text/", "json", "javascript", "xml", "x-www-form", "graphql", "yaml")
# Headers that open doors, or that make sense for one host only.
PRIVATE = re.compile(r"^host$|cookie|auth|token|key|secret|session|sid|pass|jwt|csrf|xsrf|access|cred|sign", re.IGNORECASE)


def fnv1a(data: bytes) -> str:
    """The same body fingerprint the engine uses."""
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def title_of(text: str) -> str:
    text = text[:200_000]
    start = _TITLE.search(text)
    end = _TITLE_END.search(text, start.end()) if start else None
    return " ".join(html.unescape(text[start.end() : end.start()]).split())[:200] if start and end else ""


@dataclass(slots=True)
class Response:
    url: str
    final: str = ""
    status: int = 0
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    ms: float = 0.0
    ip: str = ""
    version: str = ""
    chain: list[tuple[str, int]] = field(default_factory=list)
    location: str = ""
    truncated: bool = False
    error: str = ""
    # Filled by the engine, which measures the whole body but may not send it.
    length: int = -1
    words: int = 0
    lines: int = 0
    hash: str = ""
    title: str = ""
    id: Any = None

    def header(self, name: str, default: str = "") -> str:
        name = name.lower()
        return next((v for k, v in self.headers if k.lower() == name), default)

    def all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def ctype(self) -> str:
        return self.header("content-type").split(";")[0].strip().lower()

    @property
    def is_text(self) -> bool:
        return not self.ctype or any(t in self.ctype for t in TEXT_TYPES)

    @property
    def text(self) -> str:
        declared = _CHARSET.search(self.header("content-type").encode("ascii", "replace")) or _CHARSET.search(self.body[:2048])
        name = declared[1].decode("ascii", "replace").removeprefix("x-") if declared else "utf-8"
        with contextlib.suppress(LookupError, UnicodeError):  # not every name on that list is one Python knows
            if _ON_THE_WEB.fullmatch(name):
                return self.body.decode(name, "replace")
        return self.body.decode("utf-8", "replace")

    def json(self) -> Any:
        return parse(self.body)

    def finish(self) -> Response:
        """Computes the measurements for a body fetched in Python."""
        self.length = len(self.body)
        self.words = len(self.body.split())
        self.lines = self.body.count(b"\n")
        self.hash = fnv1a(self.body)
        if self.is_text:
            self.title = title_of(self.text)
        return self

    @classmethod
    def from_event(cls, e: dict[str, Any]) -> Response:
        return cls(
            url=e["url"],
            final=e.get("final") or e["url"],
            status=e.get("status", 0),
            headers=[(h[0], h[1]) for h in e.get("headers", ())],
            body=(e.get("body") or "").encode("utf-8", "replace"),
            ms=e.get("ms", 0.0),
            ip=e.get("ip") or "",
            version=e.get("ver") or "",
            location=e.get("loc") or "",
            truncated=bool(e.get("trunc")),
            error=e.get("err") or "",
            length=e.get("len", 0),
            words=e.get("words", 0),
            lines=e.get("lines", 0),
            hash=e.get("hash", ""),
            title=" ".join(html.unescape(e.get("title") or "").split()),
            id=e.get("id"),
        )


def strict_tls() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    found = ssl.get_default_verify_paths()
    if sys.platform != "win32" and not (found.cafile or found.capath):  # e.g. Python from python.org on macOS
        import certifi

        ctx.load_verify_locations(certifi.where())
    return ctx


def lenient_tls() -> ssl.SSLContext:
    """For targets: old protocols and bad certificates are findings, not errors."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # old on purpose
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    return ctx


def _error_code(e: Exception) -> str:
    text = str(e).lower()
    if isinstance(e, httpx.TimeoutException):
        return "timeout"
    if isinstance(e, httpx.ProxyError):
        return "proxy"
    if "ssl" in text or "tls" in text or "certificate" in text:
        return "tls"
    if isinstance(e, httpx.ConnectError):
        if any(s in text for s in ("name or service", "getaddrinfo", "nodename", "no address", "resolution")):
            return "dns"
        return "refused" if "refused" in text else "connect"
    if isinstance(e, (httpx.RemoteProtocolError, httpx.DecodingError)):
        return "protocol"
    return "reset"


class Http:
    def __init__(self, cfg: Config, scope: Scope | None = None, dns: Resolver | None = None, headers: dict[str, str] | None = None, plain: bool = False) -> None:
        self.cfg = cfg
        self.scope = scope
        self.dns = dns
        self.extra = {k.lower(): v for k, v in (headers or {}).items()}
        self.plain = plain  # a session may travel without encryption, too
        self.agent = self.extra.pop("user-agent", "") or cfg.get("scan.user_agent") or USER_AGENT
        self.concurrency = max(1, cfg.get("scan.concurrency"))
        self.timeout = float(cfg.get("scan.timeout")) or 12.0
        self.sent = 0
        self._gate = asyncio.Semaphore(self.concurrency)
        self._hosts: dict[str, asyncio.Semaphore] = defaultdict(lambda: asyncio.Semaphore(max(2, self.concurrency // 2)))
        self._rest: dict[str, float] = {}
        self._pace = Pace(cfg.get("scan.rps"))
        self.proxies = Proxies(str(cfg.get("network.proxy")))
        limits = httpx.Limits(max_connections=self.concurrency + 10, max_keepalive_connections=self.concurrency)
        self._target = httpx.AsyncClient(transport=ProxyTransport(self.proxies, verify=lenient_tls(), limits=limits), trust_env=False)
        self._api = httpx.AsyncClient(
            transport=ProxyTransport(self.proxies, verify=strict_tls(), limits=httpx.Limits(max_connections=100, max_keepalive_connections=60)),
            trust_env=False,
            headers={"user-agent": USER_AGENT},
        )

    async def close(self) -> None:
        await asyncio.gather(self._target.aclose(), self._api.aclose())

    # ---- targets -----------------------------------------------------------

    def own(self, url: str) -> dict[str, str]:
        """The user's own headers for this address. Everything in scope gets the harmless
        ones, such as X-Bug-Bounty; a session is for the host the user named."""
        parts = split(url)
        trusted = self.scope is None or ((parts.hostname or "") in self.scope.own and (parts.scheme == "https" or self.plain))
        return {k: v for k, v in self.extra.items() if trusted or not PRIVATE.search(k)}

    async def _pinned(self, url: str) -> tuple[str, dict[str, str], dict[str, str]]:
        """Connects to the address our own resolver found when the system
        resolver is known to lie. A proxy resolves names by itself."""
        parts = split(url)
        host = parts.hostname or ""
        if not self.dns or not self.dns.distrust_system or is_ip(host) or self.proxies.for_url(url):
            return url, {}, {}
        ips = await self.dns.addresses(host)
        if not ips:
            return url, {}, {}
        ip = f"[{ips[0]}]" if ":" in ips[0] else ips[0]
        netloc = f"{ip}:{parts.port}" if parts.port else ip
        return parts._replace(netloc=netloc).geturl(), {"host": parts.netloc.rsplit("@", 1)[-1]}, {"sni_hostname": host}

    async def _once(self, method: str, url: str, headers: dict[str, str], content: bytes | None, limit: int, timeout: float) -> Response:
        out = Response(url=url, final=url)
        host = split(url).netloc
        now = time.monotonic()
        if (until := self._rest.get(host, 0)) > now:
            await asyncio.sleep(min(until - now, 30))
        started = time.monotonic()
        try:
            real, pin_headers, extensions = await self._pinned(url)
            sent = {"user-agent": self.agent, "accept": "*/*", **self.own(url), **headers, **pin_headers}
            async with self._gate, self._hosts[host]:
                await self._pace.wait()
                started = time.monotonic()
                self.sent += 1
                async with self._target.stream(
                    method, real, headers=sent, content=content, timeout=httpx.Timeout(timeout, connect=min(timeout, 8)), extensions=extensions
                ) as r:
                    out.status, out.version = r.status_code, r.http_version
                    out.headers = [(k, v) for k, v in r.headers.multi_items()]
                    out.location = r.headers.get("location", "")
                    stream = r.extensions.get("network_stream")
                    if stream and not self.proxies.for_url(real) and (peer := stream.get_extra_info("server_addr")):
                        out.ip = str(peer[0])
                    parts, size = [], 0
                    if method != "HEAD":
                        with anyio.move_on_after(timeout * 2) as patience:  # what came until then still counts
                            async for chunk in r.aiter_bytes():
                                parts.append(chunk[: limit - size])
                                size += len(chunk)
                                if size >= limit:
                                    out.truncated = size > limit
                                    break
                        out.truncated |= patience.cancelled_caught
                    out.body = b"".join(parts)
        except TIMEOUTS:
            out.error = "" if out.status else "timeout"
            out.truncated = True
        except (httpx.HTTPError, httpx.InvalidURL, ssl.SSLError, OSError, UnicodeError) as e:
            out.error = _error_code(e)
        out.ms = round((time.monotonic() - started) * 1000, 1)
        if out.status in (429, 503) and (wait := digits(out.header("retry-after"))):
            self._rest[host] = time.monotonic() + min(wait, 30)
        return out

    def next_hop(self, r: Response) -> str:
        """Where this answer sends us, unless that is out of bounds; then the redirect is the result."""
        if r.status not in (301, 302, 303, 307, 308) or not r.location:
            return ""
        target = join(r.final, r.location).partition("#")[0]
        return target if target != r.final and (self.scope is None or self.scope.url(target)) else ""

    async def request(
        self,
        url: str,
        method: str = "GET",
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        follow: int = 5,
        limit: int = 2 << 20,
        timeout: float | None = None,
    ) -> Response:
        """One request inside the scope. Errors are values, not exceptions."""
        chain: list[tuple[str, int]] = []
        current = url
        while True:
            if self.scope and not self.scope.url(current):
                out = Response(url=url, final=current, error="scope")
                break
            out = await self._once(method, current, headers or {}, content, limit, timeout or self.timeout)
            target = self.next_hop(out) if len(chain) < follow else ""
            if not target:
                break
            chain.append((current, out.status))
            if out.status == 303 or (out.status in (301, 302) and method == "POST"):
                method, content = "GET", None
            current = target
        out.url, out.final, out.chain = url, current, chain
        return out.finish()

    async def get(self, url: str, **kw: Any) -> Response:
        return await self.request(url, "GET", **kw)

    # ---- third parties -----------------------------------------------------

    async def api(
        self,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        method: str = "GET",
        data: Any = None,
        content: bytes | None = None,
        timeout: float = 25.0,
        retries: int = 2,
        limit: int = 48 << 20,
    ) -> Response:
        out = Response(url=url, final=url, error="reset")
        elsewhere = not any(PRIVATE.search(h) for h in headers or ())  # a key does not follow redirects
        for attempt in range(retries + 1):
            if attempt:
                await asyncio.sleep(1.5 * attempt)
            out = Response(url=url, final=url)
            try:
                with anyio.fail_after(timeout * 3):
                    async with self._api.stream(method, url, params=params, headers=headers, json=data, content=content, timeout=timeout, follow_redirects=elsewhere) as r:
                        out.status, out.final = r.status_code, str(r.url)
                        out.headers = list(r.headers.multi_items())
                        parts, size = [], 0
                        async for chunk in r.aiter_bytes():
                            parts.append(chunk)
                            size += len(chunk)
                            if size > limit:
                                out.truncated = True
                                break
                        out.body = b"".join(parts)
            except TIMEOUTS:
                out.error = "timeout"
            except (httpx.HTTPError, httpx.InvalidURL, ssl.SSLError, OSError) as e:
                out.error = _error_code(e)
            if not out.error and out.status not in (429, 500, 502, 503, 504):
                break
        return out
