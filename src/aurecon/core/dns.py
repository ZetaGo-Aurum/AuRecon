# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""DNS with a lie detector.

Many providers intercept port 53 and filter or rewrite the answers, which
silently ruins a scan. The resolver tests the line first and switches to DNS
over HTTPS when the answers cannot be trusted.
"""

from __future__ import annotations

import asyncio
import os
import secrets
from collections import Counter
from collections.abc import AsyncIterator, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import dns.asyncquery
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename

from aurecon.core.aio import pool
from aurecon.core.targets import is_ip

if TYPE_CHECKING:
    from aurecon.core.config import Config
    from aurecon.core.engine import Engine
    from aurecon.core.http import Http

PUBLIC = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
DOH_BY_ADDRESS = ("https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://9.9.9.9/dns-query")
UNROUTABLE = "192.0.2.53"  # TEST-NET-1: only an interceptor can answer from here


@dataclass(slots=True)
class Answer:
    name: str
    type: str
    rcode: str = ""  # NOERROR, NXDOMAIN, SERVFAIL ... or empty when nobody answered
    records: list[tuple[str, int, str]] = field(default_factory=list)  # type, ttl, data
    authentic: bool = False

    def of(self, rdtype: str) -> list[str]:
        return [data for kind, _, data in self.records if kind == rdtype]

    @property
    def values(self) -> list[str]:
        return self.of(self.type)

    @property
    def exists(self) -> bool:
        return self.rcode == "NOERROR"


def _servers() -> list[str]:
    prefix = os.environ.get("PREFIX", "")
    files = [f"{prefix}/etc/resolv.conf"] if "com.termux" in prefix else []
    for name in (*files, "/etc/resolv.conf"):
        if os.name != "nt" and not Path(name).exists():
            continue
        try:
            found = [str(s) for s in dns.resolver.Resolver(filename=name).nameservers if is_ip(str(s))]
        except (dns.exception.DNSException, OSError):
            continue
        if found:
            return found
    return list(PUBLIC)


def _text(rdata: object, kind: str) -> str:
    if kind == "TXT":
        return b"".join(rdata.strings).decode("utf-8", "replace")  # type: ignore[attr-defined]
    text = rdata.to_text()  # type: ignore[attr-defined]
    return text.rstrip(".").lower() if kind in ("CNAME", "NS", "PTR") else text


class Resolver:
    def __init__(self, cfg: Config, http: Http | None = None) -> None:
        self.http = http
        self.policy = str(cfg.get("network.doh"))
        self.doh_urls = [str(cfg.get("network.doh_url")), *DOH_BY_ADDRESS]
        self.servers = list(cfg.get("network.resolvers")) or _servers()
        self.custom = bool(cfg.get("network.resolvers"))
        self.doh = self.policy == "always"
        self.state = ""  # "", ok, silent, filtered, rewritten, intercepted
        self.asked = 0
        self._cache: dict[tuple[str, str], asyncio.Future[Answer]] = {}
        self._checking: asyncio.Future[None] | None = None
        self._turn = 0
        self._failed: Counter[str] = Counter()
        self._lane = asyncio.Semaphore(48)

    @property
    def distrust_system(self) -> bool:
        return self.doh and self.policy != "always"

    # ---- transport ---------------------------------------------------------

    async def _udp(self, q: dns.message.Message, server: str, timeout: float) -> dns.message.Message | None:
        host, _, port = server.partition("#")
        try:
            reply, _tcp = await dns.asyncquery.udp_with_fallback(q, host, timeout=timeout, port=int(port or 53), ignore_unexpected=True)
            return reply
        except (dns.exception.DNSException, OSError, EOFError, ValueError):
            return None

    async def _https(self, q: dns.message.Message) -> dns.message.Message | None:
        """Prefers the server with the fewest recent failures, so one that is
        blocked here is soon left alone and one that hiccuped is tried again."""
        if not self.http:
            return None
        wire = q.to_wire()
        headers = {"content-type": "application/dns-message", "accept": "application/dns-message"}
        async with self._lane:
            for attempt in range(4):
                url = min(self.doh_urls, key=lambda u: self._failed[u])
                r = await self.http.api(url, method="POST", content=wire, headers=headers, timeout=6, retries=0, limit=1 << 17)
                if r.status == 200 and not r.error:
                    try:
                        reply = dns.message.from_wire(r.body, ignore_trailing=True)
                        self._failed[url] = 0
                        return reply
                    except dns.exception.DNSException:
                        pass
                self._failed[url] += 1
                await asyncio.sleep(0.15 * attempt)
        return None

    async def message(self, q: dns.message.Message) -> dns.message.Message | None:
        await self.check()
        self.asked += 1
        if self.doh:
            return await self._https(q)
        for attempt in range(3):
            self._turn += 1
            reply = await self._udp(q, self.servers[self._turn % len(self.servers)], 2.0 + attempt)
            if reply is not None and reply.rcode() not in (dns.rcode.SERVFAIL, dns.rcode.REFUSED):
                return reply
        return await self._https(q) if self.policy != "never" else None

    async def close(self) -> None:
        """Ends questions nobody waits for any more."""
        waiting = [t for t in (*self._cache.values(), self._checking) if t and not t.done()]
        for task in waiting:
            task.cancel()
        await asyncio.gather(*waiting, return_exceptions=True)

    # ---- the lie detector --------------------------------------------------

    async def check(self) -> None:
        if self.state:
            return
        if self._checking is None:
            self._checking = asyncio.ensure_future(self._check())
        await asyncio.shield(self._checking)

    async def _check(self) -> None:
        if self.policy != "auto" or self.custom:
            self.state = "ok"
            return
        fake = f"aurecon-{secrets.token_hex(6)}.example.com"
        make = dns.message.make_query
        delegation, nothing, ghost = await asyncio.gather(
            self._udp(make("com.", "NS"), self.servers[0], 3.0),
            self._udp(make(fake, "A"), self.servers[0], 3.0),
            self._udp(make("example.com", "A"), UNROUTABLE, 1.0),
        )
        if delegation is None and nothing is None:
            state = "silent"
        elif nothing is not None and nothing.answer:
            state = "rewritten"
        elif delegation is None or not delegation.answer:
            state = "filtered"
        elif ghost is not None:
            state = "intercepted"
        else:
            state = "ok"
        if state != "ok":
            proof = await self._https(make("com.", "NS"))
            self.doh = bool(proof and proof.answer)
        self.state = state

    # ---- questions ---------------------------------------------------------

    async def query(self, name: str, rdtype: str = "A") -> Answer:
        key = (name.lower().rstrip("."), rdtype)
        task = self._cache.get(key)
        if task is None:
            task = asyncio.ensure_future(self._query(*key))
            self._cache[key] = task
        return await asyncio.shield(task)

    async def _query(self, name: str, rdtype: str) -> Answer:
        out = Answer(name, rdtype)
        try:
            q = dns.message.make_query(name or ".", rdtype, use_edns=0, payload=1232, flags=dns.flags.RD | dns.flags.AD)
        except (dns.exception.DNSException, UnicodeError):
            return out
        reply = await self.message(q)
        if reply is None:
            return out
        out.rcode = dns.rcode.to_text(reply.rcode())
        out.authentic = bool(reply.flags & dns.flags.AD)
        for rrset in reply.answer:
            kind = dns.rdatatype.to_text(rrset.rdtype)
            out.records.extend((kind, rrset.ttl, _text(rd, kind)) for rd in rrset)
        return out

    async def addresses(self, name: str) -> list[str]:
        """IPv4 first, then IPv6."""
        if is_ip(name):
            return [name]
        v4, v6 = await asyncio.gather(self.query(name, "A"), self.query(name, "AAAA"))
        return v4.values + v6.values

    async def ptr(self, ip: str) -> str:
        answer = await self.query(dns.reversename.from_address(ip).to_text(), "PTR")
        return next(iter(answer.values), "")

    async def wildcard(self, parent: str) -> set[str]:
        """Addresses a random name under `parent` resolves to; empty = no wildcard."""
        answers = await asyncio.gather(*(self.query(f"{secrets.token_hex(8)}.{parent}", "A") for _ in range(3)))
        return {ip for a in answers for ip in a.values}

    async def bulk(self, names: Iterable[str], engine: Engine | None = None, *, wildcard: bool = True, qps: int = 800) -> AsyncIterator[Answer]:
        """Resolves many names to A records. Only names that exist come back."""
        await self.check()
        if engine and engine.native and not self.doh:
            options = {"qps": qps, "wildcard": wildcard, "resolvers": ",".join(s.replace("#", ":") for s in self.servers)}
            async for e in engine.run("dns", options, names):
                if e["t"] == "dns" and e.get("records"):
                    yield self._remember(Answer(e["name"], "A", e.get("rcode", ""), [(r["type"], r["ttl"], r["data"]) for r in e["records"]]))
            return
        traps: dict[str, asyncio.Future[set[str]]] = {}

        async def one(name: str) -> Answer | None:
            answer = await self._query(name, "A")
            if not answer.records:
                return None
            parent = name.partition(".")[2]
            if wildcard and "." in parent:
                if parent not in traps:
                    traps[parent] = asyncio.ensure_future(self.wildcard(parent))
                trap = await traps[parent]
                if trap and trap.issuperset(answer.values):
                    return None
            return answer

        try:
            async for found in pool(one, names, 48 if self.doh else 150):
                if found:
                    yield self._remember(found)
        finally:
            for trap in traps.values():
                trap.cancel()

    def _remember(self, answer: Answer) -> Answer:
        done: asyncio.Future[Answer] = asyncio.get_running_loop().create_future()
        done.set_result(answer)
        self._cache.setdefault((answer.name, answer.type), done)
        return answer
