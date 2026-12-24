# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""DNS against a name server of our own that is as careless as some real ones."""

from __future__ import annotations

import asyncio
import base64
import socketserver
import struct
import threading
from collections.abc import Iterator
from typing import Any

import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone
import pytest

from aurecon.core import dns as resolver
from aurecon.core.config import Config
from aurecon.core.engine import Engine
from aurecon.core.models import ScanResult

from .conftest import scan

A = dns.rdatatype.A
# A key of 1024 zero bits is no key, but as long as a weak one.
RSA_1024 = base64.b64encode(bytes.fromhex("30819f300d06092a864886f70d010101050003818d0030818902818100") + b"\xc1" + bytes(127) + bytes.fromhex("0203010001")).decode()
SHOP = f"""
@ 3600 IN SOA ns1 admin 1 7200 900 1209600 300
@ NS ns1
@ NS ns.gone.example.
@ A 192.0.2.10
@ MX 10 mail
@ TXT "v=spf1 include:_spf ?all"
@ TXT "google-site-verification=invented"
_dmarc TXT "v=DMARC1; p=none"
old._domainkey TXT "v=DKIM1; k=rsa; p={RSA_1024}"
default._domainkey TXT "v=DKIM1; k=rsa; p={RSA_1024}"
ns1 A 127.0.0.1
mail A 192.0.2.25
www CNAME @
*.promo A 192.0.2.99
vault-7 A 192.0.2.66
"""
WILD = """
@ 3600 IN SOA ns1 admin 1 7200 900 1209600 300
@ NS ns1
@ A 192.0.2.99
ns1 A 127.0.0.1
* A 192.0.2.99
www A 192.0.2.10
"""


class NameServer:
    """Speaks UDP and TCP on one port, and gives the whole zone to anybody."""

    def __init__(self, zones: dict[str, str], lie: str = "") -> None:
        self.zones = [dns.zone.from_text(text, origin=f"{name}.", relativize=False, check_origin=False) for name, text in zones.items()]
        self.lie = lie
        outer = self

        class Udp(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                if reply := outer.answer(self.request[0]):
                    self.request[1].sendto(reply.to_wire(), self.client_address)

        class Tcp(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                size = self.rfile.read(2)
                if len(size) == 2 and (reply := outer.answer(self.rfile.read(struct.unpack("!H", size)[0]))):
                    wire = reply.to_wire(max_size=65535)
                    self.wfile.write(struct.pack("!H", len(wire)) + wire)

        self.udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), Udp)
        self.port = self.udp.server_address[1]
        self.tcp = socketserver.ThreadingTCPServer(("127.0.0.1", self.port), Tcp)
        for server in (self.udp, self.tcp):
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def close(self) -> None:
        for server in (self.udp, self.tcp):
            server.shutdown()
            server.server_close()

    def answer(self, wire: bytes) -> dns.message.Message | None:
        q = dns.message.from_wire(wire)
        reply = dns.message.make_response(q)
        name, kind = q.question[0].name, q.question[0].rdtype
        if self.lie == "silence":
            return None
        if self.lie == "everything exists":
            reply.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.1"))
            return reply
        zone = max((z for z in self.zones if z.origin and name.is_subdomain(z.origin)), key=lambda z: len(z.origin or ""), default=None)
        if zone is None:
            reply.set_rcode(dns.rcode.NXDOMAIN)
        elif kind == dns.rdatatype.AXFR:
            everything = [dns.rrset.from_rdata_list(n, s.ttl, s) for n, s in zone.iterate_rdatasets()]
            soa = next(s for s in everything if s.rdtype == dns.rdatatype.SOA)
            reply.answer = [soa, *(s for s in everything if s is not soa), soa]
        else:
            star = dns.name.Name((b"*", *name.labels[1:]))
            node = zone.get_node(name) or zone.get_node(star)
            while node and (alias := node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.CNAME)) and kind != dns.rdatatype.CNAME:
                reply.answer.append(dns.rrset.from_rdata_list(name, 300, alias))
                name = alias[0].target
                node = zone.get_node(name)
            if node is None:
                reply.set_rcode(dns.rcode.NXDOMAIN)
            elif found := node.get_rdataset(dns.rdataclass.IN, kind):
                reply.answer.append(dns.rrset.from_rdata_list(name, 300, found))
        return reply


@pytest.fixture(scope="module")
def server() -> Iterator[NameServer]:
    s = NameServer({"toko-emas.example": SHOP, "wild.example": WILD})
    yield s
    s.close()


@pytest.fixture
def cfg(server: NameServer) -> Config:
    cfg = Config.load()
    cfg.values["network.resolvers"] = [f"127.0.0.1#{server.port}"]
    cfg.values["network.doh"] = "never"
    return cfg


def ids(r: ScanResult) -> set[str]:
    return {f.id for f in r.findings.values()}


def test_records_and_mail(cfg: Config) -> None:
    r = scan("toko-emas.example", "web", "passive", only=["dns"], cfg=cfg)
    assert {"dns-lame", "dns-no-dnssec", "dns-no-caa", "mail-spf-open", "mail-dmarc-none", "mail-dkim-weak"} <= ids(r)
    assert not {"dns-single-ns", "dns-wildcard", "mail-no-spf", "mail-no-dmarc"} & ids(r)
    assert [a.value for a in r.of("ip")] == ["192.0.2.10"]
    assert {a.value for a in r.of("nameserver")} == {"ns1.toko-emas.example", "ns.gone.example"}
    assert next(iter(r.of("mailserver"))).data["priority"] == 10
    weak = next(f for f in r.findings.values() if f.id == "mail-dkim-weak")
    assert weak.vars["bits"] == 1024 and weak.vars["selector"] == "default", "'old' is no name a stranger would guess"


@pytest.mark.parametrize("native", [True, False])
def test_guessing_sees_through_wildcards(native: bool, cfg: Config, tmp_path: Any) -> None:
    if native and not Engine().native:
        pytest.skip("aurecon-engine is not built")
    names = tmp_path / "names.txt"
    names.write_text("# mine\nwww\nmail\nnothing\nspring.promo\n")

    def guess(domain: str) -> set[str]:
        fake = None if native else type("Off", (), {"native": False, "info": {}, "path": None, "supports": lambda *_: False})()
        r = scan(domain, "web", only=["brute"], cfg=cfg, options={"names_file": str(names)}, engine=fake)
        return {a.value for a in r.of("subdomain")}

    assert guess("toko-emas.example") == {"www.toko-emas.example", "mail.toko-emas.example"}
    assert guess("wild.example") == {"www.wild.example"}, "everything else is the wildcard"


def test_a_zone_that_is_open(server: NameServer, cfg: Config, monkeypatch: pytest.MonkeyPatch) -> None:
    real = dns.query.inbound_xfr
    monkeypatch.setattr(dns.query, "inbound_xfr", lambda ip, zone, **kw: real(ip, zone, port=server.port, **kw))
    r = scan("toko-emas.example", "web", only=["dns", "axfr"], cfg=cfg)
    leak = next(f for f in r.findings.values() if f.id == "dns-axfr")
    assert leak.vars["server"] == "ns1.toko-emas.example" and leak.vars["count"] == len(SHOP.strip().splitlines())
    assert "vault-7.toko-emas.example" in {a.value for a in r.of("subdomain")}, "no list has this name"
    assert not any("*" in a.value for a in r.of("subdomain"))


@pytest.mark.parametrize(("lie", "state"), [("silence", "silent"), ("everything exists", "rewritten"), ("no com", "filtered"), ("", "ok")])
def test_networks_that_bend_dns_are_noticed(lie: str, state: str, monkeypatch: pytest.MonkeyPatch) -> None:
    com = "@ 60 IN SOA a.gtld-servers.net. x. 1 1 1 1 1\n@ NS a.gtld-servers.net.\n"
    s = NameServer({} if lie == "no com" else {"com": com}, lie)
    monkeypatch.setattr(resolver, "_servers", lambda: [f"127.0.0.1#{s.port}"])
    monkeypatch.setattr(resolver, "UNROUTABLE", "127.0.0.1#9")

    async def check() -> str:
        r = resolver.Resolver(Config.load())
        await r.check()
        return r.state

    try:
        assert asyncio.run(check()) == state
    finally:
        s.close()
