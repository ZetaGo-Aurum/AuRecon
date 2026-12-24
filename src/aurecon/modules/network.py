# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Addresses, networks and open ports."""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import json
import re
from typing import Any

from aurecon.core.aio import Crew, pool
from aurecon.core.i18n import T, number, tr
from aurecon.core.loose import digits, listed, mapping
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.paths import package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip
from aurecon.modules.domain import read_rdap

# Networks whose addresses stand for thousands of other customers.
EDGES = {
    13335: "Cloudflare", 209242: "Cloudflare", 54113: "Fastly", 20940: "Akamai", 16625: "Akamai", 21342: "Akamai", 32787: "Akamai Prolexic",
    19551: "Imperva", 30148: "Sucuri", 60068: "CDN77", 200325: "BunnyCDN", 15133: "Edgio", 22822: "Edgio", 33438: "StackPath", 12989: "StackPath",
    202053: "UpCloud CDN", 396982: "", 32934: "Meta", 36459: "GitHub", 53831: "Squarespace", 58182: "Wix", 2635: "Automattic", 14618: "", 209101: "Gcore CDN",
}  # fmt: skip
EDGES = {k: v for k, v in EDGES.items() if v}

DATABASES = {
    "mysql", "postgresql", "mssql", "oracle", "mongodb", "redis", "memcached", "elasticsearch", "cassandra", "couchdb", "influxdb", "etcd",
    "zookeeper", "rethinkdb", "couchbase", "neo4j", "clickhouse", "solr", "kafka", "db2",
}  # fmt: skip
REMOTE = {"rdp": "RDP", "vnc": "VNC", "telnet": "Telnet", "winrm": "WinRM", "x11": "X11", "adb": "Android Debug Bridge", "radmin": "Radmin", "rlogin": "rlogin"}


@functools.lru_cache(maxsize=1)
def known_ports() -> dict[int, str]:
    raw = json.loads((package_data() / "ports.json").read_text("utf-8"))["ports"]
    return {int(p): n for p, _, n in (x.partition(":") for x in raw.split())}


def port_list(ctx: Context) -> str:
    if own := ctx.options.get("port_list"):
        return str(own)
    n = ctx.limit("ports")
    return "1-65535" if n >= 65535 else ",".join(map(str, list(known_ports())[:n]))


async def cymru(ctx: Context, ip: str) -> dict[str, Any]:
    """Origin network of an address, over DNS, from Team Cymru."""
    address = ipaddress.ip_address(ip)
    if address.version == 4:
        name = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        name = ".".join(reversed(address.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    rows = (await ctx.dns.query(name, "TXT")).values
    if not rows:
        return {}
    # The most specific announcement wins.
    fields = max(([f.strip() for f in row.split("|")] for row in rows), key=lambda f: digits(f[1].rpartition("/")[2]) if len(f) > 1 else 0)
    if len(fields) < 4 or not (asn := digits(fields[0].split(" ")[0])):
        return {}
    name_rows = (await ctx.dns.query(f"AS{asn}.asn.cymru.com", "TXT")).values
    owner = name_rows[0].split("|")[-1].strip() if name_rows else ""
    return {"asn": asn, "prefix": fields[1], "country": fields[2], "registry": fields[3], "owner": owner}


@module(
    "intel",
    T("Address intelligence"),
    T("Network, owner, location, CDN, ports and CVEs known to Shodan InternetDB"),
    kinds=("web", "ip"),
    contact=Contact.PASSIVE,
)
async def intel(ctx: Context) -> None:
    most = {0: 100, 1: 60, 2: 300, 3: 2000}[ctx.profile.level]
    gate = asyncio.Semaphore(24)
    done = edges = 0

    async def one(i: int, asset: Asset) -> None:
        nonlocal done, edges
        async with gate:
            await look(i, asset)
        done += 1
        edges += bool(asset.data.get("cdn"))
        ctx.progress(done, len(ctx.result.of("ip")), asset.value)

    async def look(i: int, asset: Asset) -> None:
        ip = asset.value
        network, ptr = await asyncio.gather(cymru(ctx, ip), ctx.dns.ptr(ip))
        extra: dict[str, Any] = {"ptr": ptr}
        if network:
            asn, prefix = network["asn"], network["prefix"]
            extra |= {"asn": f"AS{asn}", "prefix": prefix, "owner": network["owner"], "country": network["country"], "cdn": EDGES.get(asn)}
            node = ctx.add("asn", f"AS{asn}", ctx.root, name=network["owner"])
            ctx.add("netblock", prefix, node, country=network["country"])
            ctx.link(asset, "belongs to", node)
        if i < most:
            seen = {k: listed(v) for k, v in mapping((await ctx.http.api(f"https://internetdb.shodan.io/{ip}", retries=1, timeout=12)).json()).items()}
            if "cdn" in seen.get("tags", ()):
                extra["cdn"] = extra.get("cdn") or "CDN"
            extra |= {"tags": seen.get("tags"), "cpes": seen.get("cpes"), "known_ports": seen.get("ports"), "names": seen.get("hostnames")}
            if (cves := seen.get("vulns")) and not extra.get("cdn"):
                extra["cves"] = sorted(map(str, cves), reverse=True)
                ctx.find("known-cves", asset, ", ".join(extra["cves"][:12]), confidence="tentative", count=len(cves))
            for port in [p for p in seen.get("ports", ()) if isinstance(p, int)] if not extra.get("cdn") else ():
                ctx.add("port", f"{ip}:{port}/tcp", asset, source="internetdb", port=port, service=known_ports().get(port, ""), confirmed=False)
        if i < 25:
            place = mapping((await ctx.http.api(f"https://ipwho.is/{ip}", retries=0, timeout=10)).json())
            if place.get("success"):
                extra |= {"city": place.get("city"), "region": place.get("region"), "country": place.get("country_code") or extra.get("country")}
                extra |= {"lat": place.get("latitude"), "lon": place.get("longitude"), "isp": mapping(place.get("connection")).get("isp")}
        if ctx.result.kind == "ip" or i == 0:
            raw = mapping((await ctx.http.api(f"https://rdap.org/ip/{ip}", headers={"accept": "application/rdap+json"}, retries=0, timeout=15)).json())
            if "handle" in raw:
                info = read_rdap(raw)
                extra |= {"network": raw.get("name"), "abuse": info.get("abuse"), "holder": info.get("owner")}
        ctx.add("ip", ip, **extra)

    async with Crew() as crew:
        async for asset in ctx.each("ip", "dns", "resolve", "alive"):
            if ipaddress.ip_address(asset.value).is_global:
                crew.start(one(len(crew), asset))
    ctx.note(tr("{count} addresses, {cdn} CDN", count=done, cdn=edges))


def scannable(ctx: Context) -> tuple[list[tuple[str, str]], int]:
    """Addresses that plausibly belong to the target: (ip, name), and how many were left out."""
    foreign = {ip for s in ctx.result.of("subdomain") if s.data.get("hosting") for ip in s.data.get("ips", ())}
    chosen, skipped = [], 0
    for asset in ctx.result.of("ip"):
        ip = ipaddress.ip_address(asset.value)
        shared = asset.data.get("cdn") or asset.value in foreign
        if ((shared and not ctx.options.get("scan_cdn")) or (not ip.is_global and not ctx.scope.inside)) and not ctx.scope.host(asset.value):
            skipped += 1
            continue
        ctx.scope.allow_address(asset.value)
        chosen.append((asset.value, str(asset.data.get("name") or "")))
    # IPv6 repeats what IPv4 shows on most hosts and may not be routed here.
    v4 = [c for c in chosen if ":" not in c[0]]
    return (v4 or chosen), skipped


def judge(ctx: Context, asset: Asset) -> None:
    """Findings that follow from an open port alone."""
    d = asset.data
    service, port, product = str(d.get("service", "")), int(d.get("port", 0)), str(d.get("product", ""))
    base = service.removesuffix("s") if service not in ("couchdb",) and d.get("tls") else service
    shown = " ".join(filter(None, (product or service, str(d.get("version", "")))))
    private = ctx.scope.inside
    noauth = (
        (base == "redis" and str(d.get("banner", "")).startswith("+PONG"))
        or (base == "memcached" and d.get("version"))
        or (product == "Elasticsearch" and d.get("status") == 200)
        or (product == "Docker API")
    )
    if noauth:
        ctx.find("port-noauth", asset, d.get("banner") or d.get("title") or "", service=product or service, port=port)
    elif base in DATABASES or product in ("Elasticsearch", "CouchDB", "MongoDB"):
        ctx.find("port-database", asset, shown, severity=Severity.LOW if private else None, service=product or service, port=port)
    if base in REMOTE:
        ctx.find("port-remote", asset, shown, severity=Severity.LOW if private else None, service=REMOTE[base], port=port)
    if service in ("ftp", "telnet"):
        ctx.find("port-plain", asset, d.get("banner", ""), service=service.upper() if service == "ftp" else "Telnet", port=port)
    if port in (139, 445) and not private:
        ctx.find("port-smb", asset, shown)


async def scan_ports(ctx: Context, targets: list[tuple[str, str]], ports: str, **options: Any) -> int:
    """Runs the engine over `targets` and records open ports."""
    found = 0
    targets = [t for t in targets if not ctx.scope.banned(t[0])]
    wanted = {"ports": ports, "banner": True, "agent": ctx.http.agent, "rate": ctx.options.get("rate"), "syn": ctx.options.get("syn") and ctx.engine.can_syn}
    wide = ports.count("-") > 0 and ctx.limit("ports") > 5000
    wanted |= {"timeout": 1500 if wide or ctx.scope.inside else 2500, "concurrency": 2500 if wide else 1000} | options
    async for e in ctx.engine.run("scan", wanted, (f"{ip} {name}".strip() for ip, name in targets)):
        if e["t"] == "port":
            found += 1
            service = e.get("service") or known_ports().get(e["port"], "")
            facts: dict[str, Any] = {k: e.get(k) for k in ("product", "version", "info", "banner", "title", "status", "tls", "tls_version")}
            parent = ctx.add("ip", e["ip"], None if ctx.root == f"ip:{e['ip']}" else ctx.root)
            asset = ctx.add("port", f"{e['ip']}:{e['port']}/tcp", parent, port=e["port"], service=service, guessed=not e.get("service") or None, confirmed=True, name=e.get("host"), **facts)
            asset.data["confirmed"] = True
            if e.get("product"):
                ctx.add("tech", e["product"], asset, category="service", version=e.get("version"), evidence=f"{e['ip']}:{e['port']}")
            judge(ctx, asset)
        elif e["t"] == "progress":
            ctx.progress(e["done"], e["total"], tr("{count} open", count=e['open']))
        elif e["t"] in ("notice", "error"):
            ctx.log("warn", str(e.get("msg", "")))
    ctx.note(tr("{count} open on {hosts} hosts", count=found, hosts=len(targets)))
    return found


@module(
    "ports",
    T("Open ports"),
    T("TCP scan with service detection; leaves shared CDN addresses alone"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    after=("resolve", "intel"),
    needs=("dns", "intel"),
)
async def ports(ctx: Context) -> None:
    targets, skipped = scannable(ctx)
    if skipped:
        text = tr("{count} shared or unreachable addresses left out", count=skipped)
        ctx.log("info", text)
    chosen = port_list(ctx)
    if targets and chosen:
        await scan_ports(ctx, targets, chosen)


@module(
    "udp",
    T("UDP services"),
    T("DNS, NTP, SNMP, NetBIOS, SSDP, mDNS, CoAP"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    level=3,
    after=("resolve", "intel"),
    needs=("dns", "intel"),
)
async def udp(ctx: Context) -> None:
    targets, _ = scannable(ctx)
    await scan_udp(ctx, targets)


async def scan_udp(ctx: Context, targets: list[tuple[str, str]]) -> None:
    found = 0
    async for e in ctx.engine.run("udp", {}, (ip for ip, _ in targets)):
        if e["t"] == "port":
            found += 1
            detail: dict[str, Any] = given if isinstance(given := e.get("detail"), dict) else {}
            service = e.get("service") or known_ports().get(e["port"], "")
            asset = ctx.add("port", f"{e['ip']}:{e['port']}/udp", f"ip:{e['ip']}", port=e["port"], service=service, confirmed=True, detail=detail, banner=e.get("banner"), info=e.get("info"))
            if not ctx.scope.inside:
                if e["port"] == 161:
                    ctx.find("snmp-public", asset, e.get("banner") or e.get("info") or "")
                elif e["port"] == 1900:
                    ctx.find("upnp-public", asset, detail.get("server", ""))
        elif e["t"] == "error":
            ctx.log("warn", str(e.get("msg", "")))
    ctx.note(tr("{count} answered", count=found))


@module(
    "route",
    T("Route"),
    T("The routers on the way to the target"),
    kinds=("ip",),
    contact=Contact.LIGHT,
    level=2,
)
async def route(ctx: Context) -> None:
    if ":" in ctx.target:
        return
    async for e in ctx.engine.run("trace", {"ip": ctx.target}):
        if e["t"] == "hop":
            name = await ctx.dns.ptr(e["ip"]) if e.get("ip") else ""
            text = f"{e['ip']} {name}".strip() if e.get("ip") else "*"
            ctx.add("record", f"hop {e['ttl']:>2} {text}", ctx.root, type="HOP", ttl=e["ttl"], ip=e.get("ip"), ms=e.get("ms"))
        elif e["t"] == "error":
            ctx.log("warn", str(e.get("msg", "")))


# ---- networks and autonomous systems -------------------------------------------


@module(
    "alive",
    T("Live hosts"),
    T("Ping sweep plus a few common ports"),
    kinds=("net",),
    contact=Contact.ACTIVE,
    level=1,
)
async def alive(ctx: Context) -> None:
    network = ipaddress.ip_network(ctx.target, strict=False)
    if network.num_addresses > 65536:
        raise ValueError(tr("network larger than /16"))
    ips = [ip for ip in map(str, network.hosts()) if not ctx.scope.banned(ip)]
    ctx.progress(0, len(ips))

    async def answers() -> None:
        if network.version == 4:
            async for e in ctx.engine.run("ping", {}, ips):
                if e["t"] == "ping":
                    ctx.add("ip", e["ip"], ctx.root, source="ping", rtt=e["ms"], ttl=e["ttl"])
                elif e["t"] == "error":
                    ctx.log("info", str(e.get("msg", "")))

    async def ports_too() -> None:
        async for e in ctx.engine.run("scan", {"ports": "80,443,22,445,3389,8080", "timeout": 1200, "retries": 0}, ips):
            if e["t"] == "port":
                ctx.add("ip", e["ip"], ctx.root, source="tcp")

    await asyncio.gather(answers(), ports_too())
    hosts = ctx.result.of("ip")

    async def name(asset: Asset) -> None:
        if ptr := await ctx.dns.ptr(asset.value):
            ctx.add("ip", asset.value, ptr=ptr)

    async for _ in pool(name, hosts, 40):
        pass
    ctx.progress(len(ips), len(ips), tr("{count} alive", count=len(hosts)))


@module(
    "sweep",
    T("Open ports"),
    T("TCP scan of every live host"),
    kinds=("net",),
    contact=Contact.ACTIVE,
    level=1,
    after=("alive",),
    needs=("alive",),
)
async def sweep(ctx: Context) -> None:
    hosts = [(a.value, str(a.data.get("ptr") or "")) for a in ctx.result.of("ip")]
    if hosts:
        await scan_ports(ctx, hosts, port_list(ctx) or ",".join(map(str, list(known_ports())[:100])))


@module(
    "asn",
    T("Autonomous system"),
    T("Owner, announced networks and neighbours from RIPEstat and PeeringDB"),
    kinds=("asn",),
    contact=Contact.PASSIVE,
)
async def asn(ctx: Context) -> None:
    asn = re.sub(r"\D", "", ctx.target)
    base = "https://stat.ripe.net/data"

    async def data(name: str) -> dict[str, Any]:
        r = await ctx.http.api(f"{base}/{name}/data.json?resource=AS{asn}&sourceapp=aurecon", retries=1, timeout=40)
        return mapping(mapping(r.json()).get("data"))

    overview, prefixes, peers, peering = await asyncio.gather(
        data("as-overview"), data("announced-prefixes"), data("asn-neighbours"), ctx.http.api(f"https://www.peeringdb.com/api/net?asn={asn}", retries=1)
    )
    row = mapping(next(iter(listed(mapping(peering.json()).get("data"))), {}))
    ctx.add(
        "asn", ctx.target, name=overview.get("holder"), announced=overview.get("announced"), website=row.get("website"),
        type=row.get("info_type"), traffic=row.get("info_traffic"), policy=row.get("policy_general"), exchanges=row.get("ix_count"), facilities=row.get("fac_count"),
    )  # fmt: skip
    blocks = [str(p.get("prefix") or "") for p in map(mapping, listed(prefixes.get("prefixes")))]
    total = sum(ipaddress.ip_network(p).num_addresses for p in blocks if p and ":" not in p)
    for prefix in filter(None, blocks[:3000]):
        ctx.add("netblock", prefix, ctx.root)
    for peer in sorted(map(mapping, listed(peers.get("neighbours"))), key=lambda p: -(p.get("power") or 0))[:60]:
        side = {"left": "upstream", "right": "downstream"}.get(str(peer.get("type")), "peer")
        ctx.add("record", f"AS{peer.get('asn')} {side}", ctx.root, type="PEER", power=peer.get("power"))
    ctx.note(tr("{count} networks, {total} IPv4 addresses", count=number(len(blocks)), total=number(total)))


@module(
    "netinfo",
    T("Network owner"),
    kinds=("net",),
    contact=Contact.PASSIVE,
)
async def netinfo(ctx: Context) -> None:
    first = str(ipaddress.ip_network(ctx.target, strict=False).network_address)
    if not is_ip(first) or not ipaddress.ip_address(first).is_global:
        return
    network, raw = await asyncio.gather(
        cymru(ctx, first), ctx.http.api(f"https://rdap.org/ip/{first}", headers={"accept": "application/rdap+json"}, retries=1, timeout=15)
    )
    info = mapping(raw.json())
    ctx.add("netblock", ctx.target, name=info.get("name"), country=network.get("country"), owner=network.get("owner"), asn=f"AS{network['asn']}" if network else None, **{k: v for k, v in read_rdap(info).items() if k in ("abuse", "created")})
