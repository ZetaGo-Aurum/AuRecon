# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""LAN: the machines, addresses and makers on your own local network. MAC: what one address says."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from typing import Any

from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact
from aurecon.core.net import vendor
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.modules.network import known_ports, port_list, scan_ports

HOME_PORTS = "22,23,53,80,139,443,445,515,554,631,1883,3000,3389,5000,5353,7547,8080,8443,8883,9100,32400,49152"


def interfaces(events: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    ifaces = [e for e in events if e["t"] == "iface" and not e.get("loopback") and e.get("ip")]
    gateways = [e for e in events if e["t"] == "gateway"]
    return ifaces, gateways


def networks(ifaces: list[dict[str, Any]]) -> list[ipaddress.IPv4Network]:
    """The IPv4 subnets worth sweeping. A very large one is cut to the /24 around this machine."""
    out = []
    for e in ifaces:
        ip = ipaddress.ip_address(e["ip"])
        if ip.version == 4 and not ip.is_loopback and e.get("up", True):
            prefix = int(e.get("prefix") or 24)
            out.append(ipaddress.IPv4Network(f"{ip}/{prefix if 22 <= prefix <= 30 else 24}", strict=False))
    return list(dict.fromkeys(out))


@module(
    "lan",
    T("Local network", "Jaringan lokal"),
    T("Your interfaces, the gateway, and the devices sharing your network", "Antarmuka Anda, gateway, dan perangkat yang berbagi jaringan Anda"),
    kinds=("lan",),
    contact=Contact.PASSIVE,
)
async def lan(ctx: Context) -> None:
    events = await ctx.engine.collect("iface")
    ifaces, gateways = interfaces(events)
    gateway_ips = {g["ip"] for g in gateways}
    for e in ifaces:
        ctx.add("host", e["name"], ctx.root, source="iface", ip=e["ip"], prefix=e.get("prefix"), mac=e.get("mac") or "", vendor=vendor(e.get("mac", "")), mtu=e.get("mtu") or None, up=e.get("up"))
    for ip in gateway_ips:
        ctx.add("ip", ip, ctx.root, source="route", role="gateway")
    nets = networks(ifaces)
    if not nets:
        ctx.note(tr("no local IPv4 network found", "tidak ada jaringan IPv4 lokal yang ditemukan"))
        return
    ctx.log("info", tr(f"local networks: {', '.join(map(str, nets))}", f"jaringan lokal: {', '.join(map(str, nets))}"))

    # Who is around: the neighbour (ARP/NDP) table the system already holds, plus,
    # with permission, a quick ping and a few common ports.
    live: dict[str, dict[str, Any]] = {}
    for e in await ctx.engine.collect("neigh"):
        if e["t"] == "neigh" and e.get("mac"):
            live.setdefault(e["ip"], {})["mac"] = e["mac"]

    if ctx.profile.contact >= Contact.ACTIVE:
        ips = [str(ip) for net in nets for ip in net.hosts()][:2048]
        for ip in ips:
            ctx.scope.allow_address(ip)
        total = len(ips)
        ctx.progress(0, total)

        async def ping() -> None:
            async for e in ctx.engine.run("ping", {}, ips):
                if e["t"] == "ping":
                    live.setdefault(e["ip"], {})["rtt"] = e.get("ms")

        async def knock() -> None:
            async for e in ctx.engine.run("scan", {"ports": "80,443,22,445,3389,8080,53", "timeout": 1200, "retries": 0}, ips):
                if e["t"] == "port":
                    live.setdefault(e["ip"], {})

        await asyncio.gather(ping(), knock())
        for e in await ctx.engine.collect("neigh"):  # the sweep has filled the table
            if e["t"] == "neigh" and e.get("mac"):
                live.setdefault(e["ip"], {})["mac"] = e["mac"]
        ctx.progress(total, total)

    async def label(ip: str) -> None:
        if ptr := await ctx.dns.ptr(ip):
            live[ip]["ptr"] = ptr

    await asyncio.gather(*(label(ip) for ip in list(live)))
    for ip, facts in sorted(live.items(), key=lambda kv: ipaddress.ip_address(kv[0])):
        mac = str(facts.get("mac") or "")
        ctx.add("ip", ip, ctx.root, source="lan", mac=mac, vendor=vendor(mac), ptr=facts.get("ptr"), rtt=facts.get("rtt"), role="gateway" if ip in gateway_ips else None)

    # From the standard level up, look at what the live hosts are running.
    if ctx.profile.contact >= Contact.ACTIVE and ctx.profile.level >= 2 and live:
        targets = [(ip, str(facts.get("ptr") or "")) for ip, facts in live.items()]
        chosen = port_list(ctx) if ctx.options.get("ports") else (HOME_PORTS if ctx.profile.level < 3 else ",".join(map(str, known_ports())))
        await scan_ports(ctx, targets, chosen, timeout=1200)
    ctx.note(tr(f"{len(ifaces)} interfaces, {len(live)} devices", f"{len(ifaces)} antarmuka, {len(live)} perangkat"))


def mac_facts(address: str) -> dict[str, Any]:
    """What the 48 bits of a hardware address say by themselves."""
    digits = re.sub(r"[^0-9a-fA-F]", "", address).lower()
    if len(digits) != 12:
        raise ValueError(tr("a MAC address has 12 hexadecimal digits", "alamat MAC terdiri dari 12 digit heksadesimal"))
    mac = ":".join(digits[i : i + 2] for i in range(0, 12, 2))
    first = int(digits[:2], 16)
    local = bool(first & 2)
    # The IPv6 link-local address many devices still build from the MAC (EUI-64).
    raw = bytes([first ^ 2]) + bytes.fromhex(digits[2:6]) + b"\xff\xfe" + bytes.fromhex(digits[6:])
    return {
        "mac": mac,
        "vendor": "" if local else vendor(mac),
        "assignment": tr("set by software; phones use random ones like this for privacy", "dibuat perangkat lunak; ponsel memakai alamat acak seperti ini demi privasi")
        if local
        else tr("burned in by the maker", "ditanam oleh pabrik"),
        "scope": "broadcast" if digits == "f" * 12 else "multicast" if first & 1 else "unicast",
        "prefix": mac[:8],
        "link_local": str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + raw)),
    }


@module(
    "mac",
    T("MAC address", "Alamat MAC"),
    T("Maker of a network card and whether the address is random", "Pembuat kartu jaringan dan apakah alamatnya acak"),
    kinds=("mac",),
    contact=Contact.PASSIVE,
)
async def mac(ctx: Context) -> None:
    facts = mac_facts(ctx.target)
    ctx.add("mac", ctx.target, **facts)
    ctx.note(facts["vendor"] or facts["assignment"])
