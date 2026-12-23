# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""WiFi: the networks in range, how they are protected, and what to improve.

AuRecon reads the announcements every access point broadcasts. It does not use
monitor mode, disconnect anybody, or record handshakes.
"""

from __future__ import annotations

import fnmatch
import re
from collections import defaultdict
from typing import Any

from aurecon.core import radio
from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact, Severity
from aurecon.core.net import vendor
from aurecon.core.registry import module
from aurecon.core.scan import Context

Network = dict[str, Any]

# Names that come out of the box. They give away the provider or the model.
FACTORY = re.compile(
    r"^(?:IndiHome|@?wifi\.id|HUAWEI[-_ ]|HG8245|ZTE[-_]|F6\d\d|GPON|FiberHome|Biznet|MyRepublic|MyRep\b|First ?Media|MNC ?Play|XL ?Home|Orbit[-_ ]|Smartfren|Andromax|"
    r"TP-?Link[-_]|Tenda[-_]|D-?Link|NETGEAR|Linksys|ASUS[-_]?|MERCUSYS[-_]|TOTOLINK|ARRIS|dlink|default$|MikroTik|Vodafone-|FRITZ!Box|SETUP-|NETIS|EDIMAX|Belkin|Ubee|SKY[A-Z0-9]{5}$|BTHub|Livebox-)",
    re.IGNORECASE,
)
STRENGTH = ("Open", "Open (OWE transition)", "WEP", "WPA-Personal", "WPA-Enterprise", "WPA/WPA2-Personal", "WPA/WPA2-Enterprise", "WPA2", "WPA2-Personal", "WPA2-Enterprise", "WPA2/WPA3-Personal", "OWE", "WPA3-Personal", "WPA3-Enterprise")


def verdicts(n: Network) -> list[str]:
    """Finding ids that follow from one network."""
    security, found = str(n.get("security") or "?"), []
    if security == "Open":
        found.append("wifi-open")
    elif security == "WEP":
        found.append("wifi-wep")
    elif security.startswith(("WPA-", "WPA/")) or "TKIP" in (n.get("ciphers") or ()):
        found.append("wifi-wpa1")
    wps = n.get("wps")
    if isinstance(wps, dict) and not wps.get("locked") and "Personal" in security:
        found.append("wifi-wps")
    if security.startswith("WPA2") and n.get("pmf") == "none":  # unknown stays unknown
        found.append("wifi-no-pmf")
    if FACTORY.search(str(n.get("ssid") or "")):
        found.append("wifi-default")
    return found


def twins(nets: list[Network]) -> list[tuple[str, str, str, list[str]]]:
    """(ssid, weakest, strongest, bssids) where one name is offered with and without real protection."""
    groups: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for n in nets:
        if n.get("ssid") and n.get("security") in STRENGTH:
            groups[n["ssid"]][n["security"]].append(str(n.get("bssid") or "?"))
    out = []
    for ssid, levels in groups.items():
        ranked = sorted(levels, key=STRENGTH.index)
        # WPA2 on one band and WPA3 on the other is how routers ship. Open or WEP next to WPA is not.
        if ranked[0] in ("Open", "WEP") and STRENGTH.index(ranked[-1]) > 2:
            out.append((ssid, ranked[0], ranked[-1], levels[ranked[0]] + levels[ranked[-1]]))
    return out


def crowding(nets: list[Network], channel: int) -> tuple[int, int]:
    """(other networks that overlap with a 2.4 GHz channel, the calmest of 1, 6 and 11)."""

    def load(c: int) -> float:
        # A channel is 20 MHz wide and the next one starts 5 MHz further. Loud neighbours count more.
        return sum(max(0.0, 1 - abs(n["channel"] - c) / 5) * max(0.05, (95 + (n.get("signal") or -80)) / 60) for n in nets if n.get("band") == "2.4")

    count = sum(1 for n in nets if n.get("band") == "2.4" and abs(n["channel"] - channel) < 5)
    return count, min((1, 6, 11), key=load)


def matching(nets: list[Network], pattern: str) -> list[Network]:
    """The networks this scan is about: named by the user, else the one in use, else all."""
    if pattern:
        return [n for n in nets if fnmatch.fnmatch(str(n.get("ssid") or "").lower(), pattern.lower()) or str(n.get("bssid")).lower() == pattern.lower()]
    used = {n["ssid"] for n in nets if n.get("connected") and n.get("ssid")}
    return [n for n in nets if n.get("ssid") in used] or nets


@module(
    "wifi",
    T("WiFi networks", "Jaringan WiFi"),
    T("Networks in range, their protection, and crowded channels", "Jaringan di sekitar, perlindungannya, dan kanal yang padat"),
    kinds=("wifi",),
    contact=Contact.PASSIVE,
)
async def wifi(ctx: Context) -> None:
    nets, hints = await radio.scan(ctx.engine, str(ctx.options.get("iface") or ""), str(ctx.options.get("mode") or "listen"))
    for hint in hints:
        ctx.log("warn", hint)
    chosen = matching(nets, str(ctx.options.get("ssid") or ""))
    mine = {id(n) for n in chosen}
    assets = {}
    for i, n in enumerate(sorted(nets, key=lambda n: -(n.get("signal") or -999))):
        facts = {k: v for k, v in n.items() if k not in ("t", "bssid", "vendor_ouis")}
        # Android and macOS may hide the hardware address; names alone are not unique.
        key = n.get("bssid") if str(n.get("bssid") or "") not in ("", "02:00:00:00:00:00") else f"{n.get('ssid') or '?'} #{i + 1}"
        assets[id(n)] = ctx.add("wifi", key, ctx.root, **facts, vendor=vendor(str(n.get("bssid") or "")), focus=True if id(n) in mine and len(chosen) < len(nets) else None)
    for n in nets:
        for name in verdicts(n):
            own = id(n) in mine
            if own or name in ("wifi-open", "wifi-wep"):
                ctx.find(name, assets[id(n)], f"{n.get('ssid') or tr('hidden', 'tersembunyi')} ({n.get('security')})", severity=None if own else Severity.INFO)
    for ssid, weak, strong, where in twins(chosen):
        first = next(n for n in chosen if n.get("ssid") == ssid)
        ctx.find("wifi-twin", assets[id(first)], ", ".join(where[:8]), ssid=ssid, a=weak, b=strong)
    for n in nets:
        if n.get("connected") and n.get("band") == "2.4":
            others = [x for x in nets if x is not n]
            count, better = crowding(others, n["channel"])
            if count >= 4 and better != n["channel"]:
                ctx.find("wifi-crowded", assets[id(n)], channel=n["channel"], count=count, better=better)
    strong = sum(1 for n in nets if "WPA2" in str(n.get("security")) or "WPA3" in str(n.get("security")))
    ctx.note(tr(f"{len(nets)} networks, {strong} with WPA2 or WPA3", f"{len(nets)} jaringan, {strong} memakai WPA2 atau WPA3"))
