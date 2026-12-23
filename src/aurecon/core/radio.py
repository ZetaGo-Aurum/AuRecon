# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""WiFi through the tools an operating system already has.

The native engine talks to the kernel on Linux and to wlanapi on Windows. This
module covers the rest: Termux:API on Android, system_profiler on macOS, and
nmcli, iw or netsh where the engine is missing. All of them give the same events
as the engine (see engine/src/ie.rs), with the same names for security.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from typing import Any

from aurecon.core import paths
from aurecon.core.engine import Engine, Event
from aurecon.core.fallback import output
from aurecon.core.i18n import tr
from aurecon.core.text import clean

SAE, PSK, EAP = {"SAE", "FT/SAE", "SAE-EXT", "FT/SAE-EXT"}, {"PSK", "FT/PSK", "PSK-SHA256"}, {"802.1X", "FT/802.1X", "802.1X-SHA256"}


def channel_of(mhz: int) -> tuple[int, str]:
    if mhz == 2484:
        return 14, "2.4"
    if 2401 <= mhz <= 2483:
        return (mhz - 2407) // 5, "2.4"
    if mhz == 5935:
        return 2, "6"
    if 5925 <= mhz <= 7125:
        return (mhz - 5950) // 5, "6"
    if 4900 <= mhz < 5925:
        return (mhz - (4000 if mhz < 5000 else 5000)) // 5, "5"
    return ((mhz - 56160) // 2160, "60") if 57000 <= mhz <= 71000 else (0, "?")


def label(rsn: set[str] | None, wpa: set[str] | None, privacy: bool = False, owe_transition: bool = False) -> str:
    """The same decision as `security_label` in the engine."""
    if rsn is not None:
        if "OWE" in rsn:
            return "OWE"
        if rsn & SAE:
            return "WPA2/WPA3-Personal" if rsn & PSK else "WPA3-Personal"
        if "802.1X-SuiteB" in rsn:
            return "WPA3-Enterprise"
        older = "WPA/WPA2" if wpa is not None else "WPA2"
        return f"{older}-Personal" if rsn & PSK else f"{older}-Enterprise" if rsn & EAP else "WPA2"
    if wpa is not None:
        return "WPA-Enterprise" if wpa & EAP else "WPA-Personal"
    return "WEP" if privacy else "Open (OWE transition)" if owe_transition else "Open"


def network(ssid: str, bssid: str = "", mhz: int = 0, signal: int | None = None, **facts: Any) -> Event:
    channel, band = channel_of(mhz)
    ssid = clean(ssid, 64)
    event = {"t": "bss", "ssid": ssid, "hidden": not ssid, "bssid": bssid.lower(), "freq": mhz, "channel": channel, "band": band, "signal": signal, "connected": False}
    return event | {k: v for k, v in facts.items() if v is not None}


def number(text: Any) -> int | None:
    found = re.search(r"-?\d+", str(text or ""))
    return int(found.group()) if found else None


# ---- Android ------------------------------------------------------------------

_ANDROID = {
    "PSK": "PSK", "PSK-SHA256": "PSK-SHA256", "FT/PSK": "FT/PSK", "SAE": "SAE", "FT/SAE": "FT/SAE", "SAE_EXT_KEY": "SAE-EXT", "FT/SAE_EXT_KEY": "FT/SAE-EXT",
    "EAP": "802.1X", "EAP/SHA1": "802.1X", "EAP/SHA256": "802.1X-SHA256", "EAP-SHA256": "802.1X-SHA256", "FT/EAP": "FT/802.1X", "EAP_SUITE_B_192": "802.1X-SuiteB",
    "OWE": "OWE", "OWE_TRANSITION": "OWE_TRANSITION",
}  # fmt: skip


def capabilities(text: str) -> dict[str, Any]:
    """`[WPA2-PSK-CCMP][RSN-PSK+SAE-CCMP][ESS][WPS][MFPC]` as engine facts."""
    rsn: set[str] | None = None
    wpa: set[str] | None = None
    ciphers: list[str] = []
    flags = re.findall(r"\[([^\]]*)\]", text)
    transition = False
    for flag in flags:
        protocol, _, rest = flag.partition("-")
        if protocol not in ("WPA", "WPA2", "WPA3", "RSN"):
            continue
        akm = set()
        for part in re.split(r"\+", rest):
            name = next((n for n in sorted(_ANDROID, key=len, reverse=True) if part == n or part.startswith(f"{n}-")), "")
            if name:
                akm.add(_ANDROID[name])
        for cipher in re.findall(r"TKIP|CCMP-256|CCMP|GCMP-256|GCMP", rest):
            shown = cipher + ("" if cipher == "TKIP" or cipher.endswith("256") else "-128")
            if shown not in ciphers:
                ciphers.append(shown)
        if "OWE_TRANSITION" in akm:
            transition = True
        elif protocol == "WPA":
            wpa = (wpa or set()) | akm
        else:
            rsn = (rsn or set()) | akm
    facts: dict[str, Any] = {"security": label(rsn, wpa, "WEP" in flags, transition), "akm": sorted((rsn or set()) | (wpa or set())), "ciphers": ciphers}
    if "WPS" in flags:
        facts["wps"] = {"configured": True, "locked": False}
    # Android 13 and later say whether management frames are protected; older ones stay silent.
    if "MFPR" in flags or "MFPC" in flags:
        facts["pmf"] = "required" if "MFPR" in flags else "optional"
    elif facts["security"] == "WPA3-Personal":
        facts["pmf"] = "required"
    return facts


def termux(scan: str, connection: str = "") -> tuple[list[Event], str]:
    try:
        data, now = json.loads(scan or "[]"), json.loads(connection or "{}")
    except ValueError:
        return [], "termux-api"
    if isinstance(data, dict):
        return [], str(data.get("API_ERROR") or data.get("error") or "")
    here = str(now.get("bssid") or "").lower() if isinstance(now, dict) else ""
    out = []
    for n in data:
        width = str(n.get("channel_bandwidth_mhz") or "")
        e = network(
            str(n.get("ssid") or ""), str(n.get("bssid") or ""), int(n.get("frequency_mhz") or 0), number(n.get("rssi")),
            width=160 if width == "80+80" else number(width), **capabilities(str(n.get("capabilities") or "")),
        )  # fmt: skip
        e["connected"] = bool(here) and e["bssid"] == here and here != "02:00:00:00:00:00"
        out.append(e)
    return out, ""


# ---- Linux ----------------------------------------------------------------------


def nmcli(text: str) -> list[Event]:
    """`nmcli -t -f ACTIVE,SSID,BSSID,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS`; colons in values are escaped."""
    akms = {"psk": "PSK", "802.1X": "802.1X", "sae": "SAE", "owe": "OWE", "wpa-eap-suite-b-192": "802.1X-SuiteB"}
    out = []
    for line in text.splitlines():
        cells = [re.sub(r"\\(.)", r"\1", c) for c in re.split(r"(?<!\\):", line)]
        if len(cells) != 8:
            continue
        active, ssid, bssid, freq, quality, security, wpa, rsn = cells
        sets = []
        for flags in (rsn, wpa):
            words = flags.split()
            sets.append({akms[w] for w in words if w in akms} if words and flags != "(none)" else None)
        q = number(quality)
        out.append(
            network(
                "" if ssid == "--" else ssid, bssid, number(freq) or 0,
                None if q is None else round(-40 - (100 - q) * 0.6),  # the inverse of NetworkManager's own scale
                security=label(sets[0], sets[1], "WEP" in security, "OWE-TM" in security), akm=sorted((sets[0] or set()) | (sets[1] or set())), connected=active == "yes",
            )
        )  # fmt: skip
    return out


def iw(text: str) -> list[Event]:
    """`iw dev wlan0 scan`, which needs root."""
    names = {"PSK": "PSK", "SAE": "SAE", "OWE": "OWE", "IEEE 802.1X": "802.1X", "FT/PSK": "FT/PSK", "FT/SAE": "FT/SAE", "FT/IEEE 802.1X": "FT/802.1X", "PSK/SHA-256": "PSK-SHA256", "IEEE 802.1X/SHA-256": "802.1X-SHA256"}
    out = []
    for block in re.split(r"(?m)^BSS (?=[0-9a-f]{2}:)", text)[1:]:

        def element(title: str, block: str = block) -> str | None:
            found = re.search(rf"(?m)^\t{title}:(.*(?:\n\t\t.*)*)", block)
            return found.group(1) if found else None

        def suites(body: str | None) -> set[str] | None:
            if body is None:
                return None
            found = re.search(r"Authentication suites: (.*)", body)
            return {names[n] for n in sorted(names, key=len, reverse=True) if found and re.search(rf"(?:^| ){re.escape(n)}(?: |$)", found.group(1))}

        rsn, wpa, wps = element("RSN"), element("WPA"), element("WPS")
        found = re.search(r"(?m)^\tSSID: ?(.*)$", block)
        frequency, signal = re.search(r"(?m)^\tfreq: (\d+)", block), re.search(r"(?m)^\tsignal: (-?\d+)", block)
        out.append(
            network(
                re.sub(r"\\x([0-9a-f]{2})", lambda m: bytes([int(m[1], 16)]).decode("latin-1"), found.group(1)) if found else "", block[:17], int(frequency.group(1)) if frequency else 0,
                int(signal.group(1)) if signal else None, security=label(suites(rsn), suites(wpa), "Privacy" in block), akm=sorted((suites(rsn) or set()) | (suites(wpa) or set())),
                pmf="required" if "MFP-required" in block else "optional" if "MFP-capable" in block else "none", connected="-- associated" in block.split("\n", 1)[0],
                wps={"configured": "Configured" in wps, "locked": "AP setup locked: 0x01" in wps} if wps else None,
            )
        )  # fmt: skip
    return out


# ---- macOS ------------------------------------------------------------------------

_MACOS = {
    "none": "Open", "wep": "WEP", "wpa_personal": "WPA-Personal", "wpa_personal_mixed": "WPA/WPA2-Personal", "wpa2_personal": "WPA2-Personal",
    "wpa2_personal_mixed": "WPA/WPA2-Personal", "wpa3_personal": "WPA3-Personal", "wpa3_transition": "WPA2/WPA3-Personal", "wpa_enterprise": "WPA-Enterprise",
    "wpa_enterprise_mixed": "WPA/WPA2-Enterprise", "wpa2_enterprise": "WPA2-Enterprise", "wpa2_enterprise_mixed": "WPA/WPA2-Enterprise", "wpa3_enterprise": "WPA3-Enterprise",
    "owe": "OWE", "owe_transition": "Open (OWE transition)",
}  # fmt: skip
GENERATIONS = {"802.11be": "Wi-Fi 7", "802.11ax": "Wi-Fi 6", "802.11ac": "Wi-Fi 5", "802.11n": "Wi-Fi 4"}


def macos(text: str) -> tuple[list[Event], bool]:
    """(networks, names hidden): macOS hides names from programs without location access."""
    try:
        sections = json.loads(text).get("SPAirPortDataType", [])
    except (ValueError, AttributeError):
        return [], False
    out, redacted = [], False
    for section in sections:
        for iface in section.get("spairport_airport_interfaces", []):
            groups = [(iface.get("spairport_current_network_information"), True), *((n, False) for n in iface.get("spairport_airport_other_local_wireless_networks") or [])]
            for n, connected in groups:
                if not isinstance(n, dict) or not n.get("_name"):
                    continue
                name = str(n["_name"])
                redacted |= name == "<redacted>"
                place = re.match(r"(\d+)(?: \((\d)GHz(?:, (\d+)MHz)?\))?", str(n.get("spairport_network_channel") or ""))
                mode = str(n.get("spairport_security_mode") or "").removeprefix("spairport_security_mode_")
                e = network("" if name == "<redacted>" else name, signal=number(n.get("spairport_signal_noise")), security=_MACOS.get(mode, "?"), iface=iface.get("_name"))
                if place:
                    e |= {"channel": int(place[1]), "band": {"2": "2.4", "5": "5", "6": "6"}.get(place[2] or "", "2.4" if int(place[1]) <= 14 else "5"), "width": int(place[3] or 20)}
                phy = str(n.get("spairport_network_phymode") or "")
                e["generation"] = next((v for k, v in GENERATIONS.items() if k in phy), "")
                e["connected"] = connected
                out.append(e)
    return out, redacted


# ---- Windows ------------------------------------------------------------------------


def netsh(text: str) -> list[Event]:
    """`netsh wlan show networks mode=bssid`. Labels are translated, so values decide."""
    out: list[Event] = []
    ssid, facts, after_radio = "", {}, False
    for line in text.splitlines():
        key, colon, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if not colon:
            continue
        if re.fullmatch(r"SSID \d+", key):
            ssid, facts = value, {}
        elif re.fullmatch(r"BSSID \d+", key):
            out.append(network(ssid, value, **facts))
        elif not out or out[-1]["ssid"] != ssid or not facts:
            if m := re.match(r"(WPA3|WPA2|WPA|WEP|OWE)?.*?(SAE|Personal|Enterprise)?", value):
                kind = {"SAE": "Personal"}.get(m[2] or "", m[2])
                if m[1] in ("WPA", "WPA2", "WPA3"):
                    facts = {"security": f"{m[1]}-{'Enterprise' if 'nterprise' in value else kind or 'Personal'}"}
                elif m[1]:
                    facts = {"security": m[1]}
                elif re.match(r"(?i)open|terbuka|offen|ouvert|abiert", value):
                    facts = {"security": "Open"}
        elif value.endswith("%"):
            out[-1]["signal"] = (number(value) or 0) // 2 - 100
        elif value.startswith("802.11"):
            out[-1]["generation"], after_radio = GENERATIONS.get(value, ""), True
        elif after_radio and value.isdigit():
            out[-1] |= {"channel": int(value), "band": "2.4" if int(value) <= 14 else "5"}
            after_radio = False
    return out


# ---- choosing ------------------------------------------------------------------------


async def scan(engine: Engine, iface: str = "", mode: str = "listen", timeout: int = 12000) -> tuple[list[Event], list[str]]:
    """(networks, what went wrong or could be better). Never raises."""
    hints: list[str] = []
    if paths.is_termux():
        if not shutil.which("termux-wifi-scaninfo"):
            return [], [tr("install the Termux:API app and run: pkg install termux-api", "pasang aplikasi Termux:API lalu jalankan: pkg install termux-api")]
        found, problem = termux(await output("termux-wifi-scaninfo", timeout=20), await output("termux-wifi-connectioninfo", timeout=10))
        if "ocation" in problem:
            hints.append(tr("turn on location and allow it for Termux:API", "nyalakan lokasi dan izinkan untuk Termux:API"))
        elif problem:
            hints.append(tr(f"Termux:API: {problem}", f"Termux:API: {problem}"))
        return found, hints

    networks: list[Event] = []
    if engine.native and engine.supports("wifi"):
        async for e in engine.run("wifi", {"iface": iface, "mode": mode, "timeout": timeout}):
            if e["t"] == "bss":
                networks.append(e)
            elif e["t"] == "end" and e.get("cached") and mode != "cached":
                hints.append(tr("showing the last scan of the system; run as administrator (sudo) for a fresh one", "menampilkan hasil scan terakhir sistem; jalankan sebagai administrator (sudo) untuk scan baru"))
            elif e["t"] == "error" and e.get("code") == "no_device":
                hints.append(tr("no WiFi adapter found", "tidak ada adaptor WiFi"))
            elif e["t"] == "error" and e.get("code") != "unsupported":
                hints.append(str(e.get("msg", "")))
    if networks:
        return networks, hints
    if sys.platform == "darwin":
        networks, redacted = macos(await output("system_profiler", "SPAirPortDataType", "-json", timeout=40))
        hints = [tr("macOS hides network names until your terminal has location access (System Settings, Privacy)", "macOS menyembunyikan nama jaringan sampai terminal Anda punya akses lokasi (System Settings, Privacy)")] if redacted else []
    elif sys.platform == "win32":
        networks = netsh(await output("netsh", "wlan", "show", "networks", "mode=bssid", timeout=20))
    elif shutil.which("nmcli"):
        networks = nmcli(await output("nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS", "dev", "wifi", "list", timeout=25))
    elif shutil.which("iw") and paths.is_root():
        name = iface or (re.search(r"Interface (\S+)", await output("iw", "dev")) or ["", ""])[1]
        networks = iw(await output("iw", "dev", name, "scan", timeout=25)) if name else []
    return networks, [] if networks and sys.platform != "darwin" else hints
