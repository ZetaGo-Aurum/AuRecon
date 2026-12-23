# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
from __future__ import annotations

import json

import pytest

from aurecon.core import radio
from aurecon.modules import wireless as w

from .conftest import FakeEngine, scan

HOME, CAFE = "24:a4:3c:00:00:01", "24:a4:3c:00:00:02"


@pytest.mark.parametrize(
    ("text", "security"),
    [
        ("[RSN-SAE-CCMP][ESS][MFPR][MFPC]", "WPA3-Personal"),
        ("[WPA2-PSK-CCMP][RSN-PSK+SAE-CCMP][ESS][MFPC]", "WPA2/WPA3-Personal"),
        ("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]", "WPA2-Personal"),
        ("[WPA-PSK-TKIP+CCMP][WPA2-PSK-TKIP+CCMP][ESS][WPS]", "WPA/WPA2-Personal"),
        ("[WPA2-EAP/SHA1-CCMP][RSN-EAP/SHA1-CCMP][ESS]", "WPA2-Enterprise"),
        ("[RSN-EAP_SUITE_B_192-GCMP-256][ESS][MFPR][MFPC]", "WPA3-Enterprise"),
        ("[RSN-OWE-CCMP][ESS][MFPR][MFPC]", "OWE"),
        ("[RSN-OWE_TRANSITION-CCMP][ESS]", "Open (OWE transition)"),
        ("[WEP][ESS]", "WEP"),
        ("[ESS]", "Open"),
    ],
)
def test_android_capabilities(text: str, security: str) -> None:
    assert radio.capabilities(text)["security"] == security


def test_unknown_stays_unknown() -> None:
    assert "pmf" not in radio.capabilities("[WPA2-PSK-CCMP][ESS]")
    assert radio.capabilities("[WPA2-PSK-CCMP][ESS][MFPC]")["pmf"] == "optional"


def test_termux() -> None:
    nets, problem = radio.termux(
        json.dumps(
            [
                {"bssid": HOME.upper(), "frequency_mhz": 5180, "rssi": -50, "ssid": "Rumah", "channel_bandwidth_mhz": "80", "capabilities": "[WPA2-PSK-CCMP][ESS]"},
                {"bssid": CAFE, "frequency_mhz": 2412, "rssi": -70, "ssid": "", "channel_bandwidth_mhz": "???", "capabilities": "[ESS]"},
            ]
        ),
        json.dumps({"bssid": HOME}),
    )
    assert not problem and nets[0]["connected"] and (nets[0]["channel"], nets[0]["band"], nets[0]["width"]) == (36, "5", 80)
    assert nets[1]["hidden"] and "width" not in nets[1]
    assert radio.termux('{"API_ERROR": "Location needs to be enabled on the device"}')[1].startswith("Location")
    assert radio.termux("not json")[0] == []


def test_nmcli_escapes() -> None:
    lines = [
        r"yes:Kafe\: Emas:24\:A4\:3C\:00\:00\:01:5180 MHz:84:WPA2 WPA3:(none):pair_ccmp group_ccmp psk sae",
        r"no::24\:A4\:3C\:00\:00\:02:2412 MHz:40::(none):(none)",
        r"no:Lama:24\:A4\:3C\:00\:00\:03:2437 MHz:40:WPA1 WPA2:pair_tkip group_tkip psk:pair_ccmp group_tkip psk",
        r"no:Kuno:24\:A4\:3C\:00\:00\:04:2437 MHz:40:WEP:(none):(none)",
    ]
    nets = radio.nmcli("\n".join(lines))
    assert [n["security"] for n in nets] == ["WPA2/WPA3-Personal", "Open", "WPA/WPA2-Personal", "WEP"]
    assert nets[0]["ssid"] == "Kafe: Emas" and nets[0]["bssid"] == HOME and nets[0]["connected"] and nets[1]["hidden"]


def test_iw() -> None:
    nets = radio.iw(
        "BSS 24:a4:3c:00:00:01(on wlan0) -- associated\n\tfreq: 2412.0\n\tcapability: ESS Privacy (0x0411)\n\tsignal: -47.00 dBm\n\tSSID: Rumah \\x40 Emas\n"
        "\tRSN:\t * Version: 1\n\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: PSK SAE\n\t\t * Capabilities: MFP-capable (0x008c)\n"
        "\tWPS:\t * Version: 1.0\n\t\t * Wi-Fi Protected Setup State: 2 (Configured)\n"
        "BSS 24:a4:3c:00:00:02(on wlan0)\n\tfreq: 5180\n\tcapability: ESS (0x0001)\n\tsignal: -80.00 dBm\n\tSSID: \n"
    )
    first, second = nets
    assert (first["security"], first["pmf"], first["channel"], first["ssid"]) == ("WPA2/WPA3-Personal", "optional", 1, "Rumah @ Emas")
    assert first["connected"] and first["wps"]["configured"] and second["hidden"] and second["security"] == "Open"


def test_macos() -> None:
    known = {"_name": "Rumah", "spairport_network_channel": "149 (5GHz, 80MHz)", "spairport_network_phymode": "802.11ax", "spairport_security_mode": "spairport_security_mode_wpa2_personal", "spairport_signal_noise": "-50 dBm / -96 dBm"}
    other = {"_name": "<redacted>", "spairport_network_channel": "6", "spairport_security_mode": "spairport_security_mode_none"}
    iface = {"_name": "en0", "spairport_current_network_information": known, "spairport_airport_other_local_wireless_networks": [other]}
    nets, hidden = radio.macos(json.dumps({"SPAirPortDataType": [{"spairport_airport_interfaces": [iface]}]}))
    assert hidden and nets[0]["connected"] and (nets[0]["signal"], nets[0]["width"], nets[0]["generation"]) == (-50, 80, "Wi-Fi 6")
    assert nets[1]["hidden"] and nets[1]["band"] == "2.4" and radio.macos("no") == ([], False)


def test_netsh() -> None:
    nets = radio.netsh(
        "SSID 1 : Rumah\n    Network type : Infrastructure\n    Authentication : WPA2-Personal\n    Encryption : CCMP\n"
        "    BSSID 1 : 24:a4:3c:00:00:01\n         Signal : 90%\n         Radio type : 802.11ax\n         Band : 5 GHz\n         Channel : 36\n         Basic rates (Mbps) : 6 12\n"
        "SSID 2 : Kafe\n    Network type : Infrastructure\n    Authentication : Open\n    Encryption : None\n    BSSID 1 : 24:a4:3c:00:00:02\n         Signal : 10%\n         Radio type : 802.11n\n         Channel : 11\n"
    )
    assert [(n["ssid"], n["security"], n["channel"], n["signal"]) for n in nets] == [("Rumah", "WPA2-Personal", 36, -55), ("Kafe", "Open", 11, -95)]


def net(security: str, ssid: str = "x", **more: object) -> dict[str, object]:
    return {"t": "bss", "ssid": ssid, "security": security, "bssid": HOME, "channel": 6, "band": "2.4", "signal": -50, "freq": 2437, **more}


@pytest.mark.parametrize(
    ("network", "ids"),
    [
        (net("Open"), ["wifi-open"]),
        (net("WEP"), ["wifi-wep"]),
        (net("WPA/WPA2-Personal", pmf="none"), ["wifi-wpa1"]),
        (net("WPA2-Personal", pmf="none"), ["wifi-no-pmf"]),
        (net("WPA2-Personal"), []),
        (net("WPA2-Personal", ciphers=["TKIP"], pmf="optional"), ["wifi-wpa1"]),
        (net("WPA3-Personal", "TP-Link_2F00", wps={"locked": False}), ["wifi-wps", "wifi-default"]),
        (net("WPA3-Personal", wps={"locked": True}), []),
    ],
)
def test_verdicts(network: dict[str, object], ids: list[str]) -> None:
    assert w.verdicts(network) == ids


def test_module_on_a_busy_street() -> None:
    street = [net("WPA2-Personal", f"tetangga{i}", bssid=f"24:a4:3c:00:01:{i:02x}", channel=c) for i, c in enumerate((1, 1, 1, 1, 6, 11, 11))]
    mine = net("WPA2-Personal", "Rumah", connected=True, channel=1, pmf="none")
    fake = net("Open", "Rumah", bssid=CAFE, channel=6)
    r = scan("local", "wifi", engine=FakeEngine({"wifi": [mine, fake, *street]}))
    found = {f.id: f for f in r.findings.values()}
    assert set(found) == {"wifi-no-pmf", "wifi-twin", "wifi-crowded", "wifi-open"}
    assert found["wifi-crowded"].vars["channel"] == 1 and found["wifi-crowded"].vars["better"] in (6, 11)
    assert len(r.of("wifi")) == 9
