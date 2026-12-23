# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
from __future__ import annotations

from typing import Any

import pytest

from aurecon.core.fallback import hops
from aurecon.modules.local import mac_facts, networks

from .conftest import FakeEngine, scan

NETWORK: dict[str, list[dict[str, Any]]] = {
    "iface": [
        {"t": "iface", "name": "lo", "ip": "127.0.0.1", "prefix": 8, "loopback": True, "up": True},
        {"t": "iface", "name": "wlan0", "ip": "192.168.7.20", "prefix": 24, "mac": "24:a4:3c:00:00:09", "loopback": False, "up": True},
        {"t": "gateway", "ip": "192.168.7.1", "iface": "wlan0"},
    ],
    "neigh": [{"t": "neigh", "ip": "192.168.7.1", "mac": "24:a4:3c:00:00:01", "iface": "wlan0"}],
    "ping": [{"t": "ping", "ip": "192.168.7.1", "ms": 1.0, "ttl": 64}, {"t": "ping", "ip": "192.168.7.33", "ms": 3.0, "ttl": 64}],
    "scan": [{"t": "port", "ip": "192.168.7.33", "port": 80, "proto": "tcp", "state": "open", "tls": False}],
}


def test_passive_only_reads_what_the_system_knows() -> None:
    engine = FakeEngine(NETWORK)
    r = scan("local", "lan", "passive", engine=engine)
    assert {c[0] for c in engine.calls} == {"iface", "neigh"}
    assert [a.value for a in r.of("ip")] == ["192.168.7.1"]
    assert r.of("ip")[0].data["role"] == "gateway" and r.of("ip")[0].data["vendor"] == "Ubiquiti"


def test_sweep_stays_on_the_local_subnet() -> None:
    engine = FakeEngine(NETWORK)
    r = scan("local", "lan", engine=engine)
    pinged = next(lines for command, _, lines in engine.calls if command == "ping")
    assert len(pinged) == 254 and all(ip.startswith("192.168.7.") for ip in pinged)
    assert {a.value for a in r.of("ip")} == {"192.168.7.1", "192.168.7.33"}


def test_wide_networks_are_cut_down() -> None:
    assert [str(n) for n in networks([{"ip": "10.1.2.3", "prefix": 8}])] == ["10.1.2.0/24"]
    assert [str(n) for n in networks([{"ip": "10.1.2.3", "prefix": 23}])] == ["10.1.2.0/23"]
    assert networks([{"ip": "fe80::1", "prefix": 64}]) == []


@pytest.mark.parametrize("text", ["24:a4:3c:00:00:01", "24-A4-3C-00-00-01", "24a4.3c00.0001"])
def test_mac(text: str) -> None:
    facts = mac_facts(text)
    assert (facts["mac"], facts["vendor"], facts["link_local"]) == ("24:a4:3c:00:00:01", "Ubiquiti", "fe80::26a4:3cff:fe00:1")


def test_random_mac_has_no_vendor() -> None:
    assert mac_facts("da:a1:19:00:00:01")["vendor"] == "" and "random" in mac_facts("da:a1:19:00:00:01")["assignment"]
    with pytest.raises(ValueError, match="12"):
        mac_facts("24:a4:3c")


@pytest.mark.parametrize(
    "text",
    [
        "traceroute to 1.1.1.1 (1.1.1.1), 30 hops max\n 1  192.168.1.1  0.5 ms\n 2  *\n 3  1.1.1.1  9.0 ms\n",
        "Tracing route to 1.1.1.1 over a maximum of 30 hops\n\n  1    0.5 ms   1 ms   1 ms  192.168.1.1\n  2     *        *        *     Request timed out.\n  3     9 ms     8 ms     9 ms  1.1.1.1\n",
        " 1?: [LOCALHOST]   pmtu 1500\n 1:  192.168.1.1   0.5ms\n 2:  no reply\n 3:  1.1.1.1   9.0ms reached\n     Resume: pmtu 1500\n",
    ],
)
def test_traceroute_output(text: str) -> None:
    assert [(h["ttl"], h["ip"], h["ms"], h["reached"]) for h in hops(text, "1.1.1.1")] == [(1, "192.168.1.1", 0.5, False), (2, None, None, False), (3, "1.1.1.1", 9.0, True)]
