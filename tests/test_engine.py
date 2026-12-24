# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The engine by itself, on this machine only, and what Python does where it is missing."""

from __future__ import annotations

import asyncio
import socket
import threading
from collections.abc import Iterator
from contextlib import suppress
from typing import Any

import pytest

from aurecon.core import fallback
from aurecon.core.engine import Engine

from .conftest import FakeEngine, needs_engine, scan

SSDP = b"HTTP/1.1 200 OK\r\nSERVER: Linux/4.4 UPnP/1.1 Kotak/2.0\r\nLocation: http://192.0.2.9:49152/root.xml\r\nST: upnp:rootdevice\r\n\r\n"


def collect(command: str, options: dict[str, Any], lines: list[str]) -> list[dict[str, Any]]:
    return [e for e in asyncio.run(Engine().collect(command, options, lines)) if e["t"] not in ("end", "progress")]


@pytest.fixture
def services() -> Iterator[dict[int, list[bytes]]]:
    """Two services that answer over UDP, and one that keeps silent."""
    asked: dict[int, list[bytes]] = {}
    sockets = []
    for port, reply in ((3478, b"\x01\x01\x00\x00\x21\x12\xa4\x42aurecon-stun"), (1900, SSDP), (5683, b"")):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            s.close()
            for x in sockets:
                x.close()
            pytest.skip(f"port {port} is taken")
        sockets.append(s)

        def work(s: socket.socket = s, port: int = port, reply: bytes = reply) -> None:
            with suppress(OSError):  # closed at the end of the test
                while True:
                    data, who = s.recvfrom(2048)
                    asked.setdefault(port, []).append(data)
                    if reply:
                        s.sendto(reply, who)

        threading.Thread(target=work, daemon=True).start()
    yield asked
    for s in sockets:
        s.close()


@needs_engine
def test_services_over_udp(services: dict[int, list[bytes]]) -> None:
    found = {e["port"]: e for e in collect("udp", {"ports": "1900,3478,5683", "timeout": 300}, ["127.0.0.1"])}
    assert set(found) == {1900, 3478}, "silence says nothing"
    assert found[1900]["detail"] == {"server": "Linux/4.4 UPnP/1.1 Kotak/2.0", "location": "http://192.0.2.9:49152/root.xml", "st": "upnp:rootdevice"}
    assert found[3478]["service"] == "stun" and all(e["ip"] == "127.0.0.1" and e["proto"] == "udp" for e in found.values())
    assert len(services[3478]) == 1 and len(services[5683]) == 2, "once more where nobody answers, and no more"


def test_udp_services_that_should_not_be_public() -> None:
    # An address nobody uses any more and Python does not call private; the engine is a fake anyway.
    events = [
        {"t": "port", "ip": "192.88.99.7", "port": 1900, "service": "ssdp", "detail": {"server": "Kotak/2.0"}},
        {"t": "port", "ip": "192.88.99.7", "port": 161, "service": "snmp", "detail": {}},
        {"t": "port", "ip": "192.88.99.7", "port": 123, "service": "ntp", "detail": None},
    ]
    engine = FakeEngine({"udp": events})
    r = scan("192.88.99.7", "ip", "deep", engine, only=["udp"], skip=["intel", "ports"])
    assert [a.value for a in r.of("port")] == ["192.88.99.7:1900/udp", "192.88.99.7:161/udp", "192.88.99.7:123/udp"]
    assert {f.id for f in r.findings.values()} == {"snmp-public", "upnp-public"}


@pytest.mark.parametrize(
    ("system", "expected"),
    [
        ("linux", ["ping", "-c", "1", "-W", "2", "192.0.2.1"]),
        ("android", ["ping", "-c", "1", "-W", "2", "192.0.2.1"]),
        ("darwin", ["ping", "-c", "1", "-W", "2000", "192.0.2.1"]),
        ("freebsd15", ["ping", "-c", "1", "-W", "2000", "192.0.2.1"]),
        ("win32", ["ping", "-n", "1", "-w", "2000", "192.0.2.1"]),
    ],
)
def test_every_system_counts_its_own_way(system: str, expected: list[str]) -> None:
    assert fallback.ping_command("192.0.2.1", 2, system) == expected


@pytest.mark.parametrize(
    "answer",
    [
        "64 bytes from 192.0.2.1: icmp_seq=1 ttl=57 time=12.4 ms",
        "Reply from 192.0.2.1: bytes=32 time=12.4ms TTL=57",
        "Antwort von 192.0.2.1: Bytes=32 Zeit=12.4ms TTL=57",
    ],
)
def test_ping_of_the_system(answer: str, monkeypatch: pytest.MonkeyPatch) -> None:
    async def output(*argv: str, timeout: float = 10) -> str:
        return answer if "192.0.2.1" in argv else "Request timed out."

    monkeypatch.setattr(fallback, "output", output)

    async def go() -> list[dict[str, Any]]:
        return [e async for e in fallback.run("ping", {}, ["192.0.2.1", "192.0.2.2"])]

    assert asyncio.run(go()) == [{"t": "ping", "ip": "192.0.2.1", "ms": 12.4, "ttl": 57}, {"t": "end", "sent": 2, "alive": 1}]
