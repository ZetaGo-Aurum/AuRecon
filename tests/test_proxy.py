# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Through a proxy, or not at all: a broken one must never mean going out in the open."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import socketserver
import struct
import threading
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest

from aurecon.core import net
from aurecon.core.config import Config, ConfigError
from aurecon.core.engine import Engine
from aurecon.core.http import Http
from aurecon.core.proxy import Proxies

from .conftest import needs_engine, scan


class Relay(socketserver.ThreadingTCPServer):
    """A proxy that speaks SOCKS5 and CONNECT, wants a password, and leads every name to one place."""

    daemon_threads = True

    def __init__(self, port: int) -> None:
        super().__init__(("127.0.0.1", 0), Visit)
        self.to, self.asked = port, []  # type: ignore[var-annotated]


class Visit(socketserver.StreamRequestHandler):
    server: Relay

    def handle(self) -> None:
        first = self.rfile.read(1)
        (self.socks if first == b"\x05" else self.connect)()

    def pump(self) -> None:
        with socket.create_connection(("127.0.0.1", self.server.to)) as there:

            def back() -> None:
                with contextlib.suppress(OSError):  # the visitor may be gone
                    while data := there.recv(65536):
                        self.request.sendall(data)
                    self.request.shutdown(socket.SHUT_WR)

            thread = threading.Thread(target=back, daemon=True)
            thread.start()
            while data := self.rfile.read1(65536):
                there.sendall(data)
            there.shutdown(socket.SHUT_WR)
            thread.join(5)

    def socks(self) -> None:
        if 2 not in self.rfile.read(self.rfile.read(1)[0]):
            return self.answer(b"\x05\xff")
        self.answer(b"\x05\x02")
        self.rfile.read(1)
        user, password = (self.rfile.read(self.rfile.read(1)[0]) for _ in range(2))
        good = (user, password) == (b"me", b"hush:!")
        self.answer(b"\x01\x00" if good else b"\x01\x01")
        if not good:
            return
        kind = self.rfile.read(4)[3]
        host = socket.inet_ntop(socket.AF_INET, self.rfile.read(4)) if kind == 1 else self.rfile.read(self.rfile.read(1)[0]).decode()
        port = struct.unpack("!H", self.rfile.read(2))[0]
        self.server.asked.append((host, port))
        refused = port == 81
        self.answer(bytes([5, 5 if refused else 0, 0, 1]) + bytes(6))
        if not refused:
            self.pump()

    def connect(self) -> None:
        line = self.rfile.readline().decode()
        head = b"".join(iter(self.rfile.readline, b"\r\n")).decode()
        if "Basic bWU6aHVzaDoh" not in head:
            return self.answer(b"HTTP/1.1 407 Who are you\r\n\r\n")
        host, _, port = line.split()[1].rpartition(":")
        self.server.asked.append((host, int(port)))
        self.answer(b"HTTP/1.1 200 Fine\r\n\r\n")
        self.pump()

    def answer(self, data: bytes) -> None:
        self.wfile.write(data)


@pytest.fixture
def relay(shop: str) -> Iterator[Relay]:
    server = Relay(int(shop.rpartition(":")[2]))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()


def config(proxy: str) -> Config:
    cfg = Config.load()
    cfg.set("network.proxy", proxy)
    return cfg


def test_socks_carries_requests_and_names(relay: Relay) -> None:
    address = f"127.0.0.1:{relay.server_address[1]}"

    async def visit(proxy: str) -> list[Any]:
        http = Http(config(proxy))
        one = await http.get("http://toko.invalid/tentang")
        many = [r async for r in Engine().fetch(http, ["http://a.invalid/robots.txt", "http://b.invalid:81/"], retries=0)]
        await http.close()
        return [one, *sorted(many, key=lambda r: r.url)]

    for scheme in ("socks5", "socks5h", "socks"):
        relay.asked.clear()
        one, a, b = asyncio.run(visit(f"{scheme}://me:hush%3A!@{address}"))
        assert one.status == a.status == 200 and "Tentang" in one.text and not one.ip, one.error
        assert b.error == "proxy" and set(relay.asked) == {("toko.invalid", 80), ("a.invalid", 80), ("b.invalid", 81)}
    one, a, b = asyncio.run(visit(f"socks5://me:wrong@{address}"))
    assert one.error == a.error == b.error == "proxy"


@pytest.mark.parametrize("scheme", ["socks5", "http"])
def test_raw_connections_use_it_too(scheme: str, relay: Relay) -> None:
    def ask(host: str, port: int, password: str = "hush%3A!") -> bytes:
        with net.dial(host, port, 5, Proxies(f"{scheme}://me:{password}@127.0.0.1:{relay.server_address[1]}")) as s:
            s.sendall(b"GET /robots.txt HTTP/1.0\r\n\r\n")
            return s.makefile("rb").readline()

    assert b"200" in ask("toko.invalid", 443) and b"200" in ask("192.0.2.7", 8443)
    assert relay.asked == [("toko.invalid", 443), ("192.0.2.7", 8443)]
    with pytest.raises(ConnectionError):
        ask("toko.invalid", 443, "wrong")


@pytest.mark.parametrize("bad", ["http://[x", "nonsense://127.0.0.1:1", "http://127.0.0.1:port", "://"])
@pytest.mark.parametrize("engine", ["native", "python"])
def test_a_broken_proxy_is_no_reason_to_go_without(bad: str, engine: str, shop: str, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ConfigError, match=r"network\.proxy"):
        config(bad)
    if engine == "python":
        monkeypatch.setenv("AURECON_ENGINE", "off")
    monkeypatch.setenv("http_proxy", bad)
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    r = scan("127.0.0.1", "web", options={"url": f"{shop}/", "max_time": 20}, only=["headers"], skip=["ports"])
    assert r.elapsed < 10 and not r.of("site")
    assert any(level == "error" and bad in text for _, level, _, text in r.log)


@pytest.mark.parametrize("engine", ["python", pytest.param("native", marks=needs_engine)])
def test_a_mistake_in_the_list_of_work_ends_the_run(engine: str, shop: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """It used to wait for the rest of the list, for ever."""
    if engine == "python":
        monkeypatch.setenv("AURECON_ENGINE", "off")

    async def urls() -> AsyncIterator[str]:
        yield f"{shop}/"
        raise LookupError("a mistake")

    async def go() -> None:
        http = Http(Config.load())
        try:
            async for _ in Engine().fetch(http, urls()):
                pass
        finally:
            await http.close()

    with pytest.raises(LookupError, match="a mistake"):
        asyncio.run(asyncio.wait_for(go(), 10))
