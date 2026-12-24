# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The fence: what a scan may touch, and who gets to see the user's session."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from aurecon.core.config import Config
from aurecon.core.engine import Engine
from aurecon.core.http import Http
from aurecon.core.plan import read_options
from aurecon.core.profiles import PROFILES
from aurecon.core.scan import Scan
from aurecon.core.scope import Scope
from aurecon.core.targets import TargetError

from .conftest import FakeEngine, scan
from .test_dns import NameServer
from .test_local import NETWORK


@pytest.mark.parametrize(
    ("exclude", "closed", "open_"),
    [
        ("shop.example.com", ["https://shop.example.com/", "http://a.shop.example.com:8080/x"], ["https://example.com/", "https://workshop.example.com/"]),
        ("https://SHOP.example.com", ["https://shop.example.com/a"], ["https://www.example.com/"]),
        ("*.dev.example.com", ["https://a.dev.example.com/", "https://a.b.dev.example.com/"], ["https://dev.example.com/"]),
        ("example.com", ["https://example.com/", "https://example.com./"], ["https://www.example.com/"]),
        ("/logout", ["https://example.com/logout", "https://a.example.com/LOGOUT?x=1", "https://example.com//logout", "https://example.com/%6cogout", "https://example.com/a/../logout"], ["https://example.com/login", "https://example.com/a/logout"]),
        ("*/delete", ["https://example.com/api/1/delete", "https://example.com/deleted"], ["https://example.com/del"]),
        ("example.com/admin", ["https://example.com/admin/users"], ["https://www.example.com/admin", "https://example.com/"]),
        ("10.0.0.0/28", ["http://10.0.0.5/"], ["http://10.0.0.20/"]),
        ("10.0.0.9", ["http://10.0.0.9:81/"], ["http://10.0.0.90/"]),
        ("2001:db8::/48", ["http://[2001:db8::1]/"], ["http://[2001:db8:1::1]/"]),
    ],
)
def test_what_is_excluded_stays_untouched(exclude: str, closed: list[str], open_: list[str]) -> None:
    scope = Scope("example.com", ["10.0.0.0/24", "2001:db8::/32"], [exclude])
    assert [u for u in closed if scope.url(u)] == []
    assert [u for u in open_ if not scope.url(u)] == []


def test_nobody_else_is_in_scope() -> None:
    scope = Scope("www.example.com", ["*.partner.example"])
    assert scope.url("https://example.com/") and scope.url("https://a.b.example.com/") and scope.url("https://partner.example/")
    for url in ("https://example.com.evil.example/", "https://notexample.com/", "https://example.com@evil.example/", "ftp://example.com/", "https:///x", "http://[x", "", "https://1.2.3.4/"):
        assert not scope.url(url), url
    assert not Scope("shop.example.com").url("https://example.com/"), "a named host is the whole scope"


@pytest.mark.parametrize("bad", [{"exclude": ["example.com:8080"]}, {"exclude": ["two words"]}, {"exclude": ["me@example.com"]}, {"include": ["/app"]}, {"include": ["example.org/app"]}, {"include": ["dev*.example.org"]}])
def test_what_is_not_understood_is_refused(bad: dict[str, list[str]]) -> None:
    with pytest.raises(TargetError):
        read_options(bad)


def test_a_session_belongs_to_one_host() -> None:
    mine = {"Cookie": "sid=1", "X-Api-Key": "k", "Authorization": "Bearer t", "X-Bug-Bounty": "me", "User-Agent": "Mine/1"}

    def sent(url: str, target: str = "example.com", plain: bool = False) -> set[str]:
        return set(Http(Config.load(), Scope(target, ["partner.example"]), headers=mine, plain=plain).own(url))

    everything = {"cookie", "x-api-key", "authorization", "x-bug-bounty"}
    assert sent("https://example.com/a") == sent("https://www.example.com:8443/") == everything
    assert sent("https://api.example.com/") == sent("https://partner.example/") == {"x-bug-bounty"}
    assert sent("http://example.com/") == {"x-bug-bounty"}, "no session without encryption"
    assert sent("http://example.com/", plain=True) == everything, "unless the user wrote http://"
    assert sent("https://www.shop.example.com/", "shop.example.com") == {"x-bug-bounty"}
    assert Http(Config.load(), headers=mine).agent == "Mine/1"


class Diary(BaseHTTPRequestHandler):
    """Notes every request, and sends people to places."""

    notes: list[tuple[str, str, dict[str, str]]]

    def do_GET(self) -> None:
        host, path = self.headers["host"].rpartition(":")[0], self.path
        self.notes.append((host, path, {k.lower(): v for k, v in self.headers.items()}))
        port = self.server.server_address[1]
        to = {"/away": f"http://localhost:{port}/landed", "/exit": "/logout", "/one": "two", "/two": "/three#x", "/loop": "/loop?", "/ring": "gnir", "/gnir": "ring#", "/out": "https://evil.example/", "/bad": "http://[x"}.get(path)
        self.send_response(302 if to else 200)
        if to:
            self.send_header("Location", to)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_: Any) -> None:
        pass


@pytest.fixture
def diary() -> Iterator[tuple[int, list[tuple[str, str, dict[str, str]]]]]:
    notes: list[tuple[str, str, dict[str, str]]] = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Handler", (Diary,), {"notes": notes}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_port, notes
    server.shutdown()


@pytest.mark.parametrize("native", [True, False])
def test_redirects_stay_inside_the_fence(native: bool, diary: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    if not native:
        monkeypatch.setenv("AURECON_ENGINE", "off")
    engine = Engine()
    if native and not engine.native:
        pytest.skip("aurecon-engine is not built")
    port, notes = diary
    here, there = f"http://127.0.0.1:{port}", f"http://localhost:{port}"
    http = Http(Config.load(), Scope("127.0.0.1", ["localhost"], ["/logout", "localhost/secret"]), headers={"Cookie": "sid=1", "X-Bug-Bounty": "me"}, plain=True)

    async def go() -> dict[str, Any]:
        paths = ("/away", "/exit", "/one", "/loop", "/ring", "/out", "/bad", "/logout", "/plain")
        got = {r.url: r async for r in engine.fetch(http, [*(here + p for p in paths), there + "/direct", there + "/secret/x"], follow=5, retries=0)}
        got |= {f"single {p}": await http.get(here + p) for p in paths}
        await http.close()
        return {k.replace(here, "").replace(there, "there"): r for k, r in got.items()}

    got = asyncio.run(go())
    for way in "", "single ":
        final = lambda path, way=way: (got[way + path].final.replace(here, "").replace(there, "there"), got[way + path].status, len(got[way + path].chain))
        assert final("/away") == ("there/landed", 200, 1)
        assert final("/one") == ("/three", 200, 2) and got[way + "/one"].chain == [(f"{here}/one", 302), (f"{here}/two", 302)]
        assert final("/exit") == ("/exit", 302, 0) and got[way + "/exit"].location == "/logout"
        assert final("/out")[:2] == ("/out", 302) and final("/bad")[:2] == ("/bad", 302)
        assert final("/loop") == ("/loop", 302, 0) and final("/ring") == ("/gnir", 302, 5), "circles end"
        assert final("/plain") == ("/plain", 200, 0)
    assert "/logout" not in got and "there/secret/x" not in got and got["single /logout"].error == "scope"
    asked = {(host, path) for host, path, _ in notes}
    assert ("localhost", "/landed") in asked and ("localhost", "/direct") in asked
    assert not any("logout" in path or "secret" in path for _, path in asked)
    for host, path, headers in notes:
        assert headers["x-bug-bounty"] == "me", path
        assert ("cookie" in headers) == (host == "127.0.0.1"), f"{host}{path}"


def test_secrets_stay_off_the_command_line(monkeypatch: pytest.MonkeyPatch) -> None:
    """Everybody on a machine can read the arguments of every program."""
    monkeypatch.setenv("AURECON_ENGINE", "off")
    engine = Engine()
    engine.path, engine.info = Diary, {"commands": ["http"]}  # type: ignore[assignment]
    cfg = Config.load()
    cfg.values["network.proxy"] = "http://me:hush@proxy.example:3128"
    seen: dict[str, Any] = {}

    async def spawn(*argv: str, **options: Any) -> None:
        seen.update(argv=" ".join(argv[1:]), env=options["env"])
        raise OSError

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)

    async def go() -> None:
        http = Http(cfg, headers={"Cookie": "sid=1"})
        with pytest.raises(OSError):
            _ = [r async for r in engine.fetch(http, ["https://example.com/"])]
        await http.close()

    asyncio.run(go())
    assert "--concurrency=" in seen["argv"] and not any(word in seen["argv"] for word in ("hush", "sid=1", "Cookie", "cookie"))
    assert seen["env"]["AURECON_PROXY_HTTPS"] == "http://me:hush@proxy.example:3128"


def addresses(engine: FakeEngine) -> set[str]:
    return {line.split()[0] for command, _, lines in engine.calls if command in ("ping", "scan", "udp") for line in lines}


def test_excluded_addresses_are_not_even_pinged() -> None:
    options = {"exclude": ["192.168.7.1", "192.168.7.32/29"]}
    lan = FakeEngine(NETWORK)
    scan("local", "lan", engine=lan, options=options)
    net = FakeEngine(NETWORK)
    r = scan("192.168.7.0/24", "net", engine=net, options=options, only=["alive", "sweep"])
    for engine in lan, net:
        touched = addresses(engine)
        assert "192.168.7.40" in touched and not touched & {"192.168.7.1", "192.168.7.32", "192.168.7.33", "192.168.7.39"}
    assert r.modules["sweep"].status == "done"


def test_names_that_lead_home_are_left_alone(tmp_path: Any) -> None:
    """Anybody can publish a name with the address of your router."""
    zone = "@ 60 IN SOA ns1 a 1 1 1 1 1\n@ NS ns1\nns1 A 127.0.0.1\n@ A 192.88.99.9\nwww A 192.88.99.9\nrouter A 192.168.1.1\nself A 127.0.0.1\n"
    server = NameServer({"toko.example": zone, "dalam.example": zone.replace("192.88.99.9", "10.0.0.9")})
    names = tmp_path / "names.txt"
    names.write_text("www\nrouter\nself\n")

    def run(target: str, include: list[str]) -> tuple[set[str], dict[str, bool]]:
        cfg = Config.load()
        cfg.values["network.resolvers"], cfg.values["network.doh"] = [f"127.0.0.1#{server.port}"], "never"
        s = Scan(target, "web", profile=PROFILES["standard"], only=["resolve", "brute"], skip=["subs"], cfg=cfg, options={"names_file": str(names), "include": include})
        found = asyncio.run(s.run()).findings.values()
        return {f.vars["ip"] for f in found if f.id == "dns-private-ip"}, {name: s.scope.url(f"http://{name}.{target}/") for name in ("www", "router", "self")}

    try:
        leaks, allowed = run("toko.example", ["self.toko.example"])
        assert allowed == {"www": True, "router": False, "self": True}, "unless the user names it"
        assert leaks == {"192.168.1.1", "127.0.0.1"}
        leaks, allowed = run("dalam.example", [])
        assert all(allowed.values()) and not leaks, "whoever scans from inside sees the inside"
    finally:
        server.close()
