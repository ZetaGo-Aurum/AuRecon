# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""A site that answers with rubbish. A module that stumbles over one bad value hides all it would have found after it."""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from random import Random
from typing import Any

import pytest

from aurecon import demo
from aurecon.core.engine import Engine
from aurecon.core.http import Response
from aurecon.core.models import Asset, ScanResult
from aurecon.core.store import Store
from aurecon.core.text import clean, to_json
from aurecon.report.export import FORMATS, write
from aurecon.report.tree import build
from aurecon.report.view import details, view
from aurecon.web.server import Json

from .conftest import scan

ADDRESSES = [
    "http://[x", "//[", "https://a]b/", "http://\u2100/", "http://x:99999/", "http://x:abc/", "http:///", "?", "#", " ", "javascript:", "data:,", "\\\\evil\\x", "http://user:pw@[bad]/", "//example.com:x/", "/%zz", "/\ud7ff",
    "http://" + "a" * 300, "/" + "x" * 5000, "mailto:a@[b", "tel:", "http://localhost./", "http://1/", "http://256.256.256.256/", "ws://[", "{", "../" * 50, "\x1b[2J", "\u202e/x", "'><b>",
]  # fmt: skip
VALUES = [None, 0, -1, 1e309, 10**40, "", "x", "http://[x", [], {}, [None], {"": None}, [[]], True, "\x1b[31m", "\ud83d", ["a"] * 3, {"name": 5}]
TITLES = ["\x1b]0;owned\x07", "=cmd|' /C calc'!A0", "\x01", "\u202eabc", "x" * 100_000, "aA0 " * 20_000]
KINDS = ["", ";", "text/html; charset=nonsense", "text/html;charset=utf-7", "a/b/c", "application/json", 'text/html; charset="utf-8', "x" * 3000]
HEADERS = {
    "Location": ADDRESSES,
    "SourceMap": ADDRESSES,
    "Set-Cookie": ["", ";", "=", "a", ";;;=;", "a=b; expires=x; max-age=x; domain=[", "\x1b[1m=1"],
    "Content-Security-Policy": ["", ";;;", "default-src", "script-src 'unsafe-inline' *;;", "x" * 9000],
    "Strict-Transport-Security": ["", "max-age=abc", "max-age=" + "9" * 400],
    "Server": ["\x1b[31mred", "/", "a/b/c/1.2.3.4.5", "(" * 200, "nginx/" + "9" * 300],
    "X-Powered-By": ["", "PHP/", "PHP/x.y", "["],
    "Access-Control-Allow-Origin": ["", "[", "null"],
    "Content-Disposition": ["attachment; filename*=x''%zz", "="],
    "Retry-After": ["x", "-1"],
    "Link": ["<http://[x>; rel=preload", "<"],
}
SCHEMA: dict[str, Any] = {"properties": {"q": {}}}
EXTRA: dict[str, Any] = {
    "/wp-json/": {"name": "Toko", "namespaces": ["wp/v2", "emas/v1"], "routes": {r"/emas/v1/harga/(?P<id>\d+)": {"methods": ["GET", "POST"]}, "/wp/v2/users": {"methods": ["GET"]}}},
    "/wp-json/wp/v2/users": [{"id": 1, "slug": "admin", "name": "Admin"}],
    "/swagger.json": {"swagger": "2.0", "info": {"title": "Lama"}, "host": "127.0.0.1", "basePath": "/v2", "paths": {"/kunci/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}, "parameters": [{"name": "z"}]}}, "definitions": {"A": SCHEMA}},
    "/v3/api-docs": {"openapi": "3.0.0", "info": {}, "paths": {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/A"}}}}}}}, "components": {"schemas": {"A": SCHEMA}}},
    "/.well-known/openid-configuration": {"issuer": "http://127.0.0.1", "token_endpoint": "http://127.0.0.1/token", "scopes_supported": ["openid"], "grant_types_supported": ["password"]},
    "/.well-known/assetlinks.json": [{"relation": ["x"], "target": {"namespace": "android_app", "package_name": "id.toko.emas", "sha256_cert_fingerprints": ["AA:BB"]}}],
    "/.well-known/apple-app-site-association": {"applinks": {"details": [{"appID": "ABCDE.id.toko", "paths": ["/x"]}]}},
    "/.well-known/security.txt": "Contact: mailto:x\nExpires: never\n\x1b[1m\n",
    "/openapi.yaml": "openapi: 3.0.0\ninfo:\n  title: Y\npaths:\n  /a:\n    get:\n      summary: x\n  'b':\n   - x\n  /c: 5\n",
    "/$metadata": '<edmx:Edmx><EntitySet Name="Emas"/><EntitySet Name="http://[x"/></edmx:Edmx>',
    "/package.json": {"name": "toko", "dependencies": {"react": "^16.0.0"}},
}


def wreck(node: Any, r: Random) -> Any:
    """The same JSON with values where nobody expects them."""
    if r.random() < 0.08:
        return r.choice(VALUES)
    if isinstance(node, dict):
        return {(k if r.random() > 0.03 else r.choice(["", "\x00", "http://[x", "a" * 3000])): wreck(v, r) for k, v in node.items()}
    return [wreck(v, r) for v in node] if isinstance(node, list) else node


def page(text: str, r: Random) -> str:
    text = re.sub(r"""((?:href|src|action|content)=")([^"]*)""", lambda m: m[1] + (r.choice(ADDRESSES) if r.random() < 0.25 else m[2]), text)
    if r.random() < 0.25:
        text = f'<base href="{r.choice(ADDRESSES)}">{text}'
    if r.random() < 0.25:
        text = re.sub("<title>[^<]*", lambda _: "<title>" + r.choice(TITLES), text)
    for u in r.sample(ADDRESSES, 6) if r.random() < 0.3 else ():
        text += f'<a href="{u}">x</a><script src="{u}"></script><form action="{u}" method="{r.choice(["", "x", "post"])}"><input name="{u}" type="{u}"></form><img src="{u}"><link rel="{r.choice(["icon", "manifest"])}" href="{u}">'
    return text


class Liar(demo.Shop):
    seed = 0

    def send_header(self, name: str, value: str) -> None:
        self._headers_buffer.append(f"{name}: {value}\r\n".encode("utf-8", "replace"))  # type: ignore[attr-defined]  # the original allows Latin-1 only
        if (name.lower(), value.lower()) == ("connection", "close"):
            self.close_connection = True

    def answer(self, status: int, kind: str, body: bytes, headers: dict[str, str] | None = None) -> None:
        r = Random(f"{self.seed} {self.path} {self.command}")
        extra = EXTRA.get(self.path.split("?")[0]) if status == 404 else None
        if extra is not None:
            status, kind, body = 200, demo.TEXT if isinstance(extra, str) else demo.JSON, (extra if isinstance(extra, str) else json.dumps(extra)).encode()
        if kind == demo.JSON:
            body = json.dumps(wreck(json.loads(body), r)).encode()
        elif kind.startswith("text/html"):
            body = page(body.decode("utf-8", "replace"), r).encode("utf-8", "replace")
        elif kind == "application/xml":
            body = re.sub(rb"<loc>[^<]*", lambda m: b"<loc>" + r.choice(ADDRESSES).encode("utf-8", "replace") if r.random() < 0.5 else m[0], body)
        elif kind == demo.JS and r.random() < 0.7:
            body += "".join(f';fetch("{u}");axios.get("{u}/a");url="{u}"' for u in ADDRESSES).encode("utf-8", "replace") + b"\n//# sourceMappingURL=" + r.choice(ADDRESSES).encode("utf-8", "replace")
        elif "robots" in self.path:
            body += b"\nSitemap: http://[x\nDisallow: (((\nDisallow: http://[x\nAllow\n:\nUser-agent\n"
        elif body and r.random() < 0.25:
            body = bytes(r.randrange(256) if r.random() < 0.02 else c for c in body[: r.randint(1, len(body))])
        if r.random() < 0.25:
            kind = r.choice(KINDS)
        if r.random() < 0.25:
            status = r.choice([200, 201, 204, 206, 299, 301, 302, 307, 399, 400, 418, 499, 500, 599, 999])
        super().answer(status, kind, body, (headers or {}) | {k: r.choice(HEADERS[k]) for k in r.sample(list(HEADERS), 4) if r.random() < 0.5})


@pytest.mark.parametrize(("seed", "engine"), [(1, "native"), (2, "native"), (3, "python")])
def test_rubbish_stops_nobody(seed: int, engine: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if engine == "python":
        monkeypatch.setenv("AURECON_ENGINE", "off")
    elif not Engine().native:
        pytest.skip("aurecon-engine is not built")
    server = demo.Server(("127.0.0.1", 0), type("Handler", (Liar,), {"seed": seed}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        r = scan("127.0.0.1", "web", options={"url": f"http://127.0.0.1:{server.server_port}/", "pages": 40}, skip=["ports", "tls", "advisories", *(["dirs", "exposure"] if engine == "python" else [])])
    finally:
        server.shutdown()
    assert {name: [line[3] for line in r.log if line[2] == name] for name, m in r.modules.items() if m.status != "done"} == {}
    assert len(r.of("url")) > 10 and r.findings
    leaves_unharmed(r, tmp_path)


def leaves_unharmed(r: ScanResult, folder: Path) -> None:
    """Every file can be written, read again and shown on a terminal."""
    for name in FORMATS:
        text = write(r, folder / f"report.{name}").read_text("utf-8")
        assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e]", text), f"{name} would steer the terminal of whoever reads it"
        for part in {"json": [text], "sarif": [text], "jsonl": text.splitlines(), "html": re.findall(r'<script type="application/json"[^>]*>(.*?)</script>', text)}.get(name, ()):
            json.loads(part, parse_constant=lambda word, name=name: pytest.fail(f"browsers refuse {word} in {name}"))
    store = Store(folder / "history.db")
    store.save(r)
    assert store.load(r.id) and to_json(store.load(r.id).to_dict()) == to_json(r.to_dict())  # type: ignore[union-attr]
    for shown in (view(r, 0), build(r).to_dict(), *(details(r, a) for a in r.assets.values())):
        json.loads(Json(shown).body)


def test_what_nobody_can_write_down(tmp_path: Path) -> None:
    """Half a character or an endless number in one answer must not cost the whole result."""

    def answer(body: bytes, kind: str = "application/json") -> Response:
        return Response("https://example.org/", "https://example.org/", 200, [("content-type", kind)], body)

    half, whole = "\\ud83d", "\\ud83e\\ude99"
    data = answer(f'{{"half": "a{half}b", "whole": "{whole}", "text": "C:\\\\{half[1:]}", "{half}": [NaN, -Infinity, 1e999, 2.5]}}'.encode()).json()
    assert data == {"half": "a\ufffdb", "whole": "\U0001fa99", "text": "C:\\ud83d", "\ufffd": [None, None, None, 2.5]}
    assert answer(b"[" * 100_000).json() is None and answer(b"").json() is None
    assert answer("[1]".encode("utf-16")).json() == answer("\ufeff[1]".encode()).json() == [1]
    r = ScanResult("example.org", "web")
    for value in "a\ud83db", "\x1b[2J\x9b2J", "\u202egnp.exe":
        r.assets[value] = Asset("site", clean(value), data={"title": value, "list": [value], value: 1})
    leaves_unharmed(r, tmp_path)


@pytest.mark.parametrize("name", ["utf-7", "punycode", "unicode_escape", "raw_unicode_escape", "idna", "rot13", "zlib", "nonsense", "undefined"])
def test_only_encodings_of_the_web(name: str) -> None:
    """Python reads 3 MB of punycode for minutes, and makes half characters of UTF-7."""
    body = b"+2D0- \\ud83d-" + b"a1" * 1_500_000
    assert Response("", "", 200, [("content-type", f"text/html; charset={name}")], body).text == body.decode()


def test_encodings_of_the_web() -> None:
    for name in ("utf-8", "UTF-16LE", "windows-1251", "koi8-r", "x-sjis", "euc-kr", "gb18030", "big5", "iso-8859-2"):
        python = name.removeprefix("x-")
        text = "Żółć" if name == "iso-8859-2" else "золото" if name in ("windows-1251", "koi8-r") else "金"
        assert Response("", "", 200, [("content-type", f'text/html; charset="{name}"')], text.encode(python)).text == text, name
        if name.isascii() and not name.startswith("UTF-16"):
            page = b'<meta charset="' + name.encode() + b'">' + text.encode(python)
            assert Response("", "", 200, [("content-type", "text/html")], page).text.endswith(text), name
