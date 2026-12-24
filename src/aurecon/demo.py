# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Toko Emas: a small shop full of deliberate mistakes, to practise on.

`aurecon demo` serves it on 127.0.0.1, so it is always legal to scan. Every
password, key and person in it is invented. The test suite scans it as well.
"""

from __future__ import annotations

import gzip
import io
import json
import re
import sqlite3
import struct
import sys
import tarfile
import threading
import zipfile
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs

from aurecon.core.loose import split

# Joined at run time, so that nobody's secret scanner mistakes this file for a leak.
FAKE = {
    "aws": "AKIA" + "Z7Q4XW2N" + "6PLMRT5K",
    "google": "AIza" + "SyD3m0" + "k9Xw2QbR7tLp4VnHs8JcYfE1uZaG6",
    "stripe": "sk_" + "live_" + "9aZk2QwX7vBn4LmR8tYc",
    "database": "-".join(["emas", "24k"]),
    "env": "-".join(["emas", "24k", "rahasia"]),
    "session": "-".join(["bukan", "kunci", "asli", "0123456789"]),
}


def _env() -> bytes:
    lines = {"APP_ENV": "production", "APP_DEBUG": "true", "DB_HOST": "10.20.30.41", "DB_PASSWORD": FAKE["env"], "SECRET_KEY": FAKE["session"]}
    return "".join(f"{name}={value}\n" for name, value in lines.items()).encode()


def _config() -> bytes:
    lines = ["<?php", f"$db_password = '{FAKE['database']}';", "define('DB_USER', 'toko');", "?>"]
    return "\n".join(lines).encode()


def _page(title: str, body: str, head: str = "") -> bytes:
    return f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><title>{title}</title>
<meta name="generator" content="WordPress 5.8.1"><link rel="stylesheet" href="/static/style.css">{head}</head>
<body><nav><a href="/">Beranda</a> <a href="/tentang">Tentang</a> <a href="/produk?id=1">Cincin</a> <a href="/produk?id=2&amp;warna=kuning">Kalung</a>
<a href="/dokumen/">Dokumen</a> <a href="/kontak">Kontak</a> <a href="/keluar">Keluar</a></nav>
{body}
<script src="/static/jquery-1.8.3.min.js"></script><script src="/static/app.js"></script></body></html>""".encode()


def _pdf(author: str) -> bytes:
    return (
        f"%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[]/Count 0>>endobj\n"
        f"3 0 obj<</Author ({author}) /Creator (Microsoft Word 2016) /Producer (Microsoft Print to PDF) /Title (Laporan Stok) /CreationDate (D:20260102030405+07'00')>>endobj\n"
        "trailer<</Root 1 0 R/Info 3 0 R>>\n%%EOF"
    ).encode()


def _photo() -> bytes:
    """A JPEG whose EXIF block gives the coordinates of Monas, Jakarta."""

    def entry(tag: int, kind: int, count: int, value: bytes) -> bytes:
        return struct.pack("<HHI", tag, kind, count) + value

    def angle(d: int, m: int, s: float) -> bytes:
        return struct.pack("<6I", d, 1, m, 1, int(s * 100), 100)

    make, gps = b"Samsung\0", 8 + 2 + 2 * 12 + 4
    data = gps + 2 + 4 * 12 + 4
    tiff = b"II*\0" + struct.pack("<IH", 8, 2) + entry(0x10F, 2, len(make), struct.pack("<I", data)) + entry(0x8825, 4, 1, struct.pack("<I", gps)) + bytes(4)
    tiff += struct.pack("<H", 4) + entry(1, 2, 2, b"S\0\0\0") + entry(2, 5, 3, struct.pack("<I", data + 8))
    tiff += entry(3, 2, 2, b"E\0\0\0") + entry(4, 5, 3, struct.pack("<I", data + 32)) + bytes(4)
    tiff += make + angle(6, 10, 31.5) + angle(106, 49, 37.9)
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(tiff) + 8) + b"Exif\0\0" + tiff + b"\xff\xda\0\2\xff\xd9"


def _docx() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Contoh Penulis</dc:creator><cp:lastModifiedBy>KASIR-01</cp:lastModifiedBy></cp:coreProperties>")
        z.writestr("docProps/app.xml", "<Properties><Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion></Properties>")
        z.writestr("word/document.xml", "<w:document/>")
    return out.getvalue()


def _archive() -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        body = _config()
        info = tarfile.TarInfo("toko/config.php")
        info.size = len(body)
        t.addfile(info, io.BytesIO(body))
    return out.getvalue()


def _database() -> bytes:
    db = sqlite3.connect(":memory:")
    db.execute("create table pelanggan (nama text)")
    raw = db.serialize() if hasattr(db, "serialize") else b"SQLite format 3\0" + bytes(4080)
    db.close()
    return raw


_APP = f"""/* Toko Emas */
var api = "/api/v1";
function muat() {{ return fetch(api + "/products").then(r => r.json()); }}
function pesan(id) {{ return axios.post("/api/v1/orders", {{ id: id }}); }}
fetch("/api/v1/users/" + id + "/profile");
const awsKey = "{FAKE["aws"]}";
const mapsKey = "{FAKE["google"]}";
const pay = {{ key: "{FAKE["stripe"]}" }};
const db = "https://toko-emas-demo.firebaseio.example";
const internal = "http://10.20.30.40:8080/stok";
import("/static/keranjang.chunk.js");
//# sourceMappingURL=app.js.map
"""
_MAP = json.dumps({"version": 3, "file": "app.js", "sources": ["webpack:///src/app.ts", "webpack:///src/admin/panel.ts"], "sourcesContent": ["export const muat = 1", 'fetch("/api/v1/admin/export")'], "names": [], "mappings": ""})
_OPENAPI = {
    "openapi": "3.0.1",
    "info": {"title": "Toko Emas API", "version": "1.4"},
    "servers": [{"url": "/api/v1"}],
    "paths": {
        "/products": {"get": {"summary": "Daftar produk", "parameters": [{"name": "limit", "in": "query"}]}},
        "/products/{id}": {"get": {"summary": "Satu produk"}, "delete": {"summary": "Hapus produk"}},
        "/orders": {"post": {"summary": "Buat pesanan", "security": [{"token": []}]}},
    },
}
_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "types": [
                {"kind": "OBJECT", "name": "Query", "fields": [{"name": "produk", "args": [{"name": "id"}]}, {"name": "pelanggan", "args": []}]},
                {"kind": "OBJECT", "name": "Mutation", "fields": [{"name": "hapusPesanan", "args": [{"name": "id"}]}]},
            ],
        }
    }
}
_TRACE = """<h1>500 Internal Server Error</h1><pre>Traceback (most recent call last):
  File "/srv/toko/app.py", line 88, in bayar
    total = harga[kode]
KeyError: 'kode'</pre>"""


def _listing(path: str, names: list[str]) -> bytes:
    rows = "".join(f'<tr><td><a href="{n}">{n}</a></td></tr>' for n in names)
    return f"<html><head><title>Index of {path}</title></head><body><h1>Index of {path}</h1><table><tr><th><a href='?C=N;O=D'>Name</a></th></tr>{rows}</table></body></html>".encode()


HTML, TEXT, JS, JSON = "text/html; charset=utf-8", "text/plain", "application/javascript", "application/json"
PAGES: dict[str, tuple[int, str, Callable[[], bytes]]] = {
    "/": (200, HTML, lambda: _page("Toko Emas", '<h1>Toko Emas</h1><!-- TODO: hapus http://192.168.1.20/admin sebelum rilis --><p>halo@toko-emas.example</p><img src="/foto/toko.jpg"><a href="/blog/">Blog</a><a href="/api-docs">API</a>')),
    "/tentang": (200, HTML, lambda: _page("Tentang", "<p>Sejak 1979.</p><a href='/dokumen/laporan.pdf'>Laporan</a> <a href='https://github.com/toko-emas-demo'>GitHub</a>")),
    "/kontak": (200, HTML, lambda: _page("Kontak", '<form action="/kirim" method="post"><input name="nama"><input name="email" type="email"><textarea name="pesan"></textarea><button>Kirim</button></form><p>+62 21 5082 0000</p>')),
    "/masuk": (200, HTML, lambda: _page("Masuk", '<form action="/masuk" method="post"><input name="user"><input name="sandi" type="password"><input type="hidden" name="lanjut" value="/"></form>')),
    "/blog/": (200, HTML, lambda: _page("Blog", '<a href="/blog/emas-24-karat">Emas 24 karat</a><a href="/wp-content/themes/emas/style.css">tema</a>')),
    "/blog/emas-24-karat": (200, HTML, lambda: _page("Emas 24 karat", "<p>Au, nomor atom 79.</p>")),
    "/api-docs": (200, HTML, lambda: _page("Toko Emas API", '<div id="swagger-ui"></div><script>SwaggerUIBundle({url: "/openapi.json", dom_id: "#swagger-ui"})</script>')),
    "/robots.txt": (200, TEXT, lambda: b"User-agent: *\nDisallow: /admin/\nDisallow: /cadangan/\nSitemap: /sitemap.xml\n"),
    "/sitemap.xml": (200, "application/xml", lambda: b'<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>{here}/promo-rahasia</loc></url><url><loc>{here}/masuk</loc></url></urlset>'),
    "/promo-rahasia": (200, HTML, lambda: _page("Promo", "<p>Belum diumumkan.</p>")),
    "/admin/": (401, HTML, lambda: b"<title>Admin</title>Butuh masuk"),
    "/cadangan/": (200, HTML, lambda: _listing("/cadangan/", ["toko.sql", "situs.tar.gz"])),
    "/cadangan/toko.sql": (200, "application/sql", lambda: b"-- MySQL dump 10.13  Distrib 8.0.33\nCREATE TABLE `pelanggan` (`nama` varchar(80));\nINSERT INTO `pelanggan` VALUES ('Contoh');\n"),
    "/cadangan/situs.tar.gz": (200, "application/gzip", _archive),
    "/dokumen/": (200, HTML, lambda: _listing("/dokumen/", ["laporan.pdf", "harga.docx"])),
    "/dokumen/laporan.pdf": (200, "application/pdf", lambda: _pdf("Contoh Pegawai")),
    "/dokumen/harga.docx": (200, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", _docx),
    "/foto/toko.jpg": (200, "image/jpeg", _photo),
    "/static/style.css": (200, "text/css", lambda: b"body{color:#111}"),
    "/static/app.js": (200, JS, lambda: _APP.encode()),
    "/static/app.js.map": (200, JSON, lambda: _MAP.encode()),
    "/static/keranjang.chunk.js": (200, JS, lambda: b'fetch("/api/v1/cart?token=1");'),
    "/static/jquery-1.8.3.min.js": (200, JS, lambda: b"/*! jQuery v1.8.3 jquery.com | jquery.org/license */(function(a,b){a.jQuery=a.$=b})(window,1);"),
    "/.git/HEAD": (200, TEXT, lambda: b"ref: refs/heads/main\n"),
    "/.git/config": (200, TEXT, lambda: b'[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://git.example/toko-emas.git\n'),
    "/.env": (200, TEXT, _env),
    "/config.php.bak": (200, TEXT, _config),
    "/data.sqlite": (200, "application/octet-stream", _database),
    "/phpinfo.php": (200, HTML, lambda: b"<html><head><title>phpinfo()</title></head><body><h1 class='p'>PHP Version 7.4.3</h1><table><tr><td class='e'>System </td><td class='v'>Linux toko</td></tr></table></body></html>"),
    "/openapi.json": (200, JSON, lambda: json.dumps(_OPENAPI).encode()),
    "/api/v1/products": (200, JSON, lambda: b'[{"id":1,"nama":"Cincin 24K"}]'),
    "/api/v1/orders": (401, JSON, lambda: b'{"error":"butuh token"}'),
    "/api/v1/admin/export": (403, JSON, lambda: b'{"error":"dilarang"}'),
    "/bayar": (500, HTML, lambda: _TRACE.encode()),
}
_HEADERS = {"Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "PHP/7.4.3"}


class Shop(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "Apache/2.4.49", "(Unix)"
    quiet = True

    def log_message(self, format: str, *args: Any) -> None:
        if not self.quiet:
            super().log_message(format, *args)

    def answer(self, status: int, kind: str, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        if "gzip" in self.headers.get("Accept-Encoding", "") and kind.startswith("text/html"):
            body = gzip.compress(body)
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        for name, value in ({"X-Powered-By": _HEADERS["X-Powered-By"]} | (headers or {})).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def route(self) -> None:
        parts = split(self.path)
        path, query = parts.path, parse_qs(parts.query)
        size = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(size, 1 << 20)) if size else b""
        if path == "/graphql":
            wanted = body.decode("utf-8", "replace") + " ".join(query.get("query", []))
            reply = _SCHEMA if "__schema" in wanted else {"data": {"__typename": "Query"}} if "__typename" in wanted else {"errors": [{"message": "Must provide query string."}]}
            return self.answer(200 if "errors" not in reply else 400, JSON, json.dumps(reply).encode())
        if path == "/produk":
            number = re.sub(r"\D", "", (query.get("id") or ["0"])[0]) or "0"
            return self.answer(200, HTML, _page(f"Produk {number}", f'<h1>Produk {number}</h1><form action="/cari"><input name="q"></form><a href="/produk?id={int(number) + 1 if int(number) < 9 else 1}">Berikutnya</a>'))
        if path == "/keluar":
            return self.answer(302, HTML, b"", {"Location": "/masuk"})
        if path in ("/admin", "/blog", "/dokumen", "/cadangan"):
            return self.answer(301, HTML, b"", {"Location": path + "/"})
        if path not in PAGES:
            return self.answer(404, HTML, b"<title>404</title><h1>Halaman tidak ada</h1>")
        status, kind, make = PAGES[path]
        headers = {}
        if path == "/":
            headers["Set-Cookie"] = "sesi=1a2b3c4d5e6f; Path=/"
        if path.startswith("/api/") and (origin := self.headers.get("Origin")):
            headers |= {"Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"}
        self.answer(status, kind, make().replace(b"{here}", f"http://{self.headers.get('Host', '')}".encode()), headers)

    do_GET = do_HEAD = do_POST = route

    def do_OPTIONS(self) -> None:
        self.answer(204, TEXT, b"", {"Allow": "GET, HEAD, POST, OPTIONS, TRACE"})

    def do_TRACE(self) -> None:
        self.answer(200, "message/http", f"{self.requestline}\r\n{self.headers}".encode())


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exc_info()[1], OSError):  # a visitor may hang up early
            super().handle_error(request, client_address)


def start(port: int = 0, quiet: bool = True) -> Server:
    """Serves the shop in the background; `server.server_port` tells the port."""
    server = Server(("127.0.0.1", port), type("Handler", (Shop,), {"quiet": quiet}))
    threading.Thread(target=server.serve_forever, daemon=True, name="toko-emas").start()
    return server
