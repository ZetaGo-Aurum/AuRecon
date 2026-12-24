# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""TLS against servers of our own, with certificates made on the spot."""

from __future__ import annotations

import shutil
import ssl
import subprocess
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from aurecon.core.models import Finding, ScanResult

from .conftest import scan

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl makes the certificates")
Serve = Callable[..., int]


class Page(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"Au")

    def log_message(self, *args: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: object) -> None:
        pass  # half of the questions are meant to fail


@pytest.fixture
def serve(tmp_path: Path) -> Iterator[Serve]:
    running: list[Server] = []

    def start(names: str, bits: int, digest: str, newest: ssl.TLSVersion, ciphers: str) -> int:
        config = tmp_path / f"{len(running)}.cnf"
        config.write_text(f"[req]\nprompt = no\ndistinguished_name = who\nx509_extensions = more\n[who]\nO = Toko Emas\nCN = toko\n[more]\nsubjectAltName = {names}\n")
        cert, key = config.with_suffix(".crt"), config.with_suffix(".key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", f"rsa:{bits}", f"-{digest}", "-nodes", "-days", "90", "-config", config, "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=60)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.set_ciphers(ciphers)
        tls.load_cert_chain(cert, key)
        tls.minimum_version, tls.maximum_version = ssl.TLSVersion.TLSv1_2, newest
        server = Server(("127.0.0.1", 0), Page)
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        running.append(server)
        return server.server_port

    yield start
    for server in running:
        server.shutdown()
        server.server_close()


def look(host: str, port: int) -> tuple[ScanResult, dict[str, Finding]]:
    # No port scan: the machine may run other servers, with certificates of their own.
    r = scan(host, "web", only=["probe", "tls"], skip=["ports"], options={"url": f"https://{host}:{port}/"})
    assert [a.value for a in r.of("site")] == [f"https://{host}:{port}"]
    return r, {f.id: f for f in r.findings.values() if f.id.startswith("tls-")}


def test_an_old_server(serve: Serve) -> None:
    port = serve("IP:127.0.0.1", 1024, "sha1", ssl.TLSVersion.TLSv1_2, "AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")
    r, found = look("127.0.0.1", port)
    # Whether "self-signed" comes on top depends on what the local OpenSSL minds first.
    assert set(found) - {"tls-untrusted"} == {"tls-weak-key", "tls-no13", "tls-weak-cipher"}
    assert "1024" in found["tls-weak-key"].vars["detail"] and "SHA1" in found["tls-weak-key"].vars["detail"]
    assert found["tls-weak-cipher"].vars["name"] == "no forward secrecy"
    cert = next(iter(r.of("cert")))
    assert cert.data["organisation"] == "Toko Emas" and cert.data["names"] == ["127.0.0.1"] and 88 <= cert.data["days"] <= 90
    assert next(iter(r.of("site"))).data["tls_versions"] == ["TLS 1.2"]


def test_a_modern_server(serve: Serve) -> None:
    port = serve("DNS:localhost", 2048, "sha256", ssl.TLSVersion.TLSv1_3, "ECDHE+AESGCM")
    r, found = look("localhost", port)
    assert set(found) == {"tls-untrusted"}, "nobody vouches for it, the rest is fine"
    assert next(iter(r.of("site"))).data["tls_versions"] == ["TLS 1.2", "TLS 1.3"]


def test_a_certificate_for_somebody_else(serve: Serve) -> None:
    port = serve("DNS:other.example, DNS:*.other.example", 2048, "sha256", ssl.TLSVersion.TLSv1_3, "ECDHE+AESGCM")
    _, found = look("localhost", port)
    assert set(found) == {"tls-name"} and found["tls-name"].vars["host"] == "localhost"
