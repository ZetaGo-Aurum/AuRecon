# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Old addresses and registrations, from sources that answer as they do in real life."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable
from typing import Any

import pytest

from aurecon.core.http import Http, Response
from aurecon.core.models import ScanResult
from aurecon.modules import domain

from .conftest import scan

CDX = """http://www.example.com:80/
https://www.example.com/produk/1?id=7&sort=asc
https://www.example.com/produk/2?id=8&sort=desc
https://www.example.com/produk/3?id=9&sort=asc
https://www.example.com/produk/4?id=10&sort=asc
https://www.example.com/foto/a.jpg
https://old.example.com/backup/site.tar.gz
https://old.example.com:8443/admin%20lama/
https://evil.example.net/example.com
http://[broken
javascript:alert(1)
https://www.example.com/<script>
"""


def answers(monkeypatch: pytest.MonkeyPatch, table: dict[str, Callable[[str], tuple[int, str]]]) -> list[str]:
    asked: list[str] = []

    async def api(self: Http, url: str, **_: Any) -> Response:
        asked.append(url)
        for part, answer in table.items():
            if part in url:
                status, body = answer(url)
                return Response(url=url, final=url, status=status, body=body.encode())
        return Response(url=url, final=url, error="refused")

    monkeypatch.setattr(Http, "api", api)
    return asked


def archive(profile: str = "standard") -> ScanResult:
    return scan("example.com", "web", profile, only=["history"], skip=["resolve"])


def test_archives(monkeypatch: pytest.MonkeyPatch) -> None:
    asked = answers(
        monkeypatch,
        {
            "web.archive.org/cdx": lambda _: (200, CDX),
            "collinfo.json": lambda _: (200, json.dumps([{"id": "CC-1", "cdx-api": "https://index.commoncrawl.org/CC-1-index"}, {"id": "CC-2", "cdx-api": "https://index.commoncrawl.org/CC-2-index"}])),
            "CC-1-index": lambda _: (200, '{"url": "https://shop.example.com/cart?item=1"}\nnot json\n{"url": null}\n'),
            "urlscan.io": lambda _: (200, json.dumps({"results": [{"page": {"url": "https://www.example.com/login"}}, {"page": {}}]})),
        },
    )
    r = archive()
    urls = {a.value: a for a in r.of("url")}
    assert "https://old.example.com/backup/site.tar.gz" in urls and urls["https://old.example.com/backup/site.tar.gz"].data["juicy"]
    assert {"http://www.example.com/", "https://shop.example.com/cart?item=1", "https://www.example.com/login", "https://old.example.com:8443/admin%20lama/"} <= set(urls)
    assert sum("/produk/" in u for u in urls) == 3, "three examples of a template are enough"
    assert not any(re.search(r"jpg|evil|broken|script", u) for u in urls)
    assert {"id", "sort", "item"} <= {a.value for a in r.of("param")}
    assert {"www.example.com", "old.example.com", "shop.example.com"} <= {a.value for a in r.of("subdomain")}
    assert not any("CC-2" in u for u in asked), "one index is enough at this depth"
    assert r.modules["history"].status == "done"


@pytest.mark.parametrize("body", ["", "null", "[]", "[1]", '{"message": "no"}', '[{"cdx-api": 5}]', "<html>busy</html>"])
def test_archives_that_answer_rubbish(body: str, monkeypatch: pytest.MonkeyPatch) -> None:
    answers(monkeypatch, {"": lambda _: (200, body)})
    r = archive()
    assert r.modules["history"].status == "done" and not r.of("url")


def test_archives_that_are_down(monkeypatch: pytest.MonkeyPatch) -> None:
    answers(monkeypatch, {"web.archive.org": lambda _: (503, "busy")})
    r = archive()
    assert r.modules["history"].status == "done"
    warned = [text for _, level, _, text in r.log if level == "warn"]
    assert any("wayback" in t and "503" in t for t in warned) and any("commoncrawl" in t for t in warned)


# ---- registration ------------------------------------------------------------------

IANA = "domain:       EXAMPLE\nrefer:        whois.registry.example\n"
REGISTRY = """Domain Name: TOKO-EMAS.EXAMPLE
Registrar WHOIS Server: {next}
Registrar: Pendaftar Satu
Creation Date: 2019-03-04T05:06:07Z
Registry Expiry Date: 2020-03-04T05:06:07Z
Domain Status: clientTransferProhibited https://icann.org/epp
"""
REGISTRAR = "Registrant Organization: PT Emas\nRegistrar Abuse Contact Email: abuse@registrar.example\nRegistrar: Someone Else\n"


def registration(monkeypatch: pytest.MonkeyPatch, following: str) -> tuple[ScanResult, list[tuple[str, str]]]:
    """WHOIS as a chain of servers: IANA, the registry, the registrar."""
    asked: list[tuple[str, str]] = []
    pages = {"whois.iana.org": IANA, "whois.registry.example": REGISTRY.format(next=following), "whois.registrar.example": REGISTRAR}

    async def connect(server: str, port: int) -> tuple[Any, Any]:
        assert port == 43
        reader = asyncio.StreamReader()

        class Writer:
            def write(self, question: bytes) -> None:
                asked.append((server, question.decode().strip()))
                reader.feed_data(pages[server].encode())
                reader.feed_eof()

            def close(self) -> None:
                pass

        return reader, Writer()

    answers(monkeypatch, {"rdap.org": lambda _: (404, "")})
    monkeypatch.setattr(domain.asyncio, "open_connection", connect)
    return scan("toko-emas.example", "web", only=["whois"]), asked


def test_whois_where_rdap_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    r, asked = registration(monkeypatch, "whois.registrar.example")
    info = r.assets["domain:toko-emas.example"].data["registration"]
    assert (info["registrar"], info["owner"], info["abuse"]) == ("Pendaftar Satu", "PT Emas", "abuse@registrar.example")
    assert info["created"] == "2019-03-04T05:06:07Z" and info["status"] == ["clientTransferProhibited"] and info["source"] == "WHOIS whois.registry.example"
    assert asked == [("whois.iana.org", "example"), ("whois.registry.example", "toko-emas.example"), ("whois.registrar.example", "toko-emas.example")]
    assert [f.id for f in r.findings.values()] == ["domain-expiring"]


@pytest.mark.parametrize("trap", ["127.0.0.1", "192.168.1.1", "localhost", "router.lan"])
def test_whois_never_leads_home(trap: str, monkeypatch: pytest.MonkeyPatch) -> None:
    r, asked = registration(monkeypatch, trap)
    assert len(asked) == 2 and r.assets["domain:toko-emas.example"].data["registration"]["registrar"] == "Pendaftar Satu"
