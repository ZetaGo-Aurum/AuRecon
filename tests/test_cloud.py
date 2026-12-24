# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Storage buckets a site links to. The providers are fakes: no test asks a real one."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from aurecon.core.dns import Resolver
from aurecon.core.http import Http, Response
from aurecon.core.models import ScanResult
from aurecon.core.scan import Context, Scan
from aurecon.modules.cloud import cloud, judge
from aurecon.modules.scripts import BUCKETS

OPEN = "<ListBucketResult><Name>x</Name><Contents><Key>foto/a.jpg</Key></Contents><Contents><Key>cadangan.sql</Key></Contents></ListBucketResult>"
AWAY = "<Error><Code>PermanentRedirect</Code><Endpoint>toko-jauh.s3.eu-west-1.amazonaws.com</Endpoint></Error>"
ANSWERS = {
    "https://toko-foto.s3.amazonaws.com/": (200, OPEN),
    "https://toko-tutup.s3.amazonaws.com/": (403, "<Error><Code>AccessDenied</Code></Error>"),
    "https://toko-hilang.s3.amazonaws.com/": (404, "<Error><Code>NoSuchBucket</Code></Error>"),
    "https://toko-jauh.s3.amazonaws.com/": (301, AWAY),
    "https://toko-jauh.s3.eu-west-1.amazonaws.com/": (200, OPEN),
    "https://storage.googleapis.com/toko-arsip": (200, '{"items": [{"name": "faktur.pdf"}]}'),
}


def look(monkeypatch: pytest.MonkeyPatch, buckets: list[tuple[str, str]], **options: Any) -> tuple[ScanResult, list[str]]:
    asked: list[str] = []

    async def api(self: Http, url: str, **_: Any) -> Response:
        asked.append(url.partition("?")[0])
        status, body = ANSWERS[asked[-1]]
        return Response(url=url, final=url, status=status, body=body.encode())

    monkeypatch.setattr(Http, "api", api)

    async def go() -> ScanResult:
        s = Scan("toko-emas.example", "web", options=options)
        s.http = Http(s.cfg, s.scope)
        s.dns = Resolver(s.cfg, s.http)
        ctx = Context(s, "cloud")
        for provider, name in buckets:
            ctx.add("bucket", f"{provider}: {name}", provider=provider, name=name)
        await cloud(ctx)
        await s.http.close()
        return s.result

    return asyncio.run(go()), asked


def test_what_a_bucket_shows(monkeypatch: pytest.MonkeyPatch) -> None:
    named = [("Amazon S3", n) for n in ("toko-foto", "toko-tutup", "toko-hilang", "toko-jauh")]
    r, _ = look(monkeypatch, [*named, ("Google Cloud Storage", "toko-arsip"), ("Azure Blob", "tokoemas")])
    states = {a.data["name"]: a.data.get("state") for a in r.of("bucket")}
    assert states == {"toko-foto": "open", "toko-tutup": "private", "toko-hilang": "missing", "toko-jauh": "open", "toko-arsip": "open", "tokoemas": None}
    assert sorted((f.id, f.asset.rpartition(" ")[2]) for f in r.findings.values()) == [("bucket-public", "toko-arsip"), ("bucket-public", "toko-foto"), ("bucket-public", "toko-jauh"), ("takeover", "toko-hilang")]
    assert r.assets["bucket:Amazon S3: toko-foto"].data["files"] == ["foto/a.jpg", "cadangan.sql"]


def test_only_buckets_the_site_names_and_none_that_are_excluded(monkeypatch: pytest.MonkeyPatch) -> None:
    _, asked = look(monkeypatch, [])
    assert not asked, "no guessing"
    _, asked = look(monkeypatch, [("Amazon S3", "toko-foto"), ("Amazon S3", "toko-jauh")], exclude=["toko-foto.s3.amazonaws.com", "*.eu-west-1.amazonaws.com"])
    assert asked == ["https://toko-jauh.s3.amazonaws.com/"]
    _, asked = look(monkeypatch, [("Amazon S3", "x/../y"), ("Amazon S3", "a?b"), ("Nobody", "toko-foto")])
    assert not asked, "a name that is none is not put into an address"


@pytest.mark.parametrize(
    ("text", "provider", "name"),
    [
        ('src="https://toko-foto.s3.ap-southeast-3.amazonaws.com/a.jpg"', "Amazon S3", "toko-foto"),
        ("//s3.amazonaws.com/toko-foto/a.jpg", "Amazon S3", "toko-foto"),
        ("https://storage.googleapis.com/toko-arsip/x", "Google Cloud Storage", "toko-arsip"),
        ('storageBucket: "toko-emas.appspot.com"', "Firebase Storage", "toko-emas.appspot.com"),
        ("https://tokoemas.blob.core.windows.net/x", "Azure Blob", "tokoemas"),
        ("https://foto.sgp1.cdn.digitaloceanspaces.com/x", "DigitalOcean Spaces", "foto.sgp1"),
        ("https://foto.oss-ap-southeast-5.aliyuncs.com/x", "Alibaba OSS", "foto.oss-ap-southeast-5"),
        ("https://foto.nos.wjv-1.neo.id/x", "Biznet Gio NOS", "foto"),
    ],
)
def test_names_in_pages(text: str, provider: str, name: str) -> None:
    assert [(p, n) for p, pattern in BUCKETS for n in pattern.findall(text)] == [(provider, name)]


def test_a_page_that_only_looks_like_a_list() -> None:
    assert judge(200, "<html>items</html>") == ("unknown", [])
    assert judge(500, "") == ("unknown", [])
