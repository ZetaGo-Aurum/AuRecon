# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""A whole scan of the practice shop, with the native engine and without it."""

from __future__ import annotations

from collections.abc import Iterator

import pytest

from aurecon import demo
from aurecon.core.engine import Engine
from aurecon.core.models import ScanResult
from aurecon.core.score import score

from .conftest import scan

# Everything the shop does wrong, and how bad it is.
MISTAKES = {
    "exposed-env": "CRITICAL", "exposed-database": "CRITICAL", "exposed-git": "HIGH", "exposed-config": "HIGH", "exposed-backup": "HIGH", "secret": "HIGH",
    "login-plain": "HIGH", "cors-reflect": "HIGH", "directory-listing": "MEDIUM", "error-leak": "MEDIUM", "exposed-info": "MEDIUM", "http-plain": "MEDIUM", "meta-location": "MEDIUM",
    "csp-missing": "LOW", "frame-missing": "LOW", "graphql-introspection": "LOW", "meta-person": "LOW", "source-map": "LOW", "trace-enabled": "LOW", "cookie-httponly": "LOW",
    "cookie-samesite": "INFO", "api-docs": "INFO", "nosniff-missing": "INFO", "referrer-missing": "INFO", "public-key": "INFO", "robots-hint": "INFO", "server-version": "INFO",
}  # fmt: skip


@pytest.fixture(scope="module", params=["native", "python"])
def result(request: pytest.FixtureRequest, shop: str) -> Iterator[ScanResult]:
    if request.param == "native" and not Engine().native:
        pytest.skip("aurecon-engine is not built")
    with pytest.MonkeyPatch.context() as patch:
        if request.param == "python":
            patch.setenv("AURECON_ENGINE", "off")
        yield scan("127.0.0.1", "web", options={"url": f"{shop}/"}, skip=["advisories"])


def test_every_module_finishes(result: ScanResult) -> None:
    assert {n: m.note for n, m in result.modules.items() if m.status != "done"} == {}


def test_every_mistake_is_found_once_known(result: ScanResult) -> None:
    found = {f.id: f.severity.name for f in result.findings.values()}
    assert found == MISTAKES


def test_score_is_as_bad_as_it_should_be(result: ScanResult) -> None:
    assert score(result).grade == "F"


def test_structure(result: ScanResult, shop: str) -> None:
    def values(kind: str) -> set[str]:
        return {a.value.removeprefix(shop) for a in result.of(kind)}

    # Linked, only in the sitemap, only in robots.txt, only guessable.
    assert {"/", "/tentang", "/blog/emas-24-karat", "/promo-rahasia", "/cadangan/", "/masuk", "/bayar"} <= values("url")
    assert {"/dokumen/laporan.pdf", "/dokumen/harga.docx", "/foto/toko.jpg"} <= values("document")
    # From JavaScript, from a source map, from OpenAPI, from GraphQL.
    assert {"/api/v1/orders", "/api/v1/admin/export", "/api/v1/products", "/api/v1/products/{}", "/graphql#mutation.hapusPesanan"} <= values("endpoint")
    assert {"id", "warna", "q", "sandi", "limit"} <= values("param")
    assert "C" not in values("param"), "the sort links of a directory listing are not parameters"
    assert {"Apache", "PHP", "jQuery", "WordPress"} <= values("tech")
    assert "halo@toko-emas.example" in values("email")
    assert any(a.data.get("network") == "GitHub" for a in result.of("account"))


def test_details(result: ScanResult, shop: str) -> None:
    photo = result.get("document", f"{shop}/foto/toko.jpg")
    assert photo and photo.data["gps"] == [-6.175417, 106.827194]
    word = result.get("document", f"{shop}/dokumen/harga.docx")
    assert word and "KASIR-01" in word.data["people"]
    env = next(f for f in result.findings.values() if f.id == "exposed-env")
    assert "DB_PASSWORD" in env.vars["keys"] and demo.FAKE["env"] not in str(env)
    folder = result.get("url", f"{shop}/cadangan/")
    assert folder and folder.data["status"] == 200 and "skipped" not in folder.data
    for secret in result.of("secret"):
        assert "•" in secret.value, "secrets are masked by default"


def test_passive_profile_sends_nothing(shop: str) -> None:
    r = scan("127.0.0.1", "web", "passive", options={"url": f"{shop}/"}, skip=["advisories"])
    assert not r.of("url") and not r.of("site")


def test_quick_profile_guesses_nothing(shop: str) -> None:
    r = scan("127.0.0.1", "web", "quick", options={"url": f"{shop}/"}, skip=["advisories"])
    assert r.of("url") and not {"dirs", "exposure", "ports"} & set(r.modules)
    assert "exposed-env" not in {f.id for f in r.findings.values()}
