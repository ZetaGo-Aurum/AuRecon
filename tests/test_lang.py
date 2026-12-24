# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Twelve languages: complete, with the right plurals, and nothing they break."""

from __future__ import annotations

import io
import json
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from aurecon.core import findings, i18n
from aurecon.core.i18n import LANGUAGES, T, catalogue, fill, set_language, tr
from aurecon.core.models import Asset, Finding, ScanResult, Severity
from aurecon.guide import read, topics
from aurecon.report import export, html
from aurecon.ui import render
from aurecon.ui.theme import console
from tests.conftest import Shell, script

OTHERS = [code for code in LANGUAGES if code != "en"]


@pytest.fixture
def result() -> ScanResult:
    r = ScanResult("example.org", "web", started=1.0, finished=2.0, status="done")
    for a in (Asset("domain", "example.org"), Asset("site", "https://example.org", "domain:example.org", {"probe"}, {"status": 200, "title": "Home"})):
        r.assets[a.key] = a
    for f in (Finding("dns-axfr", Severity.HIGH, "domain:example.org", "axfr", "ns1", {"server": "ns1.example.org", "count": 1}), Finding("tls-expiring", Severity.LOW, "site:https://example.org", "tls", "", {"days": 3})):
        r.findings[f.key] = f
    return r


def test_twelve_languages_and_all_complete(capsys: pytest.CaptureFixture[str]) -> None:
    assert len(LANGUAGES) == 12 and {"en", "ja", "ar", "es", "id"} <= LANGUAGES.keys()
    assert script("lang").main([]) == 0, capsys.readouterr().out


@pytest.mark.parametrize(("code", "expected"), [
    ("en", ["0 pages", "1 page", "3 pages"]),
    ("de", ["0 Seiten", "1 Seite", "3 Seiten"]),
    ("es", ["0 páginas", "1 página", "3 páginas"]),
    ("fr", ["0 page", "1 page", "3 pages"]),
    ("pt", ["0 página", "1 página", "3 páginas"]),
    ("ru", ["страниц: 0", "страниц: 1", "страниц: 3"]),
])  # fmt: skip
def test_plurals(code: str, expected: list[str]) -> None:
    set_language(code)
    assert [tr("{count} pages", count=n) for n in (0, 1, 3)] == expected


def test_no_placeholder_is_left_over() -> None:
    """Fills every translation the way the program does, once with one and once with many."""
    for code in LANGUAGES:
        for en, there in catalogue(code).items():
            names = re.findall(r"\{(\w+)\}", en)
            for value in ("1", "2"):
                text = fill(code, there, dict.fromkeys(names, value))
                assert "{" not in text and "|" not in text.replace("HOST|/PATH", ""), (code, there)


def test_values_keep_their_braces() -> None:
    assert fill("en", "{name} is public", {"name": "{x:y|z}"}) == "{x:y|z} is public"
    assert fill("de", "{name}: {other}", {"name": "a"}) == "a: {other}", "a name without a value stays"


@pytest.mark.parametrize(("name", "code"), [
    ("ja", "ja"), ("ja_JP.UTF-8", "ja"), ("Japanese", "ja"), ("日本語", "ja"), ("zh-Hans-CN", "zh"), ("pt_BR", "pt"), ("in_ID", "id"), ("AR", "ar"), ("tlh", ""), ("", ""),
])  # fmt: skip
def test_names_of_languages(name: str, code: str) -> None:
    assert i18n.find(name) == code


def test_english_unless_chosen(sh: Shell, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AURECON_LANG", "LC_ALL", "LC_MESSAGES"):
        monkeypatch.delitem(sh.env, name, raising=False)
    monkeypatch.setitem(sh.env, "LANG", "ja_JP.UTF-8")

    def run(*args: str) -> str:
        import subprocess
        import sys

        return subprocess.run([sys.executable, "-m", "aurecon", *args], env=sh.env, capture_output=True, encoding="utf-8", check=True).stdout

    assert "Examples" in run("--help"), "a Japanese system still gets English"
    assert "例" in run("--lang", "ja", "--help")
    run("config", "set", "general.language", "auto")
    assert "例" in run("--help"), "auto follows the system"
    run("config", "set", "general.language", "Español")
    assert "Ejemplos" in run("--help")
    run("config", "unset", "general.language")
    assert "Examples" in run("--help")


def test_the_offer_is_in_the_language_of_the_system(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(i18n, "system", lambda: "ja")
    assert "F2" in i18n.offer("F2") and "日本語" in i18n.offer("F2")
    set_language("ja")
    assert i18n.offer("F2") == ""


def test_every_language_answers_on_the_command_line(sh: Shell) -> None:
    with ThreadPoolExecutor(4) as pool:
        pages = dict(zip(LANGUAGES, pool.map(lambda code: sh("--help", lang=code), LANGUAGES), strict=True))
    assert len(set(pages.values())) == 12
    for code, page in pages.items():
        set_language(code)
        assert tr("Examples") in page and "aurecon example.com -p deep -o report.html" in page


@pytest.mark.parametrize("code", LANGUAGES)
def test_reports_and_guide(code: str, result: ScanResult, tmp_path: Path) -> None:
    set_language(code)
    for ending in export.FORMATS:
        path = export.write(result, tmp_path / f"r.{ending}")
        assert path.stat().st_size > 100
    page = (tmp_path / "r.html").read_text("utf-8")
    assert f'<html lang="{code}"' in page and ('dir="rtl"' in page) == (code == "ar")
    words = json.loads(re.search(r'<script type="application/json" id="words">(.*?)</script>', page, re.S)[1])  # type: ignore[index]
    assert (words["text"].get("Search findings", "Search findings") != "Search findings") == (code != "en")
    screen = console(file=io.StringIO(), width=70)
    render.report(screen, result, details=True)
    text = str(screen.file.getvalue())  # type: ignore[attr-defined]
    assert "example.org" in text and "{" not in text and "ns1.example.org" in text
    assert len(topics()) == 9 and all(read(t.name) for t in topics())


@pytest.mark.parametrize("code", OTHERS)
def test_findings_are_translated(code: str) -> None:
    set_language(code)
    for name, entry in findings.CATALOGUE.items():
        for text in (entry.title, entry.about, entry.fix):
            assert isinstance(text, T) and (str(text) != text.en or not re.search(r"[a-z]{4}", text.en)), (code, name, text.en)


def test_texts_of_the_web_interface() -> None:
    assert len(html.texts()) > 100
    set_language("ar")
    assert html.root() == 'lang="ar" dir="rtl"'
