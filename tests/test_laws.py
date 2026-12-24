# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The list of laws: complete entries, names in every language, and its document."""

from __future__ import annotations

import json
from collections import Counter
from urllib.parse import urlsplit

import pytest

from aurecon.core import laws, legal
from aurecon.core.config import Config
from aurecon.core.i18n import LANGUAGES, set_language
from aurecon.core.targets import detect
from tests.conftest import ROOT, Shell, script


def test_covers_every_continent() -> None:
    countries = {x.place for x in laws.all_laws()} - laws.BODIES.keys()
    assert len(laws.all_laws()) >= 100 and len(countries) >= 90
    assert {x.region for x in laws.all_laws()} == laws.REGIONS.keys()
    assert {"JP", "ID", "SA", "ES", "US", "BR", "AU", "ZA", "DE", "IN", "CN"} <= countries
    assert laws.BODIES.keys() <= {x.place for x in laws.all_laws()}


def test_every_entry_can_be_read() -> None:
    for x in laws.all_laws():
        where = f"{x.place} {x.title}"
        assert x.title and (x.articles or x.note) and x.articles.keys() <= laws.TOPICS.keys(), where
        assert laws.english(x.place) != x.place, f"no name for {x.place}"
        link = urlsplit(x.url)
        assert link.scheme == "https" and "." in link.netloc and " " not in x.url, where
        assert x.lang in LANGUAGES or not x.lang, where
        assert x.english or not x.lang, f"{where}: a title in another language needs an English one"
        assert (x.short() or x.note) and x.cite(), where
    double = [k for k, n in Counter((x.place, x.title) for x in laws.all_laws()).items() if n > 1]
    assert not double


def test_the_document_is_up_to_date() -> None:
    laws_py = script("laws")
    assert laws_py.PAGE.read_text("utf-8") == laws_py.document(), "run: python scripts/laws.py"
    assert laws_py.PAGE == ROOT / "docs" / "LAWS.md"


@pytest.mark.parametrize("name", ["JP", "jp", "Japan", "Jepang", "Japón", "日本", "اليابان", "Япония", "일본"])
def test_a_country_by_any_name(name: str) -> None:
    assert laws.country(name) == "JP"
    assert {x.place for x in laws.find(name)} == {"JP"}


def test_names_in_every_language() -> None:
    for code in LANGUAGES:
        set_language(code)
        for place in {x.place for x in laws.all_laws()}:
            assert laws.country(laws.place_name(place)) == place, (code, place, laws.place_name(place))
        assert laws.grouped(laws.all_laws())


def test_words_topics_and_continents() -> None:
    assert {x.region for x in laws.find("europe")} == {"europe"}
    assert {x.title for x in laws.all_laws() if "research" in x.articles} <= {x.title for x in laws.find("research")}
    assert {x.place for x in laws.find("budapest")} >= {"COE"}
    assert laws.find("research europe") and len(laws.find("research europe")) < len(laws.find("research"))
    assert laws.find("xyzzy") == [] and len(laws.find("")) == len(laws.all_laws())
    assert laws.topic("licence") == "testers" and laws.topic("nothing") == ""


def test_members_of_the_union_share_its_laws() -> None:
    assert {x.place for x in laws.of_country("DE")} == {"DE", "EU"}
    assert {x.place for x in laws.of_country("CH")} == {"CH"}
    assert len(laws.EU) == 27


@pytest.mark.parametrize(("target", "place"), [
    ("example.co.id", "ID"), ("www.example.jp", "JP"), ("example.co.uk", "GB"), ("budi@example.de", "DE"), ("+6281234567890", "ID"),
    ("example.com", ""), ("example.ai", ""), ("example.io", ""), ("8.8.8.8", ""),
])  # fmt: skip
def test_where_a_target_belongs(target: str, place: str) -> None:
    assert laws.country_of(detect(target)) == place


def test_the_reminder_names_both_countries(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AURECON_GENERAL_REGION", "ID")
    text = legal.law(Config.load(), detect("example.jp"))
    assert "Japan" in text and "Indonesia" in text and "Pasal 332" in text
    assert laws.reminder("JP", "JP").count("Japan") == 1
    assert laws.reminder("", "XX") == "" and laws.reminder() == ""


def test_own_titles_in_ones_own_language() -> None:
    law = next(x for x in laws.all_laws() if x.place == "DE" and "access" in x.articles)
    assert law.name == law.english
    set_language("de")
    assert law.name == law.title != law.english


def test_the_command(sh: Shell) -> None:
    assert "Japan" in sh("laws", "japan") and "日本" in sh("laws", "japan", lang="ja")
    assert "https://" in sh("laws", "indonesia", "--details")
    found = json.loads(sh("laws", "research", "--json"))
    assert found and all({"place", "title", "articles", "url"} <= x.keys() for x in found)
    sh("laws", "xyzzy", code=1)
