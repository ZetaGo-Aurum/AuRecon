# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The front page of the package repositories, in twelve languages like everything else."""

from __future__ import annotations

import json
import re
from html.parser import HTMLParser

import pytest

from aurecon.core import laws
from aurecon.core.i18n import LANGUAGES

from .conftest import ROOT

FILES = ROOT / "packaging/files"
pytestmark = pytest.mark.skipif(not FILES.exists(), reason="only in a checkout")


class Texts(HTMLParser):
    """name -> (English text, how many links and commands are in it)"""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.found: dict[str, tuple[str, int]] = {}
        self.name, self.depth = "", 0
        self.feed(page)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.name:
            self.depth += 1
            text, count = self.found[self.name]
            self.found[self.name] = (text, count + (self.depth == 1))
        elif name := dict(attrs).get("data-t"):
            self.name = name
            self.found[name] = ("", 0)

    def handle_endtag(self, tag: str) -> None:
        if self.name and not self.depth:
            self.name = ""
        elif self.name:
            self.depth -= 1

    def handle_data(self, data: str) -> None:
        if self.name:
            text, count = self.found[self.name]
            self.found[self.name] = (text + data, count)


def test_every_text_in_every_language() -> None:
    page = (FILES / "index.html").read_text("utf-8")
    words = json.loads((FILES / "front.json").read_text("utf-8"))
    english = Texts(page).found
    assert len(english) > 12 and "newest release" in english["zip"][0]
    assert {code: x["name"] for code, x in words.items()} | {"en": "English"} == {code: x.name for code, x in LANGUAGES.items()}
    for code, own in words.items():
        assert set(own) == {*english, "name", "copy", "copied", "language"}, code
        for name, (_, count) in english.items():
            assert sorted(re.findall(r"\{(\d)", own[name])) == [str(i) for i in range(count)], (code, name)


def test_the_number_of_countries_is_the_same_everywhere() -> None:
    count = len({x.place for x in laws.all_laws() if x.place not in laws.BODIES})
    words = json.loads((FILES / "front.json").read_text("utf-8"))
    for place in (*(own["law"] for own in words.values()), *((ROOT / name).read_text("utf-8") for name in ("README.md", "README.id.md", "packaging/files/index.html"))):
        assert re.search(rf"(?<!\d){count}(?!\d)", place), place[:200]
