# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Reports carry text from hostile sites into browsers, wikis and spreadsheets."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from aurecon.core.i18n import set_language
from aurecon.core.models import Asset, Finding, ScanResult, Severity
from aurecon.core.store import Store, diff
from aurecon.report import export
from aurecon.report.tree import build, lines

EVIL = "</script><script>alert(1)</script><!--<img src=x onerror=alert(2)>"


@pytest.fixture
def hostile() -> ScanResult:
    r = ScanResult("evil.example", "web", finished=2.0, status="done")
    r.started = 1.0

    def add(kind: str, value: str, parent: str | None = None, **data: object) -> Asset:
        a = Asset(kind, value, parent, {"test"}, dict(data))
        r.assets[a.key] = a
        return a

    root = add("domain", "evil.example")
    site = add("site", "https://evil.example", root.key, status=200, title=EVIL, server="=cmd|' /C calc'!A0")
    page = add("url", f"https://evil.example/a/{EVIL}", site.key, status=200, title="*bold* [x](javascript:alert(3)) | cell", redirect="javascript:alert(4)")
    add("email", "=HYPERLINK(\"http://evil.example\")@evil.example", site.key)
    add("param", "+1+1", site.key)
    for f in (
        Finding("exposed-git", Severity.HIGH, page.key, "test", f"{EVIL} `code` ``` ~~~", {"kind": EVIL}),
        Finding("from-a-plugin", Severity.LOW, site.key, "test", "\u2028\u2029", {"about": EVIL, "fix": "-"}),
    ):
        r.findings[f.key] = f
    return r


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.seen.append((tag, dict(attrs)))


def test_html_cannot_be_broken_out_of(hostile: ScanResult) -> None:
    text = export.as_html(hostile)
    tags = Tags()
    tags.feed(text)
    assert [t for t, _ in tags.seen].count("script") == 3, "texts, data and code"
    assert not {"img", "iframe", "link"} & {t for t, _ in tags.seen}
    assert not [a for _, attrs in tags.seen for a in attrs if a.startswith("on")]
    blob = re.search(r'<script type="application/json" id="data">(.*?)</script>', text, re.S)
    assert blob and "<" not in blob[1] and "\u2028" not in blob[1]
    data = json.loads(blob[1])
    assert any(EVIL in a["value"] for a in data["assets"]), "nothing is lost either"


def test_html_policy_allows_only_its_own_code(hostile: ScanResult) -> None:
    text = export.as_html(hostile)
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', text)
    assert policy and "default-src 'none'" in policy[1] and "unsafe" not in policy[1] and "http" not in policy[1]
    for tag in ("style", "script"):
        body = re.findall(rf"<{tag}>(.*?)</{tag}>", text, re.S)
        assert len(body) == 1
        assert f"{tag}-src 'sha256-{base64.b64encode(hashlib.sha256(body[0].encode()).digest()).decode()}'" in policy[1]


def test_html_reads_without_javascript(hostile: ScanResult) -> None:
    text = export.as_html(hostile)
    plain = re.search(r"<noscript><pre>(.*?)</pre></noscript>", text, re.S)
    assert plain and "&lt;script&gt;" in plain[1] and "<script" not in plain[1] and "evil.example" in plain[1]


def test_csv_holds_no_formulas(hostile: ScanResult) -> None:
    rows = list(csv.reader(io.StringIO(export.as_csv(hostile))))
    assert len(rows) == 1 + 2 + 5 and {len(row) for row in rows} == {8}
    assert not [c for row in rows for c in row if c[:1] in ("=", "+", "-", "@", "\t", "\r")]


def test_markdown_shows_text_as_text(hostile: ScanResult) -> None:
    from markdown_it import MarkdownIt

    text = export.as_markdown(hostile)
    page = MarkdownIt("commonmark").enable("table").render(text)  # raw HTML allowed: the worst reader
    tags = Tags()
    tags.feed(page)
    assert not {"script", "img"} & {t for t, _ in tags.seen}
    assert [t for t, _ in tags.seen].count("em") == 1, "only the footer"
    assert not [a for t, a in tags.seen if t == "a" and not str(a.get("href", "")).startswith("https://")]


def test_sarif(hostile: ScanResult) -> None:
    run = json.loads(export.as_sarif(hostile))["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [x["id"] for x in rules] == ["exposed-git", "from-a-plugin"]
    assert "{" not in json.dumps([x["shortDescription"] for x in rules]).replace('{"text"', "")
    assert all(run["results"][i]["ruleIndex"] == i and run["results"][i]["locations"] for i in range(2))
    assert float(rules[0]["properties"]["security-severity"]) == 8.0


def test_json_goes_back_in(hostile: ScanResult) -> None:
    raw = json.loads(export.as_json(hostile))
    again = ScanResult.from_dict(raw)
    assert set(again.assets) == set(hostile.assets) and set(again.findings) == set(hostile.findings)
    kinds = [json.loads(x)["type"] for x in export.as_jsonl(hostile).splitlines()]
    assert kinds == ["scan", *["asset"] * 5, *["finding"] * 2]


def test_terminal_text_has_no_control_characters() -> None:
    r = ScanResult("evil.example", "web")
    for a in (Asset("domain", "evil.example"), Asset("site", "https://evil.example", "domain:evil.example", data={"title": "\x1b]0;owned\x07\x1b[31mred\u202e"})):
        r.assets[a.key] = a
    text = "\n".join(lines(build(r)))
    assert "owned" in text and not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u202e]", text)


def test_write_picks_the_format(hostile: ScanResult, tmp_path: Path) -> None:
    for name in export.FORMATS:
        assert export.write(hostile, tmp_path / "new folder" / f"r.{name}").stat().st_size > 100
    assert export.format_of("a.htm") == "html" and export.format_of("a.exe") is None


def test_both_languages(hostile: ScanResult) -> None:
    for lang, word in (("en", "Fix:"), ("id", "Perbaikan:")):
        set_language(lang)
        assert word in export.as_markdown(hostile) and f'<html lang="{lang}">' in export.as_html(hostile)


def test_history_and_difference(hostile: ScanResult, tmp_path: Path) -> None:
    store = Store(tmp_path / "h.db")
    for name in ("one", "two"):
        r = ScanResult.from_dict(json.loads(json.dumps(hostile.to_dict())))
        r.id = {"one": "aaaaaaaaaaaa", "two": "bbbbbbbbbbbb"}[name]
        r.started += len(name) if name == "one" else 100
        if name == "two":
            r.assets.pop("param:+1+1")
            r.assets["param:new"] = Asset("param", "new", None, {"test"})
        from aurecon.core.models import ModuleState

        r.modules["test"] = ModuleState("test", "done")
        store.save(r)
    new = store.load("bbb")
    assert new
    old = store.previous(new)
    assert old and old.id.startswith("aaa")
    change = diff(old, new)
    assert [a.value for a in change["added"]] == ["new"] and [a.value for a in change["removed"]] == ["+1+1"]
    assert not change["new_findings"] and not change["fixed_findings"]
    assert store.delete(old.id) and not store.delete(old.id) and store.load("last").id == new.id  # type: ignore[union-attr]
