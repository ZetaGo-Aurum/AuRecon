# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""What the manual promises has to work, in every language it is written in."""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterator
from pathlib import Path

import click
import pytest

from aurecon.cli import cli
from aurecon.core.config import SETTINGS
from aurecon.core.i18n import LANGUAGES
from aurecon.guide import HERE

from .conftest import Shell

PAGES = [p.name for p in sorted((HERE / "en").glob("*.md"))]
WRITTEN = sorted(p.name for p in HERE.iterdir() if (p / PAGES[0]).is_file())
BLOCK = re.compile(r"^```(\w*)\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def page(code: str, name: str) -> str:
    return (HERE / code / name).read_text("utf-8")


def commands(text: str) -> Iterator[list[str]]:
    """Every call of aurecon, without its first word."""
    for language, block in BLOCK.findall(text):
        for line in block.splitlines() if not language else ():
            for part in line.partition("  #")[0].split("|"):
                words = shlex.split(part)
                if words[:1] == ["aurecon"]:
                    yield words[1:]
    prose = BLOCK.sub("", text)
    for call in re.findall(r"`aurecon ([^`]+)`", prose):
        yield shlex.split(call)


def shape(text: str) -> dict[str, object]:
    prose = BLOCK.sub("", text)
    return {
        "headings": [len(x) for x in re.findall(r"^(#+) ", prose, re.MULTILINE)],
        "rows": len(re.findall(r"^\|", prose, re.MULTILINE)),
        "points": len(re.findall(r"^- ", prose, re.MULTILINE)),
        "blocks": [language for language, _ in BLOCK.findall(text)],
        "options": [[w.partition("=")[0] for w in words if w.startswith("-") and len(w) > 1] for words in commands(text)],
        "links": re.findall(r"https?://[^\s)`,]+", prose),
    }


@pytest.mark.parametrize("code", WRITTEN)
def test_every_command_exists(code: str) -> None:
    for name in PAGES:
        for words in commands(page(code, name)):
            while words[:1] == ["--lang"]:
                assert words[1] in LANGUAGES
                words = words[2:]
            command: click.Command = cli.commands.get(words[0] if words else "", cli.commands["scan"])
            if isinstance(command, click.Group) and len(words) > 1:
                if words[0] == "config" and len(words) > 2:
                    assert any(k == words[2] or k.endswith("." + words[2]) for k in SETTINGS), f"{code}/{name}: no setting {words[2]}"
                command = command.commands[words[1]]
            known = {o for p in (*command.params, *cli.params) for o in (*p.opts, *p.secondary_opts)} | {"--help"}
            for w in words:
                if w.startswith("-") and w != "-":
                    assert w.partition("=")[0] in known, f"{code}/{name}: {' '.join(words)}"


@pytest.mark.parametrize("code", WRITTEN)
@pytest.mark.parametrize("name", PAGES)
def test_translations_follow_the_english_page(code: str, name: str) -> None:
    assert shape(page(code, name)) == shape(page("en", name))


@pytest.mark.parametrize("code", WRITTEN)
def test_the_plugin_of_the_guide_runs(code: str, sh: Shell, shop: str) -> None:
    blocks = [block for language, block in BLOCK.findall(page(code, "08-plugins.md")) if language == "python"]
    assert len(blocks) == 2
    for block in blocks:
        compile(block, code, "exec")
    folder = sh.home / "data" / "plugins"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "robots.py").write_text(blocks[0], "utf-8")
    assert f"{shop}/admin/" in sh(shop, "-p", "quick", "--only", "robots", "--print", "url").splitlines(), sh.err
    assert Path(folder, "robots.py").exists()
