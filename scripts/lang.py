#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Finds every text AuRecon shows and checks the translations in src/aurecon/lang.

    python scripts/lang.py                    state of every language
    python scripts/lang.py todo ja            texts without a translation, as JSON
    python scripts/lang.py add ja FILE        takes over {"English": "translation"} from FILE

A new language: add it to LANGUAGES in core/i18n.py, then translate the output
of `todo`. Placeholders like {count} stay as they are, in any order; to choose
between singular and plural, write `{count} Seite{count:|n}`.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "aurecon"
sys.path.insert(0, str(ROOT / "src"))

from aurecon.core import laws  # noqa: E402
from aurecon.core.i18n import FOLDER, LANGUAGES  # noqa: E402
from aurecon.report import html  # noqa: E402

HOLES = re.compile(r"\{(\w*)\}")
FORMS = re.compile(r"\{(\w+):[^{}|]*\|[^{}|]*\}")  # {count:singular|plural}, only in translations
# Calls whose text comes from the data below instead of from the code.
FROM_DATA = {"tr(x.note)", "tr(english(place))", "tr(en)", "translate(code, text.en)", "translate(lang, english(code))"}


def calls(tree: ast.AST) -> Iterator[tuple[ast.Call, ast.expr | None]]:
    """Every tr(...), T(...) and translate(code, ...) with the text it shows."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("tr", "T", "translate"):
            at = 1 if node.func.id == "translate" else 0
            yield node, node.args[at] if len(node.args) == at + 1 else None


def texts() -> dict[str, str]:
    """English text -> where it is used. Stops at a call that cannot be translated."""
    out: dict[str, str] = {}
    wrong = []
    for path in [*sorted(SOURCE.rglob("*.py")), *sorted((ROOT / "packaging").glob("*.py"))]:
        name = path.relative_to(SOURCE if path.is_relative_to(SOURCE) else ROOT).as_posix()
        if name == "core/i18n.py":
            out["AuRecon also speaks English: {how}"] = name
            continue
        for node, text in calls(ast.parse(path.read_text("utf-8"))):
            if isinstance(text, ast.Constant) and isinstance(text.value, str):
                out.setdefault(text.value, name)
                given = {k.arg for k in node.keywords}
                holes = set(HOLES.findall(text.value))
                if isinstance(node.func, ast.Name) and node.func.id != "T" and given != holes and None not in given:
                    wrong.append(f"{name}:{node.lineno}: {{{', '.join(sorted(holes ^ given))}}} does not fit: {text.value}")
            elif ast.unparse(node) not in FROM_DATA:
                wrong.append(f"{name}:{node.lineno}: not one plain text: {ast.unparse(node)[:120]}")
    for text in html.texts():
        out.setdefault(text, "web/static/app.js")
    for x in laws.all_laws():
        out.setdefault(laws.english(x.place), "data/laws.json")
        if x.note:
            out.setdefault(x.note, "data/laws.json")
    if wrong:
        raise SystemExit("\n".join(wrong))
    return out


def load(code: str) -> dict[str, str]:
    path = FOLDER / f"{code}.json"
    return json.loads(path.read_text("utf-8")) if path.exists() else {}


def save(code: str, words: dict[str, str]) -> None:
    FOLDER.mkdir(exist_ok=True)
    (FOLDER / f"{code}.json").write_text(json.dumps(words, ensure_ascii=False, indent=0, sort_keys=True) + "\n", "utf-8")


def problems(code: str, words: dict[str, str], wanted: dict[str, str]) -> list[str]:
    """What is wrong with one catalogue."""
    out = [f"missing ({wanted[en]}): {en}" for en in wanted if code != "en" and not words.get(en, "").strip()]
    out += [f"not used any more: {en}" for en in words if en not in wanted]
    for en, there in words.items():
        plain = FORMS.sub("", there)
        if sorted(HOLES.findall(en)) != sorted(HOLES.findall(plain)) or {*FORMS.findall(there)} - {*HOLES.findall(en)} or HOLES.sub("", plain).count("{"):
            out.append(f"placeholders differ: {en!r} -> {there!r}")
        if en[-1:].isspace() != there[-1:].isspace() and not (en[-1:].isspace() and there[-1:] in "：。"):  # these need no space
            out.append(f"spaces at the ends differ: {en!r} -> {there!r}")
    return out


def main(args: list[str]) -> int:
    wanted = texts()
    if args[:1] == ["todo"]:
        have = load(args[1])
        print(json.dumps({en: "" for en in wanted if not have.get(en)}, ensure_ascii=False, indent=0))
        return 0
    if args[:1] == ["add"]:
        code, words = args[1], load(args[1]) | json.loads(Path(args[2]).read_text("utf-8"))
        save(code, {en: there for en, there in words.items() if en in wanted and there.strip()})
    found = 0
    print(f"{len(wanted)} texts")
    for code in LANGUAGES:
        if args[:1] != ["add"] or code == args[1]:
            bad = problems(code, load(code), wanted)
            found += len(bad)
            print(f"{code}: {'complete' if not bad else f'{len(bad)} problems'}")
            for line in bad[:12]:
                print(f"  {line}")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
