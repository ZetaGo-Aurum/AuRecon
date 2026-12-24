# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""No page may keep AuRecon busy. Python's patterns can need the square of a text's length,
or far more, so every pattern in the program is fed the texts that hurt it most."""

from __future__ import annotations

import ast
import json
import math
import re
import sys
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest

from .conftest import ROOT

if sys.version_info >= (3, 11):
    from re import _compiler as compiler
    from re import _constants as op
    from re import _parser as parser
else:
    import sre_compile as compiler
    import sre_constants as op
    import sre_parse as parser

SOURCE = ROOT / "src" / "aurecon"
FLAGS = ("IGNORECASE", "DOTALL", "MULTILINE")
Pattern = tuple[Any, int, str]  # str or bytes, the flags and the function that uses it


def patterns() -> dict[Pattern, str]:
    """Every pattern in the code and in the data files, with the place where it stands."""
    out: dict[Pattern, str] = {}
    for file in sorted(SOURCE.rglob("*.py")):
        for node in ast.walk(ast.parse(file.read_text("utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "re" and node.args):
                continue
            first = node.args[0]
            if isinstance(first, ast.JoinedStr):
                text: Any = "".join(str(v.value) if isinstance(v, ast.Constant) else "example" for v in first.values)
            elif isinstance(first, ast.Constant):
                text = first.value
            else:
                continue
            flags = sum(int(re.RegexFlag[n.attr]) for a in [*node.args[1:], *(k.value for k in node.keywords)] for n in ast.walk(a) if isinstance(n, ast.Attribute) and n.attr in FLAGS)
            out.setdefault((text, flags, node.func.attr), f"{file.relative_to(SOURCE)}:{node.lineno}")

    def strings(x: Any, where: str) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if k not in ("paths", "comment", "license", "backups"):
                    strings(v, f"{where}.{k}")
        elif isinstance(x, list):
            for v in x:
                strings(v, where)
        elif isinstance(x, str) and re.search(r"[*+{]", x):
            out.setdefault((x, int(re.IGNORECASE), "search"), where)

    for name in ("tech", "exposures", "scripts"):
        strings(json.loads((SOURCE / "data" / f"{name}.json").read_text("utf-8")), name)
    return out


def sample(tokens: Any) -> str:
    """A text the tokens accept."""
    out = ""
    for code, arg in tokens:
        if code is op.LITERAL:
            out += chr(arg)
        elif code is op.NOT_LITERAL or code is op.ANY:
            out += "x"
        elif code is op.IN:
            one = parser.SubPattern(parser.State(), [(code, arg)])
            fits = compiler.compile(one).match
            members = [chr(x[0] if isinstance(x, tuple) else x) for how, x in arg if how in (op.LITERAL, op.RANGE)]
            out += next(c for c in ["a", "0", " ", "-", ".", "/", "<", *members, *map(chr, range(1, 0x3000))] if fits(c))
        elif code in (op.MAX_REPEAT, op.MIN_REPEAT):
            out += sample(arg[2]) * max(arg[0], 1)
        elif code is op.SUBPATTERN:
            out += sample(arg[3])
        elif code is op.BRANCH:
            out += sample(arg[1][0])
    return out


def repeats(tokens: Any, before: str = "") -> Iterator[tuple[str, str]]:
    """What stands before each long repeat, and one round of it."""
    for code, arg in tokens:
        if code in (op.MAX_REPEAT, op.MIN_REPEAT):
            if arg[1] > 50:
                yield before, sample(arg[2])
            yield from repeats(arg[2], before)
        elif code is op.SUBPATTERN:
            yield from repeats(arg[3], before)
        elif code is op.BRANCH:
            for way in arg[1]:
                yield from repeats(way, before)
        before += sample([(code, arg)])


def growth(use: Callable[[Any], object], text: Callable[[int], Any]) -> str:
    """Empty when the time grows with the length of the text; otherwise what was measured."""

    def cost(size: int) -> float:
        piece = text(size)
        started = time.perf_counter()
        use(piece)
        return time.perf_counter() - started

    last, size = 0.0, 16
    while size <= 32768:
        now = cost(size)
        if 0.02 < now < 0.5:
            now = min(now, cost(size), cost(size))  # somebody else may have used the processor
        power = math.log(max(now, 1e-6) / max(last, 1e-6), 4)
        if now > 0.25 or (now > 0.02 and power > 1.6 and size == 32768):
            return f"{size} characters take {now:.2f} s (length ^{power:.1f})"
        last = now
        size = size + 8 if size < 128 else size * 4  # small steps first: some patterns explode
    return ""


@pytest.mark.parametrize("part", range(4))
def test_no_text_keeps_a_pattern_busy(part: int) -> None:
    slow = []
    for (source, flags, how), where in sorted(patterns().items(), key=lambda kv: kv[1])[part::4]:
        try:
            tree = parser.parse(source, flags)
        except re.error:
            continue  # a sentence in a data file
        pattern = re.compile(source, flags)
        use = getattr(pattern, how) if how in ("match", "fullmatch") else pattern.findall
        pumps = {("", item, end) for item in ("x", "aA0 ", "\n", " \n", " ", "<a ") for end in ("\x02", "<")}
        for before, item in repeats(tree):
            pumps |= {("", before + item, "\x02"), ("", item, "\x02"), ("", before + item * 9, "\x02"), (before, item, "\x02"), (before, item, "<"), (before, item, " ")}
        for before, item, end in sorted(pumps):

            def text(size: int, before: str = before, item: str = item, end: str = end, raw: bool = isinstance(source, bytes)) -> Any:
                out = before + item * (size // max(len(item), 1)) + end
                return out.encode("latin-1", "replace") if raw else out

            if problem := growth(use, text):
                slow.append(f"{where}: {source[:160]!r} on {before + item!r:.80}: {problem}")
                break
    assert not slow, "\n" + "\n".join(slow)
