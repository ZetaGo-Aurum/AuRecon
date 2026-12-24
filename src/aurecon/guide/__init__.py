# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The manual. It ships with the program, so it also works offline.

Pages are `en/01-start.md`, `ja/01-start.md` and so on; the first line is the
title. A page that a language does not have yet appears in English.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from aurecon.core.i18n import language

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True, slots=True)
class Topic:
    name: str
    title: str
    path: Path


def topics() -> list[Topic]:
    out = []
    for english in sorted((HERE / "en").glob("*.md")):
        own = HERE / language() / english.name
        path = own if own.is_file() else english
        with path.open(encoding="utf-8") as f:
            title = f.readline().lstrip("# ").strip()
        out.append(Topic(path.stem.partition("-")[2], title, path))
    return out


def read(name: str) -> str | None:
    """By name, number or the start of the name."""
    found = topics()
    for i, t in enumerate(found, 1):
        if name.lower() in (t.name, str(i)):
            return t.path.read_text("utf-8")
    close = [t for t in found if t.name.startswith(name.lower())]
    return close[0].path.read_text("utf-8") if close else None
