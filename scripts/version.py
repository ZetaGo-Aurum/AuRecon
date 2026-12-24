#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Shows the version, or raises it in every file that names it.

    python scripts/version.py          # fails if the files do not agree
    python scripts/version.py 1.1.0    # then write its part of CHANGELOG.md
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLACES = {
    "src/aurecon/__init__.py": r'^__version__ = "([^"]+)"$',
    "engine/Cargo.toml": r'^version = "([^"]+)"$',
    "engine/Cargo.lock": r'^name = "aurecon-engine"\nversion = "([^"]+)"$',
    "packaging/windows/Cargo.toml": r'^version = "([^"]+)"$',
    "packaging/windows/Cargo.lock": r'^version = "([^"]+)"$',
    "Formula/aurecon.rb": r'tag: "v([^"]+)"$',
    "packaging/aur/PKGBUILD": r"^pkgver=(\S+)$",
    "docs/PUBLISHING.md": r"^\[Version\] - (\S+)$",
    **{str(p.relative_to(ROOT)): r"`AuRecon/(\d[^`]*)`" for p in sorted(ROOT.glob("src/aurecon/guide/*/07-privacy.md"))},
}


def versions() -> dict[str, str]:
    out = {}
    for name, pattern in PLACES.items():
        found = re.findall(pattern, (ROOT / name).read_text("utf-8"), re.MULTILINE)
        if len(found) != 1:
            raise SystemExit(f"{name}: found {len(found)} versions")
        out[name] = found[0]
    return out


def write(new: str) -> None:
    for name, pattern in PLACES.items():
        path = ROOT / name
        text = path.read_text("utf-8")
        match = re.search(pattern, text, re.MULTILINE)
        assert match
        path.write_text(text[: match.start(1)] + new + text[match.end(1) :], "utf-8", newline="\n")


def main() -> None:
    if len(sys.argv) == 2 and re.fullmatch(r"\d+\.\d+\.\d+", sys.argv[1]):
        versions()
        write(sys.argv[1])
    elif len(sys.argv) != 1:
        raise SystemExit(__doc__)
    found = versions()
    if len(set(found.values())) != 1:
        raise SystemExit("\n".join(f"{v:10} {name}" for name, v in found.items()))
    print(next(iter(found.values())))


if __name__ == "__main__":
    main()
