#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Writes engine/THIRD-PARTY.txt: the licences of the libraries inside the engine.

Run it after a change to engine/Cargo.lock. With --check it only says whether
the file still fits the lock file.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent / "engine"
OUT = ENGINE / "THIRD-PARTY.txt"
MUSL = """Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE."""


def crates() -> list[dict[str, object]]:
    """What ends up in the binary: no build scripts, no macros."""
    raw = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ENGINE, capture_output=True, check=True).stdout
    data = json.loads(raw)
    nodes, packages = {n["id"]: n for n in data["resolve"]["nodes"]}, {p["id"]: p for p in data["packages"]}
    seen: set[str] = set()

    def walk(at: str) -> None:
        for dep in nodes[at]["deps"]:
            macro = any("proc-macro" in t["kind"] for t in packages[dep["pkg"]]["targets"])
            if dep["pkg"] in seen or macro or not any(k["kind"] is None for k in dep["dep_kinds"]):
                continue
            seen.add(dep["pkg"])
            walk(dep["pkg"])

    walk(data["resolve"]["root"])
    return sorted((packages[i] for i in seen), key=lambda p: (p["name"], p["version"]))


def texts(crate: dict[str, object]) -> list[str]:
    """Licence files of a crate. With a choice of licences the MIT one is enough."""
    folder = Path(str(crate["manifest_path"])).parent
    files = [p for p in sorted(folder.iterdir()) if p.is_file() and re.match(r"(LICEN[CS]E|COPYING|COPYRIGHT|UNLICENSE)", p.name, re.I)]
    if " OR " in str(crate["license"]):
        files = [p for p in files if "MIT" in p.name.upper()] or files[:1]
    return [p.read_text("utf-8", "replace").strip() for p in files]


def main() -> None:
    found = crates()
    lines = ["Libraries inside aurecon-engine, and their licences.", "Written by scripts/third_party.py.", ""]
    lines += [f"{c['name']} {c['version']}  {c['license']}" for c in found]
    lines += ["musl libc, in the builds for Linux  MIT", ""]
    if "--check" in sys.argv:
        ok = OUT.exists() and OUT.read_text("utf-8").startswith("\n".join(lines))
        raise SystemExit(0 if ok else "engine/THIRD-PARTY.txt is out of date: python scripts/third_party.py")
    groups: dict[str, tuple[str, list[str]]] = {}
    for c in found:
        for text in texts(c) or [f"(no licence file in the package; {c['license']})"]:
            key = re.sub(r"\s+", " ", text)
            groups.setdefault(key, (text, []))[1].append(str(c["name"]))
    groups["musl"] = (MUSL, ["musl libc"])
    for text, names in groups.values():
        lines += ["=" * 78, ", ".join(dict.fromkeys(names)), "=" * 78, "", text, ""]
    OUT.write_text("\n".join(lines), "utf-8")
    print(f"{OUT}: {len(found)} libraries, {len(groups)} texts, {OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
