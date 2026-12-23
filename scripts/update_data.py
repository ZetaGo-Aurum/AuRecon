#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Refreshes the generated data files in src/aurecon/data (maintainers only).

suffixes.z  Public Suffix List, publicsuffix.org (MPL-2.0)
oui.z       IEEE MA-L/MA-M/MA-S registries, prefix -> vendor (public registry)
"""

from __future__ import annotations

import csv
import io
import re
import sys
import urllib.request
import zlib
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "src" / "aurecon" / "data"
OUI = "https://standards-oui.ieee.org"
NOISE = re.compile(
    r"[\s,.]+(?:inc|incorporated|ltd|limited|llc|l\.l\.c|corp|corporation|co|company|gmbh|ag|sa|s\.a|srl|spa|s\.p\.a|bv|b\.v|nv|plc|pte|"
    r"pty|kg|oy|ab|as|a/s|k\.k|kk|holdings?|group|international|technolog(?:y|ies)|electronics?|communications?)\.?$",
    re.IGNORECASE,
)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "aurecon-data-update"}), timeout=60) as r:
        return r.read()


def suffixes() -> int:
    rules = []
    for line in fetch("https://publicsuffix.org/list/public_suffix_list.dat").decode().splitlines():
        rule = line.split()[0] if line.strip() and not line.startswith("//") else ""
        if rule:
            prefix = "*." if rule.startswith("*.") else "!" if rule.startswith("!") else ""
            rules.append(prefix + rule[len(prefix) :].encode("idna").decode())
    rules = [r for r in rules if "." in r]  # single labels are the default rule
    (DATA / "suffixes.z").write_bytes(zlib.compress("\n".join(rules).encode(), 9))
    return len(rules)


def vendor(name: str) -> str:
    name = " ".join(name.split())
    for _ in range(4):
        shorter = NOISE.sub("", name).strip(" ,.")
        if shorter == name or len(shorter) < 2:
            break
        name = shorter
    return name[:40]


def ouis() -> int:
    names: dict[str, list[str]] = {}
    count = 0
    for path in ("oui/oui.csv", "oui28/mam.csv", "oui36/oui36.csv"):
        for row in csv.DictReader(io.StringIO(fetch(f"{OUI}/{path}").decode("utf-8", "replace"))):
            prefix, org = row["Assignment"].strip().upper(), vendor(row["Organization Name"])
            if re.fullmatch(r"[0-9A-F]{6,9}", prefix) and org and org not in ("Private", "IEEE Registration Authority"):
                names.setdefault(org, []).append(prefix)
                count += 1
    # One line per vendor: name<TAB>prefix,prefix. Compresses far better than pairs.
    text = "\n".join(f"{n}\t{','.join(sorted(p))}" for n, p in sorted(names.items()))
    (DATA / "oui.z").write_bytes(zlib.compress(text.encode(), 9))
    return count


if __name__ == "__main__":
    for job in (suffixes, ouis):
        print(f"{job.__name__}: {job()} entries", file=sys.stderr)
