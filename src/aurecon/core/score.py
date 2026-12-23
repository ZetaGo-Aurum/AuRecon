# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""One number for the state of a target, easy to explain and to compare.

Start at 100. Each kind of finding costs points by severity, repeated ones a
little more, up to twice the price. It measures hygiene, not exploitability.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import NamedTuple

from aurecon.core.models import ScanResult, Severity

COST = {Severity.CRITICAL: 35, Severity.HIGH: 18, Severity.MEDIUM: 7, Severity.LOW: 2, Severity.INFO: 0}
GRADES = ((95, "A+"), (85, "A"), (70, "B"), (55, "C"), (40, "D"), (0, "F"))


class Score(NamedTuple):
    points: int | None  # None when the scan did not look at anything that can be graded
    grade: str


def score(r: ScanResult) -> Score:
    if r.kind not in ("web", "ip") or not (r.of("site") or any(p.data.get("confirmed") for p in r.of("port"))):
        return Score(None, "-")
    worst: dict[str, Severity] = {}
    seen: Counter[str] = Counter()
    for f in r.findings.values():
        if f.confidence == "tentative":
            continue
        worst[f.id] = max(f.severity, worst.get(f.id, Severity.INFO))
        seen[f.id] += 1
    lost = sum(COST[level] * min(2.0, 1 + math.log10(seen[name]) / 2) for name, level in worst.items())
    points = max(0, round(100 - lost))
    return Score(points, next(g for floor, g in GRADES if points >= floor))
