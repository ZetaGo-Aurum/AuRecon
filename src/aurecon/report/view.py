# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""A scan as plain data in the reader's language, for the web interface and the HTML report."""

from __future__ import annotations

import time
from typing import Any

from aurecon.core.findings import CATALOGUE, describe
from aurecon.core.models import KINDS, Asset, Finding, ScanResult, Severity
from aurecon.core.plan import KINDS as TARGETS
from aurecon.core.profiles import PROFILES
from aurecon.core.registry import load
from aurecon.core.score import score
from aurecon.core.text import human_time
from aurecon.report.words import CONFIDENCE_NAMES, SEVERITY_NAMES, STATUS_NAMES, facts, kind_name, short, summary


def where(f: Finding, r: ScanResult) -> str:
    """The asset of a finding, shortened to what the reader needs."""
    kind, _, value = f.asset.partition(":")
    asset = r.assets.get(f.asset)
    if asset and kind == "wifi":
        return short(asset)
    if asset and kind == "secret" and asset.data.get("file"):
        return f"{asset.data.get('value') or value}  {asset.data['file']}"
    return value if value != r.target else ""


def grouped(r: ScanResult) -> list[list[Finding]]:
    """The same finding on many assets is one entry."""
    groups: dict[tuple[str, Severity, str], list[Finding]] = {}
    for f in r.sorted_findings():
        groups.setdefault((f.id, f.severity, describe(f)[0]), []).append(f)
    return list(groups.values())


def moment(when: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(when))


def subject(r: ScanResult) -> str:
    """The target as a heading."""
    return r.target if r.target != "local" else str(TARGETS.get(r.kind, r.kind))


def finding_groups(r: ScanResult) -> list[dict[str, Any]]:
    out = []
    for group in grouped(r):
        first = group[0]
        title, about, fix = describe(first)
        entry = CATALOGUE.get(first.id)
        out.append(
            {
                "id": first.id,
                "severity": first.severity.label,
                "title": title,
                "about": about,
                "fix": fix,
                "cwe": entry.cwe if entry else None,
                "ref": entry.ref if entry else "",
                "confidence": str(CONFIDENCE_NAMES.get(first.confidence, first.confidence)),
                "places": [{"where": where(f, r) or subject(r), "asset": f.asset, "evidence": f.evidence} for f in group],
            }
        )
    return out


def view(r: ScanResult, log_from: int = 0) -> dict[str, Any]:
    """Everything about a scan except its tree and its assets."""
    points, letter = score(r)
    profile = PROFILES.get(r.profile)
    counts, levels = r.counts(), r.severities()
    modules = load()
    return {
        "id": r.id,
        "target": subject(r),
        "url": r.options.get("url") or (r.target if r.target != "local" else r.kind),
        "kind": r.kind,
        "kind_name": str(TARGETS.get(r.kind, r.kind)),
        "profile": r.profile,
        "depth": str(profile.title) if profile else r.profile,
        "karat": profile.karat if profile else None,
        "status": r.status,
        "status_name": str(STATUS_NAMES.get(r.status, r.status)),
        "started": moment(r.started),
        "elapsed": human_time(r.elapsed),
        "version": r.version,
        "points": points,
        "grade": letter,
        "levels": [{"name": s.label, "label": str(SEVERITY_NAMES[s]), "count": levels[s.label]} for s in sorted(Severity, reverse=True)],
        "counts": [{"kind": k, "name": kind_name(k, counts[k]), "count": counts[k]} for k in KINDS if counts.get(k)],
        "modules": [
            {**m.to_dict(), "title": str(modules[m.name].title) if m.name in modules else m.name, "status_name": str(STATUS_NAMES.get(m.status, m.status)), "elapsed": human_time(m.elapsed) if m.started else ""}
            for m in r.modules.values()
        ],
        "findings": finding_groups(r),
        "log": [{"time": time.strftime("%H:%M:%S", time.localtime(when)), "level": level, "module": module, "text": text} for when, level, module, text in r.log[log_from:]],
        "log_end": len(r.log),
    }


def row(a: Asset) -> dict[str, Any]:
    return {"key": a.key, "kind": a.kind, "name": kind_name(a.kind), "value": a.value, "note": summary(a, 160)}


def details(r: ScanResult, a: Asset) -> dict[str, Any]:
    found = sorted((f for f in r.findings.values() if f.asset == a.key), key=lambda f: -f.severity)
    return {
        **row(a),
        "facts": [list(x) for x in facts(a, 1000) if x[0] != "screenshot"],
        "sources": sorted(a.sources),
        "findings": [{"severity": f.severity.label, "label": str(SEVERITY_NAMES[f.severity]), "title": describe(f)[0]} for f in found],
        "shot": bool(a.data.get("screenshot")),
    }


def table(r: ScanResult, kind: str = "", needle: str = "", start: int = 0, limit: int = 200) -> dict[str, Any]:
    """One page of the asset table."""
    needle = needle.lower().strip()
    hits = [a for a in r.assets.values() if (not kind or a.kind == kind) and (not needle or needle in a.value.lower() or needle in summary(a, 300).lower())]
    return {"total": len(hits), "rows": [row(a) for a in hits[start : start + limit]]}
