# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Writes a result in the format somebody else needs.

Every value may come from a hostile site, so each writer escapes for its own
format: HTML tags, Markdown syntax and spreadsheet formulas alike.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from aurecon import REPO, __version__
from aurecon.core.findings import CATALOGUE, describe
from aurecon.core.i18n import T, tr
from aurecon.core.models import KINDS, Finding, ScanResult, Severity
from aurecon.core.score import score
from aurecon.core.text import human_time, json_line
from aurecon.report.tree import build, lines
from aurecon.report.words import CONFIDENCE_NAMES, SEVERITY_NAMES, kind_name, plural, summary


def moment(when: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(when))


def with_texts(r: ScanResult) -> dict[str, Any]:
    """The result plus the finding texts, so other programs need no catalogue."""
    raw = r.to_dict()
    raw["score"] = score(r)._asdict()
    for item, f in zip(raw["findings"], r.sorted_findings(), strict=True):
        item["title"], item["about"], item["fix"] = describe(f)
        if (entry := CATALOGUE.get(f.id)) and entry.cwe:
            item["cwe"] = entry.cwe
        if entry and entry.ref:
            item["ref"] = entry.ref
    return raw


def as_json(r: ScanResult) -> str:
    return json.dumps(with_texts(r), ensure_ascii=False, indent=2, default=str) + "\n"


def as_jsonl(r: ScanResult) -> str:
    raw = with_texts(r)
    rows = [{"type": "scan", **{k: v for k, v in raw.items() if k not in ("assets", "findings", "links", "modules", "log")}}]
    rows += [{"type": "asset", **a} for a in raw["assets"]]
    rows += [{"type": "finding", **f} for f in raw["findings"]]
    return "".join(json_line(row) + "\n" for row in rows)


def _cell(value: object) -> str:
    """Spreadsheets run cells that start like a formula."""
    text = str(value)
    return f"'{text}" if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def as_csv(r: ScanResult) -> str:
    out = io.StringIO()
    sheet = csv.writer(out, lineterminator="\r\n")
    sheet.writerow(["record", "kind", "value", "severity", "summary", "evidence", "source", "parent"])
    for f in r.sorted_findings():
        sheet.writerow(map(_cell, ("finding", f.id, f.asset.partition(":")[2], f.severity.label, describe(f)[0], f.evidence, f.module, "")))
    for a in sorted(r.assets.values(), key=lambda a: (KINDS.index(a.kind) if a.kind in KINDS else 99, a.value)):
        sheet.writerow(map(_cell, ("asset", a.kind, a.value, "", summary(a, 300), "", " ".join(sorted(a.sources)), a.parent or "")))
    return out.getvalue()


def _md(text: object) -> str:
    """Text that shows up as itself in Markdown, tables included."""
    out = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", " ")
    for mark in "\\`*_[]|#~!":
        out = out.replace(mark, f"\\{mark}")
    return out


def _code(text: object) -> str:
    """An inline code span that its content cannot leave."""
    body = str(text).replace("\n", " ").replace("|", "\\|")
    fence = "`"
    while fence in body:
        fence += "`"
    return f"{fence} {body} {fence}" if "`" in body else f"`{body}`"


def as_markdown(r: ScanResult) -> str:
    points, letter = score(r)
    have = r.counts()
    out = [f"# AuRecon: {_md(r.target)}", ""]
    out += [f"| {tr('Fact', 'Keterangan')} | {tr('Value', 'Nilai')} |", "|---|---|"]
    out.append(f"| {tr('Scanned', 'Dipindai')} | {moment(r.started)}, {human_time(r.elapsed)} |")
    out.append(f"| {tr('Depth', 'Kedalaman')} | {_md(r.profile)} |")
    if points is not None:
        out.append(f"| {tr('Score', 'Skor')} | {letter} ({points}/100) |")
    out.append(f"| {tr('Found', 'Ditemukan')} | {', '.join(plural(have[k], k) for k in KINDS if have.get(k)) or '-'} |")
    out += ["", f"## {tr('Findings', 'Temuan')}", ""]
    if not r.findings:
        out += [tr("Nothing to report.", "Tidak ada temuan."), ""]
    for f in r.sorted_findings():
        title, about, fix = describe(f)
        out += [f"### {str(SEVERITY_NAMES[f.severity]).capitalize()}: {_md(title)}", "", f"{_code(f.asset.partition(':')[2])}", ""]
        if f.evidence:
            out += [f"{tr('Evidence', 'Bukti')}: {_code(f.evidence)}", ""]
        out += [_md(about), "", f"**{tr('Fix', 'Perbaikan')}:** {_md(fix)}", ""]
        entry = CATALOGUE.get(f.id)
        notes = [f"CWE-{entry.cwe}" if entry and entry.cwe else "", f"<{entry.ref}>" if entry and entry.ref else "", f"{tr('confidence', 'keyakinan')}: {CONFIDENCE_NAMES.get(f.confidence, f.confidence)}"]
        out += [" · ".join(x for x in notes if x), ""]
    out += [f"## {tr('Structure', 'Struktur')}", "", "~~~text", *(x.replace("~~~", "~ ~ ~") for x in lines(build(r), most=200)), "~~~", ""]
    failed = [m for m in r.modules.values() if m.status not in ("done", "running")]
    if failed:
        out += [f"## {tr('Not complete', 'Tidak lengkap')}", "", *(f"- {_md(m.name)}: {_md(m.status)} {_md(m.note)}" for m in failed), ""]
    out += [f"_AuRecon {__version__}, {REPO}_", ""]
    return "\n".join(out)


def as_text(r: ScanResult) -> str:
    points, letter = score(r)
    out = [f"AuRecon {__version__}  {r.target}  {moment(r.started)}  {r.profile}"]
    if points is not None:
        out.append(f"{tr('Score', 'Skor')}: {letter} {points}/100")
    out += ["", tr("FINDINGS", "TEMUAN")]
    out += [f"[{str(SEVERITY_NAMES[f.severity]).upper()}] {describe(f)[0]}  {f.asset.partition(':')[2]}" for f in r.sorted_findings()] or ["-"]
    out += ["", tr("STRUCTURE", "STRUKTUR"), *lines(build(r)), ""]
    return "\n".join(out)


LEVELS = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "note"}
RISK = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "3.0", Severity.INFO: "0.0"}


def as_sarif(r: ScanResult) -> str:
    """For code-scanning dashboards. https://docs.oasis-open.org/sarif/sarif/v2.1.0/"""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in r.sorted_findings():
        title, about, _ = describe(f)
        entry = CATALOGUE.get(f.id)
        if f.id not in rules:
            general = [re.sub(r"\{\w+\}", "…", x) for x in describe(Finding(f.id, f.severity, "", ""))]
            rules[f.id] = {
                "id": f.id,
                "shortDescription": {"text": general[0]},
                "fullDescription": {"text": general[1] or general[0]},
                "help": {"text": general[2] or general[0]},
                "properties": {"security-severity": RISK[entry.severity if entry else f.severity], "tags": ["security", *([f"external/cwe/cwe-{entry.cwe:03d}"] if entry and entry.cwe else [])]},
            }
            if entry and entry.ref:
                rules[f.id]["helpUri"] = entry.ref
        place = f.asset.partition(":")[2]
        uri = place.split(" ", 1)[-1] if "://" in place else f"https://{r.target}/" if r.kind == "web" else place.replace(" ", "%20")
        results.append(
            {
                "ruleId": f.id,
                "ruleIndex": list(rules).index(f.id),
                "level": LEVELS[f.severity],
                "message": {"text": f"{title}. {about} {f.evidence}".strip()},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}, "logicalLocations": [{"name": place, "kind": "resource"}]}],
                "partialFingerprints": {"aurecon/v1": "|".join(f.key)},
            }
        )
    run = {"tool": {"driver": {"name": "AuRecon", "version": __version__, "informationUri": REPO, "rules": list(rules.values())}}, "results": results}
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}, ensure_ascii=False, indent=2) + "\n"


def as_html(r: ScanResult) -> str:
    from aurecon.report.html import page

    return page(r)


FORMATS: dict[str, tuple[Callable[[ScanResult], str], T]] = {
    "html": (as_html, T("one page with everything, opens in any browser", "satu halaman lengkap, terbuka di browser apa pun")),
    "md": (as_markdown, T("Markdown for tickets and wikis", "Markdown untuk tiket dan wiki")),
    "json": (as_json, T("complete data", "data lengkap")),
    "jsonl": (as_jsonl, T("one record per line", "satu record per baris")),
    "csv": (as_csv, T("for spreadsheets", "untuk spreadsheet")),
    "sarif": (as_sarif, T("for code-scanning dashboards", "untuk dasbor code scanning")),
    "txt": (as_text, T("plain text", "teks biasa")),
}
SUFFIXES = {"htm": "html", "markdown": "md", "ndjson": "jsonl", "text": "txt", "log": "txt"}


def format_of(name: str) -> str | None:
    """`report.html` -> `html`."""
    suffix = name.rsplit(".", 1)[-1].lower() if "." in name else name.lower()
    suffix = SUFFIXES.get(suffix, suffix)
    return suffix if suffix in FORMATS else None


def write(r: ScanResult, path: Path, fmt: str = "") -> Path:
    chosen = fmt or format_of(path.name) or "html"
    text = FORMATS[chosen][0](r)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        f.write(text)
    return path


def values(r: ScanResult, kind: str) -> list[str]:
    """Bare values, one per line, to feed other tools."""
    if kind == "live":
        return [a.value for a in r.of("site")]
    return [a.value.split(" ", 1)[-1] if a.kind == "form" else a.value for a in r.of(kind)]


def titles() -> dict[str, str]:
    return {k: kind_name(k, 2) for k in KINDS}
