# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""History of scans in one SQLite file, and the difference between two of them."""

from __future__ import annotations

import json
import sqlite3
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any

from aurecon.core import paths
from aurecon.core.models import ScanResult
from aurecon.core.score import score
from aurecon.core.text import to_json

_SCHEMA = """
create table if not exists scans (
    id text primary key, target text not null, kind text not null, profile text not null,
    status text not null, started real not null, finished real not null,
    score integer, counts text not null, severities text not null, body blob not null
);
create index if not exists scans_target on scans (target, started);
"""


class Store:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or paths.data_dir() / "history.db"

    def _open(self) -> sqlite3.Connection:
        paths.ensure(self.path.parent)
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.executescript(_SCHEMA)
        return db

    def save(self, r: ScanResult) -> None:
        body = zlib.compress(to_json(r.to_dict()).encode(), 6)
        row = (
            r.id, r.target, r.kind, r.profile, r.status, r.started, r.finished, score(r).points,
            json.dumps(r.counts()), json.dumps(r.severities()), body,
        )  # fmt: skip
        with closing(self._open()) as db, db:
            db.execute("insert or replace into scans values (?,?,?,?,?,?,?,?,?,?,?)", row)

    def list(self, target: str = "", limit: int = 50) -> list[dict[str, Any]]:
        query = "select id, target, kind, profile, status, started, finished, score, counts, severities from scans"
        with closing(self._open()) as db:
            rows = db.execute(f"{query} where ? in ('', target) order by started desc limit ?", (target, limit)).fetchall()
        return [{**dict(r), "counts": json.loads(r["counts"]), "severities": json.loads(r["severities"])} for r in rows]

    def load(self, ref: str) -> ScanResult | None:
        """By id, unique id prefix, target (latest scan) or `last`."""
        with closing(self._open()) as db:
            if ref in ("last", ""):
                rows = db.execute("select body from scans order by started desc limit 1").fetchall()
            else:
                rows = db.execute("select body from scans where id = ?", (ref,)).fetchall()
                rows = rows or db.execute("select body from scans where target = ? order by started desc limit 1", (ref,)).fetchall()
                if not rows and len(ref) >= 3 and ref.isalnum():
                    rows = db.execute("select body from scans where id glob ? limit 2", (f"{ref.lower()}*",)).fetchall()
        return ScanResult.from_dict(json.loads(zlib.decompress(rows[0]["body"]))) if len(rows) == 1 else None

    def previous(self, r: ScanResult) -> ScanResult | None:
        with closing(self._open()) as db:
            row = db.execute(
                "select body from scans where target = ? and kind = ? and started < ? and status = 'done' order by started desc limit 1",
                (r.target, r.kind, r.started),
            ).fetchone()
        return ScanResult.from_dict(json.loads(zlib.decompress(row["body"]))) if row else None

    def delete(self, scan_id: str) -> bool:
        with closing(self._open()) as db, db:
            return db.execute("delete from scans where id = ?", (scan_id,)).rowcount > 0


def diff(old: ScanResult, new: ScanResult) -> dict[str, Any]:
    """What appeared and what vanished between two scans of a target."""
    ran = {n for n, m in old.modules.items() if m.status == "done"} & {n for n, m in new.modules.items() if m.status == "done"}

    def comparable(r: ScanResult) -> set[str]:
        # An asset only counts when a module that ran in both scans can see it.
        return {k for k, a in r.assets.items() if any(s.split("/")[0] in ran for s in a.sources)}

    before, after = comparable(old), comparable(new)
    known, now = set(old.findings), set(new.findings)
    return {
        "added": [new.assets[k] for k in sorted(after - set(old.assets))],
        "removed": [old.assets[k] for k in sorted(before - set(new.assets))],
        "new_findings": [new.findings[k] for k in sorted(now - known)],
        "fixed_findings": [old.findings[k] for k in sorted(known - now) if old.findings[k].module in ran],
    }
