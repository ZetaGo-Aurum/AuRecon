# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The vocabulary every part of AuRecon shares.

A scan produces *assets* (things that exist), *links* between them, and
*findings* (statements about an asset that deserve attention). Modules write
them, and the terminal, web and report layers read them.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def of(cls, value: Severity | str | int) -> Severity:
        if isinstance(value, str):
            return cls[value.upper()]
        return cls(value)


class Contact(IntEnum):
    """How a module touches the target. The scan depth limits the maximum."""

    PASSIVE = 0  # DNS and third parties only, nothing goes to the target's servers
    LIGHT = 1  # ordinary requests, like one curious visitor
    ACTIVE = 2  # many or unusual requests, needs permission


# Asset kinds in the order they are shown.
KINDS = (
    "domain",
    "subdomain",
    "ip",
    "netblock",
    "asn",
    "port",
    "service",
    "site",
    "url",
    "endpoint",
    "param",
    "form",
    "script",
    "tech",
    "cert",
    "nameserver",
    "mailserver",
    "email",
    "phone",
    "account",
    "bucket",
    "external",
    "secret",
    "document",
    "host",
    "wifi",
    "device",
    "record",
)


@dataclass(slots=True)
class Asset:
    kind: str
    value: str
    parent: str | None = None
    sources: set[str] = field(default_factory=set)
    data: dict[str, Any] = field(default_factory=dict)
    seen: float = field(default_factory=time.time)

    @property
    def key(self) -> str:
        return f"{self.kind}:{self.value}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "parent": self.parent,
            "sources": sorted(self.sources),
            "data": self.data,
            "seen": self.seen,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Asset:
        return cls(raw["kind"], raw["value"], raw.get("parent"), set(raw.get("sources", ())), raw.get("data", {}), raw.get("seen", 0.0))


@dataclass(slots=True)
class Finding:
    id: str  # key into the catalogue, which holds the text in every language
    severity: Severity
    asset: str
    module: str
    evidence: str = ""
    vars: dict[str, Any] = field(default_factory=dict)
    confidence: str = "firm"  # certain | firm | tentative
    seen: float = field(default_factory=time.time)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.id, self.asset, str(self.vars.get("name", "")))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "severity": self.severity.label,
            "asset": self.asset,
            "module": self.module,
            "evidence": self.evidence,
            "vars": self.vars,
            "confidence": self.confidence,
            "seen": self.seen,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Finding:
        return cls(
            raw["id"],
            Severity.of(raw["severity"]),
            raw["asset"],
            raw.get("module", ""),
            raw.get("evidence", ""),
            raw.get("vars", {}),
            raw.get("confidence", "firm"),
            raw.get("seen", 0.0),
        )


@dataclass(slots=True)
class ModuleState:
    name: str
    status: str = "waiting"  # waiting | running | done | failed | skipped | cancelled
    done: int = 0
    total: int = 0
    note: str = ""
    started: float = 0.0
    finished: float = 0.0
    assets: int = 0
    findings: int = 0

    @property
    def elapsed(self) -> float:
        if not self.started:
            return 0.0
        return (self.finished or time.time()) - self.started

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "done": self.done,
            "total": self.total,
            "note": self.note,
            "elapsed": round(self.elapsed, 2),
            "assets": self.assets,
            "findings": self.findings,
        }


@dataclass
class ScanResult:
    target: str
    kind: str  # web | ip | net | wifi | lan | phone | email | user | meta
    profile: str = "standard"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    started: float = field(default_factory=time.time)
    finished: float = 0.0
    status: str = "running"  # running | done | cancelled | failed
    assets: dict[str, Asset] = field(default_factory=dict)
    links: set[tuple[str, str, str]] = field(default_factory=set)
    findings: dict[tuple[str, str, str], Finding] = field(default_factory=dict)
    modules: dict[str, ModuleState] = field(default_factory=dict)
    log: list[tuple[float, str, str, str]] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    version: str = ""

    @property
    def elapsed(self) -> float:
        return (self.finished or time.time()) - self.started

    def of(self, *kinds: str) -> list[Asset]:
        return [a for a in self.assets.values() if a.kind in kinds]

    def get(self, kind: str, value: str) -> Asset | None:
        return self.assets.get(f"{kind}:{value}")

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings.values(), key=lambda f: (-f.severity, f.id, f.asset))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for a in self.assets.values():
            out[a.kind] = out.get(a.kind, 0) + 1
        return out

    def severities(self) -> dict[str, int]:
        out = {s.label: 0 for s in reversed(Severity)}
        for f in self.findings.values():
            out[f.severity.label] += 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "AuRecon",
            "version": self.version,
            "id": self.id,
            "target": self.target,
            "kind": self.kind,
            "profile": self.profile,
            "status": self.status,
            "started": self.started,
            "finished": self.finished,
            "elapsed": round(self.elapsed, 2),
            "options": self.options,
            "counts": self.counts(),
            "severities": self.severities(),
            "assets": [a.to_dict() for a in self.assets.values()],
            "links": [list(x) for x in sorted(self.links)],
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "modules": [m.to_dict() for m in self.modules.values()],
            "log": [list(x) for x in self.log],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ScanResult:
        r = cls(raw["target"], raw["kind"], raw.get("profile", "standard"), raw["id"], raw["started"], raw.get("finished", 0.0))
        r.status = raw.get("status", "done")
        r.version = raw.get("version", "")
        r.options = raw.get("options", {})
        for a in map(Asset.from_dict, raw.get("assets", ())):
            r.assets[a.key] = a
        r.links = {(x[0], x[1], x[2]) for x in raw.get("links", ())}
        for f in map(Finding.from_dict, raw.get("findings", ())):
            r.findings[f.key] = f
        for m in raw.get("modules", ()):
            state = ModuleState(m["name"], m["status"], m["done"], m["total"], m.get("note", ""))
            state.started, state.finished = 1.0, 1.0 + m.get("elapsed", 0.0)
            state.assets, state.findings = m.get("assets", 0), m.get("findings", 0)
            r.modules[state.name] = state
        r.log = [(x[0], x[1], x[2], x[3]) for x in raw.get("log", ())]
        return r
