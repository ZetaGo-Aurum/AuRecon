# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""What the terminal shows while a scan runs."""

from __future__ import annotations

import json
import sys
import time
from types import TracebackType
from typing import Any

from rich.console import Console, Group, RenderableType
from rich.live import Live
from rich.table import Table
from rich.text import Text

from aurecon.core.i18n import tr
from aurecon.core.models import ModuleState, ScanResult, Severity
from aurecon.core.plan import KINDS, Plan
from aurecon.core.text import human_time
from aurecon.report.words import number
from aurecon.ui import render
from aurecon.ui.theme import glyphs


def bar(done: int, total: int, width: int) -> Text:
    filled = min(width, round(width * done / total)) if total else 0
    return Text.assemble((glyphs().bar * filled, "bar"), (glyphs().rest * (width - filled), "rest"))


class View:
    """Base: swallows everything. Used for --quiet."""

    def __init__(self, console: Console, plan: Plan) -> None:
        self.console, self.plan = console, plan
        self.result: ScanResult | None = None

    def __enter__(self) -> View:
        return self

    def __exit__(self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None) -> None:
        pass

    def __call__(self, event: dict[str, Any]) -> None:
        if event["type"] == "start":
            self.result = event["result"]


class Lines(View):
    """One line per event that matters: for pipes, logs and simple terminals."""

    def __call__(self, event: dict[str, Any]) -> None:
        super().__call__(event)
        assert self.result
        match event["type"]:
            case "start":
                self.console.print(render.plan_line(str(KINDS[self.plan.target.kind]), self.result.target, self.plan.profile))
            case "finding":
                render.one_line(self.console, render.finding_line(event["finding"], self.result))
            case "module":
                m: ModuleState = event["module"]
                if m.status not in ("waiting", "running"):
                    note = f"  {m.note}" if m.note else ""
                    self.console.print(Text(f"{glyphs().status(m.status)} {m.name}  {human_time(m.elapsed)}{note}", "dim"), soft_wrap=True)


class Gold(View):
    """Running modules with progress at the bottom, findings scrolling above."""

    def __init__(self, console: Console, plan: Plan) -> None:
        super().__init__(console, plan)
        self.tick = 0
        self.live = Live(console=console, refresh_per_second=8, transient=True, get_renderable=self.draw)

    def __enter__(self) -> View:
        self.live.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.live.stop()

    def __call__(self, event: dict[str, Any]) -> None:
        super().__call__(event)
        if event["type"] == "finding" and self.result and event["finding"].severity > Severity.INFO:
            render.one_line(self.console, render.finding_line(event["finding"], self.result))
        elif event["type"] == "module" and event["module"].status == "failed":
            self.console.print(Text(f"{glyphs().failed} {event['module'].name}: {event['module'].note}", "bad"))

    def draw(self) -> RenderableType:
        r = self.result
        if r is None:
            return Text("")
        self.tick += 1
        width = self.console.width
        states = list(r.modules.values())
        over = [m for m in states if m.status not in ("waiting", "running")]
        head = render.plan_line(str(KINDS[self.plan.target.kind]), r.target if r.target != "local" else "", self.plan.profile)
        head.append(f"  {human_time(time.time() - r.started)}", "dim")
        head.no_wrap, head.overflow = True, "ellipsis"
        body = Table.grid(padding=(0, 1))
        body.add_column(width=1, style="au.bright")
        body.add_column(width=min(12, max((len(m.name) for m in states), default=4)), no_wrap=True, style="au")
        size = 0 if width < 50 else 12 if width < 90 else 24
        if size:
            body.add_column(width=size, no_wrap=True)
        body.add_column(no_wrap=True, overflow="ellipsis", style="dim")
        running = [m for m in states if m.status == "running"]
        room = max(3, min(14, self.console.height - 8))
        for m in running[:room]:
            share = f"{number(m.done)}/{number(m.total)}" if m.total else number(m.done) if m.done else human_time(m.elapsed)
            cells = [glyphs().status("running", self.tick), m.name]
            if size:
                cells.append(bar(m.done, m.total, size))  # type: ignore[arg-type]
            body.add_row(*cells, Text(f"{share}  {m.note}" if m.note else share))
        waiting = [m.name for m in states if m.status == "waiting"]
        foot = Text(no_wrap=True, overflow="ellipsis", style="dim")
        foot.append(tr(f"{len(over)} of {len(states)} modules done", f"{len(over)} dari {len(states)} modul selesai"))
        if len(running) > room:
            foot.append(f" · +{len(running) - room}")
        if waiting:
            foot.append(" · " + tr("next: ", "berikutnya: ") + ", ".join(waiting))
        found = render.counts(r)
        found.no_wrap, found.overflow = True, "ellipsis"
        hint = Text(tr("Ctrl+C stops and keeps what was found", "Ctrl+C berhenti dan menyimpan yang sudah ditemukan"), "dim", no_wrap=True, overflow="ellipsis")
        return Group(Text(""), head, found, render.severity_counts(r) if r.findings else Text(""), body, foot, hint)


def plain(event: dict[str, Any]) -> dict[str, Any]:
    """A scan event as JSON data."""
    kind = event["type"]
    out: dict[str, Any] = {"type": kind}
    match kind:
        case "asset":
            out |= {"new": event["new"], **event["asset"].to_dict()}
        case "finding":
            from aurecon.core.findings import describe

            f = event["finding"]
            out |= {**f.to_dict(), "title": describe(f)[0]}
        case "module":
            out |= event["module"].to_dict()
        case "log":
            when, level, module, message = event["log"]
            out |= {"time": when, "level": level, "module": module, "message": message}
        case "start" | "done":
            r = event["result"]
            out |= {"id": r.id, "target": r.target, "kind": r.kind, "profile": r.profile, "status": r.status, "started": r.started}
            if kind == "done":
                out |= {"finished": r.finished, "counts": r.counts(), "severities": r.severities()}
    return out


class Stream(View):
    """--json: every event as one JSON line on standard output."""

    def __call__(self, event: dict[str, Any]) -> None:
        super().__call__(event)
        if event["type"] == "module" and event["module"].status == "running" and event["module"].done:
            return  # progress ticks are for eyes only
        sys.stdout.write(json.dumps(plain(event), ensure_ascii=False, default=str) + "\n")
        sys.stdout.flush()
