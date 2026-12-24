# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The interactive screen."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any, ClassVar

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.events import Resize
from textual.screen import ModalScreen, Screen
from textual.theme import Theme
from textual.widgets import Button, DataTable, Footer, Input, Markdown, OptionList, RadioButton, RadioSet, RichLog, Select, Static, Switch, TabbedContent, TabPane, Tree
from textual.widgets.option_list import Option
from textual.widgets.tree import TreeNode

from aurecon import guide
from aurecon.core import laws, profiles, region
from aurecon.core.config import CHOICES, SETTINGS, Config, ConfigError, choice
from aurecon.core.findings import CATALOGUE, describe
from aurecon.core.i18n import offer, set_language, tr
from aurecon.core.legal import NOTICE, law
from aurecon.core.models import KINDS, Asset, Finding, ModuleState, ScanResult, Severity
from aurecon.core.plan import KINDS as TARGETS
from aurecon.core.plan import Plan
from aurecon.core.profiles import PROFILES
from aurecon.core.scan import Scan
from aurecon.core.store import Store
from aurecon.core.targets import TargetError
from aurecon.core.text import human_time
from aurecon.report import export
from aurecon.report.tree import Node, build
from aurecon.report.view import subject, where
from aurecon.report.words import STATUS_NAMES, facts, kind_name, number, summary
from aurecon.ui.render import badge, counts, grade, law_text, severity_counts
from aurecon.ui.theme import GOOD, PALETTES, SEVERITY_COLORS, Palette, banner, glyphs, rich_theme

SHOWN = 400  # children per branch and rows per table; more only slow the screen down
AGAIN = "again"  # what the app returns when it wants to be started anew, in another language


def textual_theme(p: Palette) -> Theme:
    return Theme(
        name=p.name, primary=p.metal, secondary=p.deep, accent=p.bright, foreground=p.ink, background=p.ground, surface=p.surface, panel=p.raised,
        success=GOOD, warning=SEVERITY_COLORS[Severity.MEDIUM], error=SEVERITY_COLORS[Severity.CRITICAL], dark=True,
        variables={"text-muted": p.muted, "block-cursor-background": p.metal, "block-cursor-foreground": p.ground, "footer-key-foreground": p.bright, "input-selection-background": f"{p.metal} 35%"},
    )  # fmt: skip


# ---- dialogs ----------------------------------------------------------------------


class Ask(ModalScreen[bool]):
    """A yes-or-no question. No is the safe default."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape,n", "answer(False)", show=False), Binding("y", "answer(True)", show=False)]

    def __init__(self, title: str, text: str, yes: str = "", no: str = "") -> None:
        super().__init__()
        self.heading, self.text = title, text
        self.yes, self.no = yes or tr("Yes"), no or tr("No")

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(Text(self.heading), classes="title")
            with VerticalScroll():
                yield Static(Text(self.text))
            with Horizontal(classes="row"):
                yield Button(self.yes, id="yes", classes="-main")
                yield Button(self.no, id="no")

    def on_mount(self) -> None:
        self.query_one("#no").focus()

    @on(Button.Pressed)
    def pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")

    def action_answer(self, yes: bool) -> None:
        self.dismiss(yes)


class Details(ModalScreen[None]):
    """Everything about one thing, for screens too small to show it beside the list."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape,enter,q", "app.pop_screen", tr("Close"))]

    def __init__(self, content: Text) -> None:
        super().__init__()
        self.content = content

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            with VerticalScroll(can_focus=True):
                yield Static(self.content)
            with Horizontal(classes="row"):
                yield Button(tr("Close"), classes="-main")

    @on(Button.Pressed)
    def close(self) -> None:
        self.dismiss()


class SaveReport(ModalScreen[str]):
    """Which kind of report, and where."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape", "dismiss('')", tr("Cancel"))]

    def __init__(self, stem: str) -> None:
        super().__init__()
        self.stem = stem

    def compose(self) -> ComposeResult:
        with Vertical(classes="dialog"):
            yield Static(Text(tr("Write a report")), classes="title")
            yield OptionList(*(Option(Text.assemble((f"{name:<6}", "bold"), f" {about}"), id=name) for name, (_, about) in export.FORMATS.items()))
            yield Input(f"{self.stem}.html", id="file")
            with Horizontal(classes="row"):
                yield Button(tr("Write"), id="write", classes="-main")
                yield Button(tr("Cancel"), id="cancel")

    @on(OptionList.OptionHighlighted)
    def choose(self, event: OptionList.OptionHighlighted) -> None:
        field = self.query_one("#file", Input)
        field.value = f"{Path(field.value).with_suffix('')}.{event.option.id}"

    @on(OptionList.OptionSelected)
    @on(Input.Submitted)
    @on(Button.Pressed, "#write")
    def write(self) -> None:
        self.dismiss(self.query_one("#file", Input).value.strip())

    @on(Button.Pressed, "#cancel")
    def cancel(self) -> None:
        self.dismiss("")


# ---- home -------------------------------------------------------------------------


class Home(Screen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("f1", "app.guide", tr("Guide")),
        Binding("f2", "app.settings", tr("Settings")),
        Binding("f3", "app.laws", tr("Laws")),
        Binding("delete", "delete", tr("Delete scan")),
        Binding("ctrl+q", "app.quit", tr("Quit")),
    ]

    def __init__(self, target: str = "", profile: str = "") -> None:
        super().__init__()
        self.first = target
        self.depth = profiles.find(profile or str(Config.load().get("scan.profile"))) or PROFILES["standard"]
        self.started = False

    def compose(self) -> ComposeResult:
        with Vertical(id="home"):
            yield Static(id="tile")
            yield Static(id="offer")
            yield Input(self.first, placeholder=tr("example.com, 8.8.8.8, +62812..., name@mail.com, @username, file"), id="target")
            yield Static(id="hint")
            with RadioSet(id="depth"):
                for p in PROFILES.values():
                    yield RadioButton(f"{p.karat}K {p.title}", value=p is self.depth, id=f"depth-{p.name}")
            yield Static(id="about")
            with Horizontal(id="actions"):
                yield Button(tr("Scan"), id="go", classes="-main")
                yield Button("WiFi", id="wifi")
                yield Button(tr("My network"), id="lan")
                yield Button(tr("Practice site"), id="demo")
            yield Static(Text(tr("Recent scans")), id="recent-title")
            yield DataTable(id="recent", cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#recent", DataTable)
        for title in (tr("When"), tr("Target"), tr("Depth"), tr("Score"), tr("Findings")):
            table.add_column(title)
        self.query_one("#target").focus()
        self.explain()
        text = "" if Config.load().chosen("general.language") else offer("F2")
        self.query_one("#offer", Static).update(Text(text))
        self.query_one("#offer").display = bool(text)

    def on_screen_resume(self) -> None:
        self.refresh_recent()
        if self.first and not self.started:
            self.started = True
            self.call_after_refresh(self.begin, self.first)

    @on(Resize)
    def fit(self) -> None:
        self.query_one("#tile", Static).update(banner(0 if self.has_class("-narrow") or self.size.width < 84 else 80))

    def refresh_recent(self) -> None:
        table = self.query_one("#recent", DataTable)
        table.clear()
        for screen in self.app.open_scans():  # type: ignore[attr-defined]
            r = screen.result
            table.add_row(Text(tr("running"), "bold"), Text(r.target if r.target != "local" else r.kind), r.profile, "", severity_counts(r), key=r.id)
        for row in Store().list(limit=50):
            marks = Text()
            for level in sorted(Severity, reverse=True):
                if n := row["severities"].get(level.label):
                    marks.append_text(badge(level, word=False)).append(f"{n} ")
            table.add_row(time.strftime("%d/%m %H:%M", time.localtime(row["started"])), Text(row["target"] if row["target"] != "local" else row["kind"]), row["profile"], "-" if row["score"] is None else str(row["score"]), marks, key=row["id"])

    def explain(self) -> None:
        self.query_one("#about", Static).update(Text(str(self.depth.about)))
        hint = self.query_one("#hint", Static)
        text = self.query_one("#target", Input).value.strip()
        hint.remove_class("-wrong")
        if not text:
            hint.update(Text(tr("The type of target is recognised by itself.")))
            return
        try:
            plan = Plan.make(text, self.depth)
        except TargetError as e:
            hint.update(Text(str(e)))
            hint.add_class("-wrong")
            return
        note = f"{TARGETS[plan.target.kind]} · {tr('{count} modules', count=len(plan.modules()))}"
        if plan.needs_permission:
            note += " · " + tr("will ask for your permission")
        hint.update(Text(note))

    @on(Input.Changed, "#target")
    def typed(self) -> None:
        self.explain()

    @on(RadioSet.Changed)
    def picked(self, event: RadioSet.Changed) -> None:
        self.depth = PROFILES[str(event.pressed.id).removeprefix("depth-")]
        self.explain()

    @on(Input.Submitted, "#target")
    @on(Button.Pressed, "#go")
    def go(self) -> None:
        self.begin(self.query_one("#target", Input).value)

    @on(Button.Pressed, "#wifi")
    def wifi(self) -> None:
        self.begin("wifi")

    @on(Button.Pressed, "#lan")
    def lan(self) -> None:
        self.begin("lan")

    @on(Button.Pressed, "#demo")
    def demo(self) -> None:
        self.begin(self.app.practice())  # type: ignore[attr-defined]

    @work
    async def begin(self, text: str) -> None:
        """Consent, permission, then the scan."""
        try:
            plan = Plan.make(text, self.depth)
        except TargetError as e:
            self.notify(str(e), severity="warning", markup=False)
            return
        cfg = Config.load()
        if not cfg.get("legal.accepted"):
            more = tr("The laws of other countries: {command}", command="F3")
            if not await self.app.push_screen_wait(Ask(tr("Before you start"), "\n\n".join(x for x in (str(NOTICE), law(cfg), more) if x), tr("I agree"), tr("Cancel"))):
                return
            cfg.set("legal.accepted", True)
            cfg.save()
        if plan.needs_permission:
            text = "\n\n".join(x for x in (plan.question, law(cfg, plan.target), tr("Without it the scan stays an ordinary visit.")) if x)
            if await self.app.push_screen_wait(Ask(tr("Permission"), text, tr("Yes, I may"), tr("No"))):
                plan.allow("asked")
            else:
                plan.soften()
        if not plan.modules():
            self.notify(tr("Nothing is left to run at this depth without permission."), severity="warning", markup=False)
            return
        self.app.show_scan(ScanScreen(scan=plan.scan(cfg)))  # type: ignore[attr-defined]

    @on(DataTable.RowSelected, "#recent")
    def reopen(self, event: DataTable.RowSelected) -> None:
        self.app.open_scan(str(event.row_key.value))  # type: ignore[attr-defined]

    @work
    async def action_delete(self) -> None:
        table = self.query_one("#recent", DataTable)
        if self.focused is not table or not table.row_count:
            return
        ref = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
        found = Store().load(ref)
        if not found:
            return
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(found.started))
        if await self.app.push_screen_wait(Ask(tr("Delete scan"), f"{found.target}  {when}", tr("Delete"), tr("Keep"))):
            Store().delete(ref)
            self.refresh_recent()


# ---- scan -------------------------------------------------------------------------


class Structure(Tree[Node]):
    """The structure tree. Branches are filled when opened and stay open while the scan grows."""

    def __init__(self, palette: Palette) -> None:
        super().__init__("", id="tree")
        self.palette = palette
        self.guide_depth = 3
        self.opened: set[str] = set()
        self.room: dict[str, int] = {}

    def look(self, n: Node) -> Text:
        p = self.palette
        text = Text(no_wrap=True)
        if n.severity is not None and n.severity >= Severity.LOW:
            text.append_text(badge(n.severity, word=False)).append(" ")
        style = p.bright if n.kind == "domain" else p.metal if n.kind in ("site", "subdomain", "ip", "wifi", "group") else p.muted if n.kind == "folder" else p.ink
        text.append(n.label, style)
        if n.note:
            text.append(f"  {n.note}", p.muted)
        return text

    @staticmethod
    def identity(n: Node) -> str:
        return n.key or f"{n.kind}:{n.label}"

    def path(self, branch: TreeNode[Node]) -> str:
        steps = []
        here: TreeNode[Node] | None = branch
        while here is not None:
            steps.append(self.identity(here.data) if here.data else "")
            here = here.parent
        return "\0".join(reversed(steps))

    def show(self, top: Node) -> None:
        fresh = self.root.data is None
        self.root.data = top
        self.root.set_label(self.look(top))
        if fresh:
            self.root.expand()
        self.fill(self.root)

    def fill(self, branch: TreeNode[Node]) -> None:
        """Brings the children of an open branch up to date without closing anything."""
        assert branch.data
        limit = self.room.get(self.path(branch), SHOWN)
        wanted = branch.data.children[:limit]
        rest = len(branch.data.children) - len(wanted)
        if rest:
            wanted = [*wanted, Node(tr("… {count} more, press Enter", count=number(rest)), "more")]
        ids = [self.identity(n) for n in wanted]
        keep = set(ids)
        for old in list(branch.children):
            if not old.data or self.identity(old.data) not in keep:
                old.remove()
        have = {self.identity(c.data): c for c in branch.children if c.data}
        for i, (name, n) in enumerate(zip(ids, wanted, strict=True)):
            child: TreeNode[Node] | None = have.get(name)
            if child is not None and (i >= len(branch.children) or branch.children[i] is not child):
                child.remove()  # it moved; opened branches are reopened below
                child = None
            if child is None:
                child = branch.add(self.look(n), n, before=i if i < len(branch.children) else None, allow_expand=bool(n.children))
            elif child.data != n:
                child.data = n
                child.set_label(self.look(n))
                child.allow_expand = bool(n.children)
            if self.path(child) in self.opened or (child.is_root is False and branch.is_root and n.kind == "site" and len(wanted) < 9 and self.path(child) not in self.room):
                if not child.is_expanded and n.children:
                    child.expand()
                self.fill(child) if n.children else None

    def on_tree_node_expanded(self, event: Tree.NodeExpanded[Node]) -> None:
        self.opened.add(self.path(event.node))
        if event.node.data and not event.node.children:
            self.fill(event.node)

    def on_tree_node_collapsed(self, event: Tree.NodeCollapsed[Node]) -> None:
        path = self.path(event.node)
        self.opened.discard(path)
        self.room.setdefault(path, SHOWN)  # closed by hand: do not open it again

    def on_tree_node_selected(self, event: Tree.NodeSelected[Node]) -> None:
        if event.node.data and event.node.data.kind == "more" and event.node.parent:
            path = self.path(event.node.parent)
            self.room[path] = self.room.get(path, SHOWN) + SHOWN
            self.fill(event.node.parent)


class Modules(DataTable[Any]):
    """Status of every module, one row each."""

    def __init__(self, id: str) -> None:
        super().__init__(id=id, show_header=False, cursor_type="row", cell_padding=0)

    def on_mount(self) -> None:
        for key, width in (("mark", 2), ("name", 11), ("state", None)):
            self.add_column("", key=key, width=width)

    def update(self, states: Iterable[ModuleState], tick: int, palette: Palette) -> None:  # type: ignore[override]
        colours = {"running": palette.bright, "done": GOOD, "failed": SEVERITY_COLORS[Severity.CRITICAL]}
        for m in states:
            mark = Text(glyphs().status(m.status, tick), colours.get(m.status, palette.muted))
            if m.status == "running":
                state = Text()
                if m.total:
                    filled = round(8 * m.done / m.total)
                    state = Text.assemble((glyphs().bar * filled, palette.metal), (glyphs().rest * (8 - filled), palette.deep), " ")
                state.append(number(m.done) if m.done else human_time(m.elapsed), palette.ink)
            elif m.status == "waiting":
                state = Text(str(STATUS_NAMES["waiting"]), palette.muted)
            else:
                state = Text(m.note or human_time(m.elapsed), palette.muted, no_wrap=True)
            cells = (mark, Text(m.name, palette.ink if m.status != "waiting" else palette.muted), state)
            if m.name in self.rows:  # type: ignore[comparison-overlap]
                for key, cell in zip(("mark", "name", "state"), cells, strict=True):
                    if self.get_cell(m.name, key) != cell:
                        self.update_cell(m.name, key, cell, update_width=key == "state")
            else:
                self.add_row(*cells, key=m.name)


class ScanScreen(Screen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("escape", "back", tr("Home")),
        Binding("r", "report", tr("Report")),
        Binding("slash", "filter", tr("Filter")),
        Binding("s", "skip", tr("Skip module")),
        Binding("c", "stop", tr("Stop")),
        Binding("a", "again", tr("Scan again")),
        *(Binding(str(i), f"tab('{name}')", show=False) for i, name in enumerate(("structure", "found", "things", "work", "journal"), 1)),
    ]

    def __init__(self, scan: Scan | None = None, result: ScanResult | None = None) -> None:
        super().__init__()
        self.scan = scan
        self.result: ScanResult = result or scan.result  # type: ignore[union-attr]
        self.task_: asyncio.Task[ScanResult] | None = None
        self.tick = 0
        self.dirty = True
        self.last_tree = 0.0
        self.cost = 0.0
        self.written = 0  # log lines on screen
        self.kind_shown = ""

    @property
    def running(self) -> bool:
        return self.task_ is not None and not self.task_.done()

    @property
    def palette(self) -> Palette:
        return PALETTES.get(self.app.theme, PALETTES["gold"])

    def compose(self) -> ComposeResult:
        yield Static(id="head")
        with Horizontal(id="body"):
            with Vertical(id="side"):
                yield Modules("modules-side")
            with Vertical():
                with TabbedContent(id="tabs", initial="structure"):
                    with TabPane(tr("Structure"), id="structure"):
                        yield Structure(self.palette)
                    with TabPane(tr("Findings"), id="found"):
                        yield DataTable(id="findings", cursor_type="row")
                    with TabPane(tr("Assets"), id="things"):
                        with Horizontal(id="filter-row"):
                            yield Select[str]([], id="kinds", prompt=tr("All kinds"))
                            yield Input(placeholder=tr("Filter by text"), id="filter")
                        yield DataTable(id="assets", cursor_type="row")
                    with TabPane(tr("Modules"), id="work"):
                        yield Modules("modules-tab")
                    with TabPane(tr("Log"), id="journal"):
                        yield RichLog(id="log", wrap=True, max_lines=5000)
                with VerticalScroll(id="detail", can_focus=False):
                    yield Static(id="facts")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#findings", DataTable)
        table.add_column(tr("Severity"))
        table.add_column(tr("Finding"))
        table.add_column(tr("Where"))
        table = self.query_one("#assets", DataTable)
        for title in (tr("Kind"), tr("Asset"), tr("What it is")):
            table.add_column(title)
        if self.scan:
            self.scan.listeners.append(self.heard)
            self.task_ = asyncio.create_task(self.scan.run())
            self.task_.add_done_callback(self.finished)
        self.set_interval(0.2, self.beat)
        self.draw(everything=True)
        self.query_one("#tree").focus()

    # ---- events of the scan --------------------------------------------------

    def heard(self, event: dict[str, Any]) -> None:
        if event["type"] in ("asset", "finding"):
            self.dirty = True

    def finished(self, task: asyncio.Task[ScanResult]) -> None:
        if task.cancelled() or not self.is_attached:
            return
        if error := task.exception():
            self.notify(f"{type(error).__name__}: {error}", severity="error", markup=False, timeout=15)
            return
        try:
            Store().save(self.result)
        except Exception as e:
            self.notify(f"{tr('Not saved')}: {e}", severity="error", markup=False)
        self.draw(everything=True)
        found = self.result.severities()
        serious = found["critical"] + found["high"]
        self.notify(tr("Finished: {count} findings, {serious} serious. Press r for a report.", count=len(self.result.findings), serious=serious), title=self.result.target, markup=False)

    def beat(self) -> None:
        if self.running and self.is_current:
            self.tick += 1
            self.draw()

    # ---- drawing -------------------------------------------------------------

    def draw(self, everything: bool = False) -> None:
        r = self.result
        narrow = self.has_class("-narrow")
        head = Text.assemble(("Au ", f"bold {self.palette.bright}"), (subject(r), "bold"), no_wrap=True, overflow="ellipsis")
        if not self.running and (mark := grade(r)):
            head.append("  ").append_text(mark)
        profile = PROFILES.get(r.profile)
        head.append(f"  {f'{profile.karat}K ' if profile else ''}{profile.title if profile else r.profile}", self.palette.metal)
        head.append(f"  {human_time(r.elapsed)}", self.palette.muted)
        if not self.running:
            head.append(f"  {STATUS_NAMES.get(r.status, r.status)}", self.palette.muted)
        head.append("\n").append_text(severity_counts(r, words=not narrow))
        if not narrow:
            head.append("  ").append(counts(r).plain, self.palette.muted)
        self.query_one("#head", Static).update(head)
        for table in self.query(Modules):
            table.update(r.modules.values(), self.tick, self.palette)
        log = self.query_one("#log", RichLog)
        for when, level, module, message in r.log[self.written :]:
            colour = {"warn": SEVERITY_COLORS[Severity.MEDIUM], "error": SEVERITY_COLORS[Severity.CRITICAL]}.get(level, self.palette.muted)
            log.write(Text.assemble((time.strftime("%H:%M:%S ", time.localtime(when)), self.palette.muted), (f"{module} ", self.palette.metal), (message, colour)))
        self.written = len(r.log)
        # Drawing the tree of a big site takes time; spend at most a tenth of it on that.
        if everything or (self.dirty and time.monotonic() - self.last_tree > max(1.0, self.cost * 10)):
            started = time.monotonic()
            self.dirty = False
            self.query_one(Structure).show(build(r))
            self.draw_findings()
            self.draw_assets()
            self.last_tree = time.monotonic()
            self.cost = self.last_tree - started

    def draw_findings(self) -> None:
        table = self.query_one("#findings", DataTable)
        shown = self.result.sorted_findings()
        if table.row_count == len(shown):
            return
        cursor = table.cursor_row
        table.clear()
        for f in shown[: SHOWN * 5]:
            table.add_row(badge(f.severity), Text(describe(f)[0]), Text(where(f, self.result), self.palette.muted), key="\0".join(f.key))
        table.move_cursor(row=min(cursor, max(0, table.row_count - 1)))
        self.query_one("#tabs", TabbedContent).get_tab("found").label = f"{tr('Findings')} {len(shown)}"

    def draw_assets(self) -> None:
        kinds = self.query_one("#kinds", Select)
        have = self.result.counts()
        signature = ",".join(f"{k}{n}" for k, n in have.items())
        if signature != self.kind_shown:
            self.kind_shown = signature
            chosen = kinds.value
            with self.prevent(Select.Changed):
                kinds.set_options([(f"{kind_name(k, 2).capitalize()} {number(have[k])}", k) for k in KINDS if k in have])
                if isinstance(chosen, str) and chosen in have:
                    kinds.value = chosen
        wanted = kinds.value if isinstance(kinds.value, str) else ""
        needle = self.query_one("#filter", Input).value.lower().strip()
        table = self.query_one("#assets", DataTable)
        cursor = table.cursor_row
        table.clear()
        shown, room = 0, max(24, self.size.width // 2 - 6)
        for a in self.result.assets.values():
            if (wanted and a.kind != wanted) or (needle and needle not in a.value.lower() and needle not in str(a.data).lower()):
                continue
            shown += 1
            if shown <= SHOWN * 5:
                table.add_row(Text(kind_name(a.kind), self.palette.metal), Text(a.value if len(a.value) <= room else a.value[: room - 1] + "…"), Text(summary(a), self.palette.muted), key=a.key)
        table.move_cursor(row=min(cursor, max(0, table.row_count - 1)))

    # ---- details -------------------------------------------------------------

    def about_asset(self, a: Asset) -> Text:
        text = Text.assemble((kind_name(a.kind) + " ", self.palette.metal), (a.value, "bold"))
        for name, value in facts(a, 1000):
            text.append(f"\n{name}: ", self.palette.muted).append(value)
        text.append("\n" + tr("source: "), self.palette.muted).append(", ".join(sorted(a.sources)))
        for f in self.result.sorted_findings():
            if f.asset == a.key:
                text.append("\n").append_text(badge(f.severity)).append(" " + describe(f)[0])
        return text

    def about_finding(self, f: Finding) -> Text:
        title, about, fix = describe(f)
        text = Text.assemble(badge(f.severity), " ", (title, "bold"), ("\n" + (where(f, self.result) or self.result.target), self.palette.muted))
        if f.evidence:
            text.append("\n" + tr("Evidence: "), self.palette.metal).append(f.evidence)
        text.append(f"\n\n{about}\n\n").append(tr("Fix: "), self.palette.metal).append(fix)
        entry = CATALOGUE.get(f.id)
        if entry and (entry.cwe or entry.ref):
            text.append("\n" + "  ".join(x for x in (f"CWE-{entry.cwe}" if entry.cwe else "", entry.ref) if x), self.palette.muted)
        return text

    def tell(self, text: Text) -> None:
        self.query_one("#facts", Static).update(text)
        self.query_one("#detail").scroll_home(animate=False)

    @on(TabbedContent.TabActivated)
    def turned(self, event: TabbedContent.TabActivated) -> None:
        """The details below always belong to the list above."""
        if event.pane.id == "structure":
            self.node_shown(self.query_one(Structure).cursor_node)
            return
        for name, table in (("found", self.query_one("#findings", DataTable)), ("things", self.query_one("#assets", DataTable))):
            if event.pane.id == name and table.row_count:
                key = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value)
                if name == "found" and (f := self._finding(key)):
                    self.tell(self.about_finding(f))
                elif a := self.result.assets.get(key):
                    self.tell(self.about_asset(a))
                return
        self.tell(Text(""))

    @on(Tree.NodeHighlighted)
    def node_marked(self, event: Tree.NodeHighlighted[Node]) -> None:
        self.node_shown(event.node)

    def node_shown(self, node: TreeNode[Node] | None) -> None:
        n = node.data if node else None
        if n is None:
            return
        asset = self.result.assets.get(n.key)
        self.tell(self.about_asset(asset) if asset else Text.assemble((n.label, "bold"), f"  {n.note}  " if n.note else "  ", (tr("{count} assets below", count=n.size), self.palette.muted)))

    def _finding(self, key: str) -> Finding | None:
        return self.result.findings.get(tuple(key.split("\0")))  # type: ignore[arg-type]

    @on(DataTable.RowHighlighted, "#findings")
    def finding_shown(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value and (f := self._finding(event.row_key.value)) and self.query_one("#tabs", TabbedContent).active == "found":
            self.tell(self.about_finding(f))

    @on(DataTable.RowSelected, "#findings")
    def finding_opened(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value and (f := self._finding(event.row_key.value)):
            self.app.push_screen(Details(self.about_finding(f)))

    @on(DataTable.RowHighlighted, "#assets")
    def asset_shown(self, event: DataTable.RowHighlighted) -> None:
        if (a := self.result.assets.get(event.row_key.value or "")) and self.query_one("#tabs", TabbedContent).active == "things":
            self.tell(self.about_asset(a))

    @on(DataTable.RowSelected, "#assets")
    def asset_opened(self, event: DataTable.RowSelected) -> None:
        if a := self.result.assets.get(event.row_key.value or ""):
            self.app.push_screen(Details(self.about_asset(a)))

    @on(Select.Changed, "#kinds")
    @on(Input.Changed, "#filter")
    def refilter(self) -> None:
        self.draw_assets()

    # ---- keys ----------------------------------------------------------------

    def action_tab(self, name: str) -> None:
        self.query_one("#tabs", TabbedContent).active = name
        focus = {"structure": "#tree", "found": "#findings", "things": "#assets", "work": "#modules-tab", "journal": "#log"}[name]
        self.call_after_refresh(self.query_one(focus).focus)

    def action_filter(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "things"
        self.call_after_refresh(self.query_one("#filter").focus)

    def action_back(self) -> None:
        if isinstance(self.focused, Input):
            self.query_one("#assets").focus()
        else:
            self.app.leave_scan(self)  # type: ignore[attr-defined]

    def action_skip(self) -> None:
        if not self.running or not self.scan:
            return
        table = self.focused if isinstance(self.focused, Modules) else None
        name = str(table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value) if table and table.row_count else ""
        busy = [m for m in self.result.modules.values() if m.status == "running"]
        if self.result.modules.get(name) not in busy:
            name = max(busy, key=lambda m: m.elapsed).name if busy else ""
        if name:
            self.scan.skip_module(name)
            self.notify(tr("Skipped {name}", name=name), markup=False)

    def action_stop(self) -> None:
        if self.running and self.scan:
            self.scan.cancel()

    def action_again(self) -> None:
        if not self.running:
            url = str(self.result.options.get("url") or self.result.target)
            self.app.repeat(url if self.result.target != "local" else self.result.kind, self.result.profile, self)  # type: ignore[attr-defined]

    @work
    async def action_report(self) -> None:
        r = self.result
        safe = "".join(c if c.isalnum() or c in ".-" else "-" for c in r.target).strip("-.")[:60] or r.kind
        name = await self.app.push_screen_wait(SaveReport(f"aurecon-{safe}-{r.id[:6]}"))
        if not name:
            return
        try:
            path = export.write(r, Path(name).expanduser())
        except OSError as e:
            self.notify(str(e), severity="error", markup=False)
            return
        self.notify(str(path.absolute()), title=tr("Report written"), markup=False, timeout=10)


# ---- settings and guide -------------------------------------------------------------


class Settings(Screen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [Binding("ctrl+s", "save", tr("Save")), Binding("escape", "app.pop_screen", tr("Back"))]

    def compose(self) -> ComposeResult:
        cfg = Config.load()
        titles = {"general": tr("General"), "scan": tr("Scanning"), "network": tr("Network"), "keys": tr("API keys (optional, for more sources)")}
        with VerticalScroll(id="settings"):
            section = ""
            for name, (default, about) in SETTINGS.items():
                group = name.split(".")[0]
                if group not in titles:
                    continue
                if group != section:
                    section = group
                    yield Static(Text(titles[group]), classes="section")
                yield Static(Text(str(about)), classes="about")
                value, id = cfg.get(name), name.replace(".", "-")
                if name in CHOICES:
                    yield Select([(choice(name, c), c) for c in CHOICES[name]], value=value, allow_blank=False, id=id)
                elif isinstance(default, bool):
                    yield Switch(value, id=id)
                else:
                    yield Input(",".join(value) if isinstance(value, list) else str(value), password=group == "keys", id=id)
        yield Footer()

    def action_save(self) -> None:
        cfg = Config.load()
        before = cfg.get("general.language")
        for name in SETTINGS:
            found = self.query(f"#{name.replace('.', '-')}")
            if not found:
                continue
            value = found.first().value  # type: ignore[attr-defined]
            try:
                if cfg.set(name, value) == SETTINGS[name][0]:
                    cfg.unset(name)
            except ConfigError as e:
                self.notify(str(e), severity="error", markup=False)
                return
        try:
            cfg.save()
        except OSError as e:
            self.notify(str(e), severity="error", markup=False)
            return
        self.app.theme = str(cfg.get("general.theme"))
        self.app.console.push_theme(rich_theme(self.app.theme))
        if (wanted := cfg.get("general.language")) == before:
            self.notify(tr("Saved."), markup=False)
        elif self.app.open_scans():  # type: ignore[attr-defined]
            self.notify(tr("Saved. The new language shows after a restart, because a scan is still running."), markup=False)
        else:
            set_language(str(wanted))
            self.app.exit(AGAIN)
            return
        self.app.pop_screen()


class Guide(Screen[None]):
    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape,f1", "app.pop_screen", tr("Back"))]

    def compose(self) -> ComposeResult:
        with Horizontal(id="guide-body"):
            yield OptionList(*(Option(Text(t.title), id=t.name) for t in guide.topics()), id="topics")
            with VerticalScroll(id="page", can_focus=True):
                yield Markdown(id="text")
        yield Footer()

    @on(OptionList.OptionHighlighted, "#topics")
    async def turn(self, event: OptionList.OptionHighlighted) -> None:
        await self.query_one("#text", Markdown).update(guide.read(str(event.option.id)) or "")
        self.query_one("#page").scroll_home(animate=False)

    @on(OptionList.OptionSelected, "#topics")
    def into(self) -> None:
        self.query_one("#page").focus()


class Laws(Screen[None]):
    """What the law says about all this, country by country."""

    BINDINGS: ClassVar[list[BindingType]] = [Binding("escape,f3", "app.pop_screen", tr("Back")), Binding("slash", "search", tr("Filter"))]

    def compose(self) -> ComposeResult:
        yield Input(placeholder=tr("Country, continent, topic or any word"), id="law-filter")
        yield DataTable(id="laws", cursor_type="row")
        with VerticalScroll(id="law-detail", can_focus=False):
            yield Static(id="law-text")
        yield Static(Text(laws.about()), id="law-about")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#laws").focus()

    @on(Resize)
    @on(Input.Changed, "#law-filter")
    def search(self) -> None:
        """Without a word everything, and the user's own country first."""
        text = self.query_one("#law-filter", Input).value.strip()
        self.found = laws.find(text)
        if not text:
            own = laws.of_country(region.home(Config.load()))
            self.found = [*own, *(x for _, places in laws.grouped(self.found) for _, items in places for x in items if x not in own)]
        table, topic = self.query_one("#laws", DataTable), laws.topic(text)
        table.clear(columns=True)
        room = self.app.size.width - 10
        first, last = (24, 30) if room > 84 else (max(12, room * 3 // 10), 0)
        widths = (first, room - first - last, last)
        for title, width in zip((tr("Country or region"), tr("Law"), tr("Articles")), widths, strict=True):
            if width:
                head = Text(title)
                head.truncate(width, overflow="ellipsis")
                table.add_column(head, width=width)
        for i, x in enumerate(self.found):
            cells = [Text(t) for t, width in zip((laws.place_name(x.place), x.name, x.short(topic)), widths, strict=True) if width]
            for cell, width in zip(cells, widths, strict=False):
                cell.truncate(width, overflow="ellipsis")
            table.add_row(*cells, key=str(i))
        code = laws.country(text)
        self.query_one("#law-text", Static).update(Text(tr("no entry for {country} yet; the treaties are under: {command}", country=laws.place_name(code), command="world") if code and not self.found else ""))

    @on(DataTable.RowHighlighted, "#laws")
    def show(self, event: DataTable.RowHighlighted) -> None:
        x = self.found[int(str(event.row_key.value))]
        self.query_one("#law-text", Static).update(Text.assemble((laws.place_name(x.place), "au"), "\n").append_text(law_text(x)))
        self.query_one("#law-detail").scroll_home(animate=False)

    @on(DataTable.RowSelected, "#laws")
    def open(self, event: DataTable.RowSelected) -> None:
        self.app.push_screen(Details(law_text(self.found[int(str(event.row_key.value))])))

    @on(Input.Submitted, "#law-filter")
    def into(self) -> None:
        self.query_one("#laws").focus()

    def action_search(self) -> None:
        self.query_one("#law-filter").focus()


# ---- application --------------------------------------------------------------------


class AuReconApp(App[str]):
    TITLE = "AuRecon"
    CSS_PATH = "app.tcss"
    ENABLE_COMMAND_PALETTE = False
    HORIZONTAL_BREAKPOINTS = [(0, "-narrow"), (84, "-wide")]
    BINDINGS: ClassVar[list[BindingType]] = [Binding("ctrl+q", "quit", tr("Quit"), show=False, priority=True), Binding("ctrl+c", "quit", show=False)]

    def __init__(self, target: str = "", profile: str = "") -> None:
        super().__init__()
        self.home = Home(target, profile)
        self.scans: dict[str, ScanScreen] = {}
        self.shop: Any = None
        for p in PALETTES.values():
            self.register_theme(textual_theme(p))
        wanted = str(Config.load().get("general.theme"))
        self.theme = wanted if wanted in PALETTES else "gold"
        self.console.push_theme(rich_theme(self.theme))

    def on_mount(self) -> None:
        self.push_screen(self.home)

    def open_scans(self) -> list[ScanScreen]:
        return [s for s in self.scans.values() if s.running]

    def show_scan(self, screen: ScanScreen) -> None:
        self.scans[screen.result.id] = screen
        self.install_screen(screen, screen.result.id)
        self.push_screen(screen.result.id)

    def open_scan(self, ref: str) -> None:
        if ref in self.scans:
            self.push_screen(ref)
        elif result := Store().load(ref):
            self.push_screen(ScanScreen(result=result))

    def leave_scan(self, screen: ScanScreen) -> None:
        """A running scan goes on in the background; a finished one is put away."""
        self.pop_screen()
        if not screen.running and screen.result.id in self.scans:
            del self.scans[screen.result.id]
            self.uninstall_screen(screen)

    def repeat(self, target: str, profile: str, screen: ScanScreen) -> None:
        self.leave_scan(screen)
        self.home.depth = profiles.find(profile) or self.home.depth
        self.home.begin(target)

    def practice(self) -> str:
        """Starts the practice shop once and says where it is."""
        if self.shop is None:
            from aurecon import demo

            self.shop = demo.start()
        return f"http://127.0.0.1:{self.shop.server_port}/"

    def action_guide(self) -> None:
        self.push_screen(Guide())

    def action_settings(self) -> None:
        self.push_screen(Settings())

    def action_laws(self) -> None:
        self.push_screen(Laws())

    async def on_unmount(self) -> None:
        running = [s for s in self.scans.values() if s.running and s.scan]
        for s in running:
            assert s.scan
            s.scan.cancel()
        if running:
            await asyncio.wait([s.task_ for s in running if s.task_], timeout=3)
            for s in running:
                if s.task_ and s.task_.done() and not s.task_.cancelled():
                    try:
                        Store().save(s.result)
                    except Exception:
                        pass
        if self.shop is not None:
            self.shop.shutdown()
