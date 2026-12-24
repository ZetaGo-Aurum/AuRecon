# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Scan results as terminal output. Values from a target are never read as markup."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from rich.cells import cell_len
from rich.console import Console, Group, RenderableType
from rich.padding import Padding
from rich.rule import Rule
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from aurecon.core.findings import CATALOGUE, describe
from aurecon.core.i18n import tr
from aurecon.core.models import KINDS, Asset, Finding, ScanResult, Severity
from aurecon.core.score import score
from aurecon.core.text import human_time
from aurecon.report.tree import Node, build
from aurecon.report.view import grouped, where
from aurecon.report.words import CONFIDENCE_NAMES, SEVERITY_NAMES, STATUS_NAMES, facts, kind_name, number, plural, summary
from aurecon.ui.theme import GOOD, SEVERITY_COLORS, glyphs

if TYPE_CHECKING:
    from aurecon.core.laws import Law
    from aurecon.core.profiles import Profile

INDENT = 11  # the width of a badge
LABEL_STYLES = {"site": "au", "subdomain": "au", "domain": "au.bright", "ip": "au", "wifi": "au", "group": "au.dim", "folder": "au.dim", "secret": "sev.high"}


def badge(level: Severity, word: bool = True) -> Text:
    mark = glyphs().severity[level]
    style = ("bold " if level >= Severity.HIGH else "") + SEVERITY_COLORS[level]
    return Text(f"{mark} {str(SEVERITY_NAMES[level]).upper():<8}" if word else mark, style)


def finding_line(f: Finding, r: ScanResult) -> Text:
    line = Text.assemble(badge(f.severity), " ", describe(f)[0])
    if place := where(f, r):
        line.append(f"  {place}", "dim")
    return line


def one_line(console: Console, text: Text) -> None:
    """Cut to fit a screen, complete in a pipe or a file."""
    if console.is_terminal:
        console.print(text, no_wrap=True, overflow="ellipsis")
    else:
        console.print(text, soft_wrap=True)


def tree(node: Node, *, most: int = 12, depth: int = 6) -> Tree:
    """`most` children per branch and `depth` levels; 0 means everything."""
    fancy = glyphs().fancy

    def label(n: Node) -> Text:
        text = Text(overflow="ellipsis", no_wrap=True)
        if n.severity is not None and n.severity >= Severity.LOW:
            text.append_text(badge(n.severity, word=False)).append(" ")
        text.append(n.label, LABEL_STYLES.get(n.kind, ""))
        if n.note:
            text.append(f"  {n.note}", "dim")
        return text

    def fill(branch: Tree, n: Node, left: int) -> None:
        shown = n.children[:most] if most else n.children
        for child in shown:
            twig = branch.add(label(child))
            if child.children:
                if left != 1:
                    fill(twig, child, left - 1)
                else:
                    twig.add(Text(f"… {number(child.size)}" if fancy else f"... {number(child.size)}", "dim"))
        if len(n.children) > len(shown):
            rest = len(n.children) - len(shown)
            branch.add(Text(tr("… {count} more", count=number(rest)), "dim"))

    top = Tree(label(node), guide_style="au.dim")
    fill(top, node, depth)
    return top


def counts(r: ScanResult) -> Text:
    """`42 subdomains · 12 ports · 391 pages`"""
    have = r.counts()
    parts = [plural(have[k], k) for k in KINDS if have.get(k) and k not in ("domain", "record", "host")]
    return Text(" · ".join(parts))


def severity_counts(r: ScanResult, *, words: bool = True) -> Text:
    out = Text()
    for level in sorted(Severity, reverse=True):
        n = sum(1 for f in r.findings.values() if f.severity == level)
        if n:
            out.append("  " if out else "")
            out.append_text(badge(level, word=False)).append(f" {n} {SEVERITY_NAMES[level]}" if words else f" {n}")
    return out or Text(tr("nothing to report"), "dim")


def grade(r: ScanResult) -> Text | None:
    points, letter = score(r)
    if points is None:
        return None
    color = GOOD if points >= 85 else SEVERITY_COLORS[Severity.MEDIUM if points >= 55 else Severity.CRITICAL]
    return Text.assemble((f"{letter} ", f"bold {color}"), (f"{points}/100", color))


def rule(title: str) -> Rule:
    return Rule(Text(title, "au"), style="au.dim", align="left")


def findings(r: ScanResult, *, details: bool = False, least: Severity = Severity.INFO, places: int = 3) -> RenderableType:
    out: list[RenderableType] = []
    for group in grouped(r):
        f = group[0]
        if f.severity < least:
            continue
        title, about, fix = describe(f)
        head = Text.assemble(badge(f.severity), " ", (title, "bold" if f.severity >= Severity.HIGH else ""))
        if f.confidence == "tentative":
            head.append(f"  ({CONFIDENCE_NAMES[f.confidence]})", "dim")
        out.append(head)
        spots = [x for x in dict.fromkeys(where(f, r) for f in group) if x]
        for spot in spots[: 50 if details else places]:
            out.append(Padding(Text(spot, "dim", overflow="fold"), (0, 0, 0, INDENT)))
        if len(spots) > places and not details:
            out.append(Padding(Text(tr("and {count} more", count=len(spots) - places), "dim"), (0, 0, 0, INDENT)))
        if details:
            if f.evidence:
                out.append(Padding(Text(f.evidence, "au.dim", overflow="fold"), (0, 0, 0, INDENT)))
            out.append(Padding(Text(about), (0, 0, 0, INDENT)))
            out.append(Padding(Text.assemble((tr("Fix: "), "au"), fix), (0, 0, 0, INDENT)))
            entry = CATALOGUE.get(f.id)
            if entry and entry.ref:
                out.append(Padding(Text(entry.ref, "dim", overflow="fold"), (0, 0, 0, INDENT)))
            out.append(Text())
    return Group(*out) if out else Text(tr("Nothing to report."), "dim")


def headline(r: ScanResult) -> Table:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="au", no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(tr("Target"), Text(r.target if r.target != "local" else kind_name(r.kind) if r.kind == "wifi" else tr("local network")))
    if mark := grade(r):
        grid.add_row(tr("Score"), mark)
    grid.add_row(tr("Found"), counts(r))
    grid.add_row(tr("Findings"), severity_counts(r))
    note = f"{human_time(r.elapsed)} · {r.profile} · {time.strftime('%Y-%m-%d %H:%M', time.localtime(r.started))}"
    if r.status not in ("done", "running"):
        note += f" · {STATUS_NAMES.get(r.status, r.status)}"
    grid.add_row(tr("Scan"), Text(note, "dim"))
    return grid


def problems(r: ScanResult) -> list[Text]:
    """What did not work, so that silence is never mistaken for safety."""
    out = [Text(f"{glyphs().failed} {m.name}: {m.note}", "bad") for m in r.modules.values() if m.status == "failed"]
    out += [Text(f"! {module}: {message}", "sev.medium") for _, level, module, message in r.log if level == "warn"][:12]
    return out


def report(console: Console, r: ScanResult, *, most: int = 12, depth: int = 6, details: bool = False) -> None:
    """The result as shown at the end of a scan and by `aurecon show`."""
    if len(r.assets) > 1:
        console.print()
        console.print(rule(tr("Structure")))
        console.print(tree(build(r), most=most, depth=depth))
    elif r.assets:
        only = next(iter(r.assets.values()))
        console.print()
        console.print(fact_table(only))
    console.print()
    console.print(rule(tr("Findings")))
    console.print(findings(r, details=details))
    if bad := problems(r):
        console.print()
        console.print(rule(tr("Not complete")))
        for line in bad:
            console.print(line)
    console.print()
    console.print(rule(tr("Summary")))
    console.print(headline(r))


def fact_table(a: Asset) -> Table:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="au", no_wrap=True)
    grid.add_column(overflow="fold")
    grid.add_row(kind_name(a.kind), Text(a.value, "bold"))
    for name, value in facts(a):
        grid.add_row(name, Text(value))
    grid.add_row(tr("source"), Text(", ".join(sorted(a.sources)), "dim"))
    return grid


def asset_table(items: list[Asset]) -> Table:
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="au")
    table.add_column(tr("Asset"), overflow="fold")
    table.add_column(tr("What it is"), style="dim", overflow="fold")
    for a in items:
        table.add_row(Text(a.value), Text(summary(a, 160)))
    return table


def plan_line(kind: str, target: str, profile: Profile) -> Text:
    return Text.assemble(("Au ", "au.bright"), (target, "bold"), (f"  {kind}", "dim"), (f"  {profile.karat}K {profile.title}", "au"))


def law_table(items: list[Law], topic: str = "") -> RenderableType:
    """One line per law, by continent and country."""
    from aurecon.core.laws import grouped

    out: list[RenderableType] = []
    for region, places in grouped(items):
        table = Table.grid(padding=(0, 2))
        table.add_column(style="au", max_width=26, overflow="fold")
        table.add_column(overflow="fold")
        for place, laws in places:
            for i, x in enumerate(laws):
                table.add_row("" if i else place, Text.assemble(x.name, (f"  {x.short(topic)}", "dim")))
        out += [Text(), rule(region), table]
    return Group(*out)


def law_text(x: Law) -> Text:
    """Everything about one law."""
    text = Text.assemble((x.name, "bold"))
    if x.name != x.title or x.english:
        text.append(f"\n{x.title if x.name != x.title else x.english}", "dim")
    refs = x.refs()
    width = max((cell_len(about) for about, _ in refs), default=0)
    for about, ref in refs:
        text.append(f"\n{about}{' ' * (width - cell_len(about))}  ", "au").append(ref)
    if x.note:
        text.append(f"\n{tr(x.note)}")
    return text.append(f"\n{x.url}", "dim")


def law_details(items: list[Law]) -> RenderableType:
    from aurecon.core.laws import grouped

    out: list[RenderableType] = []
    for _, places in grouped(items):
        for place, laws in places:
            out += [Text(), rule(place)]
            for i, x in enumerate(laws):
                out += [Text()] * bool(i) + [Padding(law_text(x), (0, 0, 0, 2))]
    return Group(*out)
