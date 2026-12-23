# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Gold, in three alloys. One palette for the terminal, the TUI, the web and the reports."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING

from aurecon import __version__
from aurecon.core.i18n import tr
from aurecon.core.models import Severity

if TYPE_CHECKING:
    from rich.console import Console
    from rich.text import Text
    from rich.theme import Theme


@dataclass(frozen=True, slots=True)
class Palette:
    name: str
    bright: str  # headings, the active thing
    metal: str  # accents, bars
    deep: str  # borders, quiet accents
    ground: str  # page
    surface: str  # panel
    raised: str  # hovered or selected
    ink: str  # text
    muted: str  # secondary text


PALETTES = {
    p.name: p
    for p in (
        Palette("gold", "#FFD700", "#D4AF37", "#8C6D1F", "#0B0A07", "#14120C", "#241F12", "#F4ECD8", "#A89B7B"),
        Palette("white-gold", "#F3EFE4", "#CFC8B4", "#857F6E", "#0B0B0C", "#141416", "#232327", "#F1F0EC", "#A3A19A"),
        Palette("rose-gold", "#FFC2B0", "#DE9E8B", "#8F5A4C", "#0C0908", "#171110", "#2A1E1B", "#F6EAE6", "#AC958D"),
    )
}

# State, not decoration: these stay the same in every alloy and always come with a word.
SEVERITY_COLORS = {Severity.CRITICAL: "#DC3C3D", Severity.HIGH: "#F18A59", Severity.MEDIUM: "#FBB315", Severity.LOW: "#5AA2EE", Severity.INFO: "#9C9C9C"}
GOOD = "#0AAC23"


def _unicode() -> bool:
    # Rich replaces sys.stdout while something moves on screen; the original knows its encoding.
    encoding = (getattr(sys.stdout, "encoding", "") or getattr(sys.__stdout__, "encoding", "") or "").lower().replace("-", "")
    return encoding in ("utf8", "cp65001") and os.environ.get("TERM") not in ("linux", "dumb")


class Glyphs:
    """Symbols, with plain ASCII for old consoles."""

    def __init__(self, fancy: bool) -> None:
        self.fancy = fancy
        self.severity = dict(zip(sorted(Severity, reverse=True), "◆▲●○·" if fancy else "#!*-.", strict=True))
        self.done, self.failed, self.skipped, self.waiting = "✓✗↷·" if fancy else "+x>."
        self.bar, self.rest = ("━", "─") if fancy else ("=", "-")
        self.spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏" if fancy else "|/-\\"
        self.arrow = "›" if fancy else ">"

    def status(self, status: str, tick: int = 0) -> str:
        if status == "running":
            return self.spinner[tick % len(self.spinner)]
        return {"done": self.done, "failed": self.failed, "waiting": self.waiting}.get(status, self.skipped)


_glyphs: Glyphs | None = None


def glyphs() -> Glyphs:
    global _glyphs
    if _glyphs is None:
        _glyphs = Glyphs(_unicode())
    return _glyphs


def prepare_streams() -> None:
    """Output never crashes on a character the terminal or the pipe cannot show."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            if os.name == "nt" and not stream.isatty():
                stream.reconfigure(encoding="utf-8", errors="replace")
            else:
                stream.reconfigure(errors="replace")
    glyphs()


def rich_theme(name: str = "gold") -> Theme:
    """Names for the colours, so the code that prints says what it means."""
    from rich.theme import Theme

    p = PALETTES.get(name, PALETTES["gold"])
    # Body text keeps the terminal's own colour, so light backgrounds stay readable.
    styles = {
        "au": f"bold {p.metal}", "au.bright": f"bold {p.bright}", "au.dim": p.deep, "au.muted": "dim",
        "good": GOOD, "bad": SEVERITY_COLORS[Severity.CRITICAL], "bar": p.metal, "rest": p.deep,
        **{f"sev.{s.label}": ("bold " if s >= Severity.HIGH else "") + SEVERITY_COLORS[s] for s in Severity},
    }  # fmt: skip
    return Theme(styles)


def css(name: str = "gold") -> str:
    """The palette as variables for the web interface and the HTML report."""
    p = PALETTES.get(name, PALETTES["gold"])
    names = {k: getattr(p, k) for k in ("bright", "metal", "deep", "ground", "surface", "raised", "ink", "muted")}
    names |= {s.label: color for s, color in SEVERITY_COLORS.items()} | {"good": GOOD}
    return ":root{" + ";".join(f"--{k}:{v}" for k, v in names.items()) + "}\n"


def console(*, stderr: bool = False, theme: str = "gold", **kw: object) -> Console:
    from rich.console import Console

    out = Console(stderr=stderr, theme=rich_theme(theme), emoji=False, highlight=False, safe_box=True, **kw)  # type: ignore[arg-type]
    if not out.is_terminal and "width" not in kw and "COLUMNS" not in os.environ:
        out.width = 160  # a pipe has no edge; keep rows whole for grep
    return out


def slogan() -> str:
    return tr("reconnaissance refined to gold", "pengintaian semurni emas")


def banner(width: int = 80) -> Text:
    """The element tile: atomic number 79, symbol Au."""
    from rich.text import Text

    if width < 34:
        return Text.assemble(("Au", "au.bright"), ("Recon", "au"), (f"  {__version__}", "au.muted"))
    top, side, bottom = ("╭────────╮", "│", "╰────────╯") if glyphs().fancy else ("+--------+", "|", "+--------+")
    beside = [Text(), Text.assemble(("A u R e c o n", "au.bright")), Text(slogan(), "au.muted"), Text(f"v{__version__}", "au.muted"), Text()]
    tile = [Text(top, "au.dim"), Text.assemble((side, "au.dim"), ("79      ", "au.muted"), (side, "au.dim")), Text.assemble((side, "au.dim"), ("   Au   ", "au.bright"), (side, "au.dim")), Text.assemble((side, "au.dim"), ("  196.97", "au.muted"), (side, "au.dim")), Text(bottom, "au.dim")]
    out = Text()
    for i, (left, right) in enumerate(zip(tile, beside, strict=True)):
        out.append_text(left).append("  ").append_text(right)
        if i < len(tile) - 1:
            out.append("\n")
    return out
