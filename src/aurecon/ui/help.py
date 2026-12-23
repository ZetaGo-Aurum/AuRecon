# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Help screens in gold instead of Click's plain ones, and forgiving commands."""

from __future__ import annotations

import difflib
import io
import shutil

import click
from rich.console import RenderableType
from rich.table import Table
from rich.text import Text

from aurecon.core.i18n import T, tr
from aurecon.ui.theme import banner, console

SECTIONS: list[tuple[T, list[str]]] = [
    (T("Start here", "Mulai di sini"), ["scan", "tui", "serve", "guide", "demo"]),
    (T("Parts of a web scan", "Bagian dari pemindaian web"), ["subs", "dns", "whois", "ports", "probe", "tech", "tls", "headers", "crawl", "js", "dirs", "api", "docs", "archive", "shots", "dork"]),
    (T("Other targets", "Target lain"), ["wifi", "lan", "phone", "email", "user", "ip", "net", "asn", "mac", "file"]),
    (T("Results", "Hasil"), ["scans", "show", "report", "diff"]),
    (T("Setup", "Pengaturan"), ["config", "data", "modules", "doctor", "completion"]),
]
EXAMPLES: list[tuple[str, T]] = [
    ("aurecon example.com", T("everything about a web site", "semua tentang sebuah situs")),
    ("aurecon example.com -p deep -o report.html", T("down to the roots, with a report", "sampai ke akar, plus laporan")),
    ("aurecon +6281234567890", T("a phone number", "nomor telepon")),
    ("aurecon wifi", T("WiFi around you", "WiFi di sekitar Anda")),
    ("aurecon demo", T("a practice site on your own machine", "situs latihan di mesin Anda sendiri")),
]


def _render(items: list[RenderableType]) -> str:
    width = min(100, shutil.get_terminal_size((90, 24)).columns)
    colour = console(width=width)
    out = console(width=width, file=io.StringIO(), force_terminal=colour.is_terminal, color_system=colour.color_system if colour.is_terminal else None)
    for item in items:
        out.print(item)
    text = str(out.file.getvalue())  # type: ignore[attr-defined]
    return "\n".join(line.rstrip() for line in text.splitlines()).rstrip()


def _pairs(rows: list[tuple[str, str]], first: int = 0) -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="au", no_wrap=True, min_width=first)
    table.add_column()
    for a, b in rows:
        table.add_row(f"  {a}", Text(b))
    return table


class Command(click.Command):
    def get_help_option(self, ctx: click.Context) -> click.Option | None:
        option = super().get_help_option(ctx)
        if option:
            option.help = tr("Show this help", "Tampilkan bantuan ini")
        return option

    def get_help(self, ctx: click.Context) -> str:
        usage = Text.assemble((tr("Usage: ", "Pemakaian: "), "au.muted"), (" ".join([ctx.command_path, *self.collect_usage_pieces(ctx)]), "bold"))
        items: list[RenderableType] = [usage, Text(), Text(self.help or self.short_help or "")]
        rows = []
        for p in self.get_params(ctx):
            if isinstance(p, click.Option) and not p.hidden:
                names = ", ".join([*sorted(p.opts, key=len), *p.secondary_opts])
                value = "" if p.is_flag or p.count else f" {p.metavar or p.type.name.upper()}"
                rows.append((names + value, p.help or ""))
        if rows:
            items += [Text(), Text(tr("Options", "Opsi"), "au.bright"), _pairs(rows)]
        if self.epilog:
            items += [Text(), Text(self.epilog, "dim")]
        return _render(items)


class Main(click.Group):
    """`aurecon <anything>` scans it; `aurecon <command>` runs the command."""

    command_class = Command

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        own = {o for p in self.get_params(ctx) for o in p.opts}
        if args and args[0].startswith("-") and args[0].split("=")[0] not in own and args[0] != "-":
            args = ["scan", *args]  # aurecon -p deep example.com
        return super().parse_args(ctx, args)

    def resolve_command(self, ctx: click.Context, args: list[str]) -> tuple[str | None, click.Command | None, list[str]]:
        name = args[0]
        if name in self.commands:
            return super().resolve_command(ctx, args)
        if name.isascii() and name.isalpha() and len(name) > 2 and (close := difflib.get_close_matches(name.lower(), self.commands, 1, 0.7)):
            raise click.UsageError(tr(f"No command '{name}'. Did you mean 'aurecon {close[0]}'?", f"Tidak ada perintah '{name}'. Maksud Anda 'aurecon {close[0]}'?"), ctx)
        return "scan", self.commands["scan"], args

    def get_help(self, ctx: click.Context) -> str:
        items: list[RenderableType] = [banner(), Text()]
        items.append(Text.assemble(("  aurecon ", "au.bright"), (tr("TARGET", "TARGET"), "bold"), tr("   scan a site, IP, network, number, email, @name or file", "   pindai situs, IP, jaringan, nomor, email, @nama, atau berkas")))
        items.append(Text.assemble(("  aurecon", "au.bright"), tr("          open the interactive screen", "          buka layar interaktif")))
        items += [Text(), Text(tr("Examples", "Contoh"), "au.bright"), _pairs([(cmd, str(text)) for cmd, text in EXAMPLES])]
        width = max(len(n) for n in self.commands) + 2
        for title, names in SECTIONS:
            rows = [(n, str(self.commands[n].short_help or "")) for n in names if n in self.commands]
            if rows:
                items += [Text(), Text(str(title), "au.bright"), _pairs(rows, width)]
        items += [Text(), Text(tr("More: aurecon COMMAND --help, aurecon guide", "Selengkapnya: aurecon PERINTAH --help, aurecon guide"), "dim")]
        return _render(items)


class Group(click.Group):
    """A command with sub-commands of its own."""

    command_class = Command

    def get_help(self, ctx: click.Context) -> str:
        usage = Text.assemble((tr("Usage: ", "Pemakaian: "), "au.muted"), (f"{ctx.command_path} {tr('COMMAND', 'PERINTAH')}", "bold"))
        items: list[RenderableType] = [usage, Text(), Text(self.help or ""), Text()]
        items.append(_pairs([(f"{ctx.command_path} {n}", str(c.short_help or c.help or "")) for n, c in self.commands.items()]))
        return _render(items)


