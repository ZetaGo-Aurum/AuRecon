# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Writes the manual page from the commands themselves, so it cannot go stale.

    python packaging/manpage.py VERSION SECONDS > aurecon.1
"""

from __future__ import annotations

import sys
import time

import click

from aurecon.cli import cli
from aurecon.core.i18n import tr
from aurecon.ui.help import EXAMPLES, SECTIONS


def plain(text: object) -> str:
    """Text that roff shows as it is."""
    out = str(text).replace("\\", "\\e").replace("-", "\\-").replace("'", "\\(aq").replace("`", "\\(ga")
    return "\n".join("\\&" + line if line.startswith(".") else line for line in out.splitlines())


def value(p: click.Option) -> str:
    kind = p.type.name.upper()
    return p.metavar or {"INTEGER": "N", "INTEGER RANGE": "N", "FLOAT": "N", "FLOAT RANGE": "N"}.get(kind, kind)


def option(p: click.Option) -> str:
    names = ", ".join(f"\\fB{plain(n)}\\fR" for n in [*sorted(p.opts, key=len), *p.secondary_opts])
    more = "" if p.is_flag or p.count else f" \\fI{plain(value(p))}\\fR"
    return f".TP\n{names}{more}\n{plain(p.help or '')}\n"


def main(version: str, seconds: str) -> None:
    date = time.strftime("%Y-%m-%d", time.gmtime(int(seconds)))
    out = [f'.TH AURECON 1 "{date}" "AuRecon {version}" "{tr("User commands")}"\n']

    def section(title: str) -> None:
        out.append(f'.SH "{title.upper()}"\n')

    section(tr("Name"))
    out.append(f"aurecon \\- {plain(tr('deep reconnaissance for web, network, WiFi, phone and people'))}\n")
    section(tr("Synopsis"))
    out.append(f".B aurecon\n[\\fI{tr('COMMAND')}\\fR] \\fITARGET\\fR... [\\fI{tr('OPTIONS')}\\fR]\n")
    section(tr("Description"))
    out.append(plain(tr("Maps a target down to its roots and says what that means for its security. The type of target is recognised by itself: a site, IP address, network range, AS number, phone number, email address, @username, device address or file. Without arguments the interactive screen opens.")) + "\n.PP\n" + plain(tr("Use it on systems you own or may test.")) + "\n")  # fmt: skip
    section(tr("Commands"))
    context = click.Context(cli, info_name="aurecon")
    common = {o for p in cli.commands["scan"].params for o in p.opts}
    for title, names in SECTIONS:
        out.append(f'.SS "{plain(title)}"\n')
        for name in names:
            command = cli.commands[name]
            out.append(f".TP\n\\fBaurecon {name}\\fR\n{plain(command.short_help or '')}\n")
            own = [p for p in command.params if isinstance(p, click.Option) and not set(p.opts) & common]
            if name != "scan" and own:
                out += [".RS\n", *(option(p) for p in own), ".RE\n"]
            for sub, c in getattr(command, "commands", {}).items():
                out.append(f".RS\n.TP\n\\fBaurecon {name} {sub}\\fR\n{plain(c.short_help or '')}\n.RE\n")
    section(tr("Options of a scan"))
    out += [option(p) for p in cli.commands["scan"].get_params(context) if isinstance(p, click.Option)]
    section(tr("Examples"))
    out += [f".TP\n\\fB{plain(command)}\\fR\n{plain(about)}\n" for command, about in EXAMPLES]
    section(tr("Exit status"))
    for code, about in (
        (0, tr("done")), (1, tr("failed")), (2, tr("wrong use of the command")),
        (3, tr("a finding as severe as --fail-on asks for")), (130, tr("stopped with Ctrl+C")),
    ):  # fmt: skip
        out.append(f".TP\n{code}\n{plain(about)}\n")
    section(tr("Environment"))
    for name, about in (
        ("AURECON_LANG", tr("language, e.g. ja, ar or es")),
        ("AURECON_HOME", tr("one folder for settings, history and cache")),
        ("AURECON_ENGINE", tr("path of the native engine, or off")),
        ("AURECON_TOKEN", tr("fixed token for the web interface")),
        ("AURECON_CHROME", tr("path of Chrome or Chromium, for screenshots")),
        ("NO_COLOR", tr("no colours")),
    ):
        out.append(f".TP\n.B {name}\n{plain(about)}\n")
    section(tr("See also"))
    out.append(plain("aurecon guide, https://github.com/ZetaGo-Aurum/AuRecon") + "\n")
    sys.stdout.write("".join(out))


main(*sys.argv[1:3])
