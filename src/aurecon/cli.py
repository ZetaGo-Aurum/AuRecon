# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The `aurecon` command."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

import click

from aurecon import NAME, __version__
from aurecon.core import paths
from aurecon.core.i18n import T, offer, set_language, system, tr
from aurecon.ui.help import Command, Group, Main
from aurecon.ui.theme import console, glyphs, prepare_streams

if TYPE_CHECKING:
    from rich.console import Console

    from aurecon.core.config import Config
    from aurecon.core.models import ScanResult
    from aurecon.core.plan import Plan
    from aurecon.core.scan import Scan


def _language() -> str:
    """Help texts are fixed while the commands are defined, so look ahead for --lang."""
    for i, arg in enumerate(sys.argv[1:], 1):
        if arg.startswith("--lang="):
            return arg[7:]
        if arg == "--lang" and i + 1 < len(sys.argv):
            return sys.argv[i + 1]
        if not arg.startswith("-"):
            break
    if own := os.environ.get("AURECON_LANG") or os.environ.get("AURECON_GENERAL_LANGUAGE"):
        return own
    from aurecon.core.config import Config

    return str(Config.load().get("general.language"))


set_language(_language())

DEPTH = tr("Depth: passive, quick, standard or deep (or 10k, 14k, 18k, 24k)")
FAILED = 1
FOUND = 3
STOPPED = 130


class Unfit(Exception):
    """This target cannot be scanned as asked; the next one in a list may."""

    def __init__(self, reason: object, code: int = 2) -> None:
        super().__init__(str(reason))
        self.code = code


def fail(message: object, code: int = FAILED) -> NoReturn:
    click.echo(click.style(f"{glyphs().failed} {message}", fg="red"), err=True)
    raise SystemExit(code)


@click.group(cls=Main, invoke_without_command=True, context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100})
@click.option("--lang", metavar="LANG", help=tr("Language of this call, e.g. ja, ar or es"))
@click.version_option(__version__, "-V", "--version", prog_name=NAME, message="%(prog)s %(version)s", help=tr("Show the version"))
@click.pass_context
def cli(ctx: click.Context, lang: str | None) -> None:
    if lang:
        set_language(lang)
    if ctx.invoked_subcommand is None:
        if sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
            ctx.invoke(tui)
        else:
            click.echo(ctx.get_help())


# ---- scans ------------------------------------------------------------------------


def scan_options(f: Callable[..., Any]) -> Callable[..., Any]:
    options = [
        click.option("-p", "--profile", metavar="DEPTH", help=DEPTH),
        click.option("-y", "--yes", is_flag=True, help=tr("I own the target or have permission: do not ask")),
        click.option("-o", "--output", multiple=True, metavar="FILE", help=tr("Write a report: .html .md .json .jsonl .csv .sarif .txt (repeatable)")),
        click.option("--only", metavar="A,B", help=tr("Run just these modules, and what they need")),
        click.option("--also", metavar="A,B", help=tr("Add modules the depth leaves out")),
        click.option("--skip", metavar="A,B", help=tr("Leave modules out")),
        click.option("-H", "--header", multiple=True, metavar="'K: V'", help=tr("Extra header for the target, e.g. a session cookie (repeatable)")),
        click.option("--include", multiple=True, metavar="HOST", help=tr("Also in scope (repeatable)")),
        click.option("--exclude", multiple=True, metavar="HOST|/PATH", help=tr("Never touch, wildcards allowed (repeatable)")),
        click.option("--ports", metavar="LIST", help=tr("Ports, e.g. 80,443,8000-9000 or top100 or all")),
        click.option("--pages", type=int, metavar="N", help=tr("Most pages to crawl")),
        click.option("--depth", type=int, metavar="N", help=tr("Most clicks from the front page")),
        click.option("--names", "names_file", type=click.Path(exists=True, dir_okay=False), metavar="FILE", help=tr("Own word list for subdomains")),
        click.option("--paths", "paths_file", type=click.Path(exists=True, dir_okay=False), metavar="FILE", help=tr("Own word list for paths")),
        click.option("--ext", "extensions", metavar="php,asp", help=tr("File extensions to try")),
        click.option("-c", "--concurrency", type=click.IntRange(1, 500), metavar="N", help=tr("Parallel requests")),
        click.option("--rps", type=click.IntRange(0), metavar="N", help=tr("Most requests per second")),
        click.option("--timeout", type=click.IntRange(1, 300), metavar="S", help=tr("Seconds to wait for a response")),
        click.option("--max-time", type=click.IntRange(1), metavar="S", help=tr("Stop after this many seconds")),
        click.option("--proxy", metavar="URL", help=tr("Proxy for web requests, e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:1080")),
        click.option("--resolver", multiple=True, metavar="IP", help=tr("DNS server (repeatable)")),
        click.option("--ignore-robots", is_flag=True, help=tr("Also crawl what robots.txt excludes")),
        click.option("--scan-cdn", is_flag=True, help=tr("Also scan ports of shared CDN addresses")),
        click.option("--show-secrets", is_flag=True, help=tr("Do not mask found secrets")),
        click.option("--details", is_flag=True, help=tr("Explain every finding and its fix")),
        click.option("--json", "as_json", is_flag=True, help=tr("Stream every event as a JSON line")),
        click.option("--print", "wanted", metavar="KIND", help=tr("Print only values: subdomain, url, live, ip, port, email ...")),
        click.option("-q", "--quiet", is_flag=True, help=tr("Only the result, no progress")),
        click.option("--no-save", is_flag=True, help=tr("Do not keep this scan in the history")),
        click.option("--fail-on", type=click.Choice(["info", "low", "medium", "high", "critical"]), help=tr("Exit code 3 if a finding is at least this severe")),
    ]
    for option in reversed(options):
        f = option(f)
    return f


def _split(text: str | None) -> list[str]:
    return [x.strip() for x in (text or "").split(",") if x.strip()]


def _config(o: dict[str, Any]) -> Config:
    from aurecon.core.config import Config

    cfg = Config.load()
    for problem in cfg.problems:
        click.echo(f"! {problem}", err=True)
    for option, name in (("concurrency", "scan.concurrency"), ("rps", "scan.rps"), ("timeout", "scan.timeout"), ("proxy", "network.proxy")):
        if o.get(option) is not None:
            cfg.override(name, o[option])
    if o.get("resolver"):
        cfg.override("network.resolvers", list(o["resolver"]))
    if o.get("show_secrets"):
        cfg.override("scan.mask_secrets", False)
    return cfg


def _accept(cfg: Config, yes: bool, screen: Console) -> None:
    """The notice, once per installation."""
    from rich.panel import Panel
    from rich.text import Text

    from aurecon.core.config import Config
    from aurecon.core.legal import NOTICE, law

    if cfg.get("legal.accepted"):
        return
    note = Text(str(NOTICE))
    if text := law(cfg):
        note.append(f"\n\n{text}")
    note.append("\n\n" + tr("The laws of other countries: {command}", command="aurecon laws"), "dim")
    if not cfg.chosen("general.language") and (text := offer(f"aurecon config set general.language {system()}")):
        note.append(f"\n{text}", "dim")
    screen.print(Panel(note, border_style="au.dim", title=Text(tr("Before you start"), "au"), title_align="left"))
    if not yes:
        if not sys.stdin.isatty():
            return  # a script: the notice stays until a person agrees
        if not click.confirm(tr("Do you agree?"), default=False, err=True):
            raise SystemExit(FAILED)
    stored = Config.load()
    stored.set("legal.accepted", True)
    try:
        stored.save()
    except OSError as e:
        screen.print(f"! {e}", markup=False)


def _permission(plan: Plan, yes: bool, cfg: Config, screen: Console) -> None:
    """Active work needs a yes. Without one the scan stays an ordinary visit."""
    if not plan.needs_permission:
        return
    if yes:
        plan.allow("--yes")
        return
    if sys.stdin.isatty():
        from aurecon.core.legal import law

        if text := law(cfg, plan.target):
            screen.print(text, style="dim", markup=False)
        if click.confirm(plan.question, default=False, err=True):
            plan.allow("asked")
            return
        note = tr("Understood: only ordinary visits, nothing active.")
    else:
        note = tr("No permission given (-y), so active modules are left out.")
    plan.soften()
    screen.print(note, style="sev.medium", markup=False)


async def _drive(scan: Scan) -> tuple[ScanResult, bool]:
    """Runs a scan; the first Ctrl+C ends it in order, the second at once. Also says whether it was pressed."""
    import asyncio
    import signal

    loop = asyncio.get_running_loop()
    pressed = 0

    def stop(*_: object) -> None:
        nonlocal pressed
        pressed += 1
        if pressed > 1:
            os._exit(STOPPED)
        loop.call_soon_threadsafe(scan.cancel)

    before = signal.signal(signal.SIGINT, stop)
    try:
        return await scan.run(), pressed > 0
    finally:
        signal.signal(signal.SIGINT, before)


def run(text: str, *, kind: str = "", focus: tuple[str, ...] = (), leave: tuple[str, ...] = (), many: bool = False, **o: Any) -> int:
    """One target from start to finish. Returns the exit code."""
    import asyncio

    from aurecon.core import profiles
    from aurecon.core.config import ConfigError
    from aurecon.core.models import Severity
    from aurecon.core.plan import Plan, known, read_options
    from aurecon.core.store import Store
    from aurecon.core.targets import TargetError
    from aurecon.report import export
    from aurecon.ui import live, render

    try:
        cfg = _config(o)
    except ConfigError as e:
        fail(e, 2)
    theme = str(cfg.get("general.theme"))
    notes = console(stderr=True, theme=theme)
    chosen = str(o.get("profile") or cfg.get("scan.profile"))
    profile = profiles.find(chosen)
    if profile is None:
        fail(tr("no depth '{chosen}'; choose passive, quick, standard or deep", chosen=chosen), 2)
    for name in o.get("output") or ():
        if not export.format_of(name):
            fail(tr("'{name}': unknown report type; use {formats}", name=name, formats=', '.join(export.FORMATS)), 2)
    if (wanted := o.get("wanted")) and wanted not in (*export.KINDS, "live"):
        fail(tr("no kind '{wanted}'; choose from: live, {kinds}", wanted=wanted, kinds=', '.join(export.KINDS)), 2)
    only, also, skip = (_split(o.get(name)) for name in ("only", "also", "skip"))
    try:
        known([*only, *also, *skip])
        options = read_options(o)
    except TargetError as e:
        fail(e, 2)
    try:
        plan = Plan.make(text, profile, kind=kind, only=[*focus, *only], also=also, skip=[*leave, *skip], options=options)
    except TargetError as e:
        raise Unfit(e) from None
    _accept(cfg, bool(o.get("yes")), notes)
    _permission(plan, bool(o.get("yes")), cfg, notes)
    if not plan.modules():
        raise Unfit(tr("Nothing is left to run at this depth without permission."), FAILED)

    screen = console(theme=theme)
    scan = plan.scan(cfg)
    silent = bool(o.get("quiet") or wanted)
    view: live.View
    if o.get("as_json"):
        view = live.Stream(notes, plan)
    elif silent:
        view = live.View(notes, plan)
    elif screen.is_terminal and os.environ.get("TERM") != "dumb":
        view = live.Gold(screen, plan)
    else:
        view = live.Lines(screen, plan)
    scan.listeners.append(view)
    with view:
        result, stopped = asyncio.run(_drive(scan))

    if not o.get("no_save"):
        try:
            Store().save(result)
        except Exception as e:  # a full disk must not cost the result on screen
            notes.print(f"! {tr('not saved')}: {e}", markup=False, style="bad")
    if wanted:
        for value in export.values(result, wanted):
            click.echo(value)
    elif not o.get("as_json"):
        render.report(screen, result, details=bool(o.get("details")))
        if not o.get("no_save"):
            screen.print()
            screen.print(tr("Saved as {ref}. Full tree: aurecon show --all   Report: aurecon report -o report.html", ref=result.id), style="dim", markup=False)
    for name in o.get("output") or ():
        path = Path(name).expanduser()
        if many:  # scan.html -> scan-example.com.html, so that every target keeps its report
            own = re.sub(r"[^A-Za-z0-9.-]+", "-", text).strip(".-")[:80]
            path = path.with_name(f"{path.stem}-{own}{path.suffix}")
        notes.print(f"{glyphs().done} {export.write(result, path)}", markup=False, style="good")
    if stopped:
        return STOPPED
    return FOUND if o.get("fail_on") and any(f.severity >= Severity.of(o["fail_on"]) for f in result.findings.values()) else 0


def _wanted(targets: tuple[str, ...]) -> list[str]:
    """The targets of a command; `-` reads them from standard input."""
    out: list[str] = []
    for t in targets:
        out += [x.strip() for x in sys.stdin if x.strip() and not x.startswith("#")] if t == "-" else [t]
    if not out:
        fail(tr("no target given"), 2)
    return list(dict.fromkeys(out))


def _each(targets: tuple[str, ...], work: Callable[[str, bool], int]) -> None:
    """Scans one target after the other and leaves with the code that says how it went."""
    wanted = _wanted(targets)
    many, code = len(wanted) > 1, 0
    for text in wanted:
        try:
            code = max(code, work(text, many))
        except Unfit as e:
            if not many:
                fail(e, e.code)
            # One line that is no target says nothing about the others.
            click.echo(click.style(f"{glyphs().failed} {'' if text in str(e) else text + ': '}{e}", fg="red"), err=True)
            code = max(code, e.code)
        if code == STOPPED:
            break
    raise SystemExit(code)


def run_all(targets: tuple[str, ...], **o: Any) -> None:
    _each(targets, lambda text, many: run(text, many=many, **o))


@cli.command(cls=Command, short_help=tr("Scan any target (the default)"))
@click.argument("targets", nargs=-1, required=True, metavar="TARGET...")
@scan_options
def scan(targets: tuple[str, ...], **o: Any) -> None:
    run_all(targets, **o)


scan.help = tr("Scans a web site, IP address, network range, AS number, phone number, email address, @username, hardware address or file. The type is recognised by itself.")

# name -> what it is, and the modules by kind of target
NO_PORTS = ("ports", "sweep")
PARTS: dict[str, tuple[T, dict[str, tuple[str, ...]], tuple[str, ...]]] = {
    "subs": (T("Subdomains: sources, guessing, live check, takeover"), {"web": ("subs", "brute", "resolve", "takeover")}, NO_PORTS),
    "dns": (T("DNS records, mail protection, zone transfer"), {"web": ("dns", "axfr")}, ()),
    "whois": (T("Registration and owner"), {"web": ("whois", "intel"), "ip": ("intel",), "net": ("netinfo",), "asn": ("asn",)}, ()),
    "ports": (T("Open ports and services"), {"web": ("ports",), "ip": ("ports",), "net": ("sweep",)}, ()),
    "probe": (T("Which hosts run a web server"), {"web": ("subs", "resolve", "probe"), "ip": ("webports",), "net": ("sweep", "webports")}, ()),
    "tech": (T("Software behind a site"), {"web": ("tech", "waf"), "ip": ("tech", "waf")}, NO_PORTS),
    "tls": (T("Certificates and encryption"), {"web": ("tls",), "ip": ("tls",)}, NO_PORTS),
    "headers": (T("Security headers and cookies"), {"web": ("headers",), "ip": ("headers",)}, NO_PORTS),
    "crawl": (T("Every linked page, form and parameter"), {"web": ("crawl",), "ip": ("crawl",)}, NO_PORTS),
    "js": (T("Endpoints, secrets and old libraries in JavaScript"), {"web": ("js", "advisories"), "ip": ("js", "advisories")}, NO_PORTS),
    "dirs": (T("Hidden files and folders"), {"web": ("dirs", "exposure"), "ip": ("dirs", "exposure")}, NO_PORTS),
    "api": (T("OpenAPI, GraphQL, REST and WebSocket surface"), {"web": ("api", "endpoints"), "ip": ("api", "endpoints")}, NO_PORTS),
    "docs": (T("Documents and their metadata"), {"web": ("documents",), "ip": ("documents",)}, NO_PORTS),
    "archive": (T("Old URLs from web archives"), {"web": ("history",)}, ()),
    "shots": (T("Screenshots"), {"web": ("shots",), "ip": ("shots",)}, NO_PORTS),
}


def _part(name: str, about: T, modules: dict[str, tuple[str, ...]], leave: tuple[str, ...]) -> None:
    @cli.command(name, cls=Command, short_help=str(about), help=str(about) + ".")
    @click.argument("targets", nargs=-1, required=True, metavar="TARGET...")
    @scan_options
    def command(targets: tuple[str, ...], **o: Any) -> None:
        from aurecon.core.targets import TargetError, detect

        def one(text: str, many: bool) -> int:
            try:
                kind = detect(text).kind
            except TargetError as e:
                raise Unfit(e) from None
            if kind not in modules:
                from aurecon.core.plan import KINDS

                raise Unfit(tr("'{name}' does not work on a {kind}", name=name, kind=KINDS[kind]))
            return run(text, focus=modules[kind], leave=() if o.get("ports") else leave, many=many, **o)

        _each(targets, one)


for _name, (_about, _modules, _leave) in PARTS.items():
    _part(_name, _about, _modules, _leave)

# Targets with a name of their own: `aurecon user budi` instead of `aurecon @budi`.
KIND_COMMANDS: dict[str, T] = {
    "phone": T("Operator, area and lookup links of a number"),
    "email": T("Mail server, breaches, public profiles"),
    "user": T("Public profiles with this name on 90 sites"),
    "ip": T("Owner, ports and sites of an address"),
    "net": T("Live hosts in a range, e.g. 192.168.1.0/24"),
    "asn": T("Networks and neighbours of an operator"),
    "mac": T("Maker of a device"),
    "file": T("Metadata and secrets in a file"),
}


def _kind(name: str, about: T) -> None:
    @cli.command(name, cls=Command, short_help=str(about), help=str(about) + ".")
    @click.argument("targets", nargs=-1, required=True, metavar="TARGET...")
    @scan_options
    def command(targets: tuple[str, ...], **o: Any) -> None:
        run_all(targets, kind=name, **o)


for _name, _about in KIND_COMMANDS.items():
    _kind(_name, _about)


@cli.command(cls=Command, short_help=tr("WiFi networks around you"), help=tr("Lists networks in range, how they are protected, and crowded channels. Only listens; it never joins or disturbs a network."))
@click.option("--iface", metavar="NAME", help=tr("Network adapter, e.g. wlan0"))
@click.option("--ssid", metavar="NAME", help=tr("Judge only networks with this name"))
@click.option("--mode", type=click.Choice(["listen", "cached", "probe"]), help=tr("listen: wait for beacons; cached: what the system already knows; probe: also ask"))
@scan_options
def wifi(**o: Any) -> None:
    run_all(("wifi",), kind="wifi", **o)


@cli.command(cls=Command, short_help=tr("Devices in your own network"), help=tr("Finds the devices in the network this machine is connected to, with maker, name and open ports."))
@scan_options
def lan(**o: Any) -> None:
    run_all(("lan",), kind="lan", **o)


@cli.command(cls=Command, short_help=tr("Search-engine links to open by hand"), help=tr("Writes search links about a domain. Search engines forbid automated queries, so AuRecon never sends them."))
@click.argument("domain")
@click.option("-e", "--engine", type=click.Choice(["google", "bing", "ddg", "yandex"]), default="google", show_default=True, help=tr("Search engine"))
def dork(domain: str, engine: str) -> None:
    from rich.text import Text

    from aurecon.core.dorks import dorks
    from aurecon.core.targets import TargetError, web_target

    try:
        host = web_target(domain).value
    except TargetError as e:
        fail(e, 2)
    screen = console()
    for title, url in dorks(host, engine):
        screen.print(Text.assemble((title, "au"), "\n  ", url), soft_wrap=True)


# ---- interfaces -------------------------------------------------------------------


@cli.command(cls=Command, short_help=tr("Interactive screen"), help=tr("Opens the interactive screen."))
@click.argument("target", required=False)
@click.option("-p", "--profile", metavar="DEPTH", help=DEPTH)
def tui(target: str | None = None, profile: str | None = None) -> None:
    import importlib

    try:
        from aurecon.ui import app
    except ImportError as e:
        fail(tr("The interactive screen needs Textual ({name}): pip install textual", name=e.name))
    while app.AuReconApp(target or "", profile or "").run() == app.AGAIN:
        importlib.reload(app)  # the names of the keys are fixed when its classes are made
        target = ""


@cli.command(cls=Command, short_help=tr("Web interface in your browser"), help=tr("Starts the web interface. It listens on this machine only and asks for the token shown at the start."))
@click.option("--host", default="127.0.0.1", show_default=True, help=tr("Address to listen on"))
@click.option("--port", type=click.IntRange(0, 65535), help=tr("Port, 0 = any free one") + "  [7979]")
@click.option("--name", "names", multiple=True, metavar="NAME", help=tr("Host name it may be reached under, e.g. behind a proxy (repeatable)"))
@click.option("--open/--no-open", "browse", default=True, help=tr("Open the browser"))
def serve(host: str, port: int | None, names: tuple[str, ...], browse: bool) -> None:
    from aurecon.core.config import ConfigError

    try:
        from aurecon.web.server import serve as start
    except ImportError as e:
        fail(tr("The web interface needs {name}: pip install starlette uvicorn", name=e.name))
    try:
        start(host, port, browse, names)
    except ConfigError as e:
        fail(e)
    except OSError as e:
        fail(tr("cannot listen on {host}: {why}", host=host, why=e.strerror or e))


@cli.command(cls=Command, short_help=tr("Practice site full of mistakes, on this machine"), help=tr("Starts 'Toko Emas', a small shop that does everything wrong, on 127.0.0.1 only. Scan it to learn AuRecon without bothering anybody."))
@click.option("--port", type=click.IntRange(0, 65535), default=7980, show_default=True, help=tr("Port, 0 = any free one"))
@click.option("--scan", "now", is_flag=True, help=tr("Scan it right away and stop"))
@click.option("-p", "--profile", metavar="DEPTH", help=tr("Depth of that scan"))
@click.option("-o", "--output", multiple=True, metavar="FILE", help=tr("Report of that scan (repeatable)"))
def demo(port: int, now: bool, profile: str | None, output: tuple[str, ...]) -> None:
    import time

    from rich.text import Text

    from aurecon import demo as shop

    try:
        server = shop.start(port, quiet=now)
    except OSError as e:
        fail(tr("port {port} is taken ({why}); try --port 0", port=port, why=e.strerror))
    url = f"http://127.0.0.1:{server.server_port}/"
    if now:
        run_all((url,), profile=profile, output=output)
    screen = console()
    screen.print(Text.assemble(("Toko Emas ", "au.bright"), (url, "bold"), "\n", (tr("In another terminal: "), "dim"), (f"aurecon {url}", "au"), "\n", (tr("Ctrl+C stops it."), "dim")))
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        server.shutdown()


# ---- results ----------------------------------------------------------------------


def _load(ref: str) -> ScanResult:
    from aurecon.core.store import Store

    result = Store().load(ref)
    if result is None:
        text = tr("no scan yet; try: aurecon demo --scan") if ref in ("last", "") else tr("no scan '{ref}'; see: aurecon scans", ref=ref)
        fail(text)
    assert result
    return result


@cli.command(cls=Command, short_help=tr("List or delete past scans"), help=tr("Lists past scans, newest first."))
@click.argument("target", required=False, default="")
@click.option("-n", "--limit", type=int, default=30, show_default=True, help=tr("How many"))
@click.option("--delete", "delete", metavar="ID", multiple=True, help=tr("Delete a scan (repeatable)"))
@click.option("--json", "as_json", is_flag=True, help="JSON")
def scans(target: str, limit: int, delete: tuple[str, ...], as_json: bool) -> None:
    import time

    from rich.table import Table
    from rich.text import Text

    from aurecon.core.models import Severity
    from aurecon.core.store import Store
    from aurecon.core.text import to_json

    store, screen = Store(), console()
    if delete:
        for ref in delete:
            found = store.load(ref) if ref != "last" else None
            if found is None or not store.delete(found.id):
                fail(tr("no scan '{ref}'; see: aurecon scans", ref=ref))
            screen.print(f"{glyphs().done} {found.id} {found.target}", markup=False)
        return
    rows = store.list(target, limit)
    if as_json:
        click.echo(to_json(rows, indent=2))
        return
    if not rows:
        screen.print(tr("No scans yet. Try: aurecon demo --scan"), markup=False)
        return
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="au")
    for title in ("ID", tr("When"), "Target", tr("Depth"), tr("Score"), tr("Findings")):
        table.add_column(title, no_wrap=title != "Target", overflow="fold")
    for r in rows:
        marks = Text()
        for level in sorted(Severity, reverse=True):
            if n := r["severities"].get(level.label):
                marks.append(f"{glyphs().severity[level]}{n} ", f"sev.{level.label}")
        table.add_row(r["id"], time.strftime("%Y-%m-%d %H:%M", time.localtime(r["started"])), Text(r["target"] if r["target"] != "local" else r["kind"]), r["profile"], "-" if r["score"] is None else str(r["score"]), marks)
    screen.print(table)


REF = tr("REF is a scan ID, a target, or 'last' (default).")


@cli.command(cls=Command, short_help=tr("Show a past scan again"), help=tr("Shows a stored scan. ") + REF)
@click.argument("ref", required=False, default="last")
@click.option("-k", "--kind", metavar="KIND", help=tr("Only one kind of asset: subdomain, url, port, email ..."))
@click.option("-f", "--find", "needle", metavar="TEXT", help=tr("Only assets that contain this text"))
@click.option("--values", is_flag=True, help=tr("Bare values, one per line, for other tools"))
@click.option("--tree", "only_tree", is_flag=True, help=tr("Only the structure"))
@click.option("--details", is_flag=True, help=tr("Explain every finding and its fix"))
@click.option("--all", "everything", is_flag=True, help=tr("Do not shorten the tree"))
def show(ref: str, kind: str | None, needle: str | None, values: bool, only_tree: bool, details: bool, everything: bool) -> None:
    from aurecon.report import export
    from aurecon.report.tree import build
    from aurecon.ui import render

    r = _load(ref)
    screen = console()
    if kind or needle or values:
        if kind and kind not in (*export.KINDS, "live"):
            fail(tr("no kind '{kind}'; this scan has: {kinds}", kind=kind, kinds=', '.join(r.counts())), 2)
        chosen = "site" if kind == "live" else kind
        items = [a for a in r.assets.values() if (not chosen or a.kind == chosen) and (not needle or needle.lower() in f"{a.value} {a.data}".lower())]
        if values:
            for a in items:
                click.echo(a.value)
        else:
            screen.print(render.asset_table(items))
        return
    most, depth = (0, 0) if everything else (12, 6)
    if only_tree:
        screen.print(render.tree(build(r), most=most, depth=depth))
    else:
        render.report(screen, r, most=most, depth=depth, details=details)


@cli.command(cls=Command, short_help=tr("Write a report: HTML, Markdown, CSV, SARIF ..."), help=tr("Writes a stored scan as a report. ") + REF)
@click.argument("ref", required=False, default="last")
@click.option("-o", "--output", multiple=True, metavar="FILE", help=tr("File name; the ending decides the type (repeatable)"))
@click.option("-f", "--format", "fmt", metavar="TYPE", help="html, md, json, jsonl, csv, sarif, txt")
@click.option("--open", "browse", is_flag=True, help=tr("Open it afterwards"))
def report(ref: str, output: tuple[str, ...], fmt: str | None, browse: bool) -> None:
    from aurecon.report import export

    r = _load(ref)
    if fmt and fmt not in export.FORMATS:
        fail(tr("'{name}': unknown report type; use {formats}", name=fmt, formats=', '.join(export.FORMATS)), 2)
    if fmt and not output and not sys.stdout.isatty():
        click.echo(export.FORMATS[fmt][0](r), nl=False)
        return
    safe = "".join(c if c.isalnum() or c in ".-" else "-" for c in r.target).strip("-.")[:60] or r.kind
    for name in output or (f"aurecon-{safe}-{r.id[:6]}.{fmt or 'html'}",):
        if not fmt and not export.format_of(name):
            fail(tr("'{name}': unknown report type; use {formats}", name=name, formats=', '.join(export.FORMATS)), 2)
        path = export.write(r, Path(name).expanduser(), fmt or "")
        console().print(f"{glyphs().done} {path.resolve()}", markup=False, soft_wrap=True)
        if browse:
            from aurecon.ui.browse import open_url

            open_url(path)


@cli.command(cls=Command, short_help=tr("What changed between two scans"), help=tr("Compares two scans. With one, it is compared with the scan before it. ") + REF)
@click.argument("new", required=False, default="last")
@click.argument("old", required=False)
def diff(new: str, old: str | None) -> None:
    from rich.text import Text

    from aurecon.core.store import Store
    from aurecon.core.store import diff as compare
    from aurecon.report.words import kind_name
    from aurecon.ui import render

    now = _load(new)
    before = _load(old) if old else Store().previous(now)
    if before is None:
        fail(tr("no earlier scan of {target}", target=now.target))
    assert before
    if before.started > now.started:
        before, now = now, before
    change, screen = compare(before, now), console()
    screen.print(Text.assemble((now.target, "au.bright"), f"  {before.id} {glyphs().arrow} {now.id}"))
    if not any(change.values()):
        screen.print(tr("No difference."), style="dim", markup=False)
    for f in change["new_findings"]:
        render.one_line(screen, Text("+ ", "sev.critical").append_text(render.finding_line(f, now)))
    for f in change["fixed_findings"]:
        render.one_line(screen, Text("- ", "good").append_text(render.finding_line(f, before)))
    for sign, items, style in (("+", change["added"], "au"), ("-", change["removed"], "dim")):
        for a in items:
            render.one_line(screen, Text.assemble((f"{sign} {kind_name(a.kind):<12} ", style), a.value))


# ---- setup ------------------------------------------------------------------------


@cli.group(cls=Group, invoke_without_command=True, short_help=tr("Settings and API keys"), help=tr("Settings and API keys."))
@click.pass_context
def config(ctx: click.Context) -> None:
    if ctx.invoked_subcommand is None:
        ctx.invoke(config_list)


@config.command("list", short_help=tr("Show every setting"))
def config_list() -> None:
    from rich.table import Table
    from rich.text import Text

    from aurecon.core.config import CHOICES, SETTINGS, Config
    from aurecon.core.text import mask

    cfg, screen = Config.load(), console()
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="au")
    for title in (tr("Setting"), tr("Value"), tr("Meaning")):
        table.add_column(title, overflow="fold")
    for name, (default, about) in SETTINGS.items():
        value = cfg.get(name)
        shown = mask(str(value)) if name.startswith("keys.") and value else ", ".join(value) if isinstance(value, list) else str(value).lower() if isinstance(value, bool) else str(value)
        meaning = f"{about}: {', '.join(CHOICES[name])}" if name in CHOICES else str(about)
        table.add_row(name, Text(shown or "-", "au.bright" if value != default else "dim"), Text(meaning, "dim"))
    screen.print(table)
    screen.print(str(cfg.path), style="dim", markup=False)


def _setting(name: str) -> str:
    from aurecon.core.config import SETTINGS

    full = name if name in SETTINGS else next((s for s in SETTINGS if s.split(".")[1] == name), "")
    if not full:
        fail(tr("no setting '{name}'; see: aurecon config", name=name), 2)
    return full


@config.command("get", short_help=tr("Show one setting"))
@click.argument("name")
def config_get(name: str) -> None:
    from aurecon.core.config import Config

    value = Config.load().get(_setting(name))
    click.echo(",".join(value) if isinstance(value, list) else str(value).lower() if isinstance(value, bool) else value)


@config.command("set", short_help=tr("Change a setting; keys are asked for"), help=tr("Changes a setting. Leave VALUE out for API keys and it is asked for without showing on the screen."))
@click.argument("name")
@click.argument("value", required=False)
def config_set(name: str, value: str | None) -> None:
    from aurecon.core.config import Config, ConfigError

    full, cfg = _setting(name), Config.load()
    if cfg.problems:
        fail("; ".join(cfg.problems))
    if value is None:
        # getpass would ignore a pipe and wait for the keyboard
        value = click.prompt(full, hide_input=full.startswith("keys.") and sys.stdin.isatty(), err=True)
    try:
        cfg.set(full, value)
    except ConfigError as e:
        fail(e, 2)
    cfg.save()
    click.echo(f"{glyphs().done} {full}")


@config.command("unset", short_help=tr("Back to the default"))
@click.argument("name")
def config_unset(name: str) -> None:
    from aurecon.core.config import Config

    full, cfg = _setting(name), Config.load()
    cfg.unset(full)
    cfg.save()
    click.echo(f"{glyphs().done} {full}")


@config.command("path", short_help=tr("Where the file is"))
def config_path() -> None:
    click.echo(str(paths.config_dir() / "config.toml"))


@cli.group(cls=Group, invoke_without_command=True, short_help=tr("Fetch the big word lists for deep scans"), help=tr("Big word lists for deep scans."))
@click.pass_context
def data(ctx: click.Context) -> None:
    if ctx.invoked_subcommand is None:
        from aurecon.core import lists

        for name, count in lists.state().items():
            click.echo(f"{name:6} {count or '-':>8}  {lists.place(name)}")


@data.command("fetch", short_help=tr("Download the lists (about 5 MB, SecLists, MIT)"))
@click.argument("names", nargs=-1, type=click.Choice(["names", "paths"]))
@click.option("--url", "urls", multiple=True, help=tr("Own source instead of SecLists (repeatable)"))
def data_fetch(names: tuple[str, ...], urls: tuple[str, ...]) -> None:
    import asyncio

    from aurecon.core import lists

    if urls and len(names) != 1:
        fail(tr("with --url, say which list: names or paths"), 2)
    for name in names or lists.LISTS:
        try:
            count = asyncio.run(lists.fetch(name, list(urls) or None, lambda url: click.echo(url, err=True)))
        except (lists.ListError, OSError) as e:
            fail(e)
        click.echo(f"{glyphs().done} {name}: {count}")


@cli.command(cls=Command, short_help=tr("What each module does"), help=tr("Lists the modules of a scan."))
@click.option("-k", "--kind", metavar="KIND", help=tr("Only for this kind of target, e.g. web"))
def modules(kind: str | None) -> None:
    from rich.table import Table
    from rich.text import Text

    from aurecon.core.registry import PROBLEMS, load

    contact = (tr("silent"), tr("light"), tr("active"))
    table = Table(box=None, padding=(0, 2, 0, 0), header_style="au")
    for title in (tr("Module"), tr("What it does"), tr("Contact"), tr("Targets")):
        table.add_column(title, overflow="fold")
    for name, m in sorted(load().items()):
        if not kind or kind in m.kinds:
            table.add_row(name, Text(str(m.about)), Text(contact[m.contact], ("good", "dim", "sev.medium")[m.contact]), Text(", ".join(m.kinds), "dim"))
    screen = console()
    screen.print(table)
    screen.print(tr("silent: the target does not notice; light: like a normal visitor; active: needs permission"), style="dim", markup=False)
    screen.print(tr("your own") + f": {paths.data_dir() / 'plugins'}", style="dim", markup=False, soft_wrap=True)
    for problem in PROBLEMS:
        screen.print(f"! {problem}", style="bad", markup=False)


@cli.command(cls=Command, short_help=tr("Check this installation"), help=tr("Checks engine, DNS, WiFi and settings, and says what to do."))
def doctor() -> None:
    import asyncio

    from rich.table import Table
    from rich.text import Text

    from aurecon.core.doctor import examine
    from aurecon.ui.theme import banner

    screen = console()
    screen.print(banner(screen.width))
    checks = asyncio.run(examine())
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True)
    table.add_column(style="au", no_wrap=True)
    table.add_column(overflow="fold")
    mark = {"good": (glyphs().done, "good"), "hint": ("!", "sev.medium"), "bad": (glyphs().failed, "bad")}
    for c in checks:
        text = Text(c.text)
        if c.advice:
            text.append(f"\n{c.advice}", "dim")
        table.add_row(Text(*mark[c.state]), c.name, text)
    screen.print(table)
    raise SystemExit(FAILED if any(c.state == "bad" for c in checks) else 0)


@cli.command(cls=Command, short_help=tr("The manual, right here"), help=tr("Shows the manual. Without a topic, the list of topics."))
@click.argument("topic", required=False)
def guide(topic: str | None) -> None:
    from rich.markdown import Markdown
    from rich.table import Table

    from aurecon.guide import read, topics

    screen = console()
    if topic:
        text = read(topic)
        if text is None:
            fail(tr("no topic '{topic}'; see: aurecon guide", topic=topic), 2)
        page = Markdown(str(text))
        if screen.is_terminal and sys.stdin.isatty() and os.name != "nt":
            with screen.pager(styles=True):
                screen.print(page)
        else:
            screen.print(page)
        return
    table = Table.grid(padding=(0, 2))
    table.add_column(style="au", no_wrap=True)
    table.add_column()
    for t in topics():
        table.add_row(f"aurecon guide {t.name}", t.title)
    screen.print(table)


@cli.command("laws", cls=Command, short_help=tr("Laws on hacking and testing, by country"), help=tr("Shows which law and which article forbids unauthorised access, and what else a tester has to know: tools, personal data, licences, protection for research. Give a country, a continent, 'world', a topic or any word.") + "\n\n  aurecon laws japan\n  aurecon laws europe\n  aurecon laws research")
@click.argument("words", nargs=-1, metavar="[" + tr("COUNTRY") + "]")
@click.option("--details", is_flag=True, help=tr("Every article, title and link"))
@click.option("--json", "as_json", is_flag=True, help="JSON")
def laws_(words: tuple[str, ...], details: bool, as_json: bool) -> None:
    from aurecon.core import laws, region
    from aurecon.core.config import Config
    from aurecon.core.text import to_json
    from aurecon.ui import render

    query, screen = " ".join(words), console()
    found = laws.find(query)
    if as_json:
        click.echo(to_json([laws.record(x) for x in found], indent=2))
        return
    if not found:
        code = laws.country(query)
        fail(tr("no entry for {country} yet; the treaties are under: {command}", country=laws.place_name(code), command="aurecon laws world") if code else tr("nothing about '{query}'; try a country, a continent or: aurecon laws", query=query))
    if details or (query and len(found) <= 12):
        screen.print(render.law_details(found))
    else:
        screen.print(render.law_table(found, laws.topic(query)))
        if not query and (own := laws.of_country(region.home(Config.load()))):
            screen.print()
            screen.print(render.law_details(own[:4]))
    screen.print()
    screen.print(laws.about(), style="dim", markup=False)


@cli.command(cls=Command, short_help=tr("Tab completion for your shell"), help=tr("Prints a completion script. Example for bash:\n\n  aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon"))
@click.argument("shell", type=click.Choice(["bash", "zsh", "fish"]))
def completion(shell: str) -> None:
    from click.shell_completion import get_completion_class

    maker = get_completion_class(shell)
    assert maker
    click.echo(maker(cli, {}, "aurecon", "_AURECON_COMPLETE").source())


def main() -> None:
    prepare_streams()
    try:
        raise SystemExit(cli.main(prog_name="aurecon", standalone_mode=False) or 0)
    except click.UsageError as e:
        command = e.ctx.command_path if e.ctx else "aurecon"
        fail(f"{e.format_message()}\n  {tr('Help')}: {command} --help", 2)
    except click.ClickException as e:
        fail(e.format_message(), e.exit_code)
    except (click.Abort, KeyboardInterrupt):
        click.echo(err=True)
        raise SystemExit(STOPPED) from None
    except BrokenPipeError:  # aurecon ... | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        raise SystemExit(0) from None
