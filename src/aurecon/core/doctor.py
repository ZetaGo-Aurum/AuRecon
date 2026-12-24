# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Checks this installation and says what to do about what it finds."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass

from aurecon import __version__
from aurecon.core import lists, paths
from aurecon.core.config import SETTINGS, Config
from aurecon.core.engine import Engine
from aurecon.core.http import Http
from aurecon.core.i18n import T, tr
from aurecon.core.registry import PROBLEMS, load


@dataclass(slots=True)
class Check:
    name: str
    state: str  # good | hint | bad
    text: str
    advice: str = ""


INSTEAD = T("AuRecon uses DNS over HTTPS instead.")
DNS_STATES: dict[str, tuple[str, T, T | None]] = {
    "ok": ("good", T("{servers} answers honestly"), None),
    "silent": ("hint", T("{servers} does not answer"), INSTEAD),
    "filtered": ("hint", T("{servers} answers only simple questions"), T("Mail and text records come over HTTPS instead.")),
    "rewritten": ("hint", T("{servers} changes answers, as some internet providers do"), INSTEAD),
    "intercepted": ("hint", T("{servers} is not who answers: questions are redirected"), INSTEAD),
}


def _engine() -> Check:
    engine = Engine()
    if not engine.native:
        text = tr("not found; the Python stand-in is used (slower, same results)")
        if engine.rejected:
            text = tr("{file} does not run here", file=engine.rejected)
        return Check(tr("Native engine"), "hint", text, tr("Install a packaged version, or build it: cargo build --release in engine/"))
    text = f"{engine.info.get('version')}  {engine.info.get('os')}/{engine.info.get('arch')}  {engine.path}"
    advice = ""
    if not engine.can_syn and paths.platform_name() == "linux" and not paths.is_termux():
        advice = tr("Optional, for SYN scans without root: ") + f"sudo setcap cap_net_raw+ep {engine.path}"
    return Check(tr("Native engine"), "good", text, advice)


def _wifi() -> Check:
    name = "WiFi"
    system = paths.platform_name()
    if system == "android":
        if shutil.which("termux-wifi-scaninfo"):
            return Check(name, "good", "termux-api", tr("Needs the Termux:API app and location switched on."))
        return Check(name, "hint", tr("termux-api is missing"), "pkg install termux-api, " + tr("then install the Termux:API app from F-Droid"))
    if system in ("windows", "macos"):
        return Check(name, "good", tr("uses the system's own tools"))
    if any(os.path.isdir(f"/sys/class/net/{n}/wireless") for n in (os.listdir("/sys/class/net") if os.path.isdir("/sys/class/net") else ())):
        return Check(name, "good", tr("adapter found"))
    return Check(name, "hint", tr("no WiFi adapter on this machine"))


async def _dns(cfg: Config) -> Check:
    from aurecon.core.dns import Resolver

    http = Http(cfg)
    try:
        resolver = Resolver(cfg, http)
        http.dns = resolver
        await resolver.check()
        servers = ", ".join(resolver.servers[:3])
        if resolver.policy == "always":
            return Check("DNS", "good", tr("DNS over HTTPS, as set"))
        state, text, advice = DNS_STATES.get(resolver.state or "silent", DNS_STATES["silent"])
        if resolver.doh and not (await resolver.query("example.com", "A")).values:
            return Check("DNS", "bad", tr("no name server can be reached"), tr("Check the internet connection or network.proxy."))
        return Check("DNS", state, text.format(servers=servers), str(advice or ""))
    finally:
        await http.close()


def _terminal() -> Check:
    size = shutil.get_terminal_size()
    encoding = getattr(sys.stdout, "encoding", "?")
    colours = "truecolor" if os.environ.get("COLORTERM", "") in ("truecolor", "24bit") else os.environ.get("TERM", "") or "-"
    advice = "" if size.columns >= 50 or not sys.stdout.isatty() else tr("Turn the phone sideways or zoom out for more room.")
    return Check(tr("Terminal"), "good", f"{size.columns}x{size.lines}  {colours}  {encoding}", advice)


def _chrome() -> Check:
    from aurecon.modules.shots import browser

    path = browser()
    if path:
        return Check(tr("Screenshots"), "good", str(path))
    return Check(tr("Screenshots"), "hint", tr("no Chromium, Chrome or Edge found; pictures are left out"))


async def examine() -> list[Check]:
    cfg = Config.load()
    modules = load()
    system = {"android": "Android (Termux)", "macos": f"macOS {platform.mac_ver()[0]}", "windows": f"Windows {platform.release()}"}.get(paths.platform_name(), "")
    if not system:
        try:
            system = platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
        except OSError:
            system = platform.system()
    out = [
        Check("AuRecon", "good", f"{__version__}  {paths.package_data().parent}"),
        Check(tr("System"), "good", f"{system}  {platform.machine()}  Python {platform.python_version()}"),
        _terminal(),
        _engine(),
        await _dns(cfg),
        _wifi(),
        _chrome(),
    ]
    big = lists.state()
    missing = [n for n, count in big.items() if not count]
    out.append(
        Check(tr("Big word lists"), "hint" if missing else "good", tr("not fetched") if missing else ", ".join(f"{n}: {c:,}" for n, c in big.items()), tr("For deep scans: aurecon data fetch") if missing else "")
    )
    keys = [n.split(".")[1] for n in SETTINGS if n.startswith("keys.") and cfg.get(n)]
    out.append(Check(tr("API keys"), "good", ", ".join(keys) if keys else tr("none (optional)")))
    out.append(Check(tr("Settings"), "bad" if cfg.problems else "good", "; ".join(cfg.problems) or str(cfg.path)))
    out.append(Check(tr("Modules"), "bad" if PROBLEMS else "good", "; ".join(PROBLEMS) or str(len(modules))))
    return out
