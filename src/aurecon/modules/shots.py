# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Screenshots with the browser that is already installed."""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
from pathlib import Path

from aurecon.core import paths
from aurecon.core.aio import TIMEOUTS
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset
from aurecon.core.registry import module
from aurecon.core.scan import Context, scratch

NAMES = ("google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "chrome", "brave-browser", "microsoft-edge", "msedge")
PLACES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def browser() -> str:
    """Path of a Chromium-based browser, or an empty string."""
    own = os.environ.get("AURECON_CHROME", "")
    if own:
        return own if Path(own).exists() else ""
    return next((p for n in NAMES if (p := shutil.which(n))), "") or next((p for p in PLACES if Path(p).exists()), "")


@module(
    "shots",
    T("Screenshots", "Tangkapan layar"),
    T("A picture of every site, if Chrome, Chromium or Edge is installed", "Gambar setiap situs, bila Chrome, Chromium, atau Edge terpasang"),
    kinds=("web", "ip", "net"),
    level=3,
    after=("probe", "webports", "sweep"),
    needs=("probe", "webports"),
)
async def shots(ctx: Context) -> None:
    program = browser()
    if not program:
        ctx.log("info", tr("no Chrome, Chromium or Edge found, screenshots left out", "Chrome, Chromium, atau Edge tidak ada, tangkapan layar dilewati"))
        return
    folder = paths.ensure(paths.data_dir() / "shots" / ctx.result.id)
    sites = [s for s in ctx.result.of("site") if not s.data.get("twin") and int(s.data.get("status", 0)) < 500][: max(8, ctx.limit("sites"))]
    gate = asyncio.Semaphore(2)
    done = 0

    async def one(i: int, site: Asset) -> None:
        nonlocal done
        target = folder / f"{i}.png"
        async with gate:
            profile = scratch()
            argv = [
                program, "--headless=new", f"--screenshot={target}", "--window-size=1280,800", "--hide-scrollbars", "--mute-audio", "--no-first-run",
                "--disable-extensions", "--disable-gpu", "--ignore-certificate-errors", "--virtual-time-budget=8000", f"--user-data-dir={profile}",
            ]  # fmt: skip
            if sys.platform != "win32" and paths.is_root():
                argv.append("--no-sandbox")  # Chrome refuses to start as root without it
            if proxy := ctx.http.proxies.for_url(site.value):
                argv.append(f"--proxy-server={proxy}")
            process = await asyncio.create_subprocess_exec(*argv, site.value, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            try:
                await asyncio.wait_for(process.wait(), 40)
            except TIMEOUTS:
                process.kill()
                await process.wait()
            finally:
                shutil.rmtree(profile, ignore_errors=True)
        if target.exists():
            done += 1
            ctx.add("site", site.value, screenshot=str(target))
        ctx.progress(done, len(sites))

    await asyncio.gather(*(one(i, s) for i, s in enumerate(sites)))
    ctx.note(tr(f"{done} pictures", f"{done} gambar"))
