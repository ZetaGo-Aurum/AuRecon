#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Checks the username rules: each site must know its own brand and not a random name.

    python scripts/check_sites.py            # every site
    python scripts/check_sites.py GitLab npm # only these

A site that blocks this machine is reported as "silent", not as broken.
"""

import asyncio
import secrets
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from aurecon.core.aio import pool
from aurecon.core.config import Config
from aurecon.core.http import Http
from aurecon.modules.username import ask, catalogue


async def main(names: list[str]) -> int:
    ctx = SimpleNamespace(http=Http(Config.load()))
    sites = [s for s in catalogue()["sites"] if not names or s["name"] in names]
    decoy = "au" + secrets.token_hex(7)
    broken = silent = 0

    async def check(site: dict) -> tuple[dict, bool | None, bool | None]:
        return site, await ask(ctx, site, site["known"]), await ask(ctx, site, decoy)

    async for site, known, unknown in pool(check, sites, 16):
        if known is True and unknown is False:
            continue
        wrong = known is False or unknown is True
        broken += wrong
        silent += not wrong
        print(f"{'WRONG ' if wrong else 'silent'} {site['name']}: {site['known']} -> {known}, random name -> {unknown}")
    await ctx.http.close()
    print(f"{len(sites)} sites, {len(sites) - broken - silent} right, {silent} silent, {broken} wrong")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
