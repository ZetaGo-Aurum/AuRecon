# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Usernames: where a handle is taken, judged only by public pages.

The same name on two sites can be two people. Every hit is a lead to check, not
proof that one person owns both accounts.
"""

from __future__ import annotations

import functools
import json
import re
import secrets
from typing import Any
from urllib.parse import quote

from aurecon.core.aio import pool
from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact
from aurecon.core.paths import package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context

Site = dict[str, Any]


@functools.lru_cache(maxsize=1)
def catalogue() -> dict[str, Any]:
    return json.loads((package_data() / "sites.json").read_text("utf-8"))


def decide(site: Site, status: int, body: str) -> bool | None:
    """True: the profile exists. False: it does not. None: the site did not say."""
    if status == site.get("gone") or (site.get("lacks") and site["lacks"] in body):
        return False
    if status != 200:
        return None  # blocked, busy or broken: silence is not evidence
    if site.get("has"):
        return True if site["has"] in body else None if site.get("gone") or site.get("lacks") else False
    return True


def address(template: str, handle: str) -> str:
    """The handle inside a site's address, or '' if the site cannot have such a name."""
    if "://{}." in template or "{}.bsky.social" in template:
        return template.replace("{}", handle.lower()) if re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", handle) else ""
    return template.replace("{}", quote(handle, safe=""))


async def ask(ctx: Context, site: Site, handle: str) -> bool | None:
    url = address(site.get("api") or site["url"], handle)
    if not url:
        return False
    # Asking a page for JSON, or like a browser, makes some sites answer 200 for anything.
    r = await ctx.http.api(url, timeout=15, retries=1, limit=1 << 20, headers={"accept": "application/json" if site.get("api") else "*/*"})
    return None if r.error else decide(site, r.status, r.text)


@module(
    "user",
    T("Username", "Nama pengguna"),
    T("Public profiles that carry this handle across many sites", "Profil publik yang memakai nama ini di banyak situs"),
    kinds=("user",),
    contact=Contact.LIGHT,
)
async def user(ctx: Context) -> None:
    handle = ctx.target.lstrip("@")
    sites = catalogue()["sites"]
    # A name nobody can have. A site that also "finds" this one is not telling us anything.
    decoy = "au" + secrets.token_hex(7)
    silent: list[str] = []
    found = done = 0

    async def look(site: Site) -> tuple[Site, bool | None]:
        state = await ask(ctx, site, handle)
        if state and await ask(ctx, site, decoy) is not False:
            state = None
        return site, state

    async for site, state in pool(look, sites, 24):
        done += 1
        ctx.progress(done, len(sites))
        if state is None:
            silent.append(site["name"])
        elif state:
            found += 1
            ctx.add("account", address(site["url"], handle), ctx.root, network=site["name"], category=site["cat"], username=handle)
    for name, template in catalogue()["by_hand"].items():
        ctx.add("external", name, ctx.root, kind="lookup", url=address(template, handle))
    if silent:
        ctx.log("info", tr(f"{len(silent)} sites gave no clear answer: {', '.join(sorted(silent))}", f"{len(silent)} situs tidak memberi jawaban jelas: {', '.join(sorted(silent))}"))
    ctx.note(tr(f"{found} profiles on {len(sites) - len(silent)} sites that answered", f"{found} profil dari {len(sites) - len(silent)} situs yang menjawab"))
