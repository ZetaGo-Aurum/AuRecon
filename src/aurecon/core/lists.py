# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Large word lists for deep scans. Not shipped: fetched when the user asks.

They come from SecLists (MIT licence), https://github.com/danielmiessler/SecLists
"""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path

from aurecon.core import paths
from aurecon.core.config import Config
from aurecon.core.http import Http
from aurecon.core.i18n import tr

SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery"
LISTS = {
    "names": [f"{SECLISTS}/DNS/subdomains-top1million-110000.txt"],
    "paths": [f"{SECLISTS}/Web-Content/raft-large-files.txt", f"{SECLISTS}/Web-Content/raft-large-directories.txt"],
}
NAME = re.compile(r"[a-z0-9_](?:[a-z0-9_.-]{0,80}[a-z0-9_])?\Z")
PATH = re.compile(r"[\x21-\x7e]{1,120}\Z")


class ListError(RuntimeError):
    pass


def place(which: str) -> Path:
    return paths.cache_dir() / f"{which}-big.txt"


def state() -> dict[str, int]:
    """Lines per list, 0 when it was not fetched."""
    return {n: (sum(1 for _ in place(n).open("rb")) if place(n).is_file() else 0) for n in LISTS}


async def fetch(which: str, urls: list[str] | None = None, report: Callable[[str], None] = lambda _: None) -> int:
    """Downloads one list, keeps the usable lines in their order of frequency."""
    http = Http(Config.load())
    words: dict[str, None] = {}
    try:
        for url in urls or LISTS[which]:
            report(url)
            r = await http.api(url, timeout=120, limit=64 << 20)
            if r.error or r.status != 200:
                raise ListError(f"{url}: {r.error or r.status}")
            for line in r.text.splitlines():
                word = line.strip().lower() if which == "names" else line.strip().lstrip("/")
                if word and not word.startswith("#") and (NAME if which == "names" else PATH).match(word):
                    words[word] = None
    finally:
        await http.close()
    if len(words) < 100:
        raise ListError(tr("the download does not look like a word list", "unduhannya tidak seperti daftar kata"))
    paths.ensure(paths.cache_dir())
    target = place(which)
    part = target.with_suffix(".part")
    part.write_text("\n".join(words) + "\n", "utf-8")
    part.replace(target)
    return len(words)
