#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Writes docs/LAWS.md from src/aurecon/data/laws.json and opens the links again.

    python scripts/laws.py                 write docs/LAWS.md
    python scripts/laws.py check           open every link and look for the words in `look`
    python scripts/laws.py check JP ID     only these countries

Many official sites refuse programs or build their pages in the browser. They
are listed as "not readable" and have to be looked at by hand. Reading a PDF
needs pdftotext (poppler-utils).
"""

from __future__ import annotations

import asyncio
import html
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import httpx  # noqa: E402

from aurecon.core import laws  # noqa: E402

PAGE = ROOT / "docs" / "LAWS.md"
HEAD = """\
# Laws on hacking, testing and personal data

{about}

This page is written by `scripts/laws.py` from
[laws.json](../src/aurecon/data/laws.json), the list behind these commands:

```sh
aurecon laws                    # every law
aurecon laws japan              # one country, by any of its names: jp, Jepang, 日本
aurecon laws europe             # a continent, or `world` for treaties
aurecon laws research           # a topic: who protects good-faith research
aurecon laws indonesia --details
```

The same list is under `F3` in the interactive screen and under "Laws" in the web interface. When
AuRecon asks for permission, it names the law of the target's country and of yours.

**How to read it.** "Unauthorised access" is the article that makes scanning and entering without
permission a crime or the first step to one. An entry says where to read, not what a court would
decide. A country that is missing has not been looked at yet; that does not mean it has no such law.
Found a mistake or a newer law? See [CONTRIBUTING.md](../CONTRIBUTING.md).
"""


def cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def row(place: str, x: laws.Law) -> str:
    first = x.english or x.title
    parts = [f"[{cell(first)}]({x.url if not re.search(r'[()]', x.url) else f'<{x.url}>'})"]
    if x.english:
        parts.append(cell(x.title))
    if x.note:
        parts.append(f"*{cell(x.note)}*")
    refs = [f"{about}: {ref}" if ref else about for about, ref in x.refs()]
    return f"| {cell(place)} | {'<br>'.join(parts)} | {'<br>'.join(cell(r) for r in refs)} |"


def document() -> str:
    regions = laws.grouped(laws.all_laws())
    out = [HEAD.format(about=laws.about())]
    out.append("Jump to: " + " · ".join(f"[{region}](#{region.lower().replace(' ', '-')})" for region, _ in regions) + "\n")
    for region, places in regions:
        out.append(f"## {region}\n\n| {'Organisation' if region == 'International' else 'Country'} | Law | What it covers |\n|---|---|---|")
        for place, items in places:
            out += [row(f"**{place}**" if i == 0 else "", x) for i, x in enumerate(items)]
        out.append("")
    return "\n".join(out)


def readable(raw: bytes, charset: str) -> str:
    """The words of a page or PDF on one line."""
    if raw[:5] == b"%PDF-":
        if not shutil.which("pdftotext"):
            return ""
        return " ".join(subprocess.run(["pdftotext", "-q", "-", "-"], input=raw, capture_output=True).stdout.decode("utf-8", "replace").split())
    text = raw.decode(charset, "replace")
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>|<[^>]+>", " ", text)
    return " ".join(html.unescape(text).split())


async def look(client: httpx.AsyncClient, gate: asyncio.Semaphore, x: laws.Law) -> tuple[str, laws.Law, str]:
    async with gate:
        try:
            r = await client.get(x.url)
        except httpx.HTTPError as e:
            return "not readable", x, type(e).__name__
    if r.status_code in (404, 410):
        return "gone", x, str(r.status_code)
    if r.status_code != 200:
        return "not readable", x, str(r.status_code)
    if not x.look:
        return "opens", x, ""
    try:
        text = await asyncio.to_thread(readable, r.content, r.charset_encoding or "utf-8")
    except LookupError:
        text = await asyncio.to_thread(readable, r.content, "utf-8")
    if x.look.casefold() in text.casefold():
        return "found", x, ""
    return ("other text", x, f"no {x.look!r}") if len(text) > 2000 else ("not readable", x, "nearly empty page")


async def check(places: list[str]) -> int:
    codes = {laws.country(p) for p in places}
    wanted = [x for x in laws.all_laws() if not codes or x.place in codes]
    gate = asyncio.Semaphore(12)
    async with httpx.AsyncClient(follow_redirects=True, timeout=30, headers={"User-Agent": "Mozilla/5.0 (compatible; link-check)", "Accept-Language": "en,*;q=0.5"}) as client:
        done = await asyncio.gather(*(look(client, gate, x) for x in wanted))
    for state in ("gone", "other text", "not readable", "opens", "found"):
        hits = [(x, why) for s, x, why in done if s == state]
        print(f"{state}: {len(hits)}")
        if state not in ("found", "opens"):
            for x, why in hits:
                print(f"  {x.place} {x.name}: {why}\n     {x.url}")
    return 1 if any(s in ("gone", "other text") for s, _, _ in done) else 0


def main(args: list[str]) -> int:
    if args[:1] == ["check"]:
        return asyncio.run(check(args[1:]))
    PAGE.parent.mkdir(exist_ok=True)
    PAGE.write_text(document(), "utf-8")
    print(f"{PAGE.relative_to(ROOT).as_posix()}: {len(laws.all_laws())} laws")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
