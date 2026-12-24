# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The scan as one HTML file that needs no network and no server.

It is the web interface with its data inside. Its own content security policy
allows exactly that one script and style sheet, so nothing a target planted in
the data can run or load anything, and readers without JavaScript get the text.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from functools import cache
from html import escape
from pathlib import Path
from typing import Any

from aurecon import REPO
from aurecon.core.config import Config
from aurecon.core.i18n import LANGUAGES, language, tr
from aurecon.core.models import ScanResult
from aurecon.report.tree import build
from aurecon.report.view import details, subject, view

STATIC = Path(__file__).resolve().parent.parent / "web" / "static"
PICTURES = 24 << 20  # bytes of screenshots in one report


def _pictures(r: ScanResult) -> dict[str, str]:
    out, room = {}, PICTURES
    for a in r.of("site"):
        path = Path(str(a.data.get("screenshot") or "/nowhere"))
        if path.is_file() and (size := path.stat().st_size) <= room:
            room -= size
            out[a.key] = "data:image/png;base64," + base64.b64encode(path.read_bytes()).decode()
    return out


def _hash(text: str) -> str:
    return f"'sha256-{base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()}'"


def _json(data: Any) -> str:
    """For a script element: `<` never appears, so the data cannot end it."""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)
    return text.replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


@cache
def texts() -> tuple[str, ...]:
    """Every text that app.js shows, in English."""
    source = (STATIC / "app.js").read_text("utf-8")
    return tuple(dict.fromkeys(json.loads(x) for x in re.findall(r'\btr\(("(?:[^"\\\\]|\\\\.)*")', source)))


def words(**more: Any) -> str:
    """Those texts in the current language, as the element app.js reads."""
    text = {en: there for en in texts() if (there := tr(en)) != en}
    return f'<script type="application/json" id="words">{_json({"text": text, "thousands": LANGUAGES[language()].thousands, "one": LANGUAGES[language()].one, **more})}</script>'


def root() -> str:
    """The attributes of the html element: language and writing direction."""
    return f'lang="{language()}"' + (' dir="rtl"' if LANGUAGES[language()].rtl else "")


def page(r: ScanResult) -> str:
    from aurecon.report.export import as_text
    from aurecon.ui.theme import css

    shots = _pictures(r)
    assets: list[dict[str, Any]] = [d | {"shot": d["key"] in shots} for d in (details(r, a) for a in r.assets.values())]
    data = {"scan": {**view(r), "running": False, "changes": -1}, "tree": build(r).to_dict(), "assets": assets, "shots": shots, "since": None, "home": REPO}
    style = css(str(Config.load().get("general.theme"))) + (STATIC / "app.css").read_text("utf-8")
    script = (STATIC / "app.js").read_text("utf-8")
    policy = f"default-src 'none'; img-src data:; style-src {_hash(style)}; script-src {_hash(script)}; base-uri 'none'; form-action 'none'"
    return f"""<!doctype html>
<html {root()}>
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="referrer" content="no-referrer">
<meta name="generator" content="AuRecon">
<title>{escape(subject(r))} · AuRecon</title>
<style>{style}</style>
</head>
<body>
<div id="app"></div>
<noscript><pre>{escape(as_text(r))}</pre></noscript>
{words()}
<script type="application/json" id="data">{_json(data)}</script>
<script>{script}</script>
</body>
</html>
"""
