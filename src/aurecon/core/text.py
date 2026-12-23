# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Helpers for text that came from a target and must not be trusted."""

from __future__ import annotations

import json
import math
import re
from collections import Counter

# Everything a remote party could use to move the cursor, recolour the
# terminal or reverse the reading direction.
_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def clean(value: object, limit: int = 300) -> str:
    """One printable line from untrusted input."""
    text = _UNSAFE.sub("\N{MIDDLE DOT}", str(value).replace("\r", "").replace("\n", " ").replace("\t", " "))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "\N{HORIZONTAL ELLIPSIS}"


def clean_block(value: object, limit: int = 4000) -> str:
    """Like clean(), but keeps line breaks."""
    text = _UNSAFE.sub("\N{MIDDLE DOT}", str(value).replace("\r\n", "\n").replace("\r", "\n"))
    return text if len(text) <= limit else text[: limit - 1] + "\N{HORIZONTAL ELLIPSIS}"


def mask(secret: str, keep: int = 4) -> str:
    """Shows enough of a secret to find it again, never enough to use it."""
    secret = clean(secret, 400)
    if len(secret) <= keep * 2 + 2:
        return secret[:2] + "\N{BULLET}" * max(4, len(secret) - 2)
    return f"{secret[:keep]}{chr(0x2022) * 6}{secret[-keep:]} ({len(secret)})"


def entropy(text: str) -> float:
    """Shannon entropy in bits per character."""
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def json_line(value: object) -> str:
    """JSON that is one line for every reader: some also break at Unicode separators."""
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text.replace("\u0085", "\\u0085").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def human_time(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, s = divmod(int(seconds), 60)
    hours, m = divmod(minutes, 60)
    return f"{hours}h{m:02d}m" if hours else f"{m}m{s:02d}s"
