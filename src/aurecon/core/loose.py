# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Reading what strangers write. Nonsense becomes empty instead of an error."""

from __future__ import annotations

import json
import math
import re
from typing import Any
from urllib.parse import SplitResult, urljoin, urlsplit

NOWHERE = SplitResult("", "", "", "", "")
# Kinds of proxies as people and systems write them -> as httpx reads them. All of them resolve names.
PROXIES = {"http": "http", "https": "https", "socks": "socks5", "socks4": "socks5", "socks5": "socks5", "socks5h": "socks5"}
# "\ud83d" without its other half: allowed in JSON, but it cannot be saved as UTF-8.
_HALF = re.compile(r"(\\\\|\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2})|\\u[dD][89a-fA-F][0-9a-fA-F]{2}|[\ud800-\udfff]")


def split(url: str) -> SplitResult:
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises when it is not a number
    except ValueError:
        return NOWHERE
    return parts


def join(base: str, ref: str) -> str:
    """The same address whatever the Python: 3.14 keeps a lone ? or # at the end, older ones do not."""
    try:
        return urlsplit(urljoin(base, ref)).geturl()
    except ValueError:
        return ""


def origin(url: str) -> str:
    """https://example.com:443/a -> https://example.com"""
    parts = split(url)
    if not (host := parts.hostname):
        return ""
    port = "" if parts.port in (None, 443 if parts.scheme == "https" else 80) else f":{parts.port}"
    return f"{parts.scheme}://{f'[{host}]' if ':' in host else host}{port}"


def proxy_url(text: str) -> str:
    """The address of a proxy, or nothing when it cannot be one."""
    parts = split(text if "://" in text else f"http://{text}")
    scheme = PROXIES.get(parts.scheme)
    return parts._replace(scheme=scheme).geturl() if scheme and parts.hostname else ""


def digits(text: str) -> int:
    """A size, an age or a version part; 0 when it is no number. Python refuses endless ones."""
    return int(text[:19]) if text.isascii() and text.isdigit() else 0


def _finite(text: str) -> float | None:
    number = float(text)
    return number if math.isfinite(number) else None


def parse(text: str | bytes) -> Any:
    """JSON that every writer can pass on: without half characters and endless numbers. None if it is no JSON."""
    try:
        if isinstance(text, bytes):
            text = text.decode(json.detect_encoding(text), "replace")
        return json.loads(_HALF.sub(lambda m: m[1] or r"\ufffd", text), parse_float=_finite, parse_constant=lambda _: None)
    except (ValueError, RecursionError):
        return None


def mapping(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


def listed(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []
