# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Recognises what the user typed and normalises it."""

from __future__ import annotations

import functools
import ipaddress
import re
import zlib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from aurecon.core.i18n import tr
from aurecon.core.paths import package_data

_LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")
_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([^\s@]{1,253})\Z")
_USER = re.compile(r"[A-Za-z0-9._-]{1,64}\Z")
_MAC = re.compile(r"(?:[0-9A-Fa-f]{2}([:.-]?)(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})\Z")


class TargetError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Target:
    kind: str  # web | ip | net | asn | phone | email | user | mac | file
    value: str
    url: str = ""  # for web targets that named a scheme, port or path

    def __str__(self) -> str:
        return self.value


@functools.lru_cache(maxsize=1)
def _suffix_rules() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Public Suffix List as (plain, wildcard parents, exceptions)."""
    raw = zlib.decompress((package_data() / "suffixes.z").read_bytes()).decode()
    plain, wild, exceptions = set(), set(), set()
    for rule in raw.split("\n"):
        if rule.startswith("*."):
            wild.add(rule[2:])
        elif rule.startswith("!"):
            exceptions.add(rule[1:])
        elif rule:
            plain.add(rule)
    return frozenset(plain), frozenset(wild), frozenset(exceptions)


def public_suffix(host: str) -> str:
    plain, wild, exceptions = _suffix_rules()
    labels = host.split(".")
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        parent = ".".join(labels[i + 1 :])
        if name in exceptions:
            return parent
        if name in plain or (parent and parent in wild):
            return name
    return labels[-1]


def registrable(host: str) -> str:
    """`a.b.example.co.id` -> `example.co.id`. Suffixes and IPs stay as they are."""
    host = host.lower().rstrip(".")
    if is_ip(host):
        return host
    suffix = public_suffix(host)
    if host == suffix:
        return host
    rest = host[: -len(suffix) - 1]
    return f"{rest.rsplit('.', 1)[-1]}.{suffix}"


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
        return True
    except ValueError:
        return False


def normalise_host(host: str) -> str:
    """Lowercase ASCII host name (IDN is converted to punycode) or IP."""
    host = host.strip().rstrip(".").lower()
    if is_ip(host):
        return str(ipaddress.ip_address(host.strip("[]")))
    try:
        ascii_host = host if host.isascii() else _idna(host)
    except UnicodeError:
        raise TargetError(tr(f"'{host}' is not a valid host name", f"'{host}' bukan nama host yang valid")) from None
    labels = ascii_host.split(".")
    if not ascii_host or len(ascii_host) > 253 or not all(_LABEL.match(x) for x in labels):
        raise TargetError(tr(f"'{host}' is not a valid host name", f"'{host}' bukan nama host yang valid"))
    if labels[-1].isdigit():
        raise TargetError(tr(f"'{host}' is not a valid IP address", f"'{host}' bukan alamat IP yang valid"))
    return ascii_host


def _idna(host: str) -> str:
    try:
        import idna

        return idna.encode(host, uts46=True).decode()
    except ImportError:
        return host.encode("idna").decode()
    except idna.IDNAError as e:
        raise UnicodeError(str(e)) from e


def web_target(raw: str) -> Target:
    """A domain, host:port or URL."""
    text = raw.strip()
    explicit = "://" in text
    parts = urlsplit(text if explicit else f"//{text}")
    if explicit and parts.scheme.lower() not in ("http", "https"):
        raise TargetError(tr(f"unsupported scheme '{parts.scheme}'", f"skema '{parts.scheme}' tidak didukung"))
    try:
        port = parts.port
    except ValueError:
        raise TargetError(tr(f"bad port in '{raw}'", f"port salah pada '{raw}'")) from None
    if not parts.hostname:
        raise TargetError(tr(f"no host name in '{raw}'", f"tidak ada nama host pada '{raw}'"))
    host = normalise_host(parts.hostname)
    shown = f"[{host}]" if ":" in host else host
    url = ""
    if explicit or port or parts.path.strip("/") or parts.query:
        scheme = parts.scheme.lower() or ("https" if port in (443, 8443, 9443) else "http" if port else "https")
        default = 443 if scheme == "https" else 80
        netloc = shown if not port or port == default else f"{shown}:{port}"
        query = f"?{parts.query}" if parts.query else ""
        url = f"{scheme}://{netloc}{parts.path or '/'}{query}"
    return Target("web", host, url)


def detect(raw: str) -> Target:
    """Best guess for a bare argument: `aurecon <anything>`."""
    text = raw.strip()
    if not text:
        raise TargetError(tr("empty target", "target kosong"))
    if text.lower() in ("wifi", "lan"):
        return Target(text.lower(), "local")
    if "://" in text:
        return web_target(text)
    if text.startswith("@") and _USER.match(text[1:]):
        return Target("user", text[1:])
    if (m := _EMAIL.match(text)) and "." in m.group(1):
        local = text.rsplit("@", 1)[0]
        return Target("email", f"{local}@{normalise_host(m.group(1))}")
    if is_ip(text):
        return Target("ip", str(ipaddress.ip_address(text.strip("[]"))))
    if "/" in text:
        try:
            return Target("net", str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            pass
    if re.fullmatch(r"(?i)as\d{1,10}", text):
        return Target("asn", text.upper())
    if _MAC.match(text) and re.search(r"[:.-]", text):
        return Target("mac", text)
    digits = re.sub(r"[\s().-]", "", text)
    if re.fullmatch(r"\+\d{7,15}", digits) or (re.fullmatch(r"0\d{7,14}", digits) and digits.isascii()):
        return Target("phone", digits)
    path = Path(text).expanduser()
    if ("/" in text or "\\" in text or path.suffix) and path.is_file():
        return Target("file", str(path))
    host = text.split("/")[0].split(":")[0]
    if "." in host or host == "localhost" or re.search(r":\d+", text):
        return web_target(text)
    raise TargetError(
        tr(
            f"'{raw}' is not something I recognise. Try example.com, 8.8.8.8, +62812..., name@mail.com or @username",
            f"'{raw}' tidak dikenali. Coba example.com, 8.8.8.8, +62812..., nama@mail.com, atau @username",
        )
    )


def is_private_target(host: str) -> bool:
    """Own machine or own network: no permission question needed."""
    if host == "localhost" or host.endswith((".localhost", ".local", ".lan", ".home.arpa", ".internal", ".test")):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        try:
            return ipaddress.ip_network(host, strict=False).is_private
        except ValueError:
            return False
    return ip.is_private or ip.is_loopback or ip.is_link_local
