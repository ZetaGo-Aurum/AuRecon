# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The fence around a scan. Everything sent to the target side asks here first."""

from __future__ import annotations

import fnmatch
import ipaddress
import posixpath
from collections.abc import Iterable
from typing import NamedTuple
from urllib.parse import unquote

from aurecon.core.i18n import tr
from aurecon.core.loose import split
from aurecon.core.targets import TargetError, is_ip, is_private_target, registrable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class Place(NamedTuple):
    """Something to include or to leave alone: a network, or a host, a path or both."""

    network: Network | None
    host: str
    path: str


def place(text: str) -> Place:
    """Reads 10.0.0.0/28, shop.example.com, *.dev.example.com, /logout, example.com/admin or a URL."""
    item = text.strip().lower()
    try:
        return Place(ipaddress.ip_network(item.strip("[]"), strict=False), "", "")
    except ValueError:
        pass
    if item.startswith(("/", "*/")):
        return Place(None, "*", item)
    host, _, path = item.rpartition("://")[2].partition("/")
    host = host.strip("[]").rstrip(".")
    if not host or any(c in host for c in " \t@,") or (":" in host and not is_ip(host)):
        raise TargetError(tr("'{text}' is neither a host nor a network nor a /path", text=text.strip()))
    return Place(ipaddress.ip_network(host) if is_ip(host) and not path else None, host, f"/{path}" if path else "")


def guest(text: str) -> str:
    """The host or network of an `--include`. Patterns and paths cannot widen a scan."""
    found = place(text)
    name = found.host.removeprefix("*.")
    if found.path or "*" in name:
        raise TargetError(tr("'{host}' is not a valid host name", host=text.strip()))
    return str(found.network or name)


def below(host: str, name: str) -> bool:
    return host == name or host.endswith(f".{name}")


class Scope:
    def __init__(self, target: str, include: Iterable[str] = (), exclude: Iterable[str] = ()) -> None:
        self.roots: list[str] = []
        self.networks: list[Network] = []
        self.addresses: set[str] = set()
        self.strangers: set[str] = set()  # public names that lead to the user's own neighbours, not to the target
        self.inside = is_private_target(target)  # the target itself lives in a private network
        target = target.strip().lower().rstrip(".")
        self._add(target)
        self.own = {target, *self.roots, *(f"www.{r}" for r in self.roots if registrable(r) == r)}  # the host the user named
        for item in filter(str.strip, include):
            self._add(guest(item))
        self.closed = [place(item) for item in filter(str.strip, exclude)]

    def _add(self, item: str) -> None:
        try:
            self.networks.append(ipaddress.ip_network(item.strip("[]"), strict=False))
            return
        except ValueError:
            pass
        # www is a door to the same house; any other host limits the scan to itself.
        if item.startswith("www.") and registrable(item) == item[4:]:
            item = item[4:]
        self.roots.append(item)

    def banned(self, host: str) -> bool:
        """The user said never to touch it. A name stands for everything below it, except for the target's own."""
        host = host.lower().rstrip(".").strip("[]")
        ip = ipaddress.ip_address(host) if is_ip(host) else None
        for network, name, path in self.closed:
            if network:
                if ip and ip.version == network.version and ip in network:
                    return True
            elif not path and (fnmatch.fnmatchcase(host, name) or (name not in self.roots and below(host, name))):
                return True
        return False

    def host(self, host: str) -> bool:
        host = host.lower().rstrip(".").strip("[]")
        if not host or host in self.strangers or (self.closed and self.banned(host)):
            return False
        if is_ip(host):
            ip = ipaddress.ip_address(host)
            return host in self.addresses or any(ip in n for n in self.networks if n.version == ip.version)
        return any(below(host, root) for root in self.roots)

    def url(self, url: str) -> bool:
        parts = split(url)
        host = parts.hostname or ""
        if parts.scheme not in ("http", "https") or not self.host(host):
            return False
        patterns = [f"{p.path}*" for p in self.closed if p.path and fnmatch.fnmatchcase(host, p.host)]
        if not patterns:
            return True
        # The server sees through //logout, /%6cogout and /a/../logout, so this does, too.
        path = unquote(parts.path or "/")
        clean = posixpath.normpath("/" + path.lstrip("/")) + ("/" if path.endswith("/") else "")
        rest = f"?{parts.query}" if parts.query else ""
        return not any(fnmatch.fnmatchcase(f"{p}{rest}".lower(), pattern) for p in (path, clean) for pattern in patterns)

    def allow_address(self, ip: str) -> None:
        """An address becomes fair game once an in-scope name resolved to it."""
        self.addresses.add(ip)

    def __str__(self) -> str:
        return ", ".join([f"*.{r}" for r in self.roots] + [str(n) for n in self.networks])
