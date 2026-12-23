# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The fence around a scan. Requests to the target side go through here."""

from __future__ import annotations

import fnmatch
import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit

from aurecon.core.targets import is_ip, registrable


class Scope:
    def __init__(self, target: str, include: Iterable[str] = (), exclude: Iterable[str] = ()) -> None:
        self.roots: list[str] = []
        self.networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.addresses: set[str] = set()
        for item in (target, *include):
            self._add(item.strip().lower())
        self.exclude = [e.strip().lower() for e in exclude if e.strip()]

    def _add(self, item: str) -> None:
        item = item.removeprefix("*.").rstrip(".")
        if not item:
            return
        try:
            self.networks.append(ipaddress.ip_network(item.strip("[]"), strict=False))
            return
        except ValueError:
            pass
        # www is a door to the same house; any other host limits the scan to itself.
        if item.startswith("www.") and registrable(item) == item[4:]:
            item = item[4:]
        self.roots.append(item)

    def host(self, host: str) -> bool:
        host = host.lower().rstrip(".").strip("[]")
        if any(fnmatch.fnmatchcase(host, pattern) for pattern in self.exclude if "/" not in pattern):
            return False
        if is_ip(host):
            ip = ipaddress.ip_address(host)
            return host in self.addresses or any(ip in n for n in self.networks if n.version == ip.version)
        return any(host == root or host.endswith(f".{root}") for root in self.roots)

    def url(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname or not self.host(parts.hostname):
            return False
        path = parts.path.lower() or "/"
        return not any("/" in p and fnmatch.fnmatchcase(path, p if p.endswith("*") else f"{p}*") for p in self.exclude)

    def hosts(self) -> list[str]:
        """Names and single addresses, for the engine's redirect check."""
        return self.roots + [str(n.network_address) for n in self.networks if n.num_addresses == 1]

    def allow_address(self, ip: str) -> None:
        """An address becomes fair game once an in-scope name resolved to it."""
        self.addresses.add(ip)

    def __str__(self) -> str:
        return ", ".join([f"*.{r}" for r in self.roots] + [str(n) for n in self.networks])
