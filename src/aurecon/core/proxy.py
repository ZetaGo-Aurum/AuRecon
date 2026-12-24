# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Which proxy carries a URL: the setting, the environment or the system."""

from __future__ import annotations

import ipaddress
import os
import urllib.request

import httpx

from aurecon.core.loose import proxy_url, split


def bypasses(rule: str, host: str) -> bool:
    """One entry of NO_PROXY: `*`, a name with its subdomains, an address or a network."""
    rule = rule.strip().lower()
    if not rule:
        return False
    rule = rule.lstrip("*").lstrip(".")
    if "/" in rule:
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(rule, strict=False)
        except ValueError:
            return False
    return not rule or host == rule or host.endswith(f".{rule}")


class Proxies:
    def __init__(self, own: str = "") -> None:
        self.own = own
        self.found = {} if own else urllib.request.getproxies()
        self.exceptions = "" if own else self.found.get("no") or os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
        self.broken = next((p for p in (own, *map(self.found.get, ("http", "https", "all"))) if p and not proxy_url(p)), "")

    def for_url(self, url: str) -> str:
        if self.own:
            return proxy_url(self.own) or self.own
        parts = split(url)
        host = (parts.hostname or "").lower()
        proxy = self.found.get(parts.scheme) or self.found.get("all") or ""
        if not proxy or any(bypasses(rule, host) for rule in self.exceptions.split(",")):
            return ""
        if not self.exceptions and urllib.request.proxy_bypass(host):  # macOS and Windows system settings
            return ""
        return proxy_url(proxy) or proxy  # a broken one fails; going without it would show who asks


class ProxyTransport(httpx.AsyncBaseTransport):
    """Decides per request. httpx itself does not understand networks in NO_PROXY."""

    def __init__(self, proxies: Proxies, **options: object) -> None:
        self.proxies = proxies
        self.options = options
        self.lanes: dict[str, httpx.AsyncHTTPTransport] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        # The Host header names the real host when the URL was pinned to an address.
        proxy = self.proxies.for_url(str(request.url))
        if proxy not in self.lanes:
            try:
                self.lanes[proxy] = httpx.AsyncHTTPTransport(proxy=proxy or None, trust_env=False, **self.options)  # type: ignore[arg-type]
            except (ValueError, httpx.InvalidURL) as e:
                raise httpx.ProxyError(str(e), request=request) from None
        return await self.lanes[proxy].handle_async_request(request)

    async def aclose(self) -> None:
        for lane in self.lanes.values():
            await lane.aclose()
