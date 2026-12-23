# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Archived URLs: what the site looked like before somebody tidied up."""

from __future__ import annotations

import asyncio
import json
import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

from aurecon.core.aio import TIMEOUTS
from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip, is_private_target
from aurecon.modules.subdomains import add_names

STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|avif|ico|bmp|tiff?|css|woff2?|ttf|eot|otf|mp[34]|webm|ogg|wav|mov|avi|m4[av])$", re.IGNORECASE)
JUICY = re.compile(
    r"\.(?:bak|old|orig|save|swp|sql|sqlite3?|db|dump|env|ini|conf|cfg|config|ya?ml|toml|log|zip|tar|t?gz|bz2|7z|rar|pem|key|p12|pfx|jks|"
    r"csv|xlsx?|docx?|pdf|json|xml|wsdl|asmx|jsp|php~|inc|sh|bat|ps1)$",
    re.IGNORECASE,
)


def shape(url: str) -> str:
    """URLs that differ only in numbers or parameter values share a shape."""
    parts = urlsplit(url)
    path = re.sub(r"(?<=/)(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36})(?=/|$)", "{id}", parts.path, flags=re.IGNORECASE)
    path = re.sub(r"\d+", "0", path)
    keys = ",".join(sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}))
    return f"{parts.netloc}{path}?{keys}"


async def _wayback(ctx: Context, limit: int) -> list[str]:
    host = ctx.target
    match = f"url={host}&matchType=domain" if not is_ip(host) else f"url={host}/*"
    url = f"https://web.archive.org/cdx/search/cdx?{match}&fl=original&collapse=urlkey&limit={limit}"
    r = await ctx.http.api(url, timeout=60, retries=1)
    if r.status != 200:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    return r.text.splitlines()


async def _commoncrawl(ctx: Context, limit: int) -> list[str]:
    indexes = (await ctx.http.api("https://index.commoncrawl.org/collinfo.json", timeout=20)).json()
    if not indexes:
        raise RuntimeError(tr("index not available", "indeks tidak tersedia"))
    out: list[str] = []
    for index in indexes[: 1 if ctx.profile.level < 3 else 3]:
        url = f"{index['cdx-api']}?url={ctx.target}&matchType=domain&output=json&fl=url&limit={limit}"
        r = await ctx.http.api(url, timeout=60, retries=1)
        if r.status == 200:
            out += [json.loads(line).get("url", "") for line in r.text.splitlines() if line.startswith("{")]
    return out


async def _urlscan(ctx: Context, limit: int) -> list[str]:
    headers = {"api-key": ctx.key("urlscan")} if ctx.key("urlscan") else {}
    url = f"https://urlscan.io/api/v1/search/?q=page.domain:{ctx.target}&size={min(limit, 1000)}"
    data = (await ctx.http.api(url, headers=headers, retries=1)).json()
    return [x.get("page", {}).get("url", "") for x in (data or {}).get("results", ())]


async def _otx(ctx: Context, limit: int) -> list[str]:
    out: list[str] = []
    for page in range(1, max(2, min(20, limit // 500))):
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.target}/url_list?limit=500&page={page}"
        data = (await ctx.http.api(url, headers={"X-OTX-API-KEY": ctx.key("otx")})).json() or {}
        out += [x.get("url", "") for x in data.get("url_list", ())]
        if not data.get("has_next"):
            break
    return out


@module(
    "history",
    T("Archives", "Arsip"),
    T("Wayback Machine, Common Crawl and urlscan", "Wayback Machine, Common Crawl, dan urlscan"),
    contact=Contact.PASSIVE,
)
async def history(ctx: Context) -> None:
    if is_private_target(ctx.target) or "." not in ctx.target:
        return
    limit = ctx.limit("history")
    jobs = {"wayback": _wayback, "commoncrawl": _commoncrawl, "urlscan": _urlscan} | ({"otx": _otx} if ctx.key("otx") else {})
    seen: Counter[str] = Counter()
    hosts: set[str] = set()
    params: Counter[str] = Counter()
    kept = done = 0

    async def ask(name: str) -> None:
        nonlocal kept, done
        try:
            # Other modules wait for the names in here, so slow archives get a deadline.
            urls = await asyncio.wait_for(jobs[name](ctx, limit), ctx.limit("patience"))
        except (RuntimeError, ValueError, KeyError, TypeError, AttributeError, *TIMEOUTS) as e:
            ctx.log("warn", f"{name}: {str(e) or tr('no answer in time', 'tidak menjawab tepat waktu')}")
            urls = []
        else:
            ctx.log("info", f"{name}: {len(urls)} URL")
        for i, raw in enumerate(urls):
            if i % 2000 == 0:
                await asyncio.sleep(0)
            try:
                parts = urlsplit(raw.strip())
                host = (parts.hostname or "").lower()
                port = parts.port
            except ValueError:
                continue
            if parts.scheme not in ("http", "https") or not ctx.scope.host(host):
                continue
            if host not in hosts:
                hosts.add(host)
                add_names(ctx, [host], "archive")
            params.update({k for k, _ in parse_qsl(parts.query, keep_blank_values=True) if re.fullmatch(r"[\w.\[\]-]{1,60}", k)})
            path = unquote(parts.path)
            if STATIC.search(path) or len(raw) > 1500 or re.search(r"[<>\"'\s{}]|%0[ad]", raw, re.IGNORECASE):
                continue
            url = parts._replace(netloc=host if port in (None, 80, 443) else f"{host}:{port}", fragment="").geturl()
            key = shape(url)
            seen[key] += 1
            # Three examples of a template say as much as three thousand.
            if seen[key] > 3 or kept >= limit:
                continue
            kept += 1
            ctx.add("url", url, ctx.host_key(host), source=name, archived=True, juicy=bool(JUICY.search(path)) or None)
        done += 1
        ctx.progress(done, len(jobs), tr(f"{kept} URLs", f"{kept} URL"))

    await asyncio.gather(*map(ask, jobs))
    for name, count in params.most_common(400):
        ctx.add("param", name, ctx.root, count=count)
