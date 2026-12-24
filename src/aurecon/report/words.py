# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""How assets are named, summarised and explained, the same in every view."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from aurecon.core.i18n import T, number, tr
from aurecon.core.models import Asset, Severity
from aurecon.core.text import clean, human_bytes

# kind -> (one, many)
KIND_NAMES: dict[str, tuple[T, T]] = {
    "domain": (T("domain"), T("domains")),
    "subdomain": (T("subdomain"), T("subdomains")),
    "ip": (T("address"), T("addresses")),
    "netblock": (T("network"), T("networks")),
    "asn": (T("operator"), T("operators")),
    "port": (T("port"), T("ports")),
    "service": (T("service"), T("services")),
    "site": (T("web site"), T("web sites")),
    "url": (T("page"), T("pages")),
    "endpoint": (T("endpoint"), T("endpoints")),
    "param": (T("parameter"), T("parameters")),
    "form": (T("form"), T("forms")),
    "script": (T("script"), T("scripts")),
    "tech": (T("technology"), T("technologies")),
    "cert": (T("certificate"), T("certificates")),
    "nameserver": (T("name server"), T("name servers")),
    "mailserver": (T("mail server"), T("mail servers")),
    "email": (T("email"), T("emails")),
    "phone": (T("phone number"), T("phone numbers")),
    "account": (T("account"), T("accounts")),
    "bucket": (T("bucket"), T("buckets")),
    "external": (T("external link"), T("external links")),
    "secret": (T("secret"), T("secrets")),
    "document": (T("document"), T("documents")),
    "host": (T("this machine"), T("this machine")),
    "wifi": (T("WiFi network"), T("WiFi networks")),
    "record": (T("record"), T("records")),
    "mac": (T("hardware address"), T("hardware addresses")),
}

SEVERITY_NAMES = {
    Severity.CRITICAL: T("critical"),
    Severity.HIGH: T("high"),
    Severity.MEDIUM: T("medium"),
    Severity.LOW: T("low"),
    Severity.INFO: T("info"),
}

CONFIDENCE_NAMES = {"certain": T("certain"), "firm": T("firm"), "tentative": T("tentative")}

STATUS_NAMES = {
    "waiting": T("waiting"),
    "running": T("running"),
    "done": T("done"),
    "failed": T("failed"),
    "skipped": T("skipped"),
    "cancelled": T("stopped"),
}

# Names for the facts that need one; everything else is shown under its own name.
FACT_NAMES = {
    "status": T("status"),
    "title": T("title"),
    "server": T("server"),
    "length": T("size"),
    "ms": T("response time"),
    "ctype": T("type"),
    "type": T("type"),
    "found_on": T("found on"),
    "page": T("page"),
    "redirect": T("redirects to"),
    "version": T("version"),
    "category": T("category"),
    "evidence": T("evidence"),
    "ips": T("addresses"),
    "ptr": T("reverse name"),
    "owner": T("owner"),
    "country": T("country"),
    "vendor": T("maker"),
    "service": T("service"),
    "product": T("product"),
    "banner": T("banner"),
    "issuer": T("issued by"),
    "not_after": T("valid until"),
    "not_before": T("valid from"),
    "names": T("names"),
    "signal": T("signal"),
    "security": T("security"),
    "channel": T("channel"),
    "carrier": T("operator"),
    "region": T("country"),
    "location": T("area"),
    "timezones": T("time zone"),
    "people": T("people"),
    "software": T("software"),
    "gps": T("coordinates"),
    "methods": T("methods"),
    "params": T("parameters"),
    "inputs": T("fields"),
    "skipped": T("not visited"),
    "network": T("network"),
    "registration": T("registration"),
    "count": T("count"),
    "via": T("found through"),
    "script": T("script"),
    "archived": T("from the archive"),
    "rtt": T("answers in"),
}


def kind_name(kind: str, count: int = 1) -> str:
    if kind not in KIND_NAMES:  # from a plugin
        return kind if count == 1 else f"{kind}s"
    return str(KIND_NAMES[kind][count != 1])


def plural(count: int, kind: str) -> str:
    """`1 port`, `1,284 pages`. Languages with many plural forms turn it round: `pages: 1,284`."""
    return tr("{count} {what}", count=number(count), what=kind_name(kind, count))


def _join(items: Any, most: int = 3) -> str:
    items = [str(x) for x in items]
    return ", ".join(items[:most]) + (f" +{len(items) - most}" if len(items) > most else "")


def short(asset: Asset, limit: int = 90) -> str:
    """The asset's name without what its place in a list already says."""
    d, v = asset.data, asset.value
    if asset.kind == "port":
        return v.rsplit(":", 1)[-1]
    if asset.kind == "wifi":
        return clean(d.get("ssid") or tr("(hidden)"), limit)
    if asset.kind == "form":
        method, _, url = v.partition(" ")
        return clean(f"{method} {urlsplit(url).path or '/'}", limit)
    if asset.kind == "account":
        return clean(d.get("network") or v, limit)
    return clean(v, limit)


def summary(asset: Asset, limit: int = 110) -> str:
    """The one line that tells what matters about an asset."""
    d = asset.data
    out: list[Any] = []
    match asset.kind:
        case "domain":
            info = d.get("registration") or {}
            out = [info.get("registrar"), tr("expires") + f" {str(info['expires'])[:10]}" if info.get("expires") else "", f"→ {d['redirect']}" if d.get("redirect") else ""]
        case "subdomain":
            out = [_join(d.get("ips") or ()), f"CNAME {_join(d['cname'])}" if isinstance(d.get("cname"), list) else d.get("cname"), f"→ {d['redirect']}" if d.get("redirect") else ""]
        case "ip":
            out = [tr("gateway") if d.get("role") == "gateway" else d.get("role"), d.get("name") or d.get("ptr"), d.get("vendor"), d.get("owner"), d.get("country"), d.get("cdn"), f"{d['rtt']} ms" if d.get("rtt") else ""]
        case "port":
            product = " ".join(str(x) for x in (d.get("product"), d.get("version")) if x)
            out = [d.get("service"), product, "TLS" if d.get("tls") else "", d.get("title") or d.get("detail"), "" if d.get("confirmed", True) else tr("seen by InternetDB")]
        case "site":
            out = [d.get("status"), d.get("title"), d.get("server"), f"WAF: {d['waf']}" if d.get("waf") else ""]
        case "url" | "document" | "script" | "endpoint":
            out = [
                ",".join(d.get("methods") or ()) if asset.kind == "endpoint" else "",
                d.get("status"),
                d.get("title"),
                d.get("format") or (d.get("type") if asset.kind == "url" else ""),
                human_bytes(d["length"]) if isinstance(d.get("length"), int) and d["length"] > 0 else "",
                f"→ {d['redirect']}" if d.get("redirect") else "",
                d.get("skipped"),
                tr("archived") if d.get("archived") and not d.get("status") else "",
                d.get("via") if asset.kind == "endpoint" else "",
            ]
        case "tech":
            out = [d.get("version"), d.get("category")]
        case "form":
            out = [_join([i.get("name") or i.get("type") for i in d.get("inputs") or ()], 6), tr("login") if d.get("login") else "", tr("upload") if d.get("upload") else ""]
        case "cert":
            out = [_join(d.get("names") or (), 2), d.get("issuer"), tr("until") + f" {str(d['not_after'])[:10]}" if d.get("not_after") else ""]
        case "mailserver" | "nameserver":
            out = [d.get("provider"), _join(d.get("ips") or ())]
        case "account":
            out = [asset.value, d.get("name"), d.get("location"), d.get("note")]
        case "external":
            out = [d.get("url") or "", d.get("resource"), f"x{d['count']}" if d.get("count", 0) > 1 else ""]
        case "wifi":
            out = [d.get("security"), f"{d['signal']} dBm" if d.get("signal") is not None else "", tr("ch") + f" {d['channel']}" if d.get("channel") else "", f"{d['band']} GHz" if d.get("band") else "", d.get("generation"), d.get("vendor"), tr("connected") if d.get("connected") else ""]
        case "phone":
            out = [d.get("international"), d.get("carrier"), d.get("location") or d.get("region"), d.get("line_type") or d.get("type")]
        case "email":
            out = [d.get("provider"), d.get("page")]
        case "bucket":
            out = [d.get("state"), d.get("provider")]
        case "secret":
            out = [d.get("file")]
        case "netblock" | "asn":
            out = [d.get("name"), d.get("owner"), d.get("country")]
        case "host":
            out = [f"{d['ip']}/{d['prefix']}" if d.get("prefix") else d.get("ip"), d.get("mac"), d.get("vendor")]
        case "param":
            out = [_join(d.get("tags") or ()), f"x{d['count']}" if d.get("count", 0) > 1 else ""]
        case "mac":
            out = [d.get("vendor"), d.get("assignment"), d.get("link_local")]
        case "record":
            out = [d.get("name"), f"{d['ms']} ms" if d.get("ms") else ""]
    return clean(" · ".join(str(x) for x in out if x not in (None, "", [], {})), limit)


def text_of(value: Any, limit: int = 400) -> str:
    """Any stored value as one readable line."""
    if isinstance(value, bool):
        return tr("yes") if value else tr("no")
    if isinstance(value, float):
        return f"{value:g}"
    if isinstance(value, dict):
        return clean(", ".join(f"{k}: {text_of(v, 120)}" for k, v in value.items() if v not in (None, "", [], {})), limit)
    if isinstance(value, (list, tuple)):
        if value and isinstance(value[0], dict):
            return clean("; ".join(str(x.get("name") or text_of(x, 80)) for x in value), limit)
        return clean(", ".join(map(str, value)), limit)
    return clean(value, limit)


def facts(asset: Asset, limit: int = 400) -> list[tuple[str, str]]:
    """Everything known about an asset, with readable names."""
    out = []
    for key, value in asset.data.items():
        if value in (None, "", [], {}):
            continue
        name = str(FACT_NAMES.get(key, key.replace("_", " ")))
        if key == "length" and isinstance(value, int):
            shown = human_bytes(value)
        elif key in ("ms", "rtt"):
            shown = f"{value} ms"
        else:
            shown = text_of(value, limit)
        out.append((name, shown))
    return out
