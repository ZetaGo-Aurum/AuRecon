# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""How assets are named, summarised and explained, the same in every view."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Severity
from aurecon.core.text import clean, human_bytes

# kind -> (one, many)
KIND_NAMES: dict[str, tuple[T, T]] = {
    "domain": (T("domain", "domain"), T("domains", "domain")),
    "subdomain": (T("subdomain", "subdomain"), T("subdomains", "subdomain")),
    "ip": (T("address", "alamat IP"), T("addresses", "alamat IP")),
    "netblock": (T("network", "jaringan"), T("networks", "jaringan")),
    "asn": (T("operator", "operator"), T("operators", "operator")),
    "port": (T("port", "port"), T("ports", "port")),
    "service": (T("service", "layanan"), T("services", "layanan")),
    "site": (T("web site", "situs"), T("web sites", "situs")),
    "url": (T("page", "halaman"), T("pages", "halaman")),
    "endpoint": (T("endpoint", "endpoint"), T("endpoints", "endpoint")),
    "param": (T("parameter", "parameter"), T("parameters", "parameter")),
    "form": (T("form", "formulir"), T("forms", "formulir")),
    "script": (T("script", "skrip"), T("scripts", "skrip")),
    "tech": (T("technology", "teknologi"), T("technologies", "teknologi")),
    "cert": (T("certificate", "sertifikat"), T("certificates", "sertifikat")),
    "nameserver": (T("name server", "name server"), T("name servers", "name server")),
    "mailserver": (T("mail server", "server email"), T("mail servers", "server email")),
    "email": (T("email", "email"), T("emails", "email")),
    "phone": (T("phone number", "nomor telepon"), T("phone numbers", "nomor telepon")),
    "account": (T("account", "akun"), T("accounts", "akun")),
    "bucket": (T("bucket", "bucket"), T("buckets", "bucket")),
    "external": (T("external link", "tautan luar"), T("external links", "tautan luar")),
    "secret": (T("secret", "rahasia"), T("secrets", "rahasia")),
    "document": (T("document", "dokumen"), T("documents", "dokumen")),
    "host": (T("this machine", "mesin ini"), T("this machine", "mesin ini")),
    "wifi": (T("WiFi network", "jaringan WiFi"), T("WiFi networks", "jaringan WiFi")),
    "record": (T("record", "record"), T("records", "record")),
    "mac": (T("hardware address", "alamat perangkat"), T("hardware addresses", "alamat perangkat")),
}

SEVERITY_NAMES = {
    Severity.CRITICAL: T("critical", "kritis"),
    Severity.HIGH: T("high", "tinggi"),
    Severity.MEDIUM: T("medium", "sedang"),
    Severity.LOW: T("low", "rendah"),
    Severity.INFO: T("info", "info"),
}

CONFIDENCE_NAMES = {"certain": T("certain", "pasti"), "firm": T("firm", "kuat"), "tentative": T("tentative", "perlu dicek")}

STATUS_NAMES = {
    "waiting": T("waiting", "menunggu"),
    "running": T("running", "berjalan"),
    "done": T("done", "selesai"),
    "failed": T("failed", "gagal"),
    "skipped": T("skipped", "dilewati"),
    "cancelled": T("stopped", "dihentikan"),
}

# Names for the facts that need one; everything else is shown under its own name.
FACT_NAMES = {
    "status": T("status", "status"),
    "title": T("title", "judul"),
    "server": T("server", "server"),
    "length": T("size", "ukuran"),
    "ms": T("response time", "waktu balas"),
    "ctype": T("type", "tipe"),
    "type": T("type", "tipe"),
    "found_on": T("found on", "ditemukan di"),
    "page": T("page", "halaman"),
    "redirect": T("redirects to", "dialihkan ke"),
    "version": T("version", "versi"),
    "category": T("category", "kategori"),
    "evidence": T("evidence", "bukti"),
    "ips": T("addresses", "alamat"),
    "ptr": T("reverse name", "nama balik"),
    "owner": T("owner", "pemilik"),
    "country": T("country", "negara"),
    "vendor": T("maker", "pembuat"),
    "service": T("service", "layanan"),
    "product": T("product", "produk"),
    "banner": T("banner", "banner"),
    "issuer": T("issued by", "diterbitkan oleh"),
    "not_after": T("valid until", "berlaku sampai"),
    "not_before": T("valid from", "berlaku sejak"),
    "names": T("names", "nama"),
    "signal": T("signal", "sinyal"),
    "security": T("security", "keamanan"),
    "channel": T("channel", "kanal"),
    "carrier": T("operator", "operator"),
    "region": T("country", "negara"),
    "location": T("area", "wilayah"),
    "timezones": T("time zone", "zona waktu"),
    "people": T("people", "orang"),
    "software": T("software", "perangkat lunak"),
    "gps": T("coordinates", "koordinat"),
    "methods": T("methods", "metode"),
    "params": T("parameters", "parameter"),
    "inputs": T("fields", "isian"),
    "skipped": T("not visited", "tidak dikunjungi"),
    "network": T("network", "jaringan"),
    "registration": T("registration", "pendaftaran"),
    "count": T("count", "jumlah"),
    "via": T("found through", "ditemukan lewat"),
    "script": T("script", "skrip"),
    "archived": T("from the archive", "dari arsip"),
    "rtt": T("answers in", "menjawab dalam"),
}


def kind_name(kind: str, count: int = 1) -> str:
    one, many = KIND_NAMES.get(kind, (T(kind, kind), T(f"{kind}s", kind)))
    return str(one if count == 1 else many)


def plural(count: int, kind: str) -> str:
    """`1 port`, `1,284 pages`."""
    return f"{number(count)} {kind_name(kind, count)}"


def number(n: int) -> str:
    return f"{n:,}".replace(",", tr(",", "."))


def _join(items: Any, most: int = 3) -> str:
    items = [str(x) for x in items]
    return ", ".join(items[:most]) + (f" +{len(items) - most}" if len(items) > most else "")


def short(asset: Asset, limit: int = 90) -> str:
    """The asset's name without what its place in a list already says."""
    d, v = asset.data, asset.value
    if asset.kind == "port":
        return v.rsplit(":", 1)[-1]
    if asset.kind == "wifi":
        return clean(d.get("ssid") or tr("(hidden)", "(tersembunyi)"), limit)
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
            out = [info.get("registrar"), tr("expires", "habis") + f" {str(info['expires'])[:10]}" if info.get("expires") else "", f"→ {d['redirect']}" if d.get("redirect") else ""]
        case "subdomain":
            out = [_join(d.get("ips") or ()), f"CNAME {_join(d['cname'])}" if isinstance(d.get("cname"), list) else d.get("cname"), f"→ {d['redirect']}" if d.get("redirect") else ""]
        case "ip":
            out = [tr("gateway", "gateway") if d.get("role") == "gateway" else d.get("role"), d.get("name") or d.get("ptr"), d.get("vendor"), d.get("owner"), d.get("country"), d.get("cdn"), f"{d['rtt']} ms" if d.get("rtt") else ""]
        case "port":
            product = " ".join(str(x) for x in (d.get("product"), d.get("version")) if x)
            out = [d.get("service"), product, "TLS" if d.get("tls") else "", d.get("title") or d.get("detail"), "" if d.get("confirmed", True) else tr("seen by InternetDB", "menurut InternetDB")]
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
                tr("archived", "arsip") if d.get("archived") and not d.get("status") else "",
                d.get("via") if asset.kind == "endpoint" else "",
            ]
        case "tech":
            out = [d.get("version"), d.get("category")]
        case "form":
            out = [_join([i.get("name") or i.get("type") for i in d.get("inputs") or ()], 6), tr("login", "login") if d.get("login") else "", tr("upload", "unggah") if d.get("upload") else ""]
        case "cert":
            out = [_join(d.get("names") or (), 2), d.get("issuer"), tr("until", "sampai") + f" {str(d['not_after'])[:10]}" if d.get("not_after") else ""]
        case "mailserver" | "nameserver":
            out = [d.get("provider"), _join(d.get("ips") or ())]
        case "account":
            out = [asset.value, d.get("name"), d.get("location"), d.get("note")]
        case "external":
            out = [d.get("url") or "", d.get("resource"), f"x{d['count']}" if d.get("count", 0) > 1 else ""]
        case "wifi":
            out = [d.get("security"), f"{d['signal']} dBm" if d.get("signal") is not None else "", tr("ch", "kanal") + f" {d['channel']}" if d.get("channel") else "", f"{d['band']} GHz" if d.get("band") else "", d.get("generation"), d.get("vendor"), tr("connected", "tersambung") if d.get("connected") else ""]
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
        return tr("yes", "ya") if value else tr("no", "tidak")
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
