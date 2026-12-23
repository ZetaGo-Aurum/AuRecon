# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Certificates and TLS settings."""

from __future__ import annotations

import asyncio
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from aurecon.core import der, net
from aurecon.core.aio import Crew
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip
from aurecon.modules.subdomains import late

OLD = ("SSL 3.0", "TLS 1.0", "TLS 1.1")


async def inspect(ctx: Context, asset: Asset, host: str, port: int, name: str, thorough: bool) -> list[str]:
    """Reads one certificate and grades the settings. Returns the names it covers."""
    proxies = ctx.http.proxies
    try:
        shake = await asyncio.to_thread(net.handshake, host, port, name, 8.0, proxies)
        cert = der.certificate(shake.der)
    except (OSError, ssl.SSLError, der.DerError, ValueError):
        return []
    ctx.add(
        "cert", f"{cert.subject.get('CN') or (cert.names or ['?'])[0]} [{cert.sha256[:12]}]", asset, issuer=cert.issuer_name, names=cert.names[:200],
        since=cert.not_before.strftime("%Y-%m-%d"), until=cert.not_after.strftime("%Y-%m-%d"), days=cert.days_left, key=f"{cert.key_type} {cert.key_bits}".strip(" 0"),
        signature=cert.signature, serial=cert.serial, sha256=cert.sha256, organisation=cert.subject.get("O"),
    )  # fmt: skip
    asset.data["tls"] = shake.version
    asset.data["cipher"] = shake.cipher
    if shake.alpn:
        asset.data["alpn"] = shake.alpn

    now = datetime.now(timezone.utc)
    if cert.not_after < now:
        ctx.find("tls-expired", asset, f"{cert.not_after:%Y-%m-%d}, {cert.issuer_name}", days=(now - cert.not_after).days)
    elif cert.days_left < 14:
        # Short-lived certificates are renewed late on purpose.
        if (cert.not_after - cert.not_before).days > 40:
            ctx.find("tls-expiring", asset, f"{cert.not_after:%Y-%m-%d}, {cert.issuer_name}", days=cert.days_left)
    if not is_ip(name) and not cert.covers(name):
        ctx.find("tls-name", asset, ", ".join(cert.names[:8]), host=name, names=", ".join(cert.names[:4]) or cert.subject.get("CN", "?"))
    elif shake.problem and "expired" not in shake.problem and "mismatch" not in shake.problem.lower() and "key too weak" not in shake.problem:
        ctx.find("tls-untrusted", asset, f"{shake.problem}; {cert.issuer_name}", reason=shake.problem, severity=Severity.LOW if is_ip(name) else None)
    weak = (cert.key_type == "RSA" and 0 < cert.key_bits < 2048) or (cert.key_type.startswith(("P-", "EC", "secp")) and 0 < cert.key_bits < 256)
    if weak or cert.signature.startswith(("MD5", "SHA1")):
        ctx.find("tls-weak-key", asset, detail=f"{cert.key_type} {cert.key_bits}, {cert.signature}")

    async def offers(version: int, suites: tuple[int, ...] | None = None) -> bool:
        return await asyncio.to_thread(net.offers, host, port, name, version, suites, 5.0, proxies)

    answers = await asyncio.gather(*(offers(v) for v in net.VERSIONS.values()))
    versions = [n for n, ok in zip(net.VERSIONS, answers, strict=True) if ok]
    if not versions:
        return cert.names
    asset.data["tls_versions"] = versions
    if old := [v for v in versions if v in OLD]:
        ctx.find("tls-old", asset, ", ".join(versions), severity=Severity.HIGH if "SSL 3.0" in old else None, versions=", ".join(old))
    if "TLS 1.3" not in versions:
        ctx.find("tls-no13", asset, ", ".join(versions))
    if thorough and (classic := [net.VERSIONS[v] for v in versions if v != "TLS 1.3"]):
        kinds = list(net.WEAK)
        found = await asyncio.gather(*(offers(max(classic), net.WEAK[k]) for k in kinds))
        for kind, ok in zip(kinds, found, strict=True):
            if ok:
                level = {"no forward secrecy": Severity.INFO, "3DES": Severity.LOW}.get(kind)
                shown = tr(kind, "tanpa forward secrecy") if kind == "no forward secrecy" else kind
                ctx.find("tls-weak-cipher", asset, severity=level, cipher=shown, name=kind)
    return cert.names


@module(
    "tls",
    T("Certificates and TLS", "Sertifikat dan TLS"),
    T("Validity, names, protocol versions and weak ciphers", "Masa berlaku, nama, versi protokol, dan cipher lemah"),
    kinds=("web", "ip", "net"),
    needs=("probe", "webports"),
)
async def tls(ctx: Context) -> None:
    gate = asyncio.Semaphore(8)
    names: set[str] = set()
    most = {0: 0, 1: 6, 2: 60, 3: 1000}[ctx.profile.level]
    seen: set[tuple[str, int]] = set()

    async def one(asset: Asset, host: str, port: int, name: str) -> None:
        async with gate:
            names.update(await inspect(ctx, asset, host, port, name, ctx.contact == Contact.ACTIVE))
            ctx.progress(len(seen), note=tr(f"{len(ctx.result.of('cert'))} certificates", f"{len(ctx.result.of('cert'))} sertifikat"))

    async with Crew() as crew:
        async for site in ctx.each("site", "probe", "webports"):
            parts = urlsplit(site.value)
            host = parts.hostname or ""
            if parts.scheme == "https" and len(seen) < most and (host, parts.port or 443) not in seen:
                seen.add((host, parts.port or 443))
                address = (await ctx.dns.addresses(host))[:1] if ctx.dns.distrust_system and not ctx.http.proxies.for_url(site.value) else []
                crew.start(one(site, address[0] if address else host, parts.port or 443, host))
        for port in ctx.result.of("port"):  # mail servers and other TLS services
            number = int(port.data.get("port", 0))
            ip = port.value.rpartition(":")[0]
            name = str(port.data.get("name") or "") or ip
            if port.data.get("tls") and "http" not in str(port.data.get("service")) and (name, number) not in seen and len(seen) < most:
                seen.add((name, number))
                crew.start(one(port, ip, number, name))
    await late(ctx, names, "certificate")
