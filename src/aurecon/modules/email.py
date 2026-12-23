# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Email addresses: the domain's mail posture, public profiles, and breaches.

Breach lookups tell a person whether an address they own has turned up in a
public leak so they can change passwords. AuRecon never shows leaked passwords
and never downloads a breach; it reports only which breach an address is named in.
"""

from __future__ import annotations

import functools
import hashlib
import re
import zlib
from urllib.parse import quote

from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact
from aurecon.core.paths import package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.modules.domain import MAIL_PROVIDERS


@functools.lru_cache(maxsize=1)
def disposable_domains() -> frozenset[str]:
    return frozenset(zlib.decompress((package_data() / "disposable.z").read_bytes()).decode().split("\n"))


def gravatar_hashes(address: str) -> tuple[str, str]:
    norm = address.strip().lower().encode()
    return hashlib.md5(norm, usedforsecurity=False).hexdigest(), hashlib.sha256(norm).hexdigest()


@module(
    "email",
    T("Email address", "Alamat email"),
    T("Mail setup of the domain, a public profile, and breach exposure", "Pengaturan surat domain, profil publik, dan paparan kebocoran"),
    kinds=("email",),
    contact=Contact.PASSIVE,
)
async def email(ctx: Context) -> None:
    address = ctx.target.lower()
    local, _, domain = address.partition("@")
    root = ctx.add("email", address, source="input", local=local, domain=domain)

    # 1. Can the domain even receive mail, and is it a throwaway?
    raw_mx = [m.split()[-1].rstrip(".").lower() for m in (await ctx.dns.query(domain, "MX")).values if m]
    null_mx = raw_mx == [""] or raw_mx == ["."]  # RFC 7505: the domain states it accepts no mail
    mx = [] if null_mx else [h for h in raw_mx if h and h != "."]
    txt = (await ctx.dns.query(domain, "TXT")).values
    dmarc = (await ctx.dns.query(f"_dmarc.{domain}", "TXT")).values
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), "")
    policy = next((re.search(r"\bp=(\w+)", t) for t in dmarc if "v=dmarc1" in t.lower()), None)
    provider = next((name for host in mx for suffix, name in MAIL_PROVIDERS.items() if host.endswith(suffix)), "")
    root.data.update(mx=mx[:10], provider=provider, spf=bool(spf), dmarc=bool(dmarc), deliverable=bool(mx), accepts_mail=not null_mx)
    for host in mx[:10]:
        ctx.add("mailserver", host, root)
    if domain in disposable_domains():
        ctx.find("email-disposable", root, domain, domain=domain)
    if mx:
        if not spf:
            ctx.find("mail-no-spf", root, domain)
        if not dmarc:
            ctx.find("mail-no-dmarc", root, domain)
        elif policy and policy.group(1).lower() == "none":
            ctx.find("mail-dmarc-none", root, "p=none")

    # 2. A public Gravatar profile often carries a real name and linked accounts.
    md5, sha256 = gravatar_hashes(address)
    profile = await ctx.http.api(f"https://api.gravatar.com/v3/profiles/{sha256}", timeout=20)
    if profile.status == 200 and isinstance(data := profile.json(), dict):
        ctx.add("account", f"https://gravatar.com/{data.get('hash', md5)}", root, network="Gravatar", name=data.get("display_name") or "", location=data.get("location") or "")
        for link in data.get("verified_accounts", []) or []:
            if isinstance(link, dict) and link.get("url"):
                ctx.add("account", str(link["url"]), root, network=str(link.get("service_label") or link.get("service_type") or "link"))
    elif (await ctx.http.api(f"https://www.gravatar.com/avatar/{md5}?d=404&s=1", timeout=15)).status == 200:
        ctx.add("account", f"https://gravatar.com/avatar/{md5}", root, network="Gravatar", note="avatar only")

    # 3. A published PGP key confirms the address is used and names its owner.
    pgp = await ctx.http.api(f"https://keys.openpgp.org/vks/v1/by-email/{quote(address)}", timeout=20)
    if pgp.status == 200 and "BEGIN PGP PUBLIC KEY" in pgp.text:
        ctx.add("account", f"https://keys.openpgp.org/search?q={quote(address)}", root, network="OpenPGP", note="public key published")

    # 4. Breaches: the owner's own early-warning. HIBP if a key is set, else the free XposedOrNot.
    await breaches(ctx, root, address)
    ctx.note(tr(f"{domain}: {'mail' if mx else 'no mail'}, {len(ctx.result.of('account'))} profiles", f"{domain}: {'ada mail' if mx else 'tanpa mail'}, {len(ctx.result.of('account'))} profil"))


async def breaches(ctx: Context, root: object, address: str) -> None:
    names: list[str] = []
    if key := ctx.key("hibp"):
        r = await ctx.http.api(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(address)}?truncateResponse=true",
            headers={"hibp-api-key": key}, timeout=25,
        )
        if r.status == 200:
            names = [b.get("Name", "") for b in (r.json() or []) if isinstance(b, dict)]
    else:
        r = await ctx.http.api(f"https://api.xposedornot.com/v1/check-email/{quote(address)}", timeout=25)
        if r.status == 200 and isinstance(data := r.json(), dict):
            found = data.get("breaches") or []
            names = found[0] if found and isinstance(found[0], list) else [b for b in found if isinstance(b, str)]
    names = [n for n in names if n][:40]
    if names:
        ctx.find("email-breach", root, ", ".join(names[:12]), count=len(names), names=", ".join(names[:6]))
