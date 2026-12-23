# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The domain itself: DNS records, mail protection, registration, zone transfer."""

from __future__ import annotations

import asyncio
import base64
import binascii
import re
from datetime import datetime, timezone
from typing import Any

import dns.exception
import dns.query
import dns.rdatatype
import dns.xfr
import dns.zone

from aurecon.core import der
from aurecon.core.aio import TIMEOUTS
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip, is_private_target, registrable

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "s3", "mail", "dkim", "dkim1", "smtp", "email", "mta", "key1", "key2", "dk", "mx", "mandrill", "mailjet", "zoho", "zmail", "pm", "protonmail", "protonmail2", "protonmail3", "sig1", "fm1", "fm2", "fm3", "cm", "krs", "mxvault", "everlytickey1", "everlytickey2", "hs1", "hs2", "sm", "sib", "brevo1", "brevo2", "turbo-smtp", "sendgrid", "intercom", "kl", "kl2", "ctct1", "ctct2"]

# TXT prefixes and mail hosts that give away the services a company uses.
SERVICES = {
    "google-site-verification=": "Google Search Console",
    "ms=": "Microsoft 365",
    "facebook-domain-verification=": "Meta Business",
    "apple-domain-verification=": "Apple Business",
    "atlassian-domain-verification=": "Atlassian",
    "adobe-idp-site-verification=": "Adobe",
    "docusign=": "DocuSign",
    "zoom_verify_": "Zoom",
    "stripe-verification=": "Stripe",
    "globalsign-": "GlobalSign",
    "onetrust-domain-verification=": "OneTrust",
    "cisco-ci-domain-verification=": "Cisco Webex",
    "webexdomainverification": "Cisco Webex",
    "dropbox-domain-verification=": "Dropbox",
    "hubspot-developer-verification=": "HubSpot",
    "yandex-verification": "Yandex",
    "have-i-been-pwned-verification=": "Have I Been Pwned",
    "openai-domain-verification=": "OpenAI",
    "anthropic-domain-verification": "Anthropic",
    "slack-domain-verification=": "Slack",
    "canva-site-verification=": "Canva",
    "miro-verification=": "Miro",
    "notion-domain-verification=": "Notion",
    "1password-site-verification=": "1Password",
    "jamf-site-verification=": "Jamf",
    "teamviewer-sso-verification=": "TeamViewer",
    "pinterest-site-verification": "Pinterest",
    "tiktok-developers-site-verification=": "TikTok",
    "airtable-verification=": "Airtable",
    "loom-site-verification=": "Loom",
    "neat-pulse-domain-verification": "Neat",
    "sophos-domain-verification=": "Sophos",
    "mongodb-site-verification=": "MongoDB Atlas",
    "postman-domain-verification=": "Postman",
    "twilio-domain-verification=": "Twilio",
    "whimsical=": "Whimsical",
    "ca3-": "CloudPiercer",
    "status-page-domain-verification=": "Atlassian Statuspage",
}
MAIL_PROVIDERS = {
    "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace",
    "outlook.com": "Microsoft 365",
    "zoho.": "Zoho Mail",
    "yandex.": "Yandex Mail",
    "protonmail.ch": "Proton Mail",
    "messagingengine.com": "Fastmail",
    "icloud.com": "iCloud Mail",
    "pphosted.com": "Proofpoint",
    "mimecast": "Mimecast",
    "barracudanetworks.com": "Barracuda",
    "iphmx.com": "Cisco Secure Email",
    "messagelabs.com": "Broadcom Email Security",
    "secureserver.net": "GoDaddy Mail",
    "emailsrvr.com": "Rackspace Email",
    "privateemail.com": "Namecheap Private Email",
    "hostinger.com": "Hostinger Mail",
    "titan.email": "Titan Mail",
    "sendgrid.net": "SendGrid",
    "mailgun.org": "Mailgun",
    "amazonses.com": "Amazon SES",
    "mandrillapp.com": "Mailchimp Transactional",
    "mcsv.net": "Mailchimp",
    "mtasv.net": "Postmark",
    "sendinblue.com": "Brevo",
    "brevo.com": "Brevo",
    "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk",
    "salesforce.com": "Salesforce",
    "hubspotemail.net": "HubSpot",
    "mailjet.com": "Mailjet",
    "sparkpostmail.com": "SparkPost",
    "cloudflare.net": "Cloudflare Email Routing",
    "improvmx.com": "ImprovMX",
    "forwardemail.net": "Forward Email",
}


def provider(host: str) -> str:
    return next((name for part, name in MAIL_PROVIDERS.items() if part in host), "")


async def spf_lookups(ctx: Context, domain: str, seen: set[str] | None = None) -> tuple[int, list[str]]:
    """DNS lookups an SPF record costs (RFC 7208 allows 10) and the hosts it includes."""
    seen = {domain} if seen is None else seen
    record = next((t for t in (await ctx.dns.query(domain, "TXT")).values if t.lower().startswith("v=spf1")), "")
    count, hosts = 0, []
    for term in record.split()[1:]:
        name = term.lstrip("+-~?").lower()
        if re.match(r"(a|mx|ptr)([:/]|$)|exists:", name):
            count += 1
        m = re.match(r"(?:include:|redirect=)(\S+)", name)
        if m and count + len(seen) < 40:
            count += 1
            hosts.append(m.group(1))
            if "%" not in m.group(1) and m.group(1) not in seen:
                seen.add(m.group(1))
                below, more = await spf_lookups(ctx, m.group(1), seen)
                count, hosts = count + below, hosts + more
    return count, hosts


def key_bits(record: str) -> int:
    """RSA size of a DKIM record, 0 when unknown or not RSA."""
    tags = dict(t.strip().split("=", 1) for t in record.split(";") if "=" in t)
    if tags.get("k", "rsa").strip() != "rsa":
        return 0
    try:
        raw = base64.b64decode("".join(tags.get("p", "").split()), validate=True)
        return der.key_info(der.one(raw))[1]
    except (binascii.Error, der.DerError, IndexError, ValueError):
        return 0


@module(
    "dns",
    T("DNS records", "Record DNS"),
    T("Addresses, mail and name servers, SPF, DMARC, DKIM, CAA, DNSSEC", "Alamat, mail dan name server, SPF, DMARC, DKIM, CAA, DNSSEC"),
    contact=Contact.PASSIVE,
)
async def records(ctx: Context) -> None:
    if is_ip(ctx.target):
        return
    await ctx.dns.check()
    if ctx.dns.state not in ("ok", ""):
        how = tr("switched to DNS over HTTPS", "beralih ke DNS lewat HTTPS") if ctx.dns.doh else tr("answers may be wrong", "jawaban bisa keliru")
        reason = {
            "silent": tr("the DNS server does not answer", "server DNS tidak menjawab"),
            "filtered": tr("this network filters DNS", "jaringan ini menyaring DNS"),
            "rewritten": tr("this network rewrites DNS answers", "jaringan ini mengubah jawaban DNS"),
            "intercepted": tr("this network intercepts DNS", "jaringan ini mencegat DNS"),
        }[ctx.dns.state]
        ctx.log("warn", f"{reason}, {how}")
    host, apex = ctx.target, registrable(ctx.target)
    private = is_private_target(host) or "." not in host

    async def ask(kind: str, name: str = host) -> list[str]:
        return (await ctx.dns.query(name, kind)).values

    a, aaaa, ns, mx, txt, soa, caa, ds = await asyncio.gather(
        ask("A"), ask("AAAA"), ask("NS", apex), ask("MX"), ask("TXT"), ask("SOA", apex), ask("CAA", apex), ask("DS", apex)
    )
    for ip in a + aaaa:
        ctx.add("ip", ip, ctx.root, name=host)
    for kind, values in (("SOA", soa), ("TXT", txt), ("CAA", caa), ("DS", ds)):
        for value in values:
            ctx.add("record", f"{kind} {value}", ctx.root, type=kind)
    for value in txt:
        if service := next((n for p, n in SERVICES.items() if value.lower().startswith(p)), ""):
            ctx.add("tech", service, ctx.root, category="service", evidence=f"TXT {value[:60]}")
    if private:
        return

    for value in ns:
        server = ctx.add("nameserver", value, ctx.root)
        answer = await ctx.dns.query(value, "A")
        ips = await ctx.dns.addresses(value)
        server.data["ips"] = ips
        if not ips and answer.rcode == "NXDOMAIN":
            ctx.find("dns-lame", ctx.root, value, server=value)
    if len(ns) == 1:
        ctx.find("dns-single-ns", ctx.root, ns[0])
    if ns and not ds:
        ctx.find("dns-no-dnssec", ctx.root)
    if ns and not caa:
        ctx.find("dns-no-caa", ctx.root)
    if trap := await ctx.dns.wildcard(host):
        ctx.shared["wildcard"] = trap
        ctx.find("dns-wildcard", ctx.root, ips=", ".join(sorted(trap)[:4]))
    await _mail(ctx, host, apex, mx, txt)


async def _mail(ctx: Context, host: str, apex: str, mx: list[str], txt: list[str]) -> None:
    domain = Asset("domain", host).key
    for value in sorted(mx):
        priority, _, name = value.partition(" ")
        name = name.rstrip(".").lower()
        if name:  # "0 ." means: this domain receives no mail
            ctx.add("mailserver", name, domain, priority=int(priority) if priority.isdigit() else 0, provider=provider(name))
            if who := provider(name):
                ctx.add("tech", who, domain, category="mail", evidence=f"MX {name}")

    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    if not spf:
        ctx.find("mail-no-spf", domain, tr("has mail servers", "punya mail server") if mx else tr("no mail servers either", "mail server juga tidak ada"))
    elif len(spf) > 1:
        ctx.find("mail-spf-broken", domain, " | ".join(spf), reason=tr("There are several SPF records.", "Ada beberapa record SPF."))
    else:
        ending = re.search(r"([+?~-]?)all\s*$", spf[0], re.IGNORECASE)
        if ending and ending.group(1) in ("", "+", "?"):
            level = None if ending.group(1) != "?" else Severity.MEDIUM
            ctx.find("mail-spf-open", domain, spf[0], severity=level, all=ending.group(0).strip())
        count, hosts = await spf_lookups(ctx, host)
        if count > 10:
            reason = tr(f"It needs {count} DNS lookups, 10 are allowed.", f"Butuh {count} pencarian DNS, batasnya 10.")
            ctx.find("mail-spf-broken", domain, spf[0], reason=reason)
        for name in dict.fromkeys(filter(None, map(provider, hosts))):
            ctx.add("tech", name, domain, category="mail", evidence="SPF")

    policy = [t for t in (await ctx.dns.query(f"_dmarc.{host}", "TXT")).values if t.lower().startswith("v=dmarc1")]
    inherited = False
    if not policy and host != apex:
        policy = [t for t in (await ctx.dns.query(f"_dmarc.{apex}", "TXT")).values if t.lower().startswith("v=dmarc1")]
        inherited = True
    if policy:
        ctx.add("record", f"DMARC {policy[0]}", domain, type="DMARC")
        tags = dict(t.strip().lower().split("=", 1) for t in policy[0].split(";") if "=" in t)
        effective = tags.get("sp", tags.get("p", "none")) if inherited else tags.get("p", "none")
        if effective.strip() == "none":
            ctx.find("mail-dmarc-none", domain, policy[0])
    else:
        ctx.find("mail-no-dmarc", domain)

    async def dkim(selector: str) -> None:
        for record in (await ctx.dns.query(f"{selector}._domainkey.{host}", "TXT")).values:
            if "p=" in record and not re.search(r"p=\s*(;|$)", record):
                bits = key_bits(record)
                ctx.add("record", f"DKIM {selector}", domain, type="DKIM", bits=bits or None, value=record[:80])
                if 0 < bits < 2048:
                    level = Severity.MEDIUM if bits < 1024 else None
                    ctx.find("mail-dkim-weak", domain, f"{selector}._domainkey.{host}", severity=level, bits=bits, selector=selector)

    # A name server that answers every selector would only produce noise.
    if not (await ctx.dns.query(f"aurecon-none._domainkey.{host}", "TXT")).values:
        await asyncio.gather(*map(dkim, DKIM_SELECTORS))
    for name, kind in ((f"_mta-sts.{host}", "MTA-STS"), (f"_smtp._tls.{host}", "TLS-RPT"), (f"default._bimi.{host}", "BIMI")):
        for value in (await ctx.dns.query(name, "TXT")).values:
            if value.lower().startswith(("v=sts", "v=tlsrpt", "v=bimi")):
                ctx.add("record", f"{kind} {value}", domain, type=kind)


# ---- registration ------------------------------------------------------------


def _date(text: str) -> datetime | None:
    text = text.strip()
    for pattern in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(text[: len(datetime(2000, 1, 1).strftime(pattern))], pattern).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def read_rdap(raw: dict[str, Any]) -> dict[str, Any]:
    """The useful part of an RDAP answer, for domains and for networks."""
    out: dict[str, Any] = {"status": raw.get("status", [])}
    for event in raw.get("events", ()):
        if name := {"registration": "created", "expiration": "expires", "last changed": "updated"}.get(event.get("eventAction")):
            out[name] = str(event.get("eventDate", ""))[:19]

    def walk(entities: list[dict[str, Any]]) -> None:
        for e in entities:
            card = {}
            for item in (e.get("vcardArray") or [None, []])[1]:
                if len(item) > 3 and isinstance(item[3], str) and item[3]:
                    card.setdefault(item[0], item[3])
            for role in e.get("roles", ()):
                if role == "registrar" and card.get("fn"):
                    out.setdefault("registrar", card["fn"])
                elif role in ("registrant", "administrative") and (card.get("org") or card.get("fn")):
                    out.setdefault("owner", card.get("org") or card.get("fn"))
                elif role == "abuse" and card.get("email"):
                    out.setdefault("abuse", card["email"])
            walk(e.get("entities") or [])

    walk(raw.get("entities") or [])
    return {k: v for k, v in out.items() if v}


def read_whois(text: str) -> dict[str, Any]:
    fields = {
        "registrar": r"(?:Sponsoring )?Registrar(?: Name| Organization)?",
        "created": r"(?:Creation Date|Created On|Created|Registered on|Registration Time)",
        "expires": r"(?:Registry Expiry Date|Registrar Registration Expiration Date|Expiration Date|Expiry Date|Expires On|paid-till)",
        "updated": r"(?:Updated Date|Last Updated On|Last updated|Last Modified)",
        "owner": r"(?:Registrant Organi[sz]ation|Registrant Name|Registrant)",
        "abuse": r"Registrar Abuse Contact Email",
    }
    out: dict[str, Any] = {}
    for name, pattern in fields.items():
        if m := re.search(rf"(?im)^\s*{pattern}\s*:\s*(\S.*?)\s*$", text):
            out[name] = m.group(1)
    if status := re.findall(r"(?im)^\s*(?:Domain )?Status\s*:\s*(\S+)", text):
        out["status"] = list(dict.fromkeys(status))[:10]
    return out


async def whois(server: str, question: str) -> str:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(server, 43), 8)
        writer.write(f"{question}\r\n".encode("ascii", "ignore"))
        data = await asyncio.wait_for(reader.read(200_000), 12)
        while chunk := await asyncio.wait_for(reader.read(200_000), 4):
            data += chunk
        writer.close()
        return data.decode("utf-8", "replace")
    except (OSError, *TIMEOUTS, UnicodeError):
        return ""


async def registration(ctx: Context, domain: str) -> dict[str, Any]:
    r = await ctx.http.api(f"https://rdap.org/domain/{domain}", headers={"accept": "application/rdap+json"}, timeout=15, retries=1)
    raw = r.json() if r.status == 200 else None
    if isinstance(raw, dict):
        return read_rdap(raw) | {"source": "RDAP"}
    # Several country registries still speak only the protocol from 1982.
    tld = domain.rsplit(".", 1)[-1]
    refer = re.search(r"(?im)^(?:refer|whois):\s*(\S+)", await whois("whois.iana.org", tld))
    if not refer:
        return {}
    text = await whois(refer.group(1), domain)
    more = re.search(r"(?im)^\s*Registrar WHOIS Server:\s*(?:\w+://)?([\w.-]+)", text)
    out = read_whois(text)
    if more and more.group(1).lower() != refer.group(1).lower():
        out = {**read_whois(await whois(more.group(1), domain)), **out}
    return out | {"source": f"WHOIS {refer.group(1)}"} if out else {}


@module(
    "whois",
    T("Registration", "Data registrasi"),
    T("Registrar, dates and owner from RDAP or WHOIS", "Registrar, tanggal, dan pemilik dari RDAP atau WHOIS"),
    contact=Contact.PASSIVE,
)
async def registered(ctx: Context) -> None:
    domain = registrable(ctx.target)
    if is_ip(domain) or is_private_target(domain) or "." not in domain:
        return
    info = await registration(ctx, domain)
    if not info:
        ctx.log("info", tr(f"no registration data for {domain}", f"tidak ada data registrasi untuk {domain}"))
        return
    ctx.add(*ctx.root.split(":", 1), registration=info)
    if (expires := _date(str(info.get("expires", "")))) and domain == ctx.target:
        days = (expires - datetime.now(timezone.utc)).days
        if days < 30:
            ctx.find("domain-expiring", ctx.root, info["expires"], days=max(days, 0))


# ---- zone transfer -------------------------------------------------------------


def _transfer(domain: str, ip: str) -> list[tuple[str, str, str]]:
    zone = dns.zone.Zone(domain)
    dns.query.inbound_xfr(ip, zone, timeout=6, lifetime=25)
    return [(name.derelativize(zone.origin).to_text(True), dns.rdatatype.to_text(rd.rdtype), rd.to_text()) for name, _, rd in zone.iterate_rdatas()]


@module(
    "axfr",
    T("Zone transfer", "Zone transfer"),
    T("Asks every name server for the whole zone", "Meminta seluruh zona ke setiap name server"),
    contact=Contact.ACTIVE,
    after=("dns",),
)
async def transfer(ctx: Context) -> None:
    domain = registrable(ctx.target)
    for server in ctx.result.of("nameserver"):
        for ip in server.data.get("ips", [])[:1]:
            try:
                rows = await asyncio.to_thread(_transfer, domain, ip)
            except (dns.exception.DNSException, OSError, EOFError, ValueError):
                continue
            ctx.find("dns-axfr", ctx.root, f"{server.value} ({ip})", server=server.value, count=len(rows))
            for name, kind, data in rows:
                name = name.lower()
                if kind in ("A", "AAAA", "CNAME") and name != domain and ctx.scope.host(name) and "*" not in name:
                    ctx.add("subdomain", name, ctx.root)
                elif kind not in ("SOA", "NS", "RRSIG", "NSEC", "NSEC3"):
                    ctx.add("record", f"{name} {kind} {data}", ctx.root, type=kind)
            return
