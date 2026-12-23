# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Subdomains: collect names, guess more, find out which ones live."""

from __future__ import annotations

import asyncio
import ipaddress
import itertools
import re
from collections.abc import Awaitable, Callable, Iterable
from urllib.parse import quote, urlsplit

from aurecon.core.aio import TIMEOUTS, Crew
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact, Severity
from aurecon.core.paths import cache_dir, package_data
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip, is_private_target, registrable

Source = Callable[[Context, str], Awaitable[Iterable[str]]]
FREE: dict[str, Source] = {}
KEYED: dict[str, Source] = {}


class SourceError(RuntimeError):
    pass


def source(name: str, key: bool = False) -> Callable[[Source], Source]:
    def register(work: Source) -> Source:
        (KEYED if key else FREE)[name] = work
        return work

    return register


async def _json(ctx: Context, url: str, **kw: object) -> object:
    r = await ctx.http.api(url, **kw)  # type: ignore[arg-type]
    if r.error or r.status != 200:
        raise SourceError(r.error or f"HTTP {r.status}")
    data = r.json()
    if data is None:
        raise SourceError(tr("unreadable answer", "jawaban tidak terbaca"))
    return data


# ---- sources without an account ------------------------------------------------


@source("certspotter")
async def certspotter(ctx: Context, domain: str) -> Iterable[str]:
    names: set[str] = set()
    after = ""
    for _ in range(8):
        url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names{after}"
        rows = await _json(ctx, url, retries=1)
        if not isinstance(rows, list) or not rows:
            break
        names.update(n for row in rows for n in row.get("dns_names", ()))
        after = f"&after={rows[-1]['id']}"
        if len(rows) < 100:
            break
    return names


@source("crt.sh")
async def crtsh(ctx: Context, domain: str) -> Iterable[str]:
    rows = await _json(ctx, f"https://crt.sh/?q=%25.{domain}&output=json", timeout=45)
    return {n for row in rows for n in f"{row.get('name_value', '')}\n{row.get('common_name', '')}".split("\n")} if isinstance(rows, list) else ()


@source("hackertarget")
async def hackertarget(ctx: Context, domain: str) -> Iterable[str]:
    r = await ctx.http.api(f"https://api.hackertarget.com/hostsearch/?q={domain}", retries=1)
    if r.error or r.status != 200 or "API count exceeded" in r.text:
        raise SourceError(r.error or tr("daily limit reached", "batas harian tercapai"))
    return [line.split(",")[0] for line in r.text.splitlines() if "," in line]


@source("rapiddns")
async def rapiddns(ctx: Context, domain: str) -> Iterable[str]:
    r = await ctx.http.api(f"https://rapiddns.io/subdomain/{domain}?full=1", retries=1)
    if r.error or r.status != 200:
        raise SourceError(r.error or f"HTTP {r.status}")
    return re.findall(rf"<td>\s*([\w.-]+\.{re.escape(domain)})\s*</td>", r.text)


@source("anubis")
async def anubis(ctx: Context, domain: str) -> Iterable[str]:
    data = await _json(ctx, f"https://anubisdb.com/anubis/subdomains/{domain}", retries=1)
    return [str(x) for x in data] if isinstance(data, list) else ()


@source("subdomain.center")
async def subdomain_center(ctx: Context, domain: str) -> Iterable[str]:
    data = await _json(ctx, f"https://api.subdomain.center/?domain={domain}", retries=1, timeout=40)
    return [str(x) for x in data] if isinstance(data, list) else ()


@source("urlscan")
async def urlscan(ctx: Context, domain: str) -> Iterable[str]:
    headers = {"api-key": ctx.key("urlscan")} if ctx.key("urlscan") else {}
    data = await _json(ctx, f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=1000", headers=headers, retries=1)
    rows = data.get("results", ()) if isinstance(data, dict) else ()
    return {part.get("domain", "") for row in rows for part in (row.get("page", {}), row.get("task", {}))}


# ---- sources that need the user's own key ---------------------------------------


@source("securitytrails", key=True)
async def securitytrails(ctx: Context, domain: str) -> Iterable[str]:
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains?children_only=false"
    data = await _json(ctx, url, headers={"APIKEY": ctx.key("securitytrails")})
    return [f"{s}.{domain}" for s in data.get("subdomains", ())] if isinstance(data, dict) else ()


@source("virustotal", key=True)
async def virustotal(ctx: Context, domain: str) -> Iterable[str]:
    names: list[str] = []
    url = f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40"
    for _ in range(4):  # the free plan allows four requests a minute
        data = await _json(ctx, url, headers={"x-apikey": ctx.key("virustotal")})
        if not isinstance(data, dict):
            break
        names += [str(x.get("id", "")) for x in data.get("data", ())]
        url = data.get("links", {}).get("next", "")
        if not url:
            break
    return names


@source("otx", key=True)
async def otx(ctx: Context, domain: str) -> Iterable[str]:
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    data = await _json(ctx, url, headers={"X-OTX-API-KEY": ctx.key("otx")})
    return [str(x.get("hostname", "")) for x in data.get("passive_dns", ())] if isinstance(data, dict) else ()


@source("chaos", key=True)
async def chaos(ctx: Context, domain: str) -> Iterable[str]:
    data = await _json(ctx, f"https://dns.projectdiscovery.io/dns/{domain}/subdomains", headers={"Authorization": ctx.key("chaos")})
    return [f"{s}.{domain}" for s in data.get("subdomains", ())] if isinstance(data, dict) else ()


@source("shodan", key=True)
async def shodan(ctx: Context, domain: str) -> Iterable[str]:
    data = await _json(ctx, f"https://api.shodan.io/dns/domain/{domain}?key={quote(ctx.key('shodan'))}")
    return [f"{s}.{domain}" for s in data.get("subdomains", ())] if isinstance(data, dict) else ()


@source("merklemap", key=True)
async def merklemap(ctx: Context, domain: str) -> Iterable[str]:
    data = await _json(ctx, f"https://api.merklemap.com/v1/search?query=*.{domain}&page=0", headers={"Authorization": f"Bearer {ctx.key('merklemap')}"})
    return [str(x.get("hostname") or x.get("domain") or "") for x in data.get("results", ())] if isinstance(data, dict) else ()


@source("github", key=True)
async def github(ctx: Context, domain: str) -> Iterable[str]:
    """Names that public source code mentions."""
    headers = {"Authorization": f"Bearer {ctx.key('github')}", "Accept": "application/vnd.github.text-match+json"}
    data = await _json(ctx, f"https://api.github.com/search/code?q=%22{domain}%22&per_page=100", headers=headers)
    rows = data.get("items", ()) if isinstance(data, dict) else ()
    text = "\n".join(str(match.get("fragment", "")) for row in rows for match in row.get("text_matches", ()))
    return set(re.findall(rf"[\w.-]+\.{re.escape(domain)}", text, re.IGNORECASE))


# ---- modules ---------------------------------------------------------------------


def tidy(name: str) -> str:
    """`*.Dev.Example.com.` -> `dev.example.com`; empty when it is not a host name."""
    name = str(name).strip().lower().rstrip(".").removeprefix("*.")
    return name if re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}", name) else ""


def add_names(ctx: Context, names: Iterable[str], origin: str) -> int:
    fresh = 0
    for raw in names:
        name = tidy(raw)
        if name and name != ctx.target and ctx.scope.host(name):
            before = ctx.result.get("subdomain", name)
            ctx.add("subdomain", name, ctx.root, source=origin)
            fresh += before is None
    return fresh


@module(
    "subs",
    T("Subdomains (sources)", "Subdomain (sumber)"),
    T("Certificate logs and public DNS databases", "Log sertifikat dan basis data DNS publik"),
    contact=Contact.PASSIVE,
)
async def passive(ctx: Context) -> None:
    if is_ip(ctx.target) or is_private_target(ctx.target) or "." not in ctx.target:
        return
    chosen = dict(FREE) | {n: s for n, s in KEYED.items() if ctx.key(n)}
    done = 0

    async def ask(name: str, work: Source) -> None:
        nonlocal done
        try:
            found = list(await asyncio.wait_for(work(ctx, ctx.target), ctx.limit("patience")))
            fresh = add_names(ctx, found, name)
            ctx.log("info", tr(f"{name}: {len(found)} names, {fresh} new", f"{name}: {len(found)} nama, {fresh} baru"))
        except (SourceError, *TIMEOUTS, KeyError, TypeError, AttributeError, ValueError) as e:
            ctx.log("warn", f"{name}: {str(e) or tr('no answer in time', 'tidak menjawab tepat waktu')}")
        done += 1
        ctx.progress(done, len(chosen), name)

    await asyncio.gather(*(ask(n, s) for n, s in chosen.items()))
    ctx.note(tr(f"{len(ctx.result.of('subdomain'))} names", f"{len(ctx.result.of('subdomain'))} nama"))


def words(ctx: Context, limit: int) -> list[str]:
    """The user's list, a downloaded big one for deep scans, or the built-in one."""
    if own := ctx.options.get("names_file"):
        with open(str(own), encoding="utf-8", errors="replace") as f:
            return [w.strip().lower() for w in f if w.strip() and not w.startswith("#")]
    lines = [w for w in (package_data() / "names.txt").read_text("utf-8").splitlines() if w and not w.startswith("#")]
    big = cache_dir() / "names-big.txt"
    if limit > len(lines) and big.exists():
        lines += big.read_text("utf-8", "replace").split()
    return list(dict.fromkeys(lines))[:limit]


AFFIXES = ("dev", "staging", "stage", "test", "uat", "qa", "prod", "api", "admin", "internal", "old", "new", "v2", "beta", "demo", "id")


def variations(names: Iterable[str], domain: str, limit: int) -> Iterable[str]:
    """api -> api-dev, dev-api, api2; app1 -> app2, app3."""
    labels = [n.removesuffix(f".{domain}") for n in names]

    def make() -> Iterable[str]:
        for label in labels:
            first, _, rest = label.partition(".")
            tail = f".{rest}" if rest else ""
            if m := re.fullmatch(r"(.*?)(\d{1,3})", first):
                number, width = int(m.group(2)), len(m.group(2))
                for n in range(max(0, number - 2), number + 4):
                    yield f"{m.group(1)}{n:0{width}d}{tail}"
            for affix in AFFIXES:
                yield f"{first}-{affix}{tail}"
                yield f"{affix}-{first}{tail}"
                yield f"{affix}.{first}{tail}"

    return itertools.islice(dict.fromkeys(f"{x}.{domain}" for x in make()), limit)


@module(
    "brute",
    T("Subdomains (guessing)", "Subdomain (tebakan)"),
    T("Word list and variations of known names, wildcard aware", "Daftar kata dan variasi nama yang sudah ada, sadar wildcard"),
    contact=Contact.ACTIVE,
    after=("dns", "subs", "axfr"),
)
async def guess(ctx: Context) -> None:
    domain = ctx.target
    if is_ip(domain) or "." not in domain:
        return
    limit = ctx.limit("names")
    first = [f"{w}.{domain}" for w in words(ctx, limit)]
    found = 0
    for stage, names in (("words", first), ("variations", None)):
        if names is None:
            known = [a.value for a in ctx.result.of("subdomain") if not a.data.get("dead")][:400]
            names = list(variations(known, domain, limit * 2)) if known else []
        ctx.progress(0, len(names), tr(f"{len(names)} names", f"{len(names)} nama"))
        async for answer in ctx.dns.bulk(names, ctx.engine, qps=int(ctx.options.get("dns_qps", 500))):
            found += 1
            ctx.add("subdomain", answer.name, ctx.root, source=stage)
            ctx.progress(found)
    ctx.note(tr(f"{found} names exist", f"{found} nama ada"))


# Hosting services by CNAME: (service, part of the CNAME, text of an unclaimed page).
HOSTS: tuple[tuple[str, tuple[str, ...], str], ...] = (
    ("GitHub Pages", (".github.io",), "There isn't a GitHub Pages site here"),
    ("Amazon S3", (".s3.amazonaws.com", ".s3-website", ".s3."), "NoSuchBucket"),
    ("Heroku", (".herokuapp.com", ".herokudns.com", ".herokussl.com"), "herokucdn.com/error-pages/no-such-app"),
    ("Bitbucket", (".bitbucket.io",), "Repository not found"),
    ("Ghost", (".ghost.io",), "Site unavailable"),
    ("Pantheon", (".pantheonsite.io",), "404 error unknown site"),
    ("Tumblr", ("domains.tumblr.com",), "Whatever you were looking for doesn't currently exist at this address"),
    ("Surge", (".surge.sh",), "project not found"),
    ("Shopify", (".myshopify.com",), "Sorry, this shop is currently unavailable"),
    ("Webflow", ("proxy.webflow.com", "proxy-ssl.webflow.com"), "The page you are looking for doesn't exist or has been moved"),
    ("Wix", (".wixdns.net",), "Error ConnectYourDomain occurred"),
    ("Strikingly", (".s.strikinglydns.com",), "PAGE NOT FOUND."),
    ("Kinsta", (".kinsta.cloud", ".kinsta.com"), "No Site For Domain"),
    ("ReadMe", (".readme.io",), "Project doesnt exist... yet!"),
    ("Read the Docs", (".readthedocs.io",), "unknown to Read the Docs"),
    ("Help Scout", (".helpscoutdocs.com",), "No settings were found for this company"),
    ("Uberflip", (".uberflip.com",), "The URL you've accessed does not provide a hub"),
    ("Canny", ("cname.canny.io",), "There is no such company. Did you enter the right URL?"),
    ("ngrok", (".ngrok.io", ".ngrok-free.app"), "ERR_NGROK_3200"),
    ("Vercel", (".vercel-dns.com", ".vercel.app", ".now.sh"), "DEPLOYMENT_NOT_FOUND"),
    ("Netlify", (".netlify.app", ".netlify.com"), "Not Found - Request ID"),
    ("LaunchRock", (".launchrock.com",), "It looks like you may have taken a wrong turn somewhere"),
    ("Campaign Monitor", (".createsend.com",), "Trying to access your account?"),
    ("Azure", (".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net", ".blob.core.windows.net", ".azureedge.net", ".azure-api.net", ".azurefd.net", ".azurestaticapps.net", ".azurehdinsight.net", ".azurecontainer.io", ".database.windows.net", ".redis.cache.windows.net", ".search.windows.net", ".servicebus.windows.net"), ""),
    ("Elastic Beanstalk", (".elasticbeanstalk.com",), ""),
    ("Cloudflare Pages", (".pages.dev",), ""),
    ("Fly.io", (".fly.dev",), ""),
    ("Render", (".onrender.com",), ""),
    ("Firebase", (".web.app", ".firebaseapp.com"), ""),
    ("CloudFront", (".cloudfront.net",), ""),
    ("Fastly", (".fastly.net", ".fastlylb.net"), ""),
    ("Akamai", (".akamaiedge.net", ".edgekey.net", ".edgesuite.net", ".akamai.net"), ""),
    ("Cloudflare", (".cdn.cloudflare.net",), ""),
    ("Google Cloud", (".ghs.googlehosted.com", "ghs.google.com", ".c.storage.googleapis.com"), ""),
    ("AWS Load Balancer", (".elb.amazonaws.com",), ""),
    ("Zendesk", (".zendesk.com",), ""),
    ("Freshworks", (".freshdesk.com", ".freshservice.com"), ""),
    ("Atlassian Statuspage", (".statuspage.io",), ""),
    ("HubSpot", (".hubspot.net", ".hs-sites.com", ".sites.hubspot.net"), ""),
    ("Alibaba Cloud", (".alikunlun.com", ".aliyuncs.com", ".kunlunsl.com"), ""),
    ("Tencent Cloud", (".cdn.dnsv1.com", ".tencent-cloud.net"), ""),
    ("Imperva", (".incapdns.net",), ""),
    ("Sucuri", (".sucuri.net",), ""),
    ("BunnyCDN", (".b-cdn.net",), ""),
    ("Blogger", ("ghs.google.com",), ""),
)  # fmt: skip
# Names at these services can be claimed by anyone once they are free.
CLAIMABLE = {"Azure", "Elastic Beanstalk", "Heroku", "Amazon S3", "Fly.io"}


def service_of(cname: str) -> tuple[str, str]:
    dotted = f".{cname}"
    return next(((name, text) for name, parts, text in HOSTS if any(p in dotted for p in parts)), ("", ""))


@module(
    "resolve",
    T("Live check", "Cek yang hidup"),
    T("Resolves every name, finds dangling records", "Mencari alamat setiap nama, menemukan record menggantung"),
    contact=Contact.PASSIVE,
    needs=("dns", "subs"),
)
async def resolve(ctx: Context) -> None:
    done = alive = 0
    gate = asyncio.Semaphore(100)

    async def gated(asset: Asset) -> None:
        nonlocal done, alive
        async with gate:
            alive += await locate(ctx, asset)
        done += 1
        if done % 20 == 0:
            ctx.progress(done, len(ctx.result.of("subdomain")))

    left = ctx.limit("lookups")
    async with Crew() as crew:
        async for asset in ctx.each("subdomain", "subs", "brute", "axfr", "history"):
            if left == 0:
                ctx.log("warn", tr(f"only the first {ctx.limit('lookups')} names are checked at this depth", f"hanya {ctx.limit('lookups')} nama pertama yang dicek pada kedalaman ini"))
            left -= 1
            if left >= 0:
                crew.start(gated(asset))
    total = len(ctx.result.of("subdomain"))
    ctx.progress(total, total, tr(f"{alive} of {total} alive", f"{alive} dari {total} hidup"))


async def locate(ctx: Context, asset: Asset) -> bool:
    """Finds the addresses of one name. True when it lives."""
    name = asset.value
    answer = await ctx.dns.query(name, "A")
    ips, cnames = answer.values, answer.of("CNAME")
    if not ips and answer.rcode == "NOERROR":
        ips = (await ctx.dns.query(name, "AAAA")).values
    if cnames:
        asset.data["cname"] = cnames[-1]
        if service := service_of(cnames[-1])[0]:
            asset.data["hosting"] = service
    if not answer.rcode:
        return False  # nobody answered, which says nothing about the name
    if not ips:
        asset.data["dead"] = True
        if cnames and answer.rcode == "NXDOMAIN":
            await _dangling(ctx, asset.key, cnames[-1])
        return False
    ctx.add("subdomain", name, ips=ips)
    ctx.publish("live", asset)
    for ip in ips:
        if ipaddress.ip_address(ip).is_private:
            ctx.find("dns-private-ip", asset, f"{name} -> {ip}", ip=ip)
        ctx.link(asset, "resolves", ctx.add("ip", ip, ctx.root, name=name))
    return True


async def late(ctx: Context, names: Iterable[str], origin: str) -> None:
    """Names that turn up after the live check, in certificates, pages or scripts."""
    known = {a.value for a in ctx.result.of("subdomain")}
    add_names(ctx, names, origin)
    fresh = [a for a in ctx.result.of("subdomain") if a.value not in known]
    await asyncio.gather(*(locate(ctx, a) for a in fresh[:200]))


async def _dangling(ctx: Context, asset: str, cname: str) -> None:
    owner = registrable(cname)
    service = service_of(cname)[0]

    async def missing(name: str) -> bool:
        return (await ctx.dns.query(name, "NS")).rcode == "NXDOMAIN"

    if service in CLAIMABLE:
        ctx.find("takeover", asset, f"CNAME {cname} (NXDOMAIN)", service=service, cname=cname)
    elif not service and await missing(owner) and not await missing(owner.partition(".")[2]):
        why = tr("a domain nobody owns", "domain yang tidak ada pemiliknya")
        ctx.find("takeover", asset, f"CNAME {cname}, {owner} NXDOMAIN", service=why, cname=owner)
    else:
        own = owner == registrable(ctx.target)
        ctx.find("dangling-cname", asset, f"CNAME {cname}", severity=Severity.INFO if own else None, cname=cname)


@module(
    "takeover",
    T("Subdomain takeover", "Pengambilalihan subdomain"),
    T("Recognises unclaimed pages of hosting services", "Mengenali halaman hosting yang tidak ada pemiliknya"),
    after=("resolve", "probe"),
    needs=("subs", "resolve", "probe"),
)
async def takeover(ctx: Context) -> None:
    pages = {urlsplit(s.value).hostname: s for s in ctx.result.of("site")}
    for asset in ctx.result.of("subdomain"):
        service, text = service_of(str(asset.data.get("cname", "")))
        if not text or asset.value not in pages:
            continue
        r = await ctx.http.get(pages[asset.value].value)
        if text in r.text and r.status in (404, 410, 200, 400, 402):
            level = Severity.MEDIUM if service in ("Vercel", "Netlify", "Read the Docs", "Shopify") else None
            ctx.find("takeover", asset, f"CNAME {asset.data['cname']}: \"{text}\"", severity=level, service=service, cname=asset.data["cname"])
