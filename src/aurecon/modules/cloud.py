# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Cloud storage: buckets the site uses, and buckets that carry its name."""

from __future__ import annotations

import asyncio
import re

from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.core.targets import is_ip, registrable

LISTS = {
    "Amazon S3": "https://{name}.s3.amazonaws.com/?list-type=2&max-keys=20",
    "Google Cloud Storage": "https://storage.googleapis.com/{name}?max-keys=20",
    "Firebase Storage": "https://firebasestorage.googleapis.com/v0/b/{name}/o?maxResults=20",
    "DigitalOcean Spaces": "https://{name}.digitaloceanspaces.com/?max-keys=20",
    "Alibaba OSS": "https://{name}.aliyuncs.com/?max-keys=20",
    "Biznet Gio NOS": "https://{name}.nos.wjv-1.neo.id/?max-keys=20",
}
KEY = re.compile(r"<Key>([^<]{1,200})</Key>|\"name\"\s*:\s*\"([^\"]{1,200})\"")
SUFFIXES = ("", "-assets", "-static", "-media", "-uploads", "-backup", "-backups", "-files", "-images", "-public", "-prod", "-dev", "-staging", "-data", "-cdn", "-web", "-app", "-www", "assets", "backup", "media")


def judge(status: int, text: str) -> tuple[str, list[str]]:
    """(state, some file names): open, private, missing or unknown."""
    if status == 200 and re.search(r"<ListBucketResult|<EnumerationResults|\"items\"\s*:|\"prefixes\"\s*:", text):
        return "open", [a or b for a, b in KEY.findall(text)][:20]
    if status in (401, 403) or "AccessDenied" in text or "AllAccessDisabled" in text:
        return "private", []
    if status == 404 or "NoSuchBucket" in text:
        return "missing", []
    return "unknown", []


@module(
    "cloud",
    T("Cloud storage", "Penyimpanan cloud"),
    T("Whether buckets named in the site, or after it, can be listed", "Apakah bucket yang disebut situs, atau bernama sama, bisa dilihat isinya"),
    kinds=("web",),
    after=("js", "crawl", "dirs"),
    needs=("js",),
)
async def cloud(ctx: Context) -> None:
    wanted: dict[tuple[str, str], bool] = {}
    for b in ctx.result.of("bucket"):
        wanted[(str(b.data.get("provider")), str(b.data.get("name")))] = True
    if ctx.profile.contact == Contact.ACTIVE and not is_ip(ctx.target) and "." in ctx.target:
        domain = registrable(ctx.target)
        name = domain.split(".")[0]
        for word in (domain, domain.replace(".", "-"), *(name + s for s in SUFFIXES)):
            if len(word) >= 4:
                wanted.setdefault(("Amazon S3", word), False)
                wanted.setdefault(("Google Cloud Storage", word), False)
    gate = asyncio.Semaphore(12)
    opened = 0

    async def one(provider: str, name: str, named: bool) -> None:
        nonlocal opened
        if provider not in LISTS:
            return
        async with gate:
            r = await ctx.http.api(LISTS[provider].format(name=name), timeout=12, retries=1, limit=1 << 20)
            if r.status in (301, 307, 400) and (m := re.search(r"<Endpoint>([a-z0-9.\-]+amazonaws\.com)</Endpoint>", r.text)):
                r = await ctx.http.api(f"https://{m.group(1)}/?list-type=2&max-keys=20", timeout=12, retries=1, limit=1 << 20)
        state, files = judge(r.status, r.text)
        if state in ("missing", "unknown") and not named:
            return
        asset = ctx.add("bucket", f"{provider}: {name}", ctx.root, provider=provider, name=name, state=state, files=files, guessed=None if named else True)
        if state == "open":
            opened += 1
            ctx.find("bucket-public", asset, ", ".join(files[:10]), confidence="firm" if named else "tentative", provider=provider)
        elif state == "missing" and named:
            # A name the site still points to and anybody can register.
            ctx.find("takeover", asset, r.url, confidence="tentative", service=provider, cname=name)

    await asyncio.gather(*(one(p, n, named) for (p, n), named in wanted.items()))
    # Firebase databases answer with their top-level names when the rules allow it.
    for secret in ctx.result.of("secret"):
        if secret.data.get("type") == "firebase-db" and (m := re.search(r"https://[\w.\-]+", str(secret.data.get("value")))) and "\N{BULLET}" not in m.group(0):
            r = await ctx.http.api(f"{m.group(0)}/.json?shallow=true", timeout=12, retries=0, limit=1 << 20)
            if r.status == 200 and r.text.strip() not in ("null", ""):
                ctx.find("bucket-public", secret, r.text[:200], provider="Firebase Realtime Database")
    ctx.note(tr(f"{len(ctx.result.of('bucket'))} buckets, {opened} open", f"{len(ctx.result.of('bucket'))} bucket, {opened} terbuka"))
