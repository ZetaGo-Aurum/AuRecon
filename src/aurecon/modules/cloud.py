# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Cloud storage the site itself links to: is the file list open to everyone?

Only buckets named in the site's own pages and scripts are checked. AuRecon does
not guess bucket names: a guess usually hits somebody else's storage.
"""

from __future__ import annotations

import asyncio
import re

from aurecon.core.i18n import T, tr
from aurecon.core.loose import split
from aurecon.core.models import Asset, Contact
from aurecon.core.registry import module
from aurecon.core.scan import Context

LISTS = {
    "Amazon S3": "https://{name}.s3.amazonaws.com/?list-type=2&max-keys=20",
    "Google Cloud Storage": "https://storage.googleapis.com/{name}?max-keys=20",
    "Firebase Storage": "https://firebasestorage.googleapis.com/v0/b/{name}/o?maxResults=20",
    "DigitalOcean Spaces": "https://{name}.digitaloceanspaces.com/?max-keys=20",
    "Alibaba OSS": "https://{name}.aliyuncs.com/?max-keys=20",
    "Biznet Gio NOS": "https://{name}.nos.wjv-1.neo.id/?max-keys=20",
}
KEY = re.compile(r"<Key>([^<]{1,200})</Key>|\"name\"\s*:\s*\"([^\"]{1,200})\"")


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
    T("Cloud storage"),
    T("Whether the storage buckets this site uses show their file list"),
    kinds=("web",),
    contact=Contact.ACTIVE,
    after=("js", "crawl", "dirs"),
    needs=("js",),
)
async def cloud(ctx: Context) -> None:
    gate = asyncio.Semaphore(8)

    async def one(bucket: Asset) -> str:
        provider, name = str(bucket.data.get("provider")), str(bucket.data.get("name") or "")
        if provider not in LISTS or not re.fullmatch(r"[\w.\-]{3,222}", name):
            return "unknown"
        url = LISTS[provider].format(name=name)
        async with gate:
            if ctx.scope.banned(split(url).netloc):
                return "unknown"
            r = await ctx.http.api(url, timeout=12, retries=1, limit=1 << 20)
            if r.status in (301, 307, 400) and (m := re.search(r"<Endpoint>([a-z0-9.\-]+\.amazonaws\.com)</Endpoint>", r.text)) and not ctx.scope.banned(m[1]):
                r = await ctx.http.api(f"https://{m[1]}/?list-type=2&max-keys=20", timeout=12, retries=1, limit=1 << 20)
        state, files = judge(r.status, r.text)
        ctx.add("bucket", bucket.value, state=state, files=files)
        if state == "open":
            ctx.find("bucket-public", bucket, ", ".join(files[:10]), provider=provider)
        elif state == "missing":  # the site still points at a name that anybody can register
            ctx.find("takeover", bucket, r.url, confidence="tentative", service=provider, cname=name)
        return state

    states = await asyncio.gather(*(one(b) for b in ctx.result.of("bucket")))
    ctx.note(tr("{count} buckets, {open} open", count=len(states), open=states.count('open')))
