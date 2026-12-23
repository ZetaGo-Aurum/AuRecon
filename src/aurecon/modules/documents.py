# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""What documents and pictures reveal, on a web site or on your own disk."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
from pathlib import Path

from aurecon.core import meta
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact
from aurecon.core.registry import module
from aurecon.core.scan import Context, scratch
from aurecon.core.text import clean, entropy, human_bytes, mask
from aurecon.modules.content import what_is
from aurecon.modules.crawl import EMAIL, NOT_EMAIL
from aurecon.modules.scripts import STANDARD, judge, rules


def note(ctx: Context, asset: Asset, m: meta.Metadata) -> None:
    """Records the metadata of one file and what follows from it."""
    ctx.add(asset.kind, asset.value, format=m.kind, meta=m.fields, people=m.people, software=m.software)
    if m.people:
        ctx.find("meta-person", asset, "; ".join(f"{k}: {v}" for k, v in m.fields.items() if v in m.people), names=", ".join(m.people[:5]))
    if m.gps:
        place = f"{m.gps[0]}, {m.gps[1]}"
        asset.data["gps"] = list(m.gps)
        ctx.find("meta-location", asset, meta.map_link(m.gps), place=place)


@module(
    "documents",
    T("Document metadata", "Metadata dokumen"),
    T("Authors, software and places hidden in PDFs, office files and photos", "Penulis, perangkat lunak, dan lokasi yang tersembunyi di PDF, berkas office, dan foto"),
    kinds=("web", "ip"),
    after=("crawl", "dirs"),
    needs=("crawl",),
)
async def documents(ctx: Context) -> None:
    most = {0: 0, 1: 10, 2: 60, 3: 1000}[ctx.profile.level]
    files = [(d.value, True) for d in ctx.result.of("document")][:most]
    files += [(url, False) for url in list(ctx.shared.get("images", ()))[:most]]
    gate = asyncio.Semaphore(6)
    done = with_people = 0

    async def one(url: str, is_document: bool) -> None:
        nonlocal done, with_people
        async with gate:
            # The interesting part of a photo is at its start.
            r = await ctx.http.get(url, limit=16 << 20 if is_document else 256 << 10, timeout=40)
            if r.status == 200 and r.body:
                m = await asyncio.to_thread(meta.read, r.body)
                if is_document:
                    note(ctx, ctx.add("document", url, status=200, length=r.length), m)
                elif m.gps or m.people:
                    note(ctx, ctx.add("document", url, ctx.root, source="image", length=r.length), m)
                with_people += bool(m.people)
        done += 1
        ctx.progress(done, len(files), url.rsplit("/", 1)[-1])

    await asyncio.gather(*(one(*f) for f in files))
    ctx.note(tr(f"{done} files, {with_people} name a person", f"{done} berkas, {with_people} menyebut orang"))


@module(
    "file",
    T("File analysis", "Analisis berkas"),
    T("Type, fingerprints, metadata, and addresses or keys inside", "Jenis, sidik jari, metadata, serta alamat atau kunci di dalamnya"),
    kinds=("file",),
    contact=Contact.PASSIVE,
)
async def file(ctx: Context) -> None:
    path = Path(ctx.target)
    size = (await asyncio.to_thread(path.stat)).st_size
    if size > 512 << 20:
        raise ValueError(tr("file larger than 512 MB", "berkas lebih besar dari 512 MB"))
    data = await asyncio.to_thread(path.read_bytes)
    m = await asyncio.to_thread(meta.read, data)
    root = ctx.add(
        "document", ctx.target, size=human_bytes(size), format=m.kind or what_is(data) or ("text" if data and b"\0" not in data[:4096] else "data"), md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(), sha256=hashlib.sha256(data).hexdigest(), entropy=round(entropy(data[: 1 << 20].decode("latin-1")), 2),
    )  # fmt: skip
    note(ctx, root, m)

    # Text inside: the file itself, or everything in an app package.
    folder = Path(scratch())
    table = rules()
    wanted = [r | {"id": f"s:{r['id']}"} for r in table["secrets"]] + [r | {"id": f"p:{r['id']}"} for r in table["paths"] if r["id"] in ("url", "socket", "email")]
    wanted.append({"id": "p:url", "re": r"(https?://[A-Za-z0-9.\-]{3,200}\.[A-Za-z]{2,24}(?::\d+)?[A-Za-z0-9_\-./?=&%~+]{0,200})", "group": 1})
    await asyncio.to_thread((folder / "rules.json").write_text, json.dumps([{k: r[k] for k in ("id", "re", "group")} for r in wanted]), "utf-8")
    try:
        parts = [("", data)] if m.kind not in ("apk", "ipa", "jar", "zip") else await asyncio.to_thread(lambda: list(meta.members(data)))
        names = {}
        for i, (name, body) in enumerate(parts):
            target = folder / f"{i}.bin"
            # Binary files: only the readable parts.
            target.write_bytes(body if b"\0" not in body[:4096] else b"\n".join(re.findall(rb"[\x20-\x7e]{6,}", body)))
            names[str(target)] = name or path.name
        secrets = {f"s:{r['id']}": r for r in table["secrets"]}
        async for e in ctx.engine.run("extract", {"rules": str(folder / "rules.json")}, list(names)):
            if e["t"] != "match":
                continue
            where, value = names[e["file"]], e["m"]
            if e["id"].startswith("s:"):
                if verdict := judge(secrets[e["id"]], value):
                    name, public, severity, confidence = verdict
                    shown = mask(value) if ctx.cfg.get("scan.mask_secrets") else value
                    asset = ctx.add("secret", f"{name}: {shown}", root, name=name, value=shown, file=where, public=public or None)
                    ctx.find("public-key" if public else "secret", asset, where, severity=severity, confidence=confidence, name=name)
            elif e["id"] == "p:email":
                if EMAIL.fullmatch(value) and not NOT_EMAIL.search(value):
                    ctx.add("email", value.lower(), root, page=where)
            elif not STANDARD.search(value) and not re.search(r"schemas\.|ns\.adobe\.com|purl\.org|www\.w3\.org", value):
                ctx.add("url", value.rstrip(".,;)"), root, found_on=clean(where, 120))
        ctx.note(tr(f"{len(names)} parts read", f"{len(names)} bagian dibaca"))
    finally:
        shutil.rmtree(folder, ignore_errors=True)
