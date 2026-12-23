# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
from __future__ import annotations

import random

from aurecon import demo
from aurecon.core import meta

from .conftest import scan


def test_photo() -> None:
    m = meta.read(demo._photo())
    assert m.kind == "jpeg" and m.fields["make"] == "Samsung" and m.gps == (-6.175417, 106.827194)
    assert "mlat=-6.175417" in meta.map_link(m.gps)


def test_pdf_with_escapes_and_utf16() -> None:
    m = meta.read(b"%PDF-1.7\n1 0 obj<</Author (Siti \\(HR\\)) /Producer <FEFF00570050005300200031> /CreationDate (D:20240102030405+07'00')>>endobj")
    assert "Siti (HR)" in m.people and any("WPS 1" in s for s in m.software)


def test_word() -> None:
    m = meta.read(demo._docx())
    assert m.kind == "docx" and set(m.people) == {"Contoh Penulis", "KASIR-01"}


def test_damaged_files_never_raise() -> None:
    rng = random.Random(79)
    seeds = [demo._photo(), demo._pdf("A"), demo._docx(), demo._archive(), b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(2000), b"\x89PNG\r\n\x1a\n" + bytes(200), b"RIFF\0\0\0\0WEBPEXIF" + bytes(100), b"\0\0\0\x18ftypheic" + bytes(300)]
    for seed in seeds:
        for _ in range(400):
            data = bytearray(seed)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            meta.read(bytes(data[: rng.randint(1, len(data))]))


def test_file_module(tmp_path: object) -> None:
    path = f"{tmp_path}/app.js"
    with open(path, "w") as f:
        f.write(demo._APP)
    r = scan(path, "file")
    assert r.of("document")[0].data["format"] == "text" and len(r.of("document")[0].data["sha256"]) == 64
    assert {s.data["name"] for s in r.of("secret")} >= {"AWS access key", "Stripe secret key"}
