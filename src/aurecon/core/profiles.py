# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Scan depth in karats: the purer the gold, the deeper the dig."""

from __future__ import annotations

from dataclasses import dataclass

from aurecon.core.i18n import T
from aurecon.core.models import Contact


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    karat: int
    level: int
    contact: Contact
    title: T
    about: T
    limits: dict[str, int]


# pages    pages the crawler fetches       depth    clicks from the start page
# scripts  JavaScript files analysed       paths    words for content discovery
# dirs     directory levels to descend     names    words for subdomain discovery
# ports    0 = none, N = top N, 65535=all  hosts    hosts that get an HTTP probe
# history  archived URLs to keep           sites    web sites analysed in full
# lookups  names to resolve                patience seconds to wait for one source
PROFILES: dict[str, Profile] = {
    p.name: p
    for p in (
        Profile(
            "passive",
            10,
            0,
            Contact.PASSIVE,
            T("Passive", "Pasif"),
            T("DNS and third-party sources only. Nothing is sent to the target's servers.", "Hanya DNS dan sumber pihak ketiga. Tidak ada yang dikirim ke server target."),
            {"pages": 0, "depth": 0, "scripts": 0, "paths": 0, "dirs": 0, "names": 0, "ports": 0, "hosts": 0, "history": 2000, "sites": 0, "lookups": 3000, "patience": 60},
        ),
        Profile(
            "quick",
            14,
            1,
            Contact.LIGHT,
            T("Quick", "Cepat"),
            T("Ordinary visits: DNS, front pages, a short crawl.", "Kunjungan biasa: DNS, halaman depan, crawl singkat."),
            {"pages": 40, "depth": 2, "scripts": 15, "paths": 0, "dirs": 0, "names": 0, "ports": 0, "hosts": 60, "history": 2000, "sites": 3, "lookups": 1500, "patience": 20},
        ),
        Profile(
            "standard",
            18,
            2,
            Contact.ACTIVE,
            T("Standard", "Standar"),
            T("Adds ports, content and subdomain discovery.", "Menambah port, pencarian konten, dan subdomain."),
            {"pages": 400, "depth": 5, "scripts": 80, "paths": 1500, "dirs": 1, "names": 2100, "ports": 1000, "hosts": 600, "history": 10000, "sites": 8, "lookups": 20000, "patience": 45},
        ),
        Profile(
            "deep",
            24,
            3,
            Contact.ACTIVE,
            T("Deep", "Dalam"),
            T("Down to the roots: all ports, full lists, recursion.", "Sampai ke akar: semua port, daftar penuh, rekursif."),
            {"pages": 5000, "depth": 15, "scripts": 600, "paths": 100000, "dirs": 3, "names": 100000, "ports": 65535, "hosts": 8000, "history": 60000, "sites": 60, "lookups": 150000, "patience": 150},
        ),
    )
}  # fmt: skip


def find(text: str | int) -> Profile | None:
    """By name (`deep`), prefix (`d`) or karat (`24`, `24k`)."""
    key = str(text).strip().lower()
    for p in PROFILES.values():
        if key in (p.name, str(p.karat), f"{p.karat}k") or (key and p.name.startswith(key)):
            return p
    return None
