# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""MurmurHash3 x86 32-bit, the hash Shodan uses to index favicons."""

from __future__ import annotations

import base64


def murmur3(data: bytes, seed: int = 0) -> int:
    """Signed 32-bit result, as search engines store it."""
    c1, c2, mask = 0xCC9E2D51, 0x1B873593, 0xFFFFFFFF
    h, size = seed, len(data)
    whole = size & ~3
    for i in range(0, whole, 4):
        k = int.from_bytes(data[i : i + 4], "little") * c1 & mask
        k = (k << 15 | k >> 17) & mask
        h ^= k * c2 & mask
        h = (h << 13 | h >> 19) & mask
        h = h * 5 + 0xE6546B64 & mask
    if size & 3:
        k = int.from_bytes(data[whole:], "little") * c1 & mask
        k = (k << 15 | k >> 17) & mask
        h ^= k * c2 & mask
    h ^= size
    h = (h ^ h >> 16) * 0x85EBCA6B & mask
    h = (h ^ h >> 13) * 0xC2B2AE35 & mask
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def favicon(data: bytes) -> int:
    return murmur3(base64.encodebytes(data))
