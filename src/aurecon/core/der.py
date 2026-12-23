# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Just enough DER to read a certificate, without a crypto library.

Certificates come from strangers, so every length is checked and any surprise
raises DerError instead of guessing.
"""

from __future__ import annotations

import hashlib
import ipaddress
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone

UTC = timezone.utc

_NAMES = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU"}
_SIGNATURES = {
    "1.2.840.113549.1.1.4": "MD5-RSA",
    "1.2.840.113549.1.1.5": "SHA1-RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.113549.1.1.11": "SHA256-RSA",
    "1.2.840.113549.1.1.12": "SHA384-RSA",
    "1.2.840.113549.1.1.13": "SHA512-RSA",
    "1.2.840.10045.4.1": "SHA1-ECDSA",
    "1.2.840.10045.4.3.2": "SHA256-ECDSA",
    "1.2.840.10045.4.3.3": "SHA384-ECDSA",
    "1.2.840.10045.4.3.4": "SHA512-ECDSA",
    "1.3.101.112": "Ed25519",
}
_CURVES = {"1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384), "1.3.132.0.35": ("P-521", 521), "1.3.132.0.10": ("secp256k1", 256)}


class DerError(ValueError):
    pass


@dataclass(slots=True)
class Node:
    tag: int
    data: bytes  # content only
    raw: bytes  # with tag and length

    def children(self) -> list[Node]:
        return list(parse(self.data))


def parse(data: bytes) -> Iterator[Node]:
    i = 0
    while i < len(data):
        start = i
        if i + 2 > len(data):
            raise DerError("truncated")
        tag, length = data[i], data[i + 1]
        i += 2
        if length & 0x80:
            n = length & 0x7F
            if not 1 <= n <= 4 or i + n > len(data):
                raise DerError("bad length")
            length = int.from_bytes(data[i : i + n], "big")
            i += n
        if i + length > len(data):
            raise DerError("truncated")
        yield Node(tag, data[i : i + length], data[start : i + length])
        i += length


def one(data: bytes) -> Node:
    node = next(parse(data), None)
    if node is None:
        raise DerError("empty")
    return node


def oid(data: bytes) -> str:
    if not data:
        raise DerError("empty OID")
    values, n = [], 0
    for b in data:
        n = n << 7 | b & 0x7F
        if not b & 0x80:
            values.append(n)
            n = 0
    first = min(values[0] // 40, 2)
    return ".".join(map(str, [first, values[0] - 40 * first, *values[1:]]))


def _string(node: Node) -> str:
    return node.data.decode({0x1E: "utf-16-be", 0x14: "latin-1"}.get(node.tag, "utf-8"), "replace")


def _name(node: Node) -> dict[str, str]:
    out: dict[str, str] = {}
    for rdn in node.children():
        for pair in rdn.children():
            kind, value = pair.children()[:2]
            if label := _NAMES.get(oid(kind.data)):
                out.setdefault(label, _string(value))
    return out


def _time(node: Node) -> datetime:
    text = node.data.decode("ascii").rstrip("Z")
    if node.tag == 0x17:  # UTCTime has a two-digit year
        text = ("19" if int(text[:2]) >= 50 else "20") + text
    return datetime.strptime(text[:14].ljust(14, "0"), "%Y%m%d%H%M%S").replace(tzinfo=UTC)


def key_info(spki: Node) -> tuple[str, int]:
    """(type, bits) of a SubjectPublicKeyInfo."""
    algorithm, bits = spki.children()[:2]
    parts = algorithm.children()
    kind = oid(parts[0].data)
    if kind == "1.2.840.113549.1.1.1":
        modulus = one(one(bits.data[1:]).data)
        return "RSA", int.from_bytes(modulus.data, "big").bit_length()
    if kind == "1.2.840.10045.2.1":
        return _CURVES.get(oid(parts[1].data), ("EC", 0)) if len(parts) > 1 and parts[1].tag == 6 else ("EC", 0)
    return {"1.3.101.112": ("Ed25519", 256), "1.2.840.10040.4.1": ("DSA", 0)}.get(kind, (kind, 0))


@dataclass(slots=True)
class Certificate:
    subject: dict[str, str]
    issuer: dict[str, str]
    serial: str
    not_before: datetime
    not_after: datetime
    signature: str
    key_type: str
    key_bits: int
    names: list[str] = field(default_factory=list)
    sha256: str = ""

    @property
    def self_signed(self) -> bool:
        return self.subject == self.issuer

    @property
    def days_left(self) -> int:
        return (self.not_after - datetime.now(UTC)).days

    @property
    def issuer_name(self) -> str:
        return " ".join(dict.fromkeys(filter(None, (self.issuer.get("O"), self.issuer.get("CN"))))) or "?"

    def covers(self, host: str) -> bool:
        host = host.lower()
        parent = host.partition(".")[2]
        return any(n == host or (n.startswith("*.") and n[2:] == parent) for n in self.names)


def certificate(raw: bytes) -> Certificate:
    try:
        tbs, algorithm = one(raw).children()[:2]
        fields = tbs.children()
        if fields[0].tag == 0xA0:  # explicit version
            fields = fields[1:]
        serial, _, issuer, validity, subject, spki = fields[:6]
        begin, end = validity.children()[:2]
        kind, bits = key_info(spki)
        signature = oid(algorithm.children()[0].data)
        names: list[str] = []
        for extra in fields[6:]:
            if extra.tag != 0xA3:
                continue
            for ext in one(extra.data).children():
                parts = ext.children()
                if oid(parts[0].data) == "2.5.29.17":
                    for alt in one(parts[-1].data).children():
                        if alt.tag == 0x82:
                            names.append(alt.data.decode("ascii", "replace").lower())
                        elif alt.tag == 0x87 and len(alt.data) in (4, 16):
                            names.append(str(ipaddress.ip_address(alt.data)))
        who = _name(subject)
        if not names and "." in who.get("CN", ""):
            names = [who["CN"].lower()]
        return Certificate(
            who, _name(issuer), serial.data.hex(), _time(begin), _time(end), _SIGNATURES.get(signature, signature), kind, bits,
            list(dict.fromkeys(names)), hashlib.sha256(raw).hexdigest(),
        )  # fmt: skip
    except (IndexError, ValueError, UnicodeError) as e:
        raise DerError(str(e)) from e
