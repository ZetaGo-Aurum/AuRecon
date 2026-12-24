# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Metadata of pictures and office files: who, when, where, with what.

Everything is parsed here, with bounds on every length, because the files come
from strangers. Broken files give fewer fields, never an exception.
"""

from __future__ import annotations

import html
import io
import re
import struct
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from aurecon.core.text import clean


@dataclass(slots=True)
class Metadata:
    kind: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    people: list[str] = field(default_factory=list)
    software: list[str] = field(default_factory=list)
    gps: tuple[float, float] | None = None

    def put(self, name: str, value: object, group: str = "") -> None:
        text = clean(value, 300).strip(" \x00\N{MIDDLE DOT}")
        if not text or text.lower() in ("none", "null", "unknown", "0"):
            return
        self.fields.setdefault(name, text)
        if group == "person" and text not in self.people and not re.fullmatch(r"[\W\d_]+", text):
            self.people.append(text)
        elif group == "software" and text not in self.software:
            self.software.append(text)


# ---- EXIF ------------------------------------------------------------------------

_TAGS = {
    0x010E: ("description", ""), 0x010F: ("make", ""), 0x0110: ("model", ""), 0x0131: ("software", "software"), 0x0132: ("modified", ""),
    0x013B: ("artist", "person"), 0x013C: ("computer", "person"), 0x8298: ("copyright", ""), 0x9003: ("taken", ""), 0x9C9D: ("author", "person"),
    0xA430: ("owner", "person"), 0xA431: ("serial", ""), 0xA434: ("lens", ""), 0x9C9B: ("title", ""), 0x9C9C: ("comment", ""),
}  # fmt: skip
_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 9: 4, 10: 8}


class _Tiff:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.e = "<" if data[:2] == b"II" else ">"
        if data[:4] not in (b"II*\0", b"MM\0*"):
            raise ValueError("not TIFF")

    def _int(self, fmt: str, at: int) -> int:
        size = struct.calcsize(fmt)
        if at < 0 or at + size > len(self.data):
            raise ValueError("offset")
        return int(struct.unpack_from(self.e + fmt, self.data, at)[0])

    def folder(self, at: int) -> dict[int, tuple[int, int, int]]:
        """tag -> (type, count, offset of the value)."""
        out = {}
        for i in range(min(self._int("H", at), 500)):
            entry = at + 2 + i * 12
            tag, kind, count = self._int("H", entry), self._int("H", entry + 2), self._int("I", entry + 4)
            size = _SIZES.get(kind, 0) * count
            if 0 < size <= 1 << 16:
                out[tag] = (kind, count, entry + 8 if size <= 4 else self._int("I", entry + 8))
        return out

    def text(self, item: tuple[int, int, int], tag: int) -> str:
        kind, count, at = item
        raw = self.data[at : at + count * _SIZES[kind]]
        if 0x9C9B <= tag <= 0x9C9F:
            return raw.decode("utf-16-le", "replace").rstrip("\0")
        return raw.split(b"\0")[0].decode("utf-8", "replace") if kind in (2, 7) else ""

    def ratios(self, item: tuple[int, int, int]) -> list[float]:
        _, count, at = item
        out = []
        for i in range(min(count, 3)):
            top, bottom = self._int("I", at + i * 8), self._int("I", at + i * 8 + 4)
            out.append(top / bottom if bottom else 0.0)
        return out


def _exif(data: bytes, m: Metadata) -> None:
    t = _Tiff(data)
    main = t.folder(t._int("I", 4))
    folders = [main]
    if 0x8769 in main:
        folders.append(t.folder(t._int("I", main[0x8769][2])))
    for entries in folders:
        for tag, (name, group) in _TAGS.items():
            if tag in entries:
                m.put(name, t.text(entries[tag], tag), group)
    if 0x8825 in main:
        gps = t.folder(t._int("I", main[0x8825][2]))
        if 2 in gps and 4 in gps and gps[2][0] == gps[4][0] == 5:
            lat, lon = ((d[0] + d[1] / 60 + d[2] / 3600) for d in (t.ratios(gps[2]), t.ratios(gps[4])) if len(d) == 3)
            lat *= -1 if 1 in gps and t.text(gps[1], 1).upper().startswith("S") else 1
            lon *= -1 if 3 in gps and t.text(gps[3], 3).upper().startswith("W") else 1
            if (lat or lon) and abs(lat) <= 90 and abs(lon) <= 180:
                m.gps = (round(lat, 6), round(lon, 6))


# ---- XMP ----------------------------------------------------------------------------


def _xmp(text: str, m: Metadata) -> None:
    def first(*names: str) -> str:
        for name in names:
            found = re.search(rf"<{name}[^<>]{{0,300}}>(.{{1,2000}}?)</{name}>", text, re.DOTALL) or re.search(rf"\b{name}=\"([^\"]{{1,300}})\"", text)
            if found and (value := html.unescape(re.sub(r"<[^<>]+>", " ", found.group(1))).strip()):
                return value
        return ""

    m.put("creator", first("dc:creator", "pdf:Author", "photoshop:AuthorsPosition"), "person")
    m.put("title", first("dc:title"))
    m.put("tool", first("xmp:CreatorTool", "xap:CreatorTool"), "software")
    m.put("producer", first("pdf:Producer"), "software")
    m.put("created", first("xmp:CreateDate", "xap:CreateDate"))
    m.put("modified", first("xmp:ModifyDate", "xap:ModifyDate"))
    lat, lon = first("exif:GPSLatitude"), first("exif:GPSLongitude")
    if m.gps is None and lat and lon:
        values = []
        for raw in (lat, lon):
            if found := re.fullmatch(r"(\d+),([\d.]+)(?:,([\d.]+))?([NSEW])", raw):
                value = int(found.group(1)) + float(found.group(2)) / 60 + float(found.group(3) or 0) / 3600
                values.append(-value if found.group(4) in "SW" else value)
        if len(values) == 2 and any(values):
            m.gps = (round(values[0], 6), round(values[1], 6))


# ---- pictures --------------------------------------------------------------------------


def _jpeg(data: bytes, m: Metadata) -> None:
    at = 2
    while at + 4 <= len(data) and data[at] == 0xFF:
        marker, size = data[at + 1], int.from_bytes(data[at + 2 : at + 4], "big")
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            at += 2
            continue
        if marker == 0xDA or size < 2:
            break
        body = data[at + 4 : at + 2 + size]
        if marker == 0xE1 and body.startswith(b"Exif\0\0"):
            _try(_exif, body[6:], m)
        elif marker == 0xE1 and body.startswith(b"http://ns.adobe.com/xap/1.0/\0"):
            _xmp(body[29:].decode("utf-8", "replace"), m)
        elif marker == 0xFE:
            m.put("comment", body.decode("utf-8", "replace"))
        at += 2 + size


def _png(data: bytes, m: Metadata) -> None:
    at = 8
    while at + 8 <= len(data):
        size, name = int.from_bytes(data[at : at + 4], "big"), data[at + 4 : at + 8]
        body = data[at + 8 : at + 8 + size]
        if name == b"eXIf":
            _try(_exif, body, m)
        elif name in (b"tEXt", b"iTXt", b"zTXt"):
            key, _, rest = body.partition(b"\0")
            try:
                if name == b"zTXt":
                    rest = zlib.decompressobj().decompress(rest[1:], 1 << 20)
                elif name == b"iTXt":
                    packed, tail = rest[:1] == b"\1", rest[2:].split(b"\0", 2)
                    rest = tail[2] if len(tail) == 3 else b""
                    rest = zlib.decompressobj().decompress(rest, 1 << 20) if packed else rest
            except zlib.error:
                rest = b""
            text, label = rest.decode("utf-8", "replace"), key.decode("latin-1").lower()
            if label == "xml:com.adobe.xmp":
                _xmp(text, m)
            else:
                m.put(label[:30], text[:300], {"author": "person", "software": "software"}.get(label, ""))
        elif name == b"IEND":
            break
        at += 12 + size


def _webp(data: bytes, m: Metadata) -> None:
    at = 12
    while at + 8 <= len(data):
        name, size = data[at : at + 4], int.from_bytes(data[at + 4 : at + 8], "little")
        body = data[at + 8 : at + 8 + size]
        if name == b"EXIF":
            _try(_exif, body.removeprefix(b"Exif\0\0"), m)
        elif name == b"XMP ":
            _xmp(body.decode("utf-8", "replace"), m)
        at += 8 + size + (size & 1)


def _movie(data: bytes, m: Metadata) -> None:
    """HEIC pictures carry EXIF, phone videos an ISO 6709 position."""
    if (at := data.find(b"Exif\0\0")) >= 0:
        _try(_exif, data[at + 6 : at + 6 + (1 << 20)], m)
    if found := re.search(rb"\xa9xyz.{4}([+-]\d{2}\.\d+)([+-]\d{3}\.\d+)", data, re.DOTALL):
        m.gps = (float(found.group(1)), float(found.group(2)))
    for key, name in ((b"\xa9mak", "make"), (b"\xa9mod", "model"), (b"\xa9swr", "software")):
        if (at := data.find(key)) >= 0:
            size = int.from_bytes(data[at + 4 : at + 6], "big")
            m.put(name, data[at + 8 : at + 8 + min(size, 100)].decode("utf-8", "replace"), "software" if name == "software" else "")


# ---- PDF ----------------------------------------------------------------------------------

_PDF_KEYS = {
    b"Author": ("author", "person"), b"Creator": ("creator", "software"), b"Producer": ("producer", "software"), b"Title": ("title", ""),
    b"Subject": ("subject", ""), b"Keywords": ("keywords", ""), b"CreationDate": ("created", ""), b"ModDate": ("modified", ""), b"Company": ("company", ""),
}  # fmt: skip


def _pdf_string(raw: bytes) -> str:
    if raw.startswith(b"<"):
        try:
            data = bytes.fromhex(re.sub(rb"[^0-9A-Fa-f]", b"", raw).decode())
        except ValueError:
            return ""
    else:
        table = {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"", b"f": b""}

        def plain(x: re.Match[bytes]) -> bytes:
            code = x.group(1)
            return bytes([int(code, 8) & 255]) if code[:1].isdigit() else table.get(code, code)

        data = re.sub(rb"\\([0-7]{1,3}|.)", plain, raw[1:-1], flags=re.DOTALL)
    if data[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _pdf(data: bytes, m: Metadata) -> None:
    m.fields["pdf"] = data[5:8].decode("latin-1")
    chunks, budget = [data], 40 << 20
    for found in re.finditer(rb"/(?:ObjStm|Metadata)\b", data):  # packed objects and XMP
        start = data.find(b"stream", found.end(), found.end() + 2000)
        if start < 0 or budget <= 0:
            continue
        body = data[start + 6 :].lstrip(b"\r\n") if start + 6 < len(data) else b""
        try:
            plain = zlib.decompressobj().decompress(body, 8 << 20)
            budget -= len(plain)
            chunks.append(plain)
        except zlib.error:
            pass
    encrypted = b"/Encrypt" in data
    for chunk in chunks:
        if (at := chunk.find(b"<x:xmpmeta")) >= 0:
            _xmp(chunk[at : at + (1 << 20)].decode("utf-8", "replace"), m)
        if encrypted:
            continue
        for found in re.finditer(rb"/(Author|Creator|Producer|Title|Subject|Keywords|CreationDate|ModDate|Company)\s*(\((?:[^()\\]|\\.|\([^()]*\)){0,2000}\)|<[0-9A-Fa-f\s]{2,4000}>)", chunk, re.DOTALL):
            name, group = _PDF_KEYS[found.group(1)]
            text = _pdf_string(found.group(2))
            if name in ("created", "modified") and (d := re.match(r"D:(\d{4})(\d\d)(\d\d)(\d\d)?(\d\d)?(\d\d)?(Z|[+-]\d\d)?", text)):
                text = f"{d[1]}-{d[2]}-{d[3]} {d[4] or '00'}:{d[5] or '00'}" + (f" UTC{d[7]}" if d[7] and d[7] != "Z" else "")
            m.put(name, text, group)


# ---- office files ------------------------------------------------------------------------


def _zip(data: bytes, m: Metadata) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()

        def read(name: str) -> str:
            info = z.getinfo(name)
            return z.read(name).decode("utf-8", "replace") if info.file_size < 4 << 20 else ""

        def tag(text: str, *tags: str) -> str:
            found = next((x for t in tags if (x := re.search(rf"<(?:\w{{1,20}}:)?{t}[^<>]{{0,300}}>([^<]{{1,400}})</", text))), None)
            return html.unescape(found.group(1)) if found else ""

        if "docProps/core.xml" in names:
            m.kind = next((k for k, d in (("docx", "word/"), ("xlsx", "xl/"), ("pptx", "ppt/")) if any(n.startswith(d) for n in names)), "ooxml")
            core = read("docProps/core.xml")
            m.put("author", tag(core, "creator"), "person")
            m.put("last_author", tag(core, "lastModifiedBy"), "person")
            for name, key in (("title", "title"), ("created", "created"), ("modified", "modified"), ("description", "description"), ("keywords", "keywords")):
                m.put(name, tag(core, key))
            if "docProps/app.xml" in names:
                app = read("docProps/app.xml")
                m.put("software", f"{tag(app, 'Application')} {tag(app, 'AppVersion')}".strip(), "software")
                for name, key in (("company", "Company"), ("manager", "Manager"), ("template", "Template")):
                    m.put(name, tag(app, key), "person" if name == "manager" else "")
            links = [n for n in names if n.endswith(".rels")][:60]
            paths = {p for n in links for p in re.findall(r"Target=\"((?:file:///|\\\\)[^\"]{3,300})\"", read(n))}
            if paths:
                m.put("paths", ", ".join(sorted(paths)[:8]))
        elif "meta.xml" in names and "mimetype" in names:
            m.kind = "odf"
            text = read("meta.xml")
            m.put("author", tag(text, "initial-creator"), "person")
            m.put("last_author", tag(text, "creator"), "person")
            m.put("software", tag(text, "generator"), "software")
            m.put("created", tag(text, "creation-date"))
            m.put("title", tag(text, "title"))
        elif "AndroidManifest.xml" in names:
            m.kind = "apk"
            m.put("files", len(names))
            m.put("native", ", ".join(sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") > 1})))
        elif any(n.startswith("Payload/") for n in names):
            m.kind = "ipa"
        elif "META-INF/MANIFEST.MF" in names:
            m.kind = "jar"
            for line in read("META-INF/MANIFEST.MF").splitlines():
                key, _, value = line.partition(": ")
                if key in ("Built-By", "Created-By", "Implementation-Title", "Implementation-Version", "Main-Class"):
                    m.put(key.lower(), value, "person" if key == "Built-By" else "")
        else:
            m.kind = "zip"
            m.put("files", len(names))


def _ole(data: bytes, m: Metadata) -> None:
    """The SummaryInformation stream of old Word, Excel and PowerPoint files."""
    size = 1 << int.from_bytes(data[30:32], "little")
    small = 1 << int.from_bytes(data[32:34], "little")
    if size not in (512, 4096):
        return
    sector = lambda n: data[(n + 1) * size : (n + 2) * size]
    word = lambda raw, i: int.from_bytes(raw[i : i + 4], "little")
    fat: list[int] = []
    for i in range(109):
        n = word(data, 76 + i * 4)
        if n < 0xFFFFFFFC:
            fat += struct.unpack(f"<{size // 4}I", sector(n).ljust(size, b"\0"))

    def chain(n: int, table: list[int], read: object, limit: int = 40000) -> bytes:
        out = []
        while n < len(table) and limit:
            out.append(read(n))  # type: ignore[operator]
            n, limit = table[n], limit - 1
        return b"".join(out)

    folder = chain(word(data, 48), fat, sector)
    entries = {}
    for at in range(0, len(folder), 128):
        e = folder[at : at + 128]
        length = int.from_bytes(e[64:66], "little")
        name = e[: max(0, length - 2)].decode("utf-16-le", "replace") if 2 <= length <= 64 else ""
        entries[name] = (word(e, 116), word(e, 120))
    root = chain(entries.get("Root Entry", (0xFFFFFFFE, 0))[0], fat, sector)
    raw_small = chain(word(data, 60), fat, sector)
    mini = list(struct.unpack(f"<{len(raw_small) // 4}I", raw_small[: len(raw_small) // 4 * 4]))
    keys = {2: ("title", ""), 4: ("author", "person"), 8: ("last_author", "person"), 12: ("created", ""), 13: ("modified", ""), 18: ("software", "software"), 15: ("company", "")}
    for stream in ("\x05SummaryInformation", "\x05DocumentSummaryInformation"):
        if stream not in entries:
            continue
        start, length = entries[stream]
        body = chain(start, mini, lambda n: root[n * small : (n + 1) * small]) if length < 4096 else chain(start, fat, sector)
        base = word(body, 44)
        section = body[base:]
        for i in range(min(word(section, 4), 100)):
            key, at = word(section, 8 + i * 8), word(section, 12 + i * 8)
            if key not in keys or (stream.startswith("\x05Doc") != (key == 15)):
                continue
            kind, count = word(section, at) & 0xFFFF, word(section, at + 4)
            if kind == 30:
                m.put(keys[key][0], section[at + 8 : at + 8 + min(count, 500)].split(b"\0")[0].decode("cp1252", "replace"), keys[key][1])
            elif kind == 64:
                ticks = int.from_bytes(section[at + 4 : at + 12], "little")
                if 1 << 56 < ticks < 1 << 58:
                    m.put(keys[key][0], (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)).strftime("%Y-%m-%d %H:%M"))


# ---- entry points --------------------------------------------------------------------------


def _try(parse: object, data: bytes, m: Metadata) -> None:
    try:
        parse(data, m)  # type: ignore[operator]
    except (ValueError, IndexError, KeyError, struct.error, zlib.error, OverflowError, zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError):
        pass


def read(data: bytes) -> Metadata:
    m = Metadata()
    for kind, magic, parse in (
        ("jpeg", b"\xff\xd8\xff", _jpeg), ("png", b"\x89PNG\r\n\x1a\n", _png), ("tiff", b"II*\0", _exif), ("tiff", b"MM\0*", _exif),
        ("pdf", b"%PDF-", _pdf), ("zip", b"PK\x03\x04", _zip), ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", _ole),
    ):  # fmt: skip
        if data.startswith(magic):
            m.kind = kind
            _try(parse, data, m)
            return m
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        m.kind = "webp"
        _try(_webp, data, m)
    elif data[4:8] == b"ftyp":
        m.kind = "heic" if data[8:12] in (b"heic", b"heix", b"mif1", b"heim", b"avif") else "video"
        _try(_movie, data, m)
    elif (at := data[:1024].find(b"%PDF-")) > 0:
        m.kind = "pdf"
        _try(_pdf, data[at:], m)
    return m


def members(data: bytes, limit: int = 60 << 20) -> Iterator[tuple[str, bytes]]:
    """Files inside an app package or archive that may hold addresses and keys."""
    wanted = re.compile(r"\.(?:dex|js|json|xml|html?|properties|ya?ml|txt|plist|jsbundle|env|conf|ini|kt|java|swift|arsc|so)$", re.IGNORECASE)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in sorted(z.infolist(), key=lambda i: i.filename.endswith((".so", ".arsc"))):
            if wanted.search(info.filename) and 0 < info.file_size <= min(limit, 30 << 20):
                limit -= info.file_size
                try:
                    yield info.filename, z.read(info)
                except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, OSError):
                    continue


def map_link(gps: tuple[float, float]) -> str:
    return f"https://www.openstreetmap.org/?mlat={gps[0]}&mlon={gps[1]}#map=16/{gps[0]}/{gps[1]}"
