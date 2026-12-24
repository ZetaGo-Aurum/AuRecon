# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Raw TCP and TLS conversations. Blocking on purpose: call them in a thread."""

from __future__ import annotations

import base64
import functools
import ipaddress
import os
import re
import socket
import ssl
import struct
import zlib
from dataclasses import dataclass
from urllib.parse import unquote

from aurecon.core.http import lenient_tls, strict_tls
from aurecon.core.loose import split
from aurecon.core.paths import package_data
from aurecon.core.proxy import Proxies
from aurecon.core.targets import is_ip


def dial(host: str, port: int, timeout: float, proxies: Proxies | None = None) -> socket.socket:
    """A TCP connection, through the configured proxy if there is one."""
    name = f"[{host}]" if ":" in host else host
    proxy = proxies.for_url(f"https://{name}:{port}/") if proxies else ""
    if not proxy:
        return socket.create_connection((host, port), timeout)
    via = split(proxy)
    user, password = unquote(via.username or ""), unquote(via.password or "")
    s = socket.create_connection((via.hostname or "", via.port or (1080 if via.scheme == "socks5" else 80)), timeout)
    try:
        if via.scheme == "socks5":
            _socks(s, host, port, user, password)
            return s
        auth = f"Proxy-Authorization: Basic {base64.b64encode(f'{user}:{password}'.encode()).decode()}\r\n" if user else ""
        s.sendall(f"CONNECT {name}:{port} HTTP/1.1\r\nHost: {name}:{port}\r\n{auth}\r\n".encode())
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            chunk = s.recv(1)
            if not chunk or len(head) > 16384:
                raise ConnectionError("proxy closed the connection")
            head += chunk
        if head.split(b" ", 2)[1:2] != [b"200"]:
            raise ConnectionError(head.split(b"\r\n")[0].decode("latin-1"))
        return s
    except BaseException:
        s.close()
        raise


def _socks(s: socket.socket, host: str, port: int, user: str, password: str) -> None:
    """The greeting of SOCKS5 (RFC 1928 and 1929). The proxy looks the name up."""

    def read(size: int) -> bytes:
        data = b""
        while len(data) < size:
            if not (chunk := s.recv(size - len(data))):
                raise ConnectionError("proxy closed the connection")
            data += chunk
        return data

    def counted(text: bytes) -> bytes:
        return bytes([len(text[:255])]) + text[:255]

    s.sendall(b"\x05\x02\x00\x02" if user else b"\x05\x01\x00")
    if (way := read(2)[1]) == 2:
        s.sendall(b"\x01" + counted(user.encode()) + counted(password.encode()))
        way = read(2)[1]
    if way:
        raise ConnectionError("proxy wants other credentials")
    if is_ip(host):
        packed = ipaddress.ip_address(host).packed
        where = (b"\x01" if len(packed) == 4 else b"\x04") + packed
    else:
        where = b"\x03" + counted(host.encode())
    s.sendall(b"\x05\x01\x00" + where + struct.pack("!H", port))
    if code := (answer := read(4))[1]:
        raise ConnectionError(f"proxy cannot connect ({code})")
    read({1: 4, 4: 16}.get(answer[3]) or read(1)[0])  # the address it uses itself
    read(2)


@dataclass(slots=True)
class Handshake:
    der: bytes = b""
    version: str = ""
    cipher: str = ""
    alpn: str = ""
    problem: str = ""  # why a browser would complain, empty when trusted


def handshake(host: str, port: int, name: str, timeout: float, proxies: Proxies | None = None) -> Handshake:
    """Two handshakes: one that accepts everything, one that behaves like a browser."""
    out = Handshake()
    sni = None if is_ip(name) else name
    ctx = lenient_tls()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    with dial(host, port, timeout, proxies) as raw, ctx.wrap_socket(raw, server_hostname=sni) as s:
        out.der = s.getpeercert(binary_form=True) or b""
        out.version, out.alpn = s.version() or "", s.selected_alpn_protocol() or ""
        out.cipher = (s.cipher() or ("",))[0]
    try:
        with dial(host, port, timeout, proxies) as raw, strict_tls().wrap_socket(raw, server_hostname=name):
            pass
    except ssl.SSLCertVerificationError as e:
        out.problem = e.verify_message or "certificate verify failed"
    except (OSError, ValueError):
        pass
    return out


VERSIONS = {"SSL 3.0": 0x0300, "TLS 1.0": 0x0301, "TLS 1.1": 0x0302, "TLS 1.2": 0x0303, "TLS 1.3": 0x0304}
_MODERN = (0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0xC009, 0xC00A, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A, 0x0005)
WEAK = {
    "NULL": (0x0001, 0x0002, 0x003B, 0xC006, 0xC010),
    "EXPORT": (0x0003, 0x0006, 0x0008, 0x0014, 0x0011, 0x0062, 0x0064),
    "anonymous": (0x0018, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7, 0xC018, 0xC019),
    "RC4": (0x0004, 0x0005, 0xC007, 0xC011),
    "3DES": (0x000A, 0x0016, 0xC008, 0xC012),
    "no forward secrecy": (0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D),
}


def _extension(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def client_hello(version: int, suites: tuple[int, ...], name: str) -> bytes:
    """Written by hand, because the local OpenSSL may refuse to speak old versions."""
    legacy = min(version, 0x0303)
    ext = b""
    if version > 0x0300:
        if name and not is_ip(name):
            raw = name.encode("ascii")
            ext += _extension(0, struct.pack("!HBH", len(raw) + 3, 0, len(raw)) + raw)
        ext += _extension(10, struct.pack("!H4H", 8, 0x001D, 0x0017, 0x0018, 0x0019))  # groups
        ext += _extension(11, b"\x01\x00")
        ext += _extension(13, struct.pack("!H9H", 18, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201))
    if version == 0x0304:
        ext += _extension(43, b"\x02\x03\x04")
        ext += _extension(51, struct.pack("!HHH", 36, 0x001D, 32) + os.urandom(32))
    hello = struct.pack("!H", legacy) + os.urandom(32)
    hello += (b"\x20" + os.urandom(32)) if version == 0x0304 else b"\x00"
    hello += struct.pack(f"!H{len(suites)}H", len(suites) * 2, *suites) + b"\x01\x00"
    if ext:
        hello += struct.pack("!H", len(ext)) + ext
    record = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return struct.pack("!BHH", 22, min(legacy, 0x0301), len(record)) + record


def server_hello(data: bytes) -> tuple[int, int] | None:
    """(version, cipher suite) the server picked, None for an alert or garbage."""
    if len(data) < 9 or data[0] != 22 or data[5] != 2:
        return None
    body = data[9 : 9 + int.from_bytes(data[6:9], "big")]
    if len(body) < 38:
        return None
    version = int.from_bytes(body[:2], "big")
    i = 35 + body[34]
    suite = int.from_bytes(body[i : i + 2], "big")
    i += 5
    while i + 4 <= len(body):
        kind, size = struct.unpack("!HH", body[i : i + 4])
        if kind == 43 and size == 2:
            version = int.from_bytes(body[i + 4 : i + 6], "big")
        i += 4 + size
    return version, suite


def offers(host: str, port: int, name: str, version: int, suites: tuple[int, ...] | None, timeout: float, proxies: Proxies | None = None) -> bool:
    """Whether the server accepts exactly this version (and one of these suites)."""
    chosen = suites or ((0x1301, 0x1302, 0x1303) if version == 0x0304 else _MODERN)
    try:
        with dial(host, port, timeout, proxies) as s:
            s.settimeout(timeout)
            s.sendall(client_hello(version, chosen, name))
            data = b""
            while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
                chunk = s.recv(4096)
                if not chunk or len(data) > 20_000:
                    break
                data += chunk
    except OSError:
        return False
    picked = server_hello(data)
    return bool(picked and picked[0] == version and (suites is None or picked[1] in suites))


@functools.lru_cache(maxsize=1)
def _oui() -> dict[str, str]:
    raw = zlib.decompress((package_data() / "oui.z").read_bytes()).decode()
    table: dict[str, str] = {}
    for line in raw.splitlines():
        name, _, prefixes = line.partition("\t")
        for prefix in prefixes.split(","):
            if prefix:
                table[prefix] = name
    return table


def vendor(mac: str) -> str:
    """The maker of a network card from its MAC address, or an empty string."""
    hexd = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    if len(hexd) < 6:
        return ""
    table = _oui()
    for width in (9, 7, 6):  # MA-S, MA-M, then MA-L: the most specific registration wins
        if hexd[:width] in table:
            return table[hexd[:width]]
    return ""
