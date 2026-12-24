# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The engine's commands in pure Python, for platforms without a binary.

Same options, same events. Raw-packet features (SYN scan, UDP probes) need the
engine and say so; ping and traceroute go through the system's own tools.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
from collections.abc import AsyncIterable, AsyncIterator, Iterable
from pathlib import Path
from typing import Any

from aurecon import USER_AGENT
from aurecon.core.aio import TIMEOUTS, pool
from aurecon.core.http import Http, lenient_tls, title_of
from aurecon.core.text import clean

Event = dict[str, Any]
Lines = Iterable[str] | AsyncIterable[str]

TLS_PORTS = {443, 465, 636, 853, 990, 992, 993, 995, 2376, 4443, 5061, 5986, 6443, 6697, 8443, 8883, 9443, 10443}
GREETERS = {21, 22, 23, 25, 110, 119, 143, 194, 587, 873, 2121, 2222, 3306, 5900, 5901, 6667}
_BANNERS = [
    ("ssh", re.compile(r"^SSH-[\d.]+-(?P<p>OpenSSH|dropbear|[^\s_]+)[_-]?(?P<v>[\w.]*)")),
    ("ftp", re.compile(r"^220[ -].*?(?P<p>vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server|Microsoft FTP)\s*(?P<v>[\d.]+\w*)?", re.IGNORECASE)),
    ("smtp", re.compile(r"^220[ -].*?SMTP\s+(?P<p>Postfix|Exim|Sendmail)?\s*(?P<v>[\d.]+)?")),
    ("ftp", re.compile(r"^220[ -].*?ftp", re.IGNORECASE)),
    ("pop3", re.compile(r"^\+OK.*?(?P<p>Dovecot)?")),
    ("imap", re.compile(r"^\* OK.*?(?:IMAP|(?P<p>Dovecot|Courier))")),
    ("mysql", re.compile(r"^.{3}\x00\x0a(?:5\.5\.5-)?(?P<v>\d+\.\d+\.\d+)(?:-(?P<p>MariaDB))?", re.DOTALL)),
    ("vnc", re.compile(r"^RFB (?P<v>\d{3}\.\d{3})")),
    ("rsync", re.compile(r"^@RSYNCD: (?P<v>[\d.]+)")),
    ("redis", re.compile(r"^(?:\+PONG|-NOAUTH|-DENIED|-ERR (?:operation|unknown command))(?P<p>)")),
]


async def _all(lines: Lines) -> list[str]:
    if isinstance(lines, AsyncIterable):
        return [line async for line in lines]
    return list(lines)


def parse_ports(text: str) -> list[int]:
    if text in ("-", "all"):
        return list(range(1, 65536))
    out: dict[int, None] = {}
    for part in text.split(","):
        lo, _, hi = part.partition("-")
        out.update(dict.fromkeys(range(int(lo), int(hi or lo) + 1)))
    return [p for p in out if 0 < p < 65536]


async def run(command: str, options: dict[str, Any], lines: Lines) -> AsyncIterator[Event]:
    commands = {"scan": _scan, "extract": _extract, "ping": _ping, "iface": _iface, "neigh": _neigh, "trace": _trace}
    if command not in commands:
        yield {"t": "error", "code": "unsupported", "msg": f"'{command}' needs aurecon-engine"}
        return
    async for event in commands[command](options, lines):
        yield event


# ---- TCP ports --------------------------------------------------------------


def _classify(data: bytes) -> Event:
    text = data.decode("latin-1")
    if text.startswith("HTTP/"):
        head, _, body = text.partition("\r\n\r\n")
        server = re.search(r"(?im)^server:\s*(.+?)\s*$", head)
        out: Event = {"service": "http", "status": int(head.split()[1]) if len(head.split()) > 1 and head.split()[1].isdigit() else 0}
        out["title"] = title_of(body)
        if server:
            product, _, version = server.group(1).split(" ")[0].partition("/")
            out |= {"banner": clean(server.group(1), 160), "product": clean(product, 60), "version": clean(version, 40)}
        return {k: v for k, v in out.items() if v}
    out = {"banner": clean(text, 240)}
    for service, pattern in _BANNERS:
        if m := pattern.search(text):
            found = m.groupdict()
            out |= {"service": service, "product": found.get("p") or "", "version": found.get("v") or ""}
            if service == "mysql":
                out |= {"banner": "", "product": found.get("p") or "MySQL"}
            break
    return {k: v for k, v in out.items() if v}


async def _read(reader: asyncio.StreamReader, wait: float, limit: int = 16384) -> bytes:
    data = b""
    with contextlib.suppress(*TIMEOUTS, OSError):
        while len(data) < limit:
            chunk = await asyncio.wait_for(reader.read(limit - len(data)), wait)
            if not chunk:
                break
            data += chunk
            wait = 0.15
    return data


async def _identify(ip: str, name: str, port: int, wait: float) -> Event:
    request = f"GET / HTTP/1.1\r\nHost: {name or ip}:{port}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    for secure in (True, False) if port in TLS_PORTS else (False, True):
        try:
            tls: dict[str, Any] = {"ssl": lenient_tls(), "server_hostname": name or ip} if secure else {}
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, **tls), wait)
        except (OSError, ValueError, *TIMEOUTS, EOFError):
            continue
        try:
            data = await _read(reader, min(wait, 0.9)) if port in GREETERS else b""
            if not data:
                writer.write({6379: b"PING\r\n", 11211: b"version\r\n"}.get(port) or request.encode())
                data = await _read(reader, wait)
            if not data or data[:1] in (b"\x15", b"\x16") or b"HTTP request was sent to HTTPS port" in data:
                if secure:
                    return {"service": "tls", "tls": True}
                continue
            found = _classify(data)
            if secure:
                found |= {"tls": True, "service": {"http": "https"}.get(found.get("service", "tls"), found.get("service", "tls"))}
            return found
        except OSError:
            continue
        finally:
            writer.close()
    return {}


async def _scan(options: dict[str, Any], lines: Lines) -> AsyncIterator[Event]:
    ports = parse_ports(str(options["ports"]))
    targets = [(parts[0], parts[1] if len(parts) > 1 else "") for line in await _all(lines) if (parts := line.split())]
    wait = int(options.get("timeout", 1500)) / 1000
    total, done, found, started = len(ports) * len(targets), 0, 0, time.monotonic()

    async def one(job: tuple[str, str, int]) -> Event | None:
        ip, name, port = job
        before = time.monotonic()
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), wait)
        except (OSError, *TIMEOUTS):
            return None
        rtt = round((time.monotonic() - before) * 1000, 2)
        writer.close()
        event: Event = {"t": "port", "ip": ip, "host": name, "port": port, "proto": "tcp", "state": "open", "rtt": rtt, "tls": False}
        if options.get("banner"):
            event |= await _identify(ip, name, port, max(wait, 2.0))
        return event

    # Ports first, then hosts: spreads the load over all targets.
    jobs = ((ip, name, port) for port in ports for ip, name in targets)
    async for event in pool(one, jobs, min(int(options.get("concurrency", 600)), 400)):
        done += 1
        if event:
            found += 1
            yield event
        if done % 250 == 0:
            yield {"t": "progress", "done": done, "total": total, "open": found}
    yield {"t": "end", "method": "connect", "total": total, "open": found, "ms": int((time.monotonic() - started) * 1000)}


# ---- text rules -------------------------------------------------------------


async def _extract(options: dict[str, Any], lines: Lines) -> AsyncIterator[Event]:
    rules = [(r["id"], re.compile(r["re"]), r.get("group", 0)) for r in json.loads(await asyncio.to_thread(Path(options["rules"]).read_text, "utf-8"))]
    for path in await _all(lines):
        try:
            text = (await asyncio.to_thread(Path(path).read_bytes)).decode("utf-8", "replace")
        except OSError as e:
            yield {"t": "error", "code": "read", "file": path, "msg": str(e)}
            continue
        for name, pattern, group in rules:
            hits: dict[str, list[int]] = {}
            for m in pattern.finditer(text):
                value = m.group(group) or m.group(0)
                if not value or len(value) > 4096:
                    continue
                if value in hits:
                    hits[value][1] += 1
                elif len(hits) < 2000:
                    hits[value] = [m.start(group) if m.group(group) else m.start(), 1]
            for value, (at, n) in hits.items():
                yield {"t": "match", "file": path, "id": name, "m": value, "at": at, "n": n}
            await asyncio.sleep(0)  # keep the interface responsive between rules
    yield {"t": "end"}


# ---- local network ----------------------------------------------------------


async def output(*argv: str, timeout: float = 10) -> str:
    try:
        process = await asyncio.create_subprocess_exec(
            *argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"}
        )
    except OSError:
        return ""
    try:
        out, _ = await asyncio.wait_for(process.communicate(), timeout)
        return out.decode("utf-8", "replace")
    except TIMEOUTS:
        process.kill()
        await process.wait()
        return ""


async def _ping(options: dict[str, Any], lines: Lines) -> AsyncIterator[Event]:
    wait = max(1, round(int(options.get("timeout", 1000)) / 1000))
    alive = 0
    ips = await _all(lines)

    async def one(ip: str) -> Event | None:
        argv = ["ping", "-n", "1", "-w", str(wait * 1000), ip] if os.name == "nt" else ["ping", "-c", "1", "-W", str(wait), ip]
        text = await output(*argv, timeout=wait + 2)
        m = re.search(r"(?i)ttl[=:](\d+).*?[=<]([\d.]+) ?ms|[=<]([\d.]+) ?ms.*?ttl[=:](\d+)", text)
        if not m:
            return None
        return {"t": "ping", "ip": ip, "ms": float(m.group(2) or m.group(3)), "ttl": int(m.group(1) or m.group(4))}

    async for event in pool(one, ips, 48):
        if event:
            alive += 1
            yield event
    yield {"t": "end", "sent": len(ips), "alive": alive}


def local_address() -> str:
    """The address used for outgoing traffic. A UDP connect sends no packet."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return str(s.getsockname()[0])
        except OSError:
            return ""


async def _iface(_options: dict[str, Any], _lines: Lines) -> AsyncIterator[Event]:
    if ip := local_address():
        # The prefix is a guess: practically every home network is a /24.
        yield {"t": "iface", "name": "default", "index": 0, "ip": ip, "prefix": 24, "mac": "", "mtu": 0, "up": True, "loopback": False}
        first = str(next(ipaddress.ip_network(f"{ip}/24", strict=False).hosts()))
        yield {"t": "gateway", "ip": first, "iface": "default"}
    yield {"t": "end"}


async def _neigh(_options: dict[str, Any], _lines: Lines) -> AsyncIterator[Event]:
    text = await output("arp", "-a")
    for m in re.finditer(r"\(?(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})", text):
        mac = ":".join(p.zfill(2) for p in re.split("[:-]", m.group(2).lower()))
        if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
            yield {"t": "neigh", "ip": m.group(1), "mac": mac, "iface": ""}
    yield {"t": "end"}


def hops(text: str, target: str) -> list[Event]:
    """Reads traceroute, tracepath and tracert, whose lines all start with the hop number."""
    out: dict[int, Event] = {}
    for line in text.splitlines():
        if not (m := re.match(r"\s*(\d+)\??:?\s+(.*)", line)):
            continue
        ip = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", m[2])
        ms = re.search(r"<?([\d.]+) ?ms", m[2])
        ttl = int(m[1])
        if ttl not in out or (ip and not out[ttl]["ip"]):
            out[ttl] = {"t": "hop", "ttl": ttl, "ip": ip[1] if ip else None, "ms": float(ms[1]) if ms else None, "reached": ip is not None and ip[1] == target}
    return [out[k] for k in sorted(out)]


async def _trace(options: dict[str, Any], _lines: Lines) -> AsyncIterator[Event]:
    ip, most = str(ipaddress.ip_address(options["ip"])), str(options.get("max", 30))
    if os.name == "nt":
        argv = ["tracert", "-d", "-h", most, "-w", "1000", ip]
    elif shutil.which("traceroute"):
        argv = ["traceroute", "-n", "-q", "1", "-w", "2", "-m", most, ip]
    elif shutil.which("tracepath"):
        argv = ["tracepath", "-n", "-m", most, ip]
    else:
        yield {"t": "error", "code": "unsupported", "msg": "no traceroute tool found"}
        return
    for hop in hops(await output(*argv, timeout=90), ip):
        yield hop
        if hop["reached"]:
            break
    yield {"t": "end"}


# ---- bulk HTTP --------------------------------------------------------------


async def http(options: dict[str, Any], lines: AsyncIterable[str], client: Http) -> AsyncIterator[Event]:
    show = int(options.get("body", 0))
    limit = int(options.get("max_body", 2 << 20))
    down: dict[str, int] = {}

    async def one(line: str) -> Event:
        job: dict[str, Any] = json.loads(line) if line.startswith("{") else {"url": line.split(" ")[-1], "method": line.split(" ")[0] if " " in line else None}
        host = job["url"].split("/")[2]
        event: Event = {"t": "http", "url": job["url"], "id": job.get("id")}
        if down.get(host, 0) >= 6:
            return event | {"err": "host_down"}
        r = await client.request(
            job["url"],
            job.get("method") or options.get("method", "GET"),
            headers={**(options.get("headers") or {}), **job.get("headers", {}), **({"host": job["host"]} if job.get("host") else {})},
            content=(job.get("data") or "").encode() or None,
            follow=int(options.get("follow", 0)),
            limit=limit,
            timeout=int(options.get("timeout", 10_000)) / 1000,
        )
        down[host] = down.get(host, 0) + 1 if r.error else -(1 << 30)
        event |= {
            "final": r.final, "status": r.status, "ver": r.version, "ms": r.ms, "ip": r.ip, "len": r.length, "words": r.words,
            "lines": r.lines, "hash": r.hash, "title": r.title, "loc": r.location, "headers": r.headers, "trunc": r.truncated,
            "chain": [{"url": u, "status": s} for u, s in r.chain],
        }  # fmt: skip
        if r.error:
            event["err"] = r.error
        if show and b"\0" not in r.body[:512]:
            event["body"] = r.text[:show]
        return event

    async def workers() -> AsyncIterator[Event]:
        width = int(options.get("concurrency", 40))
        queue: asyncio.Queue[str | None] = asyncio.Queue(width * 2)
        results: asyncio.Queue[Event | None] = asyncio.Queue()

        async def feed() -> None:
            async for line in lines:
                await queue.put(line)
            for _ in range(width):
                await queue.put(None)

        async def work() -> None:
            while (line := await queue.get()) is not None:
                await results.put(await one(line))
            await results.put(None)

        tasks = [asyncio.ensure_future(feed()), *(asyncio.ensure_future(work()) for _ in range(width))]
        try:
            left = width
            while left:
                event = await results.get()
                if event is None:
                    left -= 1
                else:
                    yield event
        finally:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async for event in workers():
        yield event
