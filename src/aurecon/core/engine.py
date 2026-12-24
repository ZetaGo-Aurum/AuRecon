# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Bridge to `aurecon-engine`, the native half written in Rust and C.

The engine is optional. Without it the same commands run in pure Python
(see fallback.py): slower, but AuRecon works on every platform Python does.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import os
import shutil
import subprocess
import sys
from collections.abc import AsyncGenerator, AsyncIterable, AsyncIterator, Iterable
from pathlib import Path
from typing import Any

from aurecon.core import paths
from aurecon.core.http import Http, Response

PROTOCOL = 1
BINARY = "aurecon-engine.exe" if os.name == "nt" else "aurecon-engine"
Event = dict[str, Any]
HIDDEN = ("proxy_http", "proxy_https")  # may hold a password, and everybody on the machine can read a command line


class EngineError(RuntimeError):
    pass


def candidates() -> list[Path]:
    """Where the engine may live, best first."""
    if own := os.environ.get("AURECON_ENGINE"):
        return [] if own.lower() in ("0", "off", "none") else [Path(own)]
    found = [Path(__file__).resolve().parent.parent / "_bin" / BINARY]
    if os.name != "nt":
        prefix = os.environ.get("PREFIX", "") if paths.is_termux() else ""
        found.append(Path(f"{prefix or '/usr'}/lib/aurecon/{BINARY}"))
    if on_path := shutil.which(BINARY):
        found.append(Path(on_path))
    found.append(paths.data_dir() / "bin" / BINARY)
    checkout = Path(__file__).resolve().parents[3] / "engine" / "target" / "release" / BINARY
    return [*found, checkout]


def probe(path: Path) -> Event | None:
    """Asks a binary who it is. None when it does not run here."""
    try:
        done = subprocess.run([str(path), "version"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL, check=False)
        info = json.loads(done.stdout.splitlines()[0])
        return info if info.get("name") == "aurecon-engine" else None
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


class Engine:
    def __init__(self) -> None:
        self.path: Path | None = None
        self.info: Event = {}
        self.rejected = ""
        for path in candidates():
            if not path.is_file():
                continue
            info = probe(path)
            if info and info.get("protocol") == PROTOCOL:
                self.path, self.info = path, info
                break
            self.rejected = str(path)

    @property
    def native(self) -> bool:
        return self.path is not None

    @property
    def can_syn(self) -> bool:
        return bool(self.info.get("syn"))

    def supports(self, command: str) -> bool:
        """Whether the binary does this itself, rather than the Python stand-in."""
        return command in self.info.get("commands", ())

    @staticmethod
    def _argv(options: dict[str, Any]) -> list[str]:
        argv = []
        for key, value in options.items():
            if value is None or value is False or value == "" or key in HIDDEN:
                continue
            name = key.replace("_", "-")
            if value is True:
                argv.append(f"--{name}")
            elif isinstance(value, (list, tuple, set)):
                argv.append(f"--{name}={','.join(map(str, value))}")
            elif isinstance(value, dict):
                argv.append(f"--{name}={json.dumps(value)}")
            else:
                argv.append(f"--{name}={value}")
        return argv

    async def run(self, command: str, options: dict[str, Any] | None = None, lines: Iterable[str] | AsyncIterable[str] = ()) -> AsyncGenerator[Event, None]:
        """Runs one engine command and yields its events, `end` included."""
        if not self.supports(command):
            from aurecon.core import fallback

            async for event in fallback.run(command, options or {}, lines):
                yield event
            return
        process = await asyncio.create_subprocess_exec(
            str(self.path),
            command,
            *self._argv(options or {}),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, **{f"AURECON_{k.upper()}": str(v) for k, v in (options or {}).items() if k in HIDDEN and v}},
            limit=64 << 20,
        )
        assert process.stdin and process.stdout and process.stderr

        async def feed() -> None:
            assert process.stdin
            try:
                if isinstance(lines, AsyncIterable):
                    async for line in lines:
                        process.stdin.write(packed(line))
                        await process.stdin.drain()
                else:
                    batch = []
                    for line in lines:
                        batch.append(line)
                        if len(batch) == 512:
                            process.stdin.write(packed(*batch))
                            batch.clear()
                            await process.stdin.drain()
                    process.stdin.write(packed(*batch))
                    await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()  # otherwise the engine waits for more

        feeder = asyncio.ensure_future(feed())
        errors = asyncio.ensure_future(process.stderr.read())
        ended = False
        try:
            async for raw in process.stdout:
                try:
                    event = json.loads(raw)
                except ValueError:
                    continue
                ended = ended or event.get("t") == "end"
                yield event
            code = await process.wait()
            if code and not ended:
                message = (await errors).decode("utf-8", "replace").strip().splitlines()
                raise EngineError(message[-1] if message else f"engine exit code {code}")
            if feeder.done() and not feeder.cancelled() and (problem := feeder.exception()):
                raise problem
        finally:
            for task in (feeder, errors):
                task.cancel()
            if process.returncode is None:
                process.kill()
                await process.wait()
            await asyncio.gather(feeder, errors, return_exceptions=True)

    async def collect(self, command: str, options: dict[str, Any] | None = None, lines: Iterable[str] = ()) -> list[Event]:
        return [e async for e in self.run(command, options, lines)]

    async def fetch(
        self, http: Http, urls: Iterable[str] | AsyncIterable[str], *, follow: int = 0, headers: dict[str, str] | None = None, **options: Any
    ) -> AsyncIterator[Response]:
        """Bulk HTTP with the same scope, identity, proxy and speed rules as `Http`.

        Addresses outside the scope are left out. The engine knows nothing about scopes
        and sessions: it sends one request per job, and redirects come back here first."""
        proxies = {scheme: http.proxies.for_url(f"{scheme}://aurecon.invalid/") for scheme in ("http", "https")}
        # The engine resolves names with the system and speaks to plain HTTP proxies only.
        native = self.native and not (http.dns and http.dns.distrust_system)
        native = native and all(p.startswith("http://") for p in proxies.values() if p)
        base: dict[str, Any] = {
            "concurrency": http.concurrency,
            "per_host": max(2, min(http.concurrency, 20)),
            "rps": http.cfg.get("scan.rps") or None,
            "timeout": int(http.timeout * 1000),
            "agent": http.agent,
            "proxy_http": proxies["http"],
            "proxy_https": proxies["https"],
            "no_proxy": http.proxies.exceptions,
            **options,
        }
        trips: dict[int, Response] = {}  # jobs without a final answer; `chain` holds the redirects so far
        hops: asyncio.Queue[str] = asyncio.Queue()
        numbers = itertools.count()

        def job(number: int, url: str) -> str:
            return json.dumps({"id": number, "url": url, "headers": {**http.own(url), **(headers or {})}}, ensure_ascii=False)

        async def jobs() -> AsyncIterator[str]:
            async for url in each(urls):
                if http.scope is None or http.scope.url(url):
                    number = next(numbers)
                    trips[number] = Response(url=url)
                    yield job(number, url)
                while not hops.empty():
                    if line := hops.get_nowait():
                        yield line
            while trips and follow:  # an open job may still turn into a redirect
                if line := await hops.get():
                    yield line

        if native:
            events = self.run("http", base, jobs())
        else:
            from aurecon.core import fallback

            events = fallback.http(base, jobs(), http)
        async with contextlib.aclosing(events):
            async for event in events:
                if event["t"] != "http":
                    continue
                http.sent += native
                r, number = Response.from_event(event), event["id"]
                trip = trips[number]
                trip.ms = round(trip.ms + r.ms, 1)
                if len(trip.chain) < follow and (target := http.next_hop(r)):
                    trip.chain.append((r.final, r.status))
                    hops.put_nowait(job(number, target))
                    continue
                del trips[number]
                if not trips:
                    hops.put_nowait("")  # nothing left to wait for
                r.url, r.chain, r.ms = trip.url, trip.chain, trip.ms
                yield r


def packed(*lines: str) -> bytes:
    """Lines for the engine. A page may hold half characters, which UTF-8 cannot carry."""
    return "".join(f"{line}\n" for line in lines).encode("utf-8", "replace")


async def each(items: Iterable[str] | AsyncIterable[str]) -> AsyncIterator[str]:
    if isinstance(items, AsyncIterable):
        async for item in items:
            yield item
    else:
        for item in items:
            yield item


def python_info() -> str:
    return f"{sys.implementation.name} {sys.version.split()[0]}"
