# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Runs a scan: starts every module as soon as the ones it builds on are done."""

from __future__ import annotations

import asyncio
import random
import time
import traceback
from collections import defaultdict
from collections.abc import AsyncIterator, Callable, Iterable
from typing import Any

from aurecon import __version__
from aurecon.core import paths
from aurecon.core.config import Config
from aurecon.core.dns import Resolver
from aurecon.core.engine import Engine
from aurecon.core.http import PRIVATE, Http
from aurecon.core.i18n import tr
from aurecon.core.models import Asset, Contact, Finding, ModuleState, ScanResult, Severity
from aurecon.core.profiles import PROFILES, Profile
from aurecon.core.registry import Module, select
from aurecon.core.scope import Scope
from aurecon.core.targets import is_private_target
from aurecon.core.text import clean

Event = dict[str, Any]
Listener = Callable[[Event], None]
MAX_ASSETS = 150_000


class Context:
    """What a module sees: the results so far and the tools to extend them."""

    def __init__(self, scan: Scan, name: str) -> None:
        self.scan = scan
        self.name = name
        self.result = scan.result
        self.cfg = scan.cfg
        self.profile = scan.profile
        self.contact = scan.contact  # what the user allowed, which can be less than the profile's
        self.options = scan.options
        self.scope = scan.scope
        self.http = scan.http
        self.dns = scan.dns
        self.engine = scan.engine
        self.shared = scan.shared
        self.state = scan.result.modules[name]

    @property
    def target(self) -> str:
        return self.result.target

    @property
    def root(self) -> str:
        """Key of the asset the whole scan hangs from."""
        return self.scan.root

    def host_key(self, host: str) -> str:
        """The asset a page on `host` belongs to."""
        return f"subdomain:{host}" if f"subdomain:{host}" in self.result.assets else self.root

    def limit(self, name: str) -> int:
        own = self.options.get(name)
        return int(own) if own is not None else self.profile.limits.get(name, 0)

    def publish(self, channel: str, asset: Asset) -> None:
        """Hands an asset to the modules that wait for it with each(channel)."""
        self.scan.index[channel].append(asset)
        self.scan.pulse()

    async def each(self, kind: str, *until: str) -> AsyncIterator[Asset]:
        """Assets of a kind as they appear, until the modules in `until` are done.

        Lets a module start on the first web site while others still look for more.
        `kind` may also be a channel another module publishes to.
        """
        sent = 0
        while True:
            change = self.scan.change
            found = self.scan.index[kind]
            while sent < len(found):
                sent += 1
                yield found[sent - 1]
            if all(self.scan.ready[m].is_set() for m in until if m in self.scan.ready):
                if sent == len(self.scan.index[kind]):
                    return
                continue
            await change.wait()

    # ---- results -----------------------------------------------------------

    def add(self, kind: str, value: str, parent: Asset | str | None = None, /, *, source: str = "", **data: Any) -> Asset:
        """Adds an asset, or enriches the one that is already known."""
        value = clean(value, 2000)
        key = f"{kind}:{value}"
        asset = self.result.assets.get(key)
        fresh = asset is None
        if asset is None:
            asset = Asset(kind, value, parent.key if isinstance(parent, Asset) else parent)
            if len(self.result.assets) >= MAX_ASSETS:
                self.scan.overflow(self.name)
                return asset
            self.result.assets[key] = asset
            self.scan.index[kind].append(asset)
            self.scan.pulse()
            self.state.assets += 1
        elif asset.parent is None and parent and key != self.root:
            asset.parent = parent.key if isinstance(parent, Asset) else parent
        changed = fresh
        origin = f"{self.name}/{source}" if source else self.name
        if origin not in asset.sources:
            asset.sources.add(origin)
        if data.get("status") or asset.data.get("status"):  # left out by one module, visited by another
            asset.data.pop("skipped", None)
            data.pop("skipped", None)
        for name, new in data.items():
            old = asset.data.get(name)
            if new is None or new in ("", [], {}) or new == old:
                continue
            if isinstance(old, list) and isinstance(new, list):
                new = old + [x for x in new if x not in old]
                if new == old:
                    continue
            elif isinstance(old, dict) and isinstance(new, dict):
                new = {**old, **new}
            asset.data[name] = new
            changed = True
        if changed:
            self.scan.emit({"type": "asset", "asset": asset, "new": fresh})
        return asset

    def link(self, a: Asset | str, relation: str, b: Asset | str) -> None:
        self.result.links.add((a.key if isinstance(a, Asset) else a, relation, b.key if isinstance(b, Asset) else b))

    def find(
        self, id: str, asset: Asset | str, evidence: object = "", /, *, severity: Severity | None = None, confidence: str = "firm", **vars: Any
    ) -> None:
        """Reports a finding from the catalogue."""
        from aurecon.core.findings import CATALOGUE

        entry = CATALOGUE[id]
        level = entry.severity if severity is None else severity
        safe = {k: clean(v, 400) if isinstance(v, str) else v for k, v in vars.items()}
        finding = Finding(id, level, asset.key if isinstance(asset, Asset) else asset, self.name, clean(evidence, 1200), safe, confidence)
        if finding.key not in self.result.findings:
            self.result.findings[finding.key] = finding
            self.state.findings += 1
            self.scan.emit({"type": "finding", "finding": finding})

    # ---- progress ----------------------------------------------------------

    def progress(self, done: int, total: int = 0, note: str = "") -> None:
        total = total or self.state.total
        self.state.done, self.state.total = done, max(total, done) if total else 0  # the goal can move while working
        if note:
            self.state.note = note
        self.scan.emit({"type": "module", "module": self.state})

    def note(self, text: str) -> None:
        self.state.note = clean(text, 120)
        self.scan.emit({"type": "module", "module": self.state})

    def log(self, level: str, message: str) -> None:
        """level: info, warn or error."""
        self.scan.log(level, self.name, message)

    def key(self, service: str) -> str:
        return self.cfg.key(service)


class Scan:
    def __init__(
        self,
        target: str,
        kind: str = "web",
        *,
        profile: Profile | None = None,
        cfg: Config | None = None,
        options: dict[str, Any] | None = None,
        only: Iterable[str] = (),
        extra: Iterable[str] = (),
        skip: Iterable[str] = (),
        contact: Contact | None = None,
        listeners: Iterable[Listener] = (),
    ) -> None:
        self.cfg = cfg or Config.load()
        self.profile = profile or PROFILES["standard"]
        self.options = dict(options or {})
        self.only, self.extra, self.skip = list(only), list(extra), list(skip)
        self.contact = self.profile.contact if contact is None else contact
        told = {k: v for k, v in self.options.items() if k != "headers"}  # those may hold a session
        self.result = ScanResult(target, kind, self.profile.name, version=__version__, options=told)
        self.root = {"web": "domain", "ip": "ip", "net": "netblock", "wifi": "host", "lan": "host"}.get(kind, kind) + f":{target}"
        self.listeners: list[Listener] = list(listeners)
        self.shared: dict[str, Any] = {}  # bulky intermediate data that is not part of the result
        self.modules: dict[str, Module] = select(kind, self.profile.level, self.contact, self.only, self.extra, self.skip)
        for name in self.modules:
            self.result.modules[name] = ModuleState(name)
        self.scope = Scope(target, self.options.get("include", ()), self.options.get("exclude", ()))
        self.engine = Engine()
        self.index: dict[str, list[Asset]] = defaultdict(list)  # by kind and by channel
        self.ready: dict[str, asyncio.Event] = {}
        self.change = asyncio.Event()
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self._full = False
        self._stopping = False

    # ---- events ------------------------------------------------------------

    def emit(self, event: Event) -> None:
        for listener in self.listeners:
            listener(event)

    def log(self, level: str, module: str, message: str) -> None:
        entry = (time.time(), level, module, clean(message, 500))
        self.result.log.append(entry)
        self.emit({"type": "log", "log": entry})

    def overflow(self, module: str) -> None:
        if not self._full:
            self._full = True
            self.log("warn", module, tr("stopped recording after {count} assets", count=MAX_ASSETS))

    def pulse(self) -> None:
        """Wakes every module that waits for new assets."""
        self.change.set()
        self.change = asyncio.Event()

    # ---- control -----------------------------------------------------------

    def cancel(self) -> None:
        """Stops everything; what was found so far is kept."""
        self._stopping = True
        for task in self._tasks.values():
            task.cancel()

    def skip_module(self, name: str) -> None:
        if task := self._tasks.get(name):
            task.cancel()

    # ---- running -----------------------------------------------------------

    async def _module(self, module: Module) -> None:
        state = self.result.modules[module.name]
        try:
            for dep in module.after:
                if dep in self.ready:
                    await self.ready[dep].wait()
            state.status, state.started = "running", time.time()
            self.emit({"type": "module", "module": state})
            await module.run(Context(self, module.name))
            state.status = "done"
        except asyncio.CancelledError:
            state.status = "cancelled" if self._stopping else "skipped"
        except Exception as e:
            state.status = "failed"
            state.note = clean(f"{type(e).__name__}: {e}", 160)
            where = traceback.extract_tb(e.__traceback__)[-1]
            self.log("error", module.name, f"{state.note} ({where.name}, {where.filename.rsplit('/', 1)[-1]}:{where.lineno})")
        finally:
            state.finished = time.time()
            self.ready[module.name].set()
            self.pulse()
            self.emit({"type": "module", "module": state})

    async def run(self) -> ScanResult:
        r = self.result
        plain = str(self.options.get("url", "")).startswith("http://") or is_private_target(r.target)
        self.http = Http(self.cfg, self.scope, headers=self.options.get("headers"), plain=plain)
        self.dns = Resolver(self.cfg, self.http)
        self.http.dns = self.dns
        if broken := self.http.proxies.broken:
            self.log("error", "scan", tr("cannot use the proxy {proxy}; write http://127.0.0.1:8080 or socks5://127.0.0.1:1080", proxy=broken.rpartition("@")[2]))
        elif self.cfg.get("network.proxy"):
            self.log("info", "scan", tr("the proxy carries web requests and TLS; DNS and port scans go out directly"))
        if session := ", ".join(k for k in self.http.extra if PRIVATE.search(k)):
            if r.kind == "net":
                self.log("warn", "scan", tr("{names}: not sent, because a network is not one host", names=session))
            else:
                self.log("info", "scan", tr("{names}: sent to {host} only", names=session, host=r.target if plain else f"https://{r.target}"))
        kind, value = self.root.split(":", 1)
        r.assets[self.root] = Asset(kind, value, sources={"input"})
        self.index[kind].append(r.assets[self.root])
        self.emit({"type": "start", "result": r})
        self.ready = {name: asyncio.Event() for name in self.modules}
        self._tasks = {name: asyncio.create_task(self._module(m), name=name) for name, m in self.modules.items()}
        limit = float(self.options.get("max_time") or 0)
        try:
            pending = set(self._tasks.values())
            _, pending = await asyncio.wait(pending, timeout=limit or None) if pending else (None, set())
            if pending:
                self.log("warn", "scan", tr("time limit reached"))
                self.cancel()
                await asyncio.wait(pending)
        except asyncio.CancelledError:
            self.cancel()
            await asyncio.gather(*self._tasks.values(), return_exceptions=True)
        finally:
            await self.dns.close()
            await self.http.close()
            r.finished = time.time()
            r.status = "cancelled" if self._stopping else "done"
            self.emit({"type": "done", "result": r})
        return r


def shuffled(items: list[Any]) -> list[Any]:
    """Spreads the load instead of hammering one host from top to bottom."""
    out = list(items)
    random.shuffle(out)
    return out


def scratch() -> str:
    """A private folder for temporary files."""
    import tempfile

    return tempfile.mkdtemp(prefix="scan-", dir=paths.ensure(paths.cache_dir()))
