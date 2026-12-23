# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The suite is offline: it talks to 127.0.0.1 and nothing else."""

from __future__ import annotations

import os
import tempfile

os.environ["AURECON_HOME"] = tempfile.mkdtemp(prefix="aurecon-test-")
os.environ["AURECON_LANG"] = "en"
for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
    os.environ.pop(name, None)

import asyncio
from collections.abc import AsyncIterator, Iterator
from typing import Any

import pytest

from aurecon import demo
from aurecon.core.engine import Engine
from aurecon.core.i18n import set_language
from aurecon.core.models import ScanResult
from aurecon.core.profiles import PROFILES
from aurecon.core.scan import Scan


@pytest.fixture(autouse=True)
def english() -> None:
    set_language("en")


class FakeEngine:
    """Replays canned events, so a test can show a module any network it likes."""

    native, can_syn, info, path = True, False, {}, None

    def __init__(self, events: dict[str, list[dict[str, Any]]]) -> None:
        self.events, self.calls = events, []

    def supports(self, command: str) -> bool:
        return command in self.events

    async def run(self, command: str, options: Any = None, lines: Any = ()) -> AsyncIterator[dict[str, Any]]:
        self.calls.append((command, options or {}, list(lines)))
        for event in self.events.get(command, []):
            yield event
        yield {"t": "end"}

    async def collect(self, command: str, options: Any = None, lines: Any = ()) -> list[dict[str, Any]]:
        return [e async for e in self.run(command, options, lines)]


def scan(target: str, kind: str, profile: str = "standard", engine: Any = None, **kw: Any) -> ScanResult:
    s = Scan(target, kind, profile=PROFILES[profile], **kw)
    if engine:
        s.engine = engine
    return asyncio.run(s.run())


@pytest.fixture(scope="session")
def shop() -> Iterator[str]:
    server = demo.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


needs_engine = pytest.mark.skipif(not Engine().native, reason="aurecon-engine is not built")
