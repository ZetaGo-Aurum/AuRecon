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
import http.server
import importlib.util
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from aurecon import demo
from aurecon.core.engine import Engine
from aurecon.core.i18n import set_language
from aurecon.core.models import ScanResult
from aurecon.core.profiles import PROFILES
from aurecon.core.scan import Scan

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module", autouse=True)
def own_home(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Settings, history and permissions of one test file never reach the next."""
    before = os.environ["AURECON_HOME"]
    os.environ["AURECON_HOME"] = str(tmp_path_factory.mktemp("aurecon"))
    yield
    os.environ["AURECON_HOME"] = before


@pytest.fixture(autouse=True)
def english() -> None:
    set_language("en")


def script(name: str) -> ModuleType:
    """One of the maintainers' tools in scripts/ or packaging/."""
    path = next((p for p in (ROOT / "scripts" / f"{name}.py", ROOT / "packaging" / f"{name}.py") if p.exists()), None)
    if not path:
        pytest.skip("only in a checkout")
    spec = importlib.util.spec_from_file_location(f"aurecon_{name}", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Shell:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.env = {**os.environ, "AURECON_HOME": str(home), "PYTHONPATH": str(ROOT / "src"), "AURECON_LANG": "en", "PYTHONUTF8": "1"}

    def __call__(self, *args: str, stdin: str = "", code: int = 0, lang: str = "en") -> str:
        done = subprocess.run([sys.executable, "-m", "aurecon", *args], input=stdin, capture_output=True, text=True, timeout=90, env={**self.env, "AURECON_LANG": lang}, cwd=self.home, encoding="utf-8")
        assert done.returncode == code, f"{args}: {done.returncode}\n{done.stdout}\n{done.stderr}"
        assert "Traceback" not in done.stderr, done.stderr
        self.err = done.stderr
        return done.stdout


@pytest.fixture(scope="module")
def sh(tmp_path_factory: pytest.TempPathFactory) -> Shell:
    return Shell(tmp_path_factory.mktemp("home"))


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


@pytest.fixture
def slow() -> Iterator[str]:
    """A site that takes its time, so there is something to interrupt."""

    class Slow(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            time.sleep(0.6)
            now = int(time.time() * 1000)
            body = b"".join(b"<a href=/a%d>x</a>" % (now + i) for i in range(9))
            self.send_response(200)
            self.send_header("content-type", "text/html")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    server.daemon_threads = True
    server.handle_error = lambda *_: None  # type: ignore[method-assign]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()


needs_engine = pytest.mark.skipif(not Engine().native, reason="aurecon-engine is not built")
