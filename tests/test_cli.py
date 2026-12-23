# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The command line as a user or a script sees it: output, exit codes, languages."""

from __future__ import annotations

import http.server
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

SRC = str(Path(__file__).resolve().parent.parent / "src")


class Shell:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.env = {**os.environ, "AURECON_HOME": str(home), "PYTHONPATH": SRC, "AURECON_LANG": "en", "PYTHONUTF8": "1"}

    def __call__(self, *args: str, stdin: str = "", code: int = 0, lang: str = "en") -> str:
        done = subprocess.run([sys.executable, "-m", "aurecon", *args], input=stdin, capture_output=True, text=True, timeout=90, env={**self.env, "AURECON_LANG": lang}, cwd=self.home, encoding="utf-8")
        assert done.returncode == code, f"{args}: {done.returncode}\n{done.stdout}\n{done.stderr}"
        assert "Traceback" not in done.stderr, done.stderr
        self.err = done.stderr
        return done.stdout


@pytest.fixture(scope="module")
def sh(tmp_path_factory: pytest.TempPathFactory) -> Shell:
    return Shell(tmp_path_factory.mktemp("home"))


@pytest.fixture(scope="module")
def scanned(sh: Shell, shop: str) -> Shell:
    out = sh(f"{shop}/", "-p", "quick", "-o", "r.html", "-o", "r.json")
    assert "Toko Emas" in out and "/100" in out and "Structure" in out
    assert (sh.home / "r.html").stat().st_size > 50_000
    return sh


def test_help_in_both_languages(sh: Shell) -> None:
    assert "Examples" in sh("--help") and "Contoh" in sh("--help", lang="id") and "Contoh" in sh("--lang", "id")
    assert "Examples" in sh(), "no terminal: help instead of the interactive screen"
    assert "Usage" in sh("scan", "--help") and "Pemakaian" in sh("scan", "--help", lang="id")
    assert sh("--version").startswith("AuRecon 1.")


def test_every_command_explains_itself(sh: Shell) -> None:
    from aurecon.cli import cli

    for name in sorted(cli.commands)[:: 1 if os.environ.get("CI") else 4]:
        assert "Usage" in sh(name, "--help"), name


def test_mistakes_get_an_answer(sh: Shell) -> None:
    sh("subz", "example.org", code=2)
    assert "subs" in sh.err
    for args in (("budi",), ("127.0.0.1", "-p", "huge"), ("127.0.0.1", "-o", "x.exe"), ("127.0.0.1", "--ports", "web"), ("127.0.0.1", "--print", "gold"), ("127.0.0.1", "--no-such"), ("user", "a@b.example"), ("scan",)):
        sh(*args, code=2)
        assert sh.err.strip(), args


def test_scripts_without_a_terminal_need_y(sh: Shell) -> None:
    out = sh("example.invalid", "-p", "standard", "--only", "waf", "--max-time", "5")
    assert "-y" in sh.err + out and not (sh.home / "data" / "permissions.jsonl").exists()


def test_values_for_other_tools(scanned: Shell, shop: str) -> None:
    urls = scanned("crawl", f"{shop}/", "--print", "url").splitlines()
    assert f"{shop}/tentang" in urls and all(u.startswith("http") for u in urls)
    live = scanned("probe", "-", "--print", "live", stdin=f"# comment\n\n{shop}/\n").splitlines()
    assert live == [shop]


def test_json_stream(scanned: Shell, shop: str) -> None:
    events = [json.loads(line) for line in scanned("headers", f"{shop}/", "--json", "--no-save").splitlines()]
    kinds = [e["type"] for e in events]
    assert kinds[0] == "start" and kinds[-1] == "done" and {"asset", "finding", "module"} <= set(kinds)
    assert all(e["title"] for e in events if e["type"] == "finding")


def test_fail_on_is_for_pipelines(scanned: Shell, shop: str) -> None:
    scanned("headers", f"{shop}/", "-q", "--no-save", "--fail-on", "low", code=3)
    scanned("headers", f"{shop}/", "-q", "--no-save", "--fail-on", "critical")


def test_looking_back(scanned: Shell) -> None:
    rows = [r for r in json.loads(scanned("scans", "--json")) if r["target"] == "127.0.0.1"]
    ref = rows[-1]["id"]
    assert "/masuk" in scanned("show", ref, "--tree", "--all")
    assert "/masuk" in scanned("show", ref, "-k", "url")
    assert json.loads(scanned("report", ref, "-f", "json"))["id"] == ref
    scanned("report", ref, "-o", "again.md")
    assert (scanned.home / "again.md").read_text("utf-8").startswith("# AuRecon")
    assert "finding" in scanned("report", ref, "-f", "csv")
    scanned("show", "ffffffffffff", code=1)


def test_settings(sh: Shell) -> None:
    sh("config", "set", "rps", "25")
    assert sh("config", "get", "scan.rps").strip() == "25"
    sh("config", "set", "keys.shodan", stdin="a-very-long-secret-value\n")
    listing = sh("config")
    assert "a-very-long-secret-value" not in listing and "scan.rps" in listing
    if os.name == "posix":
        assert (sh.home / "config" / "config.toml").stat().st_mode & 0o077 == 0
    sh("config", "unset", "rps")
    sh("config", "unset", "shodan")
    assert sh("config", "get", "rps").strip() == "0"
    for args in (("set", "nope", "1"), ("set", "theme", "lead"), ("set", "timeout", "soon"), ("get", "nope")):
        sh("config", *args, code=2)


def test_small_commands(sh: Shell) -> None:
    assert "site:example.org" in sh("dork", "https://www.example.org/x").replace("%3A", ":")
    assert "crawl" in sh("modules", "-k", "web") and "wifi" not in sh("modules", "-k", "web")
    assert "aurecon guide start" in sh("guide") and "Start here" in sh("guide", "1")
    sh("guide", "nope", code=2)
    for name in ("bash", "zsh", "fish"):
        assert "aurecon" in sh("completion", name)
    assert "Jl" not in sh("mac", "00:00:5e:00:53:01", "--no-save")


def test_offline_targets(sh: Shell, tmp_path: Path) -> None:
    out = sh("phone", "+62 812-0000-0000", "-p", "passive", "--no-save")
    assert "Indonesia" in out and "Telkomsel" in out
    secret = tmp_path / "notes.txt"
    secret.write_text("password reset at https://toko-emas.example/reset\nhalo@toko-emas.example\n", "utf-8")
    assert "toko-emas.example" in sh("file", str(secret), "--no-save")
    sh("file", str(tmp_path / "missing"), code=2)


def test_word_lists_from_a_server(sh: Shell, tmp_path: Path) -> None:
    (tmp_path / "words.txt").write_text("".join(f"word{i}\n" for i in range(3000)) + "# no\nword1\n", "utf-8")
    handler = type("H", (http.server.SimpleHTTPRequestHandler,), {"log_message": lambda *_: None, "__init__": lambda self, *a, **k: http.server.SimpleHTTPRequestHandler.__init__(self, *a, directory=str(tmp_path), **k)})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}"
    assert "3000" in sh("data", "fetch", "names", "--url", f"{address}/words.txt")
    assert "3000" in sh("data")
    sh("data", "fetch", "names", "--url", f"{address}/none.txt", code=1)
    assert "3000" in sh("data"), "a failed download keeps the old list"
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


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX signals")
def test_ctrl_c_keeps_what_was_found(sh: Shell, slow: str) -> None:
    p = subprocess.Popen([sys.executable, "-m", "aurecon", slow, "-p", "quick"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=sh.env, cwd=sh.home)
    assert p.stdout
    out = ""
    while "probe" not in out:  # the site is known, the crawler has just begun
        line = p.stdout.readline()
        assert line, p.communicate()
        out += line
    p.send_signal(signal.SIGINT)
    rest, err = p.communicate(timeout=20)
    out += rest
    assert p.returncode == 130 and "Traceback" not in err and "never retrieved" not in err, err
    rows = json.loads(sh("scans", "--json"))
    assert rows[0]["status"] == "cancelled" and rows[0]["counts"].get("site") == 1 and rows[0]["id"] in out
