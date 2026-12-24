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
from pathlib import Path

import pytest

from aurecon import __version__

from .conftest import ROOT, Shell, script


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


def test_one_target_of_a_list_does_not_stop_the_others(sh: Shell, shop: str, slow: str) -> None:
    out = sh(slow, f"{shop}/", "-p", "quick", "--only", "crawl", "--max-time", "2")
    assert "Toko Emas" in out and [r["status"] for r in json.loads(sh("scans", "--json"))[:2]] == ["done", "cancelled"], "a time limit ends its own scan only"
    out = sh("tls", "-", "--skip", "ports", "-o", "r.json", "-q", stdin=f"n/a\nbudi@toko-emas.example\n{shop}/\n{shop}/api\n", code=2)
    assert "'n/a'" in sh.err and "budi@toko-emas.example: 'tls'" in sh.err
    port = shop.rsplit(":", 1)[1]
    assert sorted(p.name for p in sh.home.glob("r-*.json")) == [f"r-http-127.0.0.1-{port}-api.json", f"r-http-127.0.0.1-{port}.json"]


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


def test_a_short_token_opens_no_door(sh: Shell) -> None:
    done = subprocess.run([sys.executable, "-m", "aurecon", "serve", "--port", "0", "--no-open"], capture_output=True, text=True, timeout=30, env={**sh.env, "AURECON_TOKEN": "short"}, cwd=sh.home)
    assert done.returncode == 1 and "16" in done.stderr and "Traceback" not in done.stderr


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


def test_every_file_names_the_same_version(sh: Shell) -> None:
    tool = script("version")
    assert set(tool.versions().values()) == {__version__}
    assert f"\n## {__version__} " in (ROOT / "CHANGELOG.md").read_text("utf-8")
    assert __version__ in sh("--version")
