# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The web interface: shut for strangers, and the same rules as the command line."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("starlette")
pytest.importorskip("httpx")
from starlette.testclient import TestClient

from aurecon.core import paths
from aurecon.core.config import Config
from aurecon.core.models import Contact
from aurecon.guide import HERE
from aurecon.web.server import MOST_RUNNING, Desk, listen, make_app

TOKEN = "a-token-for-the-test"
WRITE = {"X-AuRecon": "1"}


@pytest.fixture
def desk() -> Desk:
    return Desk()


@pytest.fixture
def stranger(desk: Desk) -> Iterator[TestClient]:
    with TestClient(make_app(TOKEN, desk=desk), base_url="http://127.0.0.1:7979", follow_redirects=False) as c:
        yield c


@pytest.fixture
def owner(stranger: TestClient) -> TestClient:
    answer = stranger.get("/", params={"token": TOKEN})
    assert answer.status_code == 303 and answer.headers["location"] == "/"
    cookie = answer.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and TOKEN not in cookie
    return stranger


@pytest.fixture
def agreed() -> Iterator[None]:
    cfg = Config.load()
    cfg.set("legal.accepted", True)
    cfg.save()
    yield
    cfg.unset("legal.accepted")
    cfg.save()


def finish(c: TestClient, ref: str) -> dict[str, Any]:
    for _ in range(300):
        scan: dict[str, Any] = c.get(f"/api/scans/{ref}").json()
        if not scan["running"]:
            return scan
        time.sleep(0.1)
    raise AssertionError("the scan does not end")


# ---- who may come in ---------------------------------------------------------------


def test_strangers_see_only_the_door(stranger: TestClient) -> None:
    door = stranger.get("/")
    assert door.status_code == 401 and "Token" in door.text and "/app.js" not in door.text
    for path in ("/app.js", "/api/state", "/api/settings", "/api/scans/aaaaaaaaaaaa", "/nowhere"):
        assert stranger.get(path).status_code == 401, path
    assert stranger.get("/", params={"token": "wrong"}).status_code == 401
    assert stranger.post("/api/scans", json={}, headers=WRITE).status_code == 401


def test_the_address_in_the_manual_is_the_real_one(stranger: TestClient) -> None:
    pages = sorted(HERE.glob("*/05-screens.md"))
    assert pages
    for page in pages:
        address = re.search(r"`http://127\.0\.0\.1:7979(/[^`]+)`", page.read_text("utf-8"))
        assert address and stranger.get(address[1].replace("...", TOKEN)).status_code == 303, page.parent.name


def test_scripts_use_the_token_as_bearer(stranger: TestClient) -> None:
    assert stranger.get("/api/state", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert stranger.get("/api/state", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert stranger.get("/api/state", headers={"Authorization": f"Basic {TOKEN}"}).status_code == 401


def test_other_host_names_are_refused(owner: TestClient) -> None:
    for host, status in (("evil.example:7979", 421), ("127.0.0.1.evil.example", 421), ("", 421), ("localhost:7979", 200), ("[::1]:7979", 200)):
        assert owner.get("/api/state", headers={"Host": host, "Authorization": f"Bearer {TOKEN}"}).status_code == status, host


def test_other_sites_cannot_press_buttons(owner: TestClient) -> None:
    assert owner.post("/api/practice").status_code == 403
    assert owner.post("/api/practice", headers={**WRITE, "Origin": "https://evil.example"}).status_code == 403
    assert owner.post("/api/practice", headers={**WRITE, "Origin": "http://127.0.0.1:7979"}).status_code == 200


def test_every_answer_is_guarded(owner: TestClient) -> None:
    for path in ("/", "/app.css", "/theme.css", "/icon.svg", "/api/state", "/api/nowhere"):
        headers = owner.get(path).headers
        assert "default-src 'none'" in headers["content-security-policy"] and "unsafe" not in headers["content-security-policy"], path
        assert headers["x-content-type-options"] == "nosniff" and headers["x-frame-options"] == "DENY" and "server" not in headers, path


# ---- starting scans ----------------------------------------------------------------


def test_notice_and_permission_come_first(owner: TestClient, desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    started = []
    monkeypatch.setattr(desk, "begin", lambda scan, upload=None: started.append(scan) or "aaaaaaaaaaaa")
    wish: dict[str, Any] = {"target": "example.org", "profile": "standard"}
    first = owner.post("/api/scans", json=wish, headers=WRITE)
    assert first.status_code == 428 and first.json()["ask"] == "agreed" and not Config.load().get("legal.accepted")
    second = owner.post("/api/scans", json={**wish, "agreed": True}, headers=WRITE)
    assert second.status_code == 428 and second.json()["ask"] == "permission" and "example.org" in second.json()["text"]
    assert not started
    assert owner.post("/api/scans", json={**wish, "permission": "no"}, headers=WRITE).status_code == 201
    assert started[-1].contact == Contact.LIGHT and all(m.contact < Contact.ACTIVE for m in started[-1].modules.values())
    assert owner.post("/api/scans", json={**wish, "permission": "yes"}, headers=WRITE).status_code == 201
    assert started[-1].contact == Contact.ACTIVE


@pytest.mark.usefixtures("agreed")
@pytest.mark.parametrize("wish", [{"target": ""}, {"target": "???"}, {"target": "example.org", "profile": "huge"}, {"target": "127.0.0.1", "header": "nonsense"}, {"target": "127.0.0.1", "skip": ["nope"]}, {"target": "127.0.0.1", "rps": "fast"}, {"target": "/etc/passwd"}, {"target": "/etc/passwd", "kind": "file"}])
def test_nonsense_is_refused(owner: TestClient, desk: Desk, wish: dict[str, Any]) -> None:
    answer = owner.post("/api/scans", json=wish, headers=WRITE)
    assert answer.status_code == 400 and answer.json()["error"] and not desk.runs


def test_bodies_have_a_limit(owner: TestClient) -> None:
    assert owner.post("/api/scans", content=b"x" * 300_000, headers=WRITE).status_code == 413
    assert owner.post("/api/scans", content=b"[1]", headers=WRITE).status_code == 400


@pytest.mark.usefixtures("agreed")
def test_a_whole_scan(owner: TestClient) -> None:
    target = owner.post("/api/practice", headers=WRITE).json()["target"]
    hint = owner.get("/api/detect", params={"target": target, "profile": "quick"}).json()
    assert hint["modules"] > 5 and hint["asks"] is False
    ref = owner.post("/api/scans", json={"target": target, "profile": "quick"}, headers=WRITE).json()["id"]
    assert owner.delete(f"/api/scans/{ref}", headers=WRITE).status_code == 409, "still running"
    scan = finish(owner, ref)
    assert scan["status"] == "done" and scan["grade"] == "F" and {f["severity"] for f in scan["findings"]} >= {"high", "low"}
    assert owner.get(f"/api/scans/{ref}", params={"log": scan["log_end"]}).json()["log"] == []

    tree = owner.get(f"/api/scans/{ref}/tree").json()
    assert tree["kind"] == "domain" and any(c["kind"] == "site" for c in tree["children"])
    page = owner.get(f"/api/scans/{ref}/assets", params={"kind": "url", "q": "/blog", "limit": 1}).json()
    assert page["total"] >= 2 and len(page["rows"]) == 1
    asset = owner.get(f"/api/scans/{ref}/asset", params={"key": page["rows"][0]["key"]}).json()
    assert dict(asset["facts"])["status"] == "200"
    assert owner.get(f"/api/scans/{ref}/asset", params={"key": "url:nope"}).status_code == 404

    for fmt in ("html", "json", "csv", "sarif"):
        report = owner.get(f"/api/scans/{ref}/report.{fmt}")
        assert report.status_code == 200 and "attachment" in report.headers["content-disposition"] and report.headers["content-security-policy"] == "sandbox"
    assert owner.get(f"/api/scans/{ref}/report.exe").status_code == 404

    again = owner.post("/api/scans", json={"target": target, "profile": "quick"}, headers=WRITE).json()["id"]
    finish(owner, again)
    since = owner.get(f"/api/scans/{again}/since").json()
    assert since["id"] == ref and not since["added"] and not since["removed"] and not since["new_findings"]
    assert {r["id"] for r in owner.get("/api/state").json()["recent"]} >= {ref, again}
    assert owner.delete(f"/api/scans/{ref}", headers=WRITE).status_code == 200 and owner.get(f"/api/scans/{ref}").status_code == 404


@pytest.mark.usefixtures("agreed")
def test_stopping_skipping_and_enough_is_enough(owner: TestClient, slow: str) -> None:
    def start() -> Any:
        return owner.post("/api/scans", json={"target": slow, "profile": "quick"}, headers=WRITE)

    ids = [start().json()["id"] for _ in range(MOST_RUNNING)]
    assert start().status_code == 429
    assert {r["id"] for r in owner.get("/api/state").json()["running"]} == set(ids)
    for ref in ids[1:]:
        assert owner.post(f"/api/scans/{ref}/stop").status_code == 403, "only from the page itself"
        assert owner.post(f"/api/scans/{ref}/stop", headers=WRITE).status_code == 200
    assert {finish(owner, ref)["status"] for ref in ids[1:]} == {"cancelled"}

    def until(ready: Callable[[dict[str, Any]], bool]) -> None:
        for _ in range(100):
            if ready(owner.get(f"/api/scans/{ids[0]}").json()):
                return
            time.sleep(0.1)
        raise AssertionError("nothing happens")

    def crawler(scan: dict[str, Any]) -> str:
        return next(str(m["status"]) for m in scan["modules"] if m["name"] == "crawl")

    until(lambda scan: any(k["kind"] == "site" for k in scan["counts"]) and crawler(scan) == "running")
    assert owner.post(f"/api/scans/{ids[0]}/skip/crawl", headers=WRITE).status_code == 200
    until(lambda scan: crawler(scan) == "skipped")
    assert owner.post(f"/api/scans/{ids[0]}/stop", headers=WRITE).status_code == 200
    assert any(k["kind"] == "site" for k in finish(owner, ids[0])["counts"]), "what was found by then stays"
    assert owner.post("/api/scans/000000000000/stop", headers=WRITE).status_code == 200, "nothing to stop is no mistake"
    assert start().status_code == 201


@pytest.mark.usefixtures("agreed")
def test_uploaded_files_leave_no_trace(owner: TestClient) -> None:
    body = b"-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEA\n-----END PRIVATE KEY-----\nhttps://toko-emas.example/rahasia\n"
    ref = owner.post("/api/file", params={"name": "../../etc/catatan;rm -rf.txt"}, content=body, headers=WRITE).json()["id"]
    scan = finish(owner, ref)
    assert scan["target"] == "catatan_rm -rf.txt" and scan["status"] == "done"
    everything = json.dumps([scan, owner.get(f"/api/scans/{ref}/assets").json()])
    assert "toko-emas.example" in everything and "uploads" not in everything
    assert not list((paths.cache_dir() / "uploads").iterdir())


def test_pictures_only_from_the_picture_folder(owner: TestClient, desk: Desk, tmp_path: Path) -> None:
    from aurecon.core.models import Asset, ScanResult

    secret = tmp_path / "secret.png"
    secret.write_bytes(b"secret")
    folder = paths.data_dir() / "shots" / "cccccccccccc"
    folder.mkdir(parents=True)
    (folder / "0.png").write_bytes(b"picture")
    r = ScanResult("x.example", "web", id="cccccccccccc")
    for name, path in (("a", folder / "0.png"), ("b", secret), ("c", folder / ".." / ".." / ".." / "x.png")):
        a = Asset("site", name, data={"screenshot": str(path)})
        r.assets[a.key] = a
    desk.shelf[r.id] = r
    got = {n: owner.get(f"/api/scans/{r.id}/shot", params={"key": f"site:{n}"}) for n in "abc"}
    assert got["a"].content == b"picture" and got["b"].status_code == got["c"].status_code == 404


# ---- settings and the rest -----------------------------------------------------------


def test_keys_go_in_but_never_out(owner: TestClient) -> None:
    assert owner.put("/api/settings", json={"keys.shodan": "very-secret-key", "scan.rps": 7, "general.theme": "rose-gold"}, headers=WRITE).status_code == 200
    answer = owner.get("/api/settings")
    table = {s["name"]: s for s in answer.json()}
    assert "very-secret-key" not in answer.text and table["keys.shodan"]["set"] and table["scan.rps"]["value"] == 7
    assert "#FFC2B0" in owner.get("/theme.css").text
    assert owner.put("/api/settings", json={"keys.shodan": " ", "scan.rps": 0, "general.theme": "gold"}, headers=WRITE).status_code == 200
    assert not Config.load().get("keys.shodan")
    for bad in ({"legal.accepted": True}, {"nope": 1}, {"scan.rps": "many"}, {"general.theme": "lead"}):
        assert owner.put("/api/settings", json=bad, headers=WRITE).status_code == 400, bad


def test_guide_and_modules(owner: TestClient) -> None:
    topics = owner.get("/api/guide").json()
    assert topics and all("<h1>" in owner.get(f"/api/guide/{t['name']}").json()["html"] for t in topics)
    assert owner.get("/api/guide/..%2F..%2Fserver").status_code == 404
    assert {"crawl", "wifi", "phone"} <= {m["name"] for m in owner.get("/api/modules").json()}


def test_the_page_loads_only_its_own_files(owner: TestClient) -> None:
    page = owner.get("/").text
    for address in re.findall(r'(?:src|href)="([^"]+)"', page):
        assert address.startswith("/") and owner.get(address).status_code == 200


def test_ports() -> None:
    first = listen("127.0.0.1", 0)
    port = first.getsockname()[1]
    first.listen()
    with pytest.raises(OSError):
        listen("127.0.0.1", port)
    first.close()
