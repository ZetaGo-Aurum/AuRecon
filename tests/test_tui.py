# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The interactive screen, driven by its keys and buttons."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("textual")
from textual.pilot import Pilot
from textual.widgets import Button, DataTable, Input, Static, TabbedContent

from aurecon.core.config import Config
from aurecon.core.models import Contact, ScanResult
from aurecon.core.scan import Scan
from aurecon.core.store import Store
from aurecon.ui.app import Ask, AuReconApp, Details, Guide, Home, SaveReport, ScanScreen, Settings, Structure

Play = Callable[[AuReconApp, "Pilot[None]"], Awaitable[None]]


def drive(play: Play, size: tuple[int, int] = (112, 34)) -> None:
    async def run() -> None:
        app = AuReconApp()
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await play(app, pilot)

    asyncio.run(run())


async def until(pilot: Pilot[None], true: Callable[[], object]) -> None:
    for _ in range(300):
        if true():
            return
        await pilot.pause(0.05)
    raise AssertionError(f"never happened; on screen: {pilot.app.screen}")


@pytest.fixture
def agreed() -> Iterator[None]:
    cfg = Config.load()
    cfg.set("legal.accepted", True)
    cfg.save()
    yield
    cfg.unset("legal.accepted")
    cfg.save()


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[Scan]:
    """Scans that would have run; nothing leaves this machine."""
    seen: list[Scan] = []

    async def run(self: Scan) -> ScanResult:
        seen.append(self)
        self.result.finished, self.result.status = self.result.started, "done"
        return self.result

    monkeypatch.setattr(Scan, "run", run)
    return seen


def test_notice_and_permission_come_first(started: list[Scan]) -> None:
    async def play(app: AuReconApp, pilot: Pilot[None]) -> None:
        await pilot.press(*"example.org", "enter")
        await until(pilot, lambda: isinstance(app.screen, Ask))
        assert "written permission" in str(app.screen.query(Static).last().render())
        await pilot.press("n")
        await until(pilot, lambda: isinstance(app.screen, Home))
        assert not started and not Config.load().get("legal.accepted")

        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Ask))
        await pilot.press("y")
        await until(pilot, lambda: isinstance(app.screen, Ask) and app.screen.is_current and Config.load().get("legal.accepted"))
        await until(pilot, lambda: "example.org" in str([s.render() for s in app.screen.query(Static)]))
        await pilot.press("n")
        await until(pilot, lambda: started)
        assert started[0].contact == Contact.LIGHT and all(m.contact < Contact.ACTIVE for m in started[0].modules.values())

    drive(play)


@pytest.mark.usefixtures("agreed")
def test_buttons_for_wifi_and_network(started: list[Scan]) -> None:
    async def play(app: AuReconApp, pilot: Pilot[None]) -> None:
        app.screen.query_one("#wifi", Button).press()
        await until(pilot, lambda: started)
        assert started[0].result.kind == "wifi"
        await until(pilot, lambda: isinstance(app.screen, ScanScreen))
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Home))
        app.screen.query_one("#lan", Button).press()
        await until(pilot, lambda: isinstance(app.screen, Ask))
        assert app.focused and app.focused.id == "no", "a stray Enter must not start anything"
        await pilot.press("enter")
        await until(pilot, lambda: len(started) == 2)
        assert started[1].result.kind == "lan" and started[1].contact == Contact.PASSIVE

    drive(play)


@pytest.mark.usefixtures("agreed")
def test_a_whole_scan(shop: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)

    async def play(app: AuReconApp, pilot: Pilot[None]) -> None:
        app.screen.query_one("#target", Input).value = f"{shop}/"
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, ScanScreen))
        screen = app.screen
        assert isinstance(screen, ScanScreen)
        await until(pilot, lambda: not screen.running)
        await pilot.pause(0.1)
        r = screen.result
        assert r.status == "done" and len(r.findings) > 20
        tree = screen.query_one(Structure)
        assert "127.0.0.1" in str(tree.root.label) and tree.root.children

        await pilot.press("2")
        findings = screen.query_one("#findings", DataTable)
        await until(pilot, lambda: findings.has_focus)
        assert findings.row_count == len(r.findings)
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, Details))
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is screen)

        await pilot.press("slash")
        await until(pilot, lambda: isinstance(app.focused, Input))
        await pilot.press(*"laporan.pdf")
        table = screen.query_one("#assets", DataTable)
        await until(pilot, lambda: 0 < table.row_count < 10)
        assert screen.query_one("#tabs", TabbedContent).active == "things"
        await pilot.press("escape")
        assert app.screen is screen, "Escape leaves the text field first"

        await pilot.press("r")
        await until(pilot, lambda: isinstance(app.screen, SaveReport))
        app.screen.query_one("#file", Input).value = "out.md"
        await pilot.press("enter")
        await until(pilot, lambda: app.screen is screen and (tmp_path / "out.md").exists())

        await until(pilot, lambda: Store().load(r.id))
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Home))
        recent = app.screen.query_one("#recent", DataTable)
        await until(pilot, lambda: r.id in {str(k.value) for k in recent.rows})
        recent.focus()
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, ScanScreen) and app.screen.result.id == r.id)
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Home))
        recent.focus()
        await pilot.press("delete")
        await until(pilot, lambda: isinstance(app.screen, Ask))
        await pilot.press("y")
        await until(pilot, lambda: isinstance(app.screen, Home) and Store().load(r.id) is None)

    drive(play)


@pytest.mark.usefixtures("agreed")
def test_stopping_and_skipping(shop: str) -> None:
    async def play(app: AuReconApp, pilot: Pilot[None]) -> None:
        app.screen.query_one("#target", Input).value = f"{shop}/"
        await pilot.press("enter")
        await until(pilot, lambda: isinstance(app.screen, ScanScreen))
        screen = app.screen
        assert isinstance(screen, ScanScreen)
        await until(pilot, lambda: any(m.status == "running" for m in screen.result.modules.values()))
        await pilot.press("s")
        await until(pilot, lambda: any(m.status == "skipped" for m in screen.result.modules.values()))
        await pilot.press("c")
        await until(pilot, lambda: not screen.running)
        assert screen.result.status in ("cancelled", "done")

    drive(play)


@pytest.mark.parametrize("size", [(112, 34), (44, 24)])
def test_settings_and_guide(size: tuple[int, int]) -> None:
    async def play(app: AuReconApp, pilot: Pilot[None]) -> None:
        await pilot.press("f2")
        await until(pilot, lambda: isinstance(app.screen, Settings))
        field: Any = next(i for i in app.screen.query(Input) if i.id and "rps" in i.id)
        field.value = "9"
        await pilot.press("ctrl+s")
        await until(pilot, lambda: Config.load().get("scan.rps") == 9)
        await until(pilot, lambda: isinstance(app.screen, Home))
        await pilot.press("f1")
        await until(pilot, lambda: isinstance(app.screen, Guide))
        await pilot.press("escape")
        await until(pilot, lambda: isinstance(app.screen, Home))

    drive(play, size)
    cfg = Config.load()
    cfg.unset("scan.rps")
    cfg.save()


def test_wrong_target_says_so() -> None:
    async def play(app: AuReconApp, pilot: Pilot[None]) -> None:
        await pilot.press(*"???")
        assert app.screen.query_one("#hint").has_class("-wrong")
        await pilot.press("enter")
        await pilot.pause(0.2)
        assert isinstance(app.screen, Home)

    drive(play)
