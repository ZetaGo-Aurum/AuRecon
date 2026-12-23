# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Nobody is scanned actively without a yes."""

from __future__ import annotations

from pathlib import Path

import pytest

from aurecon.core import legal
from aurecon.core.models import Contact
from aurecon.core.plan import Plan, read_options
from aurecon.core.profiles import PROFILES
from aurecon.core.targets import TargetError


@pytest.fixture(autouse=True)
def nobody_said_yes_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AURECON_HOME", str(tmp_path))


def contacts(plan: Plan) -> set[Contact]:
    return {m.contact for m in plan.modules().values()}


def test_active_scan_of_a_stranger_asks_and_no_means_no() -> None:
    plan = Plan.make("example.org", PROFILES["deep"])
    assert plan.needs_permission and "example.org" in plan.question
    plan.soften()
    assert Contact.ACTIVE not in contacts(plan) and plan.modules()
    assert plan.scan().contact == Contact.LIGHT


def test_yes_is_written_down_for_the_whole_domain() -> None:
    plan = Plan.make("shop.example.net", PROFILES["standard"])
    assert plan.needs_permission
    plan.allow("test")
    assert legal.is_authorised("www.example.net") and not legal.is_authorised("example.com")
    assert not Plan.make("api.example.net", PROFILES["standard"]).needs_permission
    assert legal.revoke("example.net") and Plan.make("example.net", PROFILES["standard"]).needs_permission


def test_the_local_network_asks_every_time_and_no_means_only_looking() -> None:
    plan = Plan.make("lan", PROFILES["standard"])
    assert plan.needs_permission
    plan.allow("test")
    again = Plan.make("lan", PROFILES["standard"])
    assert again.needs_permission
    again.soften()
    assert again.contact == Contact.PASSIVE


@pytest.mark.parametrize("target", ["127.0.0.1", "http://localhost:8080/", "192.168.1.10", "10.0.0.0/28"])
def test_private_targets_need_no_question(target: str) -> None:
    assert not Plan.make(target, PROFILES["standard"]).needs_permission


def test_nobody_asked_means_nobody_said_yes() -> None:
    plan = Plan.make("example.org", PROFILES["standard"], only=["whois"])
    assert not plan.needs_permission and plan.contact == Contact.LIGHT


def test_quick_and_passive_never_ask() -> None:
    for name in ("passive", "quick"):
        plan = Plan.make("example.org", PROFILES[name])
        assert not plan.needs_permission and max(contacts(plan)) <= PROFILES[name].contact


@pytest.mark.parametrize("bad", [{"only": ["nope"]}, {"skip": ["nope"]}, {"only": ["wifi"]}])
def test_wrong_modules_are_refused(bad: dict[str, list[str]]) -> None:
    with pytest.raises(TargetError):
        Plan.make("example.org", PROFILES["quick"], **bad)  # type: ignore[arg-type]


def test_options() -> None:
    got = read_options({"header": ["Cookie: a=b: c", "X-Test:1"], "ports": "80, 443,8000-9000", "exclude": ["/logout"], "pages": 5, "names_file": None})
    assert got == {"headers": {"Cookie": "a=b: c", "X-Test": "1"}, "port_list": "80,443,8000-9000", "exclude": ["/logout"], "pages": 5}
    assert read_options({"ports": "top100"}) == {"ports": 100} and read_options({"ports": "all"}) == {"port_list": "1-65535"}


@pytest.mark.parametrize("bad", [{"header": ["nonsense"]}, {"header": ["A: b\r\nX: y"]}, {"ports": "0"}, {"ports": "90-80"}, {"ports": "http"}, {"ports": "topten"}, {"ports": "70000"}])
def test_wrong_options_are_refused(bad: dict[str, object]) -> None:
    with pytest.raises(TargetError):
        read_options(bad)
