# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Consent, the law behind it, and the permission record.

Active modules send many requests, which is only lawful with the owner's
permission. AuRecon asks once per target and keeps a dated note of the answer,
which also helps when a report has to show that the work was authorised.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from aurecon.core import laws, paths, region
from aurecon.core.config import Config
from aurecon.core.i18n import T, tr
from aurecon.core.targets import Target, is_private_target, registrable

NOTICE = T("AuRecon is for systems you own or have written permission to test, and for public information used lawfully. Testing others without permission is a crime in most countries. You are responsible for how you use it.")

QUESTION = T("Do you own {target}, or have permission to test it actively?")


def law(cfg: Config, target: Target | None = None) -> str:
    """Which law forbids it without permission: where the target is, and where the user is."""
    found = laws.reminder(laws.country_of(target) if target else "", region.home(cfg))
    return tr("The law: {laws}", laws=found) if found else ""


def _file() -> Path:
    return paths.data_dir() / "permissions.jsonl"


def subject(target: str) -> str:
    return registrable(target) if not is_private_target(target) else target


def is_authorised(target: str) -> bool:
    if target == "local":
        return False  # today's network is not yesterday's: ask every time
    if is_private_target(target):
        return True
    wanted = subject(target)
    try:
        lines = _file().read_text("utf-8").splitlines()
    except OSError:
        return False
    for line in lines:
        try:
            if json.loads(line).get("target") == wanted:
                return True
        except (ValueError, AttributeError):
            continue
    return False


def record(target: str, how: str) -> None:
    """Notes that the user said they may test this target."""
    path = _file()
    paths.ensure(path.parent)
    entry = {"target": subject(target), "confirmed": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "how": how}
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def revoke(target: str) -> bool:
    path, wanted = _file(), subject(target)
    try:
        lines = path.read_text("utf-8").splitlines()
    except OSError:
        return False
    kept = [x for x in lines if x.strip() and json.loads(x).get("target") != wanted]
    path.write_text("".join(f"{x}\n" for x in kept), "utf-8")
    return len(kept) != len(lines)
