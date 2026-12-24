# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Which country this computer is in, by its own settings.

A phone number written the local way needs it, and so does the list of laws.
Nothing is asked over the network, and nothing leaves the machine.
"""

from __future__ import annotations

import os
import re
import subprocess
from functools import cache
from pathlib import Path

from aurecon.core.config import Config

_ZONES = ("/usr/share/zoneinfo", "/var/db/timezone/zoneinfo", "/usr/share/lib/zoneinfo")


@cache
def getprop(name: str) -> str:
    """A system property of Android; empty everywhere else."""
    if "ANDROID_ROOT" not in os.environ:
        return ""
    try:
        return subprocess.run(["getprop", name], capture_output=True, text=True, timeout=3).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _windows() -> str:
    if os.name != "nt":
        return ""
    try:
        import ctypes

        name = ctypes.create_unicode_buffer(16)
        ctypes.windll.kernel32.GetUserDefaultGeoName(name, 16)  # type: ignore[attr-defined]
        return name.value
    except (AttributeError, OSError):
        return ""


def _zone() -> str:
    """The time zone, e.g. Asia/Jakarta."""
    if name := os.environ.get("TZ", "").lstrip(":"):
        return name
    try:
        return os.readlink("/etc/localtime").partition("zoneinfo/")[2]
    except OSError:
        pass
    try:
        return Path("/etc/timezone").read_text("utf-8").strip()
    except OSError:
        return ""


def _by_zone() -> str:
    name = _zone()
    for folder in _ZONES if "/" in name else ():
        try:
            lines = Path(folder, "zone.tab").read_text("utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            country, _, rest = line.partition("\t")
            if rest.split("\t")[1:2] == [name]:
                return country
    return ""


def _by_locale() -> str:
    for name in ("LC_ALL", "LC_TELEPHONE", "LC_ADDRESS", "LANG"):
        if m := re.match(r"[a-z]{2,3}_([A-Z]{2})\b", os.environ.get(name, "")):
            return m[1]
    return ""


@cache
def guess() -> str:
    """`ID`, or nothing if the computer does not say."""
    for found in (getprop("gsm.operator.iso-country"), getprop("gsm.sim.operator.iso-country"), _windows(), _by_zone(), _by_locale()):
        code = found.split(",")[0].strip().upper()
        if re.fullmatch(r"[A-Z]{2}", code):
            return code
    return ""


def home(cfg: Config) -> str:
    """The country in the settings, else the one the computer is set to."""
    own = str(cfg.get("general.region")).strip().upper()
    return own if re.fullmatch(r"[A-Z]{2}", own) else guess()
