# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Where AuRecon keeps its files. Works the same from any directory."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from platformdirs import PlatformDirs

_dirs = PlatformDirs("aurecon", appauthor=False, roaming=False)


def _override(name: str) -> Path | None:
    base = os.environ.get("AURECON_HOME")
    return Path(base).expanduser() / name if base else None


def config_dir() -> Path:
    return _override("config") or Path(_dirs.user_config_dir)


def data_dir() -> Path:
    return _override("data") or Path(_dirs.user_data_dir)


def cache_dir() -> Path:
    return _override("cache") or Path(_dirs.user_cache_dir)


def package_data() -> Path:
    return Path(__file__).resolve().parent.parent / "data"


def ensure(path: Path) -> Path:
    """Creates a private directory: scan results are nobody else's business."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            path.chmod(0o700)
        except OSError:
            pass
    return path


def is_termux() -> bool:
    return "com.termux" in os.environ.get("PREFIX", "") or Path("/data/data/com.termux").exists()


def is_root() -> bool:
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0


def platform_name() -> str:
    if is_termux():
        return "android"
    return {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux" if sys.platform.startswith("linux") else sys.platform)
