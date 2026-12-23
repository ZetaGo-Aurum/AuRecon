# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Opens a page or a file in the browser, where there is one."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path

from aurecon.core import paths


def open_url(target: str | Path) -> bool:
    """False when this machine has no screen to show it on."""
    if paths.is_termux():
        tool = shutil.which("termux-open" if isinstance(target, Path) else "termux-open-url")
        if tool:
            subprocess.Popen([tool, str(target)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return bool(tool)
    if sys.platform.startswith("linux") and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or shutil.which("wslview")):
        return False  # webbrowser would start a text browser in this terminal
    return webbrowser.open(target.resolve().as_uri() if isinstance(target, Path) else target)
