# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Two languages, no key files: both versions of a text live side by side.

`tr("Open ports", "Port terbuka")` returns a plain string right away.
`T("Open ports", "Port terbuka")` can be stored; it becomes a string in the
language that is active when it is shown.
"""

from __future__ import annotations

import locale
import os
from typing import NamedTuple

LANGUAGES = ("en", "id")
_current = "en"


def detect() -> str:
    """The user's language from the environment; English unless Indonesian."""
    for name in ("AURECON_LANG", "LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        value = os.environ.get(name, "")
        if value and value not in ("C", "POSIX", "C.UTF-8"):
            return "id" if value.lower().startswith(("id", "in_")) else "en"
    if os.name == "nt":
        try:
            import ctypes

            code = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
            name = locale.windows_locale.get(code, "")
            return "id" if name.startswith("id") else "en"
        except (AttributeError, OSError):
            pass
    return "en"


def set_language(lang: str) -> str:
    global _current
    _current = lang if lang in LANGUAGES else detect()
    return _current


def language() -> str:
    return _current


def tr(en: str, id: str) -> str:
    return id if _current == "id" else en


class T(NamedTuple):
    en: str
    id: str

    def __str__(self) -> str:
        return self.id if _current == "id" else self.en

    def format(self, **kw: object) -> str:  # type: ignore[override]
        return str(self).format(**kw)
