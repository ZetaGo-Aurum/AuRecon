# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""English in the code, every other language in a file of its own.

`tr("Open ports")` returns the text in the current language right away.
`T("Open ports")` can be stored; it becomes a string in the language that is
active when it is shown. Values go in by name: `tr("{count} pages", count=3)`.

The translations are in `lang/<code>.json`, English text -> translation. A text
that has none appears in English. `scripts/lang.py` finds what is missing.
A translation can follow the number: `{count} Seite{count:|n}` is "1 Seite" and
"3 Seiten", and `{count:one word|another}` chooses between whole words. That
is all `lang/en.json` is for.
"""

from __future__ import annotations

import json
import locale
import os
import re
import string
from collections.abc import Mapping, Sequence
from functools import cache
from pathlib import Path
from typing import Any, NamedTuple

FOLDER = Path(__file__).resolve().parent.parent / "lang"


class Language(NamedTuple):
    name: str  # as its speakers write it
    english: str
    thousands: str = ","
    rtl: bool = False
    one: tuple[str, ...] = ("1",)  # the numbers that take the singular


LANGUAGES: dict[str, Language] = {
    "en": Language("English", "English"),
    "ar": Language("العربية", "Arabic", rtl=True),
    "de": Language("Deutsch", "German", "."),
    "es": Language("Español", "Spanish", "."),
    "fr": Language("Français", "French", "\u00a0", one=("0", "1")),
    "hi": Language("हिन्दी", "Hindi", one=("0", "1")),
    "id": Language("Bahasa Indonesia", "Indonesian", "."),
    "ja": Language("日本語", "Japanese"),
    "ko": Language("한국어", "Korean"),
    "pt": Language("Português", "Portuguese", ".", one=("0", "1")),
    "ru": Language("Русский", "Russian", "\u00a0"),
    "zh": Language("中文", "Chinese"),
}

_current = "en"


class _Filler(string.Formatter):
    """`str.format` that also knows `{count:singular|plural}`. A name without a value stays as it is."""

    def __init__(self, code: str) -> None:
        self.one = LANGUAGES[code].one

    def get_value(self, key: int | str, args: Sequence[Any], kwargs: Mapping[str, Any]) -> Any:
        return kwargs.get(str(key), f"{{{key}}}")

    def format_field(self, value: object, format_spec: str) -> str:
        singular, both, plural = format_spec.partition("|")
        return (singular if str(value) in self.one else plural) if both else format(value, format_spec)


def fill(code: str, text: str, values: Mapping[str, object]) -> str:
    return _Filler(code).vformat(text, (), values)


def find(name: str) -> str:
    """The code for "ja", "ja_JP.UTF-8", "Japanese" or "日本語"; empty if there is none."""
    text = name.strip().lower()
    for code, lang in LANGUAGES.items():
        if text in (code, lang.name.lower(), lang.english.lower()):
            return code
    code = re.split(r"[-_.@]", text)[0]
    code = {"in": "id"}.get(code, code)  # what Java and old Android call Indonesian
    return code if code in LANGUAGES else ""


def system() -> str:
    """The language of this computer if AuRecon speaks it, else English."""
    from aurecon.core.region import getprop

    if own := getprop("persist.sys.locale") or getprop("ro.product.locale"):  # Termux always says en_US in LANG
        return find(own) or "en"
    for name in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        value = os.environ.get(name, "")
        if value and value.partition(".")[0] not in ("C", "POSIX"):
            return find(value) or "en"
    if os.name == "nt":
        try:
            import ctypes

            code = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
            return find(locale.windows_locale.get(code, "")) or "en"
        except (AttributeError, OSError):
            pass
    return "en"


def offer(how: str) -> str:
    """One line in the language of this computer, for users who may not know that AuRecon speaks it."""
    code = system()
    return "" if code == _current else translate(code, "AuRecon also speaks English: {how}", how=how)


def set_language(name: str) -> str:
    """Takes a code, a name or `auto`; anything unknown means English."""
    global _current
    _current = system() if name == "auto" else find(name) or "en"
    return _current


def language() -> str:
    return _current


@cache
def catalogue(code: str) -> dict[str, str]:
    try:
        return json.loads((FOLDER / f"{code}.json").read_text("utf-8"))
    except FileNotFoundError:
        return {}


def translate(code: str, en: str, **values: object) -> str:
    text = catalogue(code).get(en, en)
    return fill(code, text, values) if values else text


def tr(en: str, **values: object) -> str:
    return translate(_current, en, **values)


class T(NamedTuple):
    en: str

    def __str__(self) -> str:
        return translate(_current, self.en)

    def format(self, **kw: object) -> str:
        return fill(_current, str(self), kw)


def number(n: int) -> str:
    """1284 -> `1,284`, or how the language writes it."""
    return f"{n:,}".replace(",", LANGUAGES[_current].thousands)
