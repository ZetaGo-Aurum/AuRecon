# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Laws on computer crime, cyber security and testing, from every continent.

A list of references: which law, which article, where to read it. It is no legal
advice and no complete picture of any country. `data/laws.json` holds the list;
`scripts/laws.py` checks its links and writes docs/LAWS.md from it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import cache
from typing import Any

from aurecon.core.i18n import LANGUAGES, T, language, tr, translate
from aurecon.core.paths import package_data
from aurecon.core.targets import Target

REGIONS: dict[str, T] = {
    "world": T("International"),
    "africa": T("Africa"),
    "antarctica": T("Antarctica"),
    "asia": T("Asia"),
    "europe": T("Europe"),
    "north-america": T("North America"),
    "oceania": T("Oceania"),
    "south-america": T("South America"),
}

TOPICS: dict[str, T] = {
    "access": T("Unauthorised access"),
    "interception": T("Interception"),
    "data": T("Damage to data"),
    "system": T("Disruption of systems"),
    "tools": T("Tools and access codes"),
    "privacy": T("Personal data"),
    "security": T("Security duties and reports"),
    "testers": T("Licence for testers"),
    "research": T("Protection for security research"),
    "cooperation": T("Cooperation between countries"),
}

BODIES: dict[str, T] = {
    "UN": T("United Nations"),
    "COE": T("Council of Europe"),
    "ITU": T("International Telecommunication Union"),
    "WA": T("Wassenaar Arrangement"),
    "AUN": T("African Union"),
    "ECOWAS": T("West African states (ECOWAS)"),
    "SADC": T("Southern African states (SADC)"),
    "LAS": T("Arab League"),
    "SCO": T("Shanghai Cooperation Organisation"),
    "EU": T("European Union"),
}

EU = frozenset({
    "AT", "BE", "BG", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GR", "HR", "HU",
    "IE", "IT", "LT", "LU", "LV", "MT", "NL", "PL", "PT", "RO", "SE", "SI", "SK",
})  # fmt: skip

# Country endings that anybody may register: they do not say where a site belongs.
_ANYWHERE = frozenset({
    "ac", "ad", "ag", "ai", "am", "as", "bz", "cc", "cd", "co", "dj", "eu", "fm", "gd",
    "gg", "gl", "io", "la", "lc", "li", "ly", "me", "ml", "mn", "ms", "mu", "nu", "pw",
    "sc", "sh", "so", "st", "su", "sx", "tk", "to", "tv", "vc", "vg", "ws",
})  # fmt: skip


@dataclass(frozen=True, slots=True)
class Law:
    region: str
    place: str
    title: str
    articles: dict[str, str]
    url: str
    english: str = ""
    lang: str = ""  # of the title, if AuRecon speaks it
    note: str = ""  # in English
    look: str = field(default="", repr=False)

    @property
    def name(self) -> str:
        """The title in the reader's language if that is the law's own, else in English."""
        return self.title if not self.english or self.lang == language() else self.english

    def cite(self) -> str:
        """`Computer Misuse Act 1990, ss. 1–2`"""
        return ", ".join(x for x in (self.name, self.articles.get("access", "")) if x)

    def refs(self) -> list[tuple[str, str]]:
        """What it covers and where: `[("Unauthorised access", "ss. 1–2"), ...]`"""
        return [(str(TOPICS[t]), self.articles[t]) for t in TOPICS if t in self.articles]

    def short(self, topic: str = "") -> str:
        """The article for this topic, else the one on access, else the first one."""
        for t in (topic, "access"):
            if self.articles.get(t):
                return self.articles[t]
        return next((f"{about}: {ref}" if ref else about for about, ref in self.refs()), "")


@cache
def _raw() -> dict[str, Any]:
    return json.loads((package_data() / "laws.json").read_text("utf-8"))


def checked() -> str:
    """The month in which every reference was last read, e.g. 2026-12."""
    return str(_raw()["checked"])


@cache
def all_laws() -> tuple[Law, ...]:
    return tuple(Law(region, **x) for region, items in _raw()["laws"].items() for x in items)


@cache
def _names() -> dict[str, dict[str, str]]:
    """Every country in many languages; `*en` stands for "as in English"."""
    from phonenumbers.geodata.locale import LOCALE_DATA

    return {code: {lang: names[name[1:]] if name.startswith("*") else name for lang, name in names.items()} for code, names in LOCALE_DATA.items()}


def english(place: str) -> str:
    """`Japan` for `JP`, `European Union` for `EU`."""
    return BODIES[place].en if place in BODIES else _names().get(place, {}).get("en", place)


def place_name(place: str) -> str:
    """A country or organisation in the current language."""
    here = tr(english(place))
    return here if here != english(place) else _names().get(place, {}).get(language(), here)


@cache
def _codes() -> dict[str, str]:
    """Every name in every language AuRecon speaks, and those of `_names`, to the code of the place."""
    out = {"uk": "GB", "england": "GB", "usa": "US", "uae": "AE"}
    for code in (*BODIES, *_names()):
        for name in (code, *(translate(lang, english(code)) for lang in LANGUAGES), *_names().get(code, {}).values()):
            out.setdefault(name.casefold(), code)
    return out


def country(text: str) -> str:
    """The code for `jp`, `Japan`, `Jepang` or `日本`; empty if it names no place."""
    return _codes().get(text.strip().casefold(), "")


def of_country(code: str) -> list[Law]:
    """The laws of a country; for a member of the European Union, those of the Union too."""
    return [x for x in all_laws() if x.place == code] + [x for x in all_laws() if x.place == "EU" and code in EU]


def _matches(text: str) -> list[Law]:
    if code := country(text):
        return of_country(code)
    wanted = text.casefold()
    for key, label in REGIONS.items():
        if wanted in (key, label.en.casefold(), str(label).casefold()):
            return [x for x in all_laws() if x.region == key]

    def named(table: dict[str, T]) -> set[str]:
        return {key for key, label in table.items() if wanted == key or wanted in label.en.casefold() or wanted in str(label).casefold()}

    regions, topics = named(REGIONS), named(TOPICS)

    def fits(x: Law) -> bool:
        texts = (x.title, x.english, english(x.place), place_name(x.place), x.note, tr(x.note), *x.articles.values())
        return x.region in regions or not topics.isdisjoint(x.articles) or any(wanted in t.casefold() for t in texts)

    return [x for x in all_laws() if fits(x)]


def find(text: str) -> list[Law]:
    """Laws for a country, continent, topic or word; several words narrow it down."""
    words = text.split()
    if not words:
        return list(all_laws())
    if whole := _matches(" ".join(words)):
        return whole
    parts = [_matches(word) for word in words]
    return [x for x in parts[0] if all(x in p for p in parts[1:])]


def grouped(items: list[Law]) -> list[tuple[str, list[tuple[str, list[Law]]]]]:
    """Continent, then place, both by the names the reader sees; organisations come first."""
    out = []
    for key, label in REGIONS.items():
        places: dict[str, list[Law]] = {}
        for x in items:
            if x.region == key:
                places.setdefault(x.place, []).append(x)
        if places:
            order = sorted(places, key=lambda p: (p not in BODIES, place_name(p).casefold()))
            out.append((str(label), [(place_name(p), places[p]) for p in order]))
    return out


def topic(text: str) -> str:
    """The key of the topic that is meant by `tools` or `licence`; empty if none or several."""
    wanted = text.strip().casefold()
    hits = [key for key, label in TOPICS.items() if wanted and (wanted == key or wanted in label.en.casefold() or wanted in str(label).casefold())]
    return hits[0] if len(hits) == 1 else ""


def record(x: Law) -> dict[str, object]:
    """One law for other programs."""
    out = {"place": x.place, "name": place_name(x.place), "region": x.region, "title": x.title, "english": x.english, "articles": x.articles, "url": x.url, "note": tr(x.note)}
    return {k: v for k, v in out.items() if v}


def about() -> str:
    """How far the list can be trusted."""
    countries = len({x.place for x in all_laws() if x.place not in BODIES})
    first = tr("{count} references: {countries} countries and {bodies} international organisations. Last checked: {when}.", count=len(all_laws()), countries=countries, bodies=len(BODIES), when=checked())
    return first + " " + tr("This is no legal advice: laws change, and courts decide what they mean.")


def country_of(target: Target) -> str:
    """The country a target clearly belongs to: by the ending of its domain or its dialling code."""
    if target.kind == "phone":
        import phonenumbers

        try:
            return phonenumbers.region_code_for_number(phonenumbers.parse(target.value)) or ""
        except phonenumbers.NumberParseException:
            return ""
    if target.kind not in ("web", "email"):
        return ""
    end = target.value.rsplit(".", 1)[-1].lower()
    if len(end) != 2 or end in _ANYWHERE:
        return ""
    code = {"uk": "GB"}.get(end, end.upper())
    return code if code in _names() else ""


def access_laws(*places: str) -> list[Law]:
    """The law against unauthorised access of each of these countries, as far as listed."""
    out = []
    for code in dict.fromkeys(p for p in places if p):
        out += [x for x in all_laws() if x.place == code and "access" in x.articles][:1]
    return out


def reminder(*places: str) -> str:
    """`Computer Misuse Act 1990, ss. 1–2 (United Kingdom)`: what applies there, or nothing."""
    return "; ".join(f"{x.cite()} ({place_name(x.place)})" for x in access_laws(*places))
