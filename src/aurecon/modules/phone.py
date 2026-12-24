# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Phone numbers: what the number itself tells you, and where to look next.

A phone number does not reveal who holds it or where they are. AuRecon reports
only what the numbering plan encodes — country, operator, kind of line — and
offers links you can open yourself. It does not and cannot track a person.
"""

from __future__ import annotations

import re
from urllib.parse import quote

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder, timezone

from aurecon.core.i18n import T, language, tr
from aurecon.core.loose import mapping
from aurecon.core.models import Contact
from aurecon.core.region import home
from aurecon.core.registry import module
from aurecon.core.scan import Context

TYPES = {
    PhoneNumberType.MOBILE: T("mobile"),
    PhoneNumberType.FIXED_LINE: T("fixed line"),
    PhoneNumberType.FIXED_LINE_OR_MOBILE: T("fixed or mobile"),
    PhoneNumberType.TOLL_FREE: T("toll-free"),
    PhoneNumberType.PREMIUM_RATE: T("premium rate"),
    PhoneNumberType.SHARED_COST: T("shared cost"),
    PhoneNumberType.VOIP: T("VoIP"),
    PhoneNumberType.PERSONAL_NUMBER: T("personal number"),
    PhoneNumberType.PAGER: T("pager"),
    PhoneNumberType.UAN: T("company number"),
    PhoneNumberType.VOICEMAIL: T("voicemail"),
    PhoneNumberType.UNKNOWN: T("unknown"),
}

# Indonesian mobile prefixes (the three digits after +62). In 2025 XL Axiata and
# Smartfren merged into XLSMART, so XL, Axis and Smartfren now share one owner.
XLSMART = "XLSMART (XL Axiata + Smartfren)"
ID_PREFIX = {
    **dict.fromkeys(("811", "812", "813", "821", "822", "823", "851", "852", "853"), ("Telkomsel", "Telkomsel")),
    **dict.fromkeys(("814", "815", "816", "855", "856", "857", "858"), ("Indosat", "Indosat Ooredoo Hutchison")),
    **dict.fromkeys(("895", "896", "897", "898", "899"), ("Tri", "Indosat Ooredoo Hutchison")),
    **dict.fromkeys(("817", "818", "819", "859", "877", "878"), ("XL", XLSMART)),
    **dict.fromkeys(("831", "832", "833", "838"), ("Axis", XLSMART)),
    **dict.fromkeys(("881", "882", "883", "884", "885", "886", "887", "888", "889"), ("Smartfren", XLSMART)),
}


def indonesian_operator(e164: str) -> tuple[str, str]:
    """(brand, group) for a +62 mobile number, or ('', '')."""
    if e164.startswith("+628") and len(e164) >= 5:
        return ID_PREFIX.get(e164[3:6], ("", ""))
    return ("", "")


def search_links(number: phonenumbers.PhoneNumber) -> list[tuple[str, str]]:
    """(name, address) of places to look the number up by hand. AuRecon opens none of them."""
    e164 = phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)
    national = re.sub(r"\D", "", phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.NATIONAL))
    region = (phonenumbers.region_code_for_number(number) or "").lower()
    query = quote(f'"{e164}" OR "{national}"')
    links = [
        ("DuckDuckGo", f"https://duckduckgo.com/?q={query}"),
        ("Google", f"https://www.google.com/search?q={query}"),
        ("WhatsApp", f"https://wa.me/{e164[1:]}"),
        ("Telegram", f"https://t.me/{e164}"),
        ("Truecaller", f"https://www.truecaller.com/search/{region}/{national}" if len(region) == 2 else ""),
        ("Sync.me", f"https://sync.me/search/?number={e164[1:]}"),
    ]
    if region == "id":
        links.append(("Aduan Nomor (Komdigi)", "https://aduannomor.id/"))
    return [(name, url) for name, url in links if url]


@module(
    "phone",
    T("Phone number"),
    T("Country, operator and line type from the number, plus places to look"),
    kinds=("phone",),
    contact=Contact.PASSIVE,
)
async def phone(ctx: Context) -> None:
    # A number written the local way (08...) belongs to the user's own country.
    country = None if ctx.target.startswith("+") else home(ctx.cfg)
    if country == "":
        raise ValueError(tr("write the number with its country code, e.g. +62 812 3456 7890, or set your country: aurecon config set general.region ID"))
    try:
        number = phonenumbers.parse(ctx.target, country)
    except phonenumbers.NumberParseException as e:
        raise ValueError(tr("cannot read the number: {why}", why=e)) from None

    form = phonenumbers.PhoneNumberFormat
    e164 = phonenumbers.format_number(number, form.E164)
    brand, group = indonesian_operator(e164)
    root = ctx.add(
        "phone", ctx.target,
        valid=phonenumbers.is_valid_number(number), possible=phonenumbers.is_possible_number(number),
        type=str(TYPES.get(phonenumbers.number_type(number), TYPES[PhoneNumberType.UNKNOWN])),
        country_code=number.country_code, region=phonenumbers.region_code_for_number(number),
        place=geocoder.description_for_number(number, language()) or geocoder.description_for_number(number, "en"),
        # The operator that was given the block. A number moved to another operator keeps its prefix.
        carrier=brand or carrier.name_for_number(number, "en"), operator_group=group, timezones=[z for z in timezone.time_zones_for_number(number) if z != "Etc/Unknown"],
        e164=e164, international=phonenumbers.format_number(number, form.INTERNATIONAL), national=phonenumbers.format_number(number, form.NATIONAL),
    )  # fmt: skip
    if not root.data.get("valid"):
        ctx.log("warn", tr("this number does not fit its country's numbering plan"))
    for name, url in search_links(number):
        ctx.add("external", name, root, kind="lookup", url=url)
    if key := ctx.key("numverify"):
        r = await ctx.http.api("https://api.apilayer.com/number_verification/validate", params={"number": e164}, headers={"apikey": key}, timeout=20)
        if r.status == 200 and (found := mapping(r.json())):
            ctx.add("phone", ctx.target, source="numverify", live=found.get("valid"), line_type=found.get("line_type"), carrier=found.get("carrier") or None)
        else:
            ctx.log("warn", tr("Numverify did not answer ({status})", status=r.status or r.error))
    ctx.log("info", tr("a number does not show who owns it or where they are; the links are for you to open"))
    ctx.note(", ".join(str(root.data[k]) for k in ("place", "carrier", "type") if root.data.get(k)))
