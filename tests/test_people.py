# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Phone numbers, mail addresses and user names, without asking anybody."""

from __future__ import annotations

import re

import phonenumbers
import pytest

from aurecon.modules.email import disposable_domains, gravatar_hashes
from aurecon.modules.phone import indonesian_operator, search_links
from aurecon.modules.username import address, catalogue, decide

from .conftest import scan


@pytest.mark.parametrize(
    ("number", "brand"),
    [("+6281211112222", "Telkomsel"), ("+6285511112222", "Indosat"), ("+6289511112222", "Tri"), ("+6287711112222", "XL"), ("+6283811112222", "Axis"), ("+6288111112222", "Smartfren"), ("+622150820000", ""), ("+14155550100", "")],
)
def test_indonesian_prefixes(number: str, brand: str) -> None:
    assert indonesian_operator(number)[0] == brand


def test_phone_module_opens_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AURECON_GENERAL_REGION", "ID")
    r = scan("081211112222", "phone")  # 0812-1111-2222 is made up
    data = r.of("phone")[0].data
    assert (data["e164"], data["carrier"], data["region"], data["valid"]) == ("+6281211112222", "Telkomsel", "ID", True)
    assert {a.data["kind"] for a in r.of("external")} == {"lookup"}


def test_local_number_without_a_country_says_what_to_do(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("aurecon.modules.phone.home", lambda cfg: "")
    r = scan("081211112222", "phone")
    assert r.modules["phone"].status == "failed" and "+62" in r.modules["phone"].note


def test_lookup_links_follow_the_country() -> None:
    names = dict(search_links(phonenumbers.parse("+14155550100")))
    assert "/search/us/" in names["Truecaller"] and "Aduan Nomor (Komdigi)" not in names
    assert "Aduan Nomor (Komdigi)" in dict(search_links(phonenumbers.parse("+6281211112222")))


def test_bad_number_is_an_error_not_a_crash() -> None:
    r = scan("+999", "phone")
    assert r.modules["phone"].status == "failed" and "number" in r.modules["phone"].note


def test_disposable_list() -> None:
    assert "mailinator.com" in disposable_domains() and "gmail.com" not in disposable_domains() and len(disposable_domains()) > 5000


def test_gravatar_ignores_case_and_spaces() -> None:
    assert gravatar_hashes(" Name@Example.com ") == gravatar_hashes("name@example.com")


SITE = {"name": "x", "url": "https://x.example/{}", "gone": 404}


@pytest.mark.parametrize(
    ("site", "status", "body", "verdict"),
    [
        (SITE, 200, "", True),
        (SITE, 404, "", False),
        (SITE, 403, "", None),  # blocked is not an answer
        (SITE, 503, "", None),
        (SITE | {"has": '"id"'}, 200, '{"id": 1}', True),
        (SITE | {"has": '"id"'}, 200, "checking your browser", None),
        ({"lacks": "No such user"}, 200, "No such user.", False),
        ({"has": "tgme_page_title"}, 200, "nothing here", False),
    ],
)
def test_username_verdicts(site: dict[str, object], status: int, body: str, verdict: bool | None) -> None:
    assert decide(site, status, body) is verdict


def test_username_addresses() -> None:
    assert address("https://{}.tumblr.com/", "Toko") == "https://toko.tumblr.com/"
    assert address("https://{}.tumblr.com/", "toko_emas") == "", "not a possible host name"
    assert address("https://x.example/{}", "a/../b") == "https://x.example/a%2F..%2Fb"


def test_every_site_rule_can_say_no() -> None:
    for site in catalogue()["sites"]:
        assert site.get("gone") or site.get("lacks") or site.get("has"), site["name"]
        assert "{}" in site["url"] and site["url"].startswith("https://") and site["known"]
        assert re.fullmatch(r"[a-z]+", site["cat"])
