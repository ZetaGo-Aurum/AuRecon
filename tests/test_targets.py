# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
from __future__ import annotations

import pytest

from aurecon.core.targets import TargetError, detect, is_private_target, registrable


@pytest.mark.parametrize(
    ("text", "kind", "value"),
    [
        ("example.com", "web", "example.com"),
        ("https://Example.com:8443/a?b=1", "web", "example.com"),
        ("localhost:3000", "web", "localhost"),
        ("münchen.de", "web", "xn--mnchen-3ya.de"),
        ("+62 812-3456-7890", "phone", "+6281234567890"),
        ("081234567890", "phone", "081234567890"),
        ("a.b@mail.co.id", "email", "a.b@mail.co.id"),
        ("@budi", "user", "budi"),
        ("1.1.1.1", "ip", "1.1.1.1"),
        ("::1", "ip", "::1"),
        ("10.0.0.0/24", "net", "10.0.0.0/24"),
        ("AS13335", "asn", "AS13335"),
        ("aa:bb:cc:dd:ee:ff", "mac", "aa:bb:cc:dd:ee:ff"),
        ("wifi", "wifi", "local"),
        ("LAN", "lan", "local"),
    ],
)
def test_detect(text: str, kind: str, value: str) -> None:
    target = detect(text)
    assert (target.kind, target.value) == (kind, value)


def test_detect_file(tmp_path: object) -> None:
    path = f"{tmp_path}/photo.jpg"
    open(path, "w").close()
    assert detect(path).kind == "file"


@pytest.mark.parametrize("text", ["", "   ", "just some words", "http://", "budi"])
def test_nonsense_is_refused(text: str) -> None:
    with pytest.raises(TargetError):
        detect(text)


@pytest.mark.parametrize(
    ("host", "owner"),
    [("a.b.example.co.id", "example.co.id"), ("x.y.github.io", "y.github.io"), ("www.ck", "www.ck"), ("foo.bar.ck", "foo.bar.ck"), ("city.kobe.jp", "city.kobe.jp"), ("b.c.kobe.jp", "b.c.kobe.jp"), ("example.com", "example.com")],
)
def test_registrable(host: str, owner: str) -> None:
    assert registrable(host) == owner


def test_private() -> None:
    assert all(map(is_private_target, ("localhost", "nas.local", "192.168.1.1", "10.0.0.0/8", "::1", "fd00::1")))
    assert not any(map(is_private_target, ("example.com", "1.1.1.1", "8.8.8.0/24")))
