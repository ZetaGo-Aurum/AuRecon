# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Every public source of subdomains, fed with an answer in the format its documentation shows."""

import asyncio
import json
from types import SimpleNamespace

import pytest

from aurecon.core.http import Response
from aurecon.modules.subdomains import FREE, KEYED, SourceError

WANTED = {"www.example.com", "dev.example.com"}
ANSWERS = {
    "certspotter": [{"id": "1", "dns_names": ["www.example.com", "dev.example.com"]}],
    "crt.sh": [{"common_name": "www.example.com", "name_value": "www.example.com\ndev.example.com"}],
    "hackertarget": "www.example.com,192.0.2.1\ndev.example.com,192.0.2.2\n",
    "rapiddns": "<tr><td>www.example.com</td><td>192.0.2.1</td></tr><tr><td> dev.example.com </td></tr>",
    "anubis": ["www.example.com", "dev.example.com"],
    "subdomain.center": ["www.example.com", "dev.example.com"],
    "urlscan": {"results": [{"page": {"domain": "www.example.com"}, "task": {"domain": "dev.example.com"}}]},
    "securitytrails": {"subdomains": ["www", "dev"], "endpoint": "/v1/domain/example.com/subdomains"},
    "virustotal": {"data": [{"type": "domain", "id": "www.example.com"}, {"type": "domain", "id": "dev.example.com"}], "links": {"self": "https://www.virustotal.com/x"}},
    "otx": {"passive_dns": [{"hostname": "www.example.com"}, {"hostname": "dev.example.com"}]},
    "chaos": {"domain": "example.com", "subdomains": ["www", "dev"]},
    "shodan": {"domain": "example.com", "subdomains": ["www", "dev"], "data": []},
    "merklemap": {"count": 2, "results": [{"hostname": "www.example.com"}, {"domain": "dev.example.com"}]},
    "github": {"total_count": 1, "items": [{"text_matches": [{"fragment": "API = 'https://www.example.com/v1'\nHOST=dev.example.com"}]}]},
}


def context(answer: object, status: int = 200) -> tuple[SimpleNamespace, list[tuple[str, dict]]]:
    asked: list[tuple[str, dict]] = []

    async def api(url: str, **options: object) -> Response:
        asked.append((url, options))
        body = answer if isinstance(answer, str) else json.dumps(answer)
        return Response(url=url, status=status, body=body.encode())

    return SimpleNamespace(http=SimpleNamespace(api=api), key=lambda name: f"key-of-{name}"), asked


@pytest.mark.parametrize("name", [*FREE, *KEYED])
def test_reads_the_documented_answer(name: str) -> None:
    ctx, asked = context(ANSWERS[name])
    work = {**FREE, **KEYED}[name]
    assert set(asyncio.run(work(ctx, "example.com"))) == WANTED
    url, options = asked[0]
    assert "example.com" in url
    assert url.startswith("https://")
    if name in KEYED:  # the key goes to its own service, in the header where that is possible
        assert f"key-of-{name}" in (url if name == "shodan" else str(options["headers"]))


@pytest.mark.parametrize("name", [*FREE, *KEYED])
def test_a_refusal_is_reported_not_swallowed(name: str) -> None:
    ctx, _ = context({"message": "Forbidden"}, 403)
    with pytest.raises(SourceError, match="403" if name != "hackertarget" else None):
        asyncio.run({**FREE, **KEYED}[name](ctx, "example.com"))
