#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""Lets nobody into the history of this repository who was not invited.

    python scripts/authors.py              asks GitHub whose commits led to the current one
    python scripts/authors.py message FILE looks at the commit that git is about to make

Only the accounts in .github/contributors.txt may be author, committer or
co-author. A bot is somebody else too, and so is an assistant that signs what
it helped with. The first way runs in every check on GitHub, the second one in
clones that ask for it: git config core.hooksPath .githooks
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REPO = os.environ.get("GITHUB_REPOSITORY", "ZetaGo-Aurum/AuRecon")
WEBSITE = "web-flow"  # makes the commit when somebody edits or merges on github.com
ACCOUNT = re.compile(r"(?:\d+\+)?([\w\[\]-]+)@users\.noreply\.github\.com", re.I)
# Lines in a message that make somebody a co-author, or advertise the assistant that wrote it.
CREDIT = re.compile(r"^\W*(?:co-?authored-by\s*:|generated (?:with|by)\b.*://|[\w-]+-session\s*:.*://).*$", re.I | re.M)


def account(address: str) -> str:
    """The account behind GitHub's own address for it; other addresses stay as they are."""
    found = ACCOUNT.fullmatch(address.strip())
    return (found[1] if found else address.strip()).lower()


def invited() -> set[str]:
    lines = (ROOT / ".github" / "contributors.txt").read_text("utf-8").splitlines()
    return {account(line) for line in lines if line.strip() and not line.startswith("#")}


def known(text: str, friends: set[str]) -> bool:
    """Is everybody invited who stands in a text like `Name <address>`?"""
    addresses = re.findall(r"<([^<>]*)>", text)
    return bool(addresses) and all(account(a) in friends for a in addresses)


def credits(message: str, friends: set[str]) -> list[str]:
    """The lines of a message that credit somebody else."""
    return [line for m in CREDIT.finditer(message) if not known(line := m[0].strip(), friends)]


def strangers(commits: Iterable[dict[str, Any]], friends: set[str]) -> Iterator[str]:
    """What is wrong with commits as GitHub's API describes them."""
    for c in commits:
        author, committer = ((c[who] or {}).get("login", "") for who in ("author", "committer"))
        if author.lower() not in friends:
            yield f"{c['sha'][:7]} is by {author or c['commit']['author']['name']}"
        if committer.lower() not in friends | {WEBSITE}:
            yield f"{c['sha'][:7]} was committed by {committer or c['commit']['committer']['name']}"
        for line in credits(c["commit"]["message"], friends):
            yield f"{c['sha'][:7]} says: {line}"


def history(sha: str) -> Iterator[dict[str, Any]]:
    token = os.environ.get("GH_TOKEN")
    page = 1
    while True:
        request = urllib.request.Request(f"https://api.github.com/repos/{REPO}/commits?sha={sha}&per_page=100&page={page}")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        with urllib.request.urlopen(request, timeout=60) as reply:
            commits = json.load(reply)
        yield from commits
        if len(commits) < 100:
            return
        page += 1


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()


def main(args: list[str]) -> int:
    friends = invited()
    if args[:1] == ["message"]:
        names = {git("var", f"GIT_{who}_IDENT").rpartition(" ")[0].rpartition(" ")[0] for who in ("AUTHOR", "COMMITTER")}
        wrong = [f"it would be by {name}" for name in sorted(names) if not known(name, friends)]
        text = "\n".join(line for line in Path(args[1]).read_text("utf-8").splitlines() if not line.startswith("#"))
        wrong += [f"it says: {line}" for line in credits(text, friends)]
    else:
        commits = list(history(os.environ.get("COMMIT") or git("rev-parse", "HEAD")))
        wrong = list(strangers(commits, friends))
        print(f"{len(commits)} commits, {len(friends)} invited")
    for line in wrong:
        print(f"::error::{line}" if os.environ.get("GITHUB_ACTIONS") else line, file=sys.stderr)
    if wrong:
        print("Only the accounts in .github/contributors.txt may stand in the history.", file=sys.stderr)
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
