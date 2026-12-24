# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""From what the user typed to a scan that is ready to run.

The command line, the TUI and the web server all start scans here, so the
permission rule is the same everywhere: active work needs a yes for that target.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from aurecon.core import legal
from aurecon.core.config import Config
from aurecon.core.i18n import T, tr
from aurecon.core.models import Contact
from aurecon.core.profiles import PROFILES, Profile
from aurecon.core.registry import Module, load, select
from aurecon.core.scan import Scan
from aurecon.core.scope import guest, place
from aurecon.core.targets import Target, TargetError, detect

KINDS: dict[str, T] = {
    "web": T("web site"),
    "ip": T("IP address"),
    "net": T("network range"),
    "asn": T("network operator (AS)"),
    "wifi": T("WiFi around you"),
    "lan": T("your local network"),
    "phone": T("phone number"),
    "email": T("email address"),
    "user": T("user name"),
    "mac": T("hardware address"),
    "file": T("file"),
}


@dataclass
class Plan:
    target: Target
    profile: Profile
    options: dict[str, Any] = field(default_factory=dict)
    only: list[str] = field(default_factory=list)
    also: list[str] = field(default_factory=list)
    skip: list[str] = field(default_factory=list)
    contact: Contact = Contact.PASSIVE

    @classmethod
    def make(cls, text: str, profile: Profile | None = None, *, kind: str = "", only: Iterable[str] = (), also: Iterable[str] = (), skip: Iterable[str] = (), options: dict[str, Any] | None = None) -> Plan:
        target = detect(text) if not kind else as_kind(text, kind)
        profile = profile or PROFILES["standard"]
        plan = cls(target, profile, dict(options or {}), list(only), list(also), list(skip), profile.contact)
        if target.url:
            plan.options.setdefault("url", target.url)
        known((*plan.only, *plan.also, *plan.skip))
        for name in plan.only:
            if target.kind not in load()[name].kinds:
                raise TargetError(tr("module '{name}' does not work on a {kind}", name=name, kind=KINDS[target.kind]))
        if plan.contact == Contact.ACTIVE and not plan.wants_active and not legal.is_authorised(target.value):
            plan.contact = Contact.LIGHT  # nobody will be asked, so nobody said yes
        return plan

    def modules(self, contact: Contact | None = None) -> dict[str, Module]:
        return select(self.target.kind, self.profile.level, self.contact if contact is None else contact, self.only, self.also, self.skip)

    @property
    def wants_active(self) -> bool:
        return self.target.kind == "lan" or any(m.contact == Contact.ACTIVE for m in self.modules().values())

    @property
    def needs_permission(self) -> bool:
        """Whether something in this plan is more than an ordinary visit to somebody else's system."""
        return self.contact == Contact.ACTIVE and self.wants_active and not legal.is_authorised(self.target.value)

    @property
    def question(self) -> str:
        if self.target.kind == "lan":
            return tr("Is this your network, or do you have permission to scan the devices on it?")
        return legal.QUESTION.format(target=legal.subject(self.target.value))

    def allow(self, how: str) -> None:
        if self.target.kind != "lan":
            legal.record(self.target.value, how)

    def soften(self) -> None:
        """No permission: only what an ordinary visitor would do (for a LAN: only looking)."""
        self.contact = Contact.PASSIVE if self.target.kind == "lan" else Contact.LIGHT

    def scan(self, cfg: Config | None = None) -> Scan:
        return Scan(self.target.value, self.target.kind, profile=self.profile, cfg=cfg, options=self.options, only=self.only, extra=self.also, skip=self.skip, contact=self.contact)


def as_kind(text: str, kind: str) -> Target:
    """A target the user has already named: `aurecon user budi`, `aurecon ports 1.1.1.1`."""
    text = text.strip()
    if kind in ("wifi", "lan"):
        return Target(kind, "local")
    if kind == "user":
        found = detect("@" + text.lstrip("@"))
    elif kind == "asn" and text.isdecimal():
        found = detect(f"AS{text}")
    elif kind == "file":
        from pathlib import Path

        path = Path(text).expanduser()
        if not path.is_file():
            raise TargetError(tr("no such file: {file}", file=text))
        return Target("file", str(path))
    elif kind == "phone":
        digits = "".join(c for c in text if c.isdecimal() or c == "+")
        found = Target("phone", digits) if len(digits.strip("+")) >= 5 else detect(text)
    else:
        found = detect(text)
    if found.kind != kind:
        raise TargetError(tr("'{text}' is a {found}, not a {wanted}", text=text, found=KINDS[found.kind], wanted=KINDS[kind]))
    return found


def known(modules: Iterable[str]) -> None:
    for name in modules:
        if name not in load():
            raise TargetError(tr("unknown module '{name}'; see: aurecon modules", name=name))


def read_options(o: Mapping[str, Any]) -> dict[str, Any]:
    """Options from the command line or the web form as the scan understands them."""
    out: dict[str, Any] = {}
    for name in ("pages", "depth", "names_file", "paths_file", "extensions", "max_time", "ignore_robots", "scan_cdn", "iface", "ssid", "mode"):
        if o.get(name):
            out[name] = o[name]
    headers = {}
    for line in o.get("header") or ():
        key, colon, value = line.partition(":")
        if not colon or not key.strip() or "\n" in line or "\r" in line:
            raise TargetError(tr("'{line}' is not a header; write 'Name: value'", line=line))
        headers[key.strip()] = value.strip()
    if headers:
        out["headers"] = headers
    for name, read in (("include", guest), ("exclude", place)):
        if items := [item.strip() for item in o.get(name) or () if item.strip()]:
            for item in items:
                read(item)  # refuses what it does not understand
            out[name] = items
    if ports := (o.get("ports") or "").strip().lower():
        if ports.startswith("top"):
            if not ports[3:].isdecimal():
                raise TargetError(tr("'{ports}': write top100, top1000 ...", ports=ports))
            out["ports"] = int(ports[3:])
        else:
            chosen = "1-65535" if ports == "all" else ports.replace(" ", "")
            for part in chosen.split(","):
                low, _, high = part.partition("-")
                if not low.isdecimal() or not (high or low).isdecimal() or not 0 < int(low) <= int(high or low) <= 65535:
                    raise TargetError(tr("'{part}' is not a port", part=part))
            out["port_list"] = chosen
    return out
