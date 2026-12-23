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
from aurecon.core.targets import Target, TargetError, detect

KINDS: dict[str, T] = {
    "web": T("web site", "situs web"),
    "ip": T("IP address", "alamat IP"),
    "net": T("network range", "rentang jaringan"),
    "asn": T("network operator (AS)", "operator jaringan (AS)"),
    "wifi": T("WiFi around you", "WiFi di sekitar Anda"),
    "lan": T("your local network", "jaringan lokal Anda"),
    "phone": T("phone number", "nomor telepon"),
    "email": T("email address", "alamat email"),
    "user": T("user name", "nama pengguna"),
    "mac": T("hardware address", "alamat perangkat keras"),
    "file": T("file", "berkas"),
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
        for name in (*plan.only, *plan.also, *plan.skip):
            if name not in load():
                raise TargetError(tr(f"unknown module '{name}'; see: aurecon modules", f"modul '{name}' tidak dikenal; lihat: aurecon modules"))
        for name in plan.only:
            if target.kind not in load()[name].kinds:
                raise TargetError(tr(f"module '{name}' does not work on a {KINDS[target.kind]}", f"modul '{name}' tidak berlaku untuk {KINDS[target.kind]}"))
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
            return tr("Is this your network, or do you have permission to scan the devices on it?", "Apakah ini jaringan Anda, atau Anda punya izin untuk memindai perangkat di dalamnya?")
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
    elif kind == "asn" and text.isdigit():
        found = detect(f"AS{text}")
    elif kind == "file":
        from pathlib import Path

        path = Path(text).expanduser()
        if not path.is_file():
            raise TargetError(tr(f"no such file: {text}", f"berkas tidak ada: {text}"))
        return Target("file", str(path))
    elif kind == "phone":
        digits = "".join(c for c in text if c.isdigit() or c == "+")
        found = Target("phone", digits) if len(digits.strip("+")) >= 5 else detect(text)
    else:
        found = detect(text)
    if found.kind != kind:
        raise TargetError(tr(f"'{text}' is a {KINDS[found.kind]}, not a {KINDS[kind]}", f"'{text}' adalah {KINDS[found.kind]}, bukan {KINDS[kind]}"))
    return found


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
            raise TargetError(tr(f"'{line}' is not a header; write 'Name: value'", f"'{line}' bukan header; tulis 'Nama: nilai'"))
        headers[key.strip()] = value.strip()
    if headers:
        out["headers"] = headers
    for name in ("include", "exclude"):
        if o.get(name):
            out[name] = list(o[name])
    if ports := (o.get("ports") or "").strip().lower():
        if ports.startswith("top"):
            if not ports[3:].isdigit():
                raise TargetError(tr(f"'{ports}': write top100, top1000 ...", f"'{ports}': tulis top100, top1000 ..."))
            out["ports"] = int(ports[3:])
        else:
            chosen = "1-65535" if ports == "all" else ports.replace(" ", "")
            for part in chosen.split(","):
                low, _, high = part.partition("-")
                if not low.isdigit() or not (high or low).isdigit() or not 0 < int(low) <= int(high or low) <= 65535:
                    raise TargetError(tr(f"'{part}' is not a port", f"'{part}' bukan port"))
            out["port_list"] = chosen
    return out
