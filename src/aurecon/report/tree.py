# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The structure of a target as one tree, from the domain down to a form field.

    domain -> subdomains -> addresses -> ports
           -> web sites -> folders -> pages, forms, scripts, API

The terminal, the TUI, the web interface and the reports all draw this tree.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from aurecon.core.i18n import T, tr
from aurecon.core.models import KINDS, Asset, ScanResult, Severity
from aurecon.core.text import clean
from aurecon.report.words import kind_name, short, summary

# Assets that are a place on a web site and belong into its folder tree.
PLACES = ("url", "endpoint", "document", "script", "form")
# The order in which the branches of a node appear.
ORDER = ("site", "subdomain", "ip", "port", "wifi", "tech", "cert", "secret", "bucket", "nameserver", "mailserver", "record", "email", "phone", "account", "param", "external", *KINDS)
GROUPS = {
    "tech": T("Technology", "Teknologi"),
    "record": T("DNS records", "Record DNS"),
    "external": T("External", "Luar"),
    "account": T("Accounts", "Akun"),
}


@dataclass(slots=True)
class Node:
    label: str
    kind: str = "group"  # an asset kind, "group" or "folder"
    note: str = ""
    key: str = ""  # the asset this node stands for
    severity: Severity | None = None  # the worst finding here or below
    children: list[Node] = field(default_factory=list)

    @property
    def size(self) -> int:
        """How many assets are below this node."""
        return sum(1 + c.size if c.key else c.size for c in self.children)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"label": self.label, "kind": self.kind}
        if self.note:
            out["note"] = self.note
        if self.key:
            out["key"] = self.key
        if self.severity is not None:
            out["severity"] = self.severity.label
        if self.children:
            out["children"] = [c.to_dict() for c in self.children]
        return out


class _Builder:
    def __init__(self, r: ScanResult) -> None:
        self.r = r
        self.root = next(iter(r.assets.values()), Asset("domain", r.target))
        self.worst: dict[str, Severity] = {}
        for f in r.findings.values():
            self.worst[f.asset] = max(f.severity, self.worst.get(f.asset, Severity.INFO))
        self.children: dict[str, list[Asset]] = defaultdict(list)
        self.places: dict[str, list[Asset]] = defaultdict(list)  # "scheme://host:port" -> assets
        self.sites = {a.value: a for a in r.of("site")}
        self.by_host: dict[str, str] = {}
        for site in self.sites:  # https wins over http, the plain port over a special one
            host = urlsplit(site).hostname or ""
            if host not in self.by_host or site.startswith("https"):
                self.by_host[host] = site
        self.sort_in()

    def sort_in(self) -> None:
        for a in self.r.assets.values():
            if a is self.root:
                continue
            if a.kind in PLACES and "://" in a.value:
                if a.data.get("dead"):
                    continue
                url = a.value.split(" ", 1)[-1]
                parts = urlsplit(url)
                origin = f"{parts.scheme}://{parts.netloc}"
                if origin not in self.sites:
                    origin = self.by_host.get(parts.hostname or "", origin)
                self.places[origin].append(a)
                continue
            parent = a.parent if a.parent in self.r.assets and a.parent != a.key else self.root.key
            self.children[parent].append(a)

    # ---- nodes ---------------------------------------------------------------

    def node(self, a: Asset, seen: frozenset[str] = frozenset()) -> Node:
        node = Node(short(a), a.kind, summary(a), a.key, self.worst.get(a.key))
        if a.key in seen:
            return node
        seen |= {a.key}
        groups: dict[str, list[Node]] = defaultdict(list)
        for child in self.children.get(a.key, ()):
            groups[child.kind].append(self.node(child, seen))
        if a.kind == "site":
            node.children += self.folders(a.value)
        elif a.kind in ("domain", "subdomain", "ip"):
            for origin in [o for o in self.places if o not in self.sites and urlsplit(o).hostname == a.value]:
                groups["site"].append(Node(origin, "site", tr("not visited", "tidak dikunjungi"), "", None, self.folders(origin)))
        elif a.kind == "document":
            for origin in list(self.places) if a is self.root else ():
                groups["external"].append(Node(origin, "external", "", "", None, self.folders(origin)))
        self.attach(node, groups)
        return node

    def attach(self, node: Node, groups: dict[str, list[Node]]) -> None:
        for kind in sorted(groups, key=lambda k: ORDER.index(k) if k in ORDER else 99):
            found = groups[kind]
            found.sort(key=self.rank)
            if kind in ("site", "port") or (len(found) <= 2 and kind in ("ip", "wifi", "secret", "bucket", "cert", "asn", "netblock")):
                node.children += found
            else:
                title = str(GROUPS.get(kind, kind_name(kind, 2)))
                node.children.append(Node(title[:1].upper() + title[1:], "group", str(len(found)), children=found))

    @staticmethod
    def rank(n: Node) -> tuple[Any, ...]:
        if n.kind == "port":
            return (0, int(n.label.split("/")[0]) if n.label.split("/")[0].isdigit() else 0)
        if n.kind == "ip":
            packed = tuple(int(x) for x in n.label.split(".")) if n.label.count(".") == 3 and n.label.replace(".", "").isdigit() else (999,)
            return (0, *packed)
        if n.kind == "wifi":
            return (0, n.label.lower())
        # Hosts that run something come before names that only resolve.
        return (0 if n.children else 1, 0 if n.note else 1, n.label)

    # ---- folders of a web site ------------------------------------------------

    def folders(self, origin: str) -> list[Node]:
        top: dict[str, Any] = {}
        for a in self.places.get(origin, ()):
            url = a.value.split(" ", 1)[-1]
            parts = urlsplit(url)
            path = unquote(parts.path or "/")
            steps = [s for s in path.split("/", 25) if s]  # deeper than this it is a crawler trap
            if path.endswith("/") and steps:
                steps[-1] += "/"
            if parts.fragment:  # routes of a single-page app, GraphQL fields
                steps.append(f"#{parts.fragment}")
            here = top
            for i, step in enumerate(steps):
                name = step if i == len(steps) - 1 else step.rstrip("/") + "/"
                here = here.setdefault("below", {}).setdefault(name, {})
            here.setdefault("assets", []).append((a, sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})))
        below = top.get("below", {})
        # `/shop` and `/shop/` are one place when both exist.
        nodes = [self.place(name, item) for name, item in self.merged(below)]
        if "assets" in top:
            nodes.insert(0, self.place("/", {"assets": top["assets"]}))
        return nodes

    @staticmethod
    def merged(level: dict[str, Any]) -> list[tuple[str, Any]]:
        for name in [n for n in level if n.endswith("/") and n[:-1] in level]:
            plain = level.pop(name[:-1])
            level[name].setdefault("assets", []).extend(plain.get("assets", []))
            for k, v in plain.get("below", {}).items():
                level[name].setdefault("below", {}).setdefault(k, v)
        return sorted(level.items(), key=lambda x: (0 if "below" in x[1] else 1, x[0].lower()))

    def place(self, name: str, item: dict[str, Any]) -> Node:
        found: list[tuple[Asset, list[str]]] = item.get("assets", [])
        label = f"/{clean(name, 90)}" if name not in ("/",) and not name.startswith("#") else name
        if not found:
            node = Node(label, "folder")
        else:
            # One line per place: the richest asset speaks, the others add to it.
            found.sort(key=lambda x: (x[0].kind == "form", not x[0].data.get("status"), "redirect" in x[0].data, PLACES.index(x[0].kind)))
            best = found[0][0]
            note = [summary(best, 90)]
            keys = sorted({k for _, names in found for k in names})
            if keys:
                note.append("?" + "&".join(keys[:6]) + ("…" if len(keys) > 6 else ""))
            variants = sum(1 for a, _ in found if a.kind == best.kind)
            if variants > 1:
                note.append(f"x{variants}")
            for a, _ in found[1:]:
                if a.kind == "form":
                    note.append(f"{tr('form', 'formulir')} {a.value.split(' ', 1)[0]} ({summary(a, 60)})")
            levels = [self.worst[a.key] for a, _ in found if a.key in self.worst]
            node = Node(label, best.kind, clean(" · ".join(x for x in note if x), 160), best.key, max(levels, default=None))
        node.children = [self.place(n, i) for n, i in self.merged(item.get("below", {}))]
        return node


def _settle(node: Node) -> Severity | None:
    """Lets a folded branch show the worst thing inside."""
    levels = [x for x in (node.severity, *(_settle(c) for c in node.children)) if x is not None]
    node.severity = max(levels, default=None)
    return node.severity


def build(r: ScanResult) -> Node:
    b = _Builder(r)
    top = b.node(b.root)
    if top.kind in ("host", "wifi"):
        top.label = {"wifi": tr("WiFi around you", "WiFi di sekitar Anda"), "lan": tr("Local network", "Jaringan lokal")}.get(r.kind, r.target)
    _settle(top)
    return top


def lines(node: Node, prefix: str = "", most: int = 0) -> list[str]:
    """The tree as plain text."""
    out = [f"{prefix}{node.label}" + (f"  {node.note}" if node.note else "")] if not prefix else []

    def walk(n: Node, indent: str) -> None:
        shown = n.children[:most] if most else n.children
        for i, c in enumerate(shown):
            last = i == len(n.children) - 1
            out.append(f"{indent}{'└─ ' if last else '├─ '}{c.label}" + (f"  {c.note}" if c.note else ""))
            walk(c, indent + ("   " if last else "│  "))
        if len(n.children) > len(shown):
            out.append(f"{indent}└─ … {len(n.children) - len(shown)}")

    walk(node, prefix)
    return out
