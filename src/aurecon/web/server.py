# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""The web interface and its JSON API.

It can start scans and shows what they found, so it is kept shut by default:
it listens on this machine only, needs the token printed at the start, answers
only to its own host name (against DNS rebinding) and takes changes only from
its own page (against cross-site requests).
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sys
import threading
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import uvicorn
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aurecon import DEFAULT_PORT, __version__, guide
from aurecon.core import doctor, laws, paths, profiles, region
from aurecon.core.config import CHOICES, SETTINGS, Config, ConfigError, choice
from aurecon.core.i18n import LANGUAGES, language, set_language, tr
from aurecon.core.legal import NOTICE, law
from aurecon.core.loose import parse, split
from aurecon.core.models import ScanResult
from aurecon.core.plan import KINDS, Plan, read_options
from aurecon.core.profiles import PROFILES
from aurecon.core.registry import load
from aurecon.core.scan import Scan
from aurecon.core.store import Store, diff
from aurecon.core.targets import TargetError
from aurecon.core.text import to_json
from aurecon.report import export, html
from aurecon.report.tree import build
from aurecon.report.view import details, moment, row, subject, table, view
from aurecon.report.words import SEVERITY_NAMES
from aurecon.ui.theme import css

STATIC = Path(__file__).resolve().parent / "static"
MOST_RUNNING = 4
MOST_BODY = 256 << 10
MOST_UPLOAD = 128 << 20
CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
HEADERS = {
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "cache-control": "no-store",
}


class Json(JSONResponse):
    """Takes whatever a target may have put into a result."""

    def render(self, content: Any) -> bytes:
        return to_json(content, separators=(",", ":")).encode()


class Guard:
    """Lets in the owner's browser and scripts that know the token, nobody else."""

    def __init__(self, app: ASGIApp, *, token: str, names: set[str]) -> None:
        self.app, self.token, self.names = app, token, names
        self.session = secrets.token_urlsafe(32)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def dressed(message: Message) -> None:
            if message["type"] == "http.response.start":
                have = {k.lower() for k, _ in message["headers"]}
                message["headers"] = [*message["headers"], *((k.encode(), v.encode()) for k, v in HEADERS.items() if k.encode() not in have)]
            await send(message)

        request = Request(scope, receive)
        response = self.check(request)
        await (response or self.app)(scope, receive, dressed)

    def known_host(self, host: str) -> bool:
        name = split(f"//{host}").hostname or ""
        try:
            ipaddress.ip_address(name)
            return True  # rebinding needs a name
        except ValueError:
            return name.lower() in self.names

    def check(self, request: Request) -> Response | None:
        """None lets the request pass."""
        host = request.headers.get("host", "")
        if not self.known_host(host):
            return PlainTextResponse("unknown host name", 421)
        cookie = f"aurecon_{request.url.port or 80}"
        given = request.query_params.get("token")
        if given is not None and request.method == "GET" and request.url.path == "/":
            if not self.same(given, self.token):
                return login(True)
            answer = RedirectResponse("/", 303)
            answer.set_cookie(cookie, self.session, httponly=True, samesite="strict", max_age=30 * 86400)
            return answer
        scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer" and self.same(bearer.strip(), self.token):
            return None
        if not self.same(request.cookies.get(cookie, ""), self.session):
            return login() if request.url.path == "/" else Json({"error": tr("not signed in; open the address shown in the terminal")}, 401)
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if request.headers.get("x-aurecon") != "1" or (origin and split(origin).netloc != host):
                return Json({"error": "cross-site request"}, 403)
        return None

    @staticmethod
    def same(a: str, b: str) -> bool:
        return hmac.compare_digest(a.encode(), b.encode())


def login(wrong: bool = False) -> Response:
    text = tr("Paste the token from the terminal where <code>aurecon serve</code> runs.")
    bad = f'<p class="wrong" role="alert">{tr("That token is not right.")}</p>' if wrong else ""
    page = f"""<!doctype html><html {html.root()}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>AuRecon</title><style>{css(str(Config.load().get("general.theme")))}{(STATIC / "app.css").read_text("utf-8")}</style></head>
<body><main class="login"><p class="mark" aria-hidden="true"><b>Au</b></p><h1>AuRecon</h1><p>{text}</p>{bad}
<form action="/" method="get"><input name="token" type="password" aria-label="{tr("Token")}" autocomplete="off" autofocus required><button class="main">{tr("Open")}</button></form></main></body></html>"""
    return HTMLResponse(page, 401, {"content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"})


def refuse(text: object, status: int = 400) -> HTTPException:
    return HTTPException(status, str(text))


@dataclass
class Run:
    scan: Scan
    task: asyncio.Task[None]
    changes: int = 0  # counts up with every new or changed asset and finding


class Desk:
    """The scans of this server, running and stored."""

    def __init__(self) -> None:
        self.runs: dict[str, Run] = {}
        self.shelf: dict[str, ScanResult] = {}  # the last few stored results that were opened
        self.shop: Any = None

    # ---- results -------------------------------------------------------------

    def result(self, ref: str) -> ScanResult:
        if run := self.runs.get(ref):
            return run.scan.result
        if ref not in self.shelf:
            found = Store().load(ref) if re.fullmatch(r"[0-9a-f]{12}", ref) else None
            if found is None:
                raise refuse(tr("no such scan"), 404)
            while len(self.shelf) >= 4:
                self.shelf.pop(next(iter(self.shelf)))
            self.shelf[ref] = found
        return self.shelf[ref]

    def begin(self, scan: Scan, upload: Path | None = None) -> str:
        if len(self.runs) >= MOST_RUNNING:
            raise refuse(tr("{count} scans are already running", count=MOST_RUNNING), 429)
        run = Run(scan, asyncio.create_task(self.work(scan, upload)))
        self.runs[scan.result.id] = run

        def heard(event: dict[str, Any]) -> None:
            if event["type"] in ("asset", "finding"):
                run.changes += 1

        scan.listeners.append(heard)
        return scan.result.id

    async def work(self, scan: Scan, upload: Path | None) -> None:
        try:
            result = await scan.run()
            if upload:  # the temporary path means nothing to the reader
                text = json.dumps(result.to_dict(), default=str).replace(json.dumps(str(upload))[1:-1], json.dumps(upload.name)[1:-1])
                result = ScanResult.from_dict(json.loads(text))
            self.shelf[result.id] = result
            await asyncio.to_thread(Store().save, result)
        except Exception as e:
            print(f"! {type(e).__name__}: {e}", file=sys.stderr)
        finally:
            self.runs.pop(scan.result.id, None)
            if upload:
                shutil.rmtree(upload.parent, ignore_errors=True)

    async def close(self) -> None:
        for run in list(self.runs.values()):
            run.scan.cancel()
        if self.runs:
            await asyncio.wait([r.task for r in self.runs.values()], timeout=4)
        if self.shop is not None:
            self.shop.shutdown()

    # ---- pages ---------------------------------------------------------------

    async def index(self, request: Request) -> Response:
        page = (STATIC / "index.html").read_text("utf-8")
        words = html.words(language=language(), languages=[[code, x.name] for code, x in LANGUAGES.items()])
        return HTMLResponse(page.replace('lang="en"', html.root()).replace("<!-- words -->", words))

    async def theme(self, request: Request) -> Response:
        return Response(css(str(Config.load().get("general.theme"))), media_type="text/css")

    async def static(self, request: Request) -> Response:
        return FileResponse(STATIC / request.url.path.lstrip("/"), headers={"cache-control": "no-cache"})

    async def state(self, request: Request) -> Response:
        cfg = Config.load()
        recent = [
            {
                "id": r["id"],
                "target": r["target"] if r["target"] != "local" else str(KINDS.get(r["kind"], r["kind"])),
                "when": moment(r["started"]),
                "depth": str(PROFILES[r["profile"]].title) if r["profile"] in PROFILES else r["profile"],
                "score": r["score"],
                "levels": [{"name": k, "count": n} for k, n in r["severities"].items() if n],
            }
            for r in await asyncio.to_thread(Store().list, "", 100)
        ]
        running = [{"id": i, "target": subject(run.scan.result)} for i, run in self.runs.items()]
        depth = profiles.find(str(cfg.get("scan.profile"))) or PROFILES["standard"]
        return Json(
            {
                "version": __version__,
                "profiles": [{"name": p.name, "karat": p.karat, "title": str(p.title), "about": str(p.about)} for p in PROFILES.values()],
                "profile": depth.name,
                "running": running,
                "recent": recent,
            }
        )

    # ---- starting ------------------------------------------------------------

    @staticmethod
    async def body(request: Request) -> dict[str, Any]:
        raw = b""
        async for part in request.stream():
            raw += part
            if len(raw) > MOST_BODY:
                raise refuse("too large", 413)
        data = parse(raw or b"{}")
        if not isinstance(data, dict):
            raise refuse("not a JSON object")
        return data

    @staticmethod
    def words(data: dict[str, Any], name: str) -> list[str]:
        value = data.get(name) or []
        if isinstance(value, str):
            value = re.split(r"[\n,]" if name != "header" else r"\n", value)
        if not isinstance(value, list):
            raise refuse(f"{name}: list")
        return [str(x).strip() for x in value if str(x).strip()][:200]

    def plan(self, data: dict[str, Any]) -> Plan:
        profile = profiles.find(str(data.get("profile") or Config.load().get("scan.profile")))
        if profile is None:
            raise refuse(tr("unknown depth"))
        options = read_options({"header": self.words(data, "header"), "include": self.words(data, "include"), "exclude": self.words(data, "exclude"), "ports": str(data.get("ports") or "")})
        plan = Plan.make(str(data.get("target") or ""), profile, kind=str(data.get("kind") or ""), only=self.words(data, "only"), also=self.words(data, "also"), skip=self.words(data, "skip"), options=options)
        if plan.target.kind == "file":
            raise TargetError(tr("choose the file with the file button"))
        return plan

    async def detect(self, request: Request) -> Response:
        try:
            plan = self.plan({"target": request.query_params.get("target", ""), "profile": request.query_params.get("profile", "")})
        except TargetError as e:
            return Json({"error": str(e)})
        return Json({"kind": str(KINDS[plan.target.kind]), "modules": len(plan.modules()), "asks": plan.needs_permission})

    async def start(self, request: Request) -> Response:
        """Answers 428 with a question until notice and permission are settled."""
        data = await self.body(request)
        try:
            plan = self.plan(data)
            cfg = Config.load()
            if data.get("rps"):
                cfg.override("scan.rps", data["rps"])
        except (TargetError, ConfigError) as e:
            raise refuse(e) from None
        if halt := self.agree(cfg, data):
            return halt
        if plan.needs_permission:
            if data.get("permission") not in ("yes", "no"):
                return Json({"ask": "permission", "title": tr("Permission"), "text": plan.question, "law": law(cfg, plan.target), "yes": tr("Yes, I may"), "no": tr("No, visit only")}, 428)
            if data["permission"] == "yes":
                plan.allow("web")
            else:
                plan.soften()
        if not plan.modules():
            raise refuse(tr("Nothing is left to run at this depth without permission."))
        return Json({"id": self.begin(plan.scan(cfg))}, 201)

    @staticmethod
    def agree(cfg: Config, data: dict[str, Any]) -> Response | None:
        if cfg.get("legal.accepted"):
            return None
        if data.get("agreed") is not True:
            return Json({"ask": "agreed", "title": tr("Before you start"), "text": str(NOTICE), "law": law(cfg), "yes": tr("I agree"), "no": tr("Cancel")}, 428)
        stored = Config.load()
        stored.set("legal.accepted", True)
        stored.save()
        return None

    async def file(self, request: Request) -> Response:
        """Metadata of an uploaded file. It is deleted as soon as it has been read."""
        if halt := self.agree(Config.load(), {"agreed": request.query_params.get("agreed") == "1"}):
            return halt
        name = re.sub(r"[^\w.\- ]", "_", Path(request.query_params.get("name", "")).name).strip(". ")[-100:] or "file"
        folder = paths.ensure(paths.cache_dir() / "uploads" / secrets.token_hex(8))
        path, size = folder / name, 0
        try:
            with path.open("wb") as out:
                async for part in request.stream():
                    size += len(part)
                    if size > MOST_UPLOAD:
                        raise refuse(tr("file larger than 128 MB"), 413)
                    out.write(part)
            plan = Plan.make(str(path), PROFILES["standard"], kind="file")
            return Json({"id": self.begin(plan.scan(), path)}, 201)
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            raise

    async def practice(self, request: Request) -> Response:
        if self.shop is None:
            from aurecon import demo

            self.shop = demo.start()
        return Json({"target": f"http://127.0.0.1:{self.shop.server_port}/"})

    # ---- one scan ------------------------------------------------------------

    async def scan(self, request: Request) -> Response:
        ref = request.path_params["id"]
        r = self.result(ref)
        run = self.runs.get(ref)
        start = request.query_params.get("log", "0")
        return Json({**view(r, int(start) if start.isdecimal() else 0), "running": bool(run), "changes": run.changes if run else -1})

    async def since(self, request: Request) -> Response:
        """What is new or gone compared with the scan before."""
        r = self.result(request.path_params["id"])
        old = await asyncio.to_thread(Store().previous, r)
        if old is None or request.path_params["id"] in self.runs:
            return Json(None)
        change = diff(old, r)
        return Json(
            {
                "id": old.id,
                "when": moment(old.started),
                "added": [row(a) for a in change["added"][:500]],
                "removed": [row(a) for a in change["removed"][:500]],
                "new_findings": [self.line(f) for f in change["new_findings"]],
                "fixed_findings": [self.line(f) for f in change["fixed_findings"]],
            }
        )

    @staticmethod
    def line(f: Any) -> dict[str, str]:
        from aurecon.core.findings import describe

        return {"severity": f.severity.label, "label": str(SEVERITY_NAMES[f.severity]), "title": describe(f)[0], "where": f.asset.partition(":")[2]}

    async def tree(self, request: Request) -> Response:
        return Json(build(self.result(request.path_params["id"])).to_dict())

    async def assets(self, request: Request) -> Response:
        q = request.query_params
        start, limit = (int(q[k]) if q.get(k, "").isdecimal() else d for k, d in (("from", 0), ("limit", 200)))
        return Json(table(self.result(request.path_params["id"]), q.get("kind", ""), q.get("q", ""), start, min(limit, 100_000)))

    async def asset(self, request: Request) -> Response:
        r = self.result(request.path_params["id"])
        a = r.assets.get(request.query_params.get("key", ""))
        if a is None:
            raise refuse(tr("no such asset"), 404)
        return Json(details(r, a))

    async def shot(self, request: Request) -> Response:
        a = self.result(request.path_params["id"]).assets.get(request.query_params.get("key", ""))
        path = Path(str(a.data.get("screenshot", ""))) if a else Path()
        folder = (paths.data_dir() / "shots").resolve()
        if path.suffix != ".png" or not path.resolve().is_relative_to(folder) or not path.is_file():
            raise refuse(tr("no picture"), 404)
        return FileResponse(path, media_type="image/png")

    async def report(self, request: Request) -> Response:
        r = self.result(request.path_params["id"])
        fmt = request.path_params["fmt"]
        if fmt not in export.FORMATS:
            raise refuse(tr("'{name}': unknown report type; use {formats}", name=fmt, formats=", ".join(export.FORMATS)), 404)
        text = await asyncio.to_thread(export.FORMATS[fmt][0], r)
        safe = re.sub(r"[^A-Za-z0-9.\-]+", "-", r.target).strip("-.")[:60] or r.kind
        headers = {"content-disposition": f"attachment; filename*=UTF-8''{quote(f'aurecon-{safe}-{r.id[:6]}.{fmt}')}", "content-security-policy": "sandbox"}
        return Response(text, media_type="application/octet-stream", headers=headers)

    async def stop(self, request: Request) -> Response:
        if run := self.runs.get(request.path_params["id"]):
            run.scan.cancel()
        return Json({"ok": True})

    async def skip(self, request: Request) -> Response:
        if run := self.runs.get(request.path_params["id"]):
            run.scan.skip_module(request.path_params["module"])
        return Json({"ok": True})

    async def delete(self, request: Request) -> Response:
        ref = request.path_params["id"]
        if ref in self.runs:
            raise refuse(tr("stop the scan first"), 409)
        self.result(ref)
        self.shelf.pop(ref, None)
        await asyncio.to_thread(Store().delete, ref)
        shutil.rmtree(paths.data_dir() / "shots" / ref, ignore_errors=True)
        return Json({"ok": True})

    # ---- the rest ------------------------------------------------------------

    async def settings(self, request: Request) -> Response:
        cfg = Config.load()
        if request.method == "PUT":
            data = await self.body(request)
            try:
                for name, value in data.items():
                    if name == "legal.accepted" or name not in SETTINGS:
                        raise ConfigError(name)
                    if cfg.set(name, value) == SETTINGS[name][0]:
                        cfg.unset(name)
                await asyncio.to_thread(cfg.save)
                if "general.language" in data:
                    set_language(str(cfg.get("general.language")))
            except (ConfigError, OSError) as e:
                raise refuse(e) from None
        out = []
        for name, (default, about) in SETTINGS.items():
            if name == "legal.accepted":
                continue
            value = cfg.get(name)
            if name.startswith("keys."):  # a stored key never leaves the machine again
                out.append({"name": name, "about": str(about), "type": "key", "set": bool(value)})
            else:
                kind = "choice" if name in CHOICES else "switch" if isinstance(default, bool) else "number" if isinstance(default, int) else "text"
                out.append({"name": name, "about": str(about), "type": kind, "value": ", ".join(value) if isinstance(value, list) else value, "choices": [[c, choice(name, c)] for c in CHOICES.get(name, ())]})
        return Json(out)

    async def modules(self, request: Request) -> Response:
        return Json([{"name": m.name, "title": str(m.title), "about": str(m.about), "kinds": m.kinds, "contact": m.contact.name.lower(), "level": m.level} for m in load().values()])

    async def guide(self, request: Request) -> Response:
        return Json([{"name": t.name, "title": t.title} for t in guide.topics()])

    async def topic(self, request: Request) -> Response:
        from markdown_it import MarkdownIt

        text = guide.read(request.path_params["name"])
        if text is None:
            raise refuse(tr("no such page"), 404)
        return Json({"html": MarkdownIt("commonmark", {"html": False}).enable("table").render(text)})

    async def laws(self, request: Request) -> Response:
        """Without a word everything, and the user's own country first."""
        text = request.query_params.get("q", "").strip()
        groups = laws.grouped(laws.find(text))
        if not text and (own := laws.of_country(region.home(Config.load()))):
            groups.insert(0, (tr("Your country"), [(laws.place_name(p), [x for x in own if x.place == p]) for p in dict.fromkeys(x.place for x in own)]))
        code = laws.country(text)
        missing = tr("no entry for {country} yet; the treaties are under: {command}", country=laws.place_name(code), command="world") if code else tr("Nothing matches.")

        def one(x: laws.Law) -> dict[str, Any]:
            other = x.title if x.name != x.title else x.english
            return {"name": x.name, "other": other, "refs": x.refs(), "note": tr(x.note) if x.note else "", "url": x.url}

        return Json({"about": laws.about(), "missing": missing, "groups": [{"name": name, "places": [{"name": p, "laws": [one(x) for x in items]} for p, items in places]} for name, places in groups]})

    async def doctor(self, request: Request) -> Response:
        return Json([{"name": c.name, "state": c.state, "text": c.text, "advice": c.advice} for c in await doctor.examine()])


def make_app(token: str, names: set[str] | None = None, desk: Desk | None = None) -> Starlette:
    d = desk or Desk()

    @contextlib.asynccontextmanager
    async def life(_: Starlette) -> AsyncIterator[None]:
        yield
        await d.close()

    async def problem(request: Request, error: Exception) -> Response:
        status = error.status_code if isinstance(error, HTTPException) else 500
        text = error.detail if isinstance(error, HTTPException) else f"{type(error).__name__}: {error}"
        return Json({"error": text}, status)

    routes: list[tuple[str, Callable[[Request], Awaitable[Response]], str]] = [
        ("/", d.index, "GET"),
        ("/theme.css", d.theme, "GET"),
        ("/app.css", d.static, "GET"),
        ("/app.js", d.static, "GET"),
        ("/icon.svg", d.static, "GET"),
        ("/api/state", d.state, "GET"),
        ("/api/detect", d.detect, "GET"),
        ("/api/scans", d.start, "POST"),
        ("/api/file", d.file, "POST"),
        ("/api/practice", d.practice, "POST"),
        ("/api/scans/{id}", d.scan, "GET"),
        ("/api/scans/{id}", d.delete, "DELETE"),
        ("/api/scans/{id}/tree", d.tree, "GET"),
        ("/api/scans/{id}/assets", d.assets, "GET"),
        ("/api/scans/{id}/asset", d.asset, "GET"),
        ("/api/scans/{id}/shot", d.shot, "GET"),
        ("/api/scans/{id}/since", d.since, "GET"),
        ("/api/scans/{id}/report.{fmt}", d.report, "GET"),
        ("/api/scans/{id}/stop", d.stop, "POST"),
        ("/api/scans/{id}/skip/{module}", d.skip, "POST"),
        ("/api/settings", d.settings, "GET"),
        ("/api/settings", d.settings, "PUT"),
        ("/api/modules", d.modules, "GET"),
        ("/api/guide", d.guide, "GET"),
        ("/api/guide/{name}", d.topic, "GET"),
        ("/api/laws", d.laws, "GET"),
        ("/api/doctor", d.doctor, "GET"),
    ]
    return Starlette(
        routes=[Route(path, work, methods=[method]) for path, work, method in routes],
        middleware=[Middleware(Guard, token=token, names={"localhost", *(names or ())}), Middleware(GZipMiddleware, minimum_size=2000)],
        exception_handlers={HTTPException: problem, Exception: problem},
        lifespan=life,
    )


def listen(host: str, port: int | None) -> socket.socket:
    """The wanted port, or the first free one from 7979 on when none was asked for."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    for candidate in (port,) if port is not None else range(DEFAULT_PORT, DEFAULT_PORT + 20):
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            if os.name == "posix":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, candidate))
            return sock
        except OSError:
            sock.close()
            if port is not None or candidate == DEFAULT_PORT + 19:
                raise
    raise AssertionError


def serve(host: str = "127.0.0.1", port: int | None = None, browse: bool = True, names: tuple[str, ...] = ()) -> None:
    """Runs until Ctrl+C. Raises OSError when the address cannot be used, ConfigError when the token is too short."""
    from rich.text import Text

    from aurecon.ui.browse import open_url
    from aurecon.ui.theme import console

    token = os.environ.get("AURECON_TOKEN", "").strip() or secrets.token_urlsafe(24)
    if len(token) < 16:  # short ones can be guessed
        raise ConfigError(tr("AURECON_TOKEN needs at least 16 characters"))
    sock = listen(host, port)
    chosen = sock.getsockname()[1]
    address = ipaddress.ip_address(sock.getsockname()[0].partition("%")[0])
    shown = "127.0.0.1" if address.is_unspecified or address.is_loopback else str(address)
    url = f"http://{f'[{shown}]' if ':' in shown else shown}:{chosen}/"
    screen = console(stderr=True, theme=str(Config.load().get("general.theme")))
    screen.print(Text.assemble(("AuRecon ", "au.bright"), (tr("web interface"), "au"), "\n  ", (f"{url}?token={quote(token)}", "bold")), soft_wrap=True)
    if address.is_loopback:
        screen.print(Text("  " + tr("From another machine: ") + f"ssh -L {chosen}:127.0.0.1:{chosen} user@server", "dim"), soft_wrap=True)
    else:
        screen.print(Text("  " + tr("Open to the network, without encryption. Whoever has the token can start scans from this machine."), "sev.medium"), soft_wrap=True)
    screen.print(Text("  " + tr("Ctrl+C stops it."), "dim"))
    if browse:
        threading.Timer(0.8, open_url, (f"{url}?token={quote(token)}",)).start()
    config = uvicorn.Config(make_app(token, set(names)), log_level="error", access_log=False, server_header=False, timeout_graceful_shutdown=3)
    with contextlib.suppress(KeyboardInterrupt):
        uvicorn.Server(config).run(sockets=[sock])
