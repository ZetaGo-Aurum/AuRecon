# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
"""APIs: OpenAPI and Swagger documents, GraphQL schemas, well-known files."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from aurecon.core.http import Response
from aurecon.core.i18n import T, tr
from aurecon.core.models import Asset, Contact
from aurecon.core.registry import module
from aurecon.core.scan import Context
from aurecon.modules.content import DESTRUCTIVE, Missing
from aurecon.modules.subdomains import late

DOCUMENTS = (
    "swagger.json", "openapi.json", "swagger/v1/swagger.json", "swagger/v2/swagger.json", "v2/api-docs", "v3/api-docs", "api-docs", "api-docs/swagger.json",
    "api-docs.json", "api/swagger.json", "api/openapi.json", "api/api-docs", "api/v1/openapi.json", "api/v1/swagger.json", "api/v2/openapi.json", "api/v3/openapi.json",
    "api/docs.json", "api/docs-json", "docs-json", "docs/openapi.json", "docs/swagger.json", "docs/api-docs.json", "v1/openapi.json", "v1/swagger.json", "rest/api-docs",
    "swagger/doc.json", "swagger/swagger.json", "static/swagger.json", "public/swagger.json", "apispec_1.json", "openapi.yaml", "openapi.yml", "swagger.yaml", "swagger.yml",
    "api/openapi.yaml", "docs/openapi.yaml", "api/schema/", "wp-json/", "discovery/v1/apis", "$metadata", "odata/$metadata", "api/$metadata",
)  # fmt: skip
PAGES = ("swagger-ui.html", "swagger-ui/index.html", "swagger/index.html", "swagger/", "api-docs/", "docs", "api/docs", "api/documentation", "redoc", "api", "documentation")
GRAPHQL = ("graphql", "api/graphql", "graphql/", "v1/graphql", "v2/graphql", "query", "api", "gql", "graph", "graphql/v1", "graphql/console", "index.php?graphql", "api/v1/graphql")
WELL_KNOWN = {
    "openid-configuration": "OpenID Connect", "oauth-authorization-server": "OAuth", "assetlinks.json": "Android App Links", "apple-app-site-association": "Apple Universal Links",
    "jwks.json": "JWKS", "nodeinfo": "NodeInfo", "matrix/server": "Matrix", "mta-sts.txt": "MTA-STS", "webfinger": "WebFinger", "ai-plugin.json": "AI plugin", "mcp.json": "MCP", "gpc.json": "GPC",
}  # fmt: skip
STRANGER = "https://aurecon-cors-check.example"
VERBS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")
INTROSPECTION = """query A{__schema{queryType{name}mutationType{name}subscriptionType{name}types{name kind fields(includeDeprecated:true)
{name args{name type{name kind ofType{name kind}}}type{name kind ofType{name kind ofType{name kind}}}}}}}""".replace("\n", "")


def yaml_paths(text: str) -> dict[str, dict[str, Any]]:
    """Paths and verbs from an OpenAPI document in YAML, without a YAML parser."""
    out: dict[str, dict[str, Any]] = {}
    inside, indent, current = False, 0, ""
    for line in text.splitlines():
        if re.match(r"paths\s*:\s*$", line):
            inside, indent = True, 0
            continue
        if not inside or not line.strip() or line.lstrip().startswith("#"):
            continue
        depth = len(line) - len(line.lstrip())
        if depth == 0:
            break
        if m := re.match(r"\s*['\"]?(/[^'\":]*)['\"]?\s*:\s*$", line):
            indent = indent or depth
            if depth == indent:
                current = m.group(1)
                out[current] = {}
                continue
        if current and (m := re.match(r"\s*(\w+)\s*:\s*$", line)) and m.group(1) in VERBS:
            out[current][m.group(1)] = {}
    return out


class Reader:
    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.found = 0
        self.names: set[str] = set()
        self.seen: set[str] = set()

    # ---- OpenAPI ---------------------------------------------------------------

    def openapi(self, site: Asset, r: Response) -> bool:
        """Reads a Swagger or OpenAPI document. False when it is something else."""
        ctx = self.ctx
        data = r.json()
        if not isinstance(data, dict):
            text = r.text
            if not re.search(r"(?m)^(?:openapi|swagger)\s*:", text[:5000]):
                return False
            data = {"paths": yaml_paths(text), "info": {"title": (re.search(r"(?m)^\s+title\s*:\s*['\"]?([^'\"\n]+)", text) or ["", ""])[1]}}
        elif not (("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict)):
            return False
        if r.hash in self.seen:
            return True
        self.seen.add(r.hash)
        info = data.get("info") if isinstance(data.get("info"), dict) else {}
        bases = self._bases(site, r, data)
        secured = bool(data.get("security"))
        operations = open_operations = 0
        for path, item in list(data["paths"].items())[:5000]:
            if not isinstance(item, dict):
                continue
            methods, params, tags, public = [], [], set(), False
            for verb, operation in item.items():
                if verb not in VERBS or not isinstance(operation, dict):
                    continue
                operations += 1
                methods.append(verb.upper())
                tags.update(str(t) for t in operation.get("tags") or ())
                needs = operation.get("security", secured or None)
                if not needs:
                    open_operations += 1
                    public = True
                for p in (*(operation.get("parameters") or ()), *(item.get("parameters") or ())):
                    if isinstance(p, dict) and p.get("name"):
                        params.append(str(p["name"])[:60])
                body = operation.get("requestBody")
                if isinstance(body, dict):
                    params += self._body_fields(data, body)
            asset = ctx.add(
                "endpoint", f"{bases[0]}{re.sub(r'{[^}]*}', '{}', str(path))}", self._site_of(bases[0], site), source="openapi", via="openapi", methods=methods,
                params=sorted(set(params))[:60], tags=sorted(tags)[:5], open=public or None,
            )  # fmt: skip
            for name in set(params):
                if re.fullmatch(r"[\w.\[\]$-]{1,60}", name):
                    ctx.add("param", name, ctx.root, api=asset.value)
        self.found += operations
        page = ctx.add("url", r.final, site, status=r.status, type="openapi", title=str(info.get("title") or "OpenAPI"), version=str(info.get("version") or ""), operations=operations)
        shown = tr(f"{info.get('title') or 'API'}: {operations} operations, {open_operations} without declared authorisation", f"{info.get('title') or 'API'}: {operations} operasi, {open_operations} tanpa otorisasi yang dinyatakan")
        ctx.find("api-docs", page, f"{r.final} ({shown})", confidence="certain", count=operations)
        for mail in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", json.dumps(info))[:3]:
            ctx.add("email", mail.lower().rstrip("."), ctx.root, page=r.final)
        return True

    def _bases(self, site: Asset, r: Response, data: dict[str, Any]) -> list[str]:
        out = []
        for server in data.get("servers") or ():
            url = str(server.get("url", "")) if isinstance(server, dict) else ""
            if url and "{" not in url:
                out.append(urljoin(r.final, url).rstrip("/"))
        if data.get("host"):  # Swagger 2
            scheme = (data.get("schemes") or [urlsplit(r.final).scheme])[0]
            out.append(f"{scheme}://{data['host']}{str(data.get('basePath') or '').rstrip('/')}")
        elif data.get("basePath"):
            out.append(f"{site.value}{str(data['basePath']).rstrip('/')}")
        good = []
        for url in out:
            host = urlsplit(url).hostname or ""
            if self.ctx.scope.host(host):
                self.names.add(host)
                good.append(url)
            elif host and "." in host:
                self.ctx.add("external", host, self.ctx.root, api=url)
        return good or [site.value]

    def _site_of(self, base: str, site: Asset) -> str:
        key = "site:" + "/".join(base.split("/")[:3])
        return key if key in self.ctx.result.assets else site.key

    @staticmethod
    def _body_fields(data: dict[str, Any], body: dict[str, Any]) -> list[str]:
        for content in (body.get("content") or {}).values():
            schema = content.get("schema") if isinstance(content, dict) else None
            if isinstance(schema, dict) and "$ref" in schema:
                node: Any = data
                for part in str(schema["$ref"]).lstrip("#/").split("/"):
                    node = node.get(part) if isinstance(node, dict) else None
                schema = node
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                return [str(k)[:60] for k in schema["properties"]][:40]
        return []

    # ---- other descriptions --------------------------------------------------------

    def wordpress(self, site: Asset, r: Response) -> bool:
        data = r.json()
        if not (isinstance(data, dict) and isinstance(data.get("routes"), dict) and "namespaces" in data):
            return False
        for route, item in list(data["routes"].items())[:3000]:
            path = re.sub(r"\(\?P<\w+>(?:[^()]|\([^()]*\))*\)", "{}", str(route))
            methods = [m for m in (item.get("methods") or ()) if isinstance(m, str)] if isinstance(item, dict) else []
            self.ctx.add("endpoint", f"{site.value}/wp-json{path}", site, source="wp-json", via="wp-json", methods=methods[:6])
            self.found += 1
        for name in data["namespaces"]:
            plugin = str(name).split("/")[0]
            if plugin not in ("wp", "oembed", "wp-site-health", "wp-block-editor"):
                self.ctx.add("tech", f"WordPress: {plugin}", site, category="plugin", evidence="wp-json")
        return True

    def odata(self, site: Asset, r: Response) -> bool:
        if "<edmx:Edmx" not in r.text[:2000]:
            return False
        base = r.final.rsplit("$metadata", 1)[0].rstrip("/")
        sets = re.findall(r"<(?:EntitySet|FunctionImport|ActionImport)[^>]+Name=\"([^\"]+)\"", r.text)
        for name in sets[:1000]:
            self.ctx.add("endpoint", f"{base}/{name}", site, source="odata", via="odata")
        self.found += len(sets)
        self.ctx.find("api-docs", site, r.final, count=len(sets))
        return True

    async def swagger_page(self, site: Asset, r: Response) -> None:
        """Swagger UI names the document it shows in the page or in a small script."""
        text = r.text
        if not re.search(r"swagger-ui|SwaggerUIBundle|redoc|openapi|scalar", text, re.IGNORECASE):
            return
        for src in re.findall(r"src=[\"']([^\"']*(?:swagger-initializer|swagger-ui-init|init)[^\"']*\.js)", text):
            answer = await self.ctx.http.get(urljoin(r.final, src))
            text += answer.text if answer.status == 200 else ""
        for ref in dict.fromkeys(re.findall(r"(?:\burl|spec-url|data-url|specUrl|configUrl)[\"']?\s*[:=]\s*[\"']([^\"']{3,300})[\"']", text)):
            url = urljoin(r.final, ref)
            if self.ctx.scope.url(url) and "petstore" not in url:
                answer = await self.ctx.http.get(url, limit=20 << 20)
                if answer.status == 200:
                    self.openapi(site, answer)
        if m := re.search(r"[\"']swaggerDoc[\"']\s*:\s*", text):  # the document itself is embedded
            try:
                data, _ = json.JSONDecoder().raw_decode(text[m.end() :])
            except ValueError:
                return
            embedded = Response(url=r.url, final=r.final, status=200, headers=[("content-type", "application/json")], body=json.dumps(data).encode())
            self.openapi(site, embedded.finish())

    # ---- GraphQL ---------------------------------------------------------------------

    async def graphql(self, site: Asset, url: str) -> bool:
        ctx = self.ctx
        headers = {"content-type": "application/json", "accept": "application/json"}

        async def ask(query: str) -> Any:
            r = await ctx.http.request(url, "POST", headers=headers, content=json.dumps({"query": query}).encode(), limit=20 << 20, follow=0)
            data = r.json()
            return data if isinstance(data, dict) else {}

        first = await ask("query A{__typename}")
        errors = json.dumps(first.get("errors", "")) if "errors" in first else ""
        alive = isinstance(first.get("data"), dict) and "__typename" in first["data"]
        if not alive and not re.search(r"GRAPHQL|graphql|must provide|Cannot query|syntax error|persisted", errors, re.IGNORECASE):
            return False
        page = ctx.add("endpoint", url, site, source="graphql", via="graphql", methods=["POST"], graphql=True)
        schema = ((await ask(INTROSPECTION)).get("data") or {}).get("__schema")
        if not isinstance(schema, dict):
            page.data["introspection"] = False
            return True
        types = [t for t in schema.get("types") or () if isinstance(t, dict) and not str(t.get("name", "")).startswith("__")]
        table = {t.get("name"): t for t in types}
        page.data["introspection"] = True
        for kind, key in (("query", "queryType"), ("mutation", "mutationType"), ("subscription", "subscriptionType")):
            root = table.get((schema.get(key) or {}).get("name")) or {}
            names = [f for f in root.get("fields") or () if isinstance(f, dict)]
            page.data[kind] = [str(f.get("name")) for f in names][:500]
            for f in names[:1000]:
                args = [str(a.get("name")) for a in f.get("args") or () if isinstance(a, dict)]
                ctx.add("endpoint", f"{url}#{kind}.{f.get('name')}", page, source="graphql", via="graphql", params=args[:40], methods=[kind])
                self.found += 1
        ctx.find("graphql-introspection", page, url, confidence="certain", count=len(types))
        return True


@module(
    "api",
    T("APIs", "API"),
    T("OpenAPI, Swagger, GraphQL, OData, WordPress REST and well-known files", "OpenAPI, Swagger, GraphQL, OData, REST WordPress, dan berkas well-known"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    after=("probe", "webports", "tech", "crawl", "js"),
    needs=("tech", "js"),
)
async def api(ctx: Context) -> None:
    reader = Reader(ctx)
    gate = asyncio.Semaphore(4)
    sites = [s for s in ctx.result.of("site") if not s.data.get("twin") and int(s.data.get("status", 0)) < 500][: ctx.limit("sites")]

    async def one(site: Asset) -> None:
        async with gate:
            root = f"{site.value}/"
            hints = [e.value for k in ("endpoint", "url") for e in ctx.result.of(k) if e.value.startswith(root) and re.search(r"swagger|openapi|api-?docs|\$metadata", e.value, re.IGNORECASE)]
            urls = dict.fromkeys([root + p for p in DOCUMENTS] + [h for h in hints if "{" not in h])
            async for r in ctx.engine.fetch(ctx.http, list(urls), body=20 << 20, max_body=20 << 20, retries=0, follow=2):
                if r.status == 200 and not r.error and not (reader.openapi(site, r) or reader.wordpress(site, r) or reader.odata(site, r)) and "html" in r.ctype:
                    await reader.swagger_page(site, r)
            async for r in ctx.engine.fetch(ctx.http, [root + p for p in PAGES], body=2 << 20, retries=0, follow=3):
                if r.status == 200:
                    await reader.swagger_page(site, r)
            await well_known(ctx, site)
            seen = [e.value for e in ctx.result.of("endpoint") if e.value.startswith(root) and re.search(r"graphql|/gql", e.value, re.IGNORECASE) and "{" not in e.value and "#" not in e.value]
            for url in dict.fromkeys([*seen[:5], *(root + p for p in GRAPHQL)]):
                if await reader.graphql(site, url):
                    break
            ctx.progress(0, note=tr(f"{reader.found} operations", f"{reader.found} operasi"))

    await asyncio.gather(*(one(s) for s in sites))
    await late(ctx, reader.names, "api")
    ctx.note(tr(f"{reader.found} operations", f"{reader.found} operasi"))


async def well_known(ctx: Context, site: Asset) -> None:
    async for r in ctx.engine.fetch(ctx.http, [f"{site.value}/.well-known/{n}" for n in WELL_KNOWN], body=1 << 20, retries=0, follow=1):
        name = r.url.split("/.well-known/")[1]
        text = r.text.lstrip()
        if r.status != 200 or not (text.startswith(("{", "[")) or text.lower().startswith("version")):
            continue
        ctx.add("url", r.url, site, source="well-known", status=200, type=r.ctype, title=WELL_KNOWN[name], length=r.length)
        data = r.json()
        if name in ("openid-configuration", "oauth-authorization-server") and isinstance(data, dict):
            for key, value in data.items():
                if key.endswith(("_endpoint", "_uri")) and isinstance(value, str) and value.startswith("http"):
                    host = urlsplit(value).hostname or ""
                    if ctx.scope.host(host):
                        ctx.add("endpoint", value, site, source="oidc", via="oidc")
                    else:
                        ctx.add("external", host, ctx.root, api=value)
            ctx.add("tech", "OpenID Connect", site, category="identity", evidence=str(data.get("issuer", ""))[:200])
        for package in set(re.findall(r"\"package_name\"\s*:\s*\"([\w.]+)\"", text)):
            ctx.add("external", "play.google.com", ctx.root, app=package)
            ctx.add("account", f"https://play.google.com/store/apps/details?id={package}", ctx.root, network="Google Play")
        for app in set(re.findall(r"\"([A-Z0-9]{10}\.[\w.\-]+)\"", text)):
            site.data.setdefault("ios_apps", [])
            if app not in site.data["ios_apps"]:
                site.data["ios_apps"].append(app)


@module(
    "endpoints",
    T("Endpoint check", "Cek endpoint"),
    T("Asks which of the endpoints from scripts and documents really answer", "Mencari endpoint dari skrip dan dokumen yang benar-benar menjawab"),
    kinds=("web", "ip"),
    contact=Contact.ACTIVE,
    after=("js", "api", "crawl", "dirs"),
    needs=("js", "api"),
)
async def endpoints(ctx: Context) -> None:
    """Plain GET requests, never to anything that sounds like an action."""
    by_site: dict[str, list[Asset]] = {}
    for e in ctx.result.of("endpoint"):
        methods = e.data.get("methods") or ["GET"]
        if "GET" not in methods or e.data.get("via") in ("route", "graphql") or "#" in e.value or "[" in e.value or not e.value.startswith("http"):
            continue
        if DESTRUCTIVE.search(e.value) or re.search(r"logout|signout|keluar", e.value, re.IGNORECASE) or not ctx.scope.url(e.value.replace("{}", "1")):
            continue
        by_site.setdefault("/".join(e.value.split("/")[:3]), []).append(e)
    done = alive = 0
    total = sum(map(len, by_site.values()))
    for base, group in by_site.items():
        missing = Missing(f"{base}/")
        folders = {"", *("/".join(urlsplit(e.value).path.strip("/").split("/")[:1]) for e in group if urlsplit(e.value).path.count("/") > 1)}
        questions = {f"{base}/{f + '/' if f else ''}{name}": name for f in sorted(folders)[:20] for _, name in missing.questions([""])}
        async for r in ctx.engine.fetch(ctx.http, list(questions), retries=0):
            if not r.error:
                missing.learn(r, questions[r.url])
        urls = {e.value.replace("{}", "1"): e for e in group[: 400 if ctx.profile.level < 3 else 5000]}
        reflecting: list[Asset] = []
        async for r in ctx.engine.fetch(ctx.http, list(urls), retries=0, max_body=512 << 10, headers={**ctx.http.extra, "origin": STRANGER}):
            done += 1
            if done % 25 == 0:
                ctx.progress(done, total)
            asset = urls.get(r.url)
            if asset is None or r.error:
                continue
            real = not missing.is_missing(r)
            alive += real
            # Item 1 may not exist although the route does, and documentation outranks one 404.
            certain = "{}" not in asset.value and asset.data.get("via") not in ("openapi", "wp-json", "odata", "oidc")
            ctx.add("endpoint", asset.value, status=r.status, type=r.ctype, length=r.length if real else None, dead=True if not real and certain else None)
            if real and r.header("access-control-allow-origin") == STRANGER and r.header("access-control-allow-credentials").lower() == "true":
                reflecting.append(asset)
        if reflecting:
            reflecting.sort(key=lambda a: a.value)
            ctx.find("cors-reflect", reflecting[0], f"Origin: {STRANGER} -> {', '.join(sorted(a.value for a in reflecting)[:8])}")
    ctx.progress(total, total, tr(f"{alive} of {total} answer", f"{alive} dari {total} menjawab"))
