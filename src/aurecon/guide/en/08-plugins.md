# Your own modules

A module is one Python file. It lies in the folder `plugins` next to the history
(`aurecon modules` names it) and is there at the next start, in the terminal, the
interactive screen and the web interface alike.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt", "robots.txt"),
    T("Folders the owner would rather not see in a search engine", "Folder yang tidak ingin tampil di mesin pencari"),
    kinds=("web",),            # for sites
    contact=Contact.LIGHT,     # PASSIVE, LIGHT or ACTIVE (asks for permission)
    needs=("probe",),          # the module that finds the sites
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(kind, value, parent, **facts)` puts something into the tree: a `site`, `url`,
  `form`, `param`, `endpoint`, `email`, `document`, or a kind of your own.
- `ctx.find(id, asset, "evidence")` reports a problem. One that AuRecon does not know gets
  its text first:
  `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title", "judul"), T("why", "alasan"), T("fix", "solusi"))`
- `ctx.each(kind, *modules)` yields things as soon as they are found, until these modules
  are done. `ctx.result.of(kind)` gives what is there already; to start only after another
  module, add `after=("crawl",)`.
- `ctx.http`, `ctx.dns` and `ctx.engine` respect limits, proxy and scope of the scan.
- `ctx.key("github")` reads a key, `ctx.log("info", "…")` writes to the journal.

Try it alone with `aurecon example.com --only robots`. A plugin with a mistake does not
stop AuRecon; `aurecon doctor` shows what is wrong with it.

A plugin runs with your rights, like any program. Install only what you have read.

## As a library

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
