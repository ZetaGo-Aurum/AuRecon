# Eigene Module

Ein Modul ist eine einzige Python-Datei. Sie liegt im Ordner `plugins` neben dem Verlauf
(`aurecon modules` nennt ihn) und ist beim nächsten Start da, im Terminal, in der
interaktiven Oberfläche und in der Weboberfläche.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # für Websites
    contact=Contact.LIGHT,     # PASSIVE, LIGHT oder ACTIVE (fragt nach Erlaubnis)
    needs=("probe",),          # das Modul, das die Websites findet
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(art, wert, eltern, **fakten)` hängt etwas in den Baum: `site`, `url`, `form`,
  `param`, `endpoint`, `email`, `document` oder eine eigene Art.
- `ctx.find(id, asset, "nachweis")` meldet ein Problem. Kennt AuRecon es noch nicht, bekommt
  es zuerst seinen Text: `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(art, *module)` liefert Dinge, sobald sie gefunden sind, bis diese Module fertig
  sind. `ctx.result.of(art)` gibt, was schon da ist; um erst nach einem anderen Modul zu
  starten, ergänzen Sie `after=("crawl",)`.
- `ctx.http`, `ctx.dns` und `ctx.engine` halten sich an Grenzen, Proxy und Umfang des Scans.
- `ctx.key("github")` liest einen Schlüssel, `ctx.log("info", "…")` schreibt ins Protokoll.

Probieren Sie es allein aus mit `aurecon example.com --only robots`. Ein Plugin mit einem
Fehler hält AuRecon nicht auf; `aurecon doctor` zeigt, was daran nicht stimmt.

Ein Plugin läuft mit Ihren Rechten, wie jedes Programm. Installieren Sie nur, was Sie
gelesen haben.

## Als Bibliothek

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
