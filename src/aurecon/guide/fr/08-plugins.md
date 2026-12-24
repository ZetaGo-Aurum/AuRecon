# Vos propres modules

Un module est un seul fichier Python. Il se place dans le dossier `plugins`, à côté de
l'historique (`aurecon modules` l'indique), et il est là au prochain démarrage, dans le
terminal, l'écran interactif et l'interface web.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # pour les sites
    contact=Contact.LIGHT,     # PASSIVE, LIGHT ou ACTIVE (demande l'autorisation)
    needs=("probe",),          # le module qui trouve les sites
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(genre, valeur, parent, **faits)` accroche quelque chose à l'arbre : un `site`,
  `url`, `form`, `param`, `endpoint`, `email`, `document` ou un genre à vous.
- `ctx.find(id, asset, "preuve")` signale un problème. S'il est inconnu d'AuRecon, il reçoit
  d'abord son texte : `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(genre, *modules)` livre les choses dès qu'elles sont trouvées, jusqu'à la fin de
  ces modules. `ctx.result.of(genre)` donne ce qui est déjà là ; pour ne démarrer qu'après un
  autre module, ajoutez `after=("crawl",)`.
- `ctx.http`, `ctx.dns` et `ctx.engine` respectent les limites, le proxy et le périmètre de
  l'analyse.
- `ctx.key("github")` lit une clé, `ctx.log("info", "…")` écrit dans le journal.

Essayez-le seul avec `aurecon example.com --only robots`. Un plugin qui contient une erreur
n'arrête pas AuRecon ; `aurecon doctor` montre ce qui ne va pas.

Un plugin s'exécute avec vos droits, comme tout programme. N'installez que ce que vous avez lu.

## Comme bibliothèque

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
