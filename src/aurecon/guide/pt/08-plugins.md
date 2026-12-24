# Os seus próprios módulos

Um módulo é um único arquivo Python. Ele fica na pasta `plugins`, ao lado do histórico
(`aurecon modules` a indica), e está lá no próximo início, no terminal, na tela interativa e na
interface web.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # para sites
    contact=Contact.LIGHT,     # PASSIVE, LIGHT ou ACTIVE (pede permissão)
    needs=("probe",),          # o módulo que encontra os sites
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(tipo, valor, pai, **fatos)` pendura algo na árvore: um `site`, `url`, `form`,
  `param`, `endpoint`, `email`, `document` ou um tipo seu.
- `ctx.find(id, asset, "evidência")` relata um problema. Um que o AuRecon não conhece recebe
  antes o seu texto: `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(tipo, *módulos)` entrega as coisas assim que são encontradas, até esses módulos
  terminarem. `ctx.result.of(tipo)` dá o que já existe; para começar só depois de outro
  módulo, acrescente `after=("crawl",)`.
- `ctx.http`, `ctx.dns` e `ctx.engine` respeitam limites, proxy e escopo da varredura.
- `ctx.key("github")` lê uma chave, `ctx.log("info", "…")` escreve no registro.

Experimente-o sozinho com `aurecon example.com --only robots`. Um plugin com um erro não para o
AuRecon; `aurecon doctor` mostra o que há de errado com ele.

Um plugin roda com os seus direitos, como qualquer programa. Instale só o que você leu.

## Como biblioteca

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
