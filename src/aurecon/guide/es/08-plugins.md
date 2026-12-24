# Sus propios módulos

Un módulo es un solo archivo de Python. Va en la carpeta `plugins`, junto al historial
(`aurecon modules` la indica), y está disponible en el siguiente arranque, en la terminal, en
la pantalla interactiva y en la interfaz web.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # para sitios
    contact=Contact.LIGHT,     # PASSIVE, LIGHT o ACTIVE (pide permiso)
    needs=("probe",),          # el módulo que encuentra los sitios
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(tipo, valor, padre, **datos)` cuelga algo del árbol: un `site`, `url`, `form`,
  `param`, `endpoint`, `email`, `document` o un tipo propio.
- `ctx.find(id, asset, "prueba")` informa de un problema. Uno que AuRecon no conozca recibe
  antes su texto: `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(tipo, *módulos)` entrega las cosas en cuanto se encuentran, hasta que esos módulos
  terminan. `ctx.result.of(tipo)` da lo que ya hay; para empezar solo después de otro módulo,
  añada `after=("crawl",)`.
- `ctx.http`, `ctx.dns` y `ctx.engine` respetan los límites, el proxy y el alcance del escaneo.
- `ctx.key("github")` lee una clave, `ctx.log("info", "…")` escribe en el registro.

Pruébelo solo con `aurecon example.com --only robots`. Un plugin con un error no detiene
AuRecon; `aurecon doctor` muestra qué le pasa.

Un plugin se ejecuta con sus derechos, como cualquier programa. Instale solo lo que haya leído.

## Como biblioteca

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
