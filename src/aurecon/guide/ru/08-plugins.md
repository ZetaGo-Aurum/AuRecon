# Собственные модули

Модуль — это один файл Python. Он лежит в папке `plugins` рядом с историей (`aurecon modules`
называет её) и доступен при следующем запуске: в терминале, на интерактивном экране и в
веб-интерфейсе.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # для сайтов
    contact=Contact.LIGHT,     # PASSIVE, LIGHT или ACTIVE (спрашивает разрешение)
    needs=("probe",),          # модуль, который находит сайты
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(вид, значение, родитель, **факты)` добавляет что-то в дерево: `site`, `url`,
  `form`, `param`, `endpoint`, `email`, `document` или собственный вид.
- `ctx.find(id, asset, "доказательство")` сообщает о проблеме. Если AuRecon её не знает, сначала
  задайте текст: `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(вид, *модули)` отдаёт вещи сразу, как они найдены, пока эти модули не закончат.
  `ctx.result.of(вид)` даёт то, что уже есть; чтобы начать только после другого модуля,
  добавьте `after=("crawl",)`.
- `ctx.http`, `ctx.dns` и `ctx.engine` соблюдают лимиты, прокси и границы сканирования.
- `ctx.key("github")` читает ключ, `ctx.log("info", "…")` пишет в журнал.

Попробуйте его отдельно: `aurecon example.com --only robots`. Плагин с ошибкой не остановит
AuRecon; `aurecon doctor` покажет, что с ним не так.

Плагин работает с вашими правами, как любая программа. Ставьте только то, что прочитали.

## Как библиотека

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
