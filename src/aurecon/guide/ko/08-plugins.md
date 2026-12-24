# 나만의 모듈

모듈은 파이썬 파일 하나입니다. 기록 옆의 `plugins` 폴더에 두면(`aurecon modules`가 위치를 알려
줍니다) 다음에 시작할 때부터 터미널, 대화형 화면, 웹 화면에서 똑같이 쓸 수 있습니다.

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # 사이트용
    contact=Contact.LIGHT,     # PASSIVE, LIGHT 또는 ACTIVE(허가를 물음)
    needs=("probe",),          # 사이트를 찾는 모듈
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(종류, 값, 부모, **정보)`는 나무에 무언가를 답니다: `site`, `url`, `form`, `param`,
  `endpoint`, `email`, `document` 또는 직접 정한 종류.
- `ctx.find(id, asset, "근거")`는 문제를 알립니다. AuRecon이 모르는 문제에는 먼저 글을 붙입니다:
  `CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(종류, *모듈)`은 그 모듈들이 끝날 때까지 찾는 즉시 하나씩 줍니다. `ctx.result.of(종류)`는
  이미 있는 것을 줍니다. 다른 모듈 다음에만 시작하려면 `after=("crawl",)`을 더하세요.
- `ctx.http`, `ctx.dns`, `ctx.engine`은 스캔의 제한, 프록시, 범위를 지킵니다.
- `ctx.key("github")`는 키를 읽고, `ctx.log("info", "…")`는 로그에 씁니다.

`aurecon example.com --only robots`로 따로 시험해 보세요. 플러그인에 실수가 있어도 AuRecon은
멈추지 않습니다. 무엇이 잘못됐는지는 `aurecon doctor`가 보여 줍니다.

플러그인은 다른 프로그램처럼 여러분의 권한으로 실행됩니다. 읽어 본 것만 설치하세요.

## 라이브러리로 쓰기

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
