# 您自己的模块

一个模块就是一个 Python 文件。它放在历史记录旁边的 `plugins` 文件夹里（`aurecon modules` 会显示位置），下次启动时即可使用，在终端、交互界面和网页界面中都一样。

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # 用于网站
    contact=Contact.LIGHT,     # PASSIVE、LIGHT 或 ACTIVE（会请求许可）
    needs=("probe",),          # 找到网站的模块
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(种类, 值, 父项, **信息)` 向树中添加内容：`site`、`url`、`form`、`param`、`endpoint`、`email`、`document`，或者您自定义的种类。
- `ctx.find(id, asset, "证据")` 报告一个问题。AuRecon 不认识的问题要先提供文字：`CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(种类, *模块)` 在找到内容时立即给出，直到这些模块完成。`ctx.result.of(种类)` 给出已有的内容；若要在另一个模块之后才开始，请加上 `after=("crawl",)`。
- `ctx.http`、`ctx.dns` 和 `ctx.engine` 遵守扫描的限速、代理和范围。
- `ctx.key("github")` 读取密钥，`ctx.log("info", "…")` 写入日志。

用 `aurecon example.com --only robots` 单独试一试。有错误的插件不会让 AuRecon 停下；`aurecon doctor` 会显示它哪里不对。

插件与任何程序一样，以您的权限运行。只安装您读过的内容。

## 作为库使用

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
