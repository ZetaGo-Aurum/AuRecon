# 自分のモジュール

モジュールは一つのPythonファイルです。履歴の隣にある `plugins` フォルダーに置くと（場所は `aurecon modules` が示します）、次に起動したときから、端末でも、対話画面でも、Web画面でも使えます。

```python
from aurecon.api import Contact, T, module


@module(
    "robots",
    T("robots.txt"),
    T("Folders the owner would rather not see in a search engine"),
    kinds=("web",),            # サイト用
    contact=Contact.LIGHT,     # PASSIVE、LIGHT、ACTIVE（許可を求める）
    needs=("probe",),          # サイトを見つけるモジュール
)
async def robots(ctx):
    async for site in ctx.each("site", "probe"):
        r = await ctx.http.get(site.value + "/robots.txt")
        for line in r.text.splitlines() if r.status == 200 else ():
            name, _, path = line.partition(":")
            if name.strip().lower() == "disallow" and path.strip():
                ctx.add("url", site.value + path.strip(), site, source="robots")
```

- `ctx.add(種類, 値, 親, **事実)` は木に何かを加えます：`site`、`url`、`form`、`param`、`endpoint`、`email`、`document`、または自分で決めた種類。
- `ctx.find(id, asset, "証拠")` は問題を報告します。AuRecon が知らない問題には、先に説明文を与えます：`CATALOGUE["my-id"] = Entry(Severity.LOW, T("title"), T("why"), T("fix"))`
- `ctx.each(種類, *モジュール)` は、それらのモジュールが終わるまで、見つかりしだい渡します。`ctx.result.of(種類)` はすでにあるものを返します。別のモジュールの後にだけ始めるには `after=("crawl",)` を加えます。
- `ctx.http`、`ctx.dns`、`ctx.engine` は、スキャンの制限、プロキシ、範囲を守ります。
- `ctx.key("github")` は鍵を読み、`ctx.log("info", "…")` はログに書きます。

単独で試すには `aurecon example.com --only robots` を使います。誤りのあるプラグインが AuRecon を止めることはありません。何が問題かは `aurecon doctor` が示します。

プラグインは、ほかのプログラムと同じく、自分の権限で動きます。中身を読んだものだけを入れてください。

## ライブラリとして

```python
import asyncio
from aurecon.api import PROFILES, Scan

result = asyncio.run(Scan("example.com", profile=PROFILES["passive"]).run())
print([a.value for a in result.of("subdomain")])
```
