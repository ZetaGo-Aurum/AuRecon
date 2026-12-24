# レポート、履歴、スクリプト

## レポート

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # 最後のスキャンから
aurecon report 3f9a -o report.html --open
```

| 拡張子 | 用途 |
|---|---|
| `.html` | 人が読むため：木、地図、絞り込みを備えた一つのファイル。どのブラウザーでも、オフラインでも開けます |
| `.md`, `.txt` | メモ、課題、メール |
| `.csv` | 表計算 |
| `.sarif` | GitHub のコードスキャンなど、開発者向けの道具 |
| `.json`, `.jsonl` | プログラム |

対象が複数あれば、ファイルも対象ごとに分かれます：`report-example.com.html` など。

## 振り返る

```
aurecon scans                # すべてのスキャン
aurecon scans example.com
aurecon show                 # 最後のもの
aurecon show 3f9a --all      # 木の全体。番号は先頭だけで十分
aurecon show -k endpoint     # 一種類だけ
aurecon diff                 # 前回のスキャンからの変化
aurecon scans --delete 3f9a
```

## 他の道具に渡す値

`--print` は一行に一つの値だけを書き出します：

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` は応答したサイトを表します。`--json` は出来事が起きるたびに、一行に一つのJSONオブジェクトとして流します。

## パイプラインの中で

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` は、対象を調べる許可があることを示すので、何も質問されません。終了コードは次のとおりです：

| コード | 意味 |
|---|---|
| 0 | 完了 |
| 1 | 失敗 |
| 2 | コマンドの使い方の誤り、または一覧に対象でないものがある。残りはそのままスキャンします |
| 3 | `--fail-on` と同じか、それより深刻な検出事項 |
| 130 | Ctrl+C で停止。それまでに見つかったものは残ります |
