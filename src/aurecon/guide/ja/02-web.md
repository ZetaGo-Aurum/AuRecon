# Webサイト

`aurecon example.com` は、選んだ深さに合うものをすべて実行します。一部だけを実行することもできます。

| コマンド | 見つけるもの |
|---|---|
| `aurecon subs example.com` | 証明書の記録、公開データベース、推測によるサブドメインと、そのうち生きているもの |
| `aurecon dns example.com` | レコード、メールの保護（SPF、DMARC、DKIM）、開いたゾーン転送 |
| `aurecon whois example.com` | 登録業者、日付、所有者、ホスティング |
| `aurecon ports example.com` | 開いているポートと、そこで応答するもの |
| `aurecon probe example.com` | Webサーバーが動いているホスト |
| `aurecon tech example.com` | ソフトウェアとバージョン |
| `aurecon tls example.com` | 証明書、プロトコルのバージョン、弱い暗号 |
| `aurecon headers example.com` | セキュリティヘッダー、Cookie、CORS |
| `aurecon crawl example.com` | ページ、フォーム、パラメーター、連絡先 |
| `aurecon js example.com` | スクリプト内のエンドポイント、鍵、ソースマップ、古いライブラリ |
| `aurecon dirs example.com` | 隠れたファイル、バックアップ、リポジトリ、管理ページ |
| `aurecon api example.com` | OpenAPI、GraphQL、OData、WordPress REST と、応答するエンドポイント |
| `aurecon docs example.com` | 文書や写真に隠れた作者、ソフトウェア、場所 |
| `aurecon archive example.com` | Webアーカイブにある古いアドレス |
| `aurecon shots example.com` | 各サイトの画像（Chrome、Chromium、Edge のいずれかが必要） |
| `aurecon dork example.com` | 自分で開くための検索エンジンのリンク |

## ログインの向こう側

ブラウザーのセッションを AuRecon に渡してください：

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookie、トークン、鍵は、指定したホストにだけ送られます。暗号化されていない HTTP で送られるのは、自分で `http://` と書いた場合だけです。プログラムによって求められる `X-Bug-Bounty` のようなその他のヘッダーは、範囲内のすべてのホストに送られます。

「ログアウト」や「削除」に見えるリンクには、いずれにしても触れません。

## 範囲の中にとどまる、広げる

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

対象のドメインの外にあるものは一覧に載りますが、自分で範囲に加えない限り訪問しません。

`--exclude` には、ホスト（その下のものすべてを含む）、パス、`10.0.0.0/28` のようなネットワークを指定できます。プライベートネットワークを指す名前も、一覧に載るだけで訪問しません。手元から見ると、自分のルーターかもしれないからです。内側からスキャンする場合は `--include` で加えてください。

## ゆっくり、または速く

```
aurecon example.com --rps 5            # 毎秒5リクエストまで
aurecon example.com -c 80 --timeout 5  # 同時に80、待ち時間は5秒
aurecon example.com --max-time 600     # 10分で止め、結果は残す
```

サイトが「リクエストが多すぎる」と答えると、AuRecon は自分で速度を落とします。

## さらに深く

```
aurecon data fetch                     # 一度だけ：大きな単語リスト、約5MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` と `--depth` はクローラーが読む量を決めます。`--only`、`--also`、`--skip` は名前でモジュールを選びます。一覧は `aurecon modules` で見られます。

## 多くの対象

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
