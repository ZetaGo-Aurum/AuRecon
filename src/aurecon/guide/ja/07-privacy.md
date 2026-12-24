# 許可とプライバシー

## スキャンしてよいもの

自分のシステムと、所有者が許可したシステムです。許可は、何を、いつ、どの強さでかを書面にするのが最善です。無許可のスキャンは多くの国で犯罪です。公開されたバグ報奨金制度も、その規則の範囲内では許可になります。

どの法律の、どの条文でしょうか。AuRecon には、すべての大陸の102か国の法律と条約139件の一覧があり、それぞれに本文へのリンクが付いています：

```
aurecon laws                 # 設定の地域に合わせた、自分の国の法律
aurecon laws japan           # 国、または europe などの大陸
aurecon laws world           # 国と国の間の条約と規則
aurecon laws research        # 善意で弱点を報告する人を守る国
```

この一覧は法的助言ではありません。法律は変わります。重要なときは弁護士に相談してください。

AuRecon は、一線を越えないように助けます：

- `passive` と `quick` は、普通の訪問者やDNSの問い合わせがしないことは何もしません。
- それを超えることは必ず先に確認し、答えを日付とともに、履歴の隣にある `permissions.jsonl` に記録します。
- すべてのリクエストで名乗り（`AuRecon/1.0.0`）、クロール中は robots.txt に従い、サイトが苦しそうなときは速度を落とします。
- 見て、報告するだけです。侵入はしません：パスワードの推測も、エクスプロイトも、WiFiの妨害も、保護の回避もしません。

他人のシステムで何かを見つけたら、所有者に、所有者だけに伝えてください。多くのサイトは `/.well-known/security.txt` に正しい連絡先を載せています。AuRecon はそれを表示します。

## コンピューターの外に出るもの

対象はどこかで調べる必要があります。次のサービスは、何を尋ねたかを知ることになります：

| スキャンするもの | 問い合わせ先が知ること |
|---|---|
| サイト | 名前：certspotter、crt.sh、hackertarget、rapiddns、anubisdb、subdomain.center、urlscan、web.archive.org、commoncrawl、rdap.org |
| | アドレス：Shodan InternetDB、ipwho.is、rdap.org、Team Cymru（DNS） |
| | スクリプトのライブラリの名前とバージョン（サイト名は含まない）：osv.dev |
| ネットワークまたはAS番号 | その番号：rdap.org、RIPEstat、PeeringDB |
| メールアドレス | アドレス：Gravatar と、Have I Been Pwned または XposedOrNot（それについての問い合わせとして）、keys.openpgp.org |
| ユーザー名 | 名前：確認する90のサイト |
| 電話番号 | 何も知りません（Numverify の鍵を設定した場合を除く） |
| ファイル、WiFi、自分のネットワーク | 何も知りません |
| 自分のネットワークがDNSを遮断・改変しているときの対象すべて | 名前：Cloudflare、だめなら Google か Quad9（DNS over HTTPS、`network.doh` を参照） |

鍵を設定したサービスにも問い合わせます。`--skip` で不要なモジュールを外せます。例：`--skip subs,history,intel`。AuRecon 自身は何も集めません：統計も、アカウントも、更新の確認もありません。

## コンピューターに残るもの

スキャン、設定、許可の記録で、読めるのは自分だけです。`aurecon config path` と `aurecon scans` で確認でき、`aurecon scans --delete ID` でスキャンを削除します。見つかったパスワードと鍵は、`aurecon config set mask_secrets false` で無効にしない限り、結果の中で伏せられます。

レポートに含まれる名前や住所などの個人データは、個人データのままです。必要なものだけを保管し、必要な人とだけ共有し、残りは消してください。
