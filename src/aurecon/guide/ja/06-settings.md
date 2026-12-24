# 設定と鍵

```
aurecon config                          # すべての設定とその意味
aurecon config set language ja          # 十二のうち一つ、または auto でシステムの言語
aurecon config set scan.profile quick   # 指定しないときの深さ
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # ファイルの場所
```

プロキシは HTTP でも SOCKS5 でも使えます。たとえば Tor（`socks5://127.0.0.1:9050`）や `ssh -D` です。プロキシを通るのはWebリクエストと TLS で、DNS とポートスキャンは直接送信されるため、プロキシだけでは身元は隠れません。

どの設定も環境変数で渡せます。コンテナーで便利です：`AURECON_SCAN_PROFILE=quick aurecon example.com`。

一度だけ別の言語で動かすには：`aurecon --lang fr example.com`。アラビア語とヒンディー語は、文字をつなげられない端末が多いため、Web画面で見るのが最もきれいです。

## 鍵

AuRecon に鍵は必要ありません。次のどれかがあると、より多く見つかります：

| 鍵 | 増えるもの | 無料 |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | サブドメイン | ほとんどは無料、制限あり |
| `keys.urlscan` | アーカイブされたページとサブドメインの追加 | はい |
| `keys.hibp` | メールアドレスの漏えいについて、より完全な一覧 | いいえ |
| `keys.numverify` | 電話番号についての別の見解 | はい、制限あり |

```
aurecon config set hibp
```

鍵は入力を求められ、画面には表示されないので、シェルの履歴に残りません。鍵は自分だけが読める設定ファイルに置かれ、レポートには出ません。

## 単語リスト

`aurecon data fetch` は `deep` 用の大きなリストをダウンロードします。自分のリストも使えます：サブドメインには `--names FILE`、ファイルとフォルダーには `--paths FILE`。一行に一項目です。

## Tab による補完

インストールしたパッケージには含まれています。そうでない場合：

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## すべてそろっていますか

```
aurecon doctor
```

エンジン、WiFi、DNS、端末、ブラウザー、設定を確かめ、足りないものごとに何をすればよいかを伝えます。
