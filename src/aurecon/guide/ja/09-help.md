# うまくいかないとき

ほとんどの原因は `aurecon doctor` が自分で見つけます。残りは次のとおりです。

**コマンドが見つからない。** インストールの後に新しい端末を開いてください。それでもだめなら、コマンドのあるフォルダーが PATH にありません。Linux と macOS では `~/.local/bin`、Windows では `%LOCALAPPDATA%\Programs\AuRecon` です。

**「ネイティブエンジン：見つかりません」。** その場合 AuRecon は Python の代替で動きます。結果は同じで、遅いだけです。パッケージにはエンジンが含まれています。ソースからは `engine/` で `cargo build --release` を実行して作ります。

**ポートや名前がほとんど出ない。** モバイル回線や会社のネットワークなどは、この種の通信を捨てることがあります。別のネットワークを試すか、一度の量を減らしてください：`--rps 20`。DNSが遮られているときは `aurecon doctor` が知らせ、AuRecon は HTTPS で問い合わせます。

**サイトが何にでも403か429を返す。** 道具から身を守っています。`--rps 2` で速度を落とすか、自分のアドレスを通してもらえるよう所有者に頼んでください。AuRecon は正体を隠しません。

**スキャンが終わらない。** 対話画面の `s` はモジュールを飛ばし、Ctrl+C はスキャンを終えて結果を残します。最初から制限するには `--max-time 900` か `-p quick` を使います。

**WiFiに何も出ない。** `aurecon guide other` をご覧ください。多くのシステムでは、位置情報をオンにするか、管理者権限が必要です。

**SYNスキャンができない。** root か、エンジンへの許可が一つ必要です。コマンドは `aurecon doctor` が示します。なくても AuRecon は普通の接続を開き、同じポートを見つけます。

**文字や色がおかしい。** 罫線文字のあるフォントを使うか、`--no-color` を付けてください。古い Windows コンソールでも動きますが、Windows Terminal のほうがきれいです。

**会社のプロキシの後ろで証明書エラーが出る。** `SSL_CERT_FILE` に会社の証明書ファイルを指定してください。

## 更新と削除

| インストール方法 | 更新 | 削除 |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | もう一度実行 | `--uninstall`（`-Uninstall`）を付けて実行 |

スキャンと設定は残ります。場所は `aurecon config path` で分かります。

## 間違いの報告

https://github.com/ZetaGo-Aurum/AuRecon/issues へ、`aurecon doctor` の出力を添えてお知らせください。他人に知られたくない対象の名前は消してください。
