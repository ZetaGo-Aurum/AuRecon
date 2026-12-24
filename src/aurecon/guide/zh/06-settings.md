# 设置和密钥

```
aurecon config                          # 所有设置及其含义
aurecon config set language ja          # 十二种之一，或用 auto 跟随系统
aurecon config set scan.profile quick   # 未指定时的深度
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # 文件在哪里
```

代理可以是 HTTP 或 SOCKS5，例如 Tor（`socks5://127.0.0.1:9050`）或 `ssh -D`。代理只转发网页请求和 TLS；DNS 和端口扫描会直接发出，所以光有代理并不能隐藏您。

每项设置也可以来自环境变量，这在容器中很方便：`AURECON_SCAN_PROFILE=quick aurecon example.com`。

只在一次运行中使用另一种语言：`aurecon --lang fr example.com`。阿拉伯语和印地语在网页界面中显示效果最好，因为许多终端无法把它们的字母连起来。

## 密钥

AuRecon 不需要密钥。有了下面任何一个，它能找到更多：

| 密钥 | 增加什么 | 免费 |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | 子域名 | 大多免费，有限额 |
| `keys.urlscan` | 更多存档页面和子域名 | 是 |
| `keys.hibp` | 更完整的电子邮件地址泄露列表 | 否 |
| `keys.numverify` | 关于电话号码的第二意见 | 是，有限额 |

```
aurecon config set hibp
```

随后会要求输入密钥，且不显示出来，因此它不会留在您的 shell 历史中。密钥保存在只有您能读取的设置文件里，不会出现在任何报告中。

## 词表

`aurecon data fetch` 下载 `deep` 使用的大型词表。您自己的词表也可以用：子域名用 `--names FILE`，文件和文件夹用 `--paths FILE`，每行一项。

## 用 Tab 补全

已安装的软件包自带补全。否则：

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## 一切就绪了吗

```
aurecon doctor
```

它检查引擎、WiFi、DNS、终端、浏览器和设置，并说明每个缺口该怎么办。
