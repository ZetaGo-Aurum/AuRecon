# 许可与隐私

## 您可以扫描什么

您自己的系统，以及所有者允许扫描的系统，最好有书面许可：扫描什么、何时扫描、强度多大。未经许可的扫描在许多国家是犯罪。公开的漏洞赏金计划在其规则范围内也是一种许可。

是哪部法律、哪一条？AuRecon 附带一份清单，收录了各大洲 102 个国家的 139 部法律和条约，每一部都有指向原文的链接：

```
aurecon laws                 # 您所在国家的，按设置中的地区
aurecon laws japan           # 一个国家，或一个大洲，如 europe
aurecon laws world           # 国家之间的条约和规则
aurecon laws research        # 谁保护善意报告漏洞的人
```

这份清单不是法律意见。法律会变化；事关重大时请咨询律师。

AuRecon 帮助您不越界：

- `passive` 和 `quick` 不会做任何普通访客或 DNS 查询不会做的事。
- 超出这一范围的一切都会先询问，并把您的回答连同日期写入历史记录旁边的 `permissions.jsonl`。
- 它在每个请求中表明自己的名字（`AuRecon/1.0.1`），爬取时遵守 robots.txt，并在网站吃力时放慢速度。
- 它只查看和报告，不会入侵：不猜密码，不用漏洞利用程序，不干扰 WiFi，不绕过保护。

如果您在别人的系统中发现了什么，请告诉所有者，而且只告诉所有者。许多网站在 `/.well-known/security.txt` 中写明了正确的联系地址；AuRecon 会显示它。

## 哪些信息会离开您的电脑

您的目标总要在某处查询。以下服务会知道您在查什么：

| 您扫描 | 被查询的服务会知道 |
|---|---|
| 网站 | 它的名称：certspotter、crt.sh、hackertarget、rapiddns、anubisdb、subdomain.center、urlscan、web.archive.org、commoncrawl、rdap.org |
| | 它的地址：Shodan InternetDB、ipwho.is、rdap.org、Team Cymru（DNS） |
| | 脚本库的名称和版本，不含网站本身：osv.dev |
| 网络或 AS 号 | 是哪一个：rdap.org、RIPEstat、PeeringDB |
| 电子邮件地址 | 该地址：Gravatar，以及 Have I Been Pwned 或 XposedOrNot（作为关于它的查询）、keys.openpgp.org |
| 用户名 | 该名称：所检查的 90 个网站 |
| 电话号码 | 什么都不知道，除非您设置了 Numverify 密钥 |
| 文件、WiFi、您的网络 | 什么都不知道 |
| 任何目标，当您的网络屏蔽或篡改 DNS 时 | 名称：Cloudflare，不行则 Google 或 Quad9（DNS over HTTPS，见 `network.doh`） |

您设置了密钥的服务也会被查询。`--skip` 可以去掉您不想要的模块，例如 `--skip subs,history,intel`。AuRecon 本身不收集任何东西：没有统计，没有账户，也不检查更新。

## 哪些内容留在您的电脑上

扫描、设置和许可记录，只有您能读取。`aurecon config path` 和 `aurecon scans` 会显示它们，`aurecon scans --delete ID` 删除一次扫描。找到的密码和密钥在结果中会被遮盖，除非您用 `aurecon config set mask_secrets false` 关闭这一功能。

报告中的个人数据，例如姓名和地址，仍然是个人数据。只保留需要的，只与需要的人分享，其余的删除。
