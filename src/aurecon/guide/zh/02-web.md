# 网站

`aurecon example.com` 会运行与深度相符的所有部分。您也可以只运行其中一部分。

| 命令 | 找到什么 |
|---|---|
| `aurecon subs example.com` | 来自证书日志、公开数据库和猜测的子域名，以及其中哪些是活的 |
| `aurecon dns example.com` | 记录、邮件保护（SPF、DMARC、DKIM）、开放的区域传送 |
| `aurecon whois example.com` | 注册商、日期、所有者、托管商 |
| `aurecon ports example.com` | 开放端口以及在那里应答的服务 |
| `aurecon probe example.com` | 哪些主机运行着网页服务器 |
| `aurecon tech example.com` | 软件和版本 |
| `aurecon tls example.com` | 证书、协议版本、弱加密套件 |
| `aurecon headers example.com` | 安全响应头、Cookie、CORS |
| `aurecon crawl example.com` | 页面、表单、参数、联系方式 |
| `aurecon js example.com` | 脚本中的端点、密钥、源码映射和旧版库 |
| `aurecon dirs example.com` | 隐藏文件、备份、代码仓库、管理页面 |
| `aurecon api example.com` | OpenAPI、GraphQL、OData、WordPress REST，以及哪些端点有应答 |
| `aurecon docs example.com` | 文档和照片中隐藏的作者、软件和地点 |
| `aurecon archive example.com` | 网页存档中的旧地址 |
| `aurecon shots example.com` | 每个网站的图片（需要 Chrome、Chromium 或 Edge） |
| `aurecon dork example.com` | 供您自己打开的搜索引擎链接 |

## 登录之后的内容

把浏览器的会话交给 AuRecon：

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookie、令牌和密钥只会发送给您指定的主机；只有您自己写了 `http://`，它们才会通过未加密的 HTTP 发送。其他请求头，例如某些项目要求的 `X-Bug-Bounty`，会发送给范围内的所有主机。

看起来像“退出登录”或“删除”的链接，它无论如何都不会碰。

## 留在范围内，或者走得更远

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

目标域名之外的内容会被列出，但不会被访问，除非您把它包含进来。

`--exclude` 接受主机（连同其下的一切）、路径，以及 `10.0.0.0/28` 这样的网络。指向私有网络的名称同样只列出而不访问：从您所在的位置看，它可能就是您自己的路由器。如果您从内部扫描，请用 `--include` 把它们加进来。

## 更慢或更快

```
aurecon example.com --rps 5            # 每秒最多 5 个请求
aurecon example.com -c 80 --timeout 5  # 同时 80 个，等待 5 秒
aurecon example.com --max-time 600     # 10 分钟后停止，保留结果
```

当网站回答“请求过多”时，AuRecon 会自动放慢速度。

## 更深

```
aurecon data fetch                     # 只需一次：大型词表，约 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` 和 `--depth` 决定爬虫读取多少内容。`--only`、`--also` 和 `--skip` 按名称选择模块；`aurecon modules` 会列出它们。

## 多个目标

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
