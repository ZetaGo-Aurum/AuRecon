# 出现问题时

大多数原因 `aurecon doctor` 都能自己找到。其余的如下：

**找不到命令。** 安装后请打开一个新的终端。如果仍然不行，说明 PATH 中缺少该命令所在的文件夹：Linux 和 macOS 上是 `~/.local/bin`，Windows 上是 `%LOCALAPPDATA%\Programs\AuRecon`。

**“原生引擎：未找到”。** 这时 AuRecon 使用 Python 替代实现：结果相同，只是更慢。软件包自带引擎；从源码安装时，请在 `engine/` 中用 `cargo build --release` 构建。

**几乎没有端口或名称。** 有些网络，尤其是移动网络和公司网络，会丢弃这类流量。请换一个网络，或减少同时发送的数量：`--rps 20`。DNS 被过滤时 `aurecon doctor` 会告诉您；AuRecon 随后通过 HTTPS 查询。

**网站对一切都回答 403 或 429。** 它在防范工具。用 `--rps 2` 放慢速度，或请所有者放行您的地址。AuRecon 不会伪装自己。

**扫描没完没了。** 交互界面中的 `s` 跳过一个模块，Ctrl+C 结束扫描并保留结果。也可以一开始就用 `--max-time 900` 或 `-p quick` 加以限制。

**WiFi 什么都不显示。** 请看 `aurecon guide other`：多数系统需要打开定位或具有管理员权限。

**无法进行 SYN 扫描。** 它需要 root，或给引擎一项权限；`aurecon doctor` 会显示命令。没有它，AuRecon 会打开普通连接，找到的端口相同。

**奇怪的字符或颜色。** 请使用带有制表符号的字体，或者加上 `--no-color`。旧的 Windows 控制台可以用，Windows Terminal 更好看。

**在公司代理之后出现证书错误。** 把 `SSL_CERT_FILE` 指向贵公司的证书文件。

## 更新和卸载

| 安装方式 | 更新 | 卸载 |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | 再运行一次 | 加上 `--uninstall`（`-Uninstall`）运行 |

您的扫描和设置会保留。`aurecon config path` 显示它们的位置。

## 报告错误

请到 https://github.com/ZetaGo-Aurum/AuRecon/issues 提交，并附上 `aurecon doctor` 的输出。请去掉不应让别人知道的目标名称。
