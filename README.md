<div align="center">

<img src="https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/src/aurecon/web/static/icon.svg" width="92" alt="">

# AuRecon

**Reconnaissance refined to gold.** Au for gold, Recon for scouting.<br>
Maps a target down to its roots: web, network, WiFi, phone, email, usernames and files.

[Bahasa Indonesia](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/README.id.md) · [Install](#install) · [Guide](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/src/aurecon/guide/en/01-start.md) · [Licence](#licence)

<img src="https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/docs/img/tui.png" width="860" alt="The interactive screen: a tree of the site on the right, the modules on the left">

</div>

## Install

One command, also on a system that was set up a minute ago. Ubuntu, Debian, Kali, Mint, Raspberry
Pi OS and Alpine:

```sh
wget -qO- https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/install.sh | sh
```

Android (Termux), Arch, Manjaro, Fedora, openSUSE and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/install.sh | sh
```

Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/install.ps1 | iex
```

On Linux and in Termux, that adds the package source to your system and installs AuRecon from it.
From then on it is a package like any other, and its updates come together with the others:

| System | What works from then on |
|---|---|
| Debian, Ubuntu, Kali, Mint, Raspberry Pi OS | `sudo apt install aurecon` |
| Android (Termux) | `pkg install aurecon` |
| Arch, Manjaro, EndeavourOS | `sudo pacman -S aurecon` |
| Fedora, openSUSE | `sudo dnf install aurecon`, `sudo zypper install aurecon` |

These need no installer before them:

| System | Command |
|---|---|
| Homebrew | `brew tap zetago-aurum/aurecon https://github.com/ZetaGo-Aurum/AuRecon && brew install zetago-aurum/aurecon/aurecon` |
| Scoop | `scoop install https://zetago-aurum.github.io/AuRecon/aurecon.json` |
| Docker | `docker run -it --rm ghcr.io/zetago-aurum/aurecon` |
| Any Python 3.10 or newer | `pipx install git+https://github.com/ZetaGo-Aurum/AuRecon` |

`AuRecon` with capitals works too, both as a package name and as a command. Every step by hand:
[zetago-aurum.github.io/AuRecon](https://zetago-aurum.github.io/AuRecon/). To remove it, run the
installer with `--uninstall`.

## Use

```sh
aurecon                               # the interactive screen
aurecon example.com                   # scan a site; ask first before anything active
aurecon example.com -p deep -o report.html
aurecon serve                         # the web interface, in your browser
aurecon demo                          # a practice site full of mistakes, on your own machine
```

It recognises by itself what you give it:

```sh
aurecon 203.0.113.7                   # an address      aurecon 192.168.1.0/24    # a network
aurecon AS15169                       # an operator     aurecon +6281234567890    # a phone number
aurecon name@example.com              # an email        aurecon @username         # a username
aurecon photo.jpg                     # a file          aurecon wifi              # WiFi around you
```

Depth is measured in karats. The purer the gold, the deeper the dig:

| | Depth | What happens |
|---|---|---|
| **10K** | `passive` | Only DNS and public sources. The target sees nothing. |
| **14K** | `quick` | Ordinary visits: front pages, a short crawl. |
| **18K** | `standard` | Adds ports, hidden files and guessed subdomains. |
| **24K** | `deep` | All 65,535 ports, lists of 100,000 words, folders inside folders. |

The guide comes with the program: `aurecon guide`, or `F1` in the interactive screen.

## In your language

AuRecon starts in English. `aurecon config set language es` changes that for good, and so does
`F2` in the interactive screen or Settings in the web interface.

English · العربية · Deutsch · Español · Français · हिन्दी · Bahasa Indonesia · 日本語 · 한국어 ·
Português · Русский · 中文

Screens, findings, reports and the whole guide are translated.

## What it finds

- **Domain**: subdomains from 14 sources and by guessing, all DNS records, SPF, DMARC, DKIM, DNSSEC,
  zone transfers, dangling names that could be taken over, registration, hosting, network owner.
- **Servers**: open TCP and UDP ports, services and versions, known weaknesses from Shodan InternetDB,
  certificate, protocol versions and weak ciphers, CDN and firewall.
- **Structure**: every page, folder, form, parameter, script and document, also from robots.txt,
  sitemaps, web archives and source maps; hidden files, backups, repositories, admin pages.
- **APIs**: endpoints inside JavaScript, OpenAPI, GraphQL, OData, WordPress REST, WebSocket.
- **Mistakes**: leaked keys, old libraries with known weaknesses, CORS, cookies, security headers,
  open folders, error pages. 87 kinds of finding, each with evidence, the reason and the fix.
- **WiFi and networks**: networks around you and how well they are protected, crowded channels, the
  devices in your own network and who made them.
- **People and files**: country and operator of a phone number, public profiles of a username on 90
  sites, known leaks of an email address, hidden author, place and software in photos and documents.

<table><tr>
<td width="68%"><img src="https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/docs/img/web.png" alt="The web interface with the list of findings"></td>
<td><img src="https://raw.githubusercontent.com/ZetaGo-Aurum/AuRecon/main/docs/img/phone.png" alt="The same scan on a phone in Termux"></td>
</tr></table>

Reports come as one HTML file that works offline, Markdown, text, CSV, JSON, JSON Lines or SARIF.
`aurecon diff` shows what changed since last time, and `--print`, `--json` and `--fail-on` make it fit
into scripts and pipelines.

## How it is built

| | |
|---|---|
| **C** (`engine/csrc`) | What only the kernel can do: SYN scan, ping, traceroute, neighbours, WiFi over nl80211 |
| **Rust** (`engine/src`) | Speed, and safe handling of hostile data: DNS, ports, HTTP, TLS, content discovery |
| **Python** (`src/aurecon`) | The brain: 39 modules, findings, reports, the terminal and web interfaces |

Without the engine a stand-in in Python takes over, so AuRecon runs wherever Python does. Modules
start as soon as there is something for them, and one failing never stops the others. You can
[write your own](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/src/aurecon/guide/en/08-plugins.md) in ten lines.

Some ninety public projects were surveyed first, among them subfinder, amass, katana, feroxbuster,
bbot, PhoneInfoga, WhatsMyName and Kismet. What AuRecon learned from them, and where it goes its own
way, is in [docs/RESEARCH.md](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/docs/RESEARCH.md). No code was copied from them; libraries and data in
use are listed in [NOTICE.md](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/NOTICE.md).

```sh
git clone https://github.com/ZetaGo-Aurum/AuRecon && cd AuRecon
cargo build --release --manifest-path engine/Cargo.toml   # optional, the native engine
pip install -e . && aurecon demo --scan
```

See [CONTRIBUTING.md](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/CONTRIBUTING.md) and, for releases and package sources,
[docs/PUBLISHING.md](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/docs/PUBLISHING.md).

## Only with permission

AuRecon is for systems you own or may test, and for public information used lawfully. It asks before
every active test and keeps a dated record of your answer. It does not break in, guess passwords,
disturb WiFi, or claim to locate a phone. What leaves your machine, and to whom, is written down in
[Permission and privacy](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/src/aurecon/guide/en/07-privacy.md).

Scanning others without permission is a crime in most countries. `aurecon laws japan` names the law
and the article: the list covers 102 countries on every continent and the treaties between them, 139
references in all, each with a link to the text. You can also read it as one page,
[docs/LAWS.md](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/docs/LAWS.md). It is no legal advice.

Found a weakness in AuRecon itself? [SECURITY.md](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/SECURITY.md) says where to report it.

## Licence

Open source under the [GNU GPL 3.0 or later](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/LICENSE), or, for those who cannot work under the GPL,
the [AuRecon Gold License](https://github.com/ZetaGo-Aurum/AuRecon/blob/main/LICENSE-GOLD.md) by written agreement. You choose.
Copyright © 2026 Aleocrophic.
