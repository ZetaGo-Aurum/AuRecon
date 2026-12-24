# Changelog

## 1.0.1 (2026-12-24)

One command now installs AuRecon on a system that was set up a minute ago.

- Ubuntu, Debian, Kali, Mint, Raspberry Pi OS and Alpine get the command with `wget`, because a
  new Ubuntu or Debian has no `curl`.
- The installer asks nothing but your password. It waits while the system is busy with its own
  updates, tries again when a server does not answer, leaves changed settings as they are, takes
  another Termux server when one lacks the packages, and brings an old Termux up to date.
- Where there is no Python from 3.10 on, as on a new Mac or Ubuntu 20.04, it fetches one for
  AuRecon alone. On Alpine it installs the system's own.

## 1.0.0 (2026-12-24)

First release.

- Web reconnaissance in four depths: subdomains, DNS, ports, services, TLS, technologies,
  crawler, JavaScript, hidden paths, APIs, documents, archives and screenshots.
- WiFi, local network, phone numbers, email addresses, user names, IP addresses, network
  ranges, AS numbers, device addresses and files.
- Interactive screen, web interface, commands and guide in twelve languages: English, Arabic,
  Chinese, French, German, Hindi, Indonesian, Japanese, Korean, Portuguese, Russian and
  Spanish.
- 139 laws and treaties on computer crime, personal data and security research, from 102
  countries and 10 international organisations: `aurecon laws` and docs/LAWS.md.
- Stays where it may: hosts, paths and networks can be excluded, a session goes to one host
  only, and HTTP and SOCKS5 proxies are never bypassed.
- Reports as HTML, Markdown, JSON, JSON lines, CSV, SARIF and text; history and
  comparison of scans.
- Native engine in Rust and C, with a Python stand-in where it does not run.
- Packages for Debian, Ubuntu, Kali, Arch, Manjaro, Fedora, openSUSE, Termux, macOS and
  Windows, and a container image.
