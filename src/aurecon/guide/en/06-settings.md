# Settings and keys

```
aurecon config                          # all settings and what they mean
aurecon config set language ja          # one of twelve, or auto for that of your system
aurecon config set scan.profile quick   # the depth when you name none
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # where the file is
```

A proxy may speak HTTP or SOCKS5, as Tor does (`socks5://127.0.0.1:9050`) or `ssh -D`. It
carries web requests and TLS; DNS and port scans go out directly, so a proxy alone does
not hide you.

Every setting can also come from the environment, which is handy in containers:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

For one run in another language: `aurecon --lang fr example.com`. Arabic and Hindi look
best in the web interface, because many terminals cannot join their letters.

## Keys

AuRecon needs no key. With one of these it finds more:

| Key | Adds | Free of charge |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Subdomains | mostly, with limits |
| `keys.urlscan` | More archived pages and subdomains | yes |
| `keys.hibp` | More complete list of leaks for an email address | no |
| `keys.numverify` | A second opinion on phone numbers | yes, with limits |

```
aurecon config set hibp
```

The key is then asked for and not shown, so it does not end up in the history of your
shell. It lies in the settings file, which only you can read, and appears in no report.

## Word lists

`aurecon data fetch` downloads the big lists for `deep`. Your own work as well:
`--names FILE` for subdomains, `--paths FILE` for files and folders, one entry per line.

## Completion with Tab

Installed packages bring it along. Otherwise:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## Is everything there?

```
aurecon doctor
```

It checks engine, WiFi, DNS, terminal, browser and settings, and says what to do about
each gap.
