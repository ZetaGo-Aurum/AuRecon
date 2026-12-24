# Einstellungen und Schlüssel

```
aurecon config                          # alle Einstellungen und was sie bedeuten
aurecon config set language ja          # eine von zwölf, oder auto für die Ihres Systems
aurecon config set scan.profile quick   # die Tiefe, wenn Sie keine nennen
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # wo die Datei liegt
```

Ein Proxy darf HTTP oder SOCKS5 sprechen, wie Tor (`socks5://127.0.0.1:9050`) oder `ssh
-D`. Er überträgt Webanfragen und TLS; DNS und Portscans gehen direkt hinaus, ein Proxy
allein verbirgt Sie also nicht.

Jede Einstellung kann auch aus der Umgebung kommen, praktisch in Containern:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

Für einen Lauf in einer anderen Sprache: `aurecon --lang fr example.com`. Arabisch und
Hindi sehen in der Weboberfläche am besten aus, weil viele Terminals ihre Buchstaben nicht
verbinden können.

## Schlüssel

AuRecon braucht keinen Schlüssel. Mit einem von diesen findet es mehr:

| Schlüssel | Bringt | Kostenlos |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Subdomains | meist, mit Grenzen |
| `keys.urlscan` | Mehr archivierte Seiten und Subdomains | ja |
| `keys.hibp` | Vollständigere Liste der Datenlecks zu einer E-Mail-Adresse | nein |
| `keys.numverify` | Eine zweite Meinung zu Telefonnummern | ja, mit Grenzen |

```
aurecon config set hibp
```

Der Schlüssel wird dann erfragt und nicht angezeigt, damit er nicht im Verlauf Ihrer Shell
landet. Er liegt in der Einstellungsdatei, die nur Sie lesen können, und steht in keinem
Bericht.

## Wortlisten

`aurecon data fetch` lädt die großen Listen für `deep` herunter. Auch eigene gehen:
`--names DATEI` für Subdomains, `--paths DATEI` für Dateien und Ordner, ein Eintrag je Zeile.

## Vervollständigen mit Tab

Installierte Pakete bringen es mit. Sonst:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## Ist alles da?

```
aurecon doctor
```

Prüft Engine, WLAN, DNS, Terminal, Browser und Einstellungen und sagt zu jeder Lücke, was
zu tun ist.
