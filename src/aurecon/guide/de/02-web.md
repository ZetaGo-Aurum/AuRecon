# Websites

`aurecon example.com` führt alles aus, was zur Tiefe passt. Jeder Teil läuft auch allein.

| Befehl | Findet |
|---|---|
| `aurecon subs example.com` | Subdomains aus Zertifikatslisten, öffentlichen Datenbanken und durch Raten; welche davon leben |
| `aurecon dns example.com` | Einträge, Schutz der E-Mail (SPF, DMARC, DKIM), offene Zonentransfers |
| `aurecon whois example.com` | Registrar, Daten, Inhaber, Hosting |
| `aurecon ports example.com` | Offene Ports und was dort antwortet |
| `aurecon probe example.com` | Auf welchen Hosts ein Webserver läuft |
| `aurecon tech example.com` | Software und Versionen |
| `aurecon tls example.com` | Zertifikat, Protokollversionen, schwache Verschlüsselung |
| `aurecon headers example.com` | Sicherheits-Header, Cookies, CORS |
| `aurecon crawl example.com` | Seiten, Formulare, Parameter, Kontakte |
| `aurecon js example.com` | Endpunkte, Schlüssel, Source-Maps und alte Bibliotheken in Skripten |
| `aurecon dirs example.com` | Versteckte Dateien, Sicherungskopien, Repositorys, Verwaltungsseiten |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST und welche Endpunkte antworten |
| `aurecon docs example.com` | Autoren, Software und Orte, die in Dokumenten und Fotos stecken |
| `aurecon archive example.com` | Alte Adressen aus Webarchiven |
| `aurecon shots example.com` | Bilder jeder Website (braucht Chrome, Chromium oder Edge) |
| `aurecon dork example.com` | Links für Suchmaschinen, die Sie selbst öffnen |

## Hinter einer Anmeldung

Geben Sie AuRecon die Sitzung Ihres Browsers:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookies, Tokens und Schlüssel gehen nur an den Host, den Sie nennen, und über
unverschlüsseltes HTTP nur, wenn Sie selbst `http://` schreiben. Andere Header, etwa der
`X-Bug-Bounty`, den manche Programme verlangen, gehen an jeden Host im Umfang.

Links, die nach „Abmelden“ oder „Löschen“ aussehen, rührt AuRecon ohnehin nicht an.

## Drinnen bleiben oder weiter ausgreifen

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

Was außerhalb der Domain des Ziels liegt, wird genannt, aber nie besucht, außer Sie
schließen es ein.

`--exclude` nimmt Hosts mit allem darunter, Pfade und Netze wie `10.0.0.0/28`. Auch Namen,
die in ein privates Netz führen, werden nur genannt: Von Ihnen aus gesehen meinen sie
womöglich Ihren eigenen Router. Wenn Sie von innen scannen, nehmen Sie sie mit `--include`
auf.

## Langsamer oder schneller

```
aurecon example.com --rps 5            # höchstens 5 Anfragen je Sekunde
aurecon example.com -c 80 --timeout 5  # 80 gleichzeitig, 5 Sekunden Geduld
aurecon example.com --max-time 600     # nach 10 Minuten aufhören, Ergebnis behalten
```

Antwortet eine Website mit „zu viele Anfragen“, wird AuRecon von selbst langsamer.

## Tiefer

```
aurecon data fetch                     # einmal: die großen Wortlisten, etwa 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` und `--depth` bestimmen, wie viel der Crawler liest. `--only`, `--also` und
`--skip` wählen Module nach Namen; `aurecon modules` zählt sie auf.

## Viele Ziele

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
