# Erlaubnis und Datenschutz

## Was Sie scannen dürfen

Ihre eigenen Systeme und solche, deren Eigentümer es erlaubt hat, am besten schriftlich:
was, wann und wie stark. Scannen ohne Erlaubnis ist in vielen Ländern strafbar. Auch ein
öffentliches Bug-Bounty-Programm ist eine Erlaubnis, innerhalb seiner Regeln.

Welches Gesetz, welcher Paragraf? AuRecon bringt eine Liste von 139 Gesetzen und
Abkommen aus 102 Ländern aller Kontinente mit, jedes mit einem Link zum Text:

```
aurecon laws                 # Ihre, nach der Region in den Einstellungen
aurecon laws japan           # ein Land oder ein Kontinent wie europe
aurecon laws world           # Abkommen und Regeln zwischen Ländern
aurecon laws research        # wer schützt, wer Schwachstellen in guter Absicht meldet
```

Die Liste ist keine Rechtsberatung. Gesetze ändern sich; fragen Sie einen Anwalt, wenn es
darauf ankommt.

AuRecon hilft Ihnen, auf der richtigen Seite zu bleiben:

- `passive` und `quick` tun nichts, was ein gewöhnlicher Besucher oder eine DNS-Anfrage
  nicht auch täte.
- Alles darüber hinaus fragt vorher und schreibt Ihre Antwort mit Datum in
  `permissions.jsonl`, neben dem Verlauf.
- Es nennt sich in jeder Anfrage beim Namen (`AuRecon/1.0.0`), beachtet beim Crawlen die
  robots.txt und wird langsamer, wenn eine Website Mühe hat.
- Es schaut und berichtet. Es bricht nicht ein: kein Raten von Passwörtern, keine Exploits,
  kein Stören von WLANs, kein Umgehen von Schutz.

Finden Sie etwas in einem fremden System, sagen Sie es dem Eigentümer und nur dem Eigentümer.
Viele Websites nennen die richtige Adresse in `/.well-known/security.txt`; AuRecon zeigt sie.

## Was Ihren Rechner verlässt

Ihre Ziele müssen irgendwo nachgeschlagen werden. Diese Dienste erfahren, wonach Sie fragen:

| Sie scannen | Gefragte Dienste erfahren |
|---|---|
| eine Website | ihren Namen: certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | ihre Adressen: Shodan InternetDB, ipwho.is, rdap.org, Team Cymru (DNS) |
| | Namen und Versionen von Skriptbibliotheken, ohne die Website: osv.dev |
| ein Netz oder eine AS-Nummer | es: rdap.org, RIPEstat, PeeringDB |
| eine E-Mail-Adresse | die Adresse: Gravatar und Have I Been Pwned oder XposedOrNot (als Anfrage dazu), keys.openpgp.org |
| einen Benutzernamen | den Namen: die 90 geprüften Websites |
| eine Telefonnummer | nichts, außer Sie hinterlegen einen Schlüssel für Numverify |
| eine Datei, WLAN, Ihr Netz | nichts |
| irgendetwas, wenn Ihr Netz DNS sperrt oder verbiegt | die Namen: Cloudflare, sonst Google oder Quad9 (DNS über HTTPS, siehe `network.doh`) |

Dienste, für die Sie einen Schlüssel hinterlegen, werden ebenfalls gefragt. `--skip` lässt
Module weg, die Sie nicht wollen, zum Beispiel `--skip subs,history,intel`. AuRecon selbst
sammelt nichts: keine Statistik, keine Konten, keine Suche nach Updates.

## Was auf Ihrem Rechner bleibt

Scans, Einstellungen und Erlaubnisse, nur für Sie lesbar. `aurecon config path` und
`aurecon scans` zeigen sie, `aurecon scans --delete ID` löscht einen Scan. Gefundene
Passwörter und Schlüssel sind in Ergebnissen verdeckt, außer Sie schalten das ab mit
`aurecon config set mask_secrets false`.

Personenbezogene Daten in einem Bericht, etwa Namen und Adressen, bleiben personenbezogene
Daten. Behalten Sie, was Sie brauchen, geben Sie es nur denen, die es brauchen, und löschen
Sie den Rest.
