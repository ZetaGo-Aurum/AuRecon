# Erste Schritte

AuRecon findet heraus, was ein Ziel der Welt zeigt, bis hinab zu den Wurzeln, und sagt,
was das für seine Sicherheit bedeutet.

## Ihr erster Scan

Eine Übungsseite voller Fehler liegt dem Programm bei. Sie läuft auf Ihrem eigenen
Rechner, Sie können an ihr also alles ausprobieren:

```
aurecon demo
```

Lassen Sie sie laufen, öffnen Sie ein zweites Terminal und scannen Sie die Adresse, die
dort steht. Wenn Sie bereit für eine eigene Website sind:

```
aurecon example.com
```

Was das Ziel ist, müssen Sie nicht dazusagen. AuRecon erkennt Websites, IP-Adressen,
Netzbereiche, AS-Nummern, Telefonnummern, E-Mail-Adressen, @Benutzernamen, Geräteadressen
und Dateien.

## Wie tief

Die Tiefe wird in Karat gemessen. Je reiner das Gold, desto tiefer wird gegraben.

| Tiefe | Karat | Was geschieht |
|---|---|---|
| `passive` | 10K | Nur DNS und öffentliche Quellen. Die Server des Ziels merken nichts. |
| `quick` | 14K | Gewöhnliche Besuche: Startseiten und ein kurzer Rundgang. |
| `standard` | 18K | Dazu Ports, versteckte Dateien und geratene Subdomains. |
| `deep` | 24K | Alle Ports, volle Listen, Ordner in Ordnern. Kann Stunden dauern. |

```
aurecon example.com -p deep -o report.html
```

`standard` und `deep` senden viele Anfragen. Das ist nur mit Erlaubnis des Eigentümers
zulässig, darum fragt AuRecon einmal je Ziel. Bei Nein bleibt es bei gewöhnlichen Besuchen.

## Das Ergebnis lesen

- **Befunde** stehen am Anfang, die schlimmsten oben, jeder mit seinem Ort und dem Weg zur
  Abhilfe. `--details` zeigt die ganze Erklärung.
- **Struktur** zeigt das Ziel als Baum: Domain, Websites, Ordner, Seiten, Parameter.
- **Wertung** beginnt bei 100 und verliert Punkte für jede Art von Problem.

Jeder Scan bleibt erhalten. `aurecon show` öffnet den letzten wieder, `aurecon report -o report.html`
macht einen Bericht daraus.

## In Ihrer Sprache

AuRecon startet auf Englisch und spricht zwölf Sprachen. Wählen Sie Ihre einmal:

```
aurecon config set language es
```

| | | | |
|---|---|---|---|
| `en` English | `ar` العربية | `de` Deutsch | `es` Español |
| `fr` Français | `hi` हिन्दी | `id` Bahasa Indonesia | `ja` 日本語 |
| `ko` 한국어 | `pt` Português | `ru` Русский | `zh` 中文 |

`auto` richtet sich nach Ihrem System. Dieselbe Auswahl gibt es in der interaktiven
Oberfläche unter `F2` und in der Weboberfläche unter Einstellungen.

## Drei Wege

- `aurecon` öffnet die interaktive Oberfläche.
- `aurecon serve` öffnet die Weboberfläche in Ihrem Browser.
- `aurecon ZIEL` läuft in jedem Terminal und in Skripten.

`aurecon --help` nennt alle Befehle, `aurecon guide` alle Seiten dieses Handbuchs.
