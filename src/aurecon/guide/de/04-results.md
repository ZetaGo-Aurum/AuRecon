# Berichte, Verlauf und Skripte

## Berichte

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # vom letzten Scan
aurecon report 3f9a -o report.html --open
```

| Endung | Für |
|---|---|
| `.html` | Menschen: eine Datei mit Baum, Karte und Filtern, in jedem Browser, auch offline |
| `.md`, `.txt` | Notizen, Tickets, Mails |
| `.csv` | Tabellen |
| `.sarif` | Code Scanning bei GitHub und andere Werkzeuge für Entwickler |
| `.json`, `.jsonl` | Programme |

Mehrere Ziele ergeben mehrere Dateien: `report-example.com.html` und so weiter.

## Zurückblicken

```
aurecon scans                # alle Scans
aurecon scans example.com
aurecon show                 # der letzte
aurecon show 3f9a --all      # der ganze Baum; der Anfang einer Nummer genügt
aurecon show -k endpoint     # nur eine Art von Dingen
aurecon diff                 # was sich seit dem Scan davor geändert hat
aurecon scans --delete 3f9a
```

## Werte für andere Werkzeuge

`--print` schreibt einen Wert je Zeile und sonst nichts:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` steht für die Websites, die geantwortet haben. `--json` gibt jedes Ereignis sofort
aus, ein JSON-Objekt je Zeile.

## In einer Pipeline

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` sagt, dass Sie das Ziel testen dürfen; es wird dann nicht gefragt. Die Exit-Codes:

| Code | Bedeutung |
|---|---|
| 0 | fertig |
| 1 | fehlgeschlagen |
| 2 | Befehl falsch benutzt, oder in einer Liste steht etwas, das kein Ziel ist; der Rest wird trotzdem gescannt |
| 3 | ein Befund, so schwer wie `--fail-on` oder schwerer |
| 130 | mit Strg+C angehalten; das bis dahin Gefundene bleibt |
