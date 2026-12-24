# Wenn etwas schiefgeht

`aurecon doctor` findet die meisten Ursachen von selbst. Der Rest:

**Der Befehl wird nicht gefunden.** Öffnen Sie nach der Installation ein neues Terminal. Hilft
das nicht, fehlt der Ordner mit dem Befehl in Ihrem PATH: `~/.local/bin` unter Linux und
macOS, `%LOCALAPPDATA%\Programs\AuRecon` unter Windows.

**„Native Engine: nicht gefunden“.** AuRecon arbeitet dann mit dem Ersatz in Python: gleiche
Ergebnisse, nur langsamer. Pakete bringen die Engine mit; aus dem Quelltext bauen Sie sie mit
`cargo build --release` in `engine/`.

**Kaum Ports oder Namen.** Manche Netze, vor allem mobile und die von Firmen, verwerfen
solchen Verkehr. Nehmen Sie ein anderes Netz oder weniger auf einmal: `--rps 20`. `aurecon doctor`
sagt Ihnen, wenn DNS gefiltert wird; AuRecon fragt dann über HTTPS.

**Eine Website antwortet auf alles mit 403 oder 429.** Sie schützt sich vor Werkzeugen. Werden
Sie langsamer mit `--rps 2`, oder bitten Sie den Eigentümer, Ihre Adresse durchzulassen.
AuRecon verkleidet sich nicht.

**Ein Scan dauert ewig.** `s` überspringt in der interaktiven Oberfläche ein Modul, Strg+C
beendet den Scan und behält das Ergebnis. Oder von Anfang an begrenzen: `--max-time 900`
oder `-p quick`.

**WLAN zeigt nichts.** Siehe `aurecon guide other`: Die meisten Systeme verlangen einen
eingeschalteten Standort oder Administratorrechte.

**SYN-Scan ist nicht möglich.** Er braucht root oder eine einzige Berechtigung für die Engine; `aurecon doctor`
zeigt den Befehl. Ohne sie öffnet AuRecon gewöhnliche Verbindungen und findet dieselben Ports.

**Seltsame Zeichen oder Farben.** Nehmen Sie eine Schrift mit Rahmenzeichen oder `--no-color`.
Die alte Windows-Konsole geht, Windows Terminal sieht besser aus.

**Zertifikatsfehler hinter einem Firmenproxy.** Zeigen Sie mit `SSL_CERT_FILE` auf die
Zertifikatsdatei Ihrer Firma.

## Aktualisieren und entfernen

| Installiert mit | Aktualisieren | Entfernen |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | noch einmal ausführen | mit `--uninstall` ausführen (`-Uninstall`) |

Ihre Scans und Einstellungen bleiben. `aurecon config path` zeigt, wo sie liegen.

## Einen Fehler melden

https://github.com/ZetaGo-Aurum/AuRecon/issues, mit der Ausgabe von `aurecon doctor`. Lassen
Sie Namen von Zielen weg, die andere nicht kennen sollen.
