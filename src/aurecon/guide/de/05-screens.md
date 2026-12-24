# Die interaktive Oberfläche und die Weboberfläche

## Die interaktive Oberfläche

```
aurecon
```

Ziel eingeben, Tiefe in Karat wählen, Enter drücken. Die Maus geht auch.

| Taste | Tut |
|---|---|
| `1` … `5` | Struktur, Befunde, alles Gefundene, Module, Protokoll |
| `/` | Filtern, was gezeigt wird |
| `r` | Bericht speichern |
| `a` | Noch einmal scannen |
| `s` | Ein Modul überspringen, das zu lange braucht |
| `c` | Anhalten; das Gefundene bleibt |
| `Esc` | Zurück |
| `F1`, `F2`, `F3` | Handbuch, Einstellungen, Gesetze |
| `Ctrl+Q` | Beenden |

Sie passt auf ein hochkant gehaltenes Telefon ebenso wie auf einen breiten Monitor. Drei
Goldtöne stehen zur Wahl: `aurecon config set theme white-gold` (oder `rose-gold`, `gold`).

## Die Weboberfläche

```
aurecon serve
```

Öffnen Sie die Adresse, die sie anzeigt, zum Beispiel `http://127.0.0.1:7979/#token=...`.
Das Token ist bei jedem Start neu; ohne es kommt niemand hinein. Bis zu vier Scans laufen
nebeneinander, der Browser darf währenddessen geschlossen sein.

Zunächst erreicht sie nur Ihr eigener Rechner. Vom Telefon oder von einem Server aus:

```
aurecon serve --host 0.0.0.0           # jeder im Netz erreicht die Anmeldung
ssh -L 7979:127.0.0.1:7979 my-server   # besser für einen Server: ein Tunnel
```

Hinter einem eigenen Proxy mit HTTPS nennen Sie den Host: `--name recon.example.com`. Soll
das Token gleich bleiben, setzen Sie `AURECON_TOKEN` (mindestens 16 Zeichen).
