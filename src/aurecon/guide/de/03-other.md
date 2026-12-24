# WLAN, Netze, Personen und Dateien

## WLAN

```
aurecon wifi
aurecon wifi --ssid "My network"
```

Nennt die Netze in Ihrer Nähe mit Signal, Kanal, Hersteller und Schutz und warnt vor
offenen Netzen, WEP, WPA, WPS und überfüllten Kanälen. AuRecon hört nur zu. Es tritt
keinem Netz bei, trennt niemanden und fängt keine Passwörter ab.

- **Linux**: mit `sudo` gibt es einen frischen Scan, ohne den letzten des Systems.
- **Windows**: nutzt den Scan des Systems. Der Standort muss eingeschaltet sein.
- **macOS**: Netznamen bleiben verborgen, bis Ihr Terminal auf den Standort zugreifen darf.
- **Android**: `pkg install termux-api`, dazu die App Termux:API aus F-Droid, bei
  eingeschaltetem Standort. iPhones lassen keine App nach WLANs suchen.

## Ihr eigenes Netz

```
aurecon lan
```

Zeigt Ihre Schnittstellen, das Gateway und die Geräte in Ihrem Netz mit Hersteller, Name
und offenen Ports. Es fragt jedes Mal, denn das Netz von heute ist vielleicht nicht Ihres.

## Adressen und Betreiber

```
aurecon 8.8.8.8            # Inhaber, Ort, offene Ports, Websites
aurecon 192.168.1.0/24     # lebende Hosts in einem Bereich
aurecon AS15169            # Netze und Nachbarn eines Betreibers
aurecon 3c:5a:b4:01:02:03  # Hersteller eines Geräts
```

## Telefonnummern

```
aurecon +6281234567890
aurecon phone 0812-3456-7890
```

Nennt Land, Gebiet, Anbieter, Art des Anschlusses und Zeitzone und gibt Links für die
Suche von Hand. Für Nummern ohne Landesvorwahl: `aurecon config set region ID`.

Eine Nummer verrät nicht, wem sie gehört oder wo das Telefon ist. Werkzeuge, die allein aus
der Nummer einen Live-Standort versprechen, sagen nicht die Wahrheit.

## E-Mail-Adressen

```
aurecon name@example.com
```

Prüft, ob die Domain Post annimmt und wie gut sie gegen Fälschung geschützt ist, ob die
Adresse eine Wegwerfadresse ist, welche öffentlichen Profile sie hat und in welchen
bekannten Datenlecks sie steht. Gezeigt werden nur die Namen der Lecks, nie ihr Inhalt.

## Benutzernamen

```
aurecon @username
```

Sucht auf 90 Websites nach öffentlichen Profilen mit diesem Namen. Derselbe Name muss
nicht dieselbe Person sein.

## Dateien

```
aurecon photo.jpg
```

Zeigt, was in Fotos, PDFs, Office-Dateien, Archiven und Programmen steckt: Autor, Kamera,
Ort, Software, Adressen, Schlüssel. Die Datei verlässt Ihren Rechner nicht.
