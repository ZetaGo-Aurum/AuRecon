# WiFi, networks, people and files

## WiFi

```
aurecon wifi
aurecon wifi --ssid "My network"
```

Lists the networks around you with signal, channel, maker and protection, and warns about
open networks, WEP, WPA, WPS and crowded channels. AuRecon only listens. It does not join
networks, disconnect anybody or capture passwords.

- **Linux**: run it with `sudo` for a fresh scan; without it you see the last one of the system.
- **Windows**: uses the system's own scan. Location must be switched on.
- **macOS**: network names stay hidden until your terminal has location access.
- **Android**: `pkg install termux-api`, plus the Termux:API app from F-Droid, with
  location switched on. iPhones do not let any app scan for WiFi.

## Your own network

```
aurecon lan
```

Shows your interfaces, the gateway and the devices that share your network, with maker,
name and open ports. It asks every time, because today's network may not be yours.

## Addresses and operators

```
aurecon 8.8.8.8            # owner, place, open ports, sites
aurecon 192.168.1.0/24     # live hosts in a range
aurecon AS15169            # networks and neighbours of an operator
aurecon 3c:5a:b4:01:02:03  # maker of a device
```

## Phone numbers

```
aurecon +6281234567890
aurecon phone 0812-3456-7890
```

Tells country, area, operator, line type and time zone, and gives links for a search by
hand. For numbers without a country code set `aurecon config set region ID`.

A number does not reveal who owns it or where the phone is. Tools that promise a live
position from a number alone are not telling the truth.

## Email addresses

```
aurecon name@example.com
```

Checks whether the domain takes mail and how well it is protected against forgery, whether
the address is a throwaway one, which public profiles it has, and in which known leaks it
appears. Only the names of leaks are shown, never what leaked.

## Usernames

```
aurecon @username
```

Looks for public profiles under this name on 90 sites. The same name does not have to be
the same person.

## Files

```
aurecon photo.jpg
```

Shows what is hidden in photos, PDFs, office files, archives and programs: author, camera,
place, software, addresses, keys. The file does not leave your machine.
