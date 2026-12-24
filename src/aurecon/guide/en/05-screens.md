# The interactive screen and the web interface

## The interactive screen

```
aurecon
```

Type a target, choose the depth in karats, press Enter. The mouse works too.

| Key | Does |
|---|---|
| `1` … `5` | Structure, findings, everything found, modules, journal |
| `/` | Filter what is shown |
| `r` | Save a report |
| `a` | Scan again |
| `s` | Skip a module that takes too long |
| `c` | Stop; what was found is kept |
| `Esc` | Back |
| `F1`, `F2`, `F3` | Guide, settings, laws |
| `Ctrl+Q` | Quit |

It fits a phone held upright as well as a wide monitor. Three golds are there to choose
from: `aurecon config set theme white-gold` (or `rose-gold`, `gold`).

## The web interface

```
aurecon serve
```

Open the address it shows, for example `http://127.0.0.1:7979/#token=...`. The token
is new at every start; without it nobody gets in. Up to four scans run side by side, and
the browser may be closed meanwhile.

By default only your own machine can reach it. To use it from your phone or from a server:

```
aurecon serve --host 0.0.0.0           # everyone in the network can reach the login
ssh -L 7979:127.0.0.1:7979 my-server   # better for a server: a tunnel
```

Behind a proxy of your own with HTTPS, name the host: `--name recon.example.com`. Set
`AURECON_TOKEN` (at least 16 characters) when the token must stay the same.
