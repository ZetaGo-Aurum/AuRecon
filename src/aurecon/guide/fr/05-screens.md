# L'écran interactif et l'interface web

## L'écran interactif

```
aurecon
```

Tapez une cible, choisissez la profondeur en carats, appuyez sur Entrée. La souris marche
aussi.

| Touche | Effet |
|---|---|
| `1` … `5` | Structure, constats, tout ce qui a été trouvé, modules, journal |
| `/` | Filtrer ce qui est affiché |
| `r` | Enregistrer un rapport |
| `a` | Analyser de nouveau |
| `s` | Passer un module qui dure trop longtemps |
| `c` | Arrêter ; ce qui a été trouvé est conservé |
| `Esc` | Retour |
| `F1`, `F2`, `F3` | Guide, réglages, lois |
| `Ctrl+Q` | Quitter |

Il tient sur un téléphone tenu droit comme sur un écran large. Trois ors sont au choix :
`aurecon config set theme white-gold` (ou `rose-gold`, `gold`).

## L'interface web

```
aurecon serve
```

Ouvrez l'adresse qu'elle affiche, par exemple `http://127.0.0.1:7979/#token=...`. Le jeton est
nouveau à chaque démarrage ; sans lui, personne n'entre. Jusqu'à quatre analyses tournent côte
à côte, et le navigateur peut être fermé entre-temps.

Par défaut, seule votre machine peut l'atteindre. Pour l'utiliser depuis votre téléphone ou
sur un serveur :

```
aurecon serve --host 0.0.0.0           # tout le réseau peut atteindre la connexion
ssh -L 7979:127.0.0.1:7979 my-server   # mieux pour un serveur : un tunnel
```

Derrière votre propre proxy en HTTPS, indiquez l'hôte : `--name recon.example.com`. Définissez
`AURECON_TOKEN` (au moins 16 caractères) si le jeton doit rester le même.
