# Réglages et clés

```
aurecon config                          # tous les réglages et leur sens
aurecon config set language ja          # une des douze, ou auto pour celle de votre système
aurecon config set scan.profile quick   # la profondeur si vous n'en donnez aucune
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # où se trouve le fichier
```

Un proxy peut parler HTTP ou SOCKS5, comme Tor (`socks5://127.0.0.1:9050`) ou `ssh -D`. Il
transporte les requêtes web et TLS ; le DNS et les analyses de ports sortent directement,
un proxy seul ne vous cache donc pas.

Chaque réglage peut aussi venir de l'environnement, ce qui est pratique dans les conteneurs :
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

Pour un seul lancement dans une autre langue : `aurecon --lang fr example.com`. L'arabe et le
hindi s'affichent mieux dans l'interface web, car beaucoup de terminaux ne savent pas lier
leurs lettres.

## Clés

AuRecon n'a besoin d'aucune clé. Avec l'une de celles-ci, il trouve davantage :

| Clé | Apporte | Gratuit |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Des sous-domaines | le plus souvent, avec des limites |
| `keys.urlscan` | Plus de pages archivées et de sous-domaines | oui |
| `keys.hibp` | Une liste plus complète des fuites pour une adresse e-mail | non |
| `keys.numverify` | Un second avis sur les numéros de téléphone | oui, avec des limites |

```
aurecon config set hibp
```

La clé est alors demandée sans être affichée, elle ne finit donc pas dans l'historique de
votre shell. Elle se trouve dans le fichier de réglages, que vous seul pouvez lire, et
n'apparaît dans aucun rapport.

## Listes de mots

`aurecon data fetch` télécharge les grandes listes pour `deep`. Les vôtres conviennent aussi :
`--names FICHIER` pour les sous-domaines, `--paths FICHIER` pour les fichiers et dossiers, une
entrée par ligne.

## Compléter avec Tab

Les paquets installés s'en chargent. Sinon :

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## Tout est là ?

```
aurecon doctor
```

Vérifie le moteur, le WiFi, le DNS, le terminal, le navigateur et les réglages, et dit quoi
faire pour chaque manque.
