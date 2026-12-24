# Rapports, historique et scripts

## Rapports

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # de la dernière analyse
aurecon report 3f9a -o report.html --open
```

| Extension | Pour |
|---|---|
| `.html` | Les personnes : un seul fichier avec arbre, carte et filtres, dans tout navigateur, hors ligne |
| `.md`, `.txt` | Notes, tickets, courrier |
| `.csv` | Tableurs |
| `.sarif` | L'analyse de code de GitHub et d'autres outils de développeurs |
| `.json`, `.jsonl` | Les programmes |

Plusieurs cibles donnent plusieurs fichiers : `report-example.com.html` et ainsi de suite.

## Revenir en arrière

```
aurecon scans                # toutes les analyses
aurecon scans example.com
aurecon show                 # la dernière
aurecon show 3f9a --all      # l'arbre entier ; le début d'un numéro suffit
aurecon show -k endpoint     # un seul genre de choses
aurecon diff                 # ce qui a changé depuis l'analyse précédente
aurecon scans --delete 3f9a
```

## Des valeurs pour d'autres outils

`--print` écrit une valeur par ligne et rien d'autre :

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` désigne les sites qui ont répondu. `--json` diffuse chaque événement dès qu'il se
produit, un objet JSON par ligne.

## Dans un pipeline

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` dit que vous avez le droit de tester la cible, rien n'est donc demandé. Les codes de
sortie sont :

| Code | Signification |
|---|---|
| 0 | terminé |
| 1 | échec |
| 2 | commande mal utilisée, ou un élément de la liste qui n'est pas une cible ; le reste est analysé quand même |
| 3 | un constat aussi grave que `--fail-on`, ou pire |
| 130 | arrêté par Ctrl+C ; ce qui a été trouvé jusque-là est conservé |
