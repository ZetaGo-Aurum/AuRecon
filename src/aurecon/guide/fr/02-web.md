# Sites web

`aurecon example.com` lance tout ce qui convient à la profondeur. Chaque partie peut aussi
être lancée seule.

| Commande | Trouve |
|---|---|
| `aurecon subs example.com` | Les sous-domaines, par les journaux de certificats, des bases publiques et la devinette ; lesquels sont actifs |
| `aurecon dns example.com` | Les enregistrements, la protection du courrier (SPF, DMARC, DKIM), les transferts de zone ouverts |
| `aurecon whois example.com` | Bureau d'enregistrement, dates, titulaire, hébergement |
| `aurecon ports example.com` | Les ports ouverts et ce qui y répond |
| `aurecon probe example.com` | Les hôtes qui font tourner un serveur web |
| `aurecon tech example.com` | Logiciels et versions |
| `aurecon tls example.com` | Certificat, versions du protocole, chiffrements faibles |
| `aurecon headers example.com` | En-têtes de sécurité, cookies, CORS |
| `aurecon crawl example.com` | Pages, formulaires, paramètres, contacts |
| `aurecon js example.com` | Points d'accès, clés, source maps et vieilles bibliothèques dans les scripts |
| `aurecon dirs example.com` | Fichiers cachés, sauvegardes, dépôts, pages d'administration |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST et les points d'accès qui répondent |
| `aurecon docs example.com` | Auteurs, logiciels et lieux cachés dans les documents et les photos |
| `aurecon archive example.com` | Anciennes adresses tirées des archives du web |
| `aurecon shots example.com` | Une image de chaque site (demande Chrome, Chromium ou Edge) |
| `aurecon dork example.com` | Des liens de recherche que vous ouvrez vous-même |

## Derrière une connexion

Donnez à AuRecon la session de votre navigateur :

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Cookies, jetons et clés ne vont qu'à l'hôte que vous nommez, et en HTTP non chiffré
seulement si vous écrivez vous-même `http://`. Les autres en-têtes, comme le
`X-Bug-Bounty` que demandent certains programmes, vont à tous les hôtes du périmètre.

Les liens qui ressemblent à « se déconnecter » ou « supprimer » sont de toute façon laissés
tranquilles.

## Rester dedans, ou aller plus loin

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

Tout ce qui sort du domaine de la cible est noté mais jamais visité, sauf si vous l'incluez.

`--exclude` accepte des hôtes avec tout ce qui est en dessous, des chemins et des réseaux
comme `10.0.0.0/28`. Les noms qui mènent à un réseau privé sont eux aussi notés sans être
visités : vus de chez vous, ils désignent peut-être votre propre routeur. Si vous analysez
depuis l'intérieur, ajoutez-les avec `--include`.

## Plus lentement ou plus vite

```
aurecon example.com --rps 5            # 5 requêtes par seconde au plus
aurecon example.com -c 80 --timeout 5  # 80 à la fois, 5 secondes de patience
aurecon example.com --max-time 600     # arrêt après 10 minutes, résultat conservé
```

Quand un site répond « trop de requêtes », AuRecon ralentit de lui-même.

## Plus profond

```
aurecon data fetch                     # une fois : les grandes listes, environ 5 Mo
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` et `--depth` règlent ce que lit le robot d'exploration. `--only`, `--also` et
`--skip` choisissent les modules par leur nom ; `aurecon modules` les énumère.

## Plusieurs cibles

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
