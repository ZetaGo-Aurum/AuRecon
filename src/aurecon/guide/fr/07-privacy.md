# Autorisation et vie privée

## Ce que vous pouvez analyser

Vos propres systèmes, et ceux dont le propriétaire l'a permis, de préférence par écrit : quoi,
quand et avec quelle intensité. Analyser sans autorisation est un délit dans de nombreux pays.
Un programme public de bug bounty est aussi une autorisation, dans la limite de ses règles.

Quelle loi, et quel article ? AuRecon contient une liste de 139 lois et traités de 102 pays de
tous les continents, chacun avec un lien vers son texte :

```
aurecon laws                 # la vôtre, d'après la région des réglages
aurecon laws japan           # un pays, ou un continent comme europe
aurecon laws world           # traités et règles entre pays
aurecon laws research        # qui protège ceux qui signalent des failles de bonne foi
```

Cette liste n'est pas un conseil juridique. Les lois changent ; consultez un avocat quand
l'enjeu compte.

AuRecon vous aide à rester du bon côté :

- `passive` et `quick` ne font rien qu'un visiteur ordinaire ou une requête DNS ne ferait.
- Tout ce qui va plus loin demande d'abord et inscrit votre réponse avec la date dans
  `permissions.jsonl`, à côté de l'historique.
- Il donne son nom dans chaque requête (`AuRecon/1.0.1`), respecte robots.txt pendant
  l'exploration et ralentit quand un site peine.
- Il regarde et rend compte. Il ne force rien : pas de mots de passe devinés, pas
  d'exploits, pas de perturbation du WiFi, pas de contournement de protections.

Si vous trouvez quelque chose dans le système d'autrui, dites-le au propriétaire, et à lui
seul. Beaucoup de sites donnent la bonne adresse dans `/.well-known/security.txt` ; AuRecon
l'affiche.

## Ce qui quitte votre machine

Vos cibles doivent bien être recherchées quelque part. Ces services apprennent ce que vous
demandez :

| Vous analysez | Les services interrogés apprennent |
|---|---|
| un site | son nom : certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | ses adresses : Shodan InternetDB, ipwho.is, rdap.org, Team Cymru (DNS) |
| | les noms et versions des bibliothèques de scripts, sans le site : osv.dev |
| un réseau ou un numéro d'AS | lequel : rdap.org, RIPEstat, PeeringDB |
| une adresse e-mail | l'adresse : Gravatar et Have I Been Pwned ou XposedOrNot (sous forme de question à son sujet), keys.openpgp.org |
| un pseudo | le nom : les 90 sites vérifiés |
| un numéro de téléphone | rien, sauf si vous définissez une clé Numverify |
| un fichier, le WiFi, votre réseau | rien |
| n'importe quoi, si votre réseau bloque ou déforme le DNS | les noms : Cloudflare, sinon Google ou Quad9 (DNS sur HTTPS, voir `network.doh`) |

Les services pour lesquels vous définissez une clé sont aussi interrogés. `--skip` écarte les
modules dont vous ne voulez pas, par exemple `--skip subs,history,intel`. AuRecon lui-même ne
collecte rien : pas de statistiques, pas de comptes, pas de recherche de mises à jour.

## Ce qui reste sur votre machine

Les analyses, réglages et autorisations, lisibles par vous seul. `aurecon config path` et
`aurecon scans` les montrent, `aurecon scans --delete ID` supprime une analyse. Les mots de
passe et clés trouvés sont masqués dans les résultats, sauf si vous désactivez cela avec
`aurecon config set mask_secrets false`.

Les données personnelles d'un rapport, comme les noms et adresses, restent des données
personnelles. Gardez ce qu'il vous faut, ne le partagez qu'avec ceux qui en ont besoin et
supprimez le reste.
