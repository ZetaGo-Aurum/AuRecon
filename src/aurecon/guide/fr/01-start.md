# Commencez ici

AuRecon découvre ce qu'une cible montre au monde, jusqu'aux racines, et dit ce que cela
signifie pour sa sécurité.

## Votre première analyse

Un site d'entraînement plein d'erreurs est fourni avec le programme. Il tourne sur votre
propre machine, vous pouvez donc tout y essayer :

```
aurecon demo
```

Laissez-le tourner, ouvrez un second terminal et analysez l'adresse qu'il affiche. Quand vous
êtes prêt pour un site à vous :

```
aurecon example.com
```

Inutile de préciser ce qu'est la cible. AuRecon reconnaît un site, une adresse IP, une plage
réseau, un numéro d'AS, un numéro de téléphone, une adresse e-mail, un @pseudo, l'adresse
d'un appareil ou un fichier.

## Jusqu'où creuser

La profondeur se mesure en carats. Plus l'or est pur, plus on creuse.

| Profondeur | Carats | Ce qui se passe |
|---|---|---|
| `passive` | 10K | Uniquement le DNS et des sources publiques. Les serveurs de la cible ne voient rien. |
| `quick` | 14K | Des visites ordinaires : pages d'accueil et une courte exploration. |
| `standard` | 18K | Ajoute les ports, les fichiers cachés et les sous-domaines devinés. |
| `deep` | 24K | Tous les ports, listes complètes, dossiers dans les dossiers. Peut durer des heures. |

```
aurecon example.com -p deep -o report.html
```

`standard` et `deep` envoient beaucoup de requêtes. Ce n'est permis qu'avec l'accord du
propriétaire, AuRecon demande donc une fois par cible. Si vous dites non, il s'en tient aux
visites ordinaires.

## Lire le résultat

- **Constats** vient en premier, le pire en haut, chacun avec son emplacement et le moyen d'y
  remédier. Ajoutez `--details` pour l'explication complète.
- **Structure** montre la cible sous forme d'arbre : domaine, sites, dossiers, pages,
  paramètres.
- **Score** part de 100 et perd des points pour chaque type de problème.

Chaque analyse est conservée. `aurecon show` rouvre la dernière, `aurecon report -o report.html`
en fait un rapport.

## Dans votre langue

AuRecon démarre en anglais et parle douze langues. Choisissez la vôtre une fois :

```
aurecon config set language es
```

| | | | |
|---|---|---|---|
| `en` English | `ar` العربية | `de` Deutsch | `es` Español |
| `fr` Français | `hi` हिन्दी | `id` Bahasa Indonesia | `ja` 日本語 |
| `ko` 한국어 | `pt` Português | `ru` Русский | `zh` 中文 |

`auto` suit votre système. Le même choix se trouve sous `F2` dans l'écran interactif et sous
Réglages dans l'interface web.

## Trois façons de s'en servir

- `aurecon` ouvre l'écran interactif.
- `aurecon serve` ouvre l'interface web dans votre navigateur.
- `aurecon CIBLE` marche dans n'importe quel terminal et dans les scripts.

`aurecon --help` donne toutes les commandes, `aurecon guide` toutes les pages de ce guide.
