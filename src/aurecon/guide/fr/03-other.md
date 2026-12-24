# WiFi, réseaux, personnes et fichiers

## WiFi

```
aurecon wifi
aurecon wifi --ssid "My network"
```

Énumère les réseaux autour de vous avec signal, canal, fabricant et protection, et avertit des
réseaux ouverts, de WEP, WPA, WPS et des canaux encombrés. AuRecon ne fait qu'écouter. Il ne
rejoint aucun réseau, ne déconnecte personne et ne capture pas de mots de passe.

- **Linux** : lancez-le avec `sudo` pour une analyse fraîche ; sans lui, vous voyez la dernière du système.
- **Windows** : utilise l'analyse du système. La localisation doit être activée.
- **macOS** : les noms de réseau restent masqués tant que votre terminal n'a pas accès à la localisation.
- **Android** : `pkg install termux-api`, plus l'application Termux:API de F-Droid, avec la
  localisation activée. Les iPhone ne laissent aucune application chercher les réseaux WiFi.

## Votre propre réseau

```
aurecon lan
```

Montre vos interfaces, la passerelle et les appareils qui partagent votre réseau, avec
fabricant, nom et ports ouverts. Il demande à chaque fois, car le réseau du jour n'est
peut-être pas le vôtre.

## Adresses et opérateurs

```
aurecon 8.8.8.8            # titulaire, lieu, ports ouverts, sites
aurecon 192.168.1.0/24     # hôtes actifs d'une plage
aurecon AS15169            # réseaux et voisins d'un opérateur
aurecon 3c:5a:b4:01:02:03  # fabricant d'un appareil
```

## Numéros de téléphone

```
aurecon +6281234567890
aurecon phone 0812-3456-7890
```

Donne pays, région, opérateur, type de ligne et fuseau horaire, et des liens pour chercher à
la main. Pour les numéros sans indicatif de pays : `aurecon config set region ID`.

Un numéro ne révèle ni son propriétaire ni l'endroit où se trouve le téléphone. Les outils
qui promettent une position en direct à partir du seul numéro ne disent pas la vérité.

## Adresses e-mail

```
aurecon name@example.com
```

Vérifie si le domaine accepte du courrier et comment il est protégé contre l'usurpation, si
l'adresse est jetable, quels profils publics elle possède et dans quelles fuites connues elle
figure. Seuls les noms des fuites sont affichés, jamais leur contenu.

## Pseudos

```
aurecon @username
```

Cherche des profils publics à ce nom sur 90 sites. Un même nom n'est pas forcément la même
personne.

## Fichiers

```
aurecon photo.jpg
```

Montre ce que cachent photos, PDF, documents bureautiques, archives et programmes : auteur,
appareil photo, lieu, logiciel, adresses, clés. Le fichier ne quitte pas votre machine.
