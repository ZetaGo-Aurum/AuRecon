# Quand quelque chose ne va pas

`aurecon doctor` trouve de lui-même la plupart des causes. Le reste :

**La commande est introuvable.** Ouvrez un nouveau terminal après l'installation. Si cela ne
suffit pas, le dossier de la commande manque dans votre PATH : `~/.local/bin` sous Linux et
macOS, `%LOCALAPPDATA%\Programs\AuRecon` sous Windows.

**« Moteur natif : introuvable ».** AuRecon travaille alors avec son remplaçant en Python : les
mêmes résultats, seulement plus lentement. Les paquets apportent le moteur ; depuis les
sources, compilez-le avec `cargo build --release` dans `engine/`.

**Presque aucun port ni nom.** Certains réseaux, surtout mobiles et d'entreprise, jettent ce
trafic. Essayez un autre réseau, ou moins à la fois : `--rps 20`. `aurecon doctor` vous dit si
le DNS est filtré ; AuRecon demande alors par HTTPS.

**Un site répond 403 ou 429 à tout.** Il se protège des outils. Ralentissez avec `--rps 2`, ou
demandez au propriétaire de laisser passer votre adresse. AuRecon ne se déguise pas.

**Une analyse n'en finit pas.** `s` dans l'écran interactif passe un module, Ctrl+C termine
l'analyse et garde le résultat. Ou limitez-la dès le départ avec `--max-time 900` ou
`-p quick`.

**Le WiFi ne montre rien.** Voir `aurecon guide other` : la plupart des systèmes veulent la
localisation activée ou les droits d'administrateur.

**L'analyse SYN n'est pas possible.** Il lui faut root ou une seule permission pour le moteur ; `aurecon doctor`
affiche la commande. Sans elle, AuRecon ouvre des connexions ordinaires et trouve les mêmes
ports.

**Des caractères ou des couleurs étranges.** Prenez une police avec les caractères de cadre, ou
`--no-color`. L'ancienne console Windows fonctionne, Windows Terminal est plus joli.

**Erreurs de certificat derrière le proxy d'une entreprise.** Faites pointer `SSL_CERT_FILE`
vers le fichier de certificats de votre entreprise.

## Mettre à jour et désinstaller

| Installé avec | Mettre à jour | Désinstaller |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | relancez-le | lancez-le avec `--uninstall` (`-Uninstall`) |

Vos analyses et réglages restent. `aurecon config path` montre où ils sont.

## Signaler une erreur

https://github.com/ZetaGo-Aurum/AuRecon/issues, avec la sortie de `aurecon doctor`. Laissez de
côté les noms de cibles que d'autres ne doivent pas connaître.
