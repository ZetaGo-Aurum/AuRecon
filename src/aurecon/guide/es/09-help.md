# Cuando algo sale mal

`aurecon doctor` encuentra por sí solo la mayoría de las causas. El resto:

**No se encuentra el comando.** Abra una terminal nueva tras la instalación. Si no basta,
falta en su PATH la carpeta del comando: `~/.local/bin` en Linux y macOS,
`%LOCALAPPDATA%\Programs\AuRecon` en Windows.

**«Motor nativo: no encontrado».** AuRecon trabaja entonces con su sustituto en Python: los
mismos resultados, solo más despacio. Los paquetes traen el motor; desde el código fuente se
compila con `cargo build --release` en `engine/`.

**Casi ningún puerto o nombre.** Algunas redes, sobre todo las móviles y las de empresa,
descartan ese tráfico. Pruebe otra red, o menos a la vez: `--rps 20`. `aurecon doctor` le
dice si se está filtrando el DNS; AuRecon pregunta entonces por HTTPS.

**Un sitio responde 403 o 429 a todo.** Se protege de las herramientas. Vaya más despacio con
`--rps 2`, o pida al dueño que deje pasar su dirección. AuRecon no se disfraza.

**Un escaneo no acaba nunca.** `s` en la pantalla interactiva omite un módulo, Ctrl+C termina
el escaneo y conserva el resultado. O póngale límite desde el principio con `--max-time 900`
o `-p quick`.

**WiFi no muestra nada.** Véase `aurecon guide other`: la mayoría de los sistemas piden la
ubicación activada o derechos de administrador.

**El escaneo SYN no es posible.** Necesita root o un único permiso para el motor; `aurecon doctor`
muestra el comando. Sin él, AuRecon abre conexiones corrientes y encuentra los mismos puertos.

**Caracteres o colores extraños.** Use una fuente con caracteres de recuadro, o `--no-color`.
La consola antigua de Windows funciona, Windows Terminal se ve mejor.

**Errores de certificado detrás del proxy de una empresa.** Apunte `SSL_CERT_FILE` al archivo
de certificados de su empresa.

## Actualizar y desinstalar

| Instalado con | Actualizar | Desinstalar |
|---|---|---|
| apt | `sudo apt update && sudo apt upgrade` | `sudo apt remove aurecon` |
| Termux | `pkg upgrade` | `pkg uninstall aurecon` |
| pacman | `sudo pacman -Syu` | `sudo pacman -R aurecon` |
| dnf | `sudo dnf upgrade` | `sudo dnf remove aurecon` |
| brew | `brew upgrade aurecon` | `brew uninstall aurecon` |
| scoop | `scoop update aurecon` | `scoop uninstall aurecon` |
| pipx, uv | `pipx upgrade aurecon` | `pipx uninstall aurecon` |
| install.sh, install.ps1 | ejecútelo otra vez | ejecútelo con `--uninstall` (`-Uninstall`) |

Sus escaneos y ajustes se quedan. `aurecon config path` muestra dónde están.

## Informar de un error

https://github.com/ZetaGo-Aurum/AuRecon/issues, con la salida de `aurecon doctor`. Omita los
nombres de objetivos que otros no deban conocer.
