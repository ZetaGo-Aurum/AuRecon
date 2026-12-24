# Ajustes y claves

```
aurecon config                          # todos los ajustes y su significado
aurecon config set language ja          # uno de doce, o auto para el de su sistema
aurecon config set scan.profile quick   # la profundidad si no indica ninguna
aurecon config set proxy http://127.0.0.1:8080
aurecon config unset proxy
aurecon config path                     # dónde está el archivo
```

Un proxy puede hablar HTTP o SOCKS5, como Tor (`socks5://127.0.0.1:9050`) o `ssh -D`.
Lleva las peticiones web y TLS; el DNS y los escaneos de puertos salen directamente, así
que un proxy por sí solo no le oculta.

Cada ajuste puede venir también del entorno, lo que es cómodo en contenedores:
`AURECON_SCAN_PROFILE=quick aurecon example.com`.

Para una sola ejecución en otro idioma: `aurecon --lang fr example.com`. El árabe y el hindi
se ven mejor en la interfaz web, porque muchas terminales no saben unir sus letras.

## Claves

AuRecon no necesita ninguna clave. Con una de estas encuentra más:

| Clave | Aporta | Gratis |
|---|---|---|
| `keys.securitytrails`, `keys.virustotal`, `keys.otx`, `keys.chaos`, `keys.merklemap`, `keys.shodan`, `keys.github` | Subdominios | casi siempre, con límites |
| `keys.urlscan` | Más páginas archivadas y subdominios | sí |
| `keys.hibp` | Una lista más completa de filtraciones para un correo | no |
| `keys.numverify` | Una segunda opinión sobre números de teléfono | sí, con límites |

```
aurecon config set hibp
```

La clave se pide entonces y no se muestra, así que no acaba en el historial de su shell.
Está en el archivo de ajustes, que solo usted puede leer, y no aparece en ningún informe.

## Listas de palabras

`aurecon data fetch` descarga las listas grandes para `deep`. Las suyas también sirven:
`--names ARCHIVO` para subdominios y `--paths ARCHIVO` para archivos y carpetas, una entrada
por línea.

## Completar con Tab

Los paquetes instalados ya lo traen. Si no:

```
aurecon completion bash > ~/.local/share/bash-completion/completions/aurecon
aurecon completion zsh > ~/.zfunc/_aurecon
aurecon completion fish > ~/.config/fish/completions/aurecon.fish
```

## ¿Está todo?

```
aurecon doctor
```

Comprueba motor, WiFi, DNS, terminal, navegador y ajustes, y dice qué hacer con cada carencia.
