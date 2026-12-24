# La pantalla interactiva y la interfaz web

## La pantalla interactiva

```
aurecon
```

Escriba un objetivo, elija la profundidad en quilates y pulse Intro. El ratón también sirve.

| Tecla | Hace |
|---|---|
| `1` … `5` | Estructura, hallazgos, todo lo encontrado, módulos, registro |
| `/` | Filtrar lo que se muestra |
| `r` | Guardar un informe |
| `a` | Escanear de nuevo |
| `s` | Omitir un módulo que tarda demasiado |
| `c` | Detener; lo encontrado se conserva |
| `Esc` | Volver |
| `F1`, `F2`, `F3` | Guía, ajustes, leyes |
| `Ctrl+Q` | Salir |

Cabe tanto en un teléfono en vertical como en un monitor ancho. Hay tres oros para elegir:
`aurecon config set theme white-gold` (o `rose-gold`, `gold`).

## La interfaz web

```
aurecon serve
```

Abra la dirección que muestra, por ejemplo `http://127.0.0.1:7979/?token=...`. El token es
nuevo en cada arranque; sin él no entra nadie. Hasta cuatro escaneos corren a la vez, y
mientras tanto puede cerrar el navegador.

De entrada solo llega a ella su propio equipo. Para usarla desde el teléfono o desde un
servidor:

```
aurecon serve --host 0.0.0.0           # toda la red puede llegar al inicio de sesión
ssh -L 7979:127.0.0.1:7979 my-server   # mejor para un servidor: un túnel
```

Detrás de un proxy suyo con HTTPS, indique el host: `--name recon.example.com`. Defina
`AURECON_TOKEN` (al menos 16 caracteres) si el token debe ser siempre el mismo.
