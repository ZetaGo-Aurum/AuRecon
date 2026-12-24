# Empiece aquí

AuRecon averigua qué muestra un objetivo al mundo, hasta las raíces, y dice qué significa
eso para su seguridad.

## Su primer escaneo

Con el programa viene un sitio de práctica lleno de errores. Funciona en su propio equipo,
así que puede probarlo todo en él:

```
aurecon demo
```

Déjelo en marcha, abra una segunda terminal y escanee la dirección que muestra. Cuando esté
listo para un sitio suyo:

```
aurecon example.com
```

No hace falta decir qué es el objetivo. AuRecon reconoce un sitio, una dirección IP, un
rango de red, un número AS, un número de teléfono, un correo electrónico, un @usuario, la
dirección de un dispositivo o un archivo.

## Hasta qué profundidad

La profundidad se mide en quilates. Cuanto más puro el oro, más hondo se excava.

| Profundidad | Quilates | Qué ocurre |
|---|---|---|
| `passive` | 10K | Solo DNS y fuentes públicas. Los servidores del objetivo no ven nada. |
| `quick` | 14K | Visitas corrientes: portadas y un recorrido corto. |
| `standard` | 18K | Añade puertos, archivos ocultos y subdominios adivinados. |
| `deep` | 24K | Todos los puertos, listas completas, carpetas dentro de carpetas. Puede tardar horas. |

```
aurecon example.com -p deep -o report.html
```

`standard` y `deep` envían muchas peticiones. Eso solo está permitido con el permiso del
dueño, así que AuRecon pregunta una vez por objetivo. Si dice que no, se queda en visitas
corrientes.

## Leer el resultado

- **Hallazgos** va primero, con lo peor arriba; cada uno con su lugar y la forma de
  arreglarlo. Añada `--details` para la explicación completa.
- **Estructura** muestra el objetivo como un árbol: dominio, sitios, carpetas, páginas,
  parámetros.
- **Puntuación** empieza en 100 y pierde puntos por cada tipo de problema.

Todos los escaneos se guardan. `aurecon show` vuelve a abrir el último y `aurecon report -o report.html`
lo convierte en un informe.

## En su idioma

AuRecon arranca en inglés y habla doce idiomas. Elija el suyo una vez:

```
aurecon config set language es
```

| | | | |
|---|---|---|---|
| `en` English | `ar` العربية | `de` Deutsch | `es` Español |
| `fr` Français | `hi` हिन्दी | `id` Bahasa Indonesia | `ja` 日本語 |
| `ko` 한국어 | `pt` Português | `ru` Русский | `zh` 中文 |

`auto` sigue a su sistema. La misma elección está en `F2` en la pantalla interactiva y en
Ajustes en la interfaz web.

## Tres formas de usarlo

- `aurecon` abre la pantalla interactiva.
- `aurecon serve` abre la interfaz web en su navegador.
- `aurecon OBJETIVO` funciona en cualquier terminal y en scripts.

`aurecon --help` muestra todos los comandos y `aurecon guide` todas las páginas de esta guía.
