# Informes, historial y scripts

## Informes

```
aurecon example.com -o report.html -o data.json
aurecon report -o report.md            # del último escaneo
aurecon report 3f9a -o report.html --open
```

| Extensión | Para |
|---|---|
| `.html` | Personas: un solo archivo con árbol, mapa y filtros, en cualquier navegador, sin conexión |
| `.md`, `.txt` | Notas, incidencias, correo |
| `.csv` | Hojas de cálculo |
| `.sarif` | El análisis de código de GitHub y otras herramientas para desarrolladores |
| `.json`, `.jsonl` | Programas |

Varios objetivos dan varios archivos: `report-example.com.html` y así sucesivamente.

## Mirar atrás

```
aurecon scans                # todos los escaneos
aurecon scans example.com
aurecon show                 # el último
aurecon show 3f9a --all      # el árbol completo; basta el principio de un número
aurecon show -k endpoint     # solo un tipo de cosa
aurecon diff                 # qué ha cambiado desde el escaneo anterior
aurecon scans --delete 3f9a
```

## Valores para otras herramientas

`--print` escribe un valor por línea y nada más:

```
aurecon subs example.com --print subdomain > names.txt
aurecon crawl https://example.com --print url | grep '?'
aurecon ports example.com --print port
```

`live` son los sitios que respondieron. `--json` emite cada suceso en cuanto ocurre, un
objeto JSON por línea.

## En un pipeline

```
aurecon https://staging.example.com -y -q --fail-on high -o result.sarif
```

`-y` dice que tiene permiso para probar el objetivo, así que no se pregunta nada. Los
códigos de salida son:

| Código | Significado |
|---|---|
| 0 | terminado |
| 1 | falló |
| 2 | comando mal usado, o algo en la lista que no es un objetivo; el resto se escanea igualmente |
| 3 | un hallazgo tan grave como `--fail-on`, o peor |
| 130 | detenido con Ctrl+C; lo encontrado hasta entonces se conserva |
