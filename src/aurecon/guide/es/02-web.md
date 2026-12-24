# Sitios web

`aurecon example.com` ejecuta todo lo que corresponde a la profundidad. También puede
ejecutar una sola parte.

| Comando | Encuentra |
|---|---|
| `aurecon subs example.com` | Subdominios de registros de certificados, bases de datos públicas y adivinación; cuáles están vivos |
| `aurecon dns example.com` | Registros, protección del correo (SPF, DMARC, DKIM), transferencias de zona abiertas |
| `aurecon whois example.com` | Registrador, fechas, titular, alojamiento |
| `aurecon ports example.com` | Puertos abiertos y qué responde en ellos |
| `aurecon probe example.com` | En qué hosts hay un servidor web |
| `aurecon tech example.com` | Software y versiones |
| `aurecon tls example.com` | Certificado, versiones del protocolo, cifrados débiles |
| `aurecon headers example.com` | Cabeceras de seguridad, cookies, CORS |
| `aurecon crawl example.com` | Páginas, formularios, parámetros, contactos |
| `aurecon js example.com` | Endpoints, claves, source maps y bibliotecas antiguas en los scripts |
| `aurecon dirs example.com` | Archivos ocultos, copias de seguridad, repositorios, páginas de administración |
| `aurecon api example.com` | OpenAPI, GraphQL, OData, WordPress REST y qué endpoints responden |
| `aurecon docs example.com` | Autores, software y lugares escondidos en documentos y fotos |
| `aurecon archive example.com` | Direcciones antiguas de los archivos web |
| `aurecon shots example.com` | Imágenes de cada sitio (necesita Chrome, Chromium o Edge) |
| `aurecon dork example.com` | Enlaces de buscador para que los abra usted |

## Detrás de un inicio de sesión

Dé a AuRecon la sesión de su navegador:

```
aurecon https://app.example.com -H 'Cookie: session=...' --exclude /logout
```

Las cookies, los tokens y las claves van solo al host que usted nombra, y por HTTP sin
cifrar solo si usted mismo escribe `http://`. Otras cabeceras, como el `X-Bug-Bounty` que
piden algunos programas, van a todos los hosts del alcance.

Los enlaces que parecen «cerrar sesión» o «eliminar» no se tocan en ningún caso.

## Quedarse dentro o llegar más lejos

```
aurecon example.com --include example.net --exclude shop.example.com --exclude '/archive/*'
```

Lo que está fuera del dominio del objetivo se anota, pero nunca se visita, salvo que usted
lo incluya.

`--exclude` acepta hosts con todo lo que tienen debajo, rutas y redes como `10.0.0.0/28`.
Los nombres que llevan a una red privada también se anotan sin visitarlos: desde donde
usted está pueden ser su propio router. Si escanea desde dentro, añádalos con `--include`.

## Más despacio o más deprisa

```
aurecon example.com --rps 5            # como mucho 5 peticiones por segundo
aurecon example.com -c 80 --timeout 5  # 80 a la vez, 5 segundos de paciencia
aurecon example.com --max-time 600     # parar a los 10 minutos y conservar el resultado
```

Cuando un sitio responde «demasiadas peticiones», AuRecon frena por sí solo.

## Más hondo

```
aurecon data fetch                     # una vez: las listas grandes, unos 5 MB
aurecon example.com -p deep
aurecon example.com --names my-names.txt --paths my-paths.txt --ext php,bak
```

`--pages` y `--depth` fijan cuánto lee el rastreador. `--only`, `--also` y `--skip` eligen
módulos por su nombre; `aurecon modules` los enumera.

## Muchos objetivos

```
aurecon probe one.example two.example
cat sites.txt | aurecon probe - --print live
aurecon subs example.com --print live | aurecon tls -
```
