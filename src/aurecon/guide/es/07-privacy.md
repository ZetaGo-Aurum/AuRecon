# Permiso y privacidad

## Qué puede escanear

Sus propios sistemas y aquellos cuyo dueño lo haya permitido, mejor por escrito: qué, cuándo
y con qué intensidad. Escanear sin permiso es delito en muchos países. Un programa público de
recompensas por fallos también es un permiso, dentro de sus reglas.

¿Qué ley y qué artículo? AuRecon trae una lista de 139 leyes y tratados de 102 países de
todos los continentes, cada uno con un enlace a su texto:

```
aurecon laws                 # la suya, según la región de los ajustes
aurecon laws japan           # un país, o un continente como europe
aurecon laws world           # tratados y normas entre países
aurecon laws research        # quién protege a quien avisa de fallos de buena fe
```

La lista no es asesoramiento jurídico. Las leyes cambian; consulte a un abogado cuando
importe.

AuRecon le ayuda a no cruzar la línea:

- `passive` y `quick` no hacen nada que no haría un visitante corriente o una consulta DNS.
- Todo lo demás pregunta antes y anota su respuesta con la fecha en `permissions.jsonl`,
  junto al historial.
- Dice su nombre en cada petición (`AuRecon/1.0.1`), respeta robots.txt al rastrear y frena
  cuando un sitio sufre.
- Mira e informa. No entra por la fuerza: no adivina contraseñas, no usa exploits, no
  perturba el WiFi ni esquiva protecciones.

Si encuentra algo en un sistema ajeno, dígaselo al dueño, y solo al dueño. Muchos sitios
indican la dirección adecuada en `/.well-known/security.txt`; AuRecon la muestra.

## Qué sale de su equipo

Sus objetivos tienen que consultarse en alguna parte. Estos servicios se enteran de lo que
pregunta:

| Usted escanea | Los servicios consultados saben |
|---|---|
| un sitio | su nombre: certspotter, crt.sh, hackertarget, rapiddns, anubisdb, subdomain.center, urlscan, web.archive.org, commoncrawl, rdap.org |
| | sus direcciones: Shodan InternetDB, ipwho.is, rdap.org, Team Cymru (DNS) |
| | nombres y versiones de bibliotecas de scripts, sin el sitio: osv.dev |
| una red o un número AS | cuál es: rdap.org, RIPEstat, PeeringDB |
| un correo electrónico | la dirección: Gravatar y Have I Been Pwned o XposedOrNot (como consulta sobre ella), keys.openpgp.org |
| un nombre de usuario | el nombre: los 90 sitios que se comprueban |
| un número de teléfono | nada, salvo que configure una clave de Numverify |
| un archivo, WiFi, su red | nada |
| cualquier cosa, si su red bloquea o altera el DNS | los nombres: Cloudflare, o si no Google o Quad9 (DNS sobre HTTPS, véase `network.doh`) |

Los servicios para los que configure una clave también se consultan. `--skip` deja fuera los
módulos que no quiera, por ejemplo `--skip subs,history,intel`. AuRecon no recoge nada: ni
estadísticas, ni cuentas, ni búsqueda de actualizaciones.

## Qué se queda en su equipo

Escaneos, ajustes y permisos, que solo usted puede leer. `aurecon config path` y
`aurecon scans` los muestran, `aurecon scans --delete ID` borra un escaneo. Las contraseñas y
claves encontradas aparecen ocultas en los resultados, salvo que lo desactive con
`aurecon config set mask_secrets false`.

Los datos personales de un informe, como nombres y direcciones, siguen siendo datos
personales. Guarde lo que necesite, compártalo solo con quien lo necesite y borre el resto.
