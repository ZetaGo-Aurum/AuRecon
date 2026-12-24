# WiFi, redes, personas y archivos

## WiFi

```
aurecon wifi
aurecon wifi --ssid "My network"
```

Enumera las redes que le rodean con señal, canal, fabricante y protección, y avisa de redes
abiertas, WEP, WPA, WPS y canales saturados. AuRecon solo escucha. No se une a redes, no
desconecta a nadie ni captura contraseñas.

- **Linux**: ejecútelo con `sudo` para un escaneo nuevo; sin él verá el último del sistema.
- **Windows**: usa el escaneo del propio sistema. La ubicación debe estar activada.
- **macOS**: los nombres de red quedan ocultos hasta que su terminal tenga acceso a la ubicación.
- **Android**: `pkg install termux-api`, más la app Termux:API de F-Droid, con la ubicación
  activada. Los iPhone no dejan que ninguna app busque redes WiFi.

## Su propia red

```
aurecon lan
```

Muestra sus interfaces, la puerta de enlace y los dispositivos que comparten su red, con
fabricante, nombre y puertos abiertos. Pregunta cada vez, porque la red de hoy puede no ser
la suya.

## Direcciones y operadores

```
aurecon 8.8.8.8            # titular, lugar, puertos abiertos, sitios
aurecon 192.168.1.0/24     # hosts activos en un rango
aurecon AS15169            # redes y vecinos de un operador
aurecon 3c:5a:b4:01:02:03  # fabricante de un dispositivo
```

## Números de teléfono

```
aurecon +6281234567890
aurecon phone 0812-3456-7890
```

Indica país, zona, operador, tipo de línea y zona horaria, y da enlaces para buscar a mano.
Para números sin prefijo de país: `aurecon config set region ID`.

Un número no revela de quién es ni dónde está el teléfono. Las herramientas que prometen la
posición en vivo solo con el número no dicen la verdad.

## Direcciones de correo

```
aurecon name@example.com
```

Comprueba si el dominio acepta correo y cómo está protegido contra la falsificación, si la
dirección es de usar y tirar, qué perfiles públicos tiene y en qué filtraciones conocidas
aparece. Solo se muestran los nombres de las filtraciones, nunca su contenido.

## Nombres de usuario

```
aurecon @username
```

Busca perfiles públicos con ese nombre en 90 sitios. El mismo nombre no tiene por qué ser la
misma persona.

## Archivos

```
aurecon photo.jpg
```

Muestra lo que esconden fotos, PDF, documentos de oficina, archivos comprimidos y programas:
autor, cámara, lugar, software, direcciones, claves. El archivo no sale de su equipo.
