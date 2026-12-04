# Monitor_Servicios_Python

Monitor en Python para servicios Apache, MySQL, SSH, DHCP y NFS.

## Primera etapa: errores HTTP 5xx de Apache

El monitor lee por defecto la muestra ficticia `samples/apache_access.log` e
imprime una alerta cuando encuentra cinco respuestas HTTP 5xx en un intervalo
de hasta 60 segundos, usando las marcas de tiempo incluidas en el log. Las
líneas mal formadas se ignoran. Para probar otro archivo:

```bash
python3 apache_monitor.py --log-file /ruta/al/access.log
```

## Consulta de eventos por TCP

Inicia el servidor, enlazado únicamente a `127.0.0.1`, indicando el log que
quieres consultar:

```bash
python3 event_server.py --log-file samples/apache_access.log
```

En otra terminal, solicita los diez eventos más recientes (o el número indicado
con `--limit`):

```bash
python3 event_client.py --limit 10 --timeout 3
```

El protocolo usa una solicitud y una respuesta JSON por conexión, ambas
terminadas en `\n`. La solicitud tiene el formato
`{"action":"recent_events","limit":10}`. Las solicitudes inválidas reciben una
respuesta JSON con `ok: false` y un mensaje de error. El cliente muestra un
error explícito si el servidor no responde dentro del tiempo configurado.
La respuesta satisfactoria conserva `ok` y `events` e incluye `alerts`: una
lista vacía si no se alcanza el umbral, o una alerta Apache si se detectan cinco
respuestas HTTP 5xx en 60 segundos. Puedes pasar `--port` a ambos programas
para usar un puerto distinto de 8765.

## Pruebas

Ejecuta las pruebas con la biblioteca estándar `unittest` desde la raíz del
repositorio:

```bash
python3 -m unittest discover -s tests -v
```
