# Protocolo de sincronización WindozeTrust v1

## Alcance

WindozeTrust (cliente Windows) es el origen de los datos. El servidor es un receptor y visor de auditorías, **no** un controlador del teléfono. No solicita comandos ADB, no modifica la base local ni devuelve aplicaciones o instrucciones ejecutables. Esta versión implementa replicación **unidireccional**, no sincronización bidireccional ni restauración desde el servidor.

La base local `%LOCALAPPDATA%\com.doctorwindoze.windozetrust\device-audits.sqlite3` sigue siendo funcional sin conexión. El servidor se desarrollará aparte (por ejemplo API FastAPI + PostgreSQL y un frontend web en un LXC/Docker de Proxmox). No se requiere Python, PostgreSQL ni acceso directo a la base remota en el PC del cliente.

## Configuración en el cliente

1. Abrir **Servidor de auditorías > Conexión y configuración**.
2. Introducir la URL base, por ejemplo `https://auditorias.example.net` o `https://servidor.example.net/windozetrust`. No incluir `/api/v1`.
3. Introducir un token de ingestión emitido por el servidor. El token se guarda en el Administrador de credenciales de Windows, asociado a la URL base normalizada, no en SQLite, los JSON ni el historial.
4. Si el servidor utiliza una CA privada, introducir la ruta a su certificado PEM. No se acepta un certificado inválido ni se deshabilita la comprobación del nombre del servidor. Alternativamente, usar un certificado reconocido por el cliente TLS.
5. Marcar el envío automático y guardar. Se enviarán los registros ya existentes y los futuros de **todos los terminales** de esa base local; no solo el conectado. Puede deshabilitarse después o sincronizar manualmente mientras esté habilitado.

HTTPS obligatorio salvo HTTP en localhost para desarrollo. Sin redirecciones ni proxy automático. El cliente no hace ninguna petición si está deshabilitado. Es un envío de datos completo, no un envío anonimizado: la huella SHA-256 del terminal es un identificador persistente seudónimo; los inventarios, destinos de red, resultados, versiones y evidencias pueden contener datos sensibles. El servidor debe ser privado y con acceso controlado. Las rutas locales que puedan figurar en los informes son metadatos, nunca se envían los archivos referenciados. No se envían APK ni fotos/vídeos originales. Los registros de batería incluyen el CSV original completo en el campo opcional `payload.telemetry_csv` cuando está almacenado en SQLite; no se leen rutas de archivos durante la sincronización. Evitar exponer PostgreSQL a Internet. El token de ingestión no debe permitir leer datos ni controlar el servidor.

## Transporte y autenticación

- Content-Type: `application/json` (POST).
- Authorization: `Bearer <token>` en ambas rutas.
- UTF-8. Fechas RFC 3339 UTC; campos de informes conservan sus tipos y formatos de origen.
- No cookies ni redirecciones. Timeout de conexión 5 s; petición 12 s.
- El cliente reintenta cada 60 segundos mientras la aplicación esté abierta y permite iniciar manualmente una tanda. Máximo 25 registros y presupuesto aproximado 35 s por tanda (la petición en curso puede terminar después).
- Una respuesta de error no confirma el registro. El cliente conserva la cola y reintenta. Una respuesta JSON de éxito no puede superar 64 KiB.

### GET /api/v1/status

Valida credencial y compatibilidad del servidor. Debe devolver HTTP 200:

```json
{
  "service": "windozetrust",
  "protocol": 1,
  "namespace_id": "doctor-windoze-production"
}
```

`namespace_id` es un identificador **estable y único** de la colección de destino (servidor/instancia/tenant), entre 1 y 128 caracteres ASCII alfanuméricos, punto, guion o guion bajo. Si se restaura o sustituye una colección por una base vacía, asignar un nuevo namespace para que el cliente vuelva a enviar todos los registros. No cambiarlo al reiniciar, actualizar o rotar el token del mismo tenant. El namespace se obtiene del contexto del token, nunca de datos suministrados por el cliente.

### POST /api/v1/records

Se envía un único registro por petición. Ejemplo (payload abreviado únicamente para ilustrar):

```json
{
  "protocol": 1,
  "record_id": "13f40225f50a4abfbbe0c11af3eac27a",
  "revision": 1,
  "device_id": "640d5f17e0696d4e5e7434e4bde0a5bb81e3c7f7826cdb66e01e6e3c956fa1cf",
  "manufacturer": "OUKITEL",
  "model": "P6 Plus",
  "firmware_hash": "1f8d5f17e0696d4e5e7434e4bde0a5bb81e3c7f7826cdb66e01e6e3c956fa1cf",
  "kind": "profile",
  "recorded_at": "2026-12-17T17:00:00.000Z",
  "profile_collected_at": "2026-12-17T16:59:50Z",
  "phase_complete": true,
  "payload": {
    "schema": 2,
    "collected_at": "2026-12-17T16:59:50Z",
    "cancelled": false,
    "observed_fields": 1,
    "requested_fields": 1,
    "elapsed_ms": 1000,
    "sections": []
  }
}
```

| Campo | Tipo / semántica |
| --- | --- |
| protocol | Entero, 1. Versión del envoltorio, no de la metodología de auditoría. |
| record_id | 32 caracteres hexadecimales minúsculos. Identificador aleatorio de 128 bits persistido en SQLite. Distinto del ID autoincremental local. |
| revision | Entero positivo, empieza en 1. Aumenta al actualizar una fase 2 o cualquier contenido del registro. |
| device_id | 64 caracteres hexadecimales. Identidad de terminal derivada localmente del fabricante, producto y serie; no es una identidad de persona. |
| manufacturer / model | Etiquetas declaradas, pueden variar. No usarlas como clave. |
| firmware_hash | SHA-256 hexadecimal de la huella de compilación o literal `unknown`. |
| kind | `profile`, `verification`, `security` o `battery`. |
| recorded_at | Fecha de guardado local; en `verification` se actualiza al guardar avances. |
| profile_collected_at | Fecha identificadora de la fase 1 original o null. Coincidencia exacta de cadena en los registros de un terminal/firmware. |
| phase_complete | Booleano para hardware: validación de fase 1 o asistente finalizado. Null en seguridad y batería. No implica verificación exhaustiva de todos los campos. |
| payload | Objeto JSON original COMPLETO, no una representación resumida. |

Contenido por tipo:

- **profile**: ficha técnica automatizada (schema actual 2), secciones, campos, estado, fuente y notas, disponibilidad, duración y cancelación.
- **verification**: esquema 1, fecha de fase 1, entradas por objetivo/modo, evidencia, comparación, observación del panel, diagonal, fase finalizada o pendiente. Misma ID y nueva revisión en cada avance.
- **security**: informe íntegro de auditoría de seguridad y privacidad, incluida metodología, bloqueos/cancelación, puntuaciones, cobertura, observaciones, paquetes, APK analizados, motores, resultados de red, exposición, recomendaciones y copia de la fase 1.
- **battery**: informe resumido, configuración de prueba, métricas, primera y última muestra, serie de gráficos y estado final. `payload.telemetry_csv` (opcional) contiene el CSV original como una cadena UTF-8 sin compresión ni Base64. Después de decodificar el JSON, los bytes UTF-8 de la cadena reproducen exactamente el archivo original, incluidos los saltos de línea. Si no está presente, la telemetría completa no está disponible. Conservar la cadena íntegra y asociarla al mismo ID/revisión; no sustituirla por los puntos de los gráficos.

Para analizar, conservar también los campos desconocidos de futuros payloads. No traducir estados parciales a aprobados. No deducir que una ausencia de información es un resultado favorable. El esquema del envoltorio no impone un límite fijo al tamaño de payload; dimensionar el reverse proxy y API para informes amplios (por ejemplo 64 MiB inicialmente) y devolver 413 si se supera.

### Confirmación e idempotencia

HTTP 200 o 201, solamente **después de confirmar la transacción duradera**:

```json
{
  "accepted": true,
  "record_id": "13f40225f50a4abfbbe0c11af3eac27a",
  "revision": 1,
  "stored_revision": 1
}
```

El cliente comprobará el ID y la revisión exactos del envío, además de `stored_revision >= revision`. Solo entonces registra el ACK local. Si la respuesta se pierde, reenvía el mismo registro. Si el checkpoint cambia durante el envío, la revisión nueva seguirá pendiente.

El servidor debe usar clave única `(namespace_id, record_id)` y aplicar estas reglas dentro de una transacción:
1. Nuevo record_id: crear y confirmar.
2. Misma revisión y mismo contenido: no duplicar, confirmar.
3. Revisión superior: conservar la anterior como histórico si se requieren revisiones intermedias, actualizar el registro vigente y confirmar.
4. Revisión inferior: no sobrescribir la vigente; confirmar la revisión solicitada con `stored_revision` superior.
5. Misma revisión y contenido distinto, o cambio de terminal/tipo/firmware de un mismo record_id: HTTP 409, no confirmar.

Se recomienda almacenar cada revisión recibida en una tabla de versiones con clave única `(namespace_id,record_id,revision)`; el cliente solo asegura el envío de la **última** revisión local de un checkpoint. No garantiza transmitir avances intermedios que hayan sido sustituidos antes de sincronizar. Cada auditoría independiente sigue siendo un registro distinto.

Errores convencionales: 400/422 contrato inválido, 401/403 credencial sin permiso, 409 conflicto, 413 reporte demasiado grande, 429 saturación, 5xx transitorio. Ninguno se confirma. La cola procesa en orden de creación; un error persistente requiere intervención administrativa y puede dejar bloqueados registros posteriores. No borrar la base local para desbloquear la cola.

## Esquema recomendado del servidor (PostgreSQL)

- namespaces: id, label, created_at.
- ingest_tokens: namespace_id, hash del token, estado, expiración y alcance de ingestión.
- devices: namespace_id + device_id (PK), fabricante, modelo, first_seen, last_seen.
- records: namespace_id + record_id (PK), device_id (FK), firmware_hash, kind, revision, recorded_at, profile_collected_at, phase_complete, payload JSONB, received_at.
- record_revisions: namespace_id + record_id + revision (PK), payload JSONB, metadatos y fecha de recepción.
- Índices por terminal/fecha, tipo, firmware, fase 1 y expresiones analíticas JSONB según consultas.

Mantener campos del envoltorio y payload íntegro. El dashboard podrá crear vistas derivadas y tablas analíticas, sin modificar los resultados originales. Seguridad/privacidad se muestran con fecha, metodología y cobertura; hardware distingue información declarada/observada/deducida/pendiente; batería conserva la metodología y series de muestras. Las comparativas pueden agrupar por modelo o componente, pero el historial usa el device_id.

La interfaz web de consulta será un proyecto separado: autenticación de usuarios (independiente de tokens de ingestión), autorización por namespace, filtros de terminal/fecha, ficha técnica, comparativas, gráficos de batería y exportaciones. Servir API y web tras un reverse proxy HTTPS, mantener la base PostgreSQL en una red privada y configurar copias de seguridad y límites de las peticiones.

## Migración, pruebas y límites

Las nuevas columnas y tablas se crean automáticamente al abrir una SQLite anterior; no se eliminan registros existentes. Un identificador remoto estable se asigna a cada registro previo y futuro. La columna `records.telemetry_csv` se añade como TEXT anulable; los registros históricos sin CSV permanecen válidos, sin telemetría completa. Guardar o importar manualmente el CSV de un registro incrementa su revisión para volver a sincronizarlo. Las confirmaciones se distinguen por URL y namespace. Cambiar de servidor mantiene los ACK anteriores pero crea una cola independiente.

Las pruebas de Rust cubren IDs/revisiones persistentes, separación de destinos, validación de URL, confirmaciones incorrectas y registros pendientes después de actualizar una revisión. El servidor aún no existe y todavía se requiere una prueba extremo a extremo con una instancia real, especialmente certificados, credenciales Windows, límites de carga y restauraciones. El cliente no descarga cambios ni elimina registros remotos o locales. Si no pudo obtenerse una identificación inequívoca del terminal o falló la persistencia local, esos datos no existen en la cola y deben exportarse desde la sesión antes de cerrarla.

## Contrato de máquina

El archivo [sync-openapi.yaml](sync-openapi.yaml) describe el protocolo para implementar el servidor independientemente del cliente.

### Battery chart series (optional)

Battery payloads may include `chart_data` with `schema: 1`, `columns: ["elapsed_s", "soc_pct", "current_ma", "power_w", "temperature_c"]`, `sample_count` (original telemetry host samples), and `points` (up to 400 ordered arrays matching columns). `elapsed_s` is relative to the first sample; missing values are JSON null. Plot each measurement against time, splitting lines at missing values; retain gaps rather than treating null as zero. The sequence is a compact visualization sample containing bucket extrema and missing markers, not full raw telemetry or an input for recalculating the capacity/energy estimates. `chart_files` and `chart_export_errors` refer to desktop-local PNG generation; PNG content is not transferred. Raw CSV is transferred separately within the same payload as the optional `telemetry_csv` UTF-8 string. The server can display graphs from this optional data without a filesystem path or new endpoint. Payloads before this addition may lack it.
