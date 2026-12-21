# Quark: catálogo revisado y recálculo histórico

## Validación de definiciones
El catálogo de WindozeTrust (src-tauri/src/quark_risk_catalog.tsv) conserva para cada regla el SHA-256 de su definición JSON canónica revisada, el nivel, la familia, los dominios y el valor numérico original de score. Antes de calcular SHA-256 se restaura exclusivamente el campo raíz score al valor original. Así se acepta una reponderación estadística, pero no una modificación de permisos, API, argumentos, metadatos de comportamiento u otras propiedades. No se aceptan scores ausentes o no numéricos. La clasificación interna no usa los scores de Quark. No sumar automáticamente reglas nuevas sin revisar.

Revisiones verificadas: 9dbe0d018555769e906f28a9725742f9f861981d (282 reglas) y 5812c95d3c9a805719074d16360fc447c2b8f70c (285). Las tres nuevas reglas se clasifican como nivel 1: datos identificativos de SMS/contactos y solicitud de administración (no indica concesión efectiva). El comparador conserva el hash original íntegro del inventario de archivos para acreditar qué reglas se ejecutaron; es distinto de la validación semántica. Antes de escanear se presentan los recuentos de reglas compatibles, nuevas, modificadas/ilegibles y ausentes. Si no queda ninguna regla verificable se omite Quark y se conservan las comprobaciones independientes.

## Recuperar una auditoría anterior
1. Abrir la nueva versión. Desplegar Historial del dispositivo, seleccionar el dispositivo y el informe de Seguridad y privacidad.
2. Pulsar Recalcular evaluación. No hace falta conectar el teléfono. No se vuelve a ejecutar ADB, Quark ni Exodus ni se modifican los APK.
3. Descargar y copiar JSON desde el mismo registro tras el recálculo.

Se exige un informe observed-risk-static-v2 no interrumpido y la huella exacta del inventario de Quark, comprobada con un catálogo local (actual o anterior) o uno de los dos inventarios originales verificados que incluye el programa. Si no se acredita la correspondencia, o disminuiría la cobertura registrada, no se modifica nada. Las categorías de rastreadores se recuperan de las evidencias Exodus del informe histórico; no se usan firmas de hoy. Se recalculan Quark, los índices, la cobertura de control y las recomendaciones, con el resto de las comprobaciones originales. El campo quark_recalculation conserva fecha, método, huella y evaluación anterior. No se altera la fecha del análisis ni el identificador de registro. La transacción actualiza payload y el disparador SQLite incrementa sync_revision; un recálculo idéntico no genera otra revisión. Exportaciones anteriores no se sobrescriben.

Este recálculo reinterpreta evidencia estática; no añade observaciones nuevas, no actualiza la lista de CVE a la fecha actual y no demuestra ejecución ni ausencia de amenazas.
