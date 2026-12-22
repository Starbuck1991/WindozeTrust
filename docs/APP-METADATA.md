# Metadatos de aplicaciones históricas

Al conectar un terminal autorizado, el cliente consulta automáticamente los informes de seguridad de su identidad física. Solo procesa paquetes con nombre o icono pendiente y un inventario completo de huellas SHA-256 de los APK originales. Los informes anteriores al campo android_user solo se enriquecen para el usuario 0.

El auxiliar temporal com.doctorwindoze.windozetrust.metadata usa PackageManager, QUERY_ALL_PACKAGES y una instrumentación sin actividad visible. Solicita recursos en español, con las alternativas de Android, rasteriza los iconos en 96 × 96 PNG y calcula las huellas SHA-256 de todos los archivos base y split instalados. No tiene permiso de Internet ni escribe archivos de usuario. Los APK existentes no se transfieren al PC. Se limita el tamaño de recursos y se recuperan lotes de cinco aplicaciones para no saturar ADB ni Binder.

La instalación nunca sobrescribe un paquete preexistente. Se conserva un registro local de propiedad antes de instalar; solo se desinstala el auxiliar cuando coincide su huella SHA-256 con la del auxiliar propio y la identidad física del terminal. Si se desconecta, se intenta retirarlo en la siguiente conexión. En caso de rechazo por Android se conservan los metadatos pendientes.

La base de datos fusiona únicamente datos ausentes si coincide el conjunto completo de hashes. No altera puntuaciones, evidencias originales, fecha, identificador o firmware. Se guarda la procedencia y fecha de recuperación en metadata.recovery. Si Android no tiene un icono o nombre disponible tras una comprobación válida, se registra dicho intento y no se repite indefinidamente. Los cambios incrementan sync_revision mediante el disparador habitual. Los paquetes desinstalados, modificados, no legibles o con evidencia histórica incompleta conservan sus datos anteriores.

El cliente no vuelve a ejecutar los motores ni añade un botón de recuperación; vuelve a consultar el historial tras la actualización de la base de datos. 
