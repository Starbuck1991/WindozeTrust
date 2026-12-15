import { useId, useState } from "react";
import { CircleHelp } from "lucide-react";
const explanations: Record<string,string> = {
 integrity:"Comprueba las propiedades declaradas de Verified Boot, el gestor de arranque, verity, SELinux, compilación y autorización ADB. Una configuración anómala puede reducir la protección; no verifica criptográficamente el firmware.",
 patch:"Compara la fecha del parche de seguridad declarada por Android con la fecha del PC. Un parche antiguo aumenta el riesgo de vulnerabilidades conocidas, pero una fecha reciente no demuestra que todos los parches estén instalados.",
 external_malware:"Analiza APK marcados por Android como aplicaciones de terceros mediante ClamAV y Quark. ClamAV busca firmas; Quark aporta patrones de comportamiento informativos. Ambos deben completarse. Esta clasificación no demuestra cuándo se instaló la aplicación.",
 inventory:"Enumera paquetes del usuario activo, rutas de APK, instalador declarado y, cuando se puede, huellas SHA-256. La ubicación en una partición del sistema es un indicio de preinstalación, no prueba de autoría.",
 permissions:"Examina permisos sensibles concedidos, privilegios y accesos especiales. Tener un permiso no demuestra que se utilice ni que se envíen datos.",
 malware:"Busca firmas conocidas, patrones de comportamiento, ofuscación y rastreadores en APK con ClamAV, Quark, APKiD y Exodus. Las alertas necesitan contexto; no detectar coincidencias no garantiza ausencia de spyware.",
 network:"Automatiza una captura local autorizada de 60 segundos con PCAPdroid. Relaciona UID, destinos IP y nombres DNS/SNI visibles con coincidencias informativas de firmas Exodus; un dominio coincidente puede corresponder a un servicio legítimo. No descifra TLS, no cubre toda la actividad ni sustituye una VPN activa.",
 boot:"Estado de Verified Boot declarado por Android: green indica arranque verificado con la raíz de confianza original; otros estados requieren revisión. No es una atestación independiente.",
 lock:"Comprueba si Android declara bloqueado el gestor de arranque. Un gestor desbloqueado permite modificar el sistema con mayor facilidad.",
 verity:"Consulta el modo declarado de verificación de particiones. La aplicación no verifica directamente los bloques de almacenamiento.",
 debug:"Comprueba si la compilación permite depuración del sistema (ro.debuggable). No equivale al ajuste de depuración USB.",
 secure:"Comprueba ro.adb.secure, que indica si ADB requiere autenticación. No mide la exposición de ADB por red.",
 build_type:"Distingue compilaciones de producción user de userdebug y eng, que pueden ofrecer privilegios de diagnóstico adicionales.",
 tags:"Examina las etiquetas de firma declaradas por la compilación. test-keys o dev-keys requieren revisión; release-keys no verifica las claves reales.",
 selinux:"Comprueba si SELinux declara aplicar sus políticas (Enforcing) o solo registra infracciones (Permissive).",
 patch_age:"Calcula los días desde el parche declarado. El umbral provisional es 90 días; no comprueba correcciones individuales.",
 enabled_accessibility_services:"Enumera servicios de accesibilidad activados. Pueden observar o controlar la interfaz según sus permisos; su presencia no implica abuso.",
 enabled_notification_listeners:"Enumera lectores de notificaciones configurados, que pueden acceder a contenido sensible de notificaciones.",
 enabled_input_methods:"Enumera teclados habilitados. Los métodos de entrada pueden recibir información escrita por el usuario.",
 default_input_method:"Identifica el teclado predeterminado del usuario activo. No examina qué datos transmite.",
 always_on_vpn_app:"Identifica la VPN permanente configurada. Una VPN puede observar parte del tráfico, pero también protegerlo.",
 owners:"Identifica propietarios de dispositivo o perfil declarados. No cubre todos los administradores activos.",
 grants:"Enumera permisos sensibles concedidos que se pueden leer en dumpsys package. No comprueba AppOps ni uso efectivo.",
 privileged:"Identifica paquetes con el indicador PRIVILEGED. Ser privilegiado no implica comportamiento malicioso.",
 system_packages:"Enumera aplicaciones que Android clasifica como del sistema. No acredita que las haya escrito el fabricante.",
 third_party_packages:"Enumera aplicaciones clasificadas como de terceros. Pueden incluir software preinstalado.",
 local_engines:"Resume las coincidencias de los analizadores en APK del sistema y su cobertura. No confirma la procedencia ni el compromiso.",
 third_party_local:"Requiere cobertura de ClamAV y Quark en todos los APK de terceros. Solo las firmas ClamAV penalizan; los patrones Quark no prueban malware.",
 network_import:"Agrupa flujos observados por UID y destino. Las consultas DNS y el SNI visible son indicios, no pruebas de exfiltración.",
 user:"Comprueba que se puede identificar el usuario Android activo para atribuir correctamente el inventario.",
 root:"Comprueba el UID de ADB, binarios su visibles y gestores conocidos sin ejecutar su. No detecta todos los mecanismos de root oculto.",
 root_indicators:"Busca indicios de privilegios elevados y componentes de gestión de root; no obtiene privilegios ni comprueba rutas inaccesibles.",
 configuration:"Consulta el cifrado declarado, las autorizaciones AppOps de instalación y la credencial de pantalla. Android puede restringir las respuestas.",
 encryption:"Comprueba el estado y tipo de cifrado declarado de los datos. No verifica el almacenamiento físico.",
 unknown_sources:"Identifica aplicaciones con autorización explícita de AppOps para instalar APK. No cubre todos los instaladores privilegiados.",
 screen_lock:"Identifica el tipo de credencial del usuario activo sin solicitar ni examinar su PIN, patrón o contraseña.",
 cve:"Contrasta la versión y el parche declarado con avisos públicos, agrupa CVE únicos y distingue variantes. Penaliza provisionalmente la máxima gravedad candidata de rama base; no confirma aplicabilidad.",
};
export function TestHelp({id, fallback, label}: {id:string;fallback?:string;label:string}) {
 const tooltipId=useId();
 const [open,setOpen]=useState(false);
 const description=explanations[id]??fallback??"Consulta la evidencia de esta comprobación y sus limitaciones.";
 return <span className="test-help" onMouseLeave={()=>setOpen(false)}><button type="button" className="help-button" aria-label={"Ayuda: "+label} aria-describedby={tooltipId} aria-expanded={open} onClick={e=>{e.preventDefault();e.stopPropagation();setOpen(v=>!v)}} onKeyDown={e=>{if(e.key==="Escape"){e.stopPropagation();setOpen(false)}}} onBlur={()=>setOpen(false)}><CircleHelp size={15}/></button><span id={tooltipId} role="tooltip" className={"help-tooltip"+(open?" is-open":"")}>{description}</span></span>;
}
