import { useId, useLayoutEffect, useRef, useState } from "react";
import { CircleHelp } from "lucide-react";
const explanations: Record<string,string> = {
 integrity:"Comprueba las propiedades declaradas de Verified Boot, el gestor de arranque, verity, SELinux, compilación y autorización ADB. Una configuración anómala puede reducir la protección; no verifica criptográficamente el firmware.",
 patch:"Compara la fecha del parche de seguridad declarada por Android con la fecha del PC. Un parche antiguo aumenta el riesgo de vulnerabilidades conocidas, pero una fecha reciente no demuestra que todos los parches estén instalados.",
 inventory:"Enumera paquetes del usuario activo, rutas de APK, instalador declarado y, cuando se puede, huellas SHA-256. La ubicación en una partición del sistema es un indicio de preinstalación, no prueba de autoría.",
 permissions:"Examina permisos sensibles concedidos, privilegios y accesos especiales. Tener un permiso no demuestra que se utilice ni que se envíen datos.",
 network:"Módulo dinámico desactivado. No hay captura ni contribución al índice.",
 network_security:"Pruebas dinámicas desactivadas, excluidas del índice y de su cobertura.",
 security_code:"Quark: capacidades de ejecución, carga de código y control; relevancia por regla revisada, no prueba de ejecución.",
 code:"Patrones Quark de reglas revisadas por identificador y huella, contextualizados con permisos, roles y privilegios. No demuestran espionaje ni ejecución.",
 tracking:"Firmas Exodus y sus categorías declaradas. La presencia de una biblioteca no demuestra que transmita datos.",
 user_control:"Permisos fijados por sistema o política. La ruta de fábrica es informativa, no puntúa. No modifica permisos ni desinstala aplicaciones.",
 boot:"Estado de Verified Boot declarado por Android: green indica arranque verificado con la raíz de confianza original; otros estados requieren revisión. No es una atestación independiente.",
 lock:"Comprueba si Android declara bloqueado el gestor de arranque. Un gestor desbloqueado permite modificar el sistema con mayor facilidad.",
 verity:"Consulta el modo declarado de verificación de particiones. La aplicación no verifica directamente los bloques de almacenamiento.",
 debug:"Comprueba si la compilación permite depuración del sistema (ro.debuggable). No equivale al ajuste de depuración USB.",
 secure:"Comprueba ro.adb.secure, que indica si ADB requiere autenticación. No mide la exposición de ADB por red.",
 build_type:"Distingue compilaciones de producción user de userdebug y eng, que pueden ofrecer privilegios de diagnóstico adicionales.",
 tags:"Examina las etiquetas de firma declaradas por la compilación. test-keys o dev-keys requieren revisión; release-keys no verifica las claves reales.",
 selinux:"Comprueba si SELinux declara aplicar sus políticas (Enforcing) o solo registra infracciones (Permissive).",
 patch_age:"Calcula los días desde el parche declarado. El riesgo crece a partir de 90 días; no comprueba correcciones individuales.",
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
 user:"Comprueba que se puede identificar el usuario Android activo para atribuir correctamente el inventario.",
 root:"Comprueba el UID de ADB, binarios su visibles y gestores conocidos sin ejecutar su. No detecta todos los mecanismos de root oculto.",
 root_indicators:"Busca indicios de privilegios elevados y componentes de gestión de root; no obtiene privilegios ni comprueba rutas inaccesibles.",
 configuration:"Consulta el cifrado declarado, las autorizaciones AppOps de instalación y la credencial de pantalla. Android puede restringir las respuestas.",
 encryption:"Comprueba el estado y tipo de cifrado declarado de los datos. No verifica el almacenamiento físico.",
 unknown_sources:"Identifica aplicaciones con autorización explícita de AppOps para instalar APK. No cubre todos los instaladores privilegiados.",
 screen_lock:"Identifica el tipo de credencial del usuario activo sin solicitar ni examinar su PIN, patrón o contraseña.",
 uninstall_control:"Estima si se puede retirar o inhabilitar una aplicación desde Ajustes mediante información del gestor de paquetes, usuario y administración. No modifica el dispositivo; si no hay certeza suficiente, conserva el riesgo sin descuento.",
 cve:"Contrasta la versión y el parche declarado con avisos públicos, agrupa CVE únicos y distingue variantes. Estima el riesgo por la máxima gravedad candidata de rama base, ponderada por el tiempo desde la publicación de la corrección. No confirma aplicabilidad.",
};
export function TestHelp({id, fallback, label}: {id:string;fallback?:string;label:string}) {
 const tooltipId=useId();
 const [open,setOpen]=useState(false);
 const anchor=useRef<HTMLButtonElement>(null);
 const tooltip=useRef<HTMLSpanElement>(null);
 const description=explanations[id]??fallback??"Consulta la evidencia de esta comprobación y sus limitaciones.";
 useLayoutEffect(()=>{
   const button=anchor.current,tip=tooltip.current;
   if(!open||!button||!tip)return;
   // A native popover is rendered in the top layer, outside scroll containers
   // (including the scrollable results dialog). Fixed coordinates never add layout space.
   tip.style.visibility="hidden";
   const topLayer=typeof tip.showPopover==="function";
   if(topLayer)tip.showPopover();
   const dialog=button.closest("dialog[open]");
   const position=()=>{
     const margin=8,gap=6,rect=button.getBoundingClientRect();
     const bounds=dialog?.getBoundingClientRect();
     const leftLimit=Math.max(margin,(bounds?.left??0)+margin);
     const rightLimit=Math.min(window.innerWidth-margin,(bounds?.right??window.innerWidth)-margin);
     const topLimit=Math.max(margin,(bounds?.top??0)+margin);
     const bottomLimit=Math.min(window.innerHeight-margin,(bounds?.bottom??window.innerHeight)-margin);
     const scrollBody=button.closest(".settings-dialog-body")?.getBoundingClientRect();
     if(rect.bottom<=topLimit||rect.top>=bottomLimit||
       (scrollBody&&(rect.bottom<=scrollBody.top||rect.top>=scrollBody.bottom))||
       rightLimit<=leftLimit||bottomLimit<=topLimit){tip.style.visibility="hidden";return;}
     tip.style.width=Math.min(300,rightLimit-leftLimit)+"px";
     tip.style.maxHeight="none";
     const measured=tip.getBoundingClientRect();
     const below=Math.max(0,bottomLimit-rect.bottom-gap);
     const above=Math.max(0,rect.top-gap-topLimit);
     const useAbove=measured.height>below&&(measured.height<=above||above>below);
     const space=useAbove?above:below;
     // If the window is unusually small, keep scrolling inside the help itself.
     tip.style.maxHeight=Math.max(0,space)+"px";
     const height=tip.getBoundingClientRect().height;
     const x=Math.min(Math.max(rect.right-measured.width,leftLimit),rightLimit-measured.width);
     const y=useAbove?rect.top-gap-height:rect.bottom+gap;
     tip.style.left=x+"px";
     tip.style.top=Math.max(topLimit,Math.min(y,bottomLimit-height))+"px";
     tip.style.visibility=space>0?"visible":"hidden";
   };
   position();
   window.addEventListener("resize",position);
   window.addEventListener("scroll",position,true);
   const observer=new ResizeObserver(position);
   observer.observe(button);
   if(dialog)observer.observe(dialog);
   return ()=>{
     observer.disconnect();
     window.removeEventListener("resize",position);
     window.removeEventListener("scroll",position,true);
     if(topLayer&&tip.matches(":popover-open"))tip.hidePopover();
   };
 },[open,description]);
 return <span className="test-help" onMouseEnter={()=>setOpen(true)} onMouseLeave={()=>setOpen(false)}><button ref={anchor} type="button" className="help-button" aria-label={"Ayuda: "+label} aria-describedby={tooltipId} aria-expanded={open} onFocus={()=>setOpen(true)} onClick={e=>{e.preventDefault();e.stopPropagation();setOpen(true)}} onKeyDown={e=>{if(e.key==="Escape"){e.preventDefault();e.stopPropagation();setOpen(false)}}} onBlur={()=>setOpen(false)}><CircleHelp size={15}/></button><span ref={tooltip} id={tooltipId} role="tooltip" popover="manual" className={"help-tooltip"+(open?" is-open":"")}>{description}</span></span>;
}
