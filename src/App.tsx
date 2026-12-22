import { useEffect, useRef, useState, type RefObject } from "react";
import { reconcileDeviceSelection, sameDeviceList, type Device } from "./deviceDiscovery";
import { PhoneAuthorization, type PhoneAction } from "./PhoneAuthorization";
import { AuditBlocked, type Blocker } from "./AuditBlocked";
import { BatteryWizard } from "./BatteryWizard";
import { SyncPanel } from "./SyncPanel";
import { StorageBenchmarkResults, type StorageBenchmark } from "./StorageBenchmarkResults";
import { HardwareWizard, VerificationResults, enrichTechnicalProfile, formatHardwareDuration, hardwareCollectionTimings, type HardwareVerification } from "./HardwareWizard";
import { ThemeControls } from "./ThemeControls";
import { TestHelp } from "./TestHelp";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { ShieldCheck, Smartphone, RefreshCw, Terminal, ScanSearch, Database, Network, LockKeyhole, Calendar, FileJson, BatteryCharging, Settings } from "lucide-react";
type UpdateSource = {last_success:number;last_attempt:number;revision:string;error:string};
type UpdateStatus = {prepared:boolean;expected_profile:string;due:boolean;state:{profile:string;last_attempt:number;sources:Record<string,UpdateSource>};error:string|null};
const updateNames = [{id:"engines",name:"Motores (versiones validadas)"},{id:"quark",name:"Reglas Quark-Engine"},{id:"exodus",name:"Firmas Exodus"},{id:"cve",name:"Vulnerabilidades OSV / CISA KEV"},{id:"nvd",name:"Enriquecimiento CVSS (NVD)"},{id:"hardware",name:"Catálogo de componentes de hardware"}] as const;
function dateOf(t?:number){return t?new Date(t*1000).toLocaleString():"Sin actualizar";}
type Observation = { id: string; label: string; value: string | null; error: string | null };
type Verdict = "inconclusive" | "passed" | "compromised";
type Check = { domain: "security" | "privacy"; id: string; module: string; title: string; status: "pass" | "warning" | "info" | "unknown" | "simulated" | "disabled"; detail: string; evidence: string[]; risk?:number; observed_fraction?:number };
type DomainAssessment = { score: number | null; verdict: Verdict; coverage:number|null;risk_level:"insufficient"|"low"|"moderate"|"elevated"|"high"|"very_high";confidence:"low"|"medium"|"high";control_coverage?:number;priority_findings:string[];main_findings:string[];detail:string;categories:{id:string;weight:number;risk_points:number;covered:number;assessed_weight:number}[] };
type EngineResult = {elapsed_ms?:number|null;engine:string;status:"unknown"|"info"|"clear"|"finding"|"partial";detail:string;evidence:string[]};
type ApkResult = {remote_path:string;sha256:string|null;bytes:number|null;error:string|null;engines:EngineResult[]};
type AppMetadata = {name?:string|null;locale?:string|null;icon_png_base64?:string|null;source?:string|null;display_observed_at?:string};
type CurrentAppMetadata={name:string|null;icon_png_base64:string|null;observed_at:string};
type PackageResult = {package:string;metadata?:AppMetadata|null;scope:string;installer:string|null;origin_hint:string;apks:ApkResult[];error:string|null};
type Destination = {uid:number|null;host_evidence:string[];package:string;scope:string;ip:string;port:number;protocol:string;host:string|null;trackers:string[];connections:number;sent:number;received:number;malicious_flag:boolean};
type Analysis = {engine_times_ms:Record<string,number>;cancelled:boolean;cache_hits:number;transfers_reused:number;packages:PackageResult[];engines:EngineResult[];network:{status:string;detail:string;destinations:Destination[]};unprocessed:number;elapsed_seconds:number};
type AppExposure = {package:string;scope:string;granted:string[];privileged:boolean|null;app_id:number|null;fixed_runtime:string[];behavior:string[];trackers:string[];code_complete:boolean;trackers_complete:boolean;code_coverage?:number;trackers_coverage?:number;special_access:string[];permissions_observed?:boolean;control?:"uninstallable"|"disableable"|"integrated"|"unknown";control_reason?:string;launcher_visible?:boolean|null;enabled_state?:number|null};
type AppRecommendation = {package:string;app_name?:string|null;action:"uninstall"|"disable"|"review";reasons:string[];relevance:number;control_reason:string};
type TechnicalField = {id:string;label:string;source:string;value:string|null;status:"observed"|"derived"|"unsupported"|"unavailable";note?:string};
type TechnicalProfile = {schema:number;collected_at:string;elapsed_ms:number;inventory_elapsed_ms?:number;storage_benchmark_at?:string;storage_benchmark?:StorageBenchmark;observed_fields:number;requested_fields:number;cancelled:boolean;sections:{id:string;title:string;fields:TechnicalField[]}[]};
type Report = { android_user?:string|null;technical_profile?:TechnicalProfile;app_recommendations?:AppRecommendation[];application_exposure:AppExposure[];historical?:boolean;stored_at?:string;stored_firmware?:boolean;blocker:Blocker|null;partial_mode:boolean; analysis:Analysis; checks: Check[]; security: DomainAssessment; privacy: DomainAssessment; methodology: string; observations: Observation[]; system_packages: string[] | null; third_party_packages: string[] | null; inventory_errors: string[] };
type RecordSummary={id:number;kind:"profile"|"verification"|"security"|"battery";recorded_at:string;current_firmware:boolean;complete:boolean;battery_sample_count?:number|null};
type SavedDevice={key:string;manufacturer:string;model:string;last_seen:string;records:RecordSummary[]};
type DeviceHistory={current_app_metadata?:Record<string,CurrentAppMetadata>;system_app_uninstall_allowed?:boolean|null;device_key:string|null;token:string|null;profile:TechnicalProfile|null;verification:HardwareVerification|null;report:Report|null;report_at:string|null;report_current_firmware:boolean;records:RecordSummary[];warning:string|null};
const recordNames={profile:"Hardware · Ficha técnica y almacenamiento",verification:"Hardware · Cámara",security:"Seguridad y privacidad",battery:"Prueba de batería"};
function reusableProfile(p:TechnicalProfile|null|undefined):boolean{return !!p&&p.schema>=3&&!!p.storage_benchmark&&!p.cancelled&&p.observed_fields>0;}
const groups = [
  { id: "privacy", title: "Privacidad del dispositivo", description: "Exposición a datos, seguimiento y accesos de las aplicaciones del sistema y de terceros.", modules: [
    { icon: Database, id: "inventory", name: "Inventario de aplicaciones", description: "Paquetes del sistema y de terceros; procedencia declarada", ready: true },
    { icon: LockKeyhole, id: "permissions", name: "Permisos y privilegios", description: "Accesos sensibles concedidos y roles configurados", ready: true },
    { icon: ScanSearch, id: "code", name: "Comportamiento estático", description: "Quark: reglas revisadas, capacidades sensibles correlacionadas con permisos", ready: true },
    { icon: ScanSearch, id: "tracking", name: "Rastreadores", description: "Exodus: publicidad, telemetría y seguimiento", ready: true },
    { icon: LockKeyhole, id: "user_control", name: "Control del usuario", description: "Permisos sensibles de revocación restringida", ready: true },
    { icon: Network, id: "network", name: "Auditoría dinámica de red", description: "Desactivada; no puntúa", ready: false },
  ] },
  { id: "security", title: "Seguridad del dispositivo", description: "Protección frente a amenazas externas.", modules: [
    { icon: ShieldCheck, id: "integrity", name: "Integridad del sistema", description: "Arranque, SELinux y configuración de seguridad", ready: true },
    { icon: Calendar, id: "patch", name: "Parches de seguridad", description: "Antigüedad del parche declarado", ready: true },
    { icon: ScanSearch, id: "cve", name: "Vulnerabilidades conocidas", description: "Boletines Android (OSV) y CISA KEV; aplicabilidad estimada", ready: true },
    { icon: ShieldCheck, id: "root", name: "Indicios de root", description: "Privilegios, binarios visibles y gestores conocidos", ready: true },
    { icon: LockKeyhole, id: "configuration", name: "Configuración de seguridad", description: "Cifrado, fuentes desconocidas y bloqueo de pantalla", ready: true },
    { icon: ShieldCheck, id: "isolation", name: "Aislamiento y privilegios", description: "Identidades compartidas y privilegios de sistema", ready: true },
    { icon: LockKeyhole, id: "administration", name: "Depuración y administración", description: "Configuración declarada de depuración", ready: true },
    { icon: ScanSearch, id: "security_code", name: "Capacidades de código", description: "Quark: capacidades de seguridad contextualizadas", ready: true },
    { icon: Network, id: "network_security", name: "Protección dinámica", description: "Desactivada; no puntúa", ready: false },
  ] },
] as const;
const riskLabels={insufficient:"Datos insuficientes",low:"Bajo",moderate:"Moderado",elevated:"Elevado",high:"Alto",very_high:"Muy alto"} as const;
const confidenceLabels={low:"Limitada",medium:"Media",high:"Alta"} as const;
function RiskOverview({assessment,title}:{assessment?:DomainAssessment;title:string}){
  const level=assessment?.score==null?"insufficient":assessment.risk_level;
  return <section className="panel overview risk-overview" aria-label={title}>
    <div className="risk-content"><p className="eyebrow">{title}</p>
      <div className={"score risk-"+level}>{assessment?.score??"—"}<span>/100</span></div>
      {assessment&&<><strong className={"risk-label risk-"+level}>{riskLabels[level]}</strong>
        <p className="muted" title={assessment.detail}>Cobertura: {assessment.coverage??0}% · Confianza de la evaluación: {confidenceLabels[assessment.confidence]}</p>
        {assessment.control_coverage!=null&&<p className="muted">Aplicaciones relevantes con control clasificado: {assessment.control_coverage}%</p>}
        <p className="muted">Compromiso no acreditado por estas pruebas.</p>
        {assessment.confidence==="low"&&<p className="muted">Estimación limitada; un valor bajo no descarta riesgo.</p>}
        {!!assessment.priority_findings?.length&&<p className="risk-priority">Revisión prioritaria: {assessment.priority_findings.join("; ")}</p>}
        {!!assessment.main_findings?.length&&<p className="muted">Principales factores: {assessment.main_findings.join("; ")}</p>}
        <details><summary>Desglose del índice</summary>{assessment.categories.map(c=><p className="muted" key={c.id}>{categoryLabels[c.id]??c.id}: riesgo {c.assessed_weight>0?Math.round(c.risk_points/c.assessed_weight*100)+"/100":"—"} · cobertura {Math.round(c.covered/c.weight*100)}% · peso {c.weight}%</p>)}</details>
      </>}
    </div>
    <ScanSearch className={"risk-icon risk-"+level} size={40} aria-hidden="true"/>
  </section>;
}
const controlLabels={uninstallable:"Probablemente desinstalable",disableable:"Probablemente inhabilitable",integrated:"Integrada o protegida",unknown:"Sin determinar"} as const;
function AppIdentity({name,metadata}:{name:string;metadata?:AppMetadata|null}){
  const [failedIcon,setFailedIcon]=useState<string|null>(null);
  const icon=metadata?.icon_png_base64;
  const label=metadata?.name;
  return <span className="app-identity" title={metadata?.display_observed_at?"Metadatos de presentación consultados en Android el "+new Date(metadata.display_observed_at).toLocaleString()+"; no constituyen evidencia del APK histórico.":undefined}>{icon&&failedIcon!==icon&&/^[A-Za-z0-9+/=]+$/.test(icon)&&icon.length<=131072?<img className="app-icon" alt="" src={"data:image/png;base64,"+icon} onError={()=>setFailedIcon(icon)}/>:<span className="app-icon app-icon-fallback"><Smartphone size={20}/></span>}<span className="app-identity-text"><strong>{label||name}</strong>{label&&label!==name&&<small>{name}</small>}</span></span>;
}
function namedEvidence(rows:string[],metadata:Map<string,AppMetadata>){
  return rows.map(row=>row.replace(/\b[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\b/g,name=>{
    const label=metadata.get(name)?.name;return label&&label!==name?label+" ("+name+")":name;
  })).join("\n");
}
type LiveApps={key:string;packages:string[]|null;error:string|null};
type RemovalFeedback={message:string;success:boolean};
type RemovalAction="uninstall"|"disable"|"uninstall_user"|"disable_clean";
function AppRecommendations({items,metadata,canRemove,canUninstallSystem,deviceName,onRemove,feedback,status,cleanupResult}:{items:AppRecommendation[];metadata:Map<string,AppMetadata>;canRemove:boolean;canUninstallSystem:boolean;deviceName:string;onRemove:(a:AppRecommendation,action:RemovalAction)=>Promise<void>;feedback:Record<string,RemovalFeedback>;status:string|null;cleanupResult:RemovalFeedback|null}){
  const [confirm,setConfirm]=useState<{package:string;action:RemovalAction}|null>(null);
  const actionable=items.filter(a=>a.action!=="review");
  const review=items.filter(a=>a.action==="review");
  const renderItem=(a:AppRecommendation)=>{
    const info=metadata.get(a.package)??(a.app_name?{name:a.app_name}:undefined);
    const result=feedback[a.package];
    const confirmation=confirm?.package===a.package?confirm.action:null;
    const label=confirmation==="uninstall_user"?"Desinstalar para el usuario":confirmation==="uninstall"?"Desinstalar":"Inhabilitar";
    return <article className="app-recommendation" key={a.package}><div className="app-recommendation-row">
      <details className="check-result app-recommendation-details"><summary><AppIdentity name={a.package} metadata={info}/><span className={"check-status "+(result?.success?"pass":"warning")}>{result?.success?result.message:a.action==="uninstall"?"Desinstalación opcional":a.action==="disable"?"Aplicación de sistema opcional":"Revisar"}</span></summary><p>{a.control_reason}</p><p className="muted">Señales estáticas de riesgo: {a.relevance}/100, antes de ponderar el control.</p><pre>{a.reasons.join("\n")}</pre></details>
      {a.action!=="review"&&!result?.success&&<div className="app-removal-options">
        {a.action==="uninstall"?<button className="app-remove-button" disabled={!canRemove} onClick={()=>setConfirm({package:a.package,action:"uninstall"})}>Desinstalar</button>:<>
          {canUninstallSystem&&<button className="app-remove-button" disabled={!canRemove} title="Retirar de este usuario; el APK de fábrica permanece en el sistema" onClick={()=>setConfirm({package:a.package,action:"uninstall_user"})}>Desinstalar para usuario</button>}
          <button className="app-remove-button" disabled={!canRemove} onClick={()=>setConfirm({package:a.package,action:"disable"})}>Inhabilitar</button></>}
      </div>}
      </div>
      {confirmation&&canRemove&&(confirmation!=="uninstall_user"||canUninstallSystem)&&<div className="battery-warning" role="alert"><p><strong>¿{label} {info?.name||a.package} en {deviceName}?</strong></p><p>{confirmation==="uninstall_user"?"Se retirará la aplicación y sus datos del usuario Android activo. El APK de fábrica permanecerá en el sistema.":confirmation==="uninstall"?"Se eliminarán la aplicación y sus datos del usuario Android activo.":"Puedes conservar sus datos o borrarlos definitivamente (incluidos los datos locales de inicio de sesión, configuración y caché). En ambos casos podrás volver a habilitar la aplicación desde Ajustes, pero los datos borrados no se recuperarán con WindozeTrust."}</p><div className="app-confirm-actions"><button onClick={()=>{setConfirm(null);void onRemove(a,confirmation);}}>Confirmar {label.toLowerCase()}</button>{confirmation==="disable"&&<button onClick={()=>{setConfirm(null);void onRemove(a,"disable_clean");}}>Inhabilitar y borrar datos</button>}<button onClick={()=>setConfirm(null)}>Cancelar</button></div></div>}
      {result&&!result.success&&<p role="alert">{result.message}</p>}
    </article>;
  };
  return <section className="panel"><div className="section-title"><h2>Aplicaciones que conviene retirar</h2></div>
    <p className="muted">Recomendaciones basadas en capacidades sensibles o rastreo publicitario, no en una detección de malware.</p>
    {cleanupResult&&<p role={cleanupResult.success?"status":"alert"} className={cleanupResult.success?"muted":"battery-warning"}>{cleanupResult.message}</p>}
    {status?<p role="status">{status}</p>:actionable.length===0?<p>No quedan aplicaciones activas cuya retirada recomiende esta auditoría.</p>:actionable.map(renderItem)}
    {review.length>0&&<details><summary>Otras aplicaciones que conviene revisar ({review.length})</summary><p className="muted">Componentes protegidos, en uso o sin control suficientemente determinado. No se recomienda eliminarlos.</p>{review.map(renderItem)}</details>}
  </section>;
}
const technicalStatusLabels={observed:"Detectado",derived:"Deducido",unsupported:"No compatible",unavailable:"No disponible"} as const;
function TechnicalSheet({profile,onExport,exporting,message,standalone,onRefresh,onStorage,onCamera,verification,canVerify,canStorage,canCamera}:{profile:TechnicalProfile;onExport:()=>void;exporting:boolean;message:string;standalone:boolean;onRefresh:()=>void;onStorage:()=>void;onCamera:()=>void;verification:HardwareVerification|null;canVerify:boolean;canStorage:boolean;canCamera:boolean}){
  return <section className="panel technical-sheet" aria-label="Ficha técnica del dispositivo">
    <div className="section-title"><h2><Smartphone size={17}/> Ficha técnica del dispositivo</h2><button disabled={exporting} onClick={onExport} title="Exportar solo la ficha técnica como JSON"><FileJson size={15}/> JSON ficha</button></div>
    <p className="muted">{profile.observed_fields}/{profile.requested_fields} campos o grupos de datos disponibles · {new Date(profile.collected_at).toLocaleString()}{profile.cancelled?" · Consulta cancelada; datos parciales":""}{standalone?" · Consulta independiente":""}</p>
    <div className="observation"><span>Tiempo de recopilación</span><strong>{formatHardwareDuration(profile.inventory_elapsed_ms??profile.elapsed_ms)}</strong></div>{profile.storage_benchmark&&<><StorageBenchmarkResults value={profile.storage_benchmark}/>{profile.storage_benchmark_at&&<p className="muted">Medición de almacenamiento: {new Date(profile.storage_benchmark_at).toLocaleString()}</p>}</>}<p className="muted">Datos declarados por Android y sus controladores; no son mediciones certificadas de hardware. Los campos sin acceso se muestran como no disponibles. No afecta al índice de riesgo.</p>
    <p className="muted">{verification?.complete?"Comprobaciones de cámara guardadas":verification?"Comprobaciones de cámara iniciadas; pueden continuar":"Ficha recopilada; cámara pendiente"}</p><div className="guided-actions"><button disabled={!canVerify} onClick={onRefresh}><RefreshCw size={15}/> Repetir auditoría de hardware</button><button disabled={!canStorage} onClick={onStorage}><RefreshCw size={15}/> Repetir prueba de almacenamiento</button><button disabled={!canCamera} onClick={onCamera}><RefreshCw size={15}/> {verification?"Repetir prueba de cámara":"Prueba de cámara"}</button></div>
    {verification?<VerificationResults value={verification}/>:<div className="hardware-results"><h3>Cámara</h3><div className="observation"><span>Tiempo de recopilación</span><strong>Pendiente</strong></div></div>}
    {message&&<p role="status">{message}</p>}
    {profile.sections.map(section=><details className="check-result" key={section.id}><summary><strong>{section.title}</strong><span className="check-status">{section.fields.filter(f=>f.value!==null).length}/{section.fields.length}</span></summary>
      {section.fields.map(f=>f.value?.includes("\n")||((f.value?.length??0)>160)?<details className="check-result" key={f.id}><summary><span className="hardware-field-label">{f.label}</span><span className="check-status">{technicalStatusLabels[f.status]??"Disponible"}</span></summary><p className="muted">{f.source}{f.note?" · "+f.note:""}</p><pre>{f.value}</pre></details>:<div className="observation hardware-field" key={f.id}><span className="hardware-field-description"><span className="hardware-field-label">{f.label}:</span> <small className="hardware-field-source">{f.source}{f.note?" · "+f.note:""}</small></span><strong>{f.value??technicalStatusLabels[f.status]}{f.value!==null&&f.status==="derived"&&<small> · Deducido</small>}</strong></div>)}
    </details>)}
  </section>;
}
const categoryLabels:Record<string,string>={integrity:"Integridad y root",vulnerabilities:"Vulnerabilidades y parches",isolation:"Aislamiento y privilegios",code:"Quark",installation:"Instalación",data_protection:"Protección de datos",administration:"Depuración",permissions:"Permisos",special_access:"Accesos especiales",tracking:"Rastreadores",user_control:"Control del usuario"};
const checkLabels = {pass:"Correcto",warning:"Revisar",info:"Información",unknown:"No concluyente",simulated:"Simulado (histórico)",disabled:"Desactivado"};
function moduleStatus(id:string,ready:boolean,report:Report|null,busy:boolean){
  if(!ready)return "Desactivado";
  if(busy)return "En proceso";
  const checks=report?.checks.filter(c=>c.module===id)??[];
  if(!checks.length)return "Disponible";
  if(checks.every(c=>c.status==="disabled"))return "Desactivado";
  if(checks.some(c=>c.status==="simulated"))return "Simulado (histórico)";
  if(checks.some(c=>c.status==="warning"))return checks.some(c=>c.status==="unknown"||(c.observed_fraction!=null&&c.observed_fraction<0.999))?"Revisar · parcial":"Revisar";
  if(checks.some(c=>c.status==="unknown"))return "Incompleto";
  if(id==="inventory"||id==="permissions")return "Inventariado";
  return "Correcto";
}
type ResultSelection={id:string;title:string;domain:"privacy"|"security"};
const knownModuleIds=new Set<string>(groups.flatMap<string>(g=>g.modules.map(m=>m.id)));
function checksForResult(report:Report,selection:ResultSelection){
  return report.checks.filter(c=>c.domain===selection.domain&&(selection.id==="other"?!knownModuleIds.has(c.module):c.module===selection.id));
}
function AuditResultDialog({selection,report,metadata,dialogRef,onClose}:{selection:ResultSelection|null;report:Report|null;metadata:Map<string,AppMetadata>;dialogRef:RefObject<HTMLDialogElement|null>;onClose:()=>void}){
  const checks=selection&&report?checksForResult(report,selection):[];
  return <dialog ref={dialogRef} className="settings-dialog audit-result-dialog" aria-labelledby="audit-result-title" onClose={onClose}>
    <div className="settings-dialog-heading"><h2 id="audit-result-title">{selection?.title??"Resultados"}</h2><button type="button" onClick={()=>dialogRef.current?.close()}>Cerrar</button></div>
    {selection&&report&&<div className="settings-dialog-body audit-result-body" key={selection.domain+":"+selection.id}>
      {checks.length===0&&<p className="muted">No hay comprobaciones registradas para esta categoría.</p>}
      <div className="audit-result-checks">{checks.map(c=><details className="check-result" key={c.id}><summary><strong>{c.title}</strong> <TestHelp id={c.id} label={c.title} fallback={c.detail}/><span className={"check-status "+c.status}>{checkLabels[c.status]}</span></summary><p>{c.detail}</p>{c.observed_fraction!=null&&c.status!=="disabled"&&<p className="muted">Cobertura: {Math.round(c.observed_fraction*100)}%{c.risk!=null&&c.status!=="unknown"?` · Relevancia: ${Math.round(c.risk*100)}/100`:""}</p>}{c.evidence.length>0&&<pre>{namedEvidence(c.evidence,metadata)}</pre>}</details>)}</div>
      {selection.id==="integrity"&&<details><summary>Propiedades del dispositivo</summary>{report.observations.map(o=><div className="observation" key={o.id}><span>{o.label}</span><strong>{o.value??"No disponible"}</strong>{o.error&&<small>{o.error}</small>}</div>)}</details>}
      {selection.id==="inventory"&&<div className="audit-result-inventory">
        {report.inventory_errors.map((e,i)=><p className="muted" key={i}>{e}</p>)}
        {([["Paquetes del sistema",report.system_packages],["Paquetes de terceros",report.third_party_packages]] as const).map(([label,packages])=><section key={label}>
          <h3>{label} · {packages?.length??"No disponible"}</h3>
          {packages&&<div className="app-inventory">{packages.map(name=><AppIdentity key={name} name={name} metadata={metadata.get(name)}/>)}</div>}
        </section>)}
      </div>}
      {selection.id==="network"&&<div className="audit-result-network"><p className="muted">{report.analysis.network.detail}</p>{report.analysis.network.destinations.map((d,i)=><div className="observation" key={i}><span>{d.package||`Aplicación desconocida${d.uid!=null?" (UID "+d.uid+")":""}`} · {d.ip}:{d.port} · {d.protocol}{d.host_evidence?.length?` · ${d.host_evidence.join(", ")}`:d.host?` · ${d.host}`:""}{d.trackers.length?` · Exodus: ${d.trackers.join(", ")}`:""}</span><strong>{d.connections} conexiones · ↑{d.sent} B ↓{d.received} B{d.malicious_flag?" · Alerta":""}</strong></div>)}</div>}
    </div>}
  </dialog>;
}
export default function App() {
  const settingsDialog=useRef<HTMLDialogElement>(null);
  const resultDialog=useRef<HTMLDialogElement>(null);
  const [resultSelection,setResultSelection]=useState<ResultSelection|null>(null);
  const [shutdown,setShutdown]=useState("");
  useEffect(()=>{let disposed=false;let stop:(()=>void)|undefined;listen<string>("shutdown-progress",e=>{if(!disposed)setShutdown(e.payload)}).then(f=>{if(disposed)f();else stop=f;}).catch(()=>{});return()=>{disposed=true;stop?.();};},[]);
  const [adbPath,setAdbPath]=useState(()=>{try{return localStorage.getItem("windozetrust.adbPath")??"";}catch{return "";}});
  const [phoneAction,setPhoneAction]=useState<PhoneAction|null>(null);
  const [detecting,setDetecting]=useState(false);
  const discoveryRunning=useRef(false);
  const discoveryQueued=useRef(false);
  const discoveryMounted=useRef(false);
  const [discoveryError,setDiscoveryError]=useState("");

  const [auditSeconds,setAuditSeconds]=useState(0);
  const [filter,setFilter]=useState("");
  const [progress,setProgress]=useState("");
  useEffect(()=>{let disposed=false;let stop:(()=>void)|undefined;listen<string>("audit-progress",e=>{if(!disposed)setProgress(e.payload)}).then(f=>{if(disposed)f();else stop=f;}).catch(()=>{});return()=>{disposed=true;stop?.();}},[]);
  useEffect(()=>{let disposed=false;let stop:(()=>void)|undefined;listen<PhoneAction|null>("phone-authorization",e=>{if(!disposed)setPhoneAction(e.payload)}).then(f=>{if(disposed)f();else stop=f;}).catch(()=>{});return()=>{disposed=true;stop?.();};},[]);
  const [devices,setDevices]=useState<Device[]>([]);
  const [selected,setSelected]=useState("");
  const [blocker,setBlocker]=useState<Blocker|null>(null);
  useEffect(()=>{void invoke("select_audit_device",{adbPath:adbPath.trim(),serial:selected}).catch(()=>{});},[selected,adbPath]);
  const [busy,setBusy]=useState(false);
  const discoveryContext=useRef({adbPath,busy,shutdown});
  discoveryContext.current={adbPath,busy,shutdown};
  const [batteryOpen,setBatteryOpen]=useState(false);
  const [auditing,setAuditing]=useState(false);
  const [cancelling,setCancelling]=useState(false);
  useEffect(()=>{if(!busy)return;const start=Date.now();setAuditSeconds(0);const timer=window.setInterval(()=>setAuditSeconds(Math.floor((Date.now()-start)/1000)),1000);return()=>window.clearInterval(timer);},[busy]);
  const [report,setReport]=useState<Report|null>(null);
  const [removalFeedback,setRemovalFeedback]=useState<Record<string,RemovalFeedback>>({});
  useEffect(()=>setRemovalFeedback({}),[report]);
  const [standaloneProfile,setStandaloneProfile]=useState<TechnicalProfile|null>(null);
  const [profileExportMessage,setProfileExportMessage]=useState("");
  const baseProfile=standaloneProfile??(report?.stored_at?undefined:report?.technical_profile);
  const [hardwareOpen,setHardwareOpen]=useState(false);
  const [hardwarePhase,setHardwarePhase]=useState<"inventory"|"verification">("inventory");
  const [hardwareOperation,setHardwareOperation]=useState<"full"|"storage"|"camera">("full");
  const [verification,setVerification]=useState<HardwareVerification|null>(null);
  const profile=baseProfile?enrichTechnicalProfile(baseProfile,verification):undefined;
  const [history,setHistory]=useState<DeviceHistory|null>(null);
  const appMetadata=new Map<string,AppMetadata>((report?.analysis.packages??[]).filter(p=>p.metadata!=null).map(p=>[p.package,p.metadata!]));
  if(report&&history?.report&&(report.android_user??"0")===(history.report.android_user??"0")){
    for(const [name,current] of Object.entries(history.current_app_metadata??{})){
      if(!current.name&&!current.icon_png_base64)continue;
      const previous=appMetadata.get(name);
      appMetadata.set(name,{...previous,name:current.name??previous?.name,icon_png_base64:current.icon_png_base64??previous?.icon_png_base64,display_observed_at:current.observed_at});
    }
  }
  const [savedDevices,setSavedDevices]=useState<SavedDevice[]>([]);
  const [savedKey,setSavedKey]=useState("");
  const [savedRecordId,setSavedRecordId]=useState("");
  const selectedSaved=savedDevices.find(d=>d.key===savedKey);
  const selectedRecord=selectedSaved?.records.length===1?selectedSaved.records[0]:selectedSaved?.records.find(r=>String(r.id)===savedRecordId);
  useEffect(()=>{setSavedRecordId("");},[savedKey]);
  const [historyLoading,setHistoryLoading]=useState(false);
  const [storageError,setStorageError]=useState("");
  const [historyMessage,setHistoryMessage]=useState("");
  const [confirmDelete,setConfirmDelete]=useState<string|null>(null);
  const selectedAuthorized=devices.some(d=>d.serial===selected&&d.state==="device");
  const historyArgs={adbPath:adbPath.trim(),serial:selected};
  async function fetchHistory(){return invoke<DeviceHistory>("load_device_history",historyArgs);}
  function applyHistory(h:DeviceHistory,showReport:boolean){
    setHistory(h);if(h.warning)setStorageError(h.warning);
    if(showReport){setStandaloneProfile(h.profile);setVerification(h.verification);setReport(h.report?{...h.report,stored_at:h.report_at??undefined,stored_firmware:h.report_current_firmware}:null);}
  }
  useEffect(()=>{
    let disposed=false;let stop:(()=>void)|undefined;
    listen<string>("storage-warning",e=>{if(!disposed)setStorageError(e.payload)}).then(f=>{if(disposed)f();else stop=f;}).catch(()=>{});
    return()=>{disposed=true;stop?.()};
  },[]);
  const historySelection=useRef("");
  useEffect(()=>{
    let disposed=false;
    const key=JSON.stringify([adbPath.trim(),selected]);
    const changed=historySelection.current!==key;
    historySelection.current=key;
    if(changed){setConfirmDelete(null);setHistory(null);setHistoryMessage("");setStorageError("");setVerification(null);setStandaloneProfile(null);setReport(null);}
    // A temporary loss of the same transport must not clear the report or
    // unmount a running hardware wizard.
    if(!selectedAuthorized||discoveryContext.current.busy){setHistoryLoading(false);return;}
    setHistoryLoading(true);
    invoke<DeviceHistory>("load_device_history",{adbPath:adbPath.trim(),serial:selected}).then(h=>{if(!disposed)applyHistory(h,changed||!history);}).catch(e=>{if(!disposed)setStorageError(String(e));}).finally(()=>{if(!disposed)setHistoryLoading(false);});
    return()=>{disposed=true};
  },[selected,adbPath,selectedAuthorized]);
  async function refreshSavedHistory(preferredKey?:string|null){
    try{
      const data=await invoke<SavedDevice[]>("list_saved_devices");
      setSavedDevices(data);setSavedKey(old=>data.some(d=>d.key===preferredKey)?preferredKey!:data.some(d=>d.key===old)?old:data[0]?.key??"");
    }catch(e){setHistoryMessage("No se pudo consultar la base de datos: "+String(e));}
  }
  useEffect(()=>{void refreshSavedHistory(history?.device_key);},[history?.device_key]);
  async function reloadHistory(){try{const h=await fetchHistory();applyHistory(h,false);return h;}catch(e){setStorageError(String(e));return null;}finally{void refreshSavedHistory();}}
  const verificationQueue=useRef<Promise<void>>(Promise.resolve());
  async function saveVerification(result:HardwareVerification,token:string|null|undefined){
    if(!token){setStorageError("Verificación conservada en memoria; no hay una identidad persistente disponible.");return;}
    const args={...historyArgs,token,verification:result};
    const write=verificationQueue.current.catch(()=>{}).then(()=>invoke<void>("save_hardware_verification",args));
    verificationQueue.current=write;
    try{await write;void refreshSavedHistory();}catch(e){setStorageError(String(e));throw e;}
  }
  async function finishHardware(result:HardwareVerification){
    setVerification(result);
    try{await saveVerification(result,history?.token);await reloadHistory();}
    catch{setProfileExportMessage("No se pudieron guardar las comprobaciones de cámara en la base de datos. Se conserva en memoria y puede exportarse.");}
    finally{setHardwareOpen(false);setBusy(false);}
  }
  async function deleteHistory(){
    const key=savedKey;
    if(!key||confirmDelete!==key||busy||historyLoading)return;
    setBusy(true);setHistoryMessage("");setStorageError("");
    try{
      await verificationQueue.current.catch(()=>{});
      const removed=await invoke<number>("delete_saved_history",{deviceKey:key});
      setHistory(h=>h&&h.device_key===key?{...h,profile:null,verification:null,report:null,report_at:null,report_current_firmware:false,records:[]}:h);
      if(history?.device_key===key){setReport(null);setStandaloneProfile(null);setVerification(null);setBlocker(null);setProfileExportMessage("");setPhoneAction(null);}
      await refreshSavedHistory();
      setHistoryMessage("Historial local eliminado ("+removed+" registros). La siguiente auditoría comenzará desde cero.");
      setConfirmDelete(null);
    }catch(e){setHistoryMessage("No se pudo borrar el historial: "+String(e));}
    finally{setBusy(false);}
  }
  function exportTerminal(device?:SavedDevice){
    return {manufacturer:device?.manufacturer??"",terminal:device?.model||devices.find(d=>d.serial===selected)?.model||"Terminal desconocido"};
  }
  async function exportHistoryRecord(record:RecordSummary){
    if(!savedKey||!selectedSaved)return;
    setExporting(true);setHistoryMessage("");
    try{const r=await invoke<{path:string|null;copied:boolean;errors:string[]}>("export_saved_record",{deviceKey:savedKey,recordId:record.id});setHistoryMessage([r.copied?"Registro copiado al portapapeles.":"",r.path?"Archivo: "+r.path:"",...r.errors].filter(Boolean).join(" "));}
    catch(e){setHistoryMessage(String(e));}finally{setExporting(false);}
  }
  const [update,setUpdate]=useState<UpdateStatus|null>(null);
  const [updating,setUpdating]=useState(false);
  const [updateProgress,setUpdateProgress]=useState<{stage:string;completed:number;total:number;detail:string;elapsed_seconds:number}|null>(null);
  const [autoUpdate,setAutoUpdate]=useState(()=>{try{return localStorage.getItem("windozetrust.autoUpdate")!=="false";}catch{return true;}});
  const [updateError,setUpdateError]=useState("");
  useEffect(()=>{let mounted=true;let stop:(()=>void)|undefined;setUpdating(true);(async()=>{try{
    stop=await listen<{stage:string;completed:number;total:number;detail:string;elapsed_seconds:number}>("update-progress",e=>{if(mounted)setUpdateProgress(e.payload)});
    if(!mounted){stop();return;}
    let state=await invoke<UpdateStatus>("update_status");if(!mounted)return;setUpdate(state);
    if(state.due&&autoUpdate){setUpdateProgress(null);state=await invoke<UpdateStatus>("update_analyzers",{force:false,prepare:false});if(mounted)setUpdate(state);}
  }catch(e){if(mounted)setUpdateError(String(e));}finally{if(mounted)setUpdating(false);}})();return()=>{mounted=false;stop?.();};},[]);
  async function updateNow(){setUpdating(true);setUpdateProgress(null);setUpdateError("");try{setUpdate(await invoke<UpdateStatus>("update_analyzers",{force:true,prepare:true}));}catch(e){setUpdateError(String(e));}finally{setUpdating(false);}}
  async function updateHardwareNow(){setUpdating(true);setUpdateProgress(null);setUpdateError("");try{setUpdate(await invoke<UpdateStatus>("update_hardware_catalog"));}catch(e){setUpdateError(String(e));}finally{setUpdating(false);}}
  function toggleAuto(value:boolean){setAutoUpdate(value);try{localStorage.setItem("windozetrust.autoUpdate",String(value));}catch{}}
  const [logs,setLogs]=useState<string[]>(["Conecta un dispositivo con depuración USB autorizada."]);
  const log=(msg:string)=>setLogs(old=>[...old, new Date().toLocaleTimeString()+"  "+msg]);
  const metadataAttempted=useRef("");
  const metadataRunning=useRef(false);
  useEffect(()=>{
    let disposed=false;let stop:(()=>void)|undefined;
    listen<string>("metadata-progress",e=>{if(!disposed&&metadataRunning.current)setProgress(e.payload);}).then(f=>{if(disposed)f();else stop=f;}).catch(()=>{});
    return()=>{disposed=true;stop?.();};
  },[]);
  useEffect(()=>{
    if(!selectedAuthorized){metadataAttempted.current="";return;}
    if(!history?.token||historyLoading||busy||updating||shutdown||metadataRunning.current)return;
    const token=history.token;
    const key=JSON.stringify([adbPath.trim(),selected,token,history.report_at]);
    if(metadataAttempted.current===key)return;
    metadataAttempted.current=key;metadataRunning.current=true;setBusy(true);
    const originalReport=report;
    void (async()=>{
      try{
        const r=await invoke<{reports:number;packages:number;current:number;warnings:string[]}>("recover_app_metadata",{adbPath:adbPath.trim(),serial:selected,token});
        if(r.reports>0||r.current>0){
          const h=await fetchHistory();
          if(h.token===token){
            applyHistory(h,false);
            if(r.reports>0&&h.report&&!originalReport?.historical){
              const loaded=h.report;
              setReport(old=>{
                if(!old||old!==originalReport)return old;
                const proof=(p:PackageResult)=>p.apks.length&&p.apks.every(a=>a.sha256&&!a.error)?p.apks.map(a=>a.sha256).sort().join(","):"";
                const names=new Map<string,string>();
                const packages=old.analysis.packages.map(p=>{
                  const digest=proof(p);
                  const fresh=loaded.analysis.packages.find(q=>q.package===p.package&&digest&&proof(q)===digest);
                  if(!fresh?.metadata)return p;
                  if(fresh.metadata.name)names.set(p.package,fresh.metadata.name);
                  return {...p,metadata:fresh.metadata};
                });
                return {...old,analysis:{...old.analysis,packages},
                  app_recommendations:old.app_recommendations?.map(p=>names.has(p.package)?{...p,app_name:names.get(p.package)}:p),
                  application_exposure:(old.application_exposure??[]).map(p=>names.has(p.package)?{...p,app_name:names.get(p.package)}:p)};
              });
            }
            void refreshSavedHistory(h.device_key);
          }
          log("Metadatos de Android: "+r.current+" aplicaciones; "+r.packages+" recuperaciones históricas verificadas en "+r.reports+" informes.");
        }
        for(const warning of r.warnings)log("Metadatos: "+warning);
      }catch(e){log("Metadatos pendientes: "+String(e));}
      finally{metadataRunning.current=false;setProgress("");setBusy(false);}
    })();
  },[selectedAuthorized,selected,adbPath,history?.token,history?.report_at,historyLoading,busy,updating,shutdown]);
  const [systemUninstallDenied,setSystemUninstallDenied]=useState<Record<string,boolean>>({});
  const canUninstallSystem=!!history?.token&&history.system_app_uninstall_allowed===true&&!systemUninstallDenied[history.token];
  const [liveApps,setLiveApps]=useState<LiveApps|null>(null);
  const [liveAppsRevision,setLiveAppsRevision]=useState(0);
  const [cleanupResult,setCleanupResult]=useState<(RemovalFeedback&{key:string})|null>(null);
  const liveAppsKey=JSON.stringify([adbPath.trim(),selected,history?.token,report?.android_user??null]);
  const hasRecommendations=!!report?.app_recommendations?.length;
  useEffect(()=>{
    let disposed=false;
    let timer:number|undefined;
    if(!selectedAuthorized||!history?.token||!hasRecommendations){
      setLiveApps(null);return;
    }
    if(busy||updating||historyLoading||shutdown)return;
    const args={adbPath:adbPath.trim(),serial:selected,token:history.token,expectedUser:report?.android_user??null};
    async function read(){
      try{
        const r=await invoke<{user:string;packages:string[]}>("read_enabled_apps",args);
        if(!disposed)setLiveApps({key:liveAppsKey,packages:r.packages,error:null});
      }catch(e){
        if(!disposed)setLiveApps({key:liveAppsKey,packages:null,error:String(e)});
      }finally{
        if(!disposed)timer=window.setTimeout(()=>void read(),15000);
      }
    }
    void read();
    return()=>{disposed=true;window.clearTimeout(timer);};
  },[selectedAuthorized,history?.token,liveAppsKey,hasRecommendations,busy,updating,historyLoading,shutdown,liveAppsRevision]);
  const liveEnabled=selectedAuthorized&&liveApps?.key===liveAppsKey&&liveApps.packages!==null?new Set(liveApps.packages):null;
  const visibleRecommendations=(report?.app_recommendations??[]).filter(a=>liveEnabled?.has(a.package));
  const liveStatus=!hasRecommendations?null:!selectedAuthorized?"Conecta el dispositivo para comprobar qué aplicaciones siguen activas.":!history?.token?"No se ha podido verificar la identidad del dispositivo.":liveEnabled?null:liveApps?.key===liveAppsKey&&liveApps.error?"No se pudo verificar el inventario actual: "+liveApps.error:"Comprobando las aplicaciones activas…";
  const canRemove=!!history?.token&&history.report_current_firmware&&!!liveEnabled&&selectedAuthorized&&!busy&&!updating&&!historyLoading&&!report?.historical&&!report?.blocker&&!report?.analysis.cancelled&&!!report;
  async function removeApp(a:AppRecommendation,action:RemovalAction){
    if(!canRemove||!liveEnabled?.has(a.package)||a.action==="review"||!history?.token||(action==="disable_clean"&&a.action!=="disable")||(action==="uninstall_user"&&!canUninstallSystem))return;
    const target={adbPath:adbPath.trim(),serial:selected,token:history.token,package:a.package,action};
    setBusy(true);
    try{
      if(action==="disable_clean")setCleanupResult(null);
      log((action==="disable_clean"?"Inhabilitando y borrando datos de ":action==="disable"?"Inhabilitando ":action==="uninstall_user"?"Retirando del usuario ":"Desinstalando ")+a.package);
      const result=await invoke<string>("remove_recommended_app",target);
      // Android has already verified the removal; hide the row immediately.
      setLiveApps(old=>old?.key===liveAppsKey&&old.packages!==null?{...old,packages:old.packages.filter(p=>p!==a.package)}:old);
      setRemovalFeedback(old=>{const next={...old};delete next[a.package];return next;});
      if(action==="disable_clean")setCleanupResult({key:liveAppsKey,message:a.package+": "+result,success:true});
      log(a.package+": "+result+". El informe histórico conserva las evidencias originales.");
    }catch(e){const message=String(e);
      if(action==="uninstall_user"&&message.includes("no permite retirar aplicaciones del sistema"))setSystemUninstallDenied(old=>({...old,[target.token]:true}));
      setLiveApps(old=>old?.key===liveAppsKey?null:old);
      if(action==="disable_clean")setCleanupResult({key:liveAppsKey,message:a.package+": "+message,success:false});
      else setRemovalFeedback(old=>({...old,[a.package]:{message,success:false}}));log(a.package+": "+message);}
    finally{setBusy(false);}
  }
  useEffect(()=>{
    let disposed=false;
    invoke<{repaired:number;errors:string[]}>("startup_repair_status").then(r=>{
      if(disposed)return;
      if(r.repaired>0)log("Evaluaciones históricas de Quark corregidas: "+r.repaired+".");
      for(const error of r.errors)log("Corrección histórica de Quark pendiente: "+error);
    }).catch(e=>{if(!disposed)log("No se pudo consultar la corrección histórica: "+String(e));});
    return()=>{disposed=true;};
  },[]);
  async function refresh(manual=false){
    const context=discoveryContext.current;
    if(context.shutdown||(!manual&&context.busy))return;
    if(discoveryRunning.current){if(manual){discoveryQueued.current=true;setDetecting(true);}return;}
    discoveryRunning.current=true;
    if(manual)setDetecting(true);
    const path=context.adbPath.trim();
    try{
      const items=await invoke<Device[]>("list_devices",{adbPath:path});
      if(!discoveryMounted.current||discoveryContext.current.adbPath.trim()!==path)return;
      setDevices(old=>sameDeviceList(old,items)?old:items);
      // A manual refresh is also allowed during a module, but never changes
      // its selected ADB transport underneath a running operation.
      if(!discoveryContext.current.busy)setSelected(old=>reconcileDeviceSelection(items,old));
      setDiscoveryError("");
      if(manual){setLiveAppsRevision(n=>n+1);log(items.length?"Dispositivos ADB detectados: "+items.length+".":"Ningún dispositivo ADB detectado.");}
    }catch(e){
      if(discoveryMounted.current&&discoveryContext.current.adbPath.trim()===path){
        setDiscoveryError(String(e));setDevices(old=>old.length?[]:old);
        if(manual)log(String(e));
      }
    }finally{
      discoveryRunning.current=false;
      if(discoveryMounted.current){
        setDetecting(false);
        if(discoveryQueued.current){discoveryQueued.current=false;void refresh(true);}
      }
    }
  }
  useEffect(()=>{
    discoveryMounted.current=true;
    const initial=window.setTimeout(()=>void refresh(),0);
    const timer=window.setInterval(()=>void refresh(),3000);
    return()=>{discoveryMounted.current=false;discoveryQueued.current=false;window.clearTimeout(initial);window.clearInterval(timer);};
  },[]);
  // Recheck immediately when leaving a module, or after editing the ADB path.
  useEffect(()=>{
    if(busy||shutdown)return;
    const timer=window.setTimeout(()=>void refresh(),250);
    return()=>window.clearTimeout(timer);
  },[busy,adbPath,shutdown]);
  async function scan(partialMode=false){
    setBusy(true);setAuditing(true);setCancelling(false);setBlocker(null);setReport(null);setProfileExportMessage("");setProgress("Inventario y configuración");log("Iniciando pruebas locales…");
    try {
      const result=await invoke<Report>("audit_device",{adbPath:adbPath.trim(),serial:selected,captureNetwork:false,partialMode});
      setReport(result);setBlocker(result.blocker);const h=await reloadHistory();setStandaloneProfile(result.technical_profile??null);setVerification(h?.verification&&h.verification.profile_collected_at===result.technical_profile?.collected_at?h.verification:verification&&verification.profile_collected_at===result.technical_profile?.collected_at?verification:null);log(result.blocker?`Auditoría interrumpida: ${result.blocker.title}. ${result.blocker.detail}`:result.analysis.cancelled?"Auditoría cancelada; informe parcial.":"Pruebas finalizadas.");
    } catch(e){const detail=String(e);log(detail);setBlocker({domain:"security",stage:"transport",title:"No se pudo completar la auditoría",detail});try{const previous=await invoke<Report|null>("previous_audit",{adbPath:adbPath.trim(),serial:selected});if(previous){setReport(previous);log("Se conserva el informe histórico del intento anterior de esta sesión.");}}catch{}} finally{setBusy(false);setAuditing(false);setCancelling(false);setPhoneAction(null);setProgress("");}
  }
  async function startHardware(force=false){
    // Open the independent hardware module before the first ADB operation.
    setHardwareOperation("full");setHardwareOpen(true);setHardwarePhase("inventory");setBusy(true);setAuditing(true);setCancelling(false);setProfileExportMessage("");setProgress("Consultando historial del terminal");
    try{
      const h=await reloadHistory();
      const available=h?.profile??(h?.token&&h.token===history?.token?profile:!h?.token&&!history?.token?profile:undefined);
      if(!force&&available&&reusableProfile(available)){
        setStandaloneProfile(available);setVerification(h?.verification&&h.verification.profile_collected_at===available.collected_at?h.verification:verification?.profile_collected_at===available.collected_at?verification:null);
        log("Almacenamiento disponible; no se repite. Abriendo Cámara.");setHardwarePhase("verification");return;
      }
      setProgress("Auditoría de hardware · Almacenamiento");
      const result=await invoke<TechnicalProfile>("read_technical_profile",historyArgs);
      setStandaloneProfile(result);setVerification(null);await reloadHistory();
      log(result.cancelled?"Ficha técnica parcial.":"Inventario y almacenamiento recopilados; cámara lista para verificar.");
      if(reusableProfile(result))setHardwarePhase("verification");
      else setProfileExportMessage(result.cancelled?"La recopilación de almacenamiento fue cancelada. Puedes repetirla o volver al inicio.":"No se obtuvieron suficientes datos para iniciar Cámara.");
    }catch(e){log(String(e));setProfileExportMessage(String(e));}
    finally{setAuditing(false);setCancelling(false);setProgress("");}
  }
  async function repeatStorage(){
    if(!baseProfile||!history?.token||history.profile?.collected_at!==baseProfile.collected_at||!reusableProfile(baseProfile)||busy)return;
    setHardwareOperation("storage");setHardwareOpen(true);setHardwarePhase("inventory");setBusy(true);setAuditing(true);setCancelling(false);setProfileExportMessage("");setProgress("Preparando prueba de almacenamiento");
    try{
      const updated=await invoke<TechnicalProfile>("repeat_storage_benchmark",{...historyArgs,token:history.token,profileAt:baseProfile.collected_at});
      setStandaloneProfile(updated);await reloadHistory();
      const message="Prueba de almacenamiento guardada; se conservan la ficha y las comprobaciones anteriores de cámara y pantalla.";
      setProfileExportMessage(message);log(message);
    }catch(e){setProfileExportMessage(String(e));log(String(e));}
    finally{setHardwareOpen(false);setBusy(false);setAuditing(false);setCancelling(false);setProgress("");}
  }
  function repeatCamera(){
    if(!reusableProfile(baseProfile)||busy)return;
    setHardwareOperation("camera");setHardwarePhase("verification");setHardwareOpen(true);setBusy(true);setProfileExportMessage("");
  }
  async function cancelAudit(){setCancelling(true);try{const ok=await invoke<boolean>("cancel_audit");if(ok)log("Cancelación solicitada; finalizando operaciones pendientes.");else setCancelling(false);}catch(e){log(String(e));setCancelling(false);}}
  const [exporting,setExporting]=useState(false);
  const [exportMessage,setExportMessage]=useState("");
  useEffect(()=>{setExportMessage("")},[report]);
  async function exportReport(){
    if(!report||exporting)return;
    setExporting(true);setExportMessage("");
    try {
      const result=await invoke<{path:string|null;copied:boolean;errors:string[]}>("export_report",{category:"Auditoria",...exportTerminal(savedDevices.find(d=>d.key===history?.device_key)),json:JSON.stringify({...report,technical_profile:report.technical_profile?{...enrichTechnicalProfile(report.technical_profile,verification),collection_timings:hardwareCollectionTimings(report.technical_profile.inventory_elapsed_ms??report.technical_profile.elapsed_ms,verification?.profile_collected_at===report.technical_profile.collected_at?verification:null,report.technical_profile.storage_benchmark?.elapsed_ms),...(verification?.profile_collected_at===report.technical_profile.collected_at?{hardware_verification:verification}:{})}:undefined},null,2)});
      const message=[result.copied?"Informe copiado al portapapeles.":"",result.path?"Archivo: "+result.path:"",...result.errors].filter(Boolean).join(" ");
      setExportMessage(message);log(message);
    } catch(e){setExportMessage(String(e));log(String(e));} finally{setExporting(false);}
  }
  async function exportTechnicalProfile(){
    if(!profile||exporting)return;
    setExporting(true);setProfileExportMessage("");
    try{const result=await invoke<{path:string|null;copied:boolean;errors:string[]}>("export_report",{category:"Auditoria",...exportTerminal(savedDevices.find(d=>d.key===history?.device_key)),json:JSON.stringify({technical_profile:{...profile,collection_timings:hardwareCollectionTimings(profile.inventory_elapsed_ms??profile.elapsed_ms,verification?.profile_collected_at===profile.collected_at?verification:null,profile.storage_benchmark?.elapsed_ms),...(verification?.profile_collected_at===profile.collected_at?{hardware_verification:verification}:{})}},null,2)});
      const message=[result.copied?"Ficha copiada al portapapeles.":"",result.path?"Archivo: "+result.path:"",...result.errors].filter(Boolean).join(" ");setProfileExportMessage(message);log(message);}
    catch(e){setProfileExportMessage(String(e));log(String(e));}finally{setExporting(false);}
  }
  useEffect(()=>{
    // Authorization and shutdown dialogs take precedence over settings.
    if(shutdown||phoneAction||blocker){const dialog=settingsDialog.current;if(dialog?.open)dialog.close();}
  },[shutdown,phoneAction,blocker]);
  useEffect(()=>{
    const dialog=resultDialog.current;
    if(!dialog)return;
    if(resultSelection&&report&&!shutdown&&!phoneAction&&!blocker&&!hardwareOpen&&!batteryOpen){if(!dialog.open)dialog.showModal();}
    else if(dialog.open)dialog.close();
  },[resultSelection,report,shutdown,phoneAction,blocker,hardwareOpen,batteryOpen]);
  const pkgProgress=progress.match(/^Paquetes (\d+)\/(\d+) ·/);
  return <div className="shell">
    <AuditResultDialog selection={resultSelection} report={report} metadata={appMetadata} dialogRef={resultDialog} onClose={()=>setResultSelection(null)}/>
    <AuditBlocked blocker={blocker} onClose={()=>setBlocker(null)} onRetry={()=>void scan()} onContinue={()=>void scan(true)}/>
    <PhoneAuthorization action={phoneAction} cancelling={cancelling} onCancel={()=>{if(phoneAction==="usb")setPhoneAction(null);else void cancelAudit();}}/>
    <header><div className="brand"><ShieldCheck size={30}/><h1>WindozeTrust</h1></div><button type="button" className="settings-trigger" aria-label="Configuración" aria-haspopup="dialog" title={updating?"Configuración · Actualizando":"Configuración"} disabled={!!shutdown} onClick={()=>{const dialog=settingsDialog.current;if(dialog&&!dialog.open)dialog.showModal();}}><Settings size={22} aria-hidden="true"/></button></header>
    <dialog ref={settingsDialog} className="settings-dialog" aria-labelledby="settings-title">
      <div className="settings-dialog-heading"><h2 id="settings-title"><Settings size={19} aria-hidden="true"/> Configuración</h2><button type="button" onClick={()=>settingsDialog.current?.close()}>Cerrar</button></div>
      <div className="settings-dialog-body">
        <section className="settings-theme" aria-label="Tema"><ThemeControls/></section>
        <section className="settings-adb"><label htmlFor="adb">Ruta de ADB (opcional)</label><input id="adb" placeholder="adb en PATH o ruta a adb.exe" value={adbPath} disabled={busy} onChange={e=>{setAdbPath(e.target.value);try{localStorage.setItem("windozetrust.adbPath",e.target.value);}catch{}setDiscoveryError("");setDevices([]);setSelected("");setReport(null);setStandaloneProfile(null);setProfileExportMessage("")}}/></section>
        <section className="sidebar-updates"><h2><RefreshCw size={16}/> Actualizaciones</h2><button disabled={busy||updating} onClick={updateNow}><RefreshCw size={15}/>{updating?"Actualizando…":update?.prepared?"Buscar actualizaciones":"Preparar analizadores"}</button><label className="auto-update"><input type="checkbox" checked={autoUpdate} disabled={busy||updating} onChange={e=>toggleAuto(e.target.checked)}/> Comprobar al iniciar (cada 24 h)</label>{!update?.prepared&&!updating&&<p className="muted">La preparación inicial descarga un entorno Python privado, los motores y las bases públicas. No requiere instalar Python ni Git.</p>}{updateNames.map(item=>{const x=update?.state.sources[item.id];const stale=item.id!=="engines"&&!!x?.last_success&&Date.now()/1000-x.last_success>7*86400;return <details className="check-result" key={item.id}><summary><strong>{item.name}</strong><span className={"check-status "+(x?.error||stale?"warning":x?.last_success?"pass":"unknown")}>{x?.error?"Error · revisar":stale?"Desactualizado":x?.last_success?"Actualizado":item.id==="hardware"?"Integrado":"Sin datos"}</span></summary><p>Última actualización: {dateOf(x?.last_success)}</p><p>Último intento: {dateOf(x?.last_attempt)}</p>{x?.revision&&<pre>{x.revision}</pre>}{x?.error&&<p>{x.error}</p>}{item.id==="hardware"&&<button disabled={busy||updating} onClick={updateHardwareNow}>Actualizar solo el catálogo</button>}</details>})}<p className="muted">APKiD: desactivado en la auditoría.</p>{(updateError||update?.error)&&<p role="alert">{updateError||update?.error}</p>}{updating&&<div className="update-progress" role="status"><p>{updateProgress?(({engines:"Motores",quark:"Quark",exodus:"Exodus",cve:"OSV / KEV",nvd:"NVD",hardware:"Catálogo de hardware",cleanup:"Finalizando",starting:"Iniciando"} as Record<string,string>)[updateProgress.stage]??updateProgress.stage):"Comprobando…"}</p><progress max={updateProgress?.total??5} value={updateProgress?.completed}/><p className="muted">{updateProgress?updateProgress.completed+"/"+updateProgress.total+" fases completadas · "+Math.floor(updateProgress.elapsed_seconds/60)+":"+String(updateProgress.elapsed_seconds%60).padStart(2,"0"):"Inicializando"}</p>{updateProgress&&<p className="muted update-detail">{updateProgress.detail}</p>}</div>}</section><SyncPanel/>
      </div>
    </dialog>
    <div className="layout">
      <aside className="sidebar"><section className="panel sidebar-panel" aria-label="Dispositivos"><h2><Smartphone size={16}/> Dispositivos</h2>
      {discoveryError&&<p className="battery-warning" role="alert">{discoveryError}</p>}{devices.length===0&&!detecting&&<p className="muted">Sin dispositivos detectados. Conecta el cable USB y activa la depuración; se comprobará automáticamente.</p>}{devices.some(d=>d.state==="unauthorized")&&<p className="battery-warning">Desbloquea el teléfono y acepta la autorización de depuración USB.</p>}{busy&&<p className="muted">La detección manual no cambia el terminal de una operación activa.</p>}
      {devices.map(d=><button key={d.serial} title={d.serial} className={"device "+(selected===d.serial?"chosen":"")} disabled={busy||d.state!=="device"} onClick={()=>{if(d.serial!==selected){setSelected(d.serial);setReport(null);setStandaloneProfile(null);setVerification(null);setProfileExportMessage("");}}}><Smartphone size={18}/><span>{d.model||d.serial}<small>{d.state==="device"?(/:|_adb-tls|\.local$/.test(d.serial)?"Conectado · Wi-Fi":"Conectado · USB"):d.state==="unauthorized"?"Pendiente de autorización":d.state==="offline"?"Sin conexión":d.state}</small></span></button>)}
      <button disabled={!!shutdown} onClick={()=>void refresh(true)}><RefreshCw size={15}/> {detecting?"Detectando…":"Detectar dispositivos"}</button></section>
      <section className="panel sidebar-panel sidebar-modules" aria-label="Módulos"><h2><Smartphone size={16}/> Módulos</h2><button disabled={busy||updating||historyLoading||!selectedAuthorized} onClick={()=>void startHardware()}><Smartphone size={17}/> Auditoría de hardware</button><button disabled={busy||updating||historyLoading||!selectedAuthorized} onClick={()=>void scan()}><ScanSearch size={17}/>{auditing&&!hardwareOpen?"Procesando…":"Seguridad y privacidad"}</button>{auditing&&!hardwareOpen&&<button disabled={cancelling} onClick={cancelAudit}>{cancelling?"Cancelando…":"Cancelar auditoría"}</button>}<button disabled={busy||updating||historyLoading||!selectedAuthorized} onClick={()=>{setStorageError("");setBatteryOpen(true);setBusy(true);}}><BatteryCharging size={17}/> Prueba de batería</button>{historyLoading&&<p className="muted">Recuperando auditorías guardadas…</p>}{profile&&<small>{verification?.complete?"Hardware: fase 2 guardada":verification?"Hardware: fase 2 en curso":"Hardware: fase 1 disponible"}</small>}</section>
      
      <details className="panel sidebar-panel history-sidebar"><summary><h2><Database size={16}/> Historial del dispositivo</h2></summary><div className="history-sidebar-content">
      {savedDevices.length===0?<p className="muted">No hay informes guardados.</p>:<>
        <label>Dispositivo<select aria-label="Dispositivo del historial" value={savedKey} disabled={busy||exporting} onChange={e=>{setSavedKey(e.target.value);setConfirmDelete(null);setHistoryMessage("");}}>{savedDevices.map(d=><option key={d.key} value={d.key}>{d.manufacturer} {d.model} · {d.key.slice(0,8)}</option>)}</select></label>
        {selectedSaved&&<><label>Informe<select aria-label="Informe para descargar" value={selectedRecord?String(selectedRecord.id):""} disabled={busy||exporting} onChange={e=>{setSavedRecordId(e.target.value);setHistoryMessage("");}}>
          {!selectedRecord&&<option value="">Selecciona un informe ({selectedSaved.records.length})</option>}
          {selectedSaved.records.map(r=><option key={r.id} value={String(r.id)}>{recordNames[r.kind]} · {new Date(r.recorded_at).toLocaleString("es-ES")}{r.kind==="battery"?(r.complete?" · Completada":r.battery_sample_count===0?" · No iniciada":" · Incompleta"):(r.kind==="profile"||r.kind==="verification")&&!r.complete?" · Parcial":""}</option>)}
        </select></label>
        <button title="Reconstruir el JSON desde la base de datos y copiarlo al portapapeles" disabled={busy||exporting||!selectedRecord} onClick={()=>{if(selectedRecord)void exportHistoryRecord(selectedRecord);}}><FileJson size={15}/> {exporting?"Exportando…":"Descargar y copiar JSON"}</button>
        <button disabled={busy||historyLoading||exporting||updating} onClick={()=>setConfirmDelete(savedKey)}>Borrar historial</button>
        {confirmDelete===savedKey&&<div className="battery-warning" role="alert"><p><strong>¿Borrar los {selectedSaved.records.length} registros de este dispositivo?</strong></p><p>No se borrarán los archivos exportados ni las copias del servidor.</p><button disabled={busy} onClick={()=>void deleteHistory()}>Confirmar borrado</button><button disabled={busy} onClick={()=>setConfirmDelete(null)}>Cancelar</button></div>}</>}
      </>}{historyMessage&&<p role="status">{historyMessage}</p>}</div></details>
      <section className="panel sidebar-panel sidebar-log" aria-label="Registro de operaciones"><h2><Terminal size={16}/> Registro de operaciones</h2><pre className="log">{logs.join("\n")}</pre></section>
      </aside>
      <main>
        {shutdown&&<div role="alert" style={{position:"fixed",inset:0,zIndex:9999,background:"rgba(0,0,0,.8)",display:"grid",placeItems:"center",padding:24}}><section className="panel" style={{maxWidth:550}}><h2>Cerrando WindozeTrust</h2><p>{shutdown}</p><progress/><p>No hace falta pulsar ningún botón. La ventana se cerrará automáticamente.</p></section></div>}
        {hardwareOpen?<>{hardwarePhase==="verification"&&profile?<HardwareWizard key={profile.collected_at+":"+hardwareOperation} cameraOnly={hardwareOperation==="camera"} onAbort={()=>{setHardwareOpen(false);setBusy(false);}} adbPath={adbPath.trim()} serial={selected} profile={profile} previous={verification?.profile_collected_at===profile.collected_at?verification:null} onCheckpoint={result=>{setVerification(result);void saveVerification(result,history?.token).catch(()=>{});}} onClose={result=>void finishHardware(result)}/>:<section className="panel battery-wizard hardware-wizard guided-hardware"><div className="section-title"><h2><Smartphone size={19}/> Auditoría de hardware</h2><button disabled={auditing} onClick={()=>{setHardwareOpen(false);setBusy(false);}}>Volver al inicio</button></div><div className="guided-phase"><strong>{hardwareOperation==="storage"?"Almacenamiento":"Recopilación de hardware y almacenamiento"}</strong>{hardwareOperation!=="storage"&&<span>Cámara</span>}</div><article className="guided-card"><h3>{auditing?"Recopilación del hardware":"Almacenamiento pendiente"}</h3>{auditing?<><p>{hardwareOperation==="storage"?"Se mide únicamente el rendimiento del almacenamiento interno.":"El programa consulta los componentes y mide el almacenamiento interno."} Mantén el móvil conectado y autorizado.</p><div className="update-progress" role="status"><p>{progress||"Preparando consulta…"}</p><progress/><p className="muted">Tiempo transcurrido: {Math.floor(auditSeconds/60)}:{String(auditSeconds%60).padStart(2,"0")}</p></div><button disabled={cancelling||progress==="Consultando historial del terminal"} onClick={()=>void cancelAudit()}>{cancelling?"Cancelando…":"Cancelar recopilación"}</button></>:<><p role="alert">{profileExportMessage||"La prueba de almacenamiento no se ha completado."}</p><button className="primary" onClick={()=>void startHardware(true)}><RefreshCw size={17}/> Repetir auditoría de hardware</button></>}</article></section>}{storageError&&<p role="alert" className="battery-warning">{storageError}</p>}</>:batteryOpen?<><BatteryWizard adbPath={adbPath.trim()} serial={selected} onReportSaved={()=>void refreshSavedHistory(history?.device_key)} onClose={()=>{setBatteryOpen(false);setBusy(false);void reloadHistory();}}/>{storageError&&<p role="alert" className="battery-warning">{storageError}</p>}</>:<>
        <div className="assessment-grid"><RiskOverview assessment={report?.privacy} title="RIESGO DE PRIVACIDAD"/><RiskOverview assessment={report?.security} title="RIESGO DE SEGURIDAD"/></div>
        <section className="panel audit-catalog" aria-label="Comprobaciones de seguridad y privacidad">
          {groups.map(g=><section className="audit-group" key={g.id} aria-label={g.title}>
            <div className="audit-group-heading"><h3>{g.title}</h3>{g.id==="privacy"&&<button type="button" className="audit-json" disabled={!report||exporting} onClick={exportReport} title="Copiar y exportar el informe completo"><FileJson size={15}/> {exporting?"Exportando…":"JSON"}</button>}</div>
            {g.modules.map(m=>{
              const status=moduleStatus(m.id,m.ready,report,auditing);
              const selection:ResultSelection={id:m.id,title:m.name,domain:g.id};
              const available=!!report&&(checksForResult(report,selection).length>0||m.id==="inventory"||m.id==="integrity"||m.id==="network");
              return <div className="module" key={m.id}><m.icon size={21}/><div><strong>{m.name}</strong> <TestHelp id={m.id} label={m.name} fallback={m.description}/></div>
                {available?<button type="button" className="status result-status" aria-haspopup="dialog" aria-label={m.name+": "+status+". Ver resultados"} onClick={()=>setResultSelection(selection)}>{status}</button>:<span className="status">{status}</span>}
              </div>;
            })}
          </section>)}
          {report&&groups.map(g=>{const selection:ResultSelection={id:"other",title:"Otros resultados · "+g.title,domain:g.id};return checksForResult(report,selection).length>0?<div className="module" key={g.id+"-other"}><ScanSearch size={18}/><div><strong>{selection.title}</strong></div><button type="button" className="status result-status" aria-haspopup="dialog" onClick={()=>setResultSelection(selection)}>Ver resultados</button></div>:null;})}
        </section>
        {exportMessage&&<p role="status" className="export-message">{exportMessage}</p>}
        {storageError&&<p role="alert" className="battery-warning">{storageError}</p>}{report?.stored_at&&<p className="muted" role="status">Última auditoría guardada: {new Date(report.stored_at).toLocaleString()}{report.stored_firmware?"":" · firmware anterior o no comprobado"}. No es una comprobación actual.</p>}{busy&&progress&&<div className="update-progress" role="status"><p>{progress}</p><progress max={pkgProgress?Number(pkgProgress[2]):1} value={pkgProgress?Number(pkgProgress[1]):undefined}/><p className="muted">{cancelling?"Cancelación solicitada; se detendrán los motores y se conservarán los resultados disponibles. ":""}Tiempo transcurrido: {Math.floor(auditSeconds/60)}:{String(auditSeconds%60).padStart(2,"0")}{pkgProgress?` · ${Number(pkgProgress[1])}/${pkgProgress[2]} paquetes recorridos`:""}</p></div>}
        
        {report?.app_recommendations&&<AppRecommendations key={history?.token??selected} items={visibleRecommendations} status={liveStatus} cleanupResult={cleanupResult?.key===liveAppsKey?cleanupResult:null} metadata={appMetadata} canRemove={canRemove} canUninstallSystem={canUninstallSystem} deviceName={devices.find(d=>d.serial===selected)?.model||selected} onRemove={removeApp} feedback={removalFeedback}/>}
        {profile&&<TechnicalSheet profile={profile} onExport={()=>void exportTechnicalProfile()} exporting={exporting} message={profileExportMessage} standalone={!!standaloneProfile} onRefresh={()=>void startHardware(true)} onStorage={()=>void repeatStorage()} onCamera={repeatCamera} canStorage={!busy&&!updating&&!historyLoading&&selectedAuthorized&&!!history?.token&&history.profile?.collected_at===baseProfile?.collected_at&&reusableProfile(baseProfile)} canCamera={!busy&&!updating&&!historyLoading&&selectedAuthorized&&reusableProfile(baseProfile)} verification={verification?.profile_collected_at===profile.collected_at?verification:null} canVerify={!busy&&!updating&&!historyLoading&&selectedAuthorized}/>}
        {!profile&&profileExportMessage&&<p role="alert">{profileExportMessage}</p>}
        {report?.historical&&<section className="panel" role="alert"><h2>Informe histórico de esta sesión</h2><p className="muted">El nuevo intento no ha terminado. Se muestran las evidencias del intento anterior, sin puntuación vigente.</p></section>}
        {report?.blocker&&!report.historical&&<section className="panel" role="alert"><h2>Auditoría interrumpida · informe parcial</h2><p className="block-detail">{report.blocker.title}: {report.blocker.detail}</p><button disabled={busy||updating} onClick={()=>setBlocker(report.blocker)}>Ver opciones de reanudación</button></section>}
        {report&&<details className="panel app-analysis-panel" key={report.stored_at??"current"}><summary><h2>Análisis de aplicaciones</h2><span className="check-status">{report.analysis.packages.length} aplicaciones</span></summary><div className="app-analysis-content">{report.analysis.engines.map(e=><details className="check-result" key={e.engine}><summary><strong>{e.engine}</strong><span className="check-status">{e.status==="unknown"?"No disponible":"Disponible"}</span></summary><p>{e.detail}</p>{e.evidence.length>0&&<pre>{e.evidence.join("\n")}</pre>}</details>)}<p className="muted">{report.analysis.packages.filter(p=>!p.error&&p.apks.length>0&&p.apks.every(a=>!a.error&&a.sha256&&["Quark","Exodus"].every(name=>a.engines.some(e=>e.engine===name&&["info","finding","clear"].includes(e.status))))).length}/{report.analysis.packages.length+report.analysis.unprocessed} paquetes con Quark y Exodus completos · {report.analysis.packages.length} recorridos · {report.analysis.unprocessed} sin recorrer · {report.analysis.cache_hits} resultados reutilizados · {report.analysis.transfers_reused} APK sin nueva transferencia{report.analysis.cancelled?" · Auditoría cancelada":""} · procedencia no confirmada</p><p className="muted">{Object.entries(report.analysis.engine_times_ms??{}).map(([name,ms])=>`${name}: ${Math.round(ms/1000)} s`).join(" · ")}</p><input aria-label="Filtrar aplicaciones" placeholder="Filtrar por nombre o paquete" value={filter} onChange={e=>setFilter(e.target.value)}/>{report.analysis.packages.filter(p=>[p.package,appMetadata.get(p.package)?.name??p.metadata?.name??""].some(s=>s.toLowerCase().includes(filter.toLowerCase()))).map(p=><details className="check-result" key={p.package}><summary><AppIdentity name={p.package} metadata={appMetadata.get(p.package)??p.metadata}/><span className="check-status">{p.apks.some(a=>a.engines.some(e=>e.status==="finding"))?"Revisar":p.error||p.apks.some(a=>a.error||a.engines.some(e=>(e.status==="unknown"||e.status==="partial")))?"Incompleto":"Analizado"}</span></summary><p>{p.scope==="system"?"Sistema":"Terceros"} · Instalador declarado: {p.installer??"Desconocido"} · {p.origin_hint==="factory_partition"?"Ruta en partición del sistema":p.origin_hint==="system_updated_or_other"?"Sistema actualizado u otra ubicación":"Origen sin confirmar"}</p>{p.error&&<p>{p.error}</p>}{(report.application_exposure??[]).filter(a=>a.package===p.package).map(a=><div key={a.package}><p>UID declarado: {a.app_id??"Desconocido"} · Privilegiada: {a.privileged==null?"Desconocido":a.privileged?"Sí":"No"}</p>{a.control&&<p>Control: {controlLabels[a.control]} · {a.control_reason}</p>}<p>Permisos concedidos: {a.granted.join(", ")||(a.permissions_observed?"Ninguno de los seleccionados observado":"Sin datos suficientes")}</p><p>Permisos de ejecución fijos: {a.fixed_runtime.join(", ")||"Ninguno observado"}</p><p>Accesos especiales: {a.special_access.join(", ")||"Ninguno atribuido"}</p><p>Patrones de comportamiento: {a.behavior.length} · Rastreadores: {a.trackers.length} · Cobertura Quark: {Math.round((a.code_coverage??Number(a.code_complete))*100)} % · Exodus: {Math.round((a.trackers_coverage??Number(a.trackers_complete))*100)} %</p></div>)}{p.apks.map(a=><details key={a.remote_path}><summary>{a.remote_path}</summary><p>SHA-256: {a.sha256??"No disponible"}</p>{a.error&&<p>{a.error}</p>}{a.engines.map(e=><details key={e.engine}><summary>{e.engine} · {e.status==="finding"?"Revisar":e.status==="unknown"?"No concluyente":e.status==="partial"?"Parcial":e.status==="clear"?"Sin coincidencias":"Información"}</summary><p>{e.detail}</p>{e.evidence.length>0&&<pre>{e.evidence.join("\n")}</pre>}</details>)}</details>)}</details>)}</div></details>}
        
        </>}
      </main>
    </div>
  </div>;
}
