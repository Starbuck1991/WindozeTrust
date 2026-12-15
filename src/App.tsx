import { useState } from "react";
import { ThemeControls } from "./ThemeControls";
import { invoke } from "@tauri-apps/api/core";
import { ShieldCheck, Smartphone, RefreshCw, Terminal, ScanSearch, Database, Network, LockKeyhole, Calendar, FileJson } from "lucide-react";
type Device = { serial: string; state: string; model: string };
type Observation = { id: string; label: string; value: string | null; error: string | null };
type Verdict = "inconclusive" | "passed" | "compromised";
type Check = { domain: "security" | "privacy"; id: string; module: string; title: string; status: "pass" | "warning" | "info" | "unknown"; detail: string; evidence: string[] };
type DomainAssessment = { score: number | null; verdict: Verdict };
type Report = { checks: Check[]; security: DomainAssessment; privacy: DomainAssessment; methodology: string; observations: Observation[]; system_packages: string[] | null; third_party_packages: string[] | null; inventory_errors: string[] };
const groups = [
  { id: "security", title: "Seguridad del dispositivo", description: "Protección frente a amenazas externas.", modules: [
    { icon: ShieldCheck, id: "integrity", name: "Integridad del sistema", description: "Arranque, SELinux y configuración de seguridad", ready: true },
    { icon: Calendar, id: "patch", name: "Parches de seguridad", description: "Antigüedad del parche declarado", ready: true },
    { icon: ScanSearch, id: "external_malware", name: "Malware en aplicaciones de terceros", description: "Detección local; procedencia por verificar", ready: false },
  ] },
  { id: "privacy", title: "Privacidad frente al fabricante", description: "Software preinstalado, accesos a datos y comunicaciones.", modules: [
    { icon: Database, id: "inventory", name: "Aplicaciones preinstaladas", description: "Inventario ADB; análisis APK y procedencia pendientes", ready: true },
    { icon: LockKeyhole, id: "permissions", name: "Permisos y privilegios", description: "Accesos sensibles; atribución al fabricante pendiente", ready: true },
    { icon: ScanSearch, id: "malware", name: "Malware y spyware preinstalado", description: "Firmas locales y análisis estático", ready: false },
    { icon: Network, id: "network", name: "Tráfico de red", description: "Captura y atribución por aplicación", ready: false },
  ] },
] as const;
function TrustShield({ verdict }: { verdict: Verdict }) {
  const label = verdict === "passed" ? "Pruebas superadas" : verdict === "compromised" ? "Compromiso detectado" : "Sin veredicto";
  return <svg className={"trust-shield verdict-"+verdict} width="76" height="76" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.25" strokeLinecap="round" strokeLinejoin="round" role="img" aria-label={label}>
    <title>{label}</title>
    <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.68-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.35-2.8a1 1 0 0 1 1.3 0C14.5 3.8 17 5 19 5a1 1 0 0 1 1 1z"/>
    {verdict === "passed" ? <path d="m9 12 2 2 4-4"/> : verdict === "compromised" ? <path d="m9.5 9.5 5 5m0-5-5 5"/> : <><path d="M9.8 9.6a2.3 2.3 0 1 1 3.7 1.8c-1 .65-1.5 1.15-1.5 2.3"/><path d="M12 16.7h.01" strokeWidth="1.8"/></>}
  </svg>;
}
const checkLabels = {pass:"Correcto",warning:"Revisar",info:"Información",unknown:"No concluyente"};
function moduleStatus(id:string,ready:boolean,report:Report|null,busy:boolean){
  if(!ready)return "Pendiente";
  if(busy)return "En proceso";
  const checks=report?.checks.filter(c=>c.module===id)??[];
  if(!checks.length)return "Disponible";
  if(checks.some(c=>c.status==="warning"))return "Revisar";
  if(checks.some(c=>c.status==="unknown"))return "Incompleto";
  if(id==="inventory"||id==="permissions")return "Inventariado";
  return "Correcto";
}
export default function App() {
  const [adbPath,setAdbPath]=useState("");
  const [devices,setDevices]=useState<Device[]>([]);
  const [selected,setSelected]=useState("");
  const [busy,setBusy]=useState(false);
  const [report,setReport]=useState<Report|null>(null);
  const [logs,setLogs]=useState<string[]>(["Conecta un dispositivo con depuración USB autorizada."]);
  const log=(msg:string)=>setLogs(old=>[...old, new Date().toLocaleTimeString()+"  "+msg]);
  async function refresh(){
    setBusy(true);setReport(null);
    try {
      const result=await invoke<Device[]>("list_devices",{adbPath:adbPath.trim()});
      setDevices(result);setSelected(result.find(d=>d.state==="device")?.serial??"");
      log(result.length+" dispositivo(s) detectado(s).");
    } catch(e){setDevices([]);setSelected("");log(String(e));} finally{setBusy(false);}
  }
  async function scan(){
    setBusy(true);setReport(null);log("Iniciando pruebas: inventario automático de solo lectura…");
    try {
      const result=await invoke<Report>("audit_device",{adbPath:adbPath.trim(),serial:selected});
      setReport(result);log("Pruebas básicas finalizadas.");
    } catch(e){log(String(e));} finally{setBusy(false);}
  }
  function exportReport(){
    if(!report)return;
    const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
    const a=document.createElement("a");a.href=url;a.download="windozetrust-inventory.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  return <div className="shell">
    <header><div className="brand"><ShieldCheck size={30}/><div><h1>WindozeTrust</h1><p>ANDROID SECURITY & PRIVACY · 0.1.0</p></div></div><ThemeControls /></header>
    <div className="layout">
      <aside className="panel sidebar"><h2><Smartphone size={16}/> Dispositivos</h2><label htmlFor="adb">Ruta de ADB (opcional)</label><input id="adb" placeholder="adb en PATH o ruta a adb.exe" value={adbPath} disabled={busy} onChange={e=>{setAdbPath(e.target.value);setDevices([]);setSelected("");setReport(null)}}/><button disabled={busy} onClick={refresh}><RefreshCw size={15}/> Detectar dispositivos</button>
      {devices.length===0&&<p className="muted">Sin dispositivos detectados</p>}
      {devices.map(d=><button key={d.serial} className={"device "+(selected===d.serial?"chosen":"")} disabled={busy||d.state!=="device"} onClick={()=>{setSelected(d.serial);setReport(null)}}><Smartphone size={18}/><span>{d.model||d.serial}<small>{d.state}</small></span></button>)}
      <p className="muted">Si aparece unauthorized, acepta la autorización RSA en Android.</p></aside>
      <main>
        <div className="assessment-grid">{groups.map(g=><section className="panel overview" key={g.id} aria-label={g.title}><div><p className="eyebrow">{g.id==="security"?"ÍNDICE DE SEGURIDAD":"ÍNDICE DE PRIVACIDAD"}</p><div className="score">{report?.[g.id]?.score ?? "—"}<span>/100</span></div></div><TrustShield verdict={report?.[g.id]?.verdict ?? "inconclusive"}/></section>)}</div>
        <section className="panel"><div className="section-title"><h2>Módulos de auditoría</h2></div>{groups.map(g=><section className="audit-group" key={g.id} aria-label={g.title}><h3>{g.title}</h3><p className="muted">{g.description}</p>{g.modules.map(m=><div className="module" key={m.id}><m.icon size={21}/><div><strong>{m.name}</strong><p>{m.description}</p></div><span className="status">{moduleStatus(m.id,m.ready,report,busy)}</span></div>)}</section>)}<button className="primary" disabled={busy||!selected} onClick={scan}><ScanSearch size={17}/>{busy?"Procesando…":"Ejecutar pruebas"}</button></section>
        {report&&<section className="panel"><div className="section-title"><h2>Resultados observados</h2><button onClick={exportReport}><FileJson size={15}/> JSON</button></div>{groups.map(g=><section className="audit-group" key={g.id} aria-label={g.title}><h3>{g.title}</h3>{report.checks.filter(c=>c.domain===g.id).map(c=><details className="check-result" key={c.id}><summary><strong>{c.title}</strong><span className={"check-status "+c.status}>{checkLabels[c.status]}</span></summary><p>{c.detail}</p>{c.evidence.length>0&&<pre>{c.evidence.join("\n")}</pre>}</details>)}</section>)}<details><summary>Propiedades del dispositivo</summary>{report.observations.map(o=><div className="observation" key={o.id}><span>{o.label}</span><strong>{o.value??"No disponible"}</strong>{o.error&&<small>{o.error}</small>}</div>)}</details><p>Paquetes del sistema: {report.system_packages?.length??"No disponible"} · Paquetes de terceros: {report.third_party_packages?.length??"No disponible"}</p>{report.inventory_errors.map(e=><p className="muted" key={e}>{e}</p>)}<details><summary>Ver inventario de paquetes</summary><pre>{[...(report.system_packages??[]),...(report.third_party_packages??[])].join("\n")}</pre></details></section>}
        <section className="panel"><h2><Terminal size={16}/> Registro de operaciones</h2><pre className="log">{logs.join("\n")}</pre></section>
      </main>
    </div>
  </div>;
}
