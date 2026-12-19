import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import {Database,RefreshCw} from "lucide-react";
type Status={endpoint:string;enabled:boolean;ca_file:string;credential_configured:boolean;pending:number;total:number;last_attempt:string|null;last_success:string|null;last_error:string|null};
export function SyncPanel(){
  const [status,setStatus]=useState<Status|null>(null),[endpoint,setEndpoint]=useState(""),[caFile,setCaFile]=useState(""),[token,setToken]=useState(""),[enabled,setEnabled]=useState(false),[saving,setSaving]=useState(false),[running,setRunning]=useState(false),[error,setError]=useState("");
  const loading=useRef(false),mounted=useRef(false);
  async function synchronize(initial=false){
    if(loading.current)return;
    loading.current=true;
    try{
      const latest=await invoke<Status>("sync_status");
      if(!mounted.current)return;
      setStatus(latest);
      if(initial){setEndpoint(latest.endpoint);setCaFile(latest.ca_file);setEnabled(latest.enabled);}
      if(latest.enabled){
        setRunning(true);
        const result=await invoke<Status>("sync_run");
        if(mounted.current){setStatus(result);setError("");}
      }
    }catch(e){if(mounted.current)setError(String(e));}
    finally{loading.current=false;if(mounted.current)setRunning(false);}
  }
  useEffect(()=>{
    mounted.current=true;
    // Defer startup to avoid StrictMode's setup/cleanup replay; a single worker
    // serializes each batch. Disabled configuration makes no network requests.
    const first=window.setTimeout(()=>void synchronize(true),0);
    const interval=window.setInterval(()=>void synchronize(),60_000);
    return()=>{mounted.current=false;window.clearTimeout(first);window.clearInterval(interval);};
  },[]);
  async function save(){
    if(loading.current)return;
    loading.current=true;setSaving(true);setError("");
    let shouldSync=false;
    try{
      const next=await invoke<Status>("sync_configure",{settings:{endpoint:endpoint.trim(),enabled,ca_file:caFile.trim(),token:token||null}});
      if(mounted.current){setStatus(next);setEndpoint(next.endpoint);setToken("");setCaFile(next.ca_file);setEnabled(next.enabled);}
      shouldSync=next.enabled;
    }catch(e){if(mounted.current)setError(String(e));}
    finally{loading.current=false;if(mounted.current)setSaving(false);}
    if(shouldSync&&mounted.current)void synchronize();
  }
  const dirty=status!==null&&(endpoint.trim()!==status.endpoint||caFile.trim()!==status.ca_file||enabled!==status.enabled||!!token);
  return <section className="sidebar-updates sync-panel" aria-label="Servidor de auditorías">
    <h2><Database size={16}/> Servidor de auditorías</h2>
    <p className="muted">{status?.enabled?"Sincronización automática habilitada":"Sincronización desactivada"}</p>
    {status&&<p>{status.total-status.pending}/{status.total} registros confirmados · {status.pending} pendientes{running?" · Enviando…":""}</p>}
    <div className="sync-config-fields">
      <label>URL base del servidor<input value={endpoint} disabled={saving||running} placeholder="https://auditorias.midominio.local" onChange={e=>setEndpoint(e.target.value)}/></label>
      <label>Token de acceso<input type="password" autoComplete="new-password" value={token} disabled={saving||running} placeholder={status?.credential_configured&&endpoint.trim()===status.endpoint?"Guardado (dejar vacío para conservarlo)":"Token del servidor"} onChange={e=>setToken(e.target.value)}/></label>
      <label>Certificado CA PEM (opcional)<input value={caFile} disabled={saving||running} placeholder="Ruta a certificado de CA privada" onChange={e=>setCaFile(e.target.value)}/></label>
      <label className="auto-update"><input type="checkbox" checked={enabled} disabled={saving||running} onChange={e=>setEnabled(e.target.checked)}/> Enviar automáticamente los informes al servidor</label>
      <p className="muted">Al habilitarlo se enviarán todos los registros existentes y futuros de esta base local: hardware, batería, seguridad y privacidad, incluidos inventarios y evidencias. No se envían archivos APK ni fotografías originales. El token se guarda en el Administrador de credenciales de Windows.</p>
      <div className="sync-config-actions"><button disabled={!status?.enabled||running||saving||dirty} onClick={()=>void synchronize()}><RefreshCw size={15}/> {running?"Sincronizando…":"Sincronizar ahora"}</button><button disabled={saving||running||status===null||!dirty} onClick={()=>void save()}>{saving?"Guardando…":"Guardar configuración"}</button></div>
    </div>
    {status?.last_attempt&&<p className="muted">Último intento: {new Date(status.last_attempt).toLocaleString()}</p>}
    {status?.last_success&&<p className="muted">Último contacto correcto: {new Date(status.last_success).toLocaleString()}</p>}
    {(error||status?.last_error)&&<p role="alert">{error||status?.last_error}</p>}
  </section>;
}
