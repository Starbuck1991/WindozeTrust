import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import {listen} from "@tauri-apps/api/event";
import {BatteryCharging,RefreshCw,ShieldCheck} from "lucide-react";

type Probe={manufacturer:string;model:string;ip:string|null;soc:number|null;plugged:boolean|null;temperature_c:number|null;status:number|null;charge_counter_uah:number|null;design_mah:number|null;controller_full_mah:number|null;sources:string[];secure_available:boolean};
type Sample={elapsed_s:number;soc:number|null;current_ma:number|null;average_ma:number|null;voltage_v:number|null;temperature_c:number|null;charge_uah:number|null;energy_wh:number|null;plugged:boolean|null;workload:boolean;connected:boolean;refresh_hz:number|null;refresh_verified:boolean|null;refresh_min_hz:number|null;refresh_peak_hz:number|null;media_volume:number|null;media_volume_max:number|null;brightness_system_raw:number|null;brightness_mode:number|null;brightness_verified:boolean|null;wifi_verified:boolean|null;wifi_bytes:number|null;wifi_bursts:number|null;wifi_age_ms:number|null;wifi_host_bytes:number|null;foreground_verified:boolean|null;focus_epoch:number|null;focus_recovery_ms:number|null;reason:string};
type DischargeBlock={start_soc:number;end_soc:number;elapsed_s:number;charge_mah:number;capacity_mah:number;energy_wh:number|null;equivalent_energy_wh:number|null;counter_capacity_mah:number|null;workload_coverage:number;autonomy_equivalent_s:number|null;boundary_uncertainty_mah:number};
type Metrics={total_charge_mah:number|null;total_energy_wh:number|null;total_current_coverage:number;total_energy_coverage:number;verified_work_s:number;integration_method:string;current_readings:number|null;current_changes:number|null;analyzed_soc_points:number;rejected_blocks:number;soc_anomalies:number;blocks:DischargeBlock[];capacity_range_min_mah:number|null;capacity_range_max_mah:number|null;capacity_boundary_uncertainty_mah:number|null;capacity_energy_equivalent_wh:number|null;estimate_basis:string;counter_explanation:string;elapsed_s:number;initial_soc:number|null;final_soc:number|null;progress_pct:number|null;remaining_s:number|null;charge_integrated_mah:number|null;charge_counter_mah:number|null;energy_integrated_wh:number|null;energy_counter_wh:number|null;capacity_current_mah:number|null;capacity_counter_mah:number|null;avg_w:number|null;avg_ma:number|null;autonomy_extrapolated_s:number|null;temp_avg_c:number|null;temp_max_c:number|null;wifi_received_bytes:number|null;wifi_avg_mbps:number|null;current_coverage:number;energy_coverage:number;workload_coverage:number;counter_valid:boolean;energy_counter_valid:boolean;counter_soc_derived:boolean;focus_interruptions:number;focus_recovery_s:number;adb_interruptions?:number;adb_recovered?:number;adb_gap_s?:number;adb_last_error?:string|null;excluded_s:number;discrepancy_pct:number|null;quality:string};
type Progress={phase:string;detail:string;latest:Sample|null;metrics:Metrics|null};
type Result={methodology:string;workload_hash:string;helper_hash:string;device:Probe;mode:string;start_target:number|null;recommended_start?:number;end_target:number;connection_mode:string;metrics:Metrics;reason:string;restoration:string[];samples:Sample[];sample_count:number;csv_path:string;json_path:string;chart_files:string[];chart_export_errors:string[];limitations:string[];comparisons:{kind:string;reference:string;mah:number|null;relative_current_pct:number|null;relative_counter_pct:number|null;deviation_pct:number|null;assessment:string;corroborating_runs:number}[]};
type Mode="quick"|"standard"|"complete";
const modes:Record<Mode,{label:string;start:number;end:number;detail:string}>={quick:{label:"Rápida",start:80,end:60,detail:"Estimación preliminar"},standard:{label:"Estándar",start:100,end:20,detail:"Recomendada"},complete:{label:"Completa",start:100,end:10,detail:"Mayor intervalo de descarga"}};
const n=(v:number|null|undefined,u="",d=1)=>v==null||!Number.isFinite(v)?"No disponible":v.toLocaleString("es-ES",{maximumFractionDigits:d})+(u?" "+u:"");
function duration(s:number|null|undefined){if(s==null||!Number.isFinite(s))return "No disponible";const x=Math.max(0,Math.floor(s));return Math.floor(x/3600)+" h "+Math.floor(x%3600/60)+" min "+x%60+" s";}
function Chart({title,unit,samples,value,color}:{title:string;unit:string;samples:Sample[];value:(s:Sample)=>number|null;color:string}){
 const valid=samples.map(s=>({t:s.elapsed_s,v:value(s)})).filter(p=>p.v!=null) as {t:number;v:number}[];
 if(valid.length<2)return <div className="battery-chart"><strong>{title}</strong><p className="muted">Esperando muestras válidas…</p></div>;
 const stride=Math.max(1,Math.floor(samples.length/350));const selected=samples.filter((s,i)=>i%stride===0||i===samples.length-1||value(s)==null);
 const min=Math.min(...valid.map(x=>x.v)),max=Math.max(...valid.map(x=>x.v));const range=Math.max(max-min,0.01);const start=samples[0].elapsed_s,end=samples[samples.length-1].elapsed_s;
 let path="",pen=false;for(const s of selected){const v=value(s);if(v==null){pen=false;continue;}const x=48+((s.elapsed_s-start)/Math.max(end-start,1))*552;const y=117-((v-min)/range)*99;path+=(pen?" L":" M")+x.toFixed(1)+" "+y.toFixed(1);pen=true;}
 return <div className="battery-chart"><strong>{title}</strong><svg viewBox="0 0 640 145" role="img" aria-label={title} className="battery-plot"><line x1="48" y1="18" x2="600" y2="18" stroke="currentColor" opacity=".18"/><line x1="48" y1="117" x2="600" y2="117" stroke="currentColor" opacity=".18"/><text x="3" y="20" fontSize="11" fill="currentColor">{n(max,unit,1)}</text><text x="3" y="120" fontSize="11" fill="currentColor">{n(min,unit,1)}</text><path d={path} fill="none" stroke={color} strokeWidth="2.5"/><text x="48" y="138" fontSize="11" fill="currentColor">0 min</text><text x="600" y="138" fontSize="11" fill="currentColor" textAnchor="end">{n((end-start)/60,"min",0)}</text></svg></div>;
}
function Metric({label,value}:{label:string;value:string}){return <div className="observation"><span>{label}</span><strong>{value}</strong></div>}
export function BatteryWizard({adbPath,serial,onClose,onReportSaved}:{adbPath:string;serial:string;onClose:()=>void;onReportSaved?:()=>void}){
 const [probe,setProbe]=useState<Probe|null>(null),[checking,setChecking]=useState(false),[error,setError]=useState("");
 const [mode,setMode]=useState<Mode>("standard"),[legacy,setLegacy]=useState(false),[legacyAccepted,setLegacyAccepted]=useState(false);
 const [port,setPort]=useState(""),[pairPort,setPairPort]=useState(""),[code,setCode]=useState(""),[commercial,setCommercial]=useState("");
 const [probeError,setProbeError]=useState("");
 const [running,setRunning]=useState(false),[cancelling,setCancelling]=useState(false),[result,setResult]=useState<Result|null>(null),[progress,setProgress]=useState<Progress|null>(null),[samples,setSamples]=useState<Sample[]>([]);
 const [ready,setReady]=useState(false);
 const probePromise=useRef<Promise<Probe|null>|null>(null),mounted=useRef(false),startingRef=useRef(false);
 const [starting,setStarting]=useState(false);
 useEffect(()=>{let disposed=false;let stop:(()=>void)|undefined;
  listen<Progress>("battery-progress",e=>{if(disposed)return;setProgress(e.payload);if(e.payload.latest){const s=e.payload.latest;setSamples(prev=>prev.length>=1200?[...prev.filter((_,i)=>i%2===0||i===prev.length-1),s]:[...prev,s]);}})
   .then(f=>{if(disposed)f();else{stop=f;setReady(true);}}).catch(e=>{if(!disposed)setError(String(e));});
  return()=>{disposed=true;stop?.();};
 },[]);
 function check():Promise<Probe|null>{
  if(probePromise.current)return probePromise.current;
  setChecking(true);
  const request=invoke<Probe>("battery_probe",{adbPath,serial}).then(p=>{if(mounted.current){setProbe(p);setProbeError("");}return p;}).catch(e=>{if(mounted.current){setProbeError(String(e));setProbe(null);}return null;}).finally(()=>{probePromise.current=null;if(mounted.current)setChecking(false);});
  probePromise.current=request;return request;
 }
 useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;};},[]);
 // Revalidate the initial USB connection, charge and temperature while the
 // user prepares the phone. Stop polling completely during discharge.
 useEffect(()=>{
  if(running||starting||result)return;
  const first=window.setTimeout(()=>void check(),0);
  const poll=window.setInterval(()=>void check(),5000);
  return()=>{window.clearTimeout(first);window.clearInterval(poll);};
 },[adbPath,serial,running,starting,result]);

 useEffect(()=>{let disposed=false;let stop:(()=>void)|undefined;
  listen("battery-close-blocked",()=>{if(!disposed)setError("Cancela la prueba y espera a la restauración antes de cerrar WindozeTrust.");}).then(f=>{if(disposed)f();else stop=f;});
  return()=>{disposed=true;stop?.();};
 },[]);
 async function run(){
  if(startingRef.current||running)return;startingRef.current=true;setStarting(true);setError("");
  const fresh=await check();
  if(!mounted.current){startingRef.current=false;return;}
  const reasons=startBlockers(fresh);
  if(reasons.length){setError("No se inicia la descarga: "+reasons.join(" "));setStarting(false);startingRef.current=false;return;}
  setStarting(false);startingRef.current=false;setRunning(true);setCancelling(false);setResult(null);setSamples([]);setProgress({phase:"preparing",detail:"Comprobando dispositivo y preparando el reproductor",latest:null,metrics:null});
  const validPort=(s:string)=>s.trim()?Number(s):null;
  try {const report=await invoke<Result>("run_battery_test",{adbPath,serial,config:{mode,legacy,legacy_consent:legacyAccepted,port:legacy?null:validPort(port),pair_port:legacy?null:validPort(pairPort),pair_code:legacy?null:code||null,commercial_mah:commercial?Number(commercial):null}});
   setResult(report);setSamples(report.samples);onReportSaved?.();
  }catch(e){setError(String(e));}finally{setCode("");setRunning(false);setCancelling(false);}}
 async function cancel(){setCancelling(true);try{await invoke("cancel_audit");}catch(e){setError(String(e));setCancelling(false);}}
 const selected=modes[mode],m=result?.metrics??progress?.metrics;const latest=samples[samples.length-1];
 const validPort=(p:string)=>!p||(/^\d{1,5}$/.test(p)&&Number(p)>0&&Number(p)<=65535);
 function startBlockers(probe:Probe|null):string[]{
 const blockers:string[]=[];
 if(!ready)blockers.push("Esperando la inicialización de la monitorización de la prueba.");
 if(!probe)blockers.push("No se ha podido comprobar el teléfono por USB. Conéctalo, autoriza ADB y espera a la siguiente comprobación.");
 else{
   if(!probe.ip)blockers.push("El teléfono no tiene una dirección IPv4 Wi-Fi privada detectada; conéctalo a la LAN del PC.");
   if(probe.soc==null||!Number.isFinite(probe.soc)||probe.soc>100||probe.soc<=selected.end)blockers.push("El nivel inicial debe ser superior al objetivo de "+selected.end+" %. Nivel detectado: "+(probe.soc==null?"no disponible":probe.soc+" %")+".");
   if(probe.plugged!==true)blockers.push("Conecta el teléfono por USB con alimentación antes de iniciar la descarga.");
   if(probe.temperature_c==null||probe.temperature_c>=45)blockers.push("La temperatura debe estar disponible y por debajo de 45 °C.");
 }
 if(legacy){if(!legacyAccepted)blockers.push("Marca la autorización para habilitar temporalmente ADB TCP/IP 5555.");}
 else{
   if(!validPort(port))blockers.push("El puerto TLS de conexión no es válido.");
   if(!validPort(pairPort))blockers.push("El puerto de vinculación no es válido.");
   if(pairPort&&!/^\d{6}$/.test(code))blockers.push("Introduce el código de vinculación de seis cifras.");
 }
 if(commercial&&!(Number(commercial)>=100&&Number(commercial)<=100000))blockers.push("La capacidad comercial debe estar entre 100 y 100 000 mAh.");
 return blockers;
 }
 const blockers=startBlockers(probe);
 return <section className="panel battery-wizard">
   <div className="section-title"><h2><BatteryCharging size={23}/> Prueba de capacidad y autonomía de la batería</h2><button disabled={running||starting} onClick={onClose}>Volver</button></div>
   {!running&&!result&&<fieldset disabled={starting} style={{border:0,padding:0,margin:0,minWidth:0}}>
    <h3>1. Comprueba el teléfono</h3><p className="muted">Conecta el teléfono por USB, autoriza ADB y conéctalo a la misma red local que el PC. No necesitas Wi-Fi en el ordenador si ambos están en la misma LAN.</p>
    <button disabled={checking||starting} onClick={()=>void check()}><RefreshCw size={15}/>{checking?"Comprobando…":"Comprobar compatibilidad"}</button>
    {probeError&&<p role="alert" className="battery-warning">{probeError}</p>}{probe&&<><Metric label="Dispositivo" value={probe.manufacturer+" "+probe.model}/><Metric label="IPv4 Wi-Fi" value={probe.ip??"No detectada"}/><Metric label="Batería / alimentación" value={n(probe.soc,"%")+" · "+(probe.plugged===true?"Conectada":probe.plugged===false?"Sin alimentación":"No verificable")}/><Metric label="Temperatura" value={n(probe.temperature_c,"°C")}/><Metric label="Capacidad de diseño declarada" value={n(probe.design_mah,"mAh")}/><Metric label="Contador de carga Android" value={n(probe.charge_counter_uah==null?null:probe.charge_counter_uah/1000,"mAh")}/><p className="muted">La intensidad y el contador de energía se verifican también desde BatteryManager al iniciar el reproductor. Si no existen datos fiables, se ofrecerá solo la autonomía.</p><details><summary>Fuentes de telemetría detectadas</summary><pre>{probe.sources.join("\n")||"No detectadas"}</pre></details></>}
    <h3>2. Elige el intervalo de descarga</h3><div className="battery-modes">{(Object.keys(modes) as Mode[]).map(k=><button key={k} className={mode===k?"primary":""} onClick={()=>setMode(k)}><strong>{modes[k].label} · hasta {modes[k].end} %</strong><small>{modes[k].detail}</small></button>)}</div>
    <p>La prueba comenzará con la carga disponible y terminará al {selected.end} %. Nivel recomendado para esta modalidad: {selected.start} %, no obligatorio. El porcentaje real de la primera muestra de descarga se utilizará para todos los cálculos.</p>{probe?.soc!=null&&probe.soc>selected.end&&<p><strong>Intervalo previsto: {n(probe.soc,"%")} → {selected.end} %</strong> · {n(probe.soc-selected.end,"puntos porcentuales")}{probe.soc-selected.end<10?" · intervalo insuficiente para extrapolar capacidad o autonomía.":""}</p>}<p className="muted">El nivel se comprobará automáticamente. La prueba puede durar varias horas y no llegará al apagado.</p>
    <label>Capacidad comercial (opcional, mAh)<input type="number" min="100" max="100000" value={commercial} onChange={e=>setCommercial(e.target.value)} placeholder="Introduce el dato de la ficha oficial"/></label>
    <h3>3. Conexión inalámbrica</h3>
    <label className="battery-radio"><input type="radio" checked={!legacy} onChange={()=>{setLegacy(false);setLegacyAccepted(false);}}/> Depuración inalámbrica segura (recomendada)</label>
    {!legacy&&<div className="battery-connect"><p>En Android 11 o posterior, activa Opciones de desarrollador → Depuración inalámbrica. Si ya está vinculado, deja vacío el puerto para intentar detección mDNS o introduce el puerto de conexión. Si no, abre «Vincular dispositivo con código» e introduce ambos datos; el puerto de conexión se muestra en la pantalla principal de Depuración inalámbrica.</p>
    {!probe?.secure_available&&<p className="muted">El dispositivo no declara Android 11 o superior; puede necesitar el método tradicional.</p>}
    <label>Puerto de conexión TLS (opcional)<input inputMode="numeric" placeholder="Ej. 37123" value={port} onChange={e=>setPort(e.target.value)}/></label>
    <label>Puerto de vinculación (solo al vincular)<input inputMode="numeric" value={pairPort} onChange={e=>setPairPort(e.target.value)}/></label>
    <label>Código de vinculación<input type="password" inputMode="numeric" maxLength={6} value={code} onChange={e=>setCode(e.target.value)} autoComplete="off"/></label></div>}
    <label className="battery-radio"><input type="radio" checked={legacy} onChange={()=>setLegacy(true)}/> Alternativa: ADB TCP/IP 5555</label>
    {legacy&&<div className="battery-warning"><p>Solo para una LAN de confianza. El modo tradicional ofrece menos protección que TLS. No abras puertos del router. Al terminar se solicitará volver a USB.</p><label className="battery-radio"><input type="checkbox" checked={legacyAccepted} onChange={e=>setLegacyAccepted(e.target.checked)}/> Autorizo habilitar temporalmente ADB TCP/IP en este teléfono.</label></div>}
    <h3>4. Carga de trabajo y seguridad</h3><p>Vídeo local H.264 1080p a 30 FPS en bucle, con movimiento continuo en toda la pantalla, sin elementos fijos, para reducir el desgaste desigual en paneles OLED. El reproductor temporal simula un flujo por Wi-Fi: descarga un bloque de 5 MB cada 10 segundos desde el PC (4 Mbps nominales). No utiliza Internet. Se comprueba cada bloque completo y la prueba se detiene si no se mantiene el tráfico. Si Windows solicita permiso para la red privada, autorízalo para esta prueba. La prueba no elimina el desgaste normal de la pantalla. Brillo manual del sistema al 50 % de su escala (128/255), comprobado durante la prueba; el ajuste de brillo original se restaura al terminar. Volumen multimedia general al 0 % y límites mínimo y máximo de pantalla a 60 Hz, con verificación del modo activo. Los valores originales se restauran al finalizar. Si Android no permite aplicar las condiciones, no se inicia una medición comparable. La prueba se detiene a 45 °C, si se conecta un cargador o falla la carga de trabajo. Si otra aplicación ocupa temporalmente la pantalla, se intenta recuperar el reproductor durante 45 segundos, excluyendo el tiempo afectado.</p>
    <p className="muted">Se verificará la identidad del teléfono antes de desconectar el cable. Mantén el dispositivo desbloqueado, no uses otras aplicaciones y deja libre su ventilación. No se integra una intensidad ausente ni se extrapola una capacidad sin evidencia suficiente.</p>
    {blockers.length>0?<div className="battery-warning" role="status"><strong>Requisitos pendientes para iniciar</strong><ul>{blockers.map(reason=><li key={reason}>{reason}</li>)}</ul></div>:<p role="status">{checking?"Comprobando las condiciones actuales…":legacy?"Listo: se habilitará ADB TCP/IP 5555 automáticamente al iniciar.":"Condiciones iniciales verificadas."}</p>}
    <button className="primary" disabled={starting||running} onClick={()=>void run()}><BatteryCharging size={17}/> {starting?"Verificando condiciones…":"Iniciar asistente de descarga"}</button>
   </fieldset>}
   {(running||result)&&<>
     <p role="status" className="battery-phase">{result?<><ShieldCheck size={18}/> Finalizada: {result.reason}</>:progress?.detail??"Preparando…"}</p>
     {running&&<button disabled={cancelling} onClick={cancel}>{cancelling?"Cancelando y restaurando…":"Cancelar de forma segura"}</button>}
     <div className="battery-summary">
     <Metric label="Nivel inicial / actual / objetivo" value={n(m?.initial_soc??null,"%")+" / "+n(latest?.soc??m?.final_soc,"%")+" / "+selected.end+" %"}/>
     <progress max={100} value={m?.progress_pct??0}/><Metric label="Progreso de descarga" value={n(m?.progress_pct,"%")}/>
     <Metric label="Tiempo transcurrido" value={duration(m?.elapsed_s)}/><Metric label="Interrupciones de foco / recuperación" value={(m?.focus_interruptions??0)+" / "+duration(m?.focus_recovery_s)}/><Metric label="Interrupciones ADB / recuperadas" value={(m?.adb_interruptions??0)+" / "+(m?.adb_recovered??0)}/><Metric label="Intervalos sin telemetría ADB" value={duration(m?.adb_gap_s)}/><Metric label="Tiempo excluido de la medición" value={duration(m?.excluded_s)}/><Metric label="Restante estimado" value={result?"Finalizada":m?.remaining_s==null?"Recopilando datos":duration(m.remaining_s)}/>
     <Metric label="Intensidad instantánea" value={n(latest?.current_ma,"mA")}/><Metric label="Potencia instantánea" value={n(latest?.current_ma!=null&&latest.voltage_v!=null?latest.current_ma*latest.voltage_v/1000:null,"W",2)}/>
     <Metric label="Potencia media" value={n(m?.avg_w,"W",2)}/><Metric label="Carga total medida" value={n(m?.total_charge_mah,"mAh")}/><Metric label="Carga durante trabajo verificado" value={n(m?.charge_integrated_mah,"mAh")}/><Metric label="Carga según contador" value={m?.counter_soc_derived?"No independiente (proporcional al SOC)":n(m?.charge_counter_mah,"mAh")}/>
     <Metric label="Energía total medida" value={n(m?.total_energy_wh,"Wh",3)}/><Metric label="Energía durante trabajo verificado" value={n(m?.energy_integrated_wh,"Wh",3)}/><Metric label="Energía según contador" value={n(m?.energy_counter_wh,"Wh",3)}/>
     <Metric label="Temperatura actual / máxima" value={n(latest?.temperature_c,"°C")+" / "+n(m?.temp_max_c,"°C")}/>
     <Metric label="Conexión / vídeo" value={latest?(latest.connected?"ADB conectado":"Sin muestra ADB")+" · "+(latest.workload?"Reproduciendo":"Detenido o no verificado"):"Esperando"}/><Metric label="Carga Wi-Fi" value={latest?.wifi_verified&&latest.wifi_bytes!=null&&latest.wifi_host_bytes!=null&&latest.wifi_bytes<=latest.wifi_host_bytes+65536?"Verificada (4 Mbps nominales)":"No verificada"}/><Metric label="Datos recibidos / tasa media real" value={n(m?.wifi_received_bytes==null?null:m.wifi_received_bytes/1e6,"MB",1)+" / "+n(m?.wifi_avg_mbps,"Mbps",2)}/><Metric label="Brillo manual verificado" value={latest?.brightness_verified&&latest.brightness_mode===0&&(latest.brightness_system_raw===127||latest.brightness_system_raw===128)?`${latest.brightness_system_raw}/255 (≈50 %)`:"No verificado"}/><Metric label="Frecuencia de pantalla (modo activo)" value={n(latest?.refresh_hz,"Hz")}/><Metric label="Límites de frecuencia mínimo / máximo" value={n(latest?.refresh_min_hz,"Hz")+" / "+n(latest?.refresh_peak_hz,"Hz")}/><Metric label="Volumen multimedia verificado" value={latest?.media_volume===0?"0 % (silenciado)":n(latest?.media_volume)}/>
     </div>
     <div className="battery-plots"><Chart title="Nivel de batería" unit="%" samples={samples} value={s=>s.soc} color="#42b883"/><Chart title="Intensidad de descarga" unit="mA" samples={samples} value={s=>s.current_ma} color="#5497ea"/><Chart title="Potencia" unit="W" samples={samples} value={s=>s.current_ma!=null&&s.voltage_v!=null?s.current_ma*s.voltage_v/1000:null} color="#a479ed"/><Chart title="Temperatura" unit="°C" samples={samples} value={s=>s.temperature_c} color="#e9984c"/></div>
   </>}
   {result&&<><h3>Resultados y calidad</h3>
    <Metric label="Autonomía efectiva medida (trabajo verificado)" value={duration(m?.verified_work_s)}/>
    <Metric label="Autonomía total extrapolada (100–0 %)" value={duration(m?.autonomy_extrapolated_s)}/>
    <Metric label="Capacidad experimental estimada (mediana)" value={n(m?.capacity_current_mah,"mAh",0)}/>
    <Metric label="Rango observado entre tramos" value={n(m?.capacity_range_min_mah,"mAh",0)+" – "+n(m?.capacity_range_max_mah,"mAh",0)}/>
    <Metric label="Incertidumbre temporal aproximada por tramo" value={n(m?.capacity_boundary_uncertainty_mah,"mAh",0)}/>
    <Metric label="Energía total equivalente extrapolada" value={n(m?.capacity_energy_equivalent_wh,"Wh",2)}/>
    <Metric label="Capacidad equivalente según contador" value={n(m?.capacity_counter_mah,"mAh",0)}/>
    <Metric label="Cobertura de corriente total / trabajo" value={n((m?.total_current_coverage??0)*100,"%")+" / "+n((m?.workload_coverage??0)*100,"%")}/>
    <Metric label="Tramos válidos / puntos de SOC analizados" value={(m?.blocks.length??0)+" / "+(m?.analyzed_soc_points??0)}/>
    <Metric label="Tramos rechazados / anomalías de SOC" value={(m?.rejected_blocks??0)+" / "+(m?.soc_anomalies??0)}/>
    <Metric label="Lecturas locales / cambios de intensidad observados" value={(m?.current_readings??"No disponible")+" / "+(m?.current_changes??"No disponible")}/>
    <Metric label="Diferencia entre métodos" value={n(m?.discrepancy_pct,"%")}/><Metric label="Confianza metodológica" value={m?.quality??"Insuficiente"}/>
    <p>{m?.integration_method}</p><p>{m?.estimate_basis}</p><p>{m?.counter_explanation}</p>
    <details><summary>Tramos completos de descarga ({m?.blocks.length??0})</summary>
      {m?.blocks.map(b=><div key={b.start_soc+"-"+b.end_soc+"-"+b.elapsed_s}><strong>{b.start_soc} % → {b.end_soc} % · {duration(b.elapsed_s)}</strong><Metric label="Carga consumida / capacidad equivalente" value={n(b.charge_mah,"mAh",1)+" / "+n(b.capacity_mah,"mAh",0)}/><Metric label="Energía consumida / cobertura de trabajo" value={n(b.energy_wh,"Wh",2)+" / "+n(b.workload_coverage*100,"%")}/></div>)}
    </details>
    <h3>Coherencia de las especificaciones</h3>
    {result.comparisons.map(c=><div key={c.reference}><Metric label={c.reference} value={n(c.mah,"mAh",0)}/><Metric label="Diferencia experimental" value={n(c.deviation_pct,"%")}/><Metric label="Evaluación" value={c.assessment}/>{c.corroborating_runs>0&&<Metric label="Otras pruebas comparables" value={String(c.corroborating_runs)}/>}</div>)}
    <h3>Restauración</h3><ul>{result.restoration.map((s,i)=><li key={i}>{s}</li>)}</ul><h3>Archivos guardados</h3><p>Telemetría CSV completa (guardada progresivamente; {result.sample_count.toLocaleString("es-ES")} muestras):</p><pre>{result.csv_path}</pre><p>Informe JSON resumido (sin duplicar las muestras):</p><pre>{result.json_path}</pre>{result.chart_files.length>0&&<><p>Gráficos PNG guardados junto al informe:</p><ul>{result.chart_files.map(name=><li key={name}>{name}</li>)}</ul></>}{result.chart_export_errors.length>0&&<p role="alert">{result.chart_export_errors.join(" · ")}</p>}
    <details><summary>Metodología y limitaciones</summary><p>{result.methodology}</p><p>SHA-256 del vídeo: {result.workload_hash}</p><p>SHA-256 del APK: {result.helper_hash}</p><ul>{result.limitations.map((s,i)=><li key={i}>{s}</li>)}</ul></details>
    <button onClick={()=>{setResult(null);setProgress(null);setSamples([]);void check();}}>Preparar otra prueba</button>
   </>}
   {error&&<p role="alert" className="battery-warning">{error}</p>}
 </section>;
}
