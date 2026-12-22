import { StorageBenchmarkResults, type StorageBenchmark } from "./StorageBenchmarkResults";
import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import {Smartphone,Camera,CheckCircle2,ArrowLeft,ArrowRight,Monitor, Ruler} from "lucide-react";
type Field={id:string;value:string|null};
type Profile={collected_at:string;storage_benchmark?:StorageBenchmark;observed_fields?:number;requested_fields?:number;sections:{fields:Field[]}[]};
type Kind="sensor"|"photo"|"video"|"eis";
type Capture={width:number;height:number;format:string;fps:number|null;duration_seconds:number|null;source:string};
type NominalSensor={model:string;manufacturer:string;mp:number;width:number|null;height:number|null;source:string};
type SensorObservation={index:number;models:string[];device_ids:number[];modes:[number,number][];nominal:NominalSensor[]};
type CameraContext={logical:string;physical:string;frames:number;physical_confirmed:boolean;log_source:string};
type Evidence={captures:Capture[];runtime:string|null;active_camera_ids:string[];notes:string[];processing_signals:string[];sensors?:SensorObservation[];camera_context?:CameraContext};
type CameraTiming={active_elapsed_ms:number;attempts:number;prior_unmeasured:boolean};
type CameraSummary={runtime:string[];nominal:string[];correlation:string[];alignment:string[];interpolation:string[]};
type Entry={kind:Kind;camera:string;mode:string;status:"observed"|"partial"|"skipped"|"pending";evidence?:Evidence;comparison?:string[];user_eis?:string;skip_reason?:string};
export type HardwareVerification={schema:1;profile_collected_at:string;completed_at:string;entries:Entry[];panel:{observation:string;declared:string|null;interpretation:string};diagonal:{mm:number;inches:number}|null;panel_status?:"observed"|"skipped"|"pending";diagonal_status?:"observed"|"skipped"|"pending";complete:boolean;camera_inventory?:CameraInfo[];camera_inventory_error?:string;camera_summary?:CameraSummary;camera_evidence_version?:2;camera_timing?:CameraTiming};
const names:Record<Kind,string>={sensor:"Sensores activos",photo:"Fotografía y procesamiento",video:"Resolución y FPS de vídeo",eis:"Estabilización electrónica"};
function field(p:Profile,id:string){return p.sections.flatMap(s=>s.fields).find(f=>f.id===id)?.value??null;}

type CameraInfo={id:string;parent:string;facing:string;photo:string[];photo_max:string[];video:string[];fps:number[];eis:boolean};
type CameraRequest={logical:string;physical:string;kind:Kind;width:number;height:number;fps:number;maximum:boolean};
type CameraResult={available:boolean;detail:string;evidence:Evidence|null;frames:number;eis_mode:number|null;physical_ids:string[]};
type Task={kind:Kind;camera:string;mode:string;request:CameraRequest};
const sameTask=(a:{kind:Kind;camera:string;mode:string},b:{kind:Kind;camera:string;mode:string})=>a.kind===b.kind&&a.camera===b.camera&&a.mode===b.mode;
function label(c:CameraInfo){return (c.facing==="back"?"Trasera":c.facing==="front"?"Frontal":c.facing==="external"?"Externa":"Cámara")+" · Camera2 "+c.id+(c.parent?" (física de "+c.parent+")":"");}
function dimensions(s:string){const m=s.match(/^(\d+)x(\d+)(?:@(\d+))?$/);return m?{w:Number(m[1]),h:Number(m[2]),fps:Number(m[3]??0)}:null;}
function biggest(s:string[]){return s.map(dimensions).filter((v):v is {w:number;h:number;fps:number}=>!!v&&v.w>0&&v.h>0).sort((a,b)=>b.w*b.h-a.w*a.h)[0];}
function plan(cameras:CameraInfo[]):Task[]{
 const tasks:Task[]=[];
 function add(c:CameraInfo,kind:Kind,w=0,h=0,fps=30,maximum=false){
   const mode=kind==="sensor"?"Vista previa controlada":kind==="photo"?(maximum?"Máxima resolución del sensor: ":"Máxima resolución JPEG: ")+w+" × "+h:w+" × "+h+" @ "+fps+" FPS"+(kind==="eis"?" · EIS activado":"");
   tasks.push({kind,camera:label(c),mode,request:{logical:c.parent||c.id,physical:c.parent?c.id:"",kind,width:w,height:h,fps,maximum}});
 }
 // Every exposed sensor is tested once; file-producing tests focus on one principal
 // logical rear and one front camera, not every internal stream/quality profile.
 const unique=cameras.filter((c,i)=>cameras.findIndex(x=>x.id===c.id&&x.parent===c.parent)===i);
 // Physical IDs are explicitly selected, not inferred from OEM zoom buttons.
 const logical=unique.filter(c=>!c.parent);
 const score=(c:CameraInfo)=>Math.max((biggest(c.photo)?.w??0)*(biggest(c.photo)?.h??0),(biggest(c.photo_max)?.w??0)*(biggest(c.photo_max)?.h??0));
 const principal=(facing:string)=>logical.filter(c=>c.facing===facing).sort((a,b)=>score(b)-score(a))[0];
 const primary=[principal("back"),principal("front")].filter((c):c is CameraInfo=>!!c);
 if(!primary.length&&logical.length)primary.push(logical[0]);
 const priority=[...primary,...unique.filter(c=>!!c.parent),...logical.filter(c=>!primary.includes(c))];
 const sensors=priority.filter((c,i)=>priority.findIndex(x=>x.id===c.id)===i).slice(0,8);
 for(const c of sensors)add(c,"sensor");
 for(const c of primary){
   const normal=biggest(c.photo),max=biggest(c.photo_max);
   // One maximum-quality JPEG per principal camera. A normal-mode shot is only
   // useful when it differs from the declared maximum-resolution sensor mode.
   if(normal&&max&&max.w*max.h>normal.w*normal.h){add(c,"photo",normal.w,normal.h);add(c,"photo",max.w,max.h,30,true);}
   else if(normal)add(c,"photo",normal.w,normal.h);
   else if(max)add(c,"photo",max.w,max.h,30,true);
 }
 for(const c of primary){
   const modes=c.video.map(dimensions).filter((v):v is {w:number;h:number;fps:number}=>!!v&&v.w>0&&v.h>0&&v.w>=v.h);
   const rates=new Set(c.fps);
   const supports=(m:{fps:number},fps:number)=>rates.has(fps)&&(!m.fps||m.fps>=fps-1);
   const choose=(height:number)=>modes.find(v=>v.h===height&&v.w===Math.round(height*16/9))??modes.filter(v=>v.h===height&&v.w>=Math.round(height*1.6)&&v.w<=Math.round(height*2)).sort((a,b)=>b.w-a.w)[0];
   let chosen=0;
   if(c.facing==="front"&&primary.some(x=>x.facing==="back")){
     const top=[...modes].sort((a,b)=>b.w*b.h-a.w*a.h).find(v=>supports(v,30)||supports(v,60));
     if(top)add(c,"video",top.w,top.h,supports(top,60)?60:30);
     continue;
   }
   for(const height of [1080,1440,2160]){
     const m=choose(height)??(height===1440?modes.find(v=>v.w===2048&&v.h===1080):undefined);if(!m)continue;
     // 1080p 30 and 60 are separately useful; higher common modes get their
     // highest standard (30/60) cadence, not every HAL frame-rate combination.
     const candidates=height===1080?[30,60]:[supports(m,60)?60:30];
     for(const f of candidates)if(supports(m,f)){
       add(c,height===1080&&f===30&&c.eis?"eis":"video",m.w,m.h,f);chosen++;
     }
   }
   if(!chosen){
     const top=[...modes].sort((a,b)=>b.w*b.h-a.w*a.h).find(v=>supports(v,30)||supports(v,60));
     if(top)add(c,"video",top.w,top.h,supports(top,60)?60:30);
   }else{
     // Include an exceptional maximum above UHD once, if it is exposed.
     const extreme=[...modes].filter(v=>v.h>2160).sort((a,b)=>b.w*b.h-a.w*a.h).find(v=>supports(v,30)||supports(v,60));
     if(extreme)add(c,"video",extreme.w,extreme.h,supports(extreme,60)?60:30);
   }
 }
 return tasks;
}
// Combine only evidence generated in this phase, not static camera IDs or library names.
export function summarizeCameraEvidence(entries:Entry[],profile?:Profile):CameraSummary{
 const runtime=new Set<string>(),nominal=new Set<string>(),correlation=new Set<string>(),alignment=new Set<string>(),interpolation=new Set<string>();
 const byIndex=new Map<number,Set<string>>(),specs=new Map<string,NominalSensor>();
 const firmware=(profile?field(profile,"camera_firmware_models")??"":"").split("\n");
 for(const e of entries)for(const s of e.evidence?.sensors??[]){
   const models=byIndex.get(s.index)??new Set<string>();s.models.forEach(m=>models.add(m));byIndex.set(s.index,models);
   for(const n of s.nominal)specs.set(n.model,n);
 }
 for(const [index,models] of byIndex){
   if(!models.size)continue;
   runtime.add("Índice HAL del fabricante "+index+": "+[...models].join(" / ")+(models.size>1?" · identificación cambiante, no se asigna a una cámara":" · registrado durante las pruebas de cámara"));
   for(const model of models){
     const n=specs.get(model);
     nominal.add(n?model+" · "+n.manufacturer+" · "+n.mp+" Mpx nominales"+(n.width&&n.height?" · "+n.width+" × "+n.height:"")+"\nFuente: "+n.source:model+" · sin ficha en catálogo");
   }
 }
 for(const e of entries){
   const ev=e.evidence,ctx=ev?.camera_context;if(!ev||!ctx||ctx.frames<=0)continue;
   const active=(ev.sensors??[]).filter(s=>s.modes.length>0);
   const name="Camera2 "+ctx.logical+(ctx.physical?" / física "+ctx.physical:"")+" · "+names[e.kind]+" · "+e.mode;
   for(const s of active){
     const models=byIndex.get(s.index);
     const model=models?.size===1?[...models][0]:null;
     const modes=s.modes.map(([w,h])=>w+" × "+h).join(", ");
     correlation.add(name+": índice HAL "+s.index+(model?" · "+model:" · modelo no determinado")+" · recortes "+modes+" · "+ctx.log_source+(model&&firmware.some(l=>l.split(":")[0].trim().toUpperCase()===model)?" · corroborado por biblioteca específica del firmware":""));
   }
   const candidate=active.length===1?active[0]:null;
   const models=candidate?byIndex.get(candidate.index):undefined;
   const model=models?.size===1?[...models][0]:null;
   const associated=!!model&&!!candidate&&(!ctx.physical||ctx.physical_confirmed);
   if(associated)alignment.add(name+": "+model+" (correlación temporal: único índice HAL con recorte observado; no equivale a identidad física garantizada)");
   else if(active.length)alignment.add(name+": "+(active.length>1?"varios índices activos; asignación individual no concluyente":ctx.physical&&!ctx.physical_confirmed?"salida física no confirmada":"modelo no determinado sin ambigüedad"));
   if(e.kind!=="photo")continue;
   for(const c of ev.captures){
     if(!c.source.startsWith("Archivo:")||!c.width||!c.height)continue;
     const mp=c.width*c.height/1e6;
     const n=associated&&model?specs.get(model):undefined;
     const limit=n?(n.width&&n.height?n.width*n.height/1e6:n.mp):null;
     const prefix=name+" · archivo "+c.width+" × "+c.height+" ("+mp.toFixed(2)+" Mpx)";
     if(limit===null||!n){interpolation.add(prefix+" · no se puede evaluar interpolación sin correlación y resolución nominal del sensor.");continue;}
     if(mp>limit*1.05)interpolation.add(prefix+" · supera los "+n.mp+" Mpx nominales de "+n.model+": indicio de interpolación/escalado; no prueba de calidad.");
     else if(mp<limit*.55)interpolation.add(prefix+" · inferior a los "+n.mp+" Mpx nominales de "+n.model+": compatible con binning, recorte o escalado; mecanismo no demostrado.");
     else interpolation.add(prefix+" · compatible con la resolución nominal de "+n.model+"; no demuestra lectura nativa.");
     const maxCrop=Math.max(...(candidate?.modes??[]).map(([w,h])=>w*h));
     if(maxCrop>0&&c.width*c.height>maxCrop*1.05)interpolation.add(prefix+" · supera el mayor recorte registrado ("+(maxCrop/1e6).toFixed(2)+" Mpx); posible escalado o modo de lectura no registrado.");
   }
 }
 return {runtime:[...runtime],nominal:[...nominal],correlation:[...correlation],alignment:[...alignment],interpolation:[...interpolation]};
}
type SheetField={id:string;label:string;source:string;value:string|null;status:"observed"|"derived"|"unsupported"|"unavailable";note?:string};
type SheetProfile={collected_at:string;observed_fields:number;requested_fields:number;sections:{id:string;title:string;fields:SheetField[]}[]};
export function enrichTechnicalProfile<P extends SheetProfile>(profile:P,verification:HardwareVerification|null):P{
 if(!verification||verification.profile_collected_at!==profile.collected_at)return profile;
 const s=verification.camera_summary??summarizeCameraEvidence(verification.entries);
 const rows:[string,string,string[]][]=[
   ["camera_runtime_identification","Identificación de sensores mediante el controlador en ejecución",s.runtime],
   ["sensor_nominal_resolution","Sensores en ejecución: fabricante y resolución nominal",s.nominal],
   ["sensor_evidence_correlation","Correlación de sensores fotográficos",s.correlation],
   ["camera_model_alignment","Correspondencia probable entre Camera2 y sensores",s.alignment],
   ["photo_interpolation","Análisis de interpolación y procesamiento fotográfico",s.interpolation]
 ];
 const sections=profile.sections.map(section=>{
   if(section.id!=="cameras")return section;
   const fields=[...section.fields];
   for(const [id,label,lines] of rows){
      if(!lines.length)continue;
      const i=fields.findIndex(f=>f.id===id),old=fields[i];
      const value=[...(old?.value?[old.value]:[]),...lines.filter(l=>!old?.value?.includes(l))].join("\n");
      const next:SheetField={id,label:old?.label??label,source:"Cámara · Camera2 + registros del controlador + catálogo"+(old?.value?" · también evidencia del inventario automatizado":""),value,status:"derived",note:"Identificación y correlación con grados de confianza; las dimensiones del archivo no demuestran calidad de imagen."};
      if(i>=0)fields[i]=next;else fields.push(next);
   }
   return {...section,fields};
 });
 const fields=sections.flatMap(s=>s.fields);
 return {...profile,sections,observed_fields:fields.filter(f=>f.value!==null).length,requested_fields:fields.length};
}
function compare(ev:Evidence,kind:Kind,mode:string):string[]{
 const out:string[]=[];
 for(const c of ev.captures){
  if(!c.source.startsWith("Archivo:")||!c.width||!c.height)continue;
  const pixels=c.width*c.height;const expected=mode.match(/(\d+)\s*×\s*(\d+)(?:\s*@\s*(\d+)\s*FPS)?/);
  if(expected){const match=(c.width===Number(expected[1])&&c.height===Number(expected[2]))||(c.height===Number(expected[1])&&c.width===Number(expected[2]));out.push(match?"La resolución del archivo coincide con el modo indicado (independientemente de la orientación).":"La resolución del archivo no coincide con el modo indicado.");if(expected[3]&&c.fps!=null){const target=Number(expected[3]);out.push(Math.abs(c.fps-target)<=Math.max(1,target*.05)?"FPS medios compatibles con el modo indicado.":"FPS medios diferentes del modo indicado; puede deberse a frecuencia variable.");}}
  if(kind!=="photo")continue;
  out.push("Salida del archivo: "+(pixels/1e6).toFixed(2)+" Mpx ("+c.width+" × "+c.height+").");

 }
 return out;
}
export function formatHardwareDuration(ms:number):string{
 const seconds=Math.round(Math.max(0,ms)/100)/10;
 const mins=Math.floor(seconds/60);
 const rest=seconds-mins*60;
 return (mins?mins+" min ":"")+rest.toLocaleString("es-ES",{minimumFractionDigits:0,maximumFractionDigits:1})+" s";
}
export function cameraTimingLabel(value:HardwareVerification|null):string{
 if(!value)return "Pendiente";
 const t=value.camera_timing;
 if(!t)return "No medido (informe anterior)";
 if(t.attempts===0)return t.prior_unmeasured?"No medido en los intentos anteriores":"Sin pruebas ejecutadas";
 return formatHardwareDuration(t.active_elapsed_ms)+" · "+t.attempts+(t.attempts===1?" intento":" intentos")+(t.prior_unmeasured?" · medición parcial (intentos anteriores sin cronometraje)":"");
}
export function hardwareCollectionTimings(staticMs:number,verification:HardwareVerification|null,storageMs?:number){
 const t=verification?.camera_timing;
 return {static_collection_ms:staticMs,active_storage_ms:storageMs??null,active_camera_ms:t&&(!t.prior_unmeasured||t.attempts>0)?t.active_elapsed_ms:null,active_camera_attempts:t?.attempts??null,active_camera_timing_partial:t?.prior_unmeasured??(verification!==null),active_camera_timing_status:!verification?"pending":!t?"not_measured":t.prior_unmeasured?"partial":"measured"};
}
export function VerificationResults({value}:{value:HardwareVerification}){
 return <div className="hardware-results"><h3>Cámara</h3><div className="observation"><span title="Incluye captura, vídeo, análisis y operaciones de cada intento; excluye los intervalos en pausa y las comprobaciones manuales.">Tiempo de recopilación</span><strong>{cameraTimingLabel(value)}</strong></div><p className="muted">{value.entries.filter(e=>e.status==="observed").length} pasos con evidencias directas · {value.entries.filter(e=>e.status==="partial").length} parciales · {value.entries.filter(e=>e.status==="skipped").length} omitidos · {value.entries.filter(e=>e.status==="pending").length} sin comprobar · {value.complete?"Asistente finalizado":"Asistente interrumpido"}</p>
 {value.camera_summary&&Object.entries(value.camera_summary).map(([key,lines])=>lines.length>0&&<details className="check-result" key={key}><summary><strong>{({runtime:"Sensores identificados",nominal:"Resolución nominal",correlation:"Modos de lectura observados",alignment:"Correspondencia Camera2",interpolation:"Interpolación y procesamiento"} as Record<string,string>)[key]}</strong></summary>{lines.map((l,i)=><p key={i}>{l}</p>)}</details>)}
 {value.entries.map((e,i)=><details className="check-result" key={i}><summary><strong>{names[e.kind]} · {e.camera} · {e.mode}</strong><span className="check-status">{e.status==="observed"?"Evidencia directa":e.status==="partial"?"Parcial":e.status==="pending"?"Sin comprobar":"Omitido"}</span></summary>
 {e.skip_reason&&<p>{e.skip_reason}</p>}{e.user_eis&&<p>EIS: {e.user_eis} (indicación del usuario).</p>}{e.evidence?.active_camera_ids.length? <p>Identificadores de clientes activos: {e.evidence.active_camera_ids.join(", ")}</p>:null}
 {e.evidence?.runtime&&<pre>{e.evidence.runtime}</pre>}{e.evidence?.captures.map((c,j)=><p key={j}>{c.width&&c.height?c.width+" × "+c.height:"Dimensiones no disponibles"} · {c.format}{c.fps!=null?" · "+c.fps.toFixed(2)+" FPS medios":""}{c.duration_seconds!=null?" · "+c.duration_seconds.toFixed(2)+" s":""}<br/><small>{c.source}</small></p>)}
 {e.evidence?.processing_signals.map(s=><p key={s}>{s}</p>)}{e.comparison?.map(s=><p key={s}>{s}</p>)}{e.evidence?.notes.map(s=><p className="muted" key={s}>{s}</p>)}</details>)}
 <div className="observation"><span>Tecnología de pantalla · observación visual</span><strong>{value.panel_status==="skipped"?"Omitida por el usuario":value.panel.interpretation}</strong></div>{value.panel.declared&&<p className="muted">Identificación automatizada: {value.panel.declared}</p>}
 <div className="observation"><span>Diagonal física</span><strong>{value.diagonal?value.diagonal.mm.toFixed(1)+" mm / "+value.diagonal.inches.toFixed(2)+"″" :value.diagonal_status==="skipped"?"Omitida por el usuario":"No medida"}</strong></div></div>;
}


type ResolutionStatus="observed"|"skipped"|"pending";
function userMode(t:Task){
 if(t.kind==="sensor")return "Vista previa controlada";
 if(t.kind==="photo")return (t.request.width*t.request.height/1e6).toFixed(1)+" Mpx ("+t.request.width+" × "+t.request.height+")";
 const h=Math.min(t.request.width,t.request.height);
 return (h===2160?"4K UHD":h===1440?"2K/QHD":h===1080?"Full HD":h===4320?"8K":h+"p")+" · "+t.request.fps+" FPS"+(t.kind==="eis"?" · EIS activado":"");
}
function evidenceSummary(e:Entry){
 if(e.status==="skipped")return "Prueba omitida. No se cuenta como verificada.";
 if(e.kind==="sensor")return e.status==="observed"?"Camera2 entregó fotogramas de la cámara solicitada.":"No se pudo confirmar de forma concluyente la salida solicitada.";
 if(e.kind==="eis")return "Se comprobó la grabación y el estado de estabilización que devuelve Camera2. No mide la eficacia de EIS.";
 return e.status==="observed"?"Archivo analizado y evidencia directa registrada.":"Comprobación parcial: no se pudo confirmar el modo solicitado.";
}
type WizardProps={cameraOnly?:boolean;onAbort?:()=>void;adbPath:string;serial:string;profile:Profile;previous:HardwareVerification|null;onCheckpoint:(result:HardwareVerification)=>void;onClose:(result:HardwareVerification)=>void};
export function HardwareWizard(props:WizardProps){
 const [inventory,setInventory]=useState<CameraInfo[]|null>(null),[error,setError]=useState(""),[loading,setLoading]=useState(true);
 const started=useRef(false);
 async function prepare(){
   setLoading(true);setError("");
   try{setInventory(await invoke<CameraInfo[]>("hardware_camera_inventory",{adbPath:props.adbPath,serial:props.serial}));}
   catch(e){setError(String(e));}finally{setLoading(false);}
 }
 useEffect(()=>{const timer=window.setTimeout(()=>{if(!started.current){started.current=true;void prepare();}},0);return()=>window.clearTimeout(timer);},[]);
 if(inventory!==null)return <GuidedWizard {...props} inventory={inventory} inventoryError={error} initiallyInstalled={!error}/>;
 return <section className="panel battery-wizard hardware-wizard guided-hardware"><div className="section-title"><h2><Smartphone size={19}/> Auditoría de hardware</h2></div><div className="guided-phase">{!props.cameraOnly&&<span><CheckCircle2 size={16}/> Almacenamiento</span>}<strong>Cámara · Preparar auxiliar Camera2</strong></div><article className="guided-card"><h3>{loading?"Identificando cámaras accesibles":"No se pudo preparar Camera2"}</h3><p>Se instala temporalmente el auxiliar para consultar los objetivos reales que Android permite abrir. Mantén el teléfono desbloqueado. No se toman fotos ni vídeos durante la enumeración.</p>{loading?<progress/>:<><p role="alert">{error}</p><button className="primary" onClick={()=>void prepare()}>Reintentar</button>{props.cameraOnly?<button onClick={props.onAbort}>Volver sin cambios</button>:<button onClick={()=>setInventory([])}>Saltar comprobaciones de cámara</button>}</>}</article></section>;
}
function GuidedWizard({adbPath,serial,profile,onClose,previous,onCheckpoint,inventory,inventoryError,initiallyInstalled,cameraOnly,onAbort}:WizardProps&{inventory:CameraInfo[];inventoryError:string;initiallyInstalled:boolean}){
 const initialPrevious=useRef(previous).current;
 const tasks=useRef(plan(inventory)).current;
 const restored=cameraOnly?[]:initialPrevious?.entries.filter(e=>e.status!=="pending"&&(initialPrevious?.camera_evidence_version===2||e.status==="skipped"||!!e.evidence?.camera_context))??[];
 const initialPanel:ResolutionStatus=initialPrevious?.panel_status??(initialPrevious?.panel.observation&&initialPrevious.panel.observation!=="No comprobado"?"observed":"pending");
 const initialDiagonal:ResolutionStatus=initialPrevious?.diagonal_status??(initialPrevious?.diagonal?"observed":"pending");
 const firstPending=tasks.findIndex(t=>!restored.some(e=>sameTask(e,t)));
 const [entries,setEntries]=useState<Entry[]>(restored);
 const [cameraTiming,setCameraTiming]=useState<CameraTiming>(()=>(cameraOnly?undefined:initialPrevious?.camera_timing)??{active_elapsed_ms:0,attempts:0,prior_unmeasured:!cameraOnly&&!!initialPrevious?.entries.some(e=>e.status!=="pending")});
 const [index,setIndex]=useState(firstPending>=0?firstPending:cameraOnly?tasks.length:initialPanel==="pending"?tasks.length:initialDiagonal==="pending"?tasks.length+1:tasks.length+2);
 const [busy,setBusy]=useState(false),[error,setError]=useState(""),[retrying,setRetrying]=useState(false),[installed,setInstalled]=useState(initiallyInstalled);
 const [running,setRunning]=useState(false),[skipping,setSkipping]=useState(false),[pausing,setPausing]=useState(false);
 const runningRef=useRef(false),pauseRef=useRef(false),activeOp=useRef<{id:string;skip:boolean}|null>(null),counter=useRef(0);
 const [pattern,setPattern]=useState(false),[panel,setPanel]=useState(initialPrevious?.panel.observation??"No comprobado"),[panelStatus,setPanelStatus]=useState<ResolutionStatus>(initialPanel);
 const [mm,setMm]=useState(initialPrevious?.diagonal?.mm.toString()??""),[unit,setUnit]=useState("mm"),[diagonalStatus,setDiagonalStatus]=useState<ResolutionStatus>(initialDiagonal);
 const [confirmedDiagonal,setConfirmedDiagonal]=useState<HardwareVerification["diagonal"]>(initialPrevious?.diagonal??null);
 const [panelChoice,setPanelChoice]=useState(initialPrevious?.panel.observation??"No comprobado");
 const task=tasks[index],entry=task?[...entries].reverse().find(e=>sameTask(e,task)):undefined;
 const reviewIndex=tasks.length+(cameraOnly?0:2);
 const panelStep=!cameraOnly&&index===tasks.length,diagonalStep=!cameraOnly&&index===tasks.length+1,review=index===reviewIndex;
 const total=reviewIndex,pending=tasks.filter(t=>!entries.some(e=>sameTask(e,t)));
 const resolved=tasks.length-pending.length+(cameraOnly?0:(panelStatus!=="pending"?1:0)+(diagonalStatus!=="pending"?1:0));
 const numeric=Number(mm.replace(",","."))*(unit==="in"?25.4:1);
 const diag=mm.trim()&&Number.isFinite(numeric)&&numeric>=20&&numeric<=1000?{mm:numeric,inches:numeric/25.4}:null;
 const result=(complete:boolean):HardwareVerification=>({schema:1,camera_timing:cameraTiming,camera_evidence_version:2,camera_summary:summarizeCameraEvidence(entries,profile),profile_collected_at:profile.collected_at,completed_at:new Date().toISOString(),entries:[...entries,...pending.map(t=>({kind:t.kind,camera:t.camera,mode:t.mode,status:"pending" as const}))],panel:{observation:panel,declared:field(profile,"panel_technology"),interpretation:panel==="Negro apagado, sin resplandor"?"Compatible con pantalla autoemisiva (OLED/AMOLED); no demuestra la tecnología exacta.":panel==="Resplandor en negro"?"Resplandor observado; compatible con retroiluminación, no concluyente.":"No verificado visualmente."},diagonal:diagonalStatus==="observed"?confirmedDiagonal:null,panel_status:panelStatus,diagonal_status:diagonalStatus,complete:complete&&resolved===total&&panelStatus!=="pending"&&diagonalStatus!=="pending",camera_inventory:inventory,...(inventoryError?{camera_inventory_error:inventoryError}:{})});
 const key=JSON.stringify([entries,panel,panelStatus,diagonalStatus,confirmedDiagonal,inventory,cameraTiming]);
 const last=useRef(key);
 useEffect(()=>{if(last.current!==key){last.current=key;onCheckpoint(result(false));}},[key]);
 function position(n:number){setIndex(Math.max(0,Math.min(reviewIndex,n)));setError("");setRetrying(false);}
 async function stopCamera(){try{await invoke("hardware_camera_stop");setInstalled(false);return true;}catch(e){setError(String(e));return false;}}
 async function removePattern(){if(!pattern)return true;try{await invoke("hardware_pattern_stop");setPattern(false);return true;}catch(e){setError(String(e));return false;}}
 async function move(n:number){
   setBusy(true);setError("");
   try{if(!await removePattern())return;if(n>=tasks.length&&!await stopCamera())return;position(n);}
   finally{setBusy(false);}
 }
 function next(){void move(index+1);}
 async function close(complete:boolean){setBusy(true);try{if(await removePattern()&&await stopCamera()){if(cameraOnly&&!entries.length){onAbort?.();}else onClose(result(complete||!!initialPrevious?.complete));}else setBusy(false);}catch(e){setError(String(e));setBusy(false);}}
 function saveEntry(e:Entry){setEntries(old=>[...old.filter(x=>!sameTask(x,e)),e]);setRetrying(false);}
 function afterCameras(){return cameraOnly?reviewIndex:panelStatus==="pending"?tasks.length:diagonalStatus==="pending"?tasks.length+1:tasks.length+2;}
 async function runSequence(repeat?:number){
   if(runningRef.current)return;
   runningRef.current=true;pauseRef.current=false;setPausing(false);setRunning(true);setBusy(true);setError("");setRetrying(false);
   let working=[...entries];
   const todo=repeat===undefined?tasks.map((t,i)=>({t,i})).filter(({t})=>!working.some(e=>sameTask(e,t))):[{t:tasks[repeat],i:repeat}];
   function commit(e:Entry){working=[...working.filter(x=>!sameTask(x,e)),e];setEntries([...working]);}
   try{
     if(todo.length&&!installed){await invoke("hardware_camera_inventory",{adbPath,serial});setInstalled(true);}
     for(const {t,i} of todo){
       if(pauseRef.current)break;
       position(i);
       const op={id:Date.now().toString(36)+"-"+(++counter.current),skip:false};activeOp.current=op;
       const base={kind:t.kind,camera:t.camera,mode:t.mode};
       const testStarted=performance.now();
       try{
         const r=await invoke<CameraResult>("hardware_camera_test",{adbPath,serial,request:t.request,operationId:op.id});
         if(op.skip){commit({...base,status:"skipped",skip_reason:"Prueba saltada por el usuario."});continue;}
         if(!r.available||!r.evidence){commit({...base,status:"partial",comparison:[r.detail]});continue;}
         const ev=r.evidence,comparison=compare(ev,t.kind,t.mode);
         const physicalMismatch=!!t.request.physical&&!r.physical_ids.includes(t.request.physical);
         const modeMismatch=comparison.some(c=>c.startsWith("La resolución del archivo no coincide")||c.startsWith("FPS medios diferentes"));
         const direct=t.kind==="sensor"?r.frames>0&&!physicalMismatch:ev.captures.some(c=>c.source.startsWith("Archivo:"));
         if(t.kind==="eis")comparison.push(r.eis_mode===1?"Camera2 confirma EIS ON en CaptureResult. No mide la eficacia.":"El resultado de captura no confirma EIS ON.");
         commit({...base,status:direct&&!modeMismatch&&(t.kind!=="eis"||r.eis_mode===1)?"observed":"partial",evidence:ev,comparison});
       }catch(e){
         if(op.skip)commit({...base,status:"skipped",skip_reason:"Prueba saltada por el usuario."});
         else{setError("Secuencia pausada: "+String(e));return;}
       }finally{
         const elapsed=Math.max(0,Math.round(performance.now()-testStarted));
         setCameraTiming(previous=>({...previous,active_elapsed_ms:previous.active_elapsed_ms+elapsed,attempts:previous.attempts+1}));
         activeOp.current=null;setSkipping(false);
       }
       // Allow the browser to paint progress and persist the checkpoint between tests.
       await new Promise<void>(resolve=>window.setTimeout(resolve,0));
     }
     const nextPending=tasks.findIndex(t=>!working.some(e=>sameTask(e,t)));
     if(repeat!==undefined){position(repeat);return;}
     if(nextPending>=0){position(nextPending);}
     else if(await stopCamera()){position(afterCameras());}
   }catch(e){setError("Secuencia pausada: "+String(e));}
   finally{activeOp.current=null;runningRef.current=false;setSkipping(false);setPausing(false);setRunning(false);setBusy(false);}
 }
 function skipCamera(){
   if(runningRef.current){const op=activeOp.current;if(!op||op.skip)return;op.skip=true;setSkipping(true);void invoke("hardware_camera_cancel",{serial,operationId:op.id}).catch(()=>{/* The current result will still be discarded. */});return;}
   if(!task)return;
   if(!entry||retrying)saveEntry({kind:task.kind,camera:task.camera,mode:task.mode,status:"skipped",skip_reason:"Prueba saltada por el usuario."});
   const i=tasks.findIndex(t=>!sameTask(t,task)&&!entries.some(e=>sameTask(e,t)));
   void move(i>=0?i:afterCameras());
 }
 function pauseSequence(){pauseRef.current=true;setPausing(true);}
 async function showPattern(){setBusy(true);setError("");try{if(!await stopCamera())return;await invoke("hardware_pattern_start",{adbPath,serial});setPattern(true);}catch(e){setError(String(e));}finally{setBusy(false);}}
 async function finishPanel(skip=false){setBusy(true);try{if(await removePattern()&&await stopCamera()){setPanel(skip?"No comprobado":panelChoice);setPanelStatus(skip?"skipped":"observed");position(diagonalStatus==="pending"?tasks.length+1:tasks.length+2);}}finally{setBusy(false);}}
 function finishDiagonal(skip=false){if(!skip&&!diag)return;setDiagonalStatus(skip?"skipped":"observed");setConfirmedDiagonal(skip?null:diag);if(skip)setMm("");position(index+1);}
 const kindTitle=task?({sensor:"Identificar sensor activo",photo:"Comprobar resolución fotográfica máxima",video:"Comprobar modo habitual de vídeo",eis:"Comprobar vídeo y estabilización electrónica"} as const)[task.kind]:"";
 return <section className="panel battery-wizard hardware-wizard guided-hardware">
   <div className="section-title"><h2><Smartphone size={19}/> Auditoría de hardware</h2><button disabled={busy} onClick={()=>void close(false)}>Guardar y salir</button></div>
   <div className="guided-phase">{!cameraOnly&&<span><CheckCircle2 size={16}/> Almacenamiento</span>}<strong>Cámara</strong></div>
   {!cameraOnly&&profile.storage_benchmark&&<StorageBenchmarkResults value={profile.storage_benchmark}/>}
   <div className="guided-progress"><span>{review?"Resumen final":task?"Cámaras · ejecución automática":"Verificación de pantalla"}</span><span>{resolved}/{total} completadas u omitidas</span></div><progress max={total} value={resolved}/><p className="muted">Plan reducido: {tasks.filter(t=>t.kind==="sensor").length} objetivos, {tasks.filter(t=>t.kind==="photo").length} fotografías, {tasks.filter(t=>t.kind==="video"||t.kind==="eis").length} grabaciones{cameraOnly?".":" y 2 comprobaciones de pantalla."} Se conserva el inventario completo sin probar todos sus modos.</p>
   {error&&<p className="battery-warning" role="alert">{error}</p>}
   {inventoryError&&<p className="muted">Cámara no verificada: {inventoryError}</p>}
   {task&&<article className="guided-card"><div className="guided-heading"><Camera size={28}/><div><h3>{running?"Pruebas automáticas de cámara en curso":"Comprobación automática de cámaras"}</h3><p>{tasks.length-pending.length} de {tasks.length} pruebas resueltas · {pending.length} pendientes</p><p className="muted">Tiempo acumulado de intentos finalizados: {formatHardwareDuration(cameraTiming.active_elapsed_ms)}{cameraTiming.prior_unmeasured?" (medición parcial)":""}</p></div></div>
     {running?<><p role="status"><strong>{kindTitle}</strong> · {task.camera} · {userMode(task)}</p><p>Mantén el teléfono desbloqueado. Las pruebas se ejecutan una tras otra sin que tengas que pulsar ningún botón.</p><div className="guided-actions"><button disabled={skipping} onClick={skipCamera}>{skipping?"Saltando…":"Saltar prueba actual"}</button><button disabled={pausing} onClick={pauseSequence}>{pausing?"Pausando al terminar…":"Pausar al terminar esta prueba"}</button></div></>:<>
       {pending.length>0?<><p>El auxiliar seleccionará los objetivos, hará las fotografías y grabará los vídeos previstos. No necesitas tocar el móvil ni cambiar de cámara.</p><p>Mantén el teléfono desbloqueado y procura que ambas cámaras apunten a escenas no privadas. Se crearán archivos temporales sin sonido para las pruebas de vídeo.</p></>:<p>Todas las pruebas de cámara están resueltas. {cameraOnly?"Revisa los resultados.":"Revisa los resultados o pasa a la comprobación física de pantalla."}</p>}
       <div className="guided-actions"><button className="primary" disabled={busy} onClick={()=>void runSequence()}>{pending.length?(pending.length===tasks.length?"Iniciar ":"Reanudar ")+pending.length+" pruebas automáticas":cameraOnly?"Ver resultados":"Pasar a la verificación de pantalla"} <ArrowRight size={17}/></button>{entry&&<button disabled={busy} onClick={()=>void runSequence(index)}>Repetir prueba seleccionada</button>}</div>
     </>}
     {entries.length>0&&<details><summary>Resultados de cámara ({entries.length})</summary>{entries.map((e,i)=><details className="check-result" key={i}><summary>{names[e.kind]} · {e.camera} · {e.mode} · {e.status==="observed"?"Verificada":e.status==="partial"?"Parcial":"Omitida"}</summary><p>{evidenceSummary(e)}</p>{e.comparison?.map((n,j)=><p key={j}>{n}</p>)}{e.evidence?.notes.map((n,j)=><p key={j}>{n}</p>)}</details>)}</details>}
   </article>}
   {panelStep&&<article className="guided-card"><div className="guided-heading"><Monitor size={28}/><div><h3>Comprobar la tecnología de pantalla</h3><p>Patrón negro y un pequeño cuadrado blanco</p></div></div>
     {panelStatus!=="pending"&&!pattern&&!retrying?<><p>Resultado anterior: {panelStatus==="skipped"?"Omitida":panel}</p><div className="guided-actions"><button className="primary" disabled={busy} onClick={next}>Continuar <ArrowRight size={17}/></button><button disabled={busy} onClick={()=>{setRetrying(true);setPanelChoice("No comprobado");}}>Repetir prueba</button></div></>:<>
       {!pattern?<><p>Prepara una habitación oscura. Al iniciar aparecerá un patrón a pantalla completa en el móvil.</p><button className="primary" disabled={busy} onClick={()=>void showPattern()}>{busy?"Preparando patrón…":"Mostrar patrón en el teléfono"} <ArrowRight size={17}/></button></>:<>
         <h4>Observa la parte negra de la pantalla</h4><p>Comprueba si la zona negra emite luz y selecciona lo que ves.</p><div className="guided-choices">{["Negro apagado, sin resplandor","Resplandor en negro","Resultado dudoso"].map(choice=><label key={choice}><input type="radio" name="panel-observation" checked={panelChoice===choice} onChange={()=>setPanelChoice(choice)}/>{choice}</label>)}</div>
         <button className="primary" disabled={busy||panelChoice==="No comprobado"} onClick={()=>void finishPanel()}>Confirmar y continuar <ArrowRight size={17}/></button>
       </>}
     </>}
   </article>}
   {diagonalStep&&<article className="guided-card"><div className="guided-heading"><Ruler size={28}/><div><h3>Medir la diagonal de la pantalla</h3><p>Medición física de la superficie activa</p></div></div>
     {diagonalStatus!=="pending"&&!retrying?<><p>{diagonalStatus==="observed"&&confirmedDiagonal?confirmedDiagonal.mm.toFixed(1)+" mm · "+confirmedDiagonal.inches.toFixed(2)+" pulgadas":"Medición omitida"}</p><div className="guided-actions"><button className="primary" onClick={next}>Continuar <ArrowRight size={17}/></button><button onClick={()=>{setRetrying(true);setUnit("mm");setMm(confirmedDiagonal?.mm.toString()??"");}}>Repetir medición</button></div></>:<>
       <p>Con una regla mide la zona activa de esquina a esquina, sin incluir el marco.</p><div className="hardware-fields"><label>Medida<input inputMode="decimal" value={mm} placeholder="Ej. 170" onChange={e=>setMm(e.target.value)}/></label><label>Unidad<select value={unit} onChange={e=>setUnit(e.target.value)}><option value="mm">Milímetros</option><option value="in">Pulgadas</option></select></label></div>{diag?<p>{diag.mm.toFixed(1)} mm · {diag.inches.toFixed(2)} pulgadas</p>:mm&&<p role="alert">Introduce una medida válida.</p>}<button className="primary" disabled={!diag} onClick={()=>finishDiagonal()}>Confirmar medida y continuar <ArrowRight size={17}/></button>
     </>}
   </article>}
   {review&&<article className="guided-card"><h3>Resultados de la auditoría</h3><VerificationResults value={result(true)}/>{resolved<total?<button className="primary" onClick={()=>{const i=tasks.findIndex(t=>!entries.some(e=>sameTask(e,t)));position(i>=0?i:panelStatus==="pending"?tasks.length:tasks.length+1);}}>Ir a la siguiente prueba pendiente</button>:<button className="primary" disabled={busy} onClick={()=>void close(true)}><CheckCircle2 size={17}/> {cameraOnly?"Finalizar y guardar prueba de cámara":"Finalizar y guardar auditoría"}</button>}</article>}
   <div className="guided-navigation"><button disabled={busy||index===0} onClick={()=>void move(index-1)}><ArrowLeft size={17}/> Anterior</button>{!review&&!running&&<button disabled={busy} onClick={()=>task?skipCamera():panelStep?void finishPanel(true):finishDiagonal(true)}>Saltar prueba <ArrowRight size={17}/></button>}</div>
 </section>;
}
