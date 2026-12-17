import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import {Smartphone,Camera,Video,CheckCircle2} from "lucide-react";
type Field={id:string;value:string|null};
type Profile={collected_at:string;sections:{fields:Field[]}[]};
type Kind="sensor"|"photo"|"video"|"eis";
type Capture={width:number;height:number;format:string;fps:number|null;duration_seconds:number|null;source:string};
type Evidence={captures:Capture[];runtime:string|null;active_camera_ids:string[];notes:string[];processing_signals:string[]};
type Baseline={launch_note:string;[key:string]:unknown};
type Entry={kind:Kind;camera:string;mode:string;status:"observed"|"partial"|"skipped"|"pending";evidence?:Evidence;comparison?:string[];user_eis?:string};
export type HardwareVerification={schema:1;profile_collected_at:string;completed_at:string;entries:Entry[];panel:{observation:string;declared:string|null;interpretation:string};diagonal:{mm:number;inches:number}|null;complete:boolean};
const names:Record<Kind,string>={sensor:"Sensores activos",photo:"Fotografía y procesamiento",video:"Resolución y FPS de vídeo",eis:"Estabilización electrónica"};
const instructions:Record<Kind,string>={sensor:"Selecciona el objetivo indicado y mantenlo abierto en la vista previa. Pulsa Recoger evidencias en el PC sin cerrar la cámara.",photo:"Selecciona la cámara y resolución indicadas. Fotografía una escena no privada y espera a que se guarde. Mantén la cámara abierta.",video:"Selecciona la resolución y FPS indicados. Graba de 3 a 5 segundos, detén la grabación y espera a que se guarde.",eis:"Activa la estabilización si la aplicación de cámara lo permite. Graba de 3 a 5 segundos, detén la grabación y espera al guardado."};
function field(p:Profile,id:string){return p.sections.flatMap(s=>s.fields).find(f=>f.id===id)?.value??null;}
function sizes(raw:string|null){return [...new Set([...(raw??"").matchAll(/(\d{2,5})\s*×\s*(\d{2,5})/g)].map(m=>m[1]+" × "+m[2]))];}
type Task={kind:Kind;camera:string;mode:string};
function plan(profile:Profile):Task[]{
 const output:Task[]=[];
 const add=(kind:Kind,camera:string,mode:string)=>{if(!output.some(t=>t.kind===kind&&t.camera===camera&&t.mode===mode))output.push({kind,camera,mode});};
 const meta=field(profile,"camera2")??"";
 const labels=new Map<string,string>();
 for(const match of meta.matchAll(/Cámara HAL (\d+)[^\n]*\n([\s\S]*?)(?=\nCámara (?:HAL|física)|$)/g)){
   const facing=match[2].match(/android\.lens\.facing[^\n]*\n\s*\[([^\]]+)\]/)?.[1];
   if(facing==="0"||facing==="FRONT")labels.set(match[1],"Frontal (HAL "+match[1]+")");
   else if(facing==="1"||facing==="BACK")labels.set(match[1],"Trasera (HAL "+match[1]+")");
   else labels.set(match[1],"Cámara HAL "+match[1]);
 }
 const cam=(id:string)=>labels.get(id)??"Cámara HAL "+id;
 if(labels.size){for(const label of labels.values())add("sensor",label,"Vista previa");}
 else{add("sensor","Trasera principal","Vista previa");add("sensor","Frontal","Vista previa");}
 const photos=field(profile,"photo_output_sizes")??"";
 for(const block of photos.matchAll(/Cámara HAL (\d+)[^\n]*\n([\s\S]*?)(?=\nCámara (?:HAL|física)|$)/g)){
   for(const m of block[2].matchAll(/(Normal|Máxima resolución HAL):\s*(\d+\s*×\s*\d+)/g))add("photo",cam(block[1]),m[1]+": "+m[2]);
 }
 if(!output.some(x=>x.kind==="photo")){for(const t of output.filter(x=>x.kind==="sensor")){add("photo",t.camera,"Resolución normal");add("photo",t.camera,"Máxima resolución");}}
 const profiles=field(profile,"video_profiles")??"";
 for(const l of profiles.split("\n")){
   const m=l.match(/Cámara (\d+) · ([^·]+) · (\d+\s*×\s*\d+\s*@\s*\d+ FPS)/);
   if(m&&!/timelapse|highspeed/i.test(m[2]))add("video",cam(m[1]),m[3]);
 }
 if(!output.some(x=>x.kind==="video")){
   for(const block of (field(profile,"video_stream_sizes")??"").matchAll(/Cámara HAL (\d+)[^\n]*\n([\s\S]*?)(?=\nCámara (?:HAL|física)|$)/g)){
     for(const m of block[2].matchAll(/PRIVATE (\d+) × (\d+):/g)){
       if([480,720,1080,1440,2160,4320].includes(Math.min(Number(m[1]),Number(m[2])))&&Number(m[1])>=Number(m[2]))add("video",cam(block[1]),m[1]+" × "+m[2]);
     }
   }
   if(!output.some(x=>x.kind==="video"))for(const t of output.filter(x=>x.kind==="sensor"))add("video",t.camera,"Modo normal");
 }
 const stab=field(profile,"stabilization_modes")??"";
 for(const t of output.filter(x=>x.kind==="video")){
   const id=t.camera.match(/HAL (\d+)/)?.[1];
   const line=id?stab.split("\n").find(l=>l.includes("Cámara HAL "+id+" ")):undefined;
   // OFF-only is useful evidence of unavailable HAL support, not proof of OEM app behavior.
   if(!line||!/EIS: OFF(?:[;]|$)/.test(line)||/EIS:.*(?:ON|PREVIEW_STABILIZATION)/.test(line))add("eis",t.camera,t.mode);
 }
 return output;
}
function compare(ev:Evidence,p:Profile,kind:Kind,mode:string):string[]{
 const out:string[]=[]; const nominal=field(p,"sensor_nominal_resolution")??"";
 const active=(ev.runtime??"").split("\n").filter(l=>l.includes("Modos de recorte usados:"));
 const cameraModels=[...new Set(active.map(l=>l.match(/fabricante \d+: ([A-Z0-9_]+)/)?.[1]).filter(Boolean))];
 for(const c of ev.captures){
  if(!c.source.startsWith("Archivo:")||!c.width||!c.height)continue;
  const pixels=c.width*c.height;const expected=mode.match(/(\d+)\s*×\s*(\d+)(?:\s*@\s*(\d+)\s*FPS)?/);
  if(expected){const match=(c.width===Number(expected[1])&&c.height===Number(expected[2]))||(c.height===Number(expected[1])&&c.width===Number(expected[2]));out.push(match?"La resolución del archivo coincide con el modo indicado (independientemente de la orientación).":"La resolución del archivo no coincide con el modo indicado.");if(expected[3]&&c.fps!=null){const target=Number(expected[3]);out.push(Math.abs(c.fps-target)<=Math.max(1,target*.05)?"FPS medios compatibles con el modo indicado.":"FPS medios diferentes del modo indicado; puede deberse a frecuencia variable.");}}
  if(kind!=="photo")continue;
  out.push("Salida del archivo: "+(pixels/1e6).toFixed(2)+" Mpx ("+c.width+" × "+c.height+").");
  if(cameraModels.length===1){
   const model=cameraModels[0];const line=nominal.split("\n").find(l=>l.includes(": "+model+" ·"));
   const m=line?.match(/(\d+(?:[.,]\d+)?) Mpx nominales/);
   if(m){const mp=Number(m[1].replace(",","."));if(pixels/1e6>mp*1.05)out.push("La salida supera la resolución nominal de "+model+" ("+mp+" Mpx): indicio de escalado/interpolación, no prueba concluyente.");
    else if(pixels/1e6<mp*.55)out.push("La salida es inferior a la resolución nominal de "+model+" ("+mp+" Mpx): compatible con binning, recorte o reescalado; no distingue los mecanismos.");
    else out.push("La salida es compatible con la resolución nominal de "+model+"; no demuestra lectura nativa.");}
  }
 }
 return out;
}
export function VerificationResults({value}:{value:HardwareVerification}){
 return <div className="hardware-results"><h3>Fase 2 · Verificación interactiva</h3><p className="muted">{value.entries.filter(e=>e.status==="observed").length} pasos con evidencias directas · {value.entries.filter(e=>e.status==="partial").length} parciales · {value.entries.filter(e=>e.status==="skipped").length} omitidos · {value.entries.filter(e=>e.status==="pending").length} sin comprobar · {value.complete?"Asistente finalizado":"Asistente interrumpido"}</p>
 {value.entries.map((e,i)=><details className="check-result" key={i}><summary><strong>{names[e.kind]} · {e.camera} · {e.mode}</strong><span className="check-status">{e.status==="observed"?"Evidencia directa":e.status==="partial"?"Parcial":e.status==="pending"?"Sin comprobar":"Omitido"}</span></summary>
 {e.user_eis&&<p>EIS: {e.user_eis} (indicación del usuario).</p>}{e.evidence?.active_camera_ids.length? <p>Identificadores de clientes activos: {e.evidence.active_camera_ids.join(", ")}</p>:null}
 {e.evidence?.runtime&&<pre>{e.evidence.runtime}</pre>}{e.evidence?.captures.map((c,j)=><p key={j}>{c.width&&c.height?c.width+" × "+c.height:"Dimensiones no disponibles"} · {c.format}{c.fps!=null?" · "+c.fps.toFixed(2)+" FPS medios":""}{c.duration_seconds!=null?" · "+c.duration_seconds.toFixed(2)+" s":""}<br/><small>{c.source}</small></p>)}
 {e.evidence?.processing_signals.map(s=><p key={s}>{s}</p>)}{e.comparison?.map(s=><p key={s}>{s}</p>)}{e.evidence?.notes.map(s=><p className="muted" key={s}>{s}</p>)}</details>)}
 <div className="observation"><span>Tecnología de pantalla · observación visual</span><strong>{value.panel.interpretation}</strong></div>{value.panel.declared&&<p className="muted">Identificación automatizada: {value.panel.declared}</p>}
 <div className="observation"><span>Diagonal física</span><strong>{value.diagonal?value.diagonal.mm.toFixed(1)+" mm / "+value.diagonal.inches.toFixed(2)+"″":"No medida"}</strong></div></div>;
}
export function HardwareWizard({adbPath,serial,profile,onClose,previous,onCheckpoint}:{adbPath:string;serial:string;profile:Profile;previous:HardwareVerification|null;onCheckpoint:(result:HardwareVerification)=>void;onClose:(result:HardwareVerification)=>void}){
 const tasks=plan(profile);
 const initialPrevious=useRef(previous).current;
 const restored=initialPrevious?.entries.filter(e=>e.status!=="pending")??[];
 const nextTask=tasks.find(t=>!restored.some(e=>e.kind===t.kind&&e.camera===t.camera&&e.mode===t.mode));
 const initial=nextTask??tasks[0];
 const [kind,setKind]=useState<Kind>(initial.kind),[camera,setCamera]=useState(initial.camera),[mode,setMode]=useState(initial.mode),[entries,setEntries]=useState<Entry[]>(restored);
 const [stage,setStage]=useState<"camera"|"panel"|"diagonal"|"review">(previous?.complete?"review":nextTask?"camera":!previous||previous.panel.observation==="No comprobado"?"panel":previous.diagonal?"review":"diagonal"),[base,setBase]=useState<Baseline|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
 const [eis,setEis]=useState("Activada en la cámara"),[pattern,setPattern]=useState(false),[panel,setPanel]=useState(previous?.panel.observation??"No comprobado"),[mm,setMm]=useState(previous?.diagonal?.mm.toString()??""),[unit,setUnit]=useState("mm");
 const photo=field(profile,"photo_output_sizes"),video=field(profile,"video_profiles"),streams=field(profile,"video_stream_sizes"),stabilization=field(profile,"stabilization_modes");
 const photoSizes=sizes(photo),videoModes=[...new Set([...(video??"").matchAll(/(\d{2,5})\s*×\s*(\d{2,5})\s*@\s*(\d+)\s*FPS/g)].map(m=>m[1]+" × "+m[2]+" @ "+m[3]+" FPS"))];
 const modes=kind==="sensor"?["Vista previa"]:kind==="photo"?["Resolución normal","Máxima resolución",...photoSizes]:["Modo normal",...videoModes,...(videoModes.length?[]:sizes(streams))];
 const cameras=[...new Set([...tasks.map(t=>t.camera),"Trasera principal","Frontal","Ultra gran angular","Teleobjetivo","Macro","Otro objetivo"])];
 const wasDone=(t:Task,items:Entry[])=>items.some(e=>e.kind===t.kind&&e.camera===t.camera&&e.mode===t.mode);
 const pending=tasks.filter(t=>!wasDone(t,entries));
 function advance(items:Entry[]){const next=tasks.find(t=>!wasDone(t,items));if(next){setKind(next.kind);setCamera(next.camera);setMode(next.mode);}else{setStage("panel");}}
 function pick(k:Kind){setKind(k);setMode(k==="sensor"?"Vista previa":k==="photo"?"Resolución normal":"Modo normal");setError("");}
 async function launch(){setBusy(true);setError("");try{setBase(await invoke<Baseline>("hardware_step_start",{adbPath,serial,kind}));}catch(e){setError(String(e));}finally{setBusy(false);}}
 async function collect(){if(!base)return;setBusy(true);setError("");try{
  const ev=await invoke<Evidence>("hardware_step_finish",{adbPath,serial,baseline:base});
  const direct=kind==="sensor"?!!(ev.runtime?.includes("Modos de recorte usados:")):ev.captures.some(c=>c.source.startsWith("Archivo:"));
  if(kind!=="sensor"&&!ev.captures.length){setError(ev.notes.join(" "));return;}
  const next:Entry[]=[...entries,{kind,camera,mode,status:direct&&kind!=="eis"?"observed":"partial",evidence:ev,comparison:compare(ev,profile,kind,mode),...(kind==="eis"?{user_eis:eis}:{})}];setEntries(next);setBase(null);advance(next);
 }catch(e){setError(String(e));}finally{setBusy(false);}}
 function skip(){const next:Entry[]=[...entries,{kind,camera,mode,status:"skipped"}];setEntries(next);setBase(null);setError("");advance(next);}
 async function showPattern(){setBusy(true);setError("");try{await invoke("hardware_pattern_start",{adbPath,serial});setPattern(true);}catch(e){setError(String(e));}finally{setBusy(false);}}
 async function removePattern(){if(!pattern)return true;setBusy(true);setError("");try{await invoke("hardware_pattern_stop");setPattern(false);return true;}catch(e){setError(String(e));return false;}finally{setBusy(false);}}
 const numeric=Number(mm.replace(",","."))*(unit==="in"?25.4:1);
 const diag=mm.trim()&&Number.isFinite(numeric)&&numeric>=20&&numeric<=1000?{mm:numeric,inches:numeric/25.4}:null;
 const result=(complete:boolean):HardwareVerification=>({schema:1,profile_collected_at:profile.collected_at,completed_at:new Date().toISOString(),entries:[...entries,...pending.map(t=>({...t,status:"pending" as const}))],panel:{observation:panel,declared:field(profile,"panel_technology"),interpretation:panel==="Negro apagado, sin resplandor"?"Compatible con pantalla autoemisiva (OLED/AMOLED); no demuestra la tecnología exacta.":panel==="Resplandor en negro"?"Resplandor observado; compatible con retroiluminación, no concluyente.":"No verificado visualmente."},diagonal:diag,complete});
 const checkpointKey=JSON.stringify([entries,panel,diag]);
 const lastCheckpoint=useRef(checkpointKey);
 const initialCheckpoint=useRef(checkpointKey);
 useEffect(()=>{
   if(lastCheckpoint.current===checkpointKey)return;
   lastCheckpoint.current=checkpointKey;
   onCheckpoint(result(false));
 },[checkpointKey]);
 async function close(complete:boolean){if(await removePattern())onClose(result(complete||!!initialPrevious?.complete&&checkpointKey===initialCheckpoint.current));}
 const done=(k:Kind)=>entries.filter(e=>e.kind===k&&e.status!=="skipped"&&e.status!=="pending").length;
 return <section className="panel battery-wizard hardware-wizard">
 <div className="section-title"><h2><Smartphone size={19}/> Verificación de hardware · fase 2</h2><button disabled={busy} onClick={()=>void close(false)}>Cerrar y conservar resultados</button></div>
 <p className="muted">El asistente abre la cámara y recoge evidencias mediante ADB. Solo debes elegir los modos, tomar las fotos o vídeos y realizar dos comprobaciones de pantalla. No se eliminan tus archivos ni se alteran los ajustes globales.</p>
 <div className="hardware-steps"><button disabled={busy||!!base||pattern} className={stage==="camera"?"primary":""} onClick={()=>setStage("camera")}>1. Cámara</button><button disabled={busy||!!base||pattern} className={stage==="panel"?"primary":""} onClick={()=>setStage("panel")}>2. Panel</button><button disabled={busy||!!base||pattern} className={stage==="diagonal"?"primary":""} onClick={()=>setStage("diagonal")}>3. Diagonal</button><button disabled={busy||!!base||pattern} className={stage==="review"?"primary":""} onClick={()=>setStage("review")}>4. Resultados</button></div>
 {error&&<p className="battery-warning" role="alert">{error}</p>}
 {stage==="camera"&&<>
 <h3>Comprobaciones de cámara</h3><p role="status">{tasks.length-pending.length}/{tasks.length} pruebas sugeridas completadas u omitidas. El asistente selecciona automáticamente el siguiente modo pendiente.</p><progress max={tasks.length} value={tasks.length-pending.length}/><details><summary>Plan de pruebas generado ({pending.length} pendientes)</summary>{tasks.map((t,i)=><div key={i} className="observation"><span>{names[t.kind]} · {t.camera} · {t.mode}</span><button disabled={busy||!!base} onClick={()=>{setKind(t.kind);setCamera(t.camera);setMode(t.mode);}}>{wasDone(t,entries)?"Repetir":"Seleccionar"}</button></div>)}</details><div className="hardware-steps">{(Object.keys(names) as Kind[]).map(k=><button key={k} disabled={busy||!!base} className={kind===k?"primary":""} onClick={()=>pick(k)}>{k==="video"||k==="eis"?<Video size={15}/>:<Camera size={15}/>} {names[k]} ({done(k)})</button>)}</div>
 <div className="hardware-fields"><label>Objetivo<select disabled={busy||!!base} value={camera} onChange={e=>setCamera(e.target.value)}>{cameras.map(c=><option key={c}>{c}</option>)}</select></label>
 <label>Modo a comprobar<input list="hardware-modes" value={mode} disabled={busy||!!base} onChange={e=>setMode(e.target.value)}/><datalist id="hardware-modes">{modes.map(m=><option key={m} value={m}/>)}</datalist></label></div>
 {kind==="eis"&&<label>Selección de estabilización<select disabled={busy} value={eis} onChange={e=>setEis(e.target.value)}><option>Activada en la cámara</option><option>No hay opción visible</option><option>No se pudo activar en este modo</option></select></label>}
 <p>{instructions[kind]}</p>
 {kind==="sensor"&&<p className="muted">Alterna todos los objetivos que permita la cámara. Un sensor enumerado no implica que se esté usando; se buscan modos activos en los registros de cada paso.</p>}
 {kind==="photo"&&<details><summary>Resoluciones declaradas por Camera2</summary><pre>{photo??"No disponibles"}</pre></details>}
 {(kind==="video"||kind==="eis")&&<details><summary>Perfiles de vídeo y estabilización declarados</summary><pre>{video??streams??"No disponibles"}{"\n\n"}{stabilization??"Estabilización no disponible"}</pre></details>}
 {!base?<button className="primary" disabled={busy||!mode.trim()} onClick={()=>void launch()}>{busy?"Preparando…":"Abrir cámara e iniciar prueba"}</button>:<><p role="status">{base.launch_note}</p><button className="primary" disabled={busy} onClick={()=>void collect()}>{busy?"Recogiendo evidencias…":"Recoger evidencias"}</button><button disabled={busy} onClick={()=>{setBase(null);setError("");}}>Repetir desde el inicio</button></>}
 <button disabled={busy} onClick={skip}>Omitir este modo</button>
 <p className="muted">Si la cámara ofrece otros modos u objetivos, puedes añadirlos manualmente. Omite los modos del HAL que no estén disponibles en la aplicación. Los flujos HAL no son necesariamente modos ofrecidos por la aplicación.</p>
 <div className="hardware-steps">{entries.map((e,i)=><span key={i} className="hardware-badge">{e.status==="skipped"?"—":"✓"} {e.camera} · {e.mode} · {names[e.kind]}</span>)}</div>
 <button disabled={busy||!!base} onClick={()=>{setError("");setStage("panel");}}>Continuar con pantalla</button>
 </>}
 {stage==="panel"&&<><h3>Comprobación visual del panel</h3><p>En una habitación oscura, observa la pantalla principal del teléfono con el patrón negro y un pequeño cuadrado blanco. Comprueba si la zona negra emite luz. El patrón no mide el contraste ni identifica por sí solo AMOLED.</p>
 <p className="muted">Identificación de la fase 1: {field(profile,"panel_technology")??"No disponible"}</p>
 <button className="primary" disabled={busy||pattern} onClick={()=>void showPattern()}>{pattern?"Patrón iniciado (máximo 2 minutos)":"Mostrar patrón en el teléfono"}</button>
 <label>Resultado visual<select value={panel} disabled={busy} onChange={e=>setPanel(e.target.value)}><option>No comprobado</option><option>Negro apagado, sin resplandor</option><option>Resplandor en negro</option><option>Resultado dudoso</option></select></label>
 <button disabled={busy} onClick={async()=>{if(await removePattern()){setError("");setStage("diagonal");}}}>Continuar / retirar patrón</button></>}
 {stage==="diagonal"&&<><h3>Medición física de la diagonal</h3><p>Mide con una regla la diagonal de la zona activa de la pantalla principal, de esquina a esquina, sin incluir el marco. En esquinas redondeadas, estima las esquinas del rectángulo completo.</p><div className="hardware-fields"><label>Medida<input inputMode="decimal" value={mm} placeholder="Ej. 170" onChange={e=>setMm(e.target.value)}/></label><label>Unidad<select value={unit} onChange={e=>setUnit(e.target.value)}><option value="mm">Milímetros</option><option value="in">Pulgadas</option></select></label></div>{diag&&<p>{diag.mm.toFixed(1)} mm · {diag.inches.toFixed(2)} pulgadas</p>}{mm&&!diag&&<p role="alert">Introduce una medida válida.</p>}<button disabled={!!mm&&!diag} onClick={()=>setStage("review")}>Ver resultados</button><button onClick={()=>{setMm("");setStage("review");}}>Omitir medición</button></>}
 {stage==="review"&&<><VerificationResults value={result(true)}/><p className="muted">Los modos no probados quedan sin verificar. No se modifica la puntuación de seguridad o privacidad. Los resultados se incorporan a la ficha técnica y su JSON.</p><button className="primary" onClick={()=>void close(true)}><CheckCircle2 size={17}/> Guardar en ficha técnica</button></>}
 </section>;
}
