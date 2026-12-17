import {useEffect,useRef,useState} from "react";
import {invoke} from "@tauri-apps/api/core";
import {Smartphone,Camera,Video,CheckCircle2,ArrowLeft,ArrowRight,Monitor, Ruler} from "lucide-react";
type Field={id:string;value:string|null};
type Profile={collected_at:string;observed_fields?:number;requested_fields?:number;sections:{fields:Field[]}[]};
type Kind="sensor"|"photo"|"video"|"eis";
type Capture={width:number;height:number;format:string;fps:number|null;duration_seconds:number|null;source:string};
type Evidence={captures:Capture[];runtime:string|null;active_camera_ids:string[];notes:string[];processing_signals:string[]};
type Baseline={launch_note:string;[key:string]:unknown};
type Entry={kind:Kind;camera:string;mode:string;status:"observed"|"partial"|"skipped"|"pending";evidence?:Evidence;comparison?:string[];user_eis?:string;skip_reason?:string};
export type HardwareVerification={schema:1;profile_collected_at:string;completed_at:string;entries:Entry[];panel:{observation:string;declared:string|null;interpretation:string};diagonal:{mm:number;inches:number}|null;panel_status?:"observed"|"skipped"|"pending";diagonal_status?:"observed"|"skipped"|"pending";complete:boolean};
const names:Record<Kind,string>={sensor:"Sensores activos",photo:"Fotografía y procesamiento",video:"Resolución y FPS de vídeo",eis:"Estabilización electrónica"};
function field(p:Profile,id:string){return p.sections.flatMap(s=>s.fields).find(f=>f.id===id)?.value??null;}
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
 {e.skip_reason&&<p>{e.skip_reason}</p>}{e.user_eis&&<p>EIS: {e.user_eis} (indicación del usuario).</p>}{e.evidence?.active_camera_ids.length? <p>Identificadores de clientes activos: {e.evidence.active_camera_ids.join(", ")}</p>:null}
 {e.evidence?.runtime&&<pre>{e.evidence.runtime}</pre>}{e.evidence?.captures.map((c,j)=><p key={j}>{c.width&&c.height?c.width+" × "+c.height:"Dimensiones no disponibles"} · {c.format}{c.fps!=null?" · "+c.fps.toFixed(2)+" FPS medios":""}{c.duration_seconds!=null?" · "+c.duration_seconds.toFixed(2)+" s":""}<br/><small>{c.source}</small></p>)}
 {e.evidence?.processing_signals.map(s=><p key={s}>{s}</p>)}{e.comparison?.map(s=><p key={s}>{s}</p>)}{e.evidence?.notes.map(s=><p className="muted" key={s}>{s}</p>)}</details>)}
 <div className="observation"><span>Tecnología de pantalla · observación visual</span><strong>{value.panel_status==="skipped"?"Omitida por el usuario":value.panel.interpretation}</strong></div>{value.panel.declared&&<p className="muted">Identificación automatizada: {value.panel.declared}</p>}
 <div className="observation"><span>Diagonal física</span><strong>{value.diagonal?value.diagonal.mm.toFixed(1)+" mm / "+value.diagonal.inches.toFixed(2)+"″" :value.diagonal_status==="skipped"?"Omitida por el usuario":"No medida"}</strong></div></div>;
}

type ResolutionStatus="observed"|"skipped"|"pending";
const sameTask=(a:Task,b:Task)=>a.kind===b.kind&&a.camera===b.camera&&a.mode===b.mode;
function cameraTitle(t:Task){
 if(t.camera.startsWith("Trasera"))return t.camera.startsWith("Trasera principal")?"Cámara trasera principal":"Cámara trasera";
 if(t.camera.startsWith("Frontal"))return "Cámara frontal";
 if(t.camera.startsWith("Cámara HAL"))return "Cámara con objetivo no identificado";
 return t.camera;
}
function cameraAction(t:Task,tasks:Task[]){
 const id=t.camera.match(/HAL (\d+)/)?.[1];
 const sameFacing=tasks.filter(x=>x.kind==="sensor"&&cameraTitle(x)===cameraTitle(t)).length;
 if(cameraTitle(t)==="Cámara frontal"){
   return sameFacing>1?"Selecciona la cámara frontal. Si hay varios objetivos frontales, elige el correspondiente si puedes identificarlo.":"Cambia a la cámara frontal usando el botón de cambiar cámara.";
 }
 if(cameraTitle(t).startsWith("Cámara trasera")){
   return sameFacing>1?"Selecciona la cámara trasera y el objetivo correspondiente (por ejemplo 1×, gran angular o macro) si lo reconoce la aplicación.":"Cambia a la cámara trasera y selecciona el objetivo normal (1×).";
 }
 return id?"Selecciona este objetivo solo si puedes reconocerlo en la aplicación. Android proporciona el identificador "+id+", pero la aplicación de cámara puede no mostrarlo.":"Selecciona el objetivo indicado.";
}
function userMode(t:Task){
 const xy=t.mode.match(/(\d+)\s*×\s*(\d+)/);
 const fps=t.mode.match(/@\s*(\d+)\s*FPS/)?.[1];
 if(t.kind==="sensor")return "Vista previa · no hagas una foto";
 if(t.kind==="photo"){
   if(!xy)return t.mode;
   const mp=(Number(xy[1])*Number(xy[2])/1e6).toFixed(1);
   return (t.mode.includes("Máxima")?"Máxima resolución · ":t.mode.includes("Normal")?"Resolución normal · ":"")+mp+" Mpx ("+xy[1]+" × "+xy[2]+")";
 }
 if(!xy)return t.mode;
 const h=Math.min(Number(xy[1]),Number(xy[2]));
 const name=h===2160?"4K UHD":h===1080?"Full HD":h===720?"HD":h===4320?"8K":h===480?"SD":h+"p";
 return name+" ("+xy[1]+" × "+xy[2]+")"+(fps?" · "+fps+" FPS":"");
}
function taskSteps(t:Task,tasks:Task[]):string[]{
 const steps=[cameraAction(t,tasks)];
 if(t.kind==="sensor")steps.push("Deja la vista previa abierta, sin hacer fotografías ni salir de la cámara.");
 if(t.kind==="photo"){
   steps.push("En los ajustes de fotografía, elige "+userMode(t)+". Si no ves este modo, puedes optar por omitir la prueba.");
   steps.push("Haz UNA foto de una escena no privada. Espera a que se guarde y mantén la cámara abierta.");
 }
 if(t.kind==="video"||t.kind==="eis"){
   steps.push("En modo vídeo, selecciona "+userMode(t)+". Comprueba resolución y frecuencia de fotogramas si la aplicación las permite elegir.");
   if(t.kind==="eis")steps.push("Activa la estabilización electrónica si existe el ajuste. Si no puedes activarla en este modo, omite la prueba; no grabes fingiendo haberla activado.");
   steps.push("Graba un vídeo de 3 a 5 segundos, detén la grabación y espera a que se guarde. No cierres la cámara.");
 }
 return steps;
}
function evidenceSummary(e:Entry){
 if(e.status==="skipped")return "Prueba omitida. No se cuenta como verificada.";
 if(e.kind==="sensor")return e.status==="observed"?"Se encontraron indicios directos de actividad en los registros del controlador.":"No se pudo confirmar de forma concluyente qué sensor físico está en uso.";
 if(e.kind==="eis")return "Se ha recogido el vídeo y tu indicación sobre EIS. Un ajuste activado no demuestra por sí solo su efectividad.";
 return e.status==="observed"?"Archivo analizado y evidencia directa registrada.":"Comprobación parcial: no se pudo confirmar el modo solicitado.";
}
export function HardwareWizard({adbPath,serial,profile,onClose,previous,onCheckpoint}:{adbPath:string;serial:string;profile:Profile;previous:HardwareVerification|null;onCheckpoint:(result:HardwareVerification)=>void;onClose:(result:HardwareVerification)=>void}){
 const initialPrevious=useRef(previous).current;
 const tasks=useRef(plan(profile)).current;
 const restored=initialPrevious?.entries.filter(e=>e.status!=="pending")??[];
 const initialPanel:ResolutionStatus=initialPrevious?.panel_status??(initialPrevious?.panel.observation&&initialPrevious.panel.observation!=="No comprobado"?"observed":"pending");
 const initialDiagonal:ResolutionStatus=initialPrevious?.diagonal_status??(initialPrevious?.diagonal?"observed":"pending");
 const firstPending=tasks.findIndex(t=>!restored.some(e=>sameTask(e,t)));
 const [entries,setEntries]=useState<Entry[]>(restored);
 const [index,setIndex]=useState(firstPending>=0?firstPending:initialPanel==="pending"?tasks.length:initialDiagonal==="pending"?tasks.length+1:tasks.length+2);
 const [base,setBase]=useState<Baseline|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState(""),[retrying,setRetrying]=useState(false);
 const [pattern,setPattern]=useState(false),[panel,setPanel]=useState(initialPrevious?.panel.observation??"No comprobado"),[panelStatus,setPanelStatus]=useState<ResolutionStatus>(initialPanel);
 const [mm,setMm]=useState(initialPrevious?.diagonal?.mm.toString()??""),[unit,setUnit]=useState("mm"),[diagonalStatus,setDiagonalStatus]=useState<ResolutionStatus>(initialDiagonal);
 const [confirmedDiagonal,setConfirmedDiagonal]=useState<HardwareVerification["diagonal"]>(initialPrevious?.diagonal??null);
 const [panelChoice,setPanelChoice]=useState(initialPrevious?.panel.observation??"No comprobado");
 const task=tasks[index];
 const entry=task?[...entries].reverse().find(e=>sameTask(e,task)):undefined;
 const panelStep=index===tasks.length,diagonalStep=index===tasks.length+1,review=index===tasks.length+2;
 const total=tasks.length+2;
 const pending=tasks.filter(t=>!entries.some(e=>sameTask(e,t)));
 const resolved=tasks.length-pending.length+(panelStatus!=="pending"?1:0)+(diagonalStatus!=="pending"?1:0);
 const numeric=Number(mm.replace(",","."))*(unit==="in"?25.4:1);
 const diag=mm.trim()&&Number.isFinite(numeric)&&numeric>=20&&numeric<=1000?{mm:numeric,inches:numeric/25.4}:null;
 const result=(complete:boolean):HardwareVerification=>({schema:1,profile_collected_at:profile.collected_at,completed_at:new Date().toISOString(),entries:[...entries,...pending.map(t=>({...t,status:"pending" as const}))],panel:{observation:panel,declared:field(profile,"panel_technology"),interpretation:panel==="Negro apagado, sin resplandor"?"Compatible con pantalla autoemisiva (OLED/AMOLED); no demuestra la tecnología exacta.":panel==="Resplandor en negro"?"Resplandor observado; compatible con retroiluminación, no concluyente.":"No verificado visualmente."},diagonal:diagonalStatus==="observed"?confirmedDiagonal:null,panel_status:panelStatus,diagonal_status:diagonalStatus,complete:complete&&resolved===total});
 const checkpointKey=JSON.stringify([entries,panel,panelStatus,diagonalStatus,diagonalStatus==="observed"?confirmedDiagonal:null]);
 const lastCheckpoint=useRef(checkpointKey);
 useEffect(()=>{
   if(lastCheckpoint.current===checkpointKey)return;
   lastCheckpoint.current=checkpointKey;onCheckpoint(result(false));
 },[checkpointKey]);
 function position(next:number){setIndex(Math.max(0,Math.min(tasks.length+2,next)));setBase(null);setError("");setRetrying(false);}
 function next(){position(index+1);}
 async function removePattern(){
   if(!pattern)return true;
   setBusy(true);setError("");
   try{await invoke("hardware_pattern_stop");setPattern(false);return true;}
   catch(e){setError(String(e));return false;}
   finally{setBusy(false);}
 }
 async function previousStep(){if(await removePattern())position(index-1);}
 async function close(complete:boolean){if(await removePattern()){setBusy(true);onClose(result(complete||!!initialPrevious?.complete));}}
 function saveEntry(e:Entry){setEntries(old=>[...old.filter(x=>!sameTask(x,e)),e]);setBase(null);setRetrying(false);}
 async function launch(){
   if(!task)return;setBusy(true);setError("");
   try{setBase(await invoke<Baseline>("hardware_step_start",{adbPath,serial,kind:task.kind}));}
   catch(e){setError(String(e));}finally{setBusy(false);}
 }
 async function collect(){
   if(!base||!task)return;setBusy(true);setError("");
   try{
     const ev=await invoke<Evidence>("hardware_step_finish",{adbPath,serial,baseline:base});
     if(task.kind!=="sensor"&&!ev.captures.length){setError("No se encontró un archivo nuevo de esta prueba. Comprueba que se haya guardado antes de volver a confirmar. "+ev.notes.join(" "));return;}
     const comparison=compare(ev,profile,task.kind,task.mode);
     const expected=task.camera.match(/HAL (\d+)/)?.[1];
     const mismatch=!!expected&&ev.active_camera_ids.length>0&&!ev.active_camera_ids.includes(expected);
     if(mismatch)comparison.push("El identificador activo no coincide con la cámara HAL esperada ("+expected+"). No se da por verificado ese objetivo.");
     const direct=task.kind==="sensor"?!!(ev.runtime?.includes("Modos de recorte usados:")):ev.captures.some(c=>c.source.startsWith("Archivo:"));
     const modeMismatch=comparison.some(c=>c.startsWith("La resolución del archivo no coincide")||c.startsWith("FPS medios diferentes"));
     saveEntry({...task,status:direct&&task.kind!=="eis"&&!mismatch&&!modeMismatch?"observed":"partial",evidence:ev,comparison,...(task.kind==="eis"?{user_eis:"Activada según confirmación del usuario"}:{})});
   }catch(e){setError(String(e));}finally{setBusy(false);}
 }
 function skipCamera(){
   if(!task)return;
   saveEntry({...task,status:"skipped",skip_reason:task.kind==="eis"?"No se realizó la prueba o no se pudo activar la estabilización en este modo.":"El usuario omitió el modo o no lo encontró en la cámara."});
   next();
 }
 async function showPattern(){
   setBusy(true);setError("");
   try{await invoke("hardware_pattern_start",{adbPath,serial});setPattern(true);}
   catch(e){setError(String(e));}finally{setBusy(false);}
 }
 async function finishPanel(skip=false){if(await removePattern()){setPanel(skip?"No comprobado":panelChoice);setPanelStatus(skip?"skipped":"observed");next();}}
 function finishDiagonal(skip=false){if(!skip&&!diag)return;setDiagonalStatus(skip?"skipped":"observed");setConfirmedDiagonal(skip?null:diag);if(skip)setMm("");next();}
 const kindTitle=task?({sensor:"Identificar sensor activo",photo:"Comprobar resolución fotográfica",video:"Comprobar modo de vídeo",eis:"Comprobar estabilización electrónica"} as const)[task.kind]:"";
 const hasResult=!!entry&&!retrying&&!base;
 return <section className="panel battery-wizard hardware-wizard guided-hardware">
   <div className="section-title"><h2><Smartphone size={19}/> Auditoría de hardware</h2><button disabled={busy} onClick={()=>void close(false)}>Guardar y salir</button></div>
   <div className="guided-phase"><span><CheckCircle2 size={16}/> Fase 1 · Inventario recopilado{profile.observed_fields!=null&&profile.requested_fields!=null?" ("+profile.observed_fields+"/"+profile.requested_fields+" campos)":""}</span><strong>Fase 2 · Verificación interactiva</strong></div>
   <div className="guided-progress"><span>{review?"Resumen final":"Prueba "+(index+1)+" de "+total}</span><span>{resolved}/{total} completadas u omitidas</span></div>
   <progress max={total} value={resolved}/>
   {error&&<p className="battery-warning" role="alert">{error}</p>}
   {task&&<article className="guided-card">
     <div className="guided-heading">{task.kind==="video"||task.kind==="eis"?<Video size={28}/>:<Camera size={28}/>}<div><h3>{kindTitle}</h3><p>{cameraTitle(task)}{task.camera.match(/HAL (\d+)/)?.[1]?" · HAL "+task.camera.match(/HAL (\d+)/)?.[1]:""} · {userMode(task)}</p></div></div>
     {hasResult&&entry?<div role="status" className="guided-result">
       <h4>{entry.status==="observed"?"Evidencia recogida":entry.status==="partial"?"Resultado parcial":"Prueba omitida"}</h4>
       <p>{evidenceSummary(entry)}</p>
       {entry.evidence?.captures.map((c,i)=><p key={i}><strong>{c.width} × {c.height}{c.fps!=null?" · "+c.fps.toFixed(2)+" FPS":""}</strong> · {c.source}</p>)}
       {entry.evidence?.active_camera_ids.length?<p>Identificadores activos: {entry.evidence.active_camera_ids.join(", ")}</p>:null}
       {entry.evidence?.runtime&&<pre>{entry.evidence.runtime}</pre>}
       {entry.comparison?.map((c,i)=><p key={i}>{c}</p>)}
       {entry.evidence?.notes.length?<details><summary>Detalles de la comprobación</summary>{entry.evidence.notes.map((n,i)=><p key={i}>{n}</p>)}</details>:null}
       <div className="guided-actions"><button className="primary" onClick={next}>Continuar <ArrowRight size={17}/></button><button onClick={()=>{setRetrying(true);setError("");}}>Repetir prueba</button></div>
     </div>:base?<>
       <p role="status">{base.launch_note}</p><h4>Ahora, en el teléfono:</h4>
       <ol className="guided-instructions">{taskSteps(task,tasks).map((instruction,i)=><li key={i}>{instruction}</li>)}</ol>
       <p className="muted">Cuando hayas terminado, vuelve al PC y confirma. El programa analizará los datos automáticamente.</p>
       <div className="guided-actions"><button className="primary" disabled={busy} onClick={()=>void collect()}>{busy?"Analizando evidencias…":task.kind==="sensor"?"La vista previa está abierta · Confirmar":task.kind==="eis"?"Estabilización activada y vídeo guardado · Confirmar":task.kind==="photo"?"Foto guardada · Confirmar":"Vídeo guardado · Confirmar"} <CheckCircle2 size={17}/></button><button disabled={busy} onClick={()=>{setBase(null);setRetrying(true);setError("");}}>Reiniciar prueba</button></div>
     </>:<>
       <p>{task.kind==="sensor"?"Comprobaremos qué sensor se activa al usar este objetivo.":task.kind==="photo"?"Comprobaremos la resolución real del archivo y las señales de procesamiento.":task.kind==="video"?"Comprobaremos las dimensiones, el códec y la frecuencia de fotogramas reales.":"Comprobaremos qué evidencias de estabilización ofrece este modo de grabación."}</p>
       <p className="muted">WindozeTrust abrirá la cámara del teléfono y te indicará la acción concreta. No tienes que elegir ninguna prueba en el PC.</p>
       <button className="primary" disabled={busy} onClick={()=>void launch()}>{busy?"Preparando el teléfono…":"Iniciar prueba"} <ArrowRight size={17}/></button>
     </>}
     {!hasResult&&<p className="muted">¿No encuentras el objetivo o el modo en la cámara? No todos los modos declarados por Android están disponibles en la aplicación.</p>}
     {!hasResult&&<button disabled={busy} onClick={skipCamera}>{task.kind==="eis"?"No puedo activar EIS / Omitir prueba":"No disponible / Omitir prueba"}</button>}
   </article>}
   {panelStep&&<article className="guided-card"><div className="guided-heading"><Monitor size={28}/><div><h3>Comprobar la tecnología de pantalla</h3><p>Patrón negro y un pequeño cuadrado blanco</p></div></div>
     {panelStatus!=="pending"&&!pattern&&!retrying?<><p>Resultado anterior: {panelStatus==="skipped"?"Omitida":panel}</p><div className="guided-actions"><button className="primary" onClick={next}>Continuar <ArrowRight size={17}/></button><button onClick={()=>{setRetrying(true);setPanelChoice("No comprobado");}}>Repetir prueba</button></div></>:<>
       {!pattern?<><p>Prepara una habitación oscura. Al iniciar la prueba aparecerá un patrón a pantalla completa en el móvil.</p><button className="primary" disabled={busy} onClick={()=>void showPattern()}>{busy?"Preparando patrón…":"Mostrar patrón en el teléfono"} <ArrowRight size={17}/></button></>:<>
         <h4>Observa la parte negra de la pantalla</h4><p>El patrón dura como máximo dos minutos. Comprueba si la zona negra emite luz y selecciona lo que ves. No deduzcas la tecnología solo por ausencia de resplandor.</p>
         <div className="guided-choices">{["Negro apagado, sin resplandor","Resplandor en negro","Resultado dudoso"].map(choice=><label key={choice}><input type="radio" name="panel-observation" checked={panelChoice===choice} onChange={()=>setPanelChoice(choice)}/>{choice}</label>)}</div>
         <button className="primary" disabled={busy||panelChoice==="No comprobado"} onClick={()=>void finishPanel()}>Confirmar y continuar <ArrowRight size={17}/></button>
       </>}
       <button disabled={busy} onClick={()=>void finishPanel(true)}>Omitir prueba</button>
     </>}
   </article>}
   {diagonalStep&&<article className="guided-card"><div className="guided-heading"><Ruler size={28}/><div><h3>Medir la diagonal de la pantalla</h3><p>Medición física de la superficie activa</p></div></div>
     {diagonalStatus!=="pending"&&!retrying?<><p>{diagonalStatus==="observed"&&confirmedDiagonal?confirmedDiagonal.mm.toFixed(1)+" mm · "+confirmedDiagonal.inches.toFixed(2)+" pulgadas":"Medición omitida"}</p><div className="guided-actions"><button className="primary" onClick={next}>Continuar <ArrowRight size={17}/></button><button onClick={()=>{setRetrying(true);setUnit("mm");setMm(confirmedDiagonal?.mm.toString()??"");}}>Repetir medición</button></div></>:<>
       <p>Con una regla, mide de una esquina a la opuesta de la zona activa de la pantalla principal. No incluyas el marco. Si las esquinas son redondeadas, estima las esquinas del rectángulo completo.</p>
       <div className="hardware-fields"><label>Medida<input inputMode="decimal" value={mm} placeholder="Ej. 170" onChange={e=>setMm(e.target.value)}/></label><label>Unidad<select value={unit} onChange={e=>setUnit(e.target.value)}><option value="mm">Milímetros</option><option value="in">Pulgadas</option></select></label></div>
       {diag?<p>{diag.mm.toFixed(1)} mm · {diag.inches.toFixed(2)} pulgadas</p>:mm&&<p role="alert">Introduce una medida válida.</p>}
       <button className="primary" disabled={!diag} onClick={()=>finishDiagonal()}>Confirmar medida y continuar <ArrowRight size={17}/></button><button onClick={()=>finishDiagonal(true)}>Omitir medición</button>
     </>}
   </article>}
   {review&&<article className="guided-card"><h3>Resultados de la auditoría</h3><VerificationResults value={result(true)}/>{resolved<total?<p role="status">Todavía quedan pruebas pendientes. Puedes continuarlas o guardar y salir.</p>:<p>Has revisado todas las pruebas. Las parciales y omitidas se conservan como tales.</p>}<div className="guided-actions">{resolved<total?<button className="primary" onClick={()=>{const i=tasks.findIndex(t=>!entries.some(e=>sameTask(e,t)));position(i>=0?i:panelStatus==="pending"?tasks.length:tasks.length+1);}}>Ir a la siguiente prueba pendiente</button>:<button className="primary" disabled={busy} onClick={()=>void close(true)}><CheckCircle2 size={17}/> Finalizar y guardar auditoría</button>}</div></article>}
   <div className="guided-navigation"><button disabled={busy||index===0} onClick={()=>void previousStep()}><ArrowLeft size={17}/> Anterior</button><span className="muted">{review?"Revisión final":panelStep?"Pantalla":diagonalStep?"Dimensiones":"Cámara"}</span></div>
 </section>;
}
