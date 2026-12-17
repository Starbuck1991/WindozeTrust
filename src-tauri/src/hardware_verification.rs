//! Interactive hardware verification. Only new captures are read; nothing is deleted from the media library.
use crate::{adb,technical_profile};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeSet,io::{Read,BufRead,BufReader},process::{Child,Command,Stdio},time::{Duration,Instant},thread,sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}}};
use regex::Regex;
const APK:&[u8]=include_bytes!(concat!(env!("OUT_DIR"),"/battery-helper.apk"));
const PKG:&str="org.windozetrust.batterytest";
const MAX:u64=128*1024*1024;
#[derive(Serialize,Deserialize)]
pub struct Baseline{serial:String,kind:String,start:i64,ids:Vec<u64>,media_available:bool,pub launch_note:String}
#[derive(Serialize,Deserialize)]
pub struct Capture{pub width:u32,pub height:u32,pub format:String,pub fps:Option<f64>,pub duration_seconds:Option<f64>,pub source:String}
#[derive(Serialize)]
pub struct Evidence{pub captures:Vec<Capture>,pub runtime:Option<String>,pub active_camera_ids:Vec<String>,pub notes:Vec<String>,pub processing_signals:Vec<String>,#[serde(skip_serializing_if="Vec::is_empty")] pub sensors:Vec<technical_profile::SensorObservation>,#[serde(skip_serializing_if="Option::is_none")] pub camera_context:Option<CameraContext>}
#[derive(Clone)]
struct Row{id:u64,width:u32,height:u32,size:u64,date:i64,duration:Option<f64>}
fn shell(path:&str,serial:&str,cmd:&str)->Result<String,String>{adb::run(path,&["-s",serial,"shell",cmd])}
fn uri(kind:&str)->Result<&'static str,String>{match kind{"photo"=>Ok("content://media/external/images/media"),"video"|"eis"=>Ok("content://media/external/video/media"),_=>Err("Tipo de captura inválido".into())}}
fn rows(path:&str,serial:&str,kind:&str,start:i64)->Result<Vec<Row>,String>{
    let uri=uri(kind)?;
    let duration=if kind=="photo"{""}else{":duration"};
    let raw=shell(path,serial,&format!("content query --uri {uri} --projection _id:width:height:_size:date_added{duration} --where 'date_added >= {} AND is_pending = 0'",start.saturating_sub(2)))?;
    if raw.contains("Exception")||raw.contains("Permission denied")||raw.contains("Error")||(!raw.contains("Row:")&&!raw.contains("No result found")) {return Err("MediaStore no accesible".into());}
    let re=Regex::new(r"(?:^|[ ,])(_id|width|height|_size|date_added|duration)=(\d+)").unwrap();
    let mut result=Vec::new();
    for line in raw.lines().filter(|l|l.starts_with("Row:")){
        let mut m=std::collections::BTreeMap::new();
        for c in re.captures_iter(line){if let Ok(v)=c[2].parse::<u64>(){m.insert(c[1].to_owned(),v);}}
        if let (Some(&id),Some(&date))=(m.get("_id"),m.get("date_added")){
            result.push(Row{id,width:m.get("width").copied().unwrap_or(0) as u32,height:m.get("height").copied().unwrap_or(0) as u32,size:m.get("_size").copied().unwrap_or(0),date:date as i64,duration:m.get("duration").map(|v|*v as f64/1000.0)});
        }
    }
    Ok(result)
}
pub fn start(path:&str,serial:&str,kind:&str)->Result<Baseline,String>{
    if !matches!(kind,"sensor"|"photo"|"video"|"eis"){return Err("Prueba inválida".into());}
    let start=shell(path,serial,"date +%s")?.trim().parse::<i64>().map_err(|_|"No se pudo obtener la hora del teléfono")?;
    let (ids,media_available)=if kind=="sensor"{(Vec::new(),true)}else{match rows(path,serial,kind,start){Ok(r)=>(r.into_iter().map(|r|r.id).collect(),true),Err(_)=>(Vec::new(),false)}};
    let action=if matches!(kind,"video"|"eis"){"android.media.action.VIDEO_CAMERA"}else{"android.media.action.STILL_IMAGE_CAMERA"};
    let launch_note=match shell(path,serial,&format!("am start -a {action}")){Ok(s) if !s.contains("Error")&&!s.contains("Exception")=>"Cámara solicitada automáticamente.".into(),_=>"Abre la cámara manualmente; Android no aceptó el inicio automático.".into()};
    Ok(Baseline{serial:serial.into(),kind:kind.into(),start,ids,media_available,launch_note})
}
fn u16be(b:&[u8],i:usize)->Option<u16>{Some(u16::from_be_bytes(b.get(i..i+2)?.try_into().ok()?))}
fn u32be(b:&[u8],i:usize)->Option<u32>{Some(u32::from_be_bytes(b.get(i..i+4)?.try_into().ok()?))}
fn u64be(b:&[u8],i:usize)->Option<u64>{Some(u64::from_be_bytes(b.get(i..i+8)?.try_into().ok()?))}
fn jpeg(b:&[u8])->Option<(u32,u32)>{
    if !b.starts_with(&[255,216]){return None;}let mut p=2;
    while p<b.len(){if b[p]!=255{return None;}while b.get(p)==Some(&255){p+=1;}let marker=*b.get(p)?;p+=1;
        if matches!(marker,0xd9|0xda){break;}if marker==0x01||(0xd0..=0xd7).contains(&marker){continue;}
        let n=u16be(b,p)? as usize;if n<2||p.checked_add(n)?>b.len(){return None;}
        if matches!(marker,0xc0..=0xc3|0xc5..=0xc7|0xc9..=0xcb|0xcd..=0xcf)&&n>=8{return Some((u16be(b,p+5)? as u32,u16be(b,p+3)? as u32));}p+=n;
    }None
}
fn boxes(mut b:&[u8])->Vec<([u8;4],&[u8])>{
    let mut out=Vec::new();while b.len()>=8&&out.len()<100000{
        let n=u32be(b,0).unwrap_or(0);let typ:[u8;4]=b[4..8].try_into().unwrap();
        let (size,h)=match n{0=>(b.len(),8),1=>{let Some(v)=u64be(b,8).and_then(|v|usize::try_from(v).ok())else{break;};(v,16)},_=>(n as usize,8)};
        if size<h||size>b.len(){break;}out.push((typ,&b[h..size]));b=&b[size..];}out
}
fn child<'a>(b:&'a [u8],kind:&[u8;4])->Option<&'a [u8]>{boxes(b).into_iter().find(|(t,_)|t==kind).map(|(_,x)|x)}
fn mp4(b:&[u8])->Option<Capture>{
    let moov=child(b,b"moov")?;
    for (typ,trak) in boxes(moov){if &typ!=b"trak"{continue;}
        let Some(mdia)=child(trak,b"mdia")else{continue;};
        if child(mdia,b"hdlr").and_then(|x|x.get(8..12))!=Some(b"vide".as_slice()){continue;}
        let stbl=child(child(mdia,b"minf")?,b"stbl")?;
        let stsd=child(stbl,b"stsd")?;
        let (codec,entry)=boxes(stsd.get(8..)?).into_iter().next()?;
        let w=u16be(entry,24)? as u32;let h=u16be(entry,26)? as u32;if w==0||h==0{return None;}
        let mdhd=child(mdia,b"mdhd")?;
        let (scale,dur)=if mdhd.first()==Some(&1){(u32be(mdhd,20)?,u64be(mdhd,24)?)}else{(u32be(mdhd,12)?,u32be(mdhd,16)? as u64)};
        let duration=(scale>0&&dur>0).then(||dur as f64/scale as f64);
        let fps=child(stbl,b"stts").and_then(|x|{
            let n=u32be(x,4)? as usize;if n>100000||x.len()<8+8*n{return None;}
            let mut count=0f64;let mut ticks=0f64;
            for i in 0..n{let c=u32be(x,8+i*8)? as f64;let d=u32be(x,12+i*8)? as f64;count+=c;ticks+=c*d;}
            (ticks>0.0&&scale>0).then(||count*scale as f64/ticks)
        });
        return Some(Capture{width:w,height:h,format:String::from_utf8_lossy(&codec).into_owned(),fps,duration_seconds:duration,source:"Archivo: pista de vídeo MP4/3GP".into()});
    }None
}
fn file_bytes(path:&str,serial:&str,kind:&str,r:&Row)->Result<Vec<u8>,String>{
    if r.size==0||r.size>MAX{return Err("Archivo vacío o superior a 128 MiB".into());}
    let uri=format!("{}/{}",uri(kind)?,r.id);
    let primary=read_bytes(path,serial,&["content","read","--uri",&uri],r.size);
    if primary.is_ok(){return primary;}
    // MediaProvider may deny content read to shell even when the new camera
    // file is readable via ADB's shared-storage access.
    let raw=shell(path,serial,&format!("content query --uri {uri} --projection _data"))?;
    let remote=raw.lines().find_map(|l|l.strip_prefix("Row: 0 _data=")).ok_or("Ruta del archivo no disponible")?;
    if !remote.starts_with("/storage/")||remote.split('/').any(|p|p==".."||p==".")||remote.chars().any(|c|c.is_control())||remote.len()>2048{return Err("Ruta de medios no disponible o no válida".into());}
    let quoted=format!("'{}'",remote.replace('\'',"'\\''"));
    read_bytes(path,serial,&["cat",&quoted],r.size)
}
fn read_bytes(path:&str,serial:&str,args:&[&str],size:u64)->Result<Vec<u8>,String>{
    let mut temp=tempfile::tempfile().map_err(|e|e.to_string())?;
    let mut cmd=Command::new(if path.is_empty(){"adb"}else{path});
    cmd.args(["-s",serial,"exec-out"]).args(args).stdin(Stdio::null()).stdout(Stdio::from(temp.try_clone().map_err(|e|e.to_string())?)).stderr(Stdio::null());
    #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
    let mut child=cmd.spawn().map_err(|e|e.to_string())?;let began=Instant::now();
    loop{
        if began.elapsed()>Duration::from_secs(60)||temp.metadata().map(|m|m.len()).unwrap_or(MAX+1)>size{let _=child.kill();let _=child.wait();return Err("Lectura limitada o interrumpida".into());}
        match child.try_wait(){Ok(Some(s)) if s.success()=>break,Ok(Some(_))=>return Err("Lectura denegada".into()),Ok(None)=>thread::sleep(Duration::from_millis(50)),Err(e)=>{let _=child.kill();let _=child.wait();return Err(e.to_string());}}
    }
    if temp.metadata().map_err(|e|e.to_string())?.len()!=size{return Err("Lectura incompleta".into());}
    use std::io::{Seek,SeekFrom};temp.seek(SeekFrom::Start(0)).map_err(|e|e.to_string())?;
    let mut b=Vec::new();temp.take(MAX).read_to_end(&mut b).map_err(|e|e.to_string())?;Ok(b)
}
fn active_ids(raw:&str)->Vec<String>{
    let re=Regex::new(r"(?i)\bCamera ID:\s*([0-9]{1,6})\b").unwrap();let mut active=false;let mut ids=BTreeSet::new();
    for l in raw.lines(){let t=l.trim();if t.contains("Active Camera Clients"){active=true;}
        if active&& (t.starts_with("Allowed")||t.starts_with("Camera service events")||t.starts_with("==")&&!t.contains("Active Camera Clients")){break;}
        if active{for c in re.captures_iter(t){ids.insert(c[1].to_owned());}}
    }ids.into_iter().collect()
}
fn filtered_logs(raw:&str,start:i64)->String{raw.lines().filter(|l|l.split_whitespace().next().and_then(|s|s.parse::<f64>().ok()).is_some_and(|v|v>=start as f64)).collect::<Vec<_>>().join("\n")}
pub fn finish(path:&str,serial:&str,base:Baseline)->Result<Evidence,String>{
    if base.serial!=serial||!matches!(base.kind.as_str(),"sensor"|"photo"|"video"|"eis"){return Err("La prueba no corresponde al dispositivo seleccionado".into());}
    let mut ev=Evidence{captures:Vec::new(),runtime:None,active_camera_ids:Vec::new(),notes:Vec::new(),processing_signals:Vec::new(),sensors:vec![],camera_context:None};
    let raw=shell(path,serial,"dumpsys media.camera").unwrap_or_default();ev.active_camera_ids=active_ids(&raw);
    let logs=shell(path,serial,"logcat -d -b main -b system -v epoch -t 30000 | grep -iE 'NormalPipe|binning|remosaic|videoStabilizationMode|sensor.pixelMode'").unwrap_or_default();
    let logs=filtered_logs(&logs,base.start);ev.runtime=technical_profile::camera_runtime(&logs);
    let signal=Regex::new(r"(?i)\b(binning|remosaic|(?:android\.)?control\.videoStabilizationMode|(?:android\.)?sensor\.pixelMode)\s*[:=]\s*([0-9]{1,3}|true|false|on|off|enabled|disabled)\b").unwrap();
    let mut signals=BTreeSet::new();for c in signal.captures_iter(&logs){signals.insert(format!("{} = {} (registro, no resultado de captura certificado)",&c[1],&c[2]));}
    ev.processing_signals=signals.into_iter().collect();
    if ev.runtime.is_none(){ev.notes.push("No se identificó un sensor físico en los registros de esta prueba; algunos fabricantes restringen estos datos.".into());}
    if base.kind!="sensor"{
        if !base.media_available{ev.notes.push("No pudo establecerse una línea base de MediaStore; no se inspeccionan archivos para evitar confundir contenido previo.".into());return Ok(ev);}
        match rows(path,serial,&base.kind,base.start){Ok(mut media)=>{
            media.retain(|r|r.date>=base.start&&!base.ids.contains(&r.id));media.sort_by_key(|r|r.id);
            if media.len()>4{ev.notes.push("Se encontraron más de cuatro archivos nuevos; se examinan solo los cuatro primeros.".into());}
            for r in media.into_iter().take(4){
                let parsed=file_bytes(path,serial,&base.kind,&r).ok().and_then(|b|if base.kind=="photo"{
                    let d=jpeg(&b).map(|d|(d,"JPEG")).or_else(||if b.starts_with(b"\x89PNG\r\n\x1a\n")&&b.get(12..16)==Some(b"IHDR"){Some(((u32be(&b,16)?,u32be(&b,20)?),"PNG"))}else{None});
                    d.map(|((w,h),fmt)|Capture{width:w,height:h,format:fmt.into(),fps:None,duration_seconds:None,source:"Archivo: cabecera de imagen".into()})
                }else{mp4(&b)});
                ev.captures.push(parsed.unwrap_or(Capture{width:r.width,height:r.height,format:"No verificado".into(),fps:None,duration_seconds:r.duration,source:"Solo índice MediaStore; archivo no interpretable o no accesible".into()}));
            }
        },Err(e)=>ev.notes.push(e)}
        if ev.captures.is_empty(){ev.notes.push("No se detectó un archivo nuevo guardado desde el inicio. Espera al guardado y vuelve a recoger evidencias.".into());}
        ev.notes.push("Las dimensiones del archivo no prueban resolución óptica nativa. Binning/interpolación/EIS efectivos requieren evidencia explícita del procesamiento; el modo seleccionado no basta.".into());
    }Ok(ev)
}

#[derive(Serialize,Deserialize)]
pub struct CameraInfo{pub id:String,pub parent:String,pub facing:String,pub photo:Vec<String>,pub photo_max:Vec<String>,pub video:Vec<String>,pub fps:Vec<u32>,pub eis:bool}
#[derive(Serialize,Deserialize)]
pub struct CameraRequest{pub logical:String,pub physical:String,pub kind:String,pub width:u32,pub height:u32,pub fps:u32,pub maximum:bool}
#[derive(Serialize)]
pub struct CameraTestResult{pub available:bool,pub detail:String,pub evidence:Option<Evidence>,pub frames:u32,pub eis_mode:Option<i32>,pub physical_ids:Vec<String>}
fn valid_id(id:&str)->bool{(1..=64).contains(&id.len())&&id.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))}
pub fn camera_install(path:&str,serial:&str)->Result<(),String>{
    let installed=shell(path,serial,&format!("pm list packages {PKG}"))?;
    if installed.lines().any(|l|l.trim()==format!("package:{PKG}")){return Err("Ya hay un auxiliar WindozeTrust instalado; no se sobrescribe ni se elimina.".into());}
    let dir=tempfile::tempdir().map_err(|e|e.to_string())?;
    let apk=dir.path().join("helper.apk");std::fs::write(&apk,APK).map_err(|e|e.to_string())?;
    let out=adb::run(path,&["-s",serial,"install",apk.to_str().ok_or("Ruta temporal inválida")?])?;
    if !out.contains("Success"){return Err("No se pudo instalar el auxiliar Camera2.".into());}Ok(())
}
pub fn camera_grant(path:&str,serial:&str)->Result<(),String>{
    let out=shell(path,serial,&format!("pm grant {PKG} android.permission.CAMERA"))?;
    if out.contains("Exception")||out.contains("Error"){return Err("Android no concedió el permiso de cámara al auxiliar.".into());}Ok(())
}
fn helper_request(path:&str,serial:&str,request:Option<&CameraRequest>,cancel:Option<&AtomicBool>)->Result<serde_json::Value,String>{
    let cancelled=||cancel.is_some_and(|c|c.load(Ordering::Relaxed));
    if cancelled(){return Err("Prueba saltada".into());}
    let temp=tempfile::tempdir().map_err(|e|e.to_string())?;
    let token=format!("wt{}{}",chrono::Utc::now().timestamp_millis(),temp.path().file_name().and_then(|v|v.to_str()).unwrap_or("probe").replace('.',""));
    if token.len()>80||!token.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-'){return Err("Identificador de prueba inválido.".into());}
    let kind=request.map(|r|r.kind.as_str()).unwrap_or("inventory");
    if !matches!(kind,"inventory"|"sensor"|"photo"|"video"|"eis"){return Err("Tipo de prueba inválido.".into());}
    let mut command=format!("am start -n {PKG}/.CameraProbeActivity --es wt_token {token} --es wt_kind {kind}");
    if let Some(r)=request{
        if !valid_id(&r.logical)||(!r.physical.is_empty()&&!valid_id(&r.physical))||r.width>20000||r.height>20000||r.fps>120||r.fps==0{return Err("Parámetros Camera2 inválidos.".into());}
        command.push_str(&format!(" --es wt_logical {} --ei wt_width {} --ei wt_height {} --ei wt_fps {} --ez wt_max {}",r.logical,r.width,r.height,r.fps,r.maximum));
        if !r.physical.is_empty(){command.push_str(&format!(" --es wt_physical {}",r.physical));}
    }
    shell(path,serial,&format!("am force-stop {PKG}"))?;
    if cancelled(){return Err("Prueba saltada".into());}
    let launch=shell(path,serial,&command)?;
    if launch.contains("Error")||launch.contains("Exception"){return Err("No se pudo iniciar el auxiliar Camera2.".into());}
    let began=Instant::now();
    loop{
        if cancelled(){let _=shell(path,serial,&format!("am force-stop {PKG}"));let _=shell(path,serial,&format!("run-as {PKG} rm -f files/{token}.json files/{token}.tmp cache/wt-{token}.mp4"));return Err("Prueba saltada".into());}
        let poll=format!("run-as {PKG} cat files/{token}.json");
        if let Ok(raw)=shell(path,serial,&poll){
            if let Ok(value)=serde_json::from_str::<serde_json::Value>(&raw){
                let _=shell(path,serial,&format!("run-as {PKG} rm -f files/{token}.json"));
                let _=shell(path,serial,&format!("am force-stop {PKG}"));
                return Ok(value);
            }
        }
        if began.elapsed()>Duration::from_secs(30){let _=shell(path,serial,&format!("am force-stop {PKG}"));return Err("No respondió el auxiliar Camera2. Desbloquea el teléfono, comprueba los avisos de instalación y permisos y vuelve a intentarlo.".into());}
        thread::sleep(Duration::from_millis(450));
    }
}
pub fn camera_inventory(path:&str,serial:&str)->Result<Vec<CameraInfo>,String>{
    let raw=helper_request(path,serial,None,None)?;
    if raw["status"]!="ok"{return Err(raw["detail"].as_str().unwrap_or("No se pudo inventariar Camera2").to_owned());}
    serde_json::from_value(raw["cameras"].clone()).map_err(|e|format!("Inventario Camera2 inválido: {e}"))
}
#[derive(Serialize)]
pub struct CameraContext{pub logical:String,pub physical:String,pub frames:u32,pub physical_confirmed:bool,pub log_source:String}
fn camera_log_line(s:&str)->bool{
    s.contains("NormalPipe")&&(s.contains("SensorName")||s.contains("queryIQTable"))
}
struct LiveCameraLog{child:Child,lines:Arc<Mutex<Vec<String>>>}
impl LiveCameraLog{
    fn start(path:&str,serial:&str)->Option<Self>{
        let mut cmd=Command::new(if path.is_empty(){"adb"}else{path});
        cmd.args(["-s",serial,"logcat","-b","main","-b","system","-v","epoch","-T","1","NormalPipe:V","*:S"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
        let mut child=cmd.spawn().ok()?;let stdout=child.stdout.take()?;
        let lines=Arc::new(Mutex::new(Vec::new()));let target=lines.clone();
        thread::spawn(move||{
            for line in BufReader::new(stdout).lines().map_while(Result::ok){
                if !camera_log_line(&line)||line.len()>8192{continue;}
                if let Ok(mut dst)=target.lock(){if dst.len()<12000{dst.push(line);}}
            }
        });
        Some(Self{child,lines})
    }
    fn finish(mut self)->String{
        let _=self.child.kill();let _=self.child.wait();
        thread::sleep(Duration::from_millis(100));
        let result=self.lines.lock().map(|v|v.join("\n")).unwrap_or_default();result
    }
}
impl Drop for LiveCameraLog{fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();}}
fn scoped_camera_logs(raw:&str,start:f64,end:f64)->String{
    raw.lines().filter(|l|camera_log_line(l)&&l.split_whitespace().next().and_then(|s|s.parse::<f64>().ok()).is_some_and(|v|v>=start&&v<=end)).collect::<Vec<_>>().join("\n")
}
pub fn camera_test(path:&str,serial:&str,request:&CameraRequest,cancel:&AtomicBool,catalog_root:&std::path::Path)->Result<CameraTestResult,String>{
    let live=LiveCameraLog::start(path,serial);
    let precise=shell(path,serial,"date +%s.%N").ok().and_then(|s|s.trim().parse::<f64>().ok()).filter(|v|v.is_finite()&&*v>0.0);
    let start=match precise{Some(v)=>v,None=>shell(path,serial,"date +%s")?.trim().parse::<f64>().map_err(|_|"No se pudo obtener la hora del teléfono")?};
    thread::sleep(Duration::from_millis(200));
    let raw=helper_request(path,serial,Some(request),Some(cancel))?;
    let end=shell(path,serial,"date +%s.%N").ok().and_then(|s|s.trim().parse::<f64>().ok()).filter(|v|v.is_finite()&&*v>=start).or_else(||shell(path,serial,"date +%s").ok().and_then(|s|s.trim().parse::<f64>().ok()).map(|v|v+0.999)).unwrap_or(start+45.0);
    let streamed=live.map(LiveCameraLog::finish).unwrap_or_default();
    if raw["status"]!="ok"{return Ok(CameraTestResult{available:false,detail:raw["detail"].as_str().unwrap_or("El HAL no permitió la prueba").to_owned(),evidence:None,frames:0,eis_mode:None,physical_ids:vec![]});}
    if raw["logical"].as_str()!=Some(request.logical.as_str())||raw["physical"].as_str()!=Some(request.physical.as_str()){return Err("El resultado no corresponde a la cámara solicitada.".into());}
    let frames=raw["frames"].as_u64().unwrap_or(0).min(u32::MAX as u64) as u32;
    let physical_ids:Vec<String>=serde_json::from_value(raw["active"].clone()).unwrap_or_default();
    let mut ev=Evidence{captures:serde_json::from_value(raw["captures"].clone()).map_err(|e|e.to_string())?,runtime:None,active_camera_ids:vec![request.logical.clone()],notes:vec![],processing_signals:serde_json::from_value(raw["signals"].clone()).unwrap_or_default(),sensors:vec![],camera_context:None};
    ev.active_camera_ids.extend(physical_ids.iter().cloned());
    let eis_mode=raw["eis_mode"].as_i64().filter(|v|*v>=0&&*v<=2).map(|v|v as i32);
    if let Some(mode)=eis_mode{ev.processing_signals.push(format!("Camera2 CaptureResult CONTROL_VIDEO_STABILIZATION_MODE={mode}"));}
    ev.notes.push(format!("Camera2: cámara lógica {}; {}. Fotogramas con CaptureResult: {frames}.",request.logical,if request.physical.is_empty(){"salida lógica".to_owned()}else{format!("salida solicitada explícitamente al sensor físico {}",request.physical)}));
    if !request.physical.is_empty(){ev.notes.push(if physical_ids.contains(&request.physical){"El sensor físico solicitado aparece en los resultados de captura.".into()}else{"La salida física fue solicitada, pero el HAL no facilitó una identificación física explícita en CaptureResult.".into()});}
    if matches!(request.kind.as_str(),"video"|"eis"){ev.notes.push("El vídeo se generó mediante Camera2 y MediaRecorder, sin audio. EIS informado no demuestra la eficacia óptica ni los modos exclusivos de la cámara del fabricante.".into());}
    let (catalog,_)=crate::hardware_catalog::load(catalog_root);
    let mut scoped=scoped_camera_logs(&streamed,start,end);
    let mut log_source="Captura continua de NormalPipe durante la operación".to_owned();
    if technical_profile::camera_observations(&scoped,&catalog).iter().all(|s|s.models.is_empty()||s.modes.is_empty()){
        let dump=shell(path,serial,"logcat -d -b main -b system -v epoch NormalPipe:V '*:S' | grep -E 'SensorName|queryIQTable'").unwrap_or_default();
        let fallback=scoped_camera_logs(&dump,start,end);
        if !fallback.is_empty(){scoped.push('\n');scoped.push_str(&fallback);log_source.push_str(" + recuperación del búfer");}
    }
    if precise.is_none(){log_source.push_str(" · límite temporal con precisión de un segundo");}
    ev.runtime=technical_profile::camera_runtime(&scoped);
    ev.sensors=technical_profile::camera_observations(&scoped,&catalog);
    ev.camera_context=Some(CameraContext{logical:request.logical.clone(),physical:request.physical.clone(),frames,physical_confirmed:!request.physical.is_empty()&&physical_ids.contains(&request.physical),log_source});
    if ev.sensors.is_empty(){ev.notes.push("El controlador no publicó identificadores o modos de lectura accesibles en el intervalo de esta prueba; no se atribuye un sensor por su índice Camera2.".into());}
    Ok(CameraTestResult{available:frames>0||!ev.captures.is_empty(),detail:"Prueba Camera2 finalizada.".into(),evidence:Some(ev),frames,eis_mode,physical_ids})
}
pub fn pattern_start(path:&str,serial:&str)->Result<(),String>{
    let installed=shell(path,serial,&format!("pm list packages {PKG}"))?;
    if installed.lines().any(|l|l.trim()==format!("package:{PKG}")){return Err("Ya hay un auxiliar WindozeTrust instalado; no se sobrescribe ni se elimina.".into());}
    let dir=tempfile::tempdir().map_err(|e|e.to_string())?;let apk=dir.path().join("helper.apk");std::fs::write(&apk,APK).map_err(|e|e.to_string())?;
    let local=apk.to_str().ok_or("Ruta temporal inválida")?;
    let out=adb::run(path,&["-s",serial,"install",local])?;
    if !out.contains("Success"){return Err("No se pudo instalar el auxiliar de pantalla".into());}
    let launch=shell(path,serial,&format!("am start -n {PKG}/.PanelPatternActivity"));
    if !matches!(&launch,Ok(s) if !s.contains("Error")&&!s.contains("Exception")){let _=pattern_stop(path,serial);return Err("No se pudo abrir el patrón".into());}Ok(())
}
pub fn pattern_stop(path:&str,serial:&str)->Result<(),String>{let out=adb::run(path,&["-s",serial,"uninstall",PKG])?;if out.contains("Success"){Ok(())}else{Err("No se pudo retirar el auxiliar temporal".into())}}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn jpeg_dimensions(){let b=[255,216,255,192,0,8,8,0x0b,0xb8,0x0f,0xa0,1];assert_eq!(jpeg(&b),Some((4000,3000)));assert_eq!(jpeg(&b[..8]),None);}
    fn bx(t:&[u8;4],b:&[u8])->Vec<u8>{let mut a=((b.len()+8) as u32).to_be_bytes().to_vec();a.extend(t);a.extend(b);a}
    #[test]fn mp4_video_metadata(){
        let mut hdlr=vec![0;12];hdlr[8..12].copy_from_slice(b"vide");
        let mut mdhd=vec![0;20];mdhd[12..16].copy_from_slice(&30000u32.to_be_bytes());mdhd[16..20].copy_from_slice(&90000u32.to_be_bytes());
        let mut entry=vec![0;28];entry[24..26].copy_from_slice(&1920u16.to_be_bytes());entry[26..28].copy_from_slice(&1080u16.to_be_bytes());
        let mut stsd=vec![0;8];stsd[7]=1;stsd.extend(bx(b"avc1",&entry));
        let mut stts=vec![0;8];stts[7]=1;stts.extend(90u32.to_be_bytes());stts.extend(1000u32.to_be_bytes());
        let mut stbl=bx(b"stsd",&stsd);stbl.extend(bx(b"stts",&stts));
        let mut mdia=bx(b"hdlr",&hdlr);mdia.extend(bx(b"mdhd",&mdhd));mdia.extend(bx(b"minf",&bx(b"stbl",&stbl)));
        let v=mp4(&bx(b"moov",&bx(b"trak",&bx(b"mdia",&mdia)))).unwrap();
        assert_eq!((v.width,v.height),(1920,1080));assert_eq!(v.fps,Some(30.0));assert_eq!(v.duration_seconds,Some(3.0));
    }
    #[test]fn scoped_logs_exclude_prior_or_nonhardware_lines(){let raw="100.1 I NormalPipe: SensorName=old\n100.9 I NormalPipe: SensorName=new\n101.0 I Other: SECRET\n101.2 I NormalPipe: [queryIQTable] sensorIdx(0)";let v=scoped_camera_logs(raw,100.8,101.5);assert!(!v.contains("old"));assert!(!v.contains("SECRET"));assert!(v.contains("new"));assert!(v.contains("queryIQTable"));}
    #[test]fn new_logs_only(){assert_eq!(filtered_logs("100.23 old\n101.2 new\nother",101),"101.2 new");}
    #[test]fn malformed_containers(){assert!(mp4(&[0,0,0,1,109,111,111,118]).is_none());assert!(jpeg(&[255,216,255,192,255,255]).is_none());}
}
