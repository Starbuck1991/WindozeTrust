//! Interactive hardware verification. Only new captures are read; nothing is deleted from the media library.
use crate::{adb,technical_profile};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeSet,io::Read,process::{Command,Stdio},time::{Duration,Instant},thread};
use regex::Regex;
const APK:&[u8]=include_bytes!(concat!(env!("OUT_DIR"),"/battery-helper.apk"));
const PKG:&str="org.windozetrust.batterytest";
const MAX:u64=128*1024*1024;
#[derive(Serialize,Deserialize)]
pub struct Baseline{serial:String,kind:String,start:i64,ids:Vec<u64>,media_available:bool,pub launch_note:String}
#[derive(Serialize)]
pub struct Capture{pub width:u32,pub height:u32,pub format:String,pub fps:Option<f64>,pub duration_seconds:Option<f64>,pub source:String}
#[derive(Serialize)]
pub struct Evidence{pub captures:Vec<Capture>,pub runtime:Option<String>,pub active_camera_ids:Vec<String>,pub notes:Vec<String>,pub processing_signals:Vec<String>}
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
    let mut ev=Evidence{captures:Vec::new(),runtime:None,active_camera_ids:Vec::new(),notes:Vec::new(),processing_signals:Vec::new()};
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
    #[test]fn new_logs_only(){assert_eq!(filtered_logs("100.23 old\n101.2 new\nother",101),"101.2 new");}
    #[test]fn malformed_containers(){assert!(mp4(&[0,0,0,1,109,111,111,118]).is_none());assert!(jpeg(&[255,216,255,192,255,255]).is_none());}
}
