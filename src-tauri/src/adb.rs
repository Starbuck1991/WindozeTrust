use serde::Serialize;
use std::{io::Read, process::{Command, Stdio}, thread, time::Duration};
use std::{sync::{atomic::{AtomicBool,Ordering},mpsc},time::Instant};
#[derive(Serialize, Debug, PartialEq)]
pub struct Device { pub serial: String, pub state: String, pub model: String }

fn read_bounded(r:&mut impl Read)->std::io::Result<Vec<u8>>{
    const LIMIT:usize=16*1024*1024+1;
    let mut data=Vec::new();let mut buf=[0u8;8192];
    loop{let n=r.read(&mut buf)?;if n==0{break;}let keep=n.min(LIMIT.saturating_sub(data.len()));data.extend_from_slice(&buf[..keep]);}
    Ok(data)
}
pub fn capture(program: &str, args: &[&str], timeout: Duration) -> Result<(i32,String,String), String> {
    capture_cancel(program,args,timeout,None)
}
pub fn capture_cancel(program:&str,args:&[&str],timeout:Duration,cancel:Option<&AtomicBool>)->Result<(i32,String,String),String>{
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd.spawn().map_err(|e| format!("ADB: {e}. Comprueba la ruta a adb.exe."))?;
    let mut stdout = child.stdout.take().ok_or("ADB stdout no disponible")?;
    let mut stderr = child.stderr.take().ok_or("ADB stderr no disponible")?;
    let (tx,rx)=mpsc::channel();
    let out_tx=tx.clone();
    thread::spawn(move||{let _=out_tx.send((true,read_bounded(&mut stdout)));});
    thread::spawn(move||{let _=tx.send((false,read_bounded(&mut stderr)));});
    let start=Instant::now();
    let status=loop{
        if cancel.is_some_and(|c|c.load(Ordering::Relaxed))||start.elapsed()>=timeout{
            let _=child.kill();let _=child.wait();
            return Err(if cancel.is_some_and(|c|c.load(Ordering::Relaxed)){"Operación cancelada".into()}else{format!("Tiempo de espera agotado ({} s)",timeout.as_secs())});
        }
        match child.try_wait(){Ok(Some(s))=>break s,Ok(None)=>thread::sleep(Duration::from_millis(80)),Err(e)=>{let _=child.kill();let _=child.wait();return Err(e.to_string());}}
    };
    // Inherited pipe handles must not turn a bounded process wait into an
    // unbounded reader-thread join. ADB's server may outlive its client.
    let mut bytes=Vec::new();let mut errors=Vec::new();
    for _ in 0..2{
        let (is_out,data)=rx.recv_timeout(Duration::from_secs(2)).map_err(|_|"Salida del proceso no finalizada")?;
        let data=data.map_err(|e|e.to_string())?;
        if is_out{bytes=data;}else{errors=data;}
    }
    if bytes.len()>16*1024*1024 || errors.len()>16*1024*1024 {return Err("Salida del proceso demasiado grande".into());}
    Ok((status.code().unwrap_or(-1),String::from_utf8_lossy(&bytes).into_owned(),String::from_utf8_lossy(&errors).into_owned()))
}
pub fn copy_shell_file(program:&str,serial:&str,remote:&str,local:&std::path::Path,size:u64,cancel:&AtomicBool)->Result<(),String>{
    if !remote.starts_with('/')||!remote.ends_with(".apk")||!remote.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-+=~@".contains(&b))||remote.split('/').any(|p|p=="."||p==".."){return Err("Ruta APK no válida".into());}
    let file=std::fs::File::create(local).map_err(|e|e.to_string())?;
    let mut cmd=Command::new(program);
    cmd.args(["-s",serial,"exec-out","cat",remote]).stdin(Stdio::null()).stdout(Stdio::from(file)).stderr(Stdio::null());
    #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
    let mut child=cmd.spawn().map_err(|e|e.to_string())?;
    let started=Instant::now();
    let limit=Duration::from_secs((30+size.div_ceil(2*1024*1024)).clamp(45,300));
    loop{
        let written=std::fs::metadata(local).map(|m|m.len()).unwrap_or(0);
        if cancel.load(Ordering::Relaxed)||started.elapsed()>limit||written>size{
            let _=child.kill();let _=child.wait();let _=std::fs::remove_file(local);return Err("Lectura APK interrumpida o fuera de límites".into());
        }
        match child.try_wait(){
            Ok(Some(status))=>{if status.success()&&std::fs::metadata(local).map(|m|m.len()).unwrap_or(0)==size{return Ok(());}let _=std::fs::remove_file(local);return Err("Lectura shell denegada o incompleta".into());},
            Ok(None)=>thread::sleep(Duration::from_millis(50)),
            Err(e)=>{let _=child.kill();let _=child.wait();let _=std::fs::remove_file(local);return Err(e.to_string());}
        }
    }
}
pub fn run(path:&str,args:&[&str])->Result<String,String>{
    let (code,out,err)=capture(if path.is_empty(){"adb"}else{path},args,Duration::from_secs(30))?;
    if code!=0{return Err(format!("ADB: {}",err.trim()));}Ok(out)
}
pub fn parse_devices(raw: &str) -> Vec<Device> {
    raw.lines().filter_map(|line| {
        let line=line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with('*') {return None;}
        let mut fields=line.split_whitespace();
        let serial=fields.next()?.to_string();
        let state=fields.next()?.to_string();
        if !matches!(state.as_str(),"device"|"offline"|"unauthorized"|"recovery"|"sideload"|"bootloader"|"no") {return None;}
        let model=fields.find_map(|x|x.strip_prefix("model:")).unwrap_or("").replace('_'," ");
        Some(Device{serial,state,model})
    }).collect()
}
pub fn wireless_serial(serial:&str)->bool{
    serial.contains(':')||serial.contains("_adb-tls")||serial.ends_with(".local")
}
// Deduplication is deliberately confined to the UI list. Internal ADB workflows
// need the full transport list, particularly when switching battery tests to Wi-Fi.
pub fn visible_devices(path:&str)->Result<Vec<Device>,String>{
    let rows=devices(path)?;
    if rows.iter().filter(|d|d.state=="device").count()<2||!rows.iter().any(|d|d.state=="device"&&wireless_serial(&d.serial)){return Ok(rows);}
    let keys=rows.iter().map(|d|if d.state=="device"{crate::device_db::identify_physical(path,&d.serial).ok().flatten().map(|id|id.key)}else{None}).collect();
    Ok(group_transports(rows,keys))
}
fn group_transports(rows:Vec<Device>,keys:Vec<Option<String>>)->Vec<Device>{
    let mut usb_counts=std::collections::BTreeMap::<String,usize>::new();
    for (row,key) in rows.iter().zip(&keys){if !wireless_serial(&row.serial){if let Some(k)=key{*usb_counts.entry(k.clone()).or_default()+=1;}}}
    let mut groups:Vec<(Device,Option<String>)>=Vec::new();
    for (row,key) in rows.into_iter().zip(keys){
        let matching=key.as_ref().filter(|k|usb_counts.get(*k).copied().unwrap_or(0)<=1).and_then(|k|groups.iter().position(|(existing,old)|old.as_ref()==Some(k)&&(wireless_serial(&row.serial)||wireless_serial(&existing.serial))));
        if let Some(i)=matching{
            if wireless_serial(&groups[i].0.serial)&&!wireless_serial(&row.serial){groups[i]=(row,key);}
        }else{groups.push((row,key));}
    }
    groups.into_iter().map(|(row,_)|row).collect()
}
pub fn devices(path: &str) -> Result<Vec<Device>, String> {
    run(path,&["devices","-l"]).map(|s|parse_devices(&s))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_authorized_and_unauthorized() {
        let ds=parse_devices("List of devices attached\r\nABC device product:p model:P6_Plus transport_id:1\r\nXYZ unauthorized\r\n");
        assert_eq!(ds.len(),2); assert_eq!(ds[0].model,"P6 Plus"); assert_eq!(ds[1].state,"unauthorized");
    }
    #[test] fn groups_verified_wifi_alias_and_prefers_usb() {
        let rows=parse_devices("192.168.1.9:5555 device model:P6_Plus\nABC device model:P6_Plus\nDEF device model:P6_Plus\n192.168.1.10:5555 device model:P6_Plus\n");
        let grouped=group_transports(rows,vec![Some("one".into()),Some("one".into()),Some("two".into()),None]);
        assert_eq!(grouped.iter().map(|d|d.serial.as_str()).collect::<Vec<_>>(),vec!["ABC","DEF","192.168.1.10:5555"]);
    }
    #[test] fn no_devices() { assert!(parse_devices("List of devices attached\n\n").is_empty()); }
}
