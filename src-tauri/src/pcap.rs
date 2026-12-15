use crate::{adb,phone_prompt::{PhoneAction,PhonePrompt}};
use serde::Deserialize;
use std::{collections::{BTreeMap,BTreeSet},fs,path::Path,time::{Duration,Instant},thread};
const PKG:&str="com.emanuelef.remote_capture";
const CTRL:&str="com.emanuelef.remote_capture/.activities.CaptureCtrl";
const SCRIPT:&str=include_str!("pcap_metadata.py");
const LIMIT:u64=16*1024*1024+65536;
const SAMPLE:u64=60;
#[derive(Deserialize)]
pub struct Host {pub kind:String,pub name:String}
#[derive(Deserialize)]
pub struct Flow {pub uid:i32,pub package:String,pub ip:String,pub port:u16,pub protocol:String,pub sent:u64,pub received:u64,pub hosts:Vec<Host>}
#[derive(Deserialize)]
pub struct Capture {pub packets:usize,pub skipped:usize,pub flows:Vec<Flow>,#[serde(skip)]pub seconds:u64,#[serde(skip)]pub installed:bool,#[serde(skip)]pub capped:bool,#[serde(skip)]pub cleanup_warning:Option<String>}
fn shell(path:&str,serial:&str,args:&[&str])->Result<String,String>{
    let mut command=vec!["-s",serial,"shell"];command.extend_from_slice(args);
    let (code,out,err)=adb::capture(if path.is_empty(){"adb"}else{path},&command,Duration::from_secs(10))?;
    if code!=0||out.contains("SecurityException")||out.contains("Permission Denial"){return Err(format!("ADB: {} {}",err.trim(),out.trim()));}
    Ok(out.trim().to_owned())
}
fn active(path:&str,serial:&str)->Result<bool,String>{
    let s=shell(path,serial,&["dumpsys","activity","services",PKG])?;
    if !s.contains("ACTIVITY MANAGER SERVICES"){return Err("No se pudo consultar el servicio de PCAPdroid.".into());}
    Ok(s.lines().any(|l|l.contains("ServiceRecord{")&&l.contains("com.emanuelef.remote_capture/.CaptureService")))
}
fn vpn_active(raw:&str)->bool{
    raw.lines().any(|line|line.contains("NetworkAgentInfo")&&(line.contains("Transports: VPN")||line.contains("Transports:VPN")||line.contains("type: VPN")||line.contains("type:VPN")||line.contains("VPN[")))
}
fn installed_for(path:&str,serial:&str,user:&str)->Result<bool,String>{
    let s=shell(path,serial,&["pm","list","packages","--user",user,PKG])?;
    if s.is_empty(){return Ok(false);}
    if !s.lines().all(|l|l.starts_with("package:")){return Err("Inventario de PCAPdroid no reconocido.".into());}
    Ok(s.lines().any(|l|l.trim()==format!("package:{PKG}")))
}
fn uid_map(raw:&str)->BTreeMap<String,String>{
    let mut all:BTreeMap<String,BTreeSet<String>>=BTreeMap::new();
    for line in raw.lines(){
        let Some((package,uid))=line.trim().strip_prefix("package:").and_then(|v|v.split_once(" uid:"))else{continue;};
        if package.is_empty()||!package.bytes().all(|b|b.is_ascii_alphanumeric()||b"._".contains(&b))||uid.parse::<i32>().is_err(){continue;}
        all.entry(uid.to_owned()).or_default().insert(package.to_owned());
    }
    all.into_iter().filter_map(|(id,p)|if p.len()==1{Some((id,p.into_iter().next().unwrap()))}else{None}).collect()
}
fn local(p:&Path)->Result<&str,String>{p.to_str().ok_or("Ruta local inválida.".into())}
fn python(exe:&Path,args:&[&str],seconds:u64)->Result<(),String>{
    let (code,out,err)=adb::capture(local(exe)?,args,Duration::from_secs(seconds))?;
    if code!=0{return Err(format!("PCAPdroid: {}",format!("{out} {err}").chars().take(1000).collect::<String>()));}
    Ok(())
}
fn remote_size(path:&str,serial:&str,remote:&str)->Option<u64>{
    shell(path,serial,&["stat","-c","%s",remote]).ok()?.parse().ok()
}
fn control(path:&str,serial:&str,user:&str,args:&[&str])->Result<(),String>{
    let mut cmd=vec!["am","start","--user",user,"-n",CTRL];cmd.extend_from_slice(args);
    let out=shell(path,serial,&cmd)?;
    if out.contains("Error:")||!out.contains("Starting:"){return Err("Android no inició la actividad de control de PCAPdroid.".into());}
    Ok(())
}
pub fn capture(path:&str,serial:&str,user:&str,root:&str,progress:&dyn Fn(String),cancel:&std::sync::atomic::AtomicBool,phone:&dyn Fn(Option<PhoneAction>))->Result<Capture,String>{
    use std::sync::atomic::Ordering;
    if user.parse::<u32>().is_err(){return Err("Usuario Android desconocido.".into());}
    let exe=crate::updates::paths(Path::new(root)).engines.join("exodus/Scripts/python.exe");
    if !exe.is_file(){return Err("Prepara los analizadores antes de capturar tráfico.".into());}
    progress("Red: comprobando VPN y PCAPdroid".into());
    let always=shell(path,serial,&["settings","--user",user,"get","secure","always_on_vpn_app"])?;
    if !always.is_empty()&&always!="null"{return Err("VPN permanente configurada; no se sustituirá.".into());}
    let connection=shell(path,serial,&["dumpsys","connectivity"])?;
    if !connection.contains("NetworkAgentInfo")&&!connection.contains("Current Networks"){return Err("No se pudo verificar el estado de las VPN.".into());}
    if vpn_active(&connection)||active(path,serial)?{return Err("Hay una VPN o captura activa; no se modificará.".into());}
    let tmp=tempfile::Builder::new().prefix("wtpcap-").tempdir().map_err(|e|e.to_string())?;
    let script=tmp.path().join("pcap_metadata.py");fs::write(&script,SCRIPT).map_err(|e|e.to_string())?;
    let mut installed=false;
    if !installed_for(path,serial,user)?{
        progress("Red: descargando PCAPdroid oficial y verificando SHA-256".into());
        let apk=tmp.path().join("pcapdroid.apk");
        python(&exe,&["-I",local(&script)?,"--download",local(&apk)?],180)?;
        let _prompt=PhonePrompt::new(phone,PhoneAction::Install);
        progress("Red: instalando PCAPdroid".into());
        let (code,out,err)=adb::capture(if path.is_empty(){"adb"}else{path},&["-s",serial,"install","--user",user,local(&apk)?],Duration::from_secs(120))?;
        if code!=0||!out.lines().any(|l|l.trim()=="Success")||!installed_for(path,serial,user)?{return Err(format!("Instalación PCAPdroid: {out} {err}"));}
        installed=true;
    }
    let package=shell(path,serial,&["dumpsys","package",PKG])?;
    let version=package.lines().find_map(|l|l.trim().strip_prefix("versionCode=").and_then(|s|s.split_whitespace().next()?.parse::<u32>().ok()));
    if !version.is_some_and(|v|v>=79){return Err("Versión de PCAPdroid sin metadatos compatibles.".into());}
    let mapping=uid_map(&shell(path,serial,&["pm","list","packages","-U","--user",user])?);
    let map_file=tmp.path().join("uids.json");fs::write(&map_file,serde_json::to_vec(&mapping).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    let name=format!("windozetrust-{}.pcap",tmp.path().file_name().and_then(|s|s.to_str()).ok_or("Identificador de captura inválido")?);
    if !name.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){return Err("Identificador inválido.".into());}
    let remote=format!("/storage/emulated/{user}/Download/PCAPdroid/{name}");
    if remote_size(path,serial,&remote).is_some(){return Err("Ya existe el fichero de captura.".into());}
    // Re-check immediately before starting. Never stop a pre-existing VPN.
    if active(path,serial)?||vpn_active(&shell(path,serial,&["dumpsys","connectivity"])?){return Err("Ha aparecido una VPN o captura activa.".into());}
    if cancel.load(Ordering::Relaxed){return Err("Captura cancelada antes de iniciar la VPN.".into());}
    let start_prompt=PhonePrompt::new(phone,PhoneAction::CaptureStart);
    progress("Red: iniciando captura y VPN".into());
    control(path,serial,user,&["--es","action","start","--es","pcap_dump_mode","pcap_file","--es","pcap_name",&name,
        "--ez","root_capture","false","--ez","tls_decryption","false","--ez","socks5_enabled","false","--ez","auto_block_private_dns","false",
        "--es","block_quic","never","--es","ip_mode","both","--ez","pcapng_format","false","--ez","dump_extensions","true",
        "--ez","full_payload","false","--ei","snaplen","65535","--ei","max_dump_size","16777216"])?;
    let start_wait=Instant::now();
    loop{
        if active(path,serial)?&&remote_size(path,serial,&remote).is_some(){break;}
        if start_wait.elapsed()>=Duration::from_secs(90){
            return Err("No se confirmó el inicio de la captura en 90 s. Cancela el diálogo pendiente o detén PCAPdroid en el teléfono si llegó a iniciarse.".into());
        }
        if cancel.load(Ordering::Relaxed){progress("Red: cancela la autorización pendiente en Android; si se inició la VPN se detendrá antes de salir.".into());}else{progress(format!("Red: esperando autorización en Android ({} s)",start_wait.elapsed().as_secs()));}
        thread::sleep(Duration::from_secs(2));
    }
    drop(start_prompt);
    let start=Instant::now();let mut capped=false;
    while start.elapsed()<Duration::from_secs(SAMPLE)&&!cancel.load(Ordering::Relaxed){
        if !active(path,serial).unwrap_or(false){break;}
        if remote_size(path,serial,&remote).is_some_and(|n|n>=16*1024*1024-65536){capped=true;break;}
        progress(format!("Red: captura {}/{} s; utiliza el teléfono con normalidad",start.elapsed().as_secs(),SAMPLE));
        thread::sleep(Duration::from_secs(2));
    }
    let seconds=start.elapsed().as_secs();
    if active(path,serial)?{
        let _prompt=PhonePrompt::new(phone,PhoneAction::CaptureStop);
        progress("Red: deteniendo captura".into());
        control(path,serial,user,&["--es","action","stop"])?;
        let wait=Instant::now();
        while active(path,serial)?{
            if wait.elapsed()>=Duration::from_secs(90){return Err("No se confirmó la detención. Detén PCAPdroid en el teléfono; no se analizará una captura activa.".into());}
            progress(format!("Red: esperando detener captura ({} s)",wait.elapsed().as_secs()));
            thread::sleep(Duration::from_secs(2));
        }
    }
    if cancel.load(Ordering::Relaxed){let _=shell(path,serial,&["rm","-f",&remote]);return Err("Captura interrumpida tras detener PCAPdroid.".into());}
    let size=remote_size(path,serial,&remote).ok_or("Archivo PCAP no accesible por ADB.")?;
    capped|=size>=16*1024*1024-65536;
    if size<24||size>LIMIT{return Err("Tamaño PCAP fuera de límites.".into());}
    progress("Red: recuperando captura y extrayendo metadatos localmente".into());
    let dump=tmp.path().join("capture.pcap");
    let (code,_,err)=adb::capture(if path.is_empty(){"adb"}else{path},&["-s",serial,"pull",&remote,local(&dump)?],Duration::from_secs(60))?;
    if code!=0||fs::metadata(&dump).map(|m|m.len()).unwrap_or(0)!=size{return Err(format!("No se recuperó la captura completa: {err}"));}
    let cleanup_warning=if shell(path,serial,&["rm","-f",&remote]).is_err(){Some(format!("No se pudo eliminar la captura temporal del teléfono: {remote}"))}else{None};
    let out=tmp.path().join("flows.json");
    python(&exe,&["-I",local(&script)?,"--parse",local(&dump)?,local(&map_file)?,local(&out)?],90)?;
    if fs::metadata(&out).map_err(|e|e.to_string())?.len()>32*1024*1024{return Err("Metadatos demasiado grandes.".into());}
    let mut result:Capture=serde_json::from_slice(&fs::read(out).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    result.seconds=seconds;result.installed=installed;result.capped=capped;result.cleanup_warning=cleanup_warning;
    Ok(result)
}
#[cfg(test)]
mod tests{
    #[test]fn shared_uid_unattributed(){let map=super::uid_map("package:com.a uid:1001\npackage:com.b uid:1001\npackage:com.c uid:1002");assert!(!map.contains_key("1001"));assert_eq!(map.get("1002").map(String::as_str),Some("com.c"));}
    #[test]fn vpn_detection(){assert!(super::vpn_active("NetworkAgentInfo{ network{100} Transports: VPN Capabilities: INTERNET }"));assert!(!super::vpn_active("NetworkRequest [ Transports: VPN ]"));}
}
