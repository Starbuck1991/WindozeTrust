//! Independently managed, informational hardware catalog. Never executes catalog contents.
use crate::{update_progress,updates::Source};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{fs,io::{Read,Write},path::{Path,PathBuf},time::Duration};

pub const BUNDLED:&str=include_str!("hardware_catalog.json");
const MAX_BYTES:u64=2*1024*1024;
const MAX_STATE:u64=MAX_BYTES*3;
const FILE:&str="hardware-catalog-state.json";
const DOWNLOAD:&str=r#"
param([Parameter(Mandatory=$true)][string]$Destination)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$headers=@{'User-Agent'='WindozeTrust';'Accept'='application/vnd.github+json'}
$meta=Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/Starbuck1991/WindozeTrust/contents/src-tauri/src/hardware_catalog.json?ref=main' -Headers $headers -TimeoutSec 30
if ($meta.type -ne 'file' -or $meta.encoding -ne 'base64' -or $meta.sha -notmatch '^[0-9a-f]{40}$' -or $meta.size -le 0 -or $meta.size -gt 2097152 -or $meta.content.Length -gt 3000000) { throw 'Invalid GitHub catalog metadata' }
$bytes=[Convert]::FromBase64String($meta.content)
if ($bytes.Length -ne $meta.size) { throw 'Catalog length mismatch' }
$header=[Text.Encoding]::ASCII.GetBytes(('blob '+$bytes.Length+[char]0))
$sha=[Security.Cryptography.SHA1]::Create()
try { $null=$sha.TransformBlock($header,0,$header.Length,$header,0);$null=$sha.TransformFinalBlock($bytes,0,$bytes.Length)
    $actual=[BitConverter]::ToString($sha.Hash).Replace('-','').ToLowerInvariant()
} finally { $sha.Dispose() }
if ($actual -ne $meta.sha) { throw 'Git blob integrity mismatch' }
[IO.File]::WriteAllBytes($Destination,$bytes)
"#;

#[derive(Default,Serialize,Deserialize)]
struct Cache {
    #[serde(default)] source:Source,
    #[serde(default)] catalog:String,
    #[serde(default)] sha256:String,
}
fn version(v:&Value)->Option<(chrono::NaiveDate,u32)>{
    let (date,revision)=v.get("version")?.as_str()?.split_once('.')?;
    if date.len()!=10||revision.is_empty()||revision.len()>9||!revision.bytes().all(|b|b.is_ascii_digit()){return None;}
    Some((chrono::NaiveDate::parse_from_str(date,"%Y-%m-%d").ok()?,revision.parse().ok()?))
}
fn text(v:&Value,max:usize)->bool{
    v.as_str().is_some_and(|s|!s.trim().is_empty()&&s.len()<=max&&!s.chars().any(char::is_control))
}
fn source_url(v:&Value)->bool{
    text(v,1024)&&v.as_str().and_then(|s|url::Url::parse(s).ok()).is_some_and(|u|u.scheme()=="https"&&u.host_str().is_some()&&u.username().is_empty()&&u.password().is_none())
}
fn object_key(k:&str,upper:bool)->bool{
    !k.is_empty()&&k.len()<=80&&k.bytes().all(|b|b.is_ascii_digit()||b"_-".contains(&b)||if upper{b.is_ascii_uppercase()}else{b.is_ascii_lowercase()})
}
fn hex_id(v:&str)->bool{
    v.strip_prefix("0x").is_some_and(|s|!s.is_empty()&&s.len()<=8&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
}
fn validate(raw:&str)->Result<Value,String>{
    if raw.len() as u64>MAX_BYTES{return Err("Catálogo demasiado grande".into());}
    let v:Value=serde_json::from_str(raw).map_err(|e|format!("JSON de catálogo inválido: {e}"))?;
    if v["schema"].as_u64()!=Some(1)||version(&v).is_none()||!source_url(&v["cpu_source"]){return Err("Esquema, versión o fuente CPU inválidos".into());}
    let cpu=v["arm_cores"].as_object().ok_or("Tabla ARM ausente")?;
    if cpu.len()<10||cpu.len()>10000||!cpu.iter().all(|(k,n)|k.split_once(':').is_some_and(|(a,b)|hex_id(a)&&hex_id(b))&&text(n,180)){return Err("Identificadores ARM inválidos".into());}
    for group in ["panels","sensors","touch"]{
        let entries=v[group].as_object().ok_or("Sección de componentes ausente")?;
        if entries.is_empty()||entries.len()>10000{return Err(format!("Sección {group} inválida"));}
        for (k,n) in entries{
            if !object_key(k,group=="sensors")||!n.is_object()||!text(&n["manufacturer"],180)||!source_url(&n["source"]){return Err(format!("Componente inválido en {group}"));}
            if group=="panels"&&(!text(&n["technology"],80)||!text(&n["specification"],500)){return Err("Ficha DDIC inválida".into());}
            if group=="sensors"{
                if !n["mp"].as_u64().is_some_and(|x|(1..=2000).contains(&x)){return Err("Resolución nominal inválida".into());}
                if n.get("width").is_some()||n.get("height").is_some(){
                    if !["width","height"].iter().all(|k|n[*k].as_u64().is_some_and(|x|(1..=100000).contains(&x))){return Err("Dimensiones de sensor inválidas".into());}
                }
            }
        }
    }
    Ok(v)
}
fn hash(raw:&str)->String{format!("{:x}",Sha256::digest(raw.as_bytes()))}
fn read_limited(path:&Path,max:u64)->Result<String,String>{
    let f=fs::File::open(path).map_err(|e|e.to_string())?;
    let mut bytes=Vec::new();f.take(max+1).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    if bytes.len() as u64>max{return Err("Archivo demasiado grande".into());}
    String::from_utf8(bytes).map_err(|e|e.to_string())
}
fn read_cache(root:&Path)->Result<Cache,String>{
    let path=root.join(FILE);
    if !path.exists(){return Ok(Cache::default());}
    let raw=read_limited(&path,MAX_STATE)?;
    serde_json::from_str(&raw).map_err(|e|format!("Estado de catálogo inválido: {e}"))
}
fn bundled()->Value{validate(BUNDLED).expect("bundled hardware catalog must validate")}
fn cached(cache:&Cache)->Option<Value>{
    if cache.catalog.is_empty()||hash(&cache.catalog)!=cache.sha256{return None;}
    let v=validate(&cache.catalog).ok()?;
    (version(&v)>=version(&bundled())).then_some(v)
}
pub fn load(root:&Path)->(Value,&'static str){
    if let Some(v)=read_cache(root).ok().and_then(|c|cached(&c)){return (v,"Catálogo local actualizado (SHA-256 verificado)");}
    (bundled(),"Catálogo integrado de respaldo")
}
pub fn status(root:&Path)->Source{
    let mut source=match read_cache(root){
        Ok(c)=>{
            let mut s=c.source.clone();
            if cached(&c).is_none(){
                s.last_success=0;
                if !c.catalog.is_empty(){s.error="Catálogo local inválido u obsoleto; se utiliza el integrado.".into();s.last_attempt=0;}
                s.revision=format!("{} (integrado)",bundled()["version"].as_str().unwrap_or(""));
            }
            s
        },
        Err(e)=>Source{error:e,revision:format!("{} (integrado)",bundled()["version"].as_str().unwrap_or("")),..Source::default()}
    };
    if source.revision.is_empty(){source.revision=format!("{} (integrado)",bundled()["version"].as_str().unwrap_or(""));}source
}
pub fn is_due(root:&Path,now:i64)->bool{
    let t=status(root).last_attempt;t<=0||t>now||now.saturating_sub(t)>=86400
}
fn save(root:&Path,cache:&Cache)->Result<(),String>{
    fs::create_dir_all(root).map_err(|e|e.to_string())?;
    let mut file=tempfile::NamedTempFile::new_in(root).map_err(|e|e.to_string())?;
    serde_json::to_writer(&mut file,cache).map_err(|e|e.to_string())?;
    file.flush().map_err(|e|e.to_string())?;file.as_file().sync_all().map_err(|e|e.to_string())?;
    file.persist(root.join(FILE)).map_err(|e|e.error.to_string())?;Ok(())
}
fn activate(cache:&mut Cache,raw:&str,now:i64)->Result<(),String>{
    let v=validate(raw)?;
    let min=cached(cache).unwrap_or_else(bundled);
    if version(&v)<version(&min){return Err("Se rechazó una versión anterior del catálogo".into());}
    if version(&v)==version(&min)&&v!=min{return Err("La versión del catálogo no cambió pero sus datos sí".into());}
    let digest=hash(raw);
    cache.catalog=raw.to_owned();cache.sha256=digest.clone();
    cache.source.last_success=now;cache.source.error.clear();
    cache.source.revision=format!("{} · SHA-256 {}",v["version"].as_str().unwrap_or(""),digest);
    Ok(())
}
fn download(emit:&dyn Fn(update_progress::Progress))->Result<String,String>{
    let dir=tempfile::tempdir().map_err(|e|e.to_string())?;
    let script=dir.path().join("download-hardware.ps1");let file=dir.path().join("catalog.json");
    fs::write(&script,DOWNLOAD).map_err(|e|e.to_string())?;
    let system=std::env::var_os("SystemRoot").ok_or("SystemRoot no disponible")?;
    let exe=PathBuf::from(system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let args=["-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",script.to_str().ok_or("Ruta inválida")?,"-Destination",file.to_str().ok_or("Ruta inválida")?];
    let (code,out,err)=update_progress::capture(exe.to_str().ok_or("PowerShell no disponible")?,&args,Duration::from_secs(60),&|mut p|{p.stage="hardware".into();p.total=1;p.completed=0;p.detail="Descargando y validando catálogo de componentes".into();emit(p);})?;
    if code!=0{return Err(format!("Descarga del catálogo fallida ({code}): {}",out.chars().chain(err.chars()).take(600).collect::<String>()));}
    read_limited(&file,MAX_BYTES)
}
// Called with updater operation lock held; publishing the state is atomic.
pub fn refresh(root:&Path,force:bool,emit:&dyn Fn(update_progress::Progress))->Result<(),String>{
    let now=chrono::Utc::now().timestamp();
    if !force&&!is_due(root,now){return Ok(());}
    let mut cache=read_cache(root).unwrap_or_default();
    if cached(&cache).is_none(){cache=Cache::default();}
    cache.source.last_attempt=now;
    let result=download(emit).and_then(|raw|activate(&mut cache,&raw,now));
    if let Err(e)=&result{cache.source.error=e.clone();}
    save(root,&cache)?;
    emit(update_progress::Progress{stage:"hardware".into(),completed:1,total:1,detail:if result.is_ok(){"Catálogo de hardware actualizado"}else{"No se actualizó el catálogo; se conserva el último válido"}.into(),elapsed_seconds:0});
    result
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn catalog_and_rollback(){
        let mut c=Cache::default();assert!(activate(&mut c,BUNDLED,1).is_ok());
        let hash_before=c.sha256.clone();let bad=BUNDLED.replace("\"schema\": 1","\"schema\": 99");
        assert!(activate(&mut c,&bad,2).is_err());assert_eq!(c.sha256,hash_before);
        let mut newer=bundled();newer["version"]=serde_json::json!("2099-01-01.1");
        assert!(activate(&mut c,&newer.to_string(),3).is_ok());
        assert!(activate(&mut c,BUNDLED,4).is_err());
    }
    #[test]fn persistent_snapshot_and_corruption(){
        let t=tempfile::tempdir().unwrap();let mut c=Cache::default();
        assert_eq!(load(t.path()).1,"Catálogo integrado de respaldo");
        activate(&mut c,BUNDLED,1).unwrap();save(t.path(),&c).unwrap();
        assert_eq!(load(t.path()).1,"Catálogo local actualizado (SHA-256 verificado)");
        c.sha256="invalid".into();save(t.path(),&c).unwrap();
        assert_eq!(load(t.path()).1,"Catálogo integrado de respaldo");
    }
}
