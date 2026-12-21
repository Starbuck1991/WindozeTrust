use crate::update_progress;
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,fs::{self,File,OpenOptions},path::{Path,PathBuf},time::Duration};
use fs2::FileExt;

// Change only with a new set of CI-validated setup-script pins.
const PROFILE:&str="quark-26.10.1_dextrace-26.9.1_androguard-4.1.4_apkid-3.1.0_python-3.11.18";
const SETUP:&str=include_str!("../../scripts/setup-analyzers.ps1");
const UPDATER:&str=include_str!("../../scripts/update-analyzers.ps1");
const CVE:&str=include_str!("../../scripts/update-cve.py");

#[derive(Deserialize,Serialize,Default,Clone)]
pub struct Source {
    pub last_success:i64,
    pub last_attempt:i64,
    pub revision:String,
    pub error:String,
}
#[derive(Deserialize,Serialize,Default,Clone)]
pub struct State {
    pub schema:u32,
    pub profile:String,
    pub engine_dir:String,
    pub quark_rules:String,
    pub trackers_file:String,
    pub last_attempt:i64,
    #[serde(default)] pub cve_file:String,
    #[serde(default)] pub nvd_file:String,
    pub sources:BTreeMap<String,Source>,
    #[serde(default)] pub previous:BTreeMap<String,String>,
}
#[derive(Serialize)]
pub struct UpdateStatus {
    pub prepared:bool,
    pub expected_profile:&'static str,
    pub due:bool,
    pub state:State,
    pub error:Option<String>,
}
pub struct Paths {
    pub engines:PathBuf,
    pub rules:PathBuf,
    pub trackers:PathBuf,
}
pub fn lock(root:&Path)->Result<File,String>{
    fs::create_dir_all(root).map_err(|e|e.to_string())?;
    let f=OpenOptions::new().create(true).truncate(false).read(true).write(true).open(root.join("operation.lock")).map_err(|e|e.to_string())?;
    FileExt::try_lock_exclusive(&f).map_err(|_|"Hay otra auditoría o actualización en ejecución.".to_owned())?;
    Ok(f)
}
fn read(root:&Path)->Result<State,String>{
    let file=root.join("update-state.json");
    match fs::read(&file){
        Ok(bytes)=>{let state:State=serde_json::from_slice(&bytes).map_err(|e|format!("Estado de actualizaciones inválido: {e}"))?;if state.schema!=1{return Err("Versión de estado no reconocida.".into());}Ok(state)},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(State::default()),
        Err(e)=>Err(e.to_string()),
    }
}
fn managed_path(root:&Path,rel:&str)->Option<PathBuf>{
    // Only relative paths with simple ASCII segments. Reject drive letters,
    // absolute paths, traversal, backslashes and symlinks/junctions outside the store.
    if rel.is_empty()||!rel.split('/').all(|s|!s.is_empty()&&s!="."&&s!=".."&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))){return None;}
    if !rel.starts_with("engines/")&&!rel.starts_with("data/"){return None;}
    let path=root.join(rel);
    if !path.canonicalize().ok()?.starts_with(root.canonicalize().ok()?){return None;}
    Some(path)
}
pub fn cve_path(root:&Path)->Option<PathBuf>{let s=read(root).ok()?;managed_path(root,&s.cve_file)}
pub fn nvd_path(root:&Path)->Option<PathBuf>{let s=read(root).ok()?;managed_path(root,&s.nvd_file)}
pub fn paths(root:&Path)->Paths{
    if let Ok(s)=read(root){
        if let Some(engines)=managed_path(root,&s.engine_dir){
            // Missing managed data must remain missing, never silently use legacy signatures.
            let missing=root.join("unavailable-managed-data");
            return Paths{engines,rules:managed_path(root,&s.quark_rules).unwrap_or_else(||missing.join("rules")),trackers:managed_path(root,&s.trackers_file).unwrap_or_else(||missing.join("trackers.json"))};
        }
    }
    if root.join("update-state.json").exists(){
        let missing=root.join("unavailable-managed-data");
        return Paths{engines:missing.clone(),rules:missing.join("rules"),trackers:missing.join("trackers.json")};
    }
    Paths{engines:root.to_path_buf(),rules:root.join("quark-rules/rules"),trackers:root.join("trackers.json")}
}
pub fn quark_catalog_candidates(root:&Path)->Vec<PathBuf>{
    let mut candidates=vec![paths(root).rules];
    if let Ok(state)=read(root){
        if let Some(path)=state.previous.get("quark_rules").and_then(|s|managed_path(root,s)){
            if !candidates.contains(&path){candidates.push(path);}
        }
    }
    candidates
}
fn due(last:i64,now:i64)->bool{last<=0||last>now||now.saturating_sub(last)>=86400}
fn engine_status(root:&Path)->UpdateStatus{
    match read(root){
        Ok(s)=>{let prepared=managed_path(root,&s.engine_dir).is_some();UpdateStatus{prepared,expected_profile:PROFILE,due:s.profile!=PROFILE||due(s.last_attempt,chrono::Utc::now().timestamp()),state:s,error:None}},
        Err(e)=>UpdateStatus{prepared:false,expected_profile:PROFILE,due:false,state:State::default(),error:Some(e)},
    }
}
pub fn status(root:&Path)->UpdateStatus{
    let mut s=engine_status(root);
    let now=chrono::Utc::now().timestamp();
    s.due=(s.prepared&&s.due)||crate::hardware_catalog::is_due(root,now);
    s.state.sources.insert("hardware".into(),crate::hardware_catalog::status(root));
    s
}
pub fn run(root:&Path,force:bool,prepare:bool,emit:&dyn Fn(update_progress::Progress))->Result<UpdateStatus,String>{
    let _guard=lock(root)?;
    let old=engine_status(root);
    let hardware_error=crate::hardware_catalog::refresh(root,force,emit).err();
    if old.error.is_some()||(!force&&(!old.prepared||!old.due))||(!prepare&&!old.prepared){
        let mut result=status(root);
        if result.state.sources.get("hardware").is_some_and(|s|s.error.is_empty())&&result.error.is_none(){result.error=hardware_error;}
        return Ok(result);
    }
    let temp=tempfile::Builder::new().prefix("windozetrust-updater-").tempdir().map_err(|e|e.to_string())?;
    let script=temp.path().join("update-analyzers.ps1");let setup=temp.path().join("setup-analyzers.ps1");
    fs::write(&script,UPDATER).map_err(|e|e.to_string())?;fs::write(&setup,SETUP).map_err(|e|e.to_string())?;
    let cve=temp.path().join("update-cve.py");fs::write(&cve,CVE).map_err(|e|e.to_string())?;
    let system=std::env::var_os("SystemRoot").ok_or("SystemRoot no disponible")?;
    let exe=PathBuf::from(system).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let script=script.to_str().ok_or("Ruta del script inválida")?;let setup=setup.to_str().ok_or("Ruta del instalador inválida")?;
    let root_arg=root.to_str().ok_or("Ruta local inválida")?;
    let mut args=vec!["-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",script,"-Root",root_arg,"-SetupScript",setup,"-Profile",PROFILE,"-CveScript",cve.to_str().ok_or("Ruta CVE inválida")?];
    if force{args.push("-Force");}if prepare{args.push("-Prepare");}
    let output=update_progress::capture(exe.to_str().ok_or("Ruta de PowerShell inválida")?,&args,Duration::from_secs(1800),emit);
    let mut result=status(root);
    match output{
        Ok((0,_,_))=>{},
        Ok((code,out,err))=>{let lines=if err.trim().is_empty(){out}else{err};result.error=Some(format!("Actualización parcial o fallida (código {code}): {}",lines.chars().rev().take(1200).collect::<Vec<_>>().into_iter().rev().collect::<String>()));},
        Err(e)=>result.error=Some(e),
    }
    if result.error.is_none()&&result.state.sources.get("hardware").is_some_and(|s|s.error.is_empty()){result.error=hardware_error;}
    Ok(result)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn throttle(){assert!(!due(100,86499));assert!(due(100,86500));assert!(due(100,99));assert!(due(0,100));}
    #[test]fn path_validation(){let t=tempfile::tempdir().unwrap();fs::create_dir_all(t.path().join("data/abc")).unwrap();assert!(managed_path(t.path(),"data/abc").is_some());assert!(managed_path(t.path(),"data/../abc").is_none());assert!(managed_path(t.path(),"C:/data").is_none());assert!(managed_path(t.path(),"data\\abc").is_none());}
    #[test]fn exclusive_operation(){let t=tempfile::tempdir().unwrap();let f=lock(t.path()).unwrap();assert!(lock(t.path()).is_err());drop(f);assert!(lock(t.path()).is_ok());}
}
