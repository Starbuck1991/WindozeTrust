//! Read-only Android PackageManager helper. All historical matches require the
//! complete original base/split APK SHA-256 multiset, never merely a package name.
use crate::{adb,device_db};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},path::{Path,PathBuf},sync::atomic::{AtomicBool,Ordering},time::Duration};
const PACKAGE:&str="com.doctorwindoze.windozetrust.metadata";
const RUNNER:&str="com.doctorwindoze.windozetrust.metadata/.MetadataInstrumentation";
const APK:&[u8]=include_bytes!(concat!(env!("OUT_DIR"),"/metadata-helper.apk"));

#[derive(Clone,Debug,Deserialize,Serialize)]
pub struct Recovered{
    pub package:String,pub hashes:Vec<String>,pub name:Option<String>,pub icon_png_base64:Option<String>,#[serde(default)] pub warnings:Vec<String>,
}
#[derive(Default,Serialize)]
pub struct RecoveryResult{pub reports:usize,pub packages:usize,pub current:usize,pub warnings:Vec<String>}
#[derive(Serialize,Deserialize)]
struct Ownership{sha:String,user:String}
pub fn valid_package(s:&str)->bool{
    !s.is_empty()&&s.len()<=255&&s.split('.').all(|part|!part.is_empty()&&part.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'))&&!s.starts_with('-')
}
pub fn valid_hash(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())}
fn adb_call(path:&str,serial:&str,args:&[&str],seconds:u64,cancel:Option<&AtomicBool>)->Result<String,String>{
    let mut argv=vec!["-s",serial];argv.extend_from_slice(args);
    let (code,out,err)=adb::capture_cancel(if path.is_empty(){"adb"}else{path},&argv,Duration::from_secs(seconds),cancel)?;
    if code!=0{return Err(format!("ADB: {}",if err.trim().is_empty(){out.trim()}else{err.trim()}));}
    Ok(out.trim().into())
}
fn physical_matches(path:&str,serial:&str,key:&str)->bool{
    device_db::identify_physical(path,serial).ok().flatten().is_some_and(|id|id.key==key)
}
fn active_user(path:&str,serial:&str)->Result<String,String>{
    let user=adb_call(path,serial,&["shell","am","get-current-user"],8,None)?;
    if user.parse::<u32>().is_err(){return Err("Usuario Android no identificado.".into());}Ok(user)
}
fn listed(path:&str,serial:&str,user:&str,all:bool)->Result<bool,String>{
    let mut args=vec!["shell","pm","list","packages","--user",user];if all{args.push("-u");}args.push(PACKAGE);
    let out=adb_call(path,serial,&args,10,None)?;
    if out.lines().any(|l|!l.starts_with("package:")){return Err("Inventario de auxiliares no reconocido.".into());}
    Ok(out.lines().any(|l|l==format!("package:{PACKAGE}")))
}
fn installed_hash(path:&str,serial:&str,user:&str)->Result<String,String>{
    let raw=adb_call(path,serial,&["shell","pm","path","--user",user,PACKAGE],10,None)?;
    let apk=raw.strip_prefix("package:").filter(|p|p.starts_with('/')&&p.ends_with(".apk")&&p.bytes().all(|b|b.is_ascii_alphanumeric()||b"/._-+=~@".contains(&b))&&!p.split('/').any(|p|p=="."||p=="..")).ok_or("Ruta del auxiliar no verificable")?;
    let hash=adb_call(path,serial,&["shell","sha256sum",apk],20,None)?;
    let (sha,name)=hash.split_once(char::is_whitespace).ok_or("Huella del auxiliar no verificable")?;
    if !valid_hash(sha)||name.trim_start()!=apk{return Err("Huella del auxiliar no verificable".into());}Ok(sha.to_ascii_lowercase())
}
fn marker(root:&Path,id:&device_db::Identity)->PathBuf{root.join("metadata-helper-owners").join(format!("{}.json",id.key))}
fn cleanup(root:&Path,path:&str,serial:&str,id:&device_db::Identity)->Result<(),String>{
    let file=marker(root,id);
    if !file.is_file(){return Ok(());}
    if !physical_matches(path,serial,&id.key){return Err("Auxiliar pendiente de retirar al reconectar el mismo terminal.".into());}
    let saved:Ownership=serde_json::from_slice(&std::fs::read(&file).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    if saved.user.parse::<u32>().is_err()||!valid_hash(&saved.sha){return Err("Registro de propiedad del auxiliar inválido.".into());}
    if listed(path,serial,&saved.user,false)?{
        if installed_hash(path,serial,&saved.user)?!=saved.sha{return Err("El auxiliar instalado no coincide con el nuestro. No se elimina.".into());}
        let result=adb_call(path,serial,&["uninstall",PACKAGE],35,None)?;
        if result!="Success"||listed(path,serial,&saved.user,true)?{return Err("No se pudo confirmar la retirada del auxiliar.".into());}
    }
    std::fs::remove_file(file).map_err(|e|e.to_string())?;
    Ok(())
}
fn install(root:&Path,path:&str,serial:&str,id:&device_db::Identity,user:&str,cancel:&AtomicBool)->Result<(),String>{
    if APK.is_empty(){return Err("Auxiliar de metadatos no incluido en esta compilación.".into());}
    if listed(path,serial,user,true)?{return Err("Ya hay un auxiliar de metadatos instalado, no se sobrescribe.".into());}
    let file=marker(root,id);
    let dir=file.parent().ok_or("Ruta del auxiliar inválida")?;
    std::fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    let sha=format!("{:x}",Sha256::digest(APK));
    let owned=Ownership{sha:sha.clone(),user:user.into()};
    // Persist ownership before installing so a cable disconnection can be
    // recovered on the next connection. Never overwrite an existing marker.
    {use std::io::Write;
        let mut f=std::fs::OpenOptions::new().create_new(true).write(true).open(&file).map_err(|e|e.to_string())?;
        f.write_all(&serde_json::to_vec(&owned).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
        f.sync_all().map_err(|e|e.to_string())?;
    }
    let tmp=tempfile::Builder::new().prefix("wt-metadata-").tempdir().map_err(|e|e.to_string())?;
    let apk_path=tmp.path().join("metadata-helper.apk");
    std::fs::write(&apk_path,APK).map_err(|e|e.to_string())?;
    if !physical_matches(path,serial,&id.key)||active_user(path,serial)?!=user||cancel.load(Ordering::Relaxed){return Err("Identidad o usuario cambiado; instalación cancelada.".into());}
    let out=adb_call(path,serial,&["install","--user",user,apk_path.to_str().ok_or("Ruta temporal no válida")?],60,None)?;
    if !out.lines().any(|l|l.trim()=="Success")||installed_hash(path,serial,user)?!=sha{return Err("No se pudo acreditar la instalación del auxiliar.".into());}
    Ok(())
}
fn valid_row(mut row:Recovered,allowed:&BTreeSet<String>)->Option<Recovered>{
    if !allowed.contains(&row.package){return None;}
    if row.hashes.len()>128||row.hashes.iter().any(|h|!valid_hash(h)){row.hashes.clear();row.warnings.push("Huellas de APK inválidas; solo metadatos de presentación.".into());}
    row.hashes.iter_mut().for_each(|h|h.make_ascii_lowercase());row.hashes.sort();
    row.name=row.name.and_then(|s|{
        let clean=s.split_whitespace().collect::<Vec<_>>().join(" ");
        (!clean.is_empty()&&clean!=row.package&&clean.chars().count()<=200).then_some(clean)
    });
    let had_icon=row.icon_png_base64.is_some();
    row.icon_png_base64=row.icon_png_base64.filter(|s|s.starts_with("iVBORw0KGgo")&&s.len()<=65536&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"+/=".contains(&b)));
    if had_icon&&row.icon_png_base64.is_none(){row.warnings.push("PNG inválido o demasiado grande.".into());}
    row.warnings.truncate(12);
    for warning in &mut row.warnings{*warning=warning.chars().take(250).collect();}
    Some(row)
}
fn read_batch(path:&str,serial:&str,user:&str,names:&[String],proof:&BTreeSet<String>,cancel:&AtomicBool)->Result<Vec<Recovered>,String>{
    let joined=names.join(",");
    let proofs=names.iter().filter(|n|proof.contains(*n)).cloned().collect::<Vec<_>>().join(",");
    // Avoid an empty shell argument which Android's adb shell might collapse.
    let proofs=if proofs.is_empty(){"-"}else{proofs.as_str()};
    let out=adb_call(path,serial,&["shell","am","instrument","-r","-w","--user",user,"-e","packages",&joined,"-e","proof",proofs,RUNNER],120,Some(cancel))?;
    if !out.lines().any(|l|l=="INSTRUMENTATION_CODE: -1"){return Err("Android no confirmó la consulta de metadatos.".into());}
    let data=out.lines().find_map(|l|l.strip_prefix("INSTRUMENTATION_RESULT: metadata=")).ok_or("Respuesta del auxiliar no disponible")?;
    let rows:Vec<Recovered>=serde_json::from_str(data).map_err(|e|e.to_string())?;
    let allowed=names.iter().cloned().collect();
    Ok(rows.into_iter().filter_map(|row|valid_row(row,&allowed)).collect())
}
pub fn recover(root:&Path,path:&str,serial:&str,id:&device_db::Identity,cancel:&AtomicBool,progress:&dyn Fn(String))->Result<RecoveryResult,String>{
    let mut summary=RecoveryResult::default();
    cleanup(root,path,serial,id)?;
    let user=active_user(path,serial)?;
    let (targets,proof)=device_db::metadata_targets(root,id,&user)?;
    if targets.is_empty(){return Ok(summary);}
    let installed=adb_call(path,serial,&["shell","pm","list","packages","--user",&user],15,Some(cancel))?;
    let installed=installed.lines().map(|l|l.strip_prefix("package:").filter(|p|valid_package(p)).ok_or("Inventario de aplicaciones no reconocido.")).collect::<Result<BTreeSet<_>,_>>()?;
    if installed.is_empty(){return Err("Inventario de aplicaciones vacío; no se recuperan metadatos.".into());}
    let names=targets.into_iter().filter(|n|installed.contains(n.as_str())).collect::<Vec<_>>();
    if names.is_empty(){return Ok(summary);}
    progress(format!("Recuperando nombres e iconos: {} aplicaciones pendientes",names.len()));
    let result=(||->Result<(),String>{
        install(root,path,serial,id,&user,cancel)?;
        let mut rows=BTreeMap::new();
        let same_target=||!cancel.load(Ordering::Relaxed)&&physical_matches(path,serial,&id.key)&&active_user(path,serial).ok().as_deref()==Some(user.as_str());
        let mut consume=|batch:&[String],found:Vec<Recovered>|{
            for name in batch{
                if !found.iter().any(|p|&p.package==name){summary.warnings.push(format!("{name}: sin respuesta del auxiliar."));}
            }
            for item in found{
                for warning in &item.warnings{summary.warnings.push(format!("{}: {warning}",item.package));}
                if item.name.is_some()||item.icon_png_base64.is_some(){rows.insert(item.package.clone(),item);}
            }
        };
        // Isolate failures: retry a failed batch one package at a time and
        // continue with the rest of the inventory whenever the device is present.
        for (i,batch) in names.chunks(5).enumerate(){
            if !same_target(){break;}
            progress(format!("Metadatos de aplicaciones: {}/{}",(i*5).min(names.len()),names.len()));
            match read_batch(path,serial,&user,batch,&proof,cancel){
                Ok(found)=>consume(batch,found),
                Err(_)=>for name in batch{
                    if !same_target(){break;}
                    match read_batch(path,serial,&user,std::slice::from_ref(name),&proof,cancel){
                        Ok(found)=>consume(std::slice::from_ref(name),found),
                        Err(e)=>consume(std::slice::from_ref(name),vec![Recovered{package:name.clone(),hashes:vec![],name:None,icon_png_base64:None,warnings:vec![e]}]),
                    }
                }
            }
        }
        drop(consume);
        if !cancel.load(Ordering::Relaxed)&&physical_matches(path,serial,&id.key)&&active_user(path,serial)?==user{
            summary.current=device_db::save_current_metadata(root,id,&user,&rows)?;
            let (reports,packages)=device_db::apply_recovered_metadata(root,id,&user,&rows)?;
            summary.reports=reports;summary.packages=packages;
        }
        Ok(())
    })();
    if let Err(e)=cleanup(root,path,serial,id){summary.warnings.push(e);}
    if let Err(e)=result{summary.warnings.push(e);}
    Ok(summary)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn metadata_input_validation(){
        assert!(valid_package("com.test.app"));assert!(!valid_package("com.test;reboot"));assert!(!valid_package("--user"));assert!(!valid_package("a,,b"));
        let row=Recovered{package:"com.test".into(),hashes:vec!["a".repeat(64)],name:Some("Test".into()),icon_png_base64:Some("javascript:bad".into()),warnings:vec![]};
        let row=valid_row(row,&BTreeSet::from(["com.test".into()])).unwrap();
        assert_eq!(row.name.as_deref(),Some("Test"));assert!(row.icon_png_base64.is_none());
        let current=Recovered{package:"com.test".into(),hashes:vec![],name:Some("Test actual".into()),icon_png_base64:None,warnings:vec![]};
        assert!(valid_row(current,&BTreeSet::from(["com.test".into()])).is_some());
    }
}
