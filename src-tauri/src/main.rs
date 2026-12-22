#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adb;
mod app_metadata;
mod audit;
mod technical_profile;
mod storage_bench;
mod hardware_catalog;
mod battery_test;
mod hardware_verification;
mod device_db;
mod device_sync;
mod audit_gate;
mod audit_session;
mod privacy;
mod scan_worker;
mod scan_policy;
mod pcap;
mod phone_prompt;
mod updates;
mod update_progress;
mod export;
use tauri::{Emitter,Manager};
use adb::Device;
use audit::Report;
use std::{path::PathBuf,sync::{Arc,Mutex,atomic::{AtomicBool,Ordering}}};
#[derive(Default)]
struct AuditControl(Mutex<Option<Arc<AtomicBool>>>);
#[derive(Default)]
struct SessionControl(Mutex<audit_session::Session>);
#[derive(Default)]
struct SyncControl(Mutex<()>);
#[derive(Default)]
struct BatteryActive(AtomicBool);
#[derive(Default)]
struct Closing(AtomicBool);
fn check_open(app:&tauri::AppHandle)->Result<(),String>{if app.state::<Closing>().0.load(Ordering::Acquire){Err("WindozeTrust se está cerrando.".into())}else{Ok(())}}
struct BatteryGuard(tauri::AppHandle);
impl Drop for BatteryGuard{fn drop(&mut self){self.0.state::<BatteryActive>().0.store(false,Ordering::Relaxed);}}
#[tauri::command]
fn select_audit_device(app:tauri::AppHandle,adb_path:String,serial:String)->Result<(),String>{
    let state=app.state::<SessionControl>();
    let mut session=state.0.try_lock().map_err(|_|"Auditoría en ejecución")?;
    session.select(&adb_path,&serial);Ok(())
}
#[tauri::command]
fn previous_audit(app:tauri::AppHandle,adb_path:String,serial:String)->Option<serde_json::Value>{
    let state=app.state::<SessionControl>();
    let session=state.0.try_lock().ok()?;
    if !session.matches_device(&adb_path,&serial){return None;}
    let mut report=session.last_report.clone()?;
    let object=report.as_object_mut()?;
    object.insert("historical".into(),serde_json::Value::Bool(true));
    for domain in ["security","privacy"]{
        if let Some(assessment)=object.get_mut(domain).and_then(|v|v.as_object_mut()){
            assessment.insert("score".into(),serde_json::Value::Null);
            assessment.insert("risk_level".into(),serde_json::json!("insufficient"));
            assessment.insert("confidence".into(),serde_json::json!("low"));
            assessment.insert("verdict".into(),serde_json::json!("inconclusive"));
            assessment.insert("detail".into(),serde_json::json!("Informe histórico de esta sesión; el nuevo intento no se ha completado."));
        }
    }
    Some(report)
}
struct AuditGuard(tauri::AppHandle);
impl Drop for AuditGuard{fn drop(&mut self){if let Ok(mut s)=self.0.state::<AuditControl>().0.lock(){*s=None;}}}
#[tauri::command]
fn cancel_audit(app:tauri::AppHandle)->Result<bool,String>{let state=app.state::<AuditControl>();let guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;if let Some(c)=guard.as_ref(){c.store(true,Ordering::Relaxed);Ok(true)}else{Ok(false)}}
fn database_root(app:&tauri::AppHandle)->Result<PathBuf,String>{app.path().app_local_data_dir().map_err(|e|e.to_string())}
fn storage_warning(app:&tauri::AppHandle,msg:impl Into<String>){let _=app.emit("storage-warning",msg.into());}
fn identify_or_warn(app:&tauri::AppHandle,path:&str,serial:&str)->Option<device_db::Identity>{match device_db::identify(path,serial){Ok(Some(id))=>Some(id),Ok(None)=>{storage_warning(app,"No se ha podido identificar de forma única el terminal; los resultados solo estarán disponibles en esta sesión.");None},Err(e)=>{storage_warning(app,e);None}}}
fn same_identity(app:&tauri::AppHandle,path:&str,serial:&str,id:&device_db::Identity)->bool{match device_db::identify(path,serial){Ok(Some(new)) if new.token()==id.token()=>true,_=>{storage_warning(app,"No se ha podido confirmar el mismo terminal y firmware al finalizar; no se guardan datos en otra identidad.");false}}}
fn managed_root(app:&tauri::AppHandle)->Result<PathBuf,String>{Ok(app.path().app_local_data_dir().map_err(|e|e.to_string())?.join("analyzers"))}
#[tauri::command]
async fn update_status(app:tauri::AppHandle)->Result<updates::UpdateStatus,String>{Ok(updates::status(&managed_root(&app)?))}
#[tauri::command]
async fn update_analyzers(app:tauri::AppHandle,force:bool,prepare:bool)->Result<updates::UpdateStatus,String>{
    let root=managed_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||updates::run(&root,force,prepare,&|p|{let _=app.emit("update-progress",p);})).await.map_err(|e|e.to_string())?
}

#[tauri::command]
async fn update_hardware_catalog(app:tauri::AppHandle)->Result<updates::UpdateStatus,String>{
    let root=managed_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let _guard=updates::lock(&root)?;
        let result=hardware_catalog::refresh(&root,true,&|p|{let _=app.emit("update-progress",p);});
        let mut status=updates::status(&root);
        if status.state.sources.get("hardware").is_some_and(|s|s.error.is_empty()){if let Err(e)=result{status.error=Some(e);}}
        Ok(status)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn list_devices(adb_path: String) -> Result<Vec<Device>, String> {
    tauri::async_runtime::spawn_blocking(move || adb::visible_devices(&adb_path))
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn audit_device(app: tauri::AppHandle, adb_path: String, serial: String, capture_network: bool, partial_mode: bool) -> Result<Report, String> {
    let lock_root=managed_root(&app)?;
    let db=database_root(&app)?;
    let root=lock_root.to_string_lossy().into_owned();
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;check_open(&app)?;if guard.is_some(){return Err("Ya hay una auditoría en ejecución".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move || {let _audit_guard=audit_guard;let _guard=updates::lock(&lock_root)?;let state=app.state::<SessionControl>();let mut session=state.0.lock().map_err(|_|"Estado de sesión inválido")?;session.select(&adb_path,&serial);let identity=identify_or_warn(&app,&adb_path,&serial);
        let cached=identity.as_ref().and_then(|id|match device_db::reusable(&db,id){Ok(v)=>v,Err(e)=>{storage_warning(&app,e);None}});
        let report=audit::run(&adb_path, &serial, &root, capture_network, &|msg|{let _=app.emit("audit-progress",msg);},&cancel,&|action|{let _=app.emit("phone-authorization",action);},&mut session,partial_mode,cached)?;
        session.last_report=serde_json::to_value(&report).ok();
        if let (Some(id),Some(value))=(identity.as_ref(),session.last_report.as_ref()){if same_identity(&app,&adb_path,&serial,id){if let Err(e)=device_db::save_security(&db,id,value){storage_warning(&app,e);}}}
        Ok(report)})
        .await.map_err(|e| e.to_string())?
}
// Read-only live package status, independent of stored audit evidence.
#[tauri::command]
async fn read_enabled_apps(app:tauri::AppHandle,adb_path:String,serial:String,token:String,expected_user:Option<String>)->Result<audit::EnabledApps,String>{
    check_open(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let id=device_db::identify_physical(&adb_path,&serial)?.ok_or("Identidad del dispositivo no verificable.")?;
        if id.token()!=token{return Err("El dispositivo o firmware ha cambiado.".into());}
        let result=audit::enabled_apps(&adb_path,&serial,expected_user.as_deref())?;
        if device_db::identify_physical(&adb_path,&serial)?.as_ref().is_none_or(|current|current.token()!=token){
            return Err("El dispositivo o firmware ha cambiado.".into());
        }
        Ok(result)
    }).await.map_err(|e|e.to_string())?
}
// Standalone read-only inventory: no analyzer preparation or APK scan needed.
#[tauri::command]
async fn remove_recommended_app(app:tauri::AppHandle,adb_path:String,serial:String,token:String,package:String,action:String)->Result<String,String>{
    let db=database_root(&app)?;let root=managed_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;check_open(&app)?;
        if guard.is_some()||app.state::<BatteryActive>().0.load(Ordering::Acquire){return Err("Hay otra operación en ejecución.".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;let _lock=updates::lock(&root)?;
        let id=device_db::identify_physical(&adb_path,&serial)?.ok_or("Identidad del dispositivo no verificable.")?;
        if id.token()!=token{return Err("El dispositivo o firmware ha cambiado.".into());}
        let h=device_db::history(&db,&id)?;
        if !h.report_current_firmware{return Err("No se dispone de una auditoría de este firmware.".into());}
        let report=h.report.ok_or("No hay una auditoría guardada de este dispositivo.")?;
        if !report["blocker"].is_null()||report["analysis"]["cancelled"].as_bool()!=Some(false)||report["historical"].as_bool()==Some(true){return Err("La auditoría guardada no está completa.".into());}
        if !report["app_recommendations"].as_array().is_some_and(|items|items.iter().any(|r|r["package"].as_str()==Some(package.as_str())&&r["action"].as_str()==Some(if matches!(action.as_str(),"uninstall_user"|"disable_clean"){"disable"}else{action.as_str()}))){return Err("La operación no está respaldada por la última recomendación guardada.".into());}
        let user=audit::validate_app_removal(&adb_path,&serial,&package,&action,report["android_user"].as_str())?;
        check_open(&app)?;
        if cancel.load(Ordering::Relaxed)||device_db::identify_physical(&adb_path,&serial)?.as_ref().is_none_or(|current|current.token()!=token){return Err("Operación cancelada o identidad del dispositivo cambiada.".into());}
        if action=="disable_clean"{
            audit::execute_app_cleanup(&adb_path,&serial,&user,&package,||{
                check_open(&app)?;
                if cancel.load(Ordering::Relaxed)||device_db::identify_physical(&adb_path,&serial)?.as_ref().is_none_or(|current|current.token()!=token){
                    return Err("Operación cancelada o identidad del dispositivo cambiada.".into());
                }
                Ok(())
            })
        }else{audit::execute_app_removal(&adb_path,&serial,&user,&package,&action)}
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn read_technical_profile(app:tauri::AppHandle,adb_path:String,serial:String)->Result<technical_profile::TechnicalProfile,String>{
    let catalog_root=managed_root(&app)?;
    let db=database_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;
        check_open(&app)?;if guard.is_some(){return Err("Ya hay una consulta en ejecución".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;
        if !adb::devices(&adb_path)?.iter().any(|d|d.serial==serial&&d.state=="device"){return Err("Dispositivo no disponible o no autorizado".into());}
        let identity=identify_or_warn(&app,&adb_path,&serial);
        let result=technical_profile::collect(&adb_path,&serial,&catalog_root,&cancel,&|msg|{let _=app.emit("audit-progress",msg);});
        if let Some(id)=identity.as_ref(){if same_identity(&app,&adb_path,&serial,id){match serde_json::to_value(&result).map_err(|e|e.to_string()).and_then(|v|device_db::save_profile(&db,id,&v)){Ok(())=>{},Err(e)=>storage_warning(&app,e)}}}
        Ok(result)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn repeat_storage_benchmark(app:tauri::AppHandle,adb_path:String,serial:String,token:String,profile_at:String)->Result<serde_json::Value,String>{
    let db=database_root(&app)?;let root=managed_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;check_open(&app)?;
        if guard.is_some()||app.state::<BatteryActive>().0.load(Ordering::Acquire){return Err("Hay otra operación en ejecución.".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;let _lock=updates::lock(&root)?;
        let id=device_db::identify(&adb_path,&serial)?.ok_or("Identidad del terminal no verificable.")?;
        if id.token()!=token{return Err("El terminal o el firmware han cambiado.".into());}
        let profile=device_db::reusable(&db,&id)?.ok_or("No hay ficha completa reutilizable.")?;
        if profile["collected_at"].as_str()!=Some(profile_at.as_str()){return Err("La ficha del terminal ha cambiado.".into());}
        let path=if adb_path.is_empty(){"adb"}else{adb_path.as_str()};
        let (code,raw,_)=adb::capture_cancel(path,&["-s",&serial,"shell","getprop ro.product.cpu.abilist; getprop ro.product.cpu.abi"],std::time::Duration::from_secs(8),Some(&cancel))?;
        let abis=raw.lines().map(str::trim).filter(|x|!x.is_empty()).collect::<Vec<_>>().join(",");
        if code!=0||abis.is_empty(){return Err("No se pudo identificar la arquitectura del terminal.".into());}
        let _=app.emit("audit-progress","Midiendo almacenamiento interno (E/S directa; hasta 3 minutos)");
        let benchmark=storage_bench::run(&adb_path,&serial,Some(&abis),&cancel);
        if cancel.load(Ordering::Relaxed){return Err("Prueba cancelada; se conservan los resultados anteriores.".into());}
        if !same_identity(&app,&adb_path,&serial,&id){return Err("No se pudo confirmar la identidad del terminal.".into());}
        device_db::replace_storage_benchmark(&db,&id,&profile_at,&benchmark)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn load_device_history(app:tauri::AppHandle,adb_path:String,serial:String)->Result<device_db::History,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        match device_db::identify(&adb_path,&serial)?{
            Some(id)=>{
                let mut history=device_db::history(&db,&id)?;
                history.system_app_uninstall_allowed=audit::system_app_uninstall_allowed(&adb_path,&serial);
                Ok(history)
            },
            None=>Ok(device_db::History{warning:Some("Sin identificador inequívoco; no se asociarán datos históricos a este terminal.".into()),..Default::default()})
        }
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn recover_app_metadata(app:tauri::AppHandle,adb_path:String,serial:String,token:String)->Result<app_metadata::RecoveryResult,String>{
    let db=database_root(&app)?;let root=managed_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;check_open(&app)?;
        if guard.is_some()||app.state::<BatteryActive>().0.load(Ordering::Acquire){return Err("Hay otra operación en ejecución.".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;let _lock=updates::lock(&root)?;
        let id=device_db::identify_physical(&adb_path,&serial)?.ok_or("Identidad del terminal no verificable.")?;
        if id.token()!=token{return Err("El terminal o firmware ha cambiado.".into());}
        app_metadata::recover(&db,&adb_path,&serial,&id,&cancel,&|msg|{let _=app.emit("metadata-progress",msg);})
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn save_hardware_verification(app:tauri::AppHandle,adb_path:String,serial:String,token:String,verification:serde_json::Value)->Result<(),String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let id=device_db::identify(&adb_path,&serial)?.ok_or("No se pudo identificar el terminal")?;
        if id.token()!=token{return Err("El terminal o el firmware han cambiado; no se guarda la verificación en otro registro.".into());}
        device_db::save_verification(&db,&id,&verification)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn delete_device_history(app:tauri::AppHandle,adb_path:String,serial:String,token:String)->Result<usize,String>{
    let db=database_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;check_open(&app)?;
     if guard.is_some(){return Err("Termina la operación en curso antes de borrar el historial.".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;
        let sync=app.state::<SyncControl>();let _sync=sync.0.try_lock().map_err(|_|"Hay una sincronización en curso; espera a que termine.")?;
        let state=app.state::<SessionControl>();let mut session=state.0.lock().map_err(|_|"Estado de sesión inválido")?;
        let id=device_db::identify(&adb_path,&serial)?.ok_or("No se pudo identificar el terminal")?;
        if id.token()!=token{return Err("El terminal o el firmware han cambiado; no se ha borrado ningún registro.".into());}
        if cancel.load(Ordering::Relaxed){return Err("Operación cancelada.".into());}
        let deleted=device_db::delete_device_history(&db,&id)?;
        // Forget transient cached observations and prior failed-attempt report.
        *session=audit_session::Session::default();session.select(&adb_path,&serial);
        Ok(deleted)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn sync_status(app:tauri::AppHandle)->Result<device_sync::Status,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||device_sync::status(&db)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn sync_configure(app:tauri::AppHandle,settings:device_sync::Settings)->Result<device_sync::Status,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<SyncControl>();let _guard=state.0.try_lock().map_err(|_|"Hay una sincronización en curso; espera a que termine.")?;
        device_sync::save(&db,settings)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn sync_run(app:tauri::AppHandle)->Result<device_sync::Status,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<SyncControl>();let _guard=state.0.try_lock().map_err(|_|"Ya hay una sincronización en curso.")?;
        device_sync::run(&db)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn delete_saved_history(app:tauri::AppHandle,device_key:String)->Result<usize,String>{
    let db=database_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;check_open(&app)?;
     if guard.is_some(){return Err("Termina la operación en curso antes de borrar el historial.".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;
        let sync=app.state::<SyncControl>();let _sync=sync.0.try_lock().map_err(|_|"Hay una sincronización en curso; espera a que termine.")?;
        let state=app.state::<SessionControl>();let mut session=state.0.lock().map_err(|_|"Estado de sesión inválido")?;
        let id=device_db::saved_identity(&db,&device_key)?;
        if cancel.load(Ordering::Relaxed){return Err("Operación cancelada.".into());}
        let deleted=device_db::delete_device_history(&db,&id)?;
        // Forget transient cached observations and prior failed-attempt report.
        *session=audit_session::Session::default();
        Ok(deleted)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn list_saved_devices(app:tauri::AppHandle)->Result<Vec<device_db::SavedDevice>,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||device_db::saved_devices(&db)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn read_saved_record(app:tauri::AppHandle,device_key:String,record_id:i64)->Result<serde_json::Value,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let id=device_db::saved_identity(&db,&device_key)?;
        device_db::read_record(&db,&id,record_id)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
fn startup_repair_status(state:tauri::State<'_,device_db::QuarkRepairSummary>)->device_db::QuarkRepairSummary{state.inner().clone()}
#[tauri::command]
async fn export_saved_record(app:tauri::AppHandle,device_key:String,record_id:i64)->Result<export::ExportResult,String>{
    let db=database_root(&app)?;
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?;
    tauri::async_runtime::spawn_blocking(move||{
        let id=device_db::saved_identity(&db,&device_key)?;
        let (record,csv)=device_db::read_record_with_csv(&db,&id,record_id)?;
        let kind=record["kind"].as_str().ok_or("Tipo de registro inválido")?;
        let category=if kind=="battery"{"Bateria"}else{"Auditoria"};
        let data=if matches!(kind,"battery"|"security"){&record["result"]}else{&record};
        let json=serde_json::to_string_pretty(data).map_err(|e|e.to_string())?;
        export::run_with_csv(&dir,category,&export::terminal_label(&id.manufacturer,&id.model),&json,csv.as_deref())
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn read_device_record(app:tauri::AppHandle,adb_path:String,serial:String,token:String,record_id:i64)->Result<serde_json::Value,String>{
    let db=database_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||{
        let id=device_db::identify(&adb_path,&serial)?.ok_or("No se pudo identificar el terminal")?;
        if id.token()!=token{return Err("La identidad seleccionada ha cambiado.".into());}
        device_db::read_record(&db,&id,record_id)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn battery_probe(adb_path:String,serial:String)->Result<battery_test::Probe,String>{
    tauri::async_runtime::spawn_blocking(move||battery_test::probe(&adb_path,&serial)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn run_battery_test(app:tauri::AppHandle,adb_path:String,serial:String,config:battery_test::Config)->Result<battery_test::Report,String>{
    let root=managed_root(&app)?;
    let db=database_root(&app)?;
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;
        check_open(&app)?;if guard.is_some(){return Err("Ya hay una operación en ejecución".into());}*guard=Some(cancel.clone());}
    app.state::<BatteryActive>().0.store(true,Ordering::Relaxed);
    let battery_guard=BatteryGuard(app.clone());
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{let _battery_guard=battery_guard;let _audit_guard=audit_guard;let _lock=updates::lock(&root)?;
        let identity=identify_or_warn(&app,&adb_path,&serial);
        let previous=identity.as_ref().map(|id|device_db::recent_battery_reports(&db,id)).transpose().unwrap_or_else(|e|{storage_warning(&app,e);None}).unwrap_or_default();
        let report=battery_test::run(&adb_path,&serial,config,&dir,&previous,&cancel,&|p|{let _=app.emit("battery-progress",p);})?;
        // Battery tests can intentionally switch to wireless ADB; never infer
        // another device from an IP address. The battery module verifies its witness.
        match report.summary_json(){
            Ok(v) if v["sample_count"].as_u64().unwrap_or(0)>0=>{
                if let Some(id)=identity.as_ref(){
                    let csv=match device_db::read_battery_csv_file(&v){
                        Ok(text)=>Some(text),
                        Err(e)=>{storage_warning(&app,format!("No se pudo guardar la telemetría CSV; se conserva el informe resumido: {e}"));None}
                    };
                    if let Err(e)=device_db::save_battery(&db,id,&v,csv.as_deref()){storage_warning(&app,e);}
                }
            },
            Ok(_)=>{}, // setup failures are not battery measurements
            Err(e)=>storage_warning(&app,e),
        }
        Ok(report)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn copy_battery_result(report:serde_json::Value)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(move||{
        let summary=battery_test::summarize_report(report)?;
        let json=serde_json::to_string_pretty(&summary).map_err(|e|e.to_string())?;
        export::copy_json(&json)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn export_report(app:tauri::AppHandle,json:String,terminal:String,manufacturer:String,category:String)->Result<export::ExportResult,String>{
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?;
    tauri::async_runtime::spawn_blocking(move||export::run(&dir,&category,&export::terminal_label(&manufacturer,&terminal),&json)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn hardware_step_start(adb_path:String,serial:String,kind:String)->Result<hardware_verification::Baseline,String>{
    tauri::async_runtime::spawn_blocking(move||hardware_verification::start(&adb_path,&serial,&kind)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn hardware_step_finish(adb_path:String,serial:String,baseline:hardware_verification::Baseline)->Result<hardware_verification::Evidence,String>{
    tauri::async_runtime::spawn_blocking(move||hardware_verification::finish(&adb_path,&serial,baseline)).await.map_err(|e|e.to_string())?
}
#[derive(Default)]
struct CameraOwner(Mutex<Option<(String,String)>>);
#[derive(Default)]
struct CameraRun(Mutex<Option<(String,String,Arc<AtomicBool>)>>);
struct CameraRunGuard(tauri::AppHandle,String);
impl Drop for CameraRunGuard{fn drop(&mut self){let state=self.0.state::<CameraRun>();if let Ok(mut running)=state.0.lock(){if running.as_ref().is_some_and(|(_,id,_)|id==&self.1){*running=None;}};}}
#[tauri::command]
async fn hardware_camera_inventory(app:tauri::AppHandle,adb_path:String,serial:String)->Result<Vec<hardware_verification::CameraInfo>,String>{
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<CameraOwner>();let mut owner=state.0.lock().map_err(|_|"Estado del auxiliar inválido")?;
        check_open(&app)?;if let Some((p,s))=owner.as_ref(){if p!=&adb_path||s!=&serial{return Err("Otro terminal tiene un auxiliar activo.".into());}}
        else{hardware_verification::camera_install(&adb_path,&serial)?;*owner=Some((adb_path.clone(),serial.clone()));}
        hardware_verification::camera_grant(&adb_path,&serial)?;
        hardware_verification::camera_inventory(&adb_path,&serial)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn hardware_camera_test(app:tauri::AppHandle,adb_path:String,serial:String,operation_id:String,request:hardware_verification::CameraRequest)->Result<hardware_verification::CameraTestResult,String>{
    if operation_id.is_empty()||operation_id.len()>128{return Err("Identificador de prueba inválido.".into());}
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<CameraRun>();let mut running=state.0.lock().map_err(|_|"Estado de prueba inválido")?;check_open(&app)?;if running.is_some(){return Err("Ya hay una prueba de cámara activa.".into());}*running=Some((serial.clone(),operation_id.clone(),cancel.clone()));}
    let guard=CameraRunGuard(app.clone(),operation_id);
    tauri::async_runtime::spawn_blocking(move||{
        let _guard=guard;
        let state=app.state::<CameraOwner>();let owner=state.0.lock().map_err(|_|"Estado del auxiliar inválido")?;
        if !owner.as_ref().is_some_and(|(p,s)|p==&adb_path&&s==&serial){return Err("El auxiliar no pertenece al terminal seleccionado.".into());}
        let catalog_root=managed_root(&app)?;
        hardware_verification::camera_test(&adb_path,&serial,&request,&cancel,&catalog_root)
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
fn hardware_camera_cancel(app:tauri::AppHandle,serial:String,operation_id:String)->Result<bool,String>{
    let state=app.state::<CameraRun>();let running=state.0.lock().map_err(|_|"Estado de prueba inválido")?;
    if let Some((s,id,cancel))=running.as_ref(){if s==&serial&&id==&operation_id{cancel.store(true,Ordering::Relaxed);return Ok(true);}}Ok(false)
}
#[tauri::command]
async fn hardware_camera_stop(app:tauri::AppHandle)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<CameraOwner>();let mut owner=state.0.lock().map_err(|_|"Estado del auxiliar inválido")?;
        if let Some((path,serial))=owner.as_ref(){hardware_verification::pattern_stop(path,serial)?;*owner=None;}Ok(())
    }).await.map_err(|e|e.to_string())?
}
#[derive(Default)]
struct PatternOwner(Mutex<Option<(String,String)>>);
#[tauri::command]
async fn hardware_pattern_start(app:tauri::AppHandle,adb_path:String,serial:String)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<PatternOwner>();let mut owner=state.0.lock().map_err(|_|"Estado del patrón inválido")?;
        check_open(&app)?;if owner.is_some(){return Err("Ya hay un patrón activo".into());}
        hardware_verification::pattern_start(&adb_path,&serial)?;*owner=Some((adb_path,serial));Ok(())
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn hardware_pattern_stop(app:tauri::AppHandle)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<PatternOwner>();let mut owner=state.0.lock().map_err(|_|"Estado del patrón inválido")?;
        if let Some((path,serial))=owner.as_ref(){hardware_verification::pattern_stop(path,serial)?;*owner=None;}Ok(())
    }).await.map_err(|e|e.to_string())?
}
fn request_shutdown(app:tauri::AppHandle){
    // Signal cancellation first; the battery worker owns the restoration
    // of brightness, refresh rate, volume and the temporary ADB connection.
    let _=app.emit("shutdown-progress","Cancelando la operación y restaurando el terminal…");
    if let Ok(guard)=app.state::<AuditControl>().0.lock(){if let Some(cancel)=guard.as_ref(){cancel.store(true,Ordering::Relaxed);}}
    if let Ok(run)=app.state::<CameraRun>().0.lock(){if let Some((_,_,cancel))=run.as_ref(){cancel.store(true,Ordering::Relaxed);}}
    tauri::async_runtime::spawn_blocking(move||{
        let mut warnings=Vec::new();
        // Wait for the worker guard to drop only after its cleanup and final
        // database write. Do not terminate the process midway through restore.
        loop{
            let active=app.state::<AuditControl>().0.lock().map(|s|s.is_some()).unwrap_or(false);
            if !active&&!app.state::<BatteryActive>().0.load(Ordering::Relaxed){break;}
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _=app.emit("shutdown-progress","Retirando el auxiliar temporal del teléfono…");
        // These locks also serialize against inventory/installation and capture.
        {let state=app.state::<CameraOwner>();if let Ok(mut owner)=state.0.lock(){if let Some((path,serial))=owner.take(){if let Err(e)=hardware_verification::pattern_stop(&path,&serial){warnings.push(format!("Auxiliar de cámara: {e}"));}}};}
        {let state=app.state::<PatternOwner>();if let Ok(mut owner)=state.0.lock(){if let Some((path,serial))=owner.take(){if let Err(e)=hardware_verification::pattern_stop(&path,&serial){warnings.push(format!("Auxiliar de pantalla: {e}"));}}};}
        if !warnings.is_empty(){
            if let Ok(root)=database_root(&app){let _=std::fs::create_dir_all(&root);let _=std::fs::write(root.join("shutdown-warning.txt"),warnings.join("\n"));}
            let _=app.emit("shutdown-progress","No se pudo confirmar la retirada del auxiliar. Comprueba el teléfono; se ha registrado el aviso.");
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
        app.exit(0);
    });
}
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_window_state::Builder::default().with_state_flags(tauri_plugin_window_state::StateFlags::SIZE|tauri_plugin_window_state::StateFlags::POSITION|tauri_plugin_window_state::StateFlags::MAXIMIZED).build())
        .manage(AuditControl::default())
        .manage(SessionControl::default())
        .manage(SyncControl::default())
        .manage(BatteryActive::default())
        .manage(Closing::default())
        .manage(PatternOwner::default())
        .manage(CameraOwner::default())
        .manage(CameraRun::default())
        .setup(|app|{
            let repair=(||->Result<device_db::QuarkRepairSummary,String>{
                let db=database_root(app.handle())?;
                let root=managed_root(app.handle())?;
                let _lock=updates::lock(&root)?;
                device_db::repair_quark_history(&db,&root)
            })();
            app.manage(repair.unwrap_or_else(|e|device_db::QuarkRepairSummary{repaired:0,errors:vec![e]}));
            Ok(())
        })
        .on_window_event(|window,event|{if let tauri::WindowEvent::CloseRequested{api,..}=event{
            api.prevent_close();
            if !window.state::<Closing>().0.swap(true,Ordering::AcqRel){request_shutdown(window.app_handle().clone());}
        }})
        .invoke_handler(tauri::generate_handler![list_devices, audit_device, remove_recommended_app, read_enabled_apps, read_technical_profile, repeat_storage_benchmark, load_device_history, recover_app_metadata, save_hardware_verification, read_device_record, delete_device_history, list_saved_devices, read_saved_record, startup_repair_status, export_saved_record, delete_saved_history, sync_status, sync_configure, sync_run, hardware_step_start, hardware_step_finish, hardware_camera_inventory, hardware_camera_test, hardware_camera_cancel, hardware_camera_stop, hardware_pattern_start, hardware_pattern_stop, battery_probe, run_battery_test, update_status, update_analyzers, update_hardware_catalog, export_report, copy_battery_result, cancel_audit, select_audit_device, previous_audit])
        .run(tauri::generate_context!())
        .expect("error starting WindozeTrust");
}
