#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adb;
mod audit;
mod technical_profile;
mod hardware_catalog;
mod battery_test;
mod hardware_verification;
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
struct BatteryActive(AtomicBool);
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
    tauri::async_runtime::spawn_blocking(move || adb::devices(&adb_path))
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn audit_device(app: tauri::AppHandle, adb_path: String, serial: String, capture_network: bool, partial_mode: bool) -> Result<Report, String> {
    let lock_root=managed_root(&app)?;
    let root=lock_root.to_string_lossy().into_owned();
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;if guard.is_some(){return Err("Ya hay una auditoría en ejecución".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move || {let _audit_guard=audit_guard;let _guard=updates::lock(&lock_root)?;let state=app.state::<SessionControl>();let mut session=state.0.lock().map_err(|_|"Estado de sesión inválido")?;session.select(&adb_path,&serial);let report=audit::run(&adb_path, &serial, &root, capture_network, &|msg|{let _=app.emit("audit-progress",msg);},&cancel,&|action|{let _=app.emit("phone-authorization",action);},&mut session,partial_mode)?;session.last_report=serde_json::to_value(&report).ok();Ok(report)})
        .await.map_err(|e| e.to_string())?
}
// Standalone read-only inventory: no analyzer preparation or APK scan needed.
#[tauri::command]
async fn read_technical_profile(app:tauri::AppHandle,adb_path:String,serial:String)->Result<technical_profile::TechnicalProfile,String>{
    let catalog_root=managed_root(&app)?;
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;
        if guard.is_some(){return Err("Ya hay una consulta en ejecución".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{
        let _audit_guard=audit_guard;
        if !adb::devices(&adb_path)?.iter().any(|d|d.serial==serial&&d.state=="device"){return Err("Dispositivo no disponible o no autorizado".into());}
        Ok(technical_profile::collect(&adb_path,&serial,&catalog_root,&cancel,&|msg|{let _=app.emit("audit-progress",msg);}))
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn battery_probe(adb_path:String,serial:String)->Result<battery_test::Probe,String>{
    tauri::async_runtime::spawn_blocking(move||battery_test::probe(&adb_path,&serial)).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn run_battery_test(app:tauri::AppHandle,adb_path:String,serial:String,config:battery_test::Config)->Result<battery_test::Report,String>{
    let root=managed_root(&app)?;
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?.join("WindozeTrust-bateria");
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;
        if guard.is_some(){return Err("Ya hay una operación en ejecución".into());}*guard=Some(cancel.clone());}
    app.state::<BatteryActive>().0.store(true,Ordering::Relaxed);
    let battery_guard=BatteryGuard(app.clone());
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move||{let _battery_guard=battery_guard;let _audit_guard=audit_guard;let _lock=updates::lock(&root)?;
        battery_test::run(&adb_path,&serial,config,&dir,&cancel,&|p|{let _=app.emit("battery-progress",p);})
    }).await.map_err(|e|e.to_string())?
}
#[tauri::command]
async fn export_report(app:tauri::AppHandle,json:String)->Result<export::ExportResult,String>{
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?;
    tauri::async_runtime::spawn_blocking(move||export::run(&dir,&json)).await.map_err(|e|e.to_string())?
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
struct PatternOwner(Mutex<Option<(String,String)>>);
#[tauri::command]
async fn hardware_pattern_start(app:tauri::AppHandle,adb_path:String,serial:String)->Result<(),String>{
    tauri::async_runtime::spawn_blocking(move||{
        let state=app.state::<PatternOwner>();let mut owner=state.0.lock().map_err(|_|"Estado del patrón inválido")?;
        if owner.is_some(){return Err("Ya hay un patrón activo".into());}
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
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_window_state::Builder::default().with_state_flags(tauri_plugin_window_state::StateFlags::SIZE|tauri_plugin_window_state::StateFlags::POSITION|tauri_plugin_window_state::StateFlags::MAXIMIZED).build())
        .manage(AuditControl::default())
        .manage(SessionControl::default())
        .manage(BatteryActive::default())
        .manage(PatternOwner::default())
        .on_window_event(|window,event|{if let tauri::WindowEvent::CloseRequested{api,..}=event{if window.state::<BatteryActive>().0.load(Ordering::Relaxed){api.prevent_close();let _=window.emit("battery-close-blocked",());}else if window.state::<PatternOwner>().0.try_lock().map(|p|p.is_some()).unwrap_or(true){api.prevent_close();let _=window.emit("hardware-pattern-close-blocked",());}}})
        .invoke_handler(tauri::generate_handler![list_devices, audit_device, read_technical_profile, hardware_step_start, hardware_step_finish, hardware_pattern_start, hardware_pattern_stop, battery_probe, run_battery_test, update_status, update_analyzers, update_hardware_catalog, export_report, cancel_audit, select_audit_device, previous_audit])
        .run(tauri::generate_context!())
        .expect("error starting WindozeTrust");
}
