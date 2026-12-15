#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adb;
mod audit;
mod privacy;
mod scan_worker;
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
async fn list_devices(adb_path: String) -> Result<Vec<Device>, String> {
    tauri::async_runtime::spawn_blocking(move || adb::devices(&adb_path))
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn audit_device(app: tauri::AppHandle, adb_path: String, serial: String, capture_network: bool) -> Result<Report, String> {
    let lock_root=managed_root(&app)?;
    let root=lock_root.to_string_lossy().into_owned();
    let cancel=Arc::new(AtomicBool::new(false));
    {let state=app.state::<AuditControl>();let mut guard=state.0.lock().map_err(|_|"Estado de auditoría inválido")?;if guard.is_some(){return Err("Ya hay una auditoría en ejecución".into());}*guard=Some(cancel.clone());}
    let audit_guard=AuditGuard(app.clone());
    tauri::async_runtime::spawn_blocking(move || {let _audit_guard=audit_guard;let _guard=updates::lock(&lock_root)?;audit::run(&adb_path, &serial, &root, capture_network, &|msg|{let _=app.emit("audit-progress",msg);},&cancel,&|action|{let _=app.emit("phone-authorization",action);})})
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn export_report(app:tauri::AppHandle,json:String)->Result<export::ExportResult,String>{
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?;
    tauri::async_runtime::spawn_blocking(move||export::run(&dir,&json)).await.map_err(|e|e.to_string())?
}
fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_window_state::Builder::default().with_state_flags(tauri_plugin_window_state::StateFlags::SIZE|tauri_plugin_window_state::StateFlags::POSITION|tauri_plugin_window_state::StateFlags::MAXIMIZED).build())
        .manage(AuditControl::default())
        .invoke_handler(tauri::generate_handler![list_devices, audit_device, update_status, update_analyzers, export_report, cancel_audit])
        .run(tauri::generate_context!())
        .expect("error starting WindozeTrust");
}
