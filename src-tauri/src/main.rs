#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adb;
mod audit;
mod privacy;
mod updates;
mod export;
use tauri::{Emitter,Manager};
use adb::Device;
use audit::Report;
use std::path::PathBuf;
fn managed_root(app:&tauri::AppHandle)->Result<PathBuf,String>{Ok(app.path().app_local_data_dir().map_err(|e|e.to_string())?.join("analyzers"))}
#[tauri::command]
async fn update_status(app:tauri::AppHandle)->Result<updates::UpdateStatus,String>{Ok(updates::status(&managed_root(&app)?))}
#[tauri::command]
async fn update_analyzers(app:tauri::AppHandle,force:bool,prepare:bool)->Result<updates::UpdateStatus,String>{
    let root=managed_root(&app)?;
    tauri::async_runtime::spawn_blocking(move||updates::run(&root,force,prepare)).await.map_err(|e|e.to_string())?
}

#[tauri::command]
async fn list_devices(adb_path: String) -> Result<Vec<Device>, String> {
    tauri::async_runtime::spawn_blocking(move || adb::devices(&adb_path))
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn audit_device(app: tauri::AppHandle, adb_path: String, serial: String, analyzer_path: String, network_csv: String) -> Result<Report, String> {
    let root=if analyzer_path.trim().is_empty(){app.path().app_local_data_dir().map_err(|e|e.to_string())?.join("analyzers").to_string_lossy().into_owned()}else{analyzer_path};
    let lock_root=managed_root(&app)?;
    tauri::async_runtime::spawn_blocking(move || {let _guard=updates::lock(&lock_root)?;audit::run(&adb_path, &serial, &root, &network_csv, &|msg|{let _=app.emit("audit-progress",msg);})})
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn export_report(app:tauri::AppHandle,json:String)->Result<export::ExportResult,String>{
    let dir=app.path().download_dir().or_else(|_|app.path().document_dir()).map_err(|e|e.to_string())?;
    tauri::async_runtime::spawn_blocking(move||export::run(&dir,&json)).await.map_err(|e|e.to_string())?
}
fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![list_devices, audit_device, update_status, update_analyzers, export_report])
        .run(tauri::generate_context!())
        .expect("error starting WindozeTrust");
}
