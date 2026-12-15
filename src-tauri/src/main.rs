#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adb;
mod audit;
mod privacy;
use tauri::{Emitter,Manager};
use adb::Device;
use audit::Report;

#[tauri::command]
async fn list_devices(adb_path: String) -> Result<Vec<Device>, String> {
    tauri::async_runtime::spawn_blocking(move || adb::devices(&adb_path))
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn audit_device(app: tauri::AppHandle, adb_path: String, serial: String, analyzer_path: String, network_csv: String) -> Result<Report, String> {
    let root=if analyzer_path.trim().is_empty(){app.path().app_local_data_dir().map_err(|e|e.to_string())?.join("analyzers").to_string_lossy().into_owned()}else{analyzer_path};
    tauri::async_runtime::spawn_blocking(move || audit::run(&adb_path, &serial, &root, &network_csv, &|msg|{let _=app.emit("audit-progress",msg);}))
        .await.map_err(|e| e.to_string())?
}
fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![list_devices, audit_device])
        .run(tauri::generate_context!())
        .expect("error starting WindozeTrust");
}
