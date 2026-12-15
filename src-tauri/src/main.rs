#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adb;
mod audit;
use adb::Device;
use audit::Report;

#[tauri::command]
async fn list_devices(adb_path: String) -> Result<Vec<Device>, String> {
    tauri::async_runtime::spawn_blocking(move || adb::devices(&adb_path))
        .await.map_err(|e| e.to_string())?
}
#[tauri::command]
async fn audit_device(adb_path: String, serial: String) -> Result<Report, String> {
    tauri::async_runtime::spawn_blocking(move || audit::run(&adb_path, &serial))
        .await.map_err(|e| e.to_string())?
}
fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![list_devices, audit_device])
        .run(tauri::generate_context!())
        .expect("error starting WindozeTrust");
}
