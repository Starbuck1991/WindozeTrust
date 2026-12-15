use serde::Serialize;
use std::{io::Read, process::{Command, Stdio}, thread, time::Duration};
use wait_timeout::ChildExt;
#[derive(Serialize, Debug, PartialEq)]
pub struct Device { pub serial: String, pub state: String, pub model: String }

pub fn run(path: &str, args: &[&str]) -> Result<String, String> {
    let program = if path.is_empty() { "adb" } else { path };
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd.spawn().map_err(|e| format!("ADB: {e}. Comprueba la ruta a adb.exe."))?;
    let mut stdout = child.stdout.take().ok_or("ADB stdout no disponible")?;
    let mut stderr = child.stderr.take().ok_or("ADB stderr no disponible")?;
    let out = thread::spawn(move || { let mut b=Vec::new(); stdout.read_to_end(&mut b).map(|_| b) });
    let err = thread::spawn(move || { let mut b=Vec::new(); stderr.read_to_end(&mut b).map(|_| b) });
    let status = match child.wait_timeout(Duration::from_secs(30)) {
        Ok(Some(s)) => s,
        Ok(None) => { let _=child.kill(); let _=child.wait(); return Err("ADB: tiempo de espera agotado (30 s)".into()); }
        Err(e) => { let _=child.kill(); let _=child.wait(); return Err(e.to_string()); }
    };
    let bytes=out.join().map_err(|_| "Error leyendo ADB")?.map_err(|e| e.to_string())?;
    let errors=err.join().map_err(|_| "Error leyendo ADB")?.map_err(|e| e.to_string())?;
    if !status.success() { return Err(format!("ADB: {}",String::from_utf8_lossy(&errors).trim())); }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
pub fn parse_devices(raw: &str) -> Vec<Device> {
    raw.lines().filter_map(|line| {
        let line=line.trim();
        if line.is_empty() || line.starts_with("List of devices") || line.starts_with('*') {return None;}
        let mut fields=line.split_whitespace();
        let serial=fields.next()?.to_string();
        let state=fields.next()?.to_string();
        if !matches!(state.as_str(),"device"|"offline"|"unauthorized"|"recovery"|"sideload"|"bootloader"|"no") {return None;}
        let model=fields.find_map(|x|x.strip_prefix("model:")).unwrap_or("").replace('_'," ");
        Some(Device{serial,state,model})
    }).collect()
}
pub fn devices(path: &str) -> Result<Vec<Device>, String> {
    run(path,&["devices","-l"]).map(|s|parse_devices(&s))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_authorized_and_unauthorized() {
        let ds=parse_devices("List of devices attached\r\nABC device product:p model:P6_Plus transport_id:1\r\nXYZ unauthorized\r\n");
        assert_eq!(ds.len(),2); assert_eq!(ds[0].model,"P6 Plus"); assert_eq!(ds[1].state,"unauthorized");
    }
    #[test] fn no_devices() { assert!(parse_devices("List of devices attached\n\n").is_empty()); }
}
