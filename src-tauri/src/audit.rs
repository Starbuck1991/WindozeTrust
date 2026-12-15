use crate::adb;
use serde::Serialize;
#[derive(Serialize)]
pub struct Observation { id: &'static str, label: &'static str, value: Option<String>, error: Option<String> }
#[derive(Serialize)]
pub struct Report {
    methodology: &'static str,
    observations: Vec<Observation>,
    system_packages: Option<Vec<String>>,
    third_party_packages: Option<Vec<String>>,
    inventory_errors: Vec<String>,
    score: Option<u8>,
    // Inventory alone cannot produce a passed or compromised verdict.
    verdict: &'static str,
}
fn observe(path: &str, serial: &str, id: &'static str, label: &'static str, cmd: &[&str]) -> Observation {
    let mut args=vec!["-s",serial,"shell"]; args.extend_from_slice(cmd);
    match adb::run(path,&args) {
        Ok(s) if !s.trim().is_empty() => Observation{id,label,value:Some(s.trim().to_owned()),error:None},
        Ok(_) => Observation{id,label,value:None,error:Some("Sin dato declarado".into())},
        Err(e) => Observation{id,label,value:None,error:Some(e)},
    }
}
fn packages(path: &str, serial: &str, flag: &str) -> Result<Vec<String>,String> {
    let raw=adb::run(path,&["-s",serial,"shell","pm","list","packages",flag])?;
    if raw.lines().any(|l| !l.trim().is_empty() && !l.trim().starts_with("package:")) {return Err("Respuesta inesperada del gestor de paquetes".into());}
    let mut list:Vec<String>=raw.lines().filter_map(|l|l.trim().strip_prefix("package:")).map(str::to_owned).collect();
    list.sort(); list.dedup(); Ok(list)
}
pub fn run(path: &str, serial: &str) -> Result<Report,String> {
    if !adb::devices(path)?.iter().any(|d|d.serial==serial && d.state=="device") {return Err("Dispositivo no disponible o no autorizado".into());}
    let properties=[
        ("manufacturer","Fabricante","ro.product.manufacturer"),
        ("model","Modelo","ro.product.model"),
        ("android","Versión de Android","ro.build.version.release"),
        ("patch","Parche de seguridad","ro.build.version.security_patch"),
        ("boot","Verified Boot","ro.boot.verifiedbootstate"),
        ("lock","Estado del cargador de arranque","ro.boot.flash.locked"),
        ("debug","Compilación depurable","ro.debuggable"),
        ("build_type","Tipo de compilación","ro.build.type"),
    ];
    let mut observations:Vec<_>=properties.iter().map(|(id,label,key)|observe(path,serial,id,label,&["getprop",key])).collect();
    observations.push(observe(path,serial,"selinux","SELinux",&["getenforce"]));
    let mut inventory_errors=Vec::new();
    let system_packages=packages(path,serial,"-s").map_err(|e|inventory_errors.push(format!("Sistema: {e}"))).ok();
    let third_party_packages=packages(path,serial,"-3").map_err(|e|inventory_errors.push(format!("Terceros: {e}"))).ok();
    Ok(Report{methodology:"inventory-v0.1",observations,system_packages,third_party_packages,inventory_errors,score:None,verdict:"inconclusive"})
}
