use crate::{adb,privacy};
use chrono::{NaiveDate, Utc};
use serde::Serialize;
use std::collections::{BTreeMap,BTreeSet};

#[derive(Serialize)]
pub struct Observation { id: &'static str, label: &'static str, value: Option<String>, error: Option<String> }
#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all="snake_case")]
enum Status { Pass, Warning, Info, Unknown }
#[derive(Serialize)]
struct Check { domain: &'static str, id: &'static str, module: &'static str, title: &'static str, status: Status, detail: String, evidence: Vec<String> }
#[derive(Serialize)]
struct DomainAssessment { score: Option<u8>, verdict: &'static str }
impl DomainAssessment {
    fn inconclusive() -> Self { Self { score: None, verdict: "inconclusive" } }
}
#[derive(Serialize)]
pub struct Report {
    methodology: &'static str,
    observations: Vec<Observation>,
    system_packages: Option<Vec<String>>,
    third_party_packages: Option<Vec<String>>,
    inventory_errors: Vec<String>,
    checks: Vec<Check>,
    security: DomainAssessment,
    privacy: DomainAssessment,
    analysis: privacy::ScanReport,
}
fn shell(path:&str,serial:&str,cmd:&[&str])->Result<String,String>{
    let mut args=vec!["-s",serial,"shell"];args.extend_from_slice(cmd);
    adb::run(path,&args).map(|s|s.trim().to_owned())
}
fn observe(path:&str,serial:&str,id:&'static str,label:&'static str,cmd:&[&str])->Observation{
    match shell(path,serial,cmd){
        Ok(s) if !s.is_empty()=>Observation{id,label,value:Some(s),error:None},
        Ok(_)=>Observation{id,label,value:None,error:Some("Sin dato declarado".into())},
        Err(e)=>Observation{id,label,value:None,error:Some(e)},
    }
}
fn check(id:&'static str,module:&'static str,title:&'static str,status:Status,detail:impl Into<String>,evidence:Vec<String>)->Check{
    Check{domain: if matches!(module,"integrity"|"patch"|"external_malware"|"cve") {"security"} else {"privacy"},id,module,title,status,detail:detail.into(),evidence}
}
fn unknown(id:&'static str,module:&'static str,title:&'static str,detail:impl Into<String>)->Check{
    check(id,module,title,Status::Unknown,detail,vec![])
}
fn get<'a>(obs:&'a [Observation],id:&str)->Option<&'a str>{
    obs.iter().find(|o|o.id==id).and_then(|o|o.value.as_deref())
}
fn property(obs:&[Observation],id:&'static str,title:&'static str,expected:&[&str],risky:&[&str])->Check{
    let Some(value)=get(obs,id) else {return unknown(id,"integrity",title,"Propiedad no disponible.");};
    let (status,detail)=if expected.contains(&value){(Status::Pass,"Valor esperado declarado por Android.")}
        else if risky.contains(&value){(Status::Warning,"Configuración anómala; requiere revisión. No demuestra spyware.")}
        else{(Status::Unknown,"Valor no reconocido por esta metodología.")};
    check(id,"integrity",title,status,detail,vec![value.to_owned()])
}
fn patch(value:Option<&str>,today:NaiveDate)->Check{
    let Some(date)=value.and_then(|s|NaiveDate::parse_from_str(s,"%Y-%m-%d").ok()) else{
        return unknown("patch_age","patch","Antigüedad del parche","Fecha ausente o inválida.");
    };
    let days=today.signed_duration_since(date).num_days();
    if days<0{return unknown("patch_age","patch","Antigüedad del parche","Fecha posterior a la del PC.");}
    check("patch_age","patch","Antigüedad del parche",if days<=90{Status::Pass}else{Status::Warning},
        format!("{days} días desde el parche declarado. Umbral provisional: 90 días. No verifica la aplicación efectiva de los parches."),vec![date.to_string()])
}
fn parse_packages(raw:&str)->Result<Vec<String>,String>{
    let mut list=Vec::new();
    for line in raw.lines().map(str::trim).filter(|l|!l.is_empty()){
        let name=line.strip_prefix("package:").ok_or("Respuesta inesperada del gestor de paquetes")?;
        if name.is_empty()||!name.chars().all(|c|c.is_ascii_alphanumeric()||c=='.'||c=='_'){return Err("Nombre de paquete no reconocido".into());}
        list.push(name.to_owned());
    }
    list.sort();list.dedup();Ok(list)
}
fn packages(path:&str,serial:&str,user:&str,flag:&str)->Result<Vec<String>,String>{
    parse_packages(&shell(path,serial,&["pm","list","packages",flag,"--user",user])?)
}
fn setting(path:&str,serial:&str,user:&str,key:&'static str,title:&'static str,review:bool)->Check{
    match shell(path,serial,&["settings","--user",user,"get","secure",key]){
        Ok(s) if s=="null"||s.is_empty()=>check(key,"permissions",title,Status::Info,"Sin componentes configurados en este ajuste.",vec![]),
        Ok(s) if !s.contains('\n')&&!s.contains("Exception")&&!s.contains("Error")=>{
            check(key,"permissions",title,if review{Status::Warning}else{Status::Info},
                if review{"Hay componentes configurados con acceso sensible. Revisar su procedencia; no implica malware."}else{"Componente configurado por Android."},
                s.split(':').map(str::trim).filter(|x|!x.is_empty()).map(str::to_owned).collect())
        }
        Ok(_)=>unknown(key,"permissions",title,"Respuesta inesperada."),
        Err(e)=>unknown(key,"permissions",title,e),
    }
}
const SENSITIVE:&[&str]=&["READ_SMS","RECEIVE_SMS","SEND_SMS","READ_CALL_LOG","WRITE_CALL_LOG","READ_CONTACTS","WRITE_CONTACTS","RECORD_AUDIO","CAMERA","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION","READ_PHONE_STATE","READ_PHONE_NUMBERS","BODY_SENSORS","READ_MEDIA_IMAGES","READ_MEDIA_VIDEO","READ_MEDIA_AUDIO","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","READ_CALENDAR","WRITE_CALENDAR","GET_ACCOUNTS","READ_PRIVILEGED_PHONE_STATE","CAPTURE_AUDIO_OUTPUT","CAPTURE_VIDEO_OUTPUT","READ_LOGS","INTERACT_ACROSS_USERS_FULL","INSTALL_PACKAGES","DELETE_PACKAGES","WRITE_SECURE_SETTINGS","MANAGE_USERS","DUMP"];
#[derive(Default)]
struct PermissionData{
    packages:BTreeSet<String>,user_packages:BTreeSet<String>,
    privileged:BTreeSet<String>,grants:BTreeMap<String,BTreeSet<String>>,
}
fn parse_permissions(raw:&str,user:&str,known:&BTreeSet<String>)->PermissionData{
    let mut data=PermissionData::default();
    let mut in_packages=false;
    let mut current:Option<String>=None;
    let mut selected_user=false;
    let mut section=0u8;
    for line in raw.lines(){
        let s=line.trim();
        if s=="Packages:"{in_packages=true;current=None;continue;}
        if !in_packages||s.is_empty(){continue;}
        if !line.starts_with(' ')&&!line.starts_with('\t'){in_packages=false;current=None;continue;}
        if let Some(name)=s.strip_prefix("Package [").and_then(|x|x.split_once(']').map(|p|p.0)){
            current=if known.contains(name){Some(name.to_owned())}else{None};
            if let Some(p)=current.as_ref(){data.packages.insert(p.clone());}
            selected_user=false;section=0;continue;
        }
        let Some(p)=current.as_ref() else{continue;};
        if let Some(u)=s.strip_prefix("User ").and_then(|x|x.split_once(':').map(|p|p.0)){
            selected_user=u==user;
            if selected_user{data.user_packages.insert(p.clone());}
            section=0;continue;
        }
        if s.starts_with("privateFlags=")||s.starts_with("pkgPrivateFlags="){
            if s.split(|c:char|!c.is_ascii_alphanumeric()&&c!='_').any(|w|w=="PRIVILEGED"){data.privileged.insert(p.clone());}
        }
        if s=="install permissions:"{section=1;continue;}
        if s=="runtime permissions:"{section=if selected_user{2}else{0};continue;}
        if s.ends_with(':'){section=0;continue;}
        if section==0{continue;}
        if let Some((perm,rest))=s.split_once(':'){
            if let Some(short)=perm.strip_prefix("android.permission."){
                if SENSITIVE.contains(&short)&&rest.split(',').any(|part|part.trim()=="granted=true"){
                    data.grants.entry(p.clone()).or_default().insert(short.to_owned());
                }
            }
        }
    }
    data
}
fn permission_checks(path:&str,serial:&str,user:&str,known:&BTreeSet<String>)->Vec<Check>{
    let raw=match shell(path,serial,&["dumpsys","package"]){
        Ok(s)=>s,Err(e)=>return vec![unknown("grants","permissions","Permisos sensibles concedidos",e),unknown("privileged","permissions","Aplicaciones privilegiadas","No disponible.")],
    };
    let data=parse_permissions(&raw,user,known);
    if data.packages.is_empty(){
        return vec![unknown("grants","permissions","Permisos sensibles concedidos","Formato de dumpsys no reconocido."),unknown("privileged","permissions","Aplicaciones privilegiadas","Formato de dumpsys no reconocido.")];
    }
    let complete=data.packages.len()==known.len()&&data.user_packages.len()==known.len();
    let evidence=data.grants.iter().map(|(p,perms)|format!("{p}: {}",perms.iter().cloned().collect::<Vec<_>>().join(", "))).collect();
    vec![
        check("grants","permissions","Permisos sensibles concedidos",if complete{Status::Info}else{Status::Unknown},
            format!("{} aplicaciones con permisos seleccionados; bloques del usuario {}/{}. No evalúa AppOps, uso efectivo ni todos los permisos.",data.grants.len(),data.user_packages.len(),known.len()),evidence),
        check("privileged","permissions","Aplicaciones privilegiadas",if data.packages.len()==known.len(){Status::Info}else{Status::Unknown},
            format!("{} aplicaciones con indicador PRIVILEGED declarado; bloques {}/{}. No implica malware.",data.privileged.len(),data.packages.len(),known.len()),data.privileged.into_iter().collect()),
    ]
}
fn cve_check(root:&str,version:Option<&str>,patch_level:Option<&str>)->Check{
    let Some(version)=version.filter(|s|!s.is_empty()&&s.chars().all(|c|c.is_ascii_digit()||c=='.'))else{return unknown("cve","cve","Vulnerabilidades conocidas","Versión Android no reconocida.");};
    let Some(patch)=patch_level.and_then(|s|NaiveDate::parse_from_str(s,"%Y-%m-%d").ok())else{return unknown("cve","cve","Vulnerabilidades conocidas","Parche declarado no válido.");};
    let Some(path)=crate::updates::cve_path(std::path::Path::new(root))else{return unknown("cve","cve","Vulnerabilidades conocidas","Base local OSV/KEV no disponible.");};
    let data=std::fs::read(&path).ok().filter(|b|b.len()<=64*1024*1024).and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok());
    let Some(data)=data else{return unknown("cve","cve","Vulnerabilidades conocidas","Base local inválida.");};
    let Some(entries)=data.get("entries").and_then(serde_json::Value::as_array)else{return unknown("cve","cve","Vulnerabilidades conocidas","Base local sin entradas.");};
    let now=Utc::now();let retrieved=data.get("retrieved_at").and_then(|v|v.as_str()).and_then(|s|chrono::DateTime::parse_from_rfc3339(s).ok());
    let stale=retrieved.map_or(true,|d|{let age=now.signed_duration_since(d.with_timezone(&Utc)).num_days();age>7||age<0});
    let major=version.split('.').next().unwrap_or(version);
    let mut exact=0usize;let mut variants=0usize;let mut findings=BTreeSet::new();
    for row in entries{
        let Some(branch)=row.get("branch").and_then(|v|v.as_str())else{continue;};
        let same=branch==version||branch==major;
        let variant=branch.starts_with(&format!("{major}-"));
        if !same&&!variant{continue;}
        if same{exact+=1;}else{variants+=1;}
        let Some(fixed)=row.get("fixed").and_then(|v|v.as_str()).and_then(|s|NaiveDate::parse_from_str(s,"%Y-%m-%d").ok())else{continue;};
        if fixed<=patch{continue;}
        let id=row.get("id").and_then(|v|v.as_str()).unwrap_or("?");
        let cves=row.get("cves").and_then(|v|v.as_array()).map(|v|v.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default();
        let sev=row.get("severity").and_then(|v|v.as_str()).unwrap_or("Unknown");
        let component=row.get("component").and_then(|v|v.as_str()).unwrap_or("");
        findings.insert(format!("{id} {cves} · {sev} · {component} · rama {branch} · parche {fixed}{}{}",if row.get("kev").and_then(|v|v.as_bool())==Some(true){" · CISA KEV"}else{""},if variant{" · variante sin confirmar"}else{""}));
    }
    let status=if !findings.is_empty(){Status::Warning}else{Status::Unknown};
    let detail=format!("{} avisos candidatos; {} registros de rama base, {} de variantes. Catálogo {}. Se comparan fechas y ramas Android, no se verifica código, revisiones QPR, hardware ni correcciones adicionales del fabricante. No es una lista exhaustiva.",findings.len(),exact,variants,if stale{"desactualizado o fecha no válida"}else{"consultado recientemente"});
    let mut evidence:Vec<_>=findings.into_iter().collect();evidence.push(format!("Fuente: {}",data.get("sources").unwrap_or(&serde_json::Value::Null)));
    check("cve","cve","Vulnerabilidades conocidas",status,detail,evidence)
}
pub fn run(path:&str,serial:&str,analyzers:&str,network:&str,progress:&dyn Fn(String))->Result<Report,String>{
    if !adb::devices(path)?.iter().any(|d|d.serial==serial&&d.state=="device"){return Err("Dispositivo no disponible o no autorizado".into());}
    let properties=[
        ("manufacturer","Fabricante","ro.product.manufacturer"),
        ("model","Modelo","ro.product.model"),
        ("android","Versión de Android","ro.build.version.release"),
        ("patch","Parche de seguridad","ro.build.version.security_patch"),
        ("fingerprint","Huella de compilación","ro.build.fingerprint"),
        ("boot","Verified Boot","ro.boot.verifiedbootstate"),
        ("lock","Estado del cargador de arranque","ro.boot.flash.locked"),
        ("verity","Verificación de particiones","ro.boot.veritymode"),
        ("debug","Compilación depurable","ro.debuggable"),
        ("secure","ADB seguro","ro.adb.secure"),
        ("build_type","Tipo de compilación","ro.build.type"),
        ("tags","Etiquetas de compilación","ro.build.tags"),
    ];
    let mut observations:Vec<_>=properties.iter().map(|(id,label,key)|observe(path,serial,id,label,&["getprop",key])).collect();
    observations.push(observe(path,serial,"selinux","SELinux",&["getenforce"]));
    let mut checks=vec![
        property(&observations,"boot","Verified Boot",&["green"],&["orange","yellow","red"]),
        property(&observations,"lock","Cargador de arranque bloqueado",&["1"],&["0"]),
        property(&observations,"verity","Verificación de particiones",&["enforcing"],&["disabled","logging","eio"]),
        property(&observations,"debug","Compilación no depurable",&["0"],&["1"]),
        property(&observations,"secure","Autorización ADB",&["1"],&["0"]),
        property(&observations,"build_type","Tipo de compilación",&["user"],&["userdebug","eng"]),
        property(&observations,"tags","Etiquetas de firma",&["release-keys"],&["test-keys","dev-keys"]),
        property(&observations,"selinux","SELinux",&["Enforcing"],&["Permissive","Disabled"]),
        patch(get(&observations,"patch"),Utc::now().date_naive()),
    ];
    checks.push(cve_check(analyzers,get(&observations,"android"),get(&observations,"patch")));
    let mut inventory_errors=Vec::new();
    let user=shell(path,serial,&["am","get-current-user"]).ok().filter(|s|s.parse::<u32>().is_ok());
    let mut system_packages=None;let mut third_party_packages=None;
    if let Some(user)=user.as_deref(){
        system_packages=packages(path,serial,user,"-s").map_err(|e|inventory_errors.push(format!("Sistema: {e}"))).ok();
        third_party_packages=packages(path,serial,user,"-3").map_err(|e|inventory_errors.push(format!("Terceros: {e}"))).ok();
        for (key,title,review) in [
            ("enabled_accessibility_services","Servicios de accesibilidad",true),
            ("enabled_notification_listeners","Lectores de notificaciones",true),
            ("enabled_input_methods","Teclados habilitados",false),
            ("default_input_method","Teclado predeterminado",false),
            ("always_on_vpn_app","VPN permanente",false),
        ]{checks.push(setting(path,serial,user,key,title,review));}
        match shell(path,serial,&["dpm","list-owners"]){
            Ok(s) if s=="0 owners:"||s=="0 owners"=>checks.push(check("owners","permissions","Propietarios de administración",Status::Info,"Android no declara propietarios de dispositivo o perfil.",vec![])),
            Ok(s) if s.lines().next().is_some_and(|l|l.split_whitespace().next().is_some_and(|n|n.parse::<u32>().is_ok())&&l.contains("owner"))=>checks.push(check("owners","permissions","Propietarios de administración",Status::Info,"Propietarios declarados; no enumera todos los administradores activos.",s.lines().map(str::to_owned).collect())),
            Ok(_)=>checks.push(unknown("owners","permissions","Propietarios de administración","Comando no compatible o formato no reconocido.")),
            Err(e)=>checks.push(unknown("owners","permissions","Propietarios de administración",e)),
        }
        if let (Some(a),Some(b))=(&system_packages,&third_party_packages){
            let known:BTreeSet<_>=a.iter().chain(b).cloned().collect();
            checks.extend(permission_checks(path,serial,user,&known));
        }else{checks.push(unknown("grants","permissions","Permisos sensibles concedidos","Inventario incompleto."));}
    }else{
        inventory_errors.push("No se pudo determinar el usuario Android activo.".into());
        checks.push(unknown("user","permissions","Permisos del usuario","Usuario activo no identificado."));
    }
    for (id,title,items) in [("system_packages","Paquetes del sistema",&system_packages),("third_party_packages","Paquetes de terceros",&third_party_packages)]{
        checks.push(match items{
            Some(list)=>check(id,"inventory",title,Status::Info,format!("{} paquetes enumerados para el usuario activo. No prueba su legitimidad.",list.len()),vec![]),
            None=>unknown(id,"inventory",title,"Inventario no disponible."),
        });
    }
    let analysis=privacy::scan(path,serial,user.as_deref().unwrap_or("0"),system_packages.as_deref().unwrap_or(&[]),third_party_packages.as_deref().unwrap_or(&[]),analyzers,network,progress);
    let engine_findings=analysis.packages.iter().filter(|p|p.scope=="system").flat_map(|p|p.apks.iter().flat_map(move |a|a.engines.iter().filter(|e|e.status=="finding").map(move |e|format!("{} · {} · {}",p.package,e.engine,e.detail)))).collect::<Vec<_>>();
    checks.push(check("local_engines","malware","Análisis local de APK",if !engine_findings.is_empty(){Status::Warning}else{Status::Unknown},format!("{} paquetes procesados; {} sin procesar. Véase el informe por aplicación. El origen fabricante/usuario no está confirmado.",analysis.packages.len(),analysis.unprocessed),engine_findings));
    let external=analysis.packages.iter().filter(|p|p.scope=="third_party").flat_map(|p|p.apks.iter().flat_map(move |a|a.engines.iter().filter(|e|e.status=="finding"&&(e.engine=="ClamAV"||e.engine=="Quark")).map(move |e|format!("{} · {} · {}",p.package,e.engine,e.detail)))).collect::<Vec<_>>();
    checks.push(check("third_party_local","external_malware","Análisis local de aplicaciones de terceros",if external.is_empty(){Status::Unknown}else{Status::Warning},"Resultados por paquete en el informe. La marca de terceros no demuestra que la instalación sea posterior a la compra.",external));
    checks.push(check("network_import","network","Conexiones PCAPdroid",if analysis.network.status=="finding"{Status::Warning}else if analysis.network.status=="info"{Status::Info}else{Status::Unknown},analysis.network.detail.clone(),vec![]));
    Ok(Report{methodology:"local-privacy-v0.4",observations,system_packages,third_party_packages,inventory_errors,checks,security:DomainAssessment::inconclusive(),privacy:DomainAssessment::inconclusive(),analysis})
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn patch_dates(){
        let today=NaiveDate::from_ymd_opt(2026,12,15).unwrap();
        assert_eq!(patch(Some("2026-12-01"),today).status,Status::Pass);
        assert_eq!(patch(Some("2026-01-01"),today).status,Status::Warning);
        assert_eq!(patch(Some("2027-01-01"),today).status,Status::Unknown);
        assert_eq!(patch(Some("bad"),today).status,Status::Unknown);
    }
    #[test]fn inventory_parsing(){
        assert_eq!(parse_packages("package:b\npackage:a\npackage:b").unwrap(),vec!["a".to_string(),"b".to_string()]);
        assert!(parse_packages("Permission denial").is_err());
    }
    #[test]fn grants_only_selected_user(){
        let known=BTreeSet::from(["com.test.app".to_owned()]);
        let raw="Packages:\n  Package [com.test.app] (123):\n    privateFlags=[ PRIVILEGED ]\n    install permissions:\n      android.permission.READ_LOGS: granted=true\n    User 0: installed=true\n      runtime permissions:\n        android.permission.CAMERA: granted=false, flags=[]\n        android.permission.RECORD_AUDIO: granted=true, flags=[]\n    User 10: installed=true\n      runtime permissions:\n        android.permission.READ_SMS: granted=true, flags=[]\n";
        let d=parse_permissions(raw,"0",&known);
        assert!(d.privileged.contains("com.test.app"));
        assert_eq!(d.grants["com.test.app"],BTreeSet::from(["READ_LOGS".to_owned(),"RECORD_AUDIO".to_owned()]));
    }
    #[test]fn unrecognized_property_is_unknown(){
        let obs=vec![Observation{id:"boot",label:"Boot",value:Some("other".into()),error:None}];
        assert_eq!(property(&obs,"boot","Boot",&["green"],&["red"]).status,Status::Unknown);
    }
}
