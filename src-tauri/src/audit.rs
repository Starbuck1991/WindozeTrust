use crate::{adb,privacy,audit_gate::{Blocker,Gate},audit_session::Session};
use chrono::{NaiveDate, Utc};
use serde::Serialize;
use std::collections::{BTreeMap,BTreeSet};

#[derive(Serialize)]
pub struct Observation { id: &'static str, label: &'static str, value: Option<String>, error: Option<String> }
#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all="snake_case")]
enum Status { Pass, Warning, Info, Unknown, Simulated, Compromised }
#[derive(Serialize)]
struct Check { domain: &'static str, id: &'static str, module: &'static str, title: &'static str, status: Status, detail: String, evidence: Vec<String>, #[serde(skip_serializing_if="Option::is_none")] penalty_points:Option<u8> }
#[derive(Serialize)]
struct DomainAssessment { score: Option<u8>, verdict: &'static str, coverage: Option<u8>, simulated_points:u8, evaluation_coverage:u8, simulation_complete:bool, categories: Vec<CategoryScore>, detail:String }
#[derive(Serialize)]
struct CategoryScore { id: &'static str, weight:u8, earned:f64, covered:f64, simulated:u8 }
#[derive(Serialize)]
pub struct Report {
    methodology: &'static str,
    blocker: Option<Blocker>,
    partial_mode: bool,
    observations: Vec<Observation>,
    system_packages: Option<Vec<String>>,
    third_party_packages: Option<Vec<String>>,
    inventory_errors: Vec<String>,
    checks: Vec<Check>,
    security: DomainAssessment,
    privacy: DomainAssessment,
    analysis: privacy::ScanReport,
    application_exposure: Vec<AppExposure>,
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
    Check{domain: if matches!(module,"integrity"|"patch"|"cve"|"root"|"configuration"|"isolation"|"administration"|"network_security") {"security"} else {"privacy"},id,module,title,status,detail:detail.into(),evidence,penalty_points:None}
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
const SENSITIVE:&[&str]=&["INTERNET","MANAGE_EXTERNAL_STORAGE","READ_MEDIA_VISUAL_USER_SELECTED","READ_PHONE_STATE","ACCESS_MEDIA_LOCATION","POST_NOTIFICATIONS","RECORD_BACKGROUND_AUDIO","CAPTURE_AUDIO_HOTWORD","READ_SMS","RECEIVE_SMS","SEND_SMS","READ_CALL_LOG","WRITE_CALL_LOG","READ_CONTACTS","WRITE_CONTACTS","RECORD_AUDIO","CAMERA","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION","READ_PHONE_STATE","READ_PHONE_NUMBERS","BODY_SENSORS","READ_MEDIA_IMAGES","READ_MEDIA_VIDEO","READ_MEDIA_AUDIO","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","READ_CALENDAR","WRITE_CALENDAR","GET_ACCOUNTS","READ_PRIVILEGED_PHONE_STATE","CAPTURE_AUDIO_OUTPUT","CAPTURE_VIDEO_OUTPUT","READ_LOGS","INTERACT_ACROSS_USERS_FULL","INSTALL_PACKAGES","DELETE_PACKAGES","WRITE_SECURE_SETTINGS","MANAGE_USERS","DUMP"];
#[derive(Default)]
struct PermissionData{
    packages:BTreeSet<String>,user_packages:BTreeSet<String>,
    privileged:BTreeSet<String>,privilege_observed:BTreeSet<String>,grants:BTreeMap<String,BTreeSet<String>>,
    app_ids:BTreeMap<String,u32>,runtime_grants:BTreeMap<String,BTreeSet<String>>,runtime_flags_known:BTreeMap<String,BTreeSet<String>>,fixed_runtime:BTreeMap<String,BTreeSet<String>>,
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
        if let Some(id)=s.strip_prefix("appId=").or_else(||s.strip_prefix("userId=")).and_then(|v|v.split_whitespace().next()).and_then(|v|v.parse::<u32>().ok()){data.app_ids.insert(p.clone(),id);}
        if s.starts_with("privateFlags=")||s.starts_with("pkgPrivateFlags="){
            data.privilege_observed.insert(p.clone());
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
                    if section==2{
                        data.runtime_grants.entry(p.clone()).or_default().insert(short.to_owned());
                        if let Some(flags)=rest.split_once("flags=[").and_then(|(_,v)|v.split_once(']').map(|x|x.0)){
                            data.runtime_flags_known.entry(p.clone()).or_default().insert(short.to_owned());
                            if flags.split(|c:char|!c.is_ascii_alphanumeric()&&c!='_').any(|flag|matches!(flag,"SYSTEM_FIXED"|"POLICY_FIXED")){data.fixed_runtime.entry(p.clone()).or_default().insert(short.to_owned());}
                        }
                    }
                }
            }
        }
    }
    data
}
fn permission_checks(path:&str,serial:&str,user:&str,known:&BTreeSet<String>)->(Vec<Check>,Option<PermissionData>){
    let raw=match shell(path,serial,&["dumpsys","package"]){
        Ok(s)=>s,Err(e)=>return (vec![unknown("grants","permissions","Permisos sensibles concedidos",e),unknown("privileged","permissions","Aplicaciones privilegiadas","No disponible.")],None),
    };
    let data=parse_permissions(&raw,user,known);
    if data.packages.is_empty(){
        return (vec![unknown("grants","permissions","Permisos sensibles concedidos","Formato de dumpsys no reconocido."),unknown("privileged","permissions","Aplicaciones privilegiadas","Formato de dumpsys no reconocido.")],None);
    }
    let complete=data.packages.len()==known.len()&&data.user_packages.len()==known.len();
    let evidence=data.grants.iter().map(|(p,perms)|format!("{p}: {}",perms.iter().cloned().collect::<Vec<_>>().join(", "))).collect();
    (vec![
        check("grants","permissions","Permisos sensibles concedidos",if complete{Status::Info}else{Status::Unknown},
            format!("{} aplicaciones con permisos seleccionados; bloques del usuario {}/{}. No evalúa AppOps, uso efectivo ni todos los permisos.",data.grants.len(),data.user_packages.len(),known.len()),evidence),
        check("privileged","permissions","Aplicaciones privilegiadas",if data.packages.len()==known.len()&&data.privilege_observed.len()==known.len(){Status::Info}else{Status::Unknown},
            format!("{} aplicaciones con indicador PRIVILEGED declarado; bloques {}/{}. No implica malware.",data.privileged.len(),data.packages.len(),known.len()),data.privileged.iter().cloned().collect()),
    ],Some(data))
}
fn root_check(path:&str,serial:&str,known:Option<&BTreeSet<String>>)->Check{
    let uid=shell(path,serial,&["id","-u"]);
    // Only read metadata. Never execute su, request root, or access app data.
    let probe=shell(path,serial,&["sh","-c","'if command -v su >/dev/null 2>&1; then echo SU_ON_PATH; else echo NO_SU_ON_PATH; fi; for p in /system/bin/su /system/xbin/su /sbin/su /vendor/bin/su /debug_ramdisk/su; do if [ -e \"$p\" ]; then echo \"$p\"; fi; done; echo PROBE_END'"]);
    let mut evidence=Vec::new();
    if let Ok(ref value)=uid {evidence.push(format!("UID ADB: {value}"));}
    let uid_num=uid.ok().and_then(|v|v.parse::<u32>().ok());
    let mut found=uid_num==Some(0);
    let mut complete=false;
    if let Ok(ref value)=probe{
        let lines:Vec<_>=value.lines().collect();
        complete=lines.last()==Some(&"PROBE_END")&&matches!(lines.first(),Some(&"SU_ON_PATH")|Some(&"NO_SU_ON_PATH"));
        for line in lines{if line=="SU_ON_PATH"||line.starts_with('/') {found=true;evidence.push(line.into());}}
    }
    if let Some(known)=known{
        for name in ["com.topjohnwu.magisk","eu.chainfire.supersu","com.noshufou.android.su","me.weishu.kernelsu","me.bmax.apatch"]{
            if known.contains(name){found=true;evidence.push(format!("Gestor de root conocido: {name}"));}
        }
    }
    let status=if found{Status::Warning}else if complete&&uid_num==Some(2000)&&known.is_some(){Status::Pass}else{Status::Unknown};
    check("root_indicators","root","Indicios de root",status,"UID de ADB, rutas visibles de su y paquetes de gestión conocidos. No ejecuta su. Root oculto, espacios de montaje privados y rutas inaccesibles pueden pasar inadvertidos.",evidence)
}
fn encryption_check(obs:&[Observation])->Check{
    let state=get(obs,"crypto_state");let kind=get(obs,"crypto_type");
    let status=match (state,kind){
        (Some("encrypted"),Some("file"|"block"))=>Status::Pass,
        (Some("unencrypted"|"unsupported"),_)=>Status::Warning,
        _=>Status::Unknown,
    };
    check("encryption","configuration","Cifrado del almacenamiento",status,"Propiedades declaradas de cifrado de datos; no comprueba físicamente el almacenamiento ni el cifrado de tarjetas extraíbles.",vec![format!("ro.crypto.state: {}",state.unwrap_or("sin dato")),format!("ro.crypto.type: {}",kind.unwrap_or("sin dato"))])
}
fn parse_appops(raw:&str)->Option<Vec<String>>{
    if raw=="No operations."||raw=="No operations"{return Some(vec![]);}
    // Empty/unsupported responses are not proof that no app is authorized.
    let mut names=BTreeSet::new();
    for line in raw.lines().map(str::trim).filter(|l|!l.is_empty()){
        if !line.contains('.')||!line.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'.'||c==b'_'){return None;}
        names.insert(line.to_owned());
    }
    if names.is_empty(){None}else{Some(names.into_iter().collect())}
}
fn sources_check(path:&str,serial:&str,user:&str,sdk:Option<&str>)->Check{
    let sdk=sdk.and_then(|s|s.parse::<u32>().ok());
    if sdk.is_some_and(|s|s<26){
        return match shell(path,serial,&["settings","--user",user,"get","secure","install_non_market_apps"]){
            Ok(v) if v=="0"||v=="1"=>check("unknown_sources","configuration","Instalación desde fuentes desconocidas",if v=="1"{Status::Warning}else{Status::Pass},"Ajuste global anterior a Android 8.",vec![v]),
            _=>unknown("unknown_sources","configuration","Instalación desde fuentes desconocidas","Ajuste antiguo no disponible.")
        };
    }
    match shell(path,serial,&["cmd","appops","query-op","--user",user,"REQUEST_INSTALL_PACKAGES","allow"]){
        Ok(raw)=>match parse_appops(&raw){
            Some(names)=>check("unknown_sources","configuration","Instalación desde fuentes desconocidas",if names.is_empty(){Status::Pass}else{Status::Warning},"AppOps explícitamente permitidas para el usuario activo. No demuestra instalaciones maliciosas; no cubre todos los instaladores privilegiados ni políticas OEM.",names),
            None=>unknown("unknown_sources","configuration","Instalación desde fuentes desconocidas","Respuesta de AppOps vacía o no reconocida."),
        },
        Err(e)=>unknown("unknown_sources","configuration","Instalación desde fuentes desconocidas",e),
    }
}
fn credential(raw:&str,user:&str)->Option<String>{
    let mut in_user_state=false;let mut selected=false;
    for line in raw.lines().map(str::trim){
        if line=="User State:"{in_user_state=true;selected=false;continue;}
        if !in_user_state{continue;}
        if line=="Keys in namespace:"||line=="Storage:"{break;}
        if let Some(id)=line.strip_prefix("User "){
            selected=id.trim_end_matches(':')==user;continue;
        }
        if selected{
            if let Some(value)=line.strip_prefix("CredentialType:"){
                let value=value.trim().to_ascii_uppercase();
                if matches!(value.as_str(),"NONE"|"PIN"|"PATTERN"|"PASSWORD"|"PASSWORD_OR_PIN"){return Some(value);}
                return None;
            }
        }
    }
    None
}
fn screen_check(path:&str,serial:&str,user:&str)->Check{
    match shell(path,serial,&["dumpsys","lock_settings"]).ok().and_then(|raw|credential(&raw,user)){
        Some(v)=>check("screen_lock","configuration","Bloqueo de pantalla",if v=="NONE"{Status::Warning}else{Status::Pass},"Tipo de credencial declarado del usuario activo. No solicita, lee ni comprueba el PIN, patrón o contraseña; no evalúa su robustez.",vec![v]),
        None=>unknown("screen_lock","configuration","Bloqueo de pantalla","Android no expone un tipo de credencial reconocido; no se infiere que el bloqueo esté desactivado."),
    }
}
// Static risk indicators are intentionally narrower than a proof of protection
// or espionage. Each test earns only its own points, never an unknown's points.
const SECURITY_CATEGORIES:&[(&str,u8,&[(&str,u8)])]=&[
    ("cve",20,&[("cve",20)]),
    ("integrity",20,&[("boot",5),("lock",5),("selinux",5),("production_integrity",5)]),
    ("isolation",15,&[("shared_identity",5),("elevated_privileges",5),("root_indicators",5)]),
    ("patch",10,&[("patch_age",5),("update_policy",5)]),
    ("installation",10,&[("unknown_sources",5),("silent_install",5)]),
    ("data_protection",10,&[("encryption",5),("screen_lock",5)]),
    ("dynamic_security",10,&[("dynamic_security",10)]),
    ("administration",5,&[("debug_exposure",5)]),
];
const PRIVACY_CATEGORIES:&[(&str,u8,&[(&str,u8)])]=&[
    ("permissions",25,&[("camera_mic",7),("communications_data",6),("location_data",6),("files_identifiers",6)]),
    ("code",25,&[("collection_code",10),("persistence_code",7),("remote_code",8)]),
    ("special_access",15,&[("accessibility_review",6),("notification_review",4),("keyboard_admin_review",5)]),
    ("tracking",10,&[("advertising_tracking",5),("telemetry_tracking",5)]),
    ("user_control",15,&[("permission_control",8),("uninstall_control",7)]),
    ("dynamic_privacy",10,&[("dynamic_privacy",10)]),
];
const SECURITY_CRITICAL:&[&str]=&["cve","boot","lock","selinux","root_indicators"];
fn test_weight(domain:&str,id:&str)->Option<u8>{
    let categories=match domain{"security"=>SECURITY_CATEGORIES,"privacy"=>PRIVACY_CATEGORIES,_=>return None};
    categories.iter().flat_map(|(_,_,items)|items.iter()).find_map(|(test,points)|(*test==id).then_some(*points))
}
fn measured(status:Status)->bool{matches!(status,Status::Pass|Status::Warning)}
fn domain_score(checks:&[Check],domain:&str,categories_def:&[(&'static str,u8,&[(&'static str,u8)])],critical:&[&str])->DomainAssessment{
    let lookup=|id:&str|checks.iter().find(|c|c.domain==domain&&c.id==id);
    let mut categories=Vec::new();
    for &(id,weight,items) in categories_def{
        let mut earned=0.0;let mut covered=0.0;let mut simulated=0;
        for &(test,points) in items{
            let Some(c)=lookup(test)else{continue;};
            match c.status{
                Status::Pass=>{covered+=f64::from(points);earned+=f64::from(points);},
                Status::Warning=>{covered+=f64::from(points);earned+=f64::from(points.saturating_sub(c.penalty_points.unwrap_or(points)));},
                Status::Simulated=>{simulated+=points;earned+=f64::from(points);},
                Status::Compromised=>{covered+=f64::from(points);},
                _=>{}
            }
        }
        categories.push(CategoryScore{id,weight,earned,covered,simulated});
    }
    let covered=categories.iter().map(|c|c.covered).sum::<f64>() as u8;
    let simulated_points=categories.iter().map(|c|c.simulated).sum::<u8>();
    let earned=categories.iter().map(|c|c.earned).sum::<f64>() as u8;
    let evaluation_coverage=covered+simulated_points;
    let critical_known=critical.iter().all(|id|lookup(id).is_some_and(|c|measured(c.status)));
    // A numeric development score is useful even with incomplete static data.
    // Unknown points are unearned, not failed. No simulated audit can pass a real shield.
    // A future independently verified compromise must invalidate the affected
    // index regardless of its ordinary weight. Only an explicit confirmed
    // status with evidence qualifies; heuristic warnings never qualify.
    let confirmed=checks.iter().any(|c|c.domain==domain&&c.status==Status::Compromised&&!c.evidence.is_empty());
    let score=if covered>0&&!confirmed{Some(earned)}else{None};
    let simulation_complete=evaluation_coverage==100&&critical_known&&!confirmed;
    let verdict=if confirmed{"compromised"}else{"inconclusive"};
    let detail=if confirmed{"Índice invalidado por un compromiso confirmado con evidencias. No se compensa mediante otros puntos ni mediante la simulación.".into()}else{format!("Índice de desarrollo SIMULADO. {covered} puntos de cobertura real, {simulated_points} puntos asumidos, {} puntos sin evaluar. {}. No acredita protección ni ausencia de espionaje. Las pruebas sin datos no suman.",100-evaluation_coverage,if simulation_complete{"Todas las pruebas estáticas ponderadas tienen resultado"}else{"Simulación parcial: faltan pruebas reales o críticas"})};
    DomainAssessment{score,verdict,coverage:Some(covered),simulated_points,evaluation_coverage,simulation_complete,categories,detail}
}
fn security_score(checks:&[Check])->DomainAssessment{domain_score(checks,"security",SECURITY_CATEGORIES,SECURITY_CRITICAL)}
fn privacy_score(checks:&[Check])->DomainAssessment{domain_score(checks,"privacy",PRIVACY_CATEGORIES,&[])}
fn simulated_checks()->Vec<Check>{
    let security=test_weight("security","dynamic_security").expect("Peso de seguridad dinámica");
    let privacy=test_weight("privacy","dynamic_privacy").expect("Peso de privacidad dinámica");
    vec![
        check("dynamic_security","network_security","Pruebas dinámicas de protección (simuladas)",Status::Simulated,format!("{security}/{security} puntos asumidos para desarrollo. No ejecutadas: cumplimiento efectivo de restricciones y protección de datos en tránsito."),vec![]),
        check("dynamic_privacy","network","Auditoría dinámica de privacidad (simulada)",Status::Simulated,format!("{privacy}/{privacy} puntos asumidos para desarrollo. No se ha realizado captura, no se ha verificado tráfico ni se ha probado ausencia de espionaje."),vec![]),
    ]
}
fn aggregate_check(checks:&[Check],id:&'static str,module:&'static str,title:&'static str,ids:&[&str])->Check{
    let found:Vec<_>=ids.iter().filter_map(|id|checks.iter().find(|c|c.id==*id)).collect();
    let status=if found.len()!=ids.len()||found.iter().any(|c|!measured(c.status)){Status::Unknown}else if found.iter().any(|c|c.status==Status::Warning){Status::Warning}else{Status::Pass};
    check(id,module,title,status,"Agregación de indicadores declarados; no es una atestación independiente.",found.iter().map(|c|format!("{}: {:?} · {}",c.title,c.status,c.evidence.join(", "))).collect())
}
fn review_check(id:&'static str,module:&'static str,title:&'static str,complete:bool,evidence:Vec<String>,detail:&str)->Check{
    let status=if !complete{Status::Unknown}else if evidence.is_empty(){Status::Pass}else{Status::Warning};
    let mut c=check(id,module,title,status,detail,evidence);
    // Exposure, not proof of wrongdoing: provisional half-credit for a
    // reviewable, completely observed risk indicator.
    if status==Status::Warning{c.penalty_points=test_weight(c.domain,id).map(|points|points.div_ceil(2));}
    c
}
#[derive(Serialize,Default)]
struct AppExposure{
    package:String,scope:&'static str,granted:Vec<String>,privileged:Option<bool>,app_id:Option<u32>,
    fixed_runtime:Vec<String>,behavior:Vec<String>,trackers:Vec<String>,code_complete:bool,trackers_complete:bool,
    special_access:Vec<String>,
}
fn app_complete(p:&privacy::PackageResult,engine:&str)->bool{
    p.error.is_none()&&!p.apks.is_empty()&&p.apks.iter().all(|a|a.error.is_none()&&a.sha256.is_some()&&a.engines.iter().any(|e|e.engine==engine&&matches!(e.status,"info"|"finding")))
}
fn app_exposures(known:&BTreeSet<String>,system:&[String],data:Option<&PermissionData>,analysis:&privacy::ScanReport,checks:&[Check])->Vec<AppExposure>{
    known.iter().map(|name|{
        let p=analysis.packages.iter().find(|p|&p.package==name);
        let mut app=AppExposure{package:name.clone(),scope:if system.contains(name){"system"}else{"third_party"},..AppExposure::default()};
        if let Some(d)=data{
            app.granted=d.grants.get(name).into_iter().flatten().cloned().collect();
            app.privileged=d.privilege_observed.contains(name).then(||d.privileged.contains(name));
            app.app_id=d.app_ids.get(name).copied();
            app.fixed_runtime=d.fixed_runtime.get(name).into_iter().flatten().cloned().collect();
        }
        if let Some(p)=p{
            app.code_complete=app_complete(p,"Quark");
            app.trackers_complete=app_complete(p,"Exodus");
            let mut behavior=BTreeSet::new();let mut trackers=BTreeSet::new();
            for e in p.apks.iter().flat_map(|a|a.engines.iter()){
                if e.engine=="Quark"&&e.status=="info"{behavior.extend(e.evidence.iter().cloned());}
                if e.engine=="Exodus"&&matches!(e.status,"info"|"finding"){trackers.extend(e.evidence.iter().filter(|v|v.starts_with("Rastreador ")).cloned());}
            }
            app.behavior=behavior.into_iter().collect();app.trackers=trackers.into_iter().collect();
        }
        for id in ["enabled_accessibility_services","enabled_notification_listeners","enabled_input_methods","default_input_method","always_on_vpn_app","owners"]{
            if checks.iter().find(|c|c.id==id).is_some_and(|c|c.evidence.iter().any(|e|e==name||e.strip_prefix(name).is_some_and(|s|s.starts_with('/')))){
                app.special_access.push(id.into());
            }
        }
        app
    }).collect()
}
const MIC_CAMERA:&[&str]=&["RECORD_AUDIO","CAMERA","CAPTURE_AUDIO_OUTPUT","CAPTURE_VIDEO_OUTPUT","CAPTURE_AUDIO_HOTWORD"];
const COMMUNICATIONS:&[&str]=&["READ_SMS","RECEIVE_SMS","SEND_SMS","READ_CALL_LOG","WRITE_CALL_LOG","READ_CONTACTS","WRITE_CONTACTS","READ_CALENDAR","WRITE_CALENDAR"];
const LOCATION:&[&str]=&["ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION"];
const FILES_IDS:&[&str]=&["READ_MEDIA_IMAGES","READ_MEDIA_VIDEO","READ_MEDIA_AUDIO","READ_MEDIA_VISUAL_USER_SELECTED","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","MANAGE_EXTERNAL_STORAGE","READ_PHONE_NUMBERS","READ_PHONE_STATE","READ_PRIVILEGED_PHONE_STATE","GET_ACCOUNTS","READ_LOGS","ACCESS_MEDIA_LOCATION"];
fn has_any(app:&AppExposure,permissions:&[&str])->bool{app.granted.iter().any(|p|permissions.contains(&p.as_str()))}
fn correlated_permissions(apps:&[AppExposure],group:&[&str])->Vec<String>{
    // Mere grants to an ordinary application are not scored as abuse.
    // Report combinations of sensitive access with elevated privilege,
    // a known tracking library, or an active sensitive special access.
    apps.iter().filter(|p|has_any(p,group)&&(p.privileged==Some(true)||!p.trackers.is_empty()||!p.special_access.is_empty())).map(|p|{
        let permissions=p.granted.iter().filter(|v|group.contains(&v.as_str())).cloned().collect::<Vec<_>>().join(", ");
        format!("{} · {} · {} · privilegiada: {:?} · {} rastreadores · accesos especiales: {}",p.package,p.scope,permissions,p.privileged,p.trackers.len(),p.special_access.join(", "))
    }).collect()
}
fn behavior_group(rule:&str,labels:&BTreeMap<String,BTreeSet<String>>,group:&str)->bool{
    let mut fields=rule.splitn(3," · ");
    let confidence=fields.next().unwrap_or("");
    if !matches!(confidence,"80%"|"100%"){return false;}
    let id=fields.next().unwrap_or("");
    let description=fields.next().unwrap_or("").to_ascii_lowercase();
    let has_label=|names:&[&str]|labels.get(id).is_some_and(|l|names.iter().any(|n|l.contains(*n)));
    let has=|words:&[&str]|words.iter().any(|w|description.contains(w));
    match group{
        "collection_code"=>has_label(&["collection","camera","location","sms","contact","microphone"])||has(&["record audio","call log","contact list","get location","read sms","take picture","device id"]),
        "persistence_code"=>has_label(&["persistence"])||has(&["boot completed","boot_completed","start foreground service","schedule a job","schedule an alarm","restart service"]),
        "remote_code"=>has_label(&["command","dynamic loading","dynamic code loading","remote control"])||has(&["execute command","execute shell","dexclassloader","load dex","load a dex","download and execute","remote command"]),
        _=>false,
    }
}
fn rule_labels(root:&str)->BTreeMap<String,BTreeSet<String>>{
    let mut result=BTreeMap::new();
    if let Ok(entries)=std::fs::read_dir(crate::updates::paths(std::path::Path::new(root)).rules){
        for entry in entries.flatten().filter(|e|e.path().extension().is_some_and(|x|x=="json")){
            let Ok(name)=entry.file_name().into_string()else{continue;};
            if let Ok(data)=std::fs::read(entry.path()){
                if let Ok(rule)=serde_json::from_slice::<serde_json::Value>(&data){
                    let labels=rule.get("label").and_then(|v|v.as_array()).into_iter().flatten().filter_map(|v|v.as_str()).map(|s|s.to_ascii_lowercase()).collect();
                    result.insert(name,labels);
                }
            }
        }
    }
    result
}
fn code_catalog_supports(root:&str,labels:&BTreeMap<String,BTreeSet<String>>,group:&str)->bool{
    // Do not score absence of patterns if no applicable rule exists in the catalogue.
    let rules=crate::updates::paths(std::path::Path::new(root)).rules;
    labels.keys().any(|id|{
        let Some(v)=std::fs::read(rules.join(id)).ok().and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok())else{return false;};
        let crime=v.get("crime").and_then(|x|x.as_str()).unwrap_or("");
        behavior_group(&format!("100% · {id} · {crime}"),labels,group)
    })
}
fn tracking_classes(root:&str)->BTreeMap<String,String>{
    // Use the catalogue's declared categories, not guessed company names.
    let path=crate::updates::paths(std::path::Path::new(root)).trackers;
    let Some(value)=std::fs::read(path).ok().and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok())else{return BTreeMap::new();};
    value.get("trackers").and_then(|v|v.as_object()).into_iter().flat_map(|v|v.values()).filter_map(|v|{
        let id=v.get("id")?.as_u64()?.to_string();
        let categories=v.get("categories")?.as_array()?;
        let words=categories.iter().filter_map(|x|x.as_str()).map(|x|x.to_ascii_lowercase()).collect::<Vec<_>>().join(" ");
        Some((id,words))
    }).collect()
}
fn tracking_group(entry:&str,categories:&BTreeMap<String,String>,advertising:bool)->bool{
    let Some(id)=entry.strip_prefix("Rastreador ").and_then(|v|v.split_once(" · ").map(|x|x.0))else{return false;};
    categories.get(id).is_some_and(|s|if advertising{s.contains("advertis")}else{s.contains("analytics")||s.contains("crash")||s.contains("profil")||s.contains("identification")||s.contains("telemetry")})
}
fn static_checks(checks:&[Check],known:Option<&BTreeSet<String>>,data:Option<&PermissionData>,analysis:&privacy::ScanReport,apps:&[AppExposure],root:&str)->Vec<Check>{
    let mut result=vec![
        aggregate_check(checks,"production_integrity","integrity","Integridad declarada de la compilación",&["verity","build_type","tags"]),
        aggregate_check(checks,"debug_exposure","administration","Protección de depuración",&["debug","secure"]),
        unknown("update_policy","patch","Política de actualizaciones","No se puede confirmar el compromiso de soporte del fabricante ni la disponibilidad de OTA sin una fuente independiente por modelo."),
    ];
    let complete=known.is_some_and(|k|!k.is_empty()&&data.is_some_and(|d|d.packages.len()==k.len()&&d.user_packages.len()==k.len()));
    let privileged_complete=complete&&apps.iter().all(|a|a.privileged.is_some());
    let code_complete=known.is_some_and(|k|!k.is_empty()&&apps.len()==k.len()&&apps.iter().all(|a|a.code_complete));
    let trackers_complete=known.is_some_and(|k|!k.is_empty()&&apps.len()==k.len()&&apps.iter().all(|a|a.trackers_complete));
    let special_ids=["enabled_accessibility_services","enabled_notification_listeners","enabled_input_methods","default_input_method","always_on_vpn_app","owners"];
    let special_complete=special_ids.iter().all(|id|checks.iter().any(|c|c.id==*id&&c.status!=Status::Unknown));
    let mut uid_packages:BTreeMap<u32,Vec<&AppExposure>>=BTreeMap::new();
    for a in apps{if let Some(id)=a.app_id{uid_packages.entry(id).or_default().push(a);}}
    let shared=uid_packages.iter().filter(|(_,p)|p.len()>1&&p.iter().any(|a|a.scope=="third_party")).map(|(id,p)|format!("UID {id}: {}",p.iter().map(|a|a.package.as_str()).collect::<Vec<_>>().join(", "))).collect();
    result.push(review_check("shared_identity","isolation","Identidades compartidas de aplicaciones",complete&&apps.iter().all(|a|a.app_id.is_some()),shared,"Comprueba UID declarados compartidos con aplicaciones de terceros. No demuestra el aislamiento efectivo de procesos ni cubre todos los mecanismos IPC."));
    let privileged=apps.iter().filter(|a|a.privileged==Some(true)&&has_any(a,&["WRITE_SECURE_SETTINGS","INTERACT_ACROSS_USERS_FULL","MANAGE_USERS","INSTALL_PACKAGES","DELETE_PACKAGES"])&&(has_any(a,MIC_CAMERA)||has_any(a,COMMUNICATIONS)||!a.trackers.is_empty())).map(|a|format!("{}: {}",a.package,a.granted.join(", "))).collect();
    result.push(review_check("elevated_privileges","isolation","Combinaciones de privilegios elevados",privileged_complete&&trackers_complete,privileged,"Busca combinaciones de privilegios administrativos y accesos sensibles o rastreadores. Una función legítima puede requerirlos."));
    let installers=apps.iter().filter(|a|has_any(a,&["INSTALL_PACKAGES","DELETE_PACKAGES"])).map(|a|format!("{} · {} · {}",a.package,a.scope,a.granted.join(", "))).collect();
    result.push(review_check("silent_install","configuration","Capacidad privilegiada de instalar paquetes",complete,installers,"Permisos de instalación o eliminación concedidos; indica superficie de exposición, no una instalación silenciosa demostrada."));
    for (id,title,group) in [("camera_mic","Micrófono y cámara",MIC_CAMERA),("communications_data","Contactos, mensajes y llamadas",COMMUNICATIONS),("location_data","Ubicación",LOCATION),("files_identifiers","Archivos e identificadores",FILES_IDS)]{
        result.push(review_check(id,"permissions",title,privileged_complete&&trackers_complete&&special_complete,correlated_permissions(apps,group),"Permisos concedidos en combinación con privilegios, rastreadores o accesos especiales. AppOps, accesos históricos y uso real requieren comprobaciones adicionales."));
    }
    let labels=rule_labels(root);
    for (id,title) in [("collection_code","Patrones de recopilación de datos"),("persistence_code","Patrones de persistencia"),("remote_code","Patrones de ejecución y carga dinámica") ]{
        let evidence=apps.iter().filter(|a|a.privileged==Some(true)||!a.granted.is_empty()||!a.trackers.is_empty()).flat_map(|a|a.behavior.iter().filter(|r|behavior_group(r,&labels,id)).map(move |r|format!("{} · {} · {r}",a.package,a.scope))).collect();
        result.push(review_check(id,"code",title,code_complete&&complete&&code_catalog_supports(root,&labels,id),evidence,"Coincidencias Quark de 80–100 % en categorías de reglas pertinentes, correlacionadas con accesos declarados. Son capacidades de código, no prueba de ejecución."));
    }
    for (id,title,ids) in [("accessibility_review","Servicios de accesibilidad",&["enabled_accessibility_services"][..]),("notification_review","Lectores de notificaciones",&["enabled_notification_listeners"][..]),("keyboard_admin_review","Teclados y administración",&["default_input_method","enabled_input_methods","owners"][..])]{
        let found:Vec<_>=ids.iter().filter_map(|i|checks.iter().find(|c|c.id==*i)).collect();
        let evidence=apps.iter().filter(|a|a.special_access.iter().any(|v|ids.contains(&v.as_str()))&&(!a.trackers.is_empty()||a.privileged==Some(true)&&has_any(a,COMMUNICATIONS))).map(|a|format!("{} · {} · {} rastreadores",a.package,a.special_access.join(", "),a.trackers.len())).collect();
        result.push(review_check(id,"permissions",title,found.len()==ids.len()&&found.iter().all(|c|c.status!=Status::Unknown)&&privileged_complete&&trackers_complete,evidence,"Componentes habilitados correlacionados con rastreadores o permisos sensibles privilegiados. La mera presencia de un teclado o servicio no supone abuso."));
    }
    let tracking=tracking_classes(root);
    for (id,title,advertising) in [("advertising_tracking","Rastreadores publicitarios",true),("telemetry_tracking","Telemetría y seguimiento",false)]{
        let categorized=apps.iter().flat_map(|a|a.trackers.iter()).all(|v|v.strip_prefix("Rastreador ").and_then(|s|s.split_once(" · ").map(|x|x.0)).is_some_and(|id|tracking.contains_key(id)));
        let evidence=apps.iter().flat_map(|a|a.trackers.iter().filter(|t|tracking_group(t,&tracking,advertising)).map(move |t|format!("{} · {} · {t}",a.package,a.scope))).collect();
        result.push(review_check(id,"tracking",title,trackers_complete&&!tracking.is_empty()&&categorized,evidence,"Presencia estática de bibliotecas según las categorías del catálogo Exodus. No acredita transmisión ni uso efectivo."));
    }
    let flags_complete=complete&&data.is_some_and(|d|d.runtime_grants.iter().all(|(p,grants)|d.runtime_flags_known.get(p).is_some_and(|f|grants.is_subset(f))));
    let fixed=apps.iter().filter(|a|!a.fixed_runtime.is_empty()).map(|a|format!("{}: {}",a.package,a.fixed_runtime.join(", "))).collect();
    result.push(review_check("permission_control","user_control","Restricciones declaradas a la revocación",flags_complete,fixed,"Flags SYSTEM_FIXED y POLICY_FIXED de permisos de ejecución concedidos. No se revocan permisos ni se prueba la revocación efectiva."));
    let factory=analysis.packages.iter().filter(|p|p.origin_hint=="factory_partition").map(|p|p.package.clone()).collect();
    result.push(review_check("uninstall_control","user_control","Aplicaciones en particiones de fábrica",known.is_some_and(|k|!k.is_empty()&&analysis.packages.len()==k.len()&&analysis.packages.iter().all(|p|p.error.is_none()&&!p.apks.is_empty()&&p.origin_hint!="unknown")),factory,"Identifica APK de particiones de fábrica: su base no se elimina como una aplicación ordinaria. No comprueba si pueden deshabilitarse; no modifica el teléfono."));
    result
}
#[derive(Default)]
struct CveCandidate {base:bool,penalty:u8,details:BTreeSet<String>}
fn cve_penalty(severity:&str,kev:bool)->u8{
    // Provisional policy, not a probability or confirmed exploitability.
    if kev{return 20;}
    match severity.to_ascii_lowercase().as_str(){
        "critical"=>16,"high"=>12,"moderate"|"medium"=>8,"low"=>4,_=>12
    }
}
fn cve_candidates(entries:&[serde_json::Value],version:&str,patch:NaiveDate,nvd:Option<&serde_json::Map<String,serde_json::Value>>)->(usize,usize,BTreeMap<String,CveCandidate>){
    let major=version.split('.').next().unwrap_or(version);
    let mut exact=0usize;let mut variants=0usize;let mut findings:BTreeMap<String,CveCandidate>=BTreeMap::new();
    for row in entries{
        let Some(branch)=row.get("branch").and_then(|v|v.as_str())else{continue;};
        let same=branch==version||version.strip_suffix(".0")==Some(branch);
        let variant=!same&&(branch==major||branch.starts_with(&format!("{major}-"))||branch.starts_with(&format!("{major}.")));
        if !same&&!variant{continue;}
        let Some(fixed)=row.get("fixed").and_then(|v|v.as_str()).and_then(|s|NaiveDate::parse_from_str(s,"%Y-%m-%d").ok())else{continue;};
        if same{exact+=1;}else{variants+=1;}
        if fixed<=patch{continue;}
        let id=row.get("id").and_then(|v|v.as_str()).unwrap_or("?");
        let sev=row.get("severity").and_then(|v|v.as_str()).unwrap_or("Unknown");
        let component=row.get("component").and_then(|v|v.as_str()).unwrap_or("");
        let kev=row.get("kev").and_then(|v|v.as_bool())==Some(true);
        let mut ids=row.get("cves").and_then(|v|v.as_array()).map(|v|v.iter().filter_map(|x|x.as_str()).filter(|s|s.starts_with("CVE-")).collect::<BTreeSet<_>>()).unwrap_or_default();
        if ids.is_empty(){ids.insert(id);}
        for cve in ids{
            let candidate=findings.entry(cve.to_owned()).or_default();
            candidate.base|=same;
            if same{candidate.penalty=candidate.penalty.max(cve_penalty(sev,kev));}
            candidate.details.insert(format!("{id} · {sev} · {component} · rama {branch} · parche {fixed}{}{}",if kev{" · CISA KEV"}else{""},if same{""}else{" · variante sin confirmar"}));
            if let Some(metric)=nvd.and_then(|m|m.get(cve)).and_then(|v|v.get("metric")){
                if let (Some(v),Some(s),Some(source))=(metric.get("version").and_then(|v|v.as_str()),metric.get("score").and_then(|v|v.as_f64()),metric.get("source").and_then(|v|v.as_str())){
                    candidate.details.insert(format!("NVD: CVSS {v} {s} ({source})"));
                }
            }
        }
    }
    (exact,variants,findings)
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
    let nvd=crate::updates::nvd_path(std::path::Path::new(root)).and_then(|p|std::fs::read(p).ok()).filter(|b|b.len()<=64*1024*1024).and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok());
    let nvd_entries=nvd.as_ref().and_then(|v|v.get("entries")).and_then(|v|v.as_object());
    let nvd_age=nvd.as_ref().and_then(|v|v.get("retrieved_at")).and_then(|v|v.as_str()).and_then(|s|chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d|now.signed_duration_since(d.with_timezone(&Utc)).num_days());
    let (exact,variants,findings)=cve_candidates(entries,version,patch,nvd_entries);
    let base=findings.values().filter(|v|v.base).count();
    let variant_only=findings.len()-base;
    let penalty=findings.values().filter(|v|v.base).map(|v|v.penalty).max().unwrap_or(0);
    // Stale or missing base data cannot produce a valid score, even if it
    // contains prior warnings. Variant-only candidates are not counted as base.
    let status=if stale||patch>now.date_naive()||exact==0{Status::Unknown}
        else if base>0{Status::Warning}
        else if variant_only>0{Status::Unknown}
        else{Status::Pass};
    let mut evidence:Vec<_>=findings.into_iter().map(|(id,c)|format!("{id} · {} | {}",if c.base{"rama base candidata"}else{"solo variantes sin confirmar"},c.details.into_iter().collect::<Vec<_>>().join(" | "))).collect();
    evidence.push(format!("Fuente: {}",data.get("sources").unwrap_or(&serde_json::Value::Null)));
    let detail=format!("{} CVE/avisos únicos: {base} candidatos en rama base y {variant_only} solo en variantes; {exact} registros de rama base, {variants} de variantes. Catálogo {}. Penalización provisional por máxima gravedad candidata de rama base: {penalty}/20 (baja 4, moderada 8, alta 12, crítica 16, KEV 20); no acumulativa ni prueba de aplicabilidad. No verifica código, revisiones QPR, hardware ni correcciones adicionales del fabricante. NVD: {} (solo enriquecimiento).",base+variant_only,if stale{"desactualizado o fecha no válida"}else{"consultado recientemente"},if nvd_entries.is_none(){"no disponible"}else if nvd_age.is_some_and(|age|(0..=7).contains(&age)){"catálogo local disponible"}else{"catálogo local desactualizado o fecha no válida"});
    let mut result=check("cve","cve","Vulnerabilidades conocidas",status,detail,evidence);
    if status==Status::Warning{result.penalty_points=Some(penalty);}
    result
}
pub fn run(path:&str,serial:&str,analyzers:&str,progress:&(dyn Fn(String)+Sync),cancel:&std::sync::atomic::AtomicBool,session:&mut Session,partial_mode:bool)->Result<Report,String>{
    let gate=Gate::new(!partial_mode,cancel);
    progress("Comprobación inicial de requisitos de seguridad".into());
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
        ("sdk","Nivel de API","ro.build.version.sdk"),
        ("crypto_state","Estado de cifrado","ro.crypto.state"),
        ("crypto_type","Tipo de cifrado","ro.crypto.type"),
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
    checks.push(encryption_check(&observations));
    let mut inventory_errors=Vec::new();
    let user=shell(path,serial,&["am","get-current-user"]).ok().filter(|s|s.parse::<u32>().is_ok());
    let mut system_packages=None;let mut third_party_packages=None;
    if let Some(user)=user.as_deref(){
        checks.push(sources_check(path,serial,user,get(&observations,"sdk")));
        checks.push(screen_check(path,serial,user));
        system_packages=packages(path,serial,user,"-s").map_err(|e|inventory_errors.push(format!("Sistema: {e}"))).ok();
        third_party_packages=packages(path,serial,user,"-3").map_err(|e|inventory_errors.push(format!("Terceros: {e}"))).ok();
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
    let known=match (&system_packages,&third_party_packages){(Some(a),Some(b))=>Some(a.iter().chain(b).cloned().collect::<BTreeSet<_>>()),_=>None};
    checks.push(root_check(path,serial,known.as_ref()));
    if user.is_none(){checks.push(unknown("unknown_sources","configuration","Instalación desde fuentes desconocidas","Usuario activo desconocido."));checks.push(unknown("screen_lock","configuration","Bloqueo de pantalla","Usuario activo desconocido."));}
    // Each index is independent: missing security evidence must not prevent
    // collecting privacy evidence. Only transport/cancellation can stop the run.
    let system=system_packages.as_deref().unwrap_or(&[]);
    let third=third_party_packages.as_deref().unwrap_or(&[]);
    let engines=if gate.stopped(){vec![]}else{
        progress("Verificando disponibilidad de los motores locales".into());
        privacy::engine_metadata(analyzers)
    };
    let mut permission_data=None;
    // Configuration/permissions are live observations, not trusted cache hits.
    if !gate.stopped(){
        if let Some(user)=user.as_deref(){
            progress("Comprobando permisos y configuración de privacidad".into());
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
            Ok(raw)=>checks.push(check("owners","permissions","Propietarios de administración",Status::Unknown,"Comando no compatible o formato no reconocido; se conserva la respuesta para diagnóstico.",raw.lines().take(20).map(|l|l.chars().take(400).collect::<String>()).collect())),
            Err(e)=>checks.push(unknown("owners","permissions","Propietarios de administración",e)),
        }
        if let (Some(a),Some(b))=(&system_packages,&third_party_packages){
            let known:BTreeSet<_>=a.iter().chain(b).cloned().collect();
            let (permission_results,data)=permission_checks(path,serial,user,&known);checks.extend(permission_results);permission_data=data;
        }else{checks.push(unknown("grants","permissions","Permisos sensibles concedidos","Inventario incompleto."));}
        }
    }
    // The future dynamic test suite is intentionally NOT run. This development
    // assumption must remain distinct from all real observations.
    let network=privacy::empty_network("SIMULACIÓN: ninguna captura de red ejecutada. Los puntos dinámicos asumidos figuran por separado en ambos índices.");
    let analysis=if gate.stopped(){privacy::empty_analysis(system,third,engines,network,&gate)}else{
        privacy::scan(path,serial,user.as_deref().unwrap_or("0"),system,third,analyzers,network,engines,progress,cancel,&gate,session)
    };
    let empty_known=BTreeSet::new();
    let application_exposure=app_exposures(known.as_ref().unwrap_or(&empty_known),system,permission_data.as_ref(),&analysis,&checks);
    let static_results=static_checks(&checks,known.as_ref(),permission_data.as_ref(),&analysis,&application_exposure,analyzers);
    checks.extend(static_results);
    checks.extend(simulated_checks());
    let blocker=gate.reason();
    let mut security=security_score(&checks);
    let mut privacy=privacy_score(&checks);
    if blocker.is_some()||analysis.cancelled{
        for assessment in [&mut security,&mut privacy]{assessment.score=None;assessment.verdict="inconclusive";assessment.simulation_complete=false;assessment.detail="Auditoría interrumpida: informe parcial sin puntuación vigente.".into();}
    }
    Ok(Report{methodology:"protection-privacy-simulation-v2",blocker,partial_mode,observations,system_packages,third_party_packages,inventory_errors,checks,security,privacy,analysis,application_exposure})
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn credential_is_user_scoped(){
        let data="User State:\n User 0\n CredentialType: NONE\n User 10\n CredentialType: PIN\nKeys in namespace:\n";
        assert_eq!(credential(data,"0").as_deref(),Some("NONE"));
        assert_eq!(credential(data,"10").as_deref(),Some("PIN"));
        assert_eq!(credential(data,"11"),None);
    }
    #[test]fn appops_requires_recognized_output(){
        assert_eq!(parse_appops("No operations."),Some(vec![]));
        assert_eq!(parse_appops("com.test.app").unwrap(),vec!["com.test.app"]);
        assert!(parse_appops("").is_none());
        assert!(parse_appops("Error: unknown operation").is_none());
    }
    #[test]fn deduplicate_cves_by_identifier_and_distinguish_variants(){
        let patch=NaiveDate::from_ymd_opt(2026,11,5).unwrap();
        let data=serde_json::json!([
            {"id":"ASB-1","cves":["CVE-2026-1234"],"branch":"17","fixed":"2026-12-01","severity":"High","component":"a"},
            {"id":"ASB-1","cves":["CVE-2026-1234"],"branch":"17","fixed":"2026-12-01","severity":"High","component":"b"},
            {"id":"ASB-1","cves":["CVE-2026-1234"],"branch":"17-qpr2","fixed":"2026-12-01","severity":"Critical"},
            {"id":"ASB-2","cves":["CVE-2026-1235"],"branch":"17-qpr2","fixed":"2026-12-01","severity":"Critical","kev":true}
        ]);
        let (_,_,findings)=cve_candidates(data.as_array().unwrap(),"17",patch,None);
        assert_eq!(findings.len(),2);
        assert!(findings["CVE-2026-1234"].base);
        assert_eq!(findings["CVE-2026-1234"].penalty,12);
        assert!(!findings["CVE-2026-1235"].base);
        assert_eq!(findings["CVE-2026-1235"].penalty,0);
    }
    #[test]fn score_missing_never_passes(){
        let a=security_score(&[]);assert_eq!(a.score,None);assert_eq!(a.coverage,Some(0));assert_eq!(a.verdict,"inconclusive");
        let p=privacy_score(&simulated_checks());assert_eq!(p.score,None);assert_eq!(p.coverage,Some(0));assert_eq!(p.simulated_points,10);
    }
    #[test]fn simulated_weights_and_real_coverage_are_separate(){
        for (domain,defs,sim) in [("security",SECURITY_CATEGORIES,10),("privacy",PRIVACY_CATEGORIES,10)]{
            assert_eq!(defs.iter().map(|(_,w,_)|u16::from(*w)).sum::<u16>(),100);
            let mut checks:Vec<_>=defs.iter().flat_map(|(_,w,items)|{assert_eq!(items.iter().map(|(_,p)|u16::from(*p)).sum::<u16>(),u16::from(*w));items.iter()}).filter(|(id,_)|!id.starts_with("dynamic_")).map(|(id,_)|{let mut c=check(id,"permissions",id,Status::Pass,"fixture",vec![]);c.domain=domain;c}).collect();
            checks.extend(simulated_checks());
            let score=domain_score(&checks,domain,defs,&[]);
            assert_eq!(score.score,Some(100));assert_eq!(score.coverage,Some(100-sim));assert_eq!(score.simulated_points,sim);assert_eq!(score.evaluation_coverage,100);assert!(score.simulation_complete);assert_eq!(score.verdict,"inconclusive");
            checks[0].status=Status::Unknown;
            let score=domain_score(&checks,domain,defs,&[]);
            assert!(score.score.unwrap()<100);assert!(!score.simulation_complete);assert_eq!(score.verdict,"inconclusive");
        }
    }
    #[test]fn privacy_weights_match_revised_methodology(){
        assert_eq!(PRIVACY_CATEGORIES.iter().map(|(id,w,_)|(*id,*w)).collect::<Vec<_>>(),vec![("permissions",25),("code",25),("special_access",15),("tracking",10),("user_control",15),("dynamic_privacy",10)]);
        assert_eq!(SECURITY_CATEGORIES.iter().map(|(id,w,_)|(*id,*w)).collect::<Vec<_>>(),vec![("cve",20),("integrity",20),("isolation",15),("patch",10),("installation",10),("data_protection",10),("dynamic_security",10),("administration",5)]);
        for (domain,defs) in [("security",SECURITY_CATEGORIES),("privacy",PRIVACY_CATEGORIES)]{
            for (_,_,items) in defs{
                for &(id,weight) in *items{assert_eq!(test_weight(domain,id),Some(weight));}
            }
        }
        let warning=review_check("collection_code","code","fixture",true,vec!["candidate".into()],"fixture");
        assert_eq!(warning.penalty_points,Some(5));
        let warning=review_check("camera_mic","permissions","fixture",true,vec!["candidate".into()],"fixture");
        assert_eq!(warning.penalty_points,Some(4));
        let warning=review_check("permission_control","user_control","fixture",true,vec!["candidate".into()],"fixture");
        assert_eq!(warning.penalty_points,Some(4));
    }
    #[test]fn confirmed_exfiltration_overrides_privacy_not_security(){
        let mut checks:Vec<_>=[("security",SECURITY_CATEGORIES),("privacy",PRIVACY_CATEGORIES)].into_iter().flat_map(|(domain,defs)|defs.iter().flat_map(move |(_,_,items)|items.iter().map(move |(id,_)|(domain,*id)))).filter(|(_,id)|!id.starts_with("dynamic_")).map(|(domain,id)|{let mut c=check(id,"permissions",id,Status::Pass,"fixture",vec![]);c.domain=domain;c}).collect();
        checks.extend(simulated_checks());
        assert_eq!(privacy_score(&checks).score,Some(100));
        assert_eq!(privacy_score(&checks).coverage,Some(90));
        assert_eq!(security_score(&checks).score,Some(100));
        // A hypothetical future verified finding; no real network test is
        // performed by this version. Ordinary warnings cannot invalidate.
        checks.push(check("confirmed_exfiltration","network","fixture",Status::Warning,"fixture",vec!["candidate".into()]));
        assert_eq!(privacy_score(&checks).verdict,"inconclusive");
        let finding=checks.last_mut().unwrap();finding.status=Status::Compromised;finding.evidence.clear();
        assert_eq!(privacy_score(&checks).verdict,"inconclusive");
        checks.last_mut().unwrap().evidence.push("synthetic verified evidence".into());
        let privacy=privacy_score(&checks);
        assert_eq!(privacy.score,None);assert_eq!(privacy.verdict,"compromised");
        assert!(!privacy.simulation_complete);
        let security=security_score(&checks);assert_eq!(security.score,Some(100));assert_eq!(security.verdict,"inconclusive");
    }
    #[test]fn risk_review_requires_correlated_evidence(){
        let mut app=AppExposure{package:"com.test".into(),granted:vec!["RECORD_AUDIO".into()],..AppExposure::default()};
        assert!(correlated_permissions(&[AppExposure{granted:app.granted.clone(),..AppExposure::default()}],MIC_CAMERA).is_empty());
        app.privileged=Some(true);assert_eq!(correlated_permissions(&[app],MIC_CAMERA).len(),1);
        let c=review_check("x","permissions","x",false,vec!["candidate".into()],"fixture");assert_eq!(c.status,Status::Unknown);assert!(!c.evidence.is_empty());
    }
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
