use crate::{adb,privacy,audit_gate::{Blocker,Gate},audit_session::Session};
use chrono::{NaiveDate, Utc};
use serde::{Serialize,Deserialize};
use std::collections::{BTreeMap,BTreeSet};
use sha2::{Digest,Sha256};

#[derive(Serialize)]
pub struct Observation { id: &'static str, label: &'static str, value: Option<String>, error: Option<String> }
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all="snake_case")]
enum Status { Pass, Warning, Info, Unknown, Simulated, Disabled }
#[derive(Serialize)]
struct Check { domain: &'static str, id: &'static str, module: &'static str, title: String, status: Status, detail: String, evidence: Vec<String>, #[serde(skip_serializing_if="Option::is_none")] penalty_points:Option<u8>, #[serde(skip_serializing_if="Option::is_none")] risk:Option<f64>, #[serde(skip_serializing_if="Option::is_none")] observed_fraction:Option<f64> }
#[derive(Serialize)]
struct DomainAssessment { score: Option<u8>, verdict: &'static str, coverage: Option<u8>, risk_level:&'static str, confidence:&'static str, #[serde(skip_serializing_if="Option::is_none")] control_coverage:Option<u8>, priority_findings:Vec<String>, main_findings:Vec<String>, categories: Vec<CategoryScore>, detail:String }
#[derive(Serialize)]
struct CategoryScore { id: &'static str, weight:u8, risk_points:f64, covered:f64, assessed_weight:f64 }
#[derive(Serialize)]
pub struct Report {
    methodology: &'static str,
    blocker: Option<Blocker>,
    partial_mode: bool,
    android_user: Option<String>,
    observations: Vec<Observation>,
    technical_profile: serde_json::Value,
    system_packages: Option<Vec<String>>,
    third_party_packages: Option<Vec<String>>,
    inventory_errors: Vec<String>,
    checks: Vec<Check>,
    security: DomainAssessment,
    privacy: DomainAssessment,
    analysis: privacy::ScanReport,
    application_exposure: Vec<AppExposure>,
    app_recommendations: Vec<AppRecommendation>,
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
    Check{domain: if matches!(module,"integrity"|"patch"|"cve"|"root"|"configuration"|"isolation"|"administration"|"network_security"|"security_code") {"security"} else {"privacy"},id,module,title:title.to_owned(),status,detail:detail.into(),evidence,penalty_points:None,risk:None,observed_fraction:None}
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
    let mut c=check("patch_age","patch","Antigüedad del parche",if days<=90{Status::Pass}else{Status::Warning},
        format!("{days} días desde el parche declarado. Riesgo creciente a partir de 90 días; no verifica la aplicación efectiva de los parches."),vec![date.to_string()]);
    c.risk=Some(if days<=90{0.0}else if days<=180{0.30}else if days<=365{0.55}else if days<=730{0.80}else{1.0});c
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
#[derive(Serialize)]
pub struct EnabledApps{pub user:String,pub packages:Vec<String>}
fn parse_enabled_apps(raw:&str)->Result<Vec<String>,String>{
    let list=parse_packages(raw)?;
    if list.is_empty(){return Err("Inventario de aplicaciones activas vacío o no verificable.".into());}
    Ok(list)
}
pub fn enabled_apps(path:&str,serial:&str,expected_user:Option<&str>)->Result<EnabledApps,String>{
    let user=shell(path,serial,&["am","get-current-user"])?;
    if user.parse::<u32>().is_err()||expected_user.is_some_and(|u|u!=user.as_str()){
        return Err("El usuario Android actual no coincide con la auditoría.".into());
    }
    // Without -u, Android excludes packages uninstalled for the user.
    // -e additionally excludes disabled packages, including system APKs.
    let packages=parse_enabled_apps(&shell(path,serial,&["pm","list","packages","-e","--user",&user])?)?;
    if shell(path,serial,&["am","get-current-user"])?!=user{return Err("El usuario Android ha cambiado.".into());}
    Ok(EnabledApps{user,packages})
}
fn setting(path:&str,serial:&str,user:&str,key:&'static str,title:&'static str,review:bool)->Check{
    match shell(path,serial,&["settings","--user",user,"get","secure",key]){
        Ok(s) if s=="null"=>check(key,"permissions",title,Status::Info,"Sin componentes configurados en este ajuste.",vec![]),
        Ok(s) if !s.is_empty()&&!s.contains('\n')&&!s.contains("Exception")&&!s.contains("Error")&&!s.contains("Permission denial")=>{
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
    package_flags:BTreeMap<String,BTreeSet<String>>,core_packages:BTreeSet<String>,
    user_states:BTreeMap<String,PackageUserControl>,
    control_context:ControlContext,
    app_ids:BTreeMap<String,u32>,runtime_grants:BTreeMap<String,BTreeSet<String>>,runtime_flags_known:BTreeMap<String,BTreeSet<String>>,fixed_runtime:BTreeMap<String,BTreeSet<String>>,
}
#[derive(Default)]
struct PackageUserControl { installed:Option<bool>, enabled:Option<u8>, blocked:Option<bool>, hidden:Option<bool> }
#[derive(Default)]
struct ControlContext {
    launchers:Option<BTreeSet<String>>, homes:Option<BTreeSet<String>>,
    admins:Option<BTreeSet<String>>, user_restricted:Option<bool>,
}
fn dump_field<'a>(line:&'a str,key:&str)->Option<&'a str>{
    line.split_whitespace().find_map(|word|word.strip_prefix(key))
}
fn dump_bool(line:&str,key:&str)->Option<bool>{
    match dump_field(line,key){Some("true")=>Some(true),Some("false")=>Some(false),_=>None}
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
            if selected_user{
                data.user_packages.insert(p.clone());
                data.user_states.insert(p.clone(),PackageUserControl{
                    installed:dump_bool(s,"installed="),
                    enabled:dump_field(s,"enabled=").and_then(|v|v.parse().ok()),
                    blocked:dump_bool(s,"blockUninstall="),hidden:dump_bool(s,"hidden="),
                });
            }
            section=0;continue;
        }
        if let Some(id)=s.strip_prefix("appId=").or_else(||s.strip_prefix("userId=")).and_then(|v|v.split_whitespace().next()).and_then(|v|v.parse::<u32>().ok()){data.app_ids.insert(p.clone(),id);}
        if s=="coreApp=true"{data.core_packages.insert(p.clone());}
        if s.starts_with("flags=")||s.starts_with("pkgFlags="){
            if let Some(flags)=s.split_once('[').and_then(|(_,v)|v.split_once(']').map(|x|x.0)){
                data.package_flags.insert(p.clone(),flags.split_whitespace().map(str::to_owned).collect());
            }
        }
        if s.starts_with("privateFlags=")||s.starts_with("pkgPrivateFlags="){
            data.privilege_observed.insert(p.clone());
            if s.split(|c:char|!c.is_ascii_alphanumeric()&&c!='_').any(|w|matches!(w,"SIGNED_WITH_PLATFORM_KEY"|"REQUIRED_FOR_SYSTEM_USER"|"REQUIRED_FOR_ALL_USERS")){data.core_packages.insert(p.clone());}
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
// Read only: no uninstall, disable, activity launch or permission change.
fn activity_packages(raw:&str)->Option<BTreeSet<String>>{
    if raw=="No activities found"{return Some(BTreeSet::new());}
    let mut found=BTreeSet::new();
    for line in raw.lines().map(str::trim).filter(|v|!v.is_empty()){
        let (package,component)=line.split_once('/')?;
        if package.is_empty()||component.is_empty()||!package.chars().all(|c|c.is_ascii_alphanumeric()||c=='.'||c=='_'){return None;}
        found.insert(package.to_owned());
    }
    (!found.is_empty()).then_some(found)
}
fn user_control_restriction(raw:&str,user:&str)->Option<bool>{
    let mut selected=false;
    let mut effective=false;
    let mut observed=false;
    let mut restricted=false;
    for line in raw.lines(){
        let t=line.trim();
        if let Some(id)=t.strip_prefix("UserInfo{").and_then(|v|v.split_once(':').map(|x|x.0)){
            if selected{break;}
            selected=id==user;effective=false;continue;
        }
        if !selected{continue;}
        if t=="Effective restrictions:"{effective=true;continue;}
        if effective{
            if t=="none"||t=="(none)"{observed=true;continue;}
            if t.starts_with("no_")||t.starts_with("disallow_")||t.starts_with("ensure_"){
                observed=true;
                if matches!(t,"no_uninstall_apps"|"no_control_apps"){restricted=true;}
                continue;
            }
            if !t.is_empty(){effective=false;}
        }
    }
    observed.then_some(restricted)
}
fn admin_packages(raw:&str,user:&str)->Option<BTreeSet<String>>{
    if !raw.contains("Current Device Policy Manager state:"){return None;}
    let mut selected=false;let mut observed=false;let mut admins=BTreeSet::new();
    for line in raw.lines().map(str::trim){
        if let Some(v)=line.strip_prefix("Enabled Device Admins (User "){
            selected=v.split(|c:char|c==','||c==')').next()==Some(user);
            observed|=selected;continue;
        }
        if selected{
            if let Some((name,component))=line.trim_end_matches(':').split_once('/'){
                if !name.is_empty()&&!component.is_empty()&&name.chars().all(|c|c.is_ascii_alphanumeric()||c=='.'||c=='_'){
                    admins.insert(name.to_owned());
                }
            }
        }
    }
    observed.then_some(admins)
}
/// AOSP prints "no owners" for an empty list, not "0 owners".
fn owner_package_from_component(component:&str)->Option<&str>{
    let component=component.trim().strip_prefix("ComponentInfo{").unwrap_or(component.trim()).trim_end_matches('}');
    let (name,class)=component.split_once('/')?;
    (!name.is_empty()&&!class.is_empty()&&name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_')&&class.bytes().all(|b|b.is_ascii_alphanumeric()||b"._$".contains(&b))).then_some(name)
}
fn parse_dpm_owners(raw:&str)->Option<Vec<String>>{
    let mut lines=raw.lines().map(str::trim).filter(|l|!l.is_empty());
    let first=lines.next()?;
    if matches!(first,"no owners"|"0 owners"|"0 owners:"){return lines.next().is_none().then(Vec::new);}
    let (number,label)=first.split_once(' ')?;
    let count=number.parse::<usize>().ok()?;
    if count==0||count>1024||!matches!(label,"owner:"|"owners:"){return None;}
    let mut owners=Vec::new();
    for line in lines{
        let (user,rest)=line.strip_prefix("User ")?.split_once(':')?;
        user.trim().parse::<u32>().ok()?;
        let component=rest.trim().strip_prefix("admin=")?.split(',').next()?;
        owners.push(owner_package_from_component(component)?.to_owned());
    }
    (owners.len()==count).then_some(owners)
}
/// The AOSP dump writes owner sections before the active-admin blocks, and
/// emits an owner entry only when one exists. Require a recognisable,
/// complete dump (including the selected user's admin block).
fn parse_dump_owners(raw:&str,user:&str)->Option<Vec<String>>{
    admin_packages(raw,user)?;
    if !raw.lines().any(|l|l.trim().starts_with("mPasswordOwner=")){return None;}
    let mut owners=Vec::new();let mut pending=false;let mut in_owner=false;
    for line in raw.lines().map(str::trim){
        if line=="Device Owner:"||line.starts_with("Profile Owner (User ")&&line.ends_with("):"){
            if pending{return None;}pending=true;in_owner=true;continue;
        }
        if line.starts_with("Enabled Device Admins (User "){
            if pending{return None;}break;
        }
        if in_owner&&pending{
            if let Some(component)=line.strip_prefix("admin="){
                owners.push(owner_package_from_component(component)?.to_owned());pending=false;
            }else if let Some(name)=line.strip_prefix("package="){
                if name.is_empty()||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'.'||b==b'_'){return None;}
                owners.push(name.to_owned());pending=false;
            }
        }
        if line.is_empty(){if pending{return None;}in_owner=false;}
    }
    (!pending).then_some(owners)
}
fn read_owners(path:&str,serial:&str,user:&str)->Result<(Vec<String>,&'static str),String>{
    let mut diagnostics=Vec::new();
    for (command,args) in [("dpm list-owners",vec!["dpm","list-owners"]),("cmd device_policy list-owners",vec!["cmd","device_policy","list-owners"])]{
        match shell(path,serial,&args){
            Ok(raw)=>{if let Some(owners)=parse_dpm_owners(&raw){return Ok((owners,command));}
                diagnostics.push(format!("{command}: {}",if raw.is_empty(){String::from("sin salida")}else{raw.chars().take(200).collect::<String>()}));},
            Err(e)=>diagnostics.push(format!("{command}: {e}")),
        }
    }
    match shell(path,serial,&["dumpsys","device_policy"]){
        Ok(raw)=>{if let Some(owners)=parse_dump_owners(&raw,user){return Ok((owners,"dumpsys device_policy"));}diagnostics.push("dumpsys device_policy: formato incompleto o no reconocido".into());},
        Err(e)=>diagnostics.push(format!("dumpsys device_policy: {e}")),
    }
    Err(format!("No se pudieron verificar los propietarios de administración. {}",diagnostics.join(" · ")))
}
fn control_context(path:&str,serial:&str,user:&str)->ControlContext{
    let query=|category:&str|shell(path,serial,&["cmd","package","query-activities","--components","--user",user,"-a","android.intent.action.MAIN","-c",category]).ok().and_then(|s|activity_packages(&s));
    let user_restricted=shell(path,serial,&["dumpsys","user"]).ok().and_then(|s|user_control_restriction(&s,user));
    let admins=shell(path,serial,&["dumpsys","device_policy"]).ok().and_then(|s|admin_packages(&s,user));
    ControlContext{launchers:query("android.intent.category.LAUNCHER"),homes:query("android.intent.category.HOME"),admins,user_restricted}
}
fn permission_checks(path:&str,serial:&str,user:&str,known:&BTreeSet<String>)->(Vec<Check>,Option<PermissionData>){
    let raw=match shell(path,serial,&["dumpsys","package"]){
        Ok(s)=>s,Err(e)=>return (vec![unknown("grants","permissions","Permisos sensibles concedidos",e),unknown("privileged","permissions","Aplicaciones privilegiadas","No disponible.")],None),
    };
    let mut data=parse_permissions(&raw,user,known);
    data.control_context=control_context(path,serial,user);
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
// Active static tests only. Weights and warning severities are explicit,
 // versioned diagnostic policy, not fitted probabilities of compromise.
const SECURITY_CATEGORIES:&[(&str,u8,&[(&str,u8)])]=&[
    ("integrity",25,&[("boot_chain",10),("selinux",7),("root_indicators",8)]),
    ("vulnerabilities",25,&[("cve",20),("patch_age",5)]),
    ("isolation",15,&[("shared_identity",5),("elevated_privileges",10)]),
    ("code",15,&[("quark_security",15)]),
    ("installation",10,&[("unknown_sources",5),("silent_install",5)]),
    ("data_protection",5,&[("encryption",3),("screen_lock",2)]),
    ("administration",5,&[("debug_exposure",5)]),
];
const PRIVACY_CATEGORIES:&[(&str,u8,&[(&str,u8)])]=&[
    ("permissions",30,&[("camera_mic",8),("communications_data",8),("location_data",7),("files_identifiers",7)]),
    ("code",25,&[("quark_privacy",25)]),
    ("special_access",20,&[("accessibility_review",7),("notification_review",5),("keyboard_review",4),("owner_review",4)]),
    ("tracking",15,&[("tracking_exposure",15)]),
    ("user_control",10,&[("permission_control",10)]),
];
fn measured(status:Status)->bool{matches!(status,Status::Pass|Status::Warning)}
fn fraction(n:usize,total:usize)->f64{if total==0{0.0}else{(n as f64/total as f64).clamp(0.0,1.0)}}
fn check_coverage(c:&Check)->f64{c.observed_fraction.unwrap_or(if measured(c.status){1.0}else{0.0}).clamp(0.0,1.0)}
fn check_risk(c:&Check)->f64{
    if let Some(r)=c.risk{return r.clamp(0.0,1.0);}
    if c.status!=Status::Warning{return 0.0;}
    match c.id{
        "boot"=>if c.evidence.iter().any(|e|e=="red"){1.0}else if c.evidence.iter().any(|e|e=="orange"){0.85}else{0.60},
        "lock"=>0.85,"verity"=>0.70,"selinux"=>0.90,"root_indicators"=>if c.evidence.iter().any(|e|e=="UID ADB: 0"){1.0}else{0.80},
        "debug"|"secure"=>0.75,"build_type"|"tags"=>0.45,
        "encryption"=>0.85,"screen_lock"=>0.55,"unknown_sources"=>0.35,
        "cve"=>f64::from(c.penalty_points.unwrap_or(0))/20.0,
        _=>0.50,
    }
}
fn domain_score(checks:&[Check],domain:&str,categories_def:&[(&'static str,u8,&[(&'static str,u8)])])->DomainAssessment{
    let lookup=|id:&str|checks.iter().find(|c|c.domain==domain&&c.id==id);
    let mut categories=Vec::new();let mut floor:f64=0.0;let mut priority_findings=vec![];let mut drivers=vec![];
    for &(id,weight,items) in categories_def{
        let mut risk_points=0.0;let mut covered=0.0;let mut assessed_weight=0.0;
        for &(test,points) in items{
            let Some(c)=lookup(test)else{continue;};
            let coverage=check_coverage(c);let risk=check_risk(c);
            covered+=f64::from(points)*coverage;
            // A positive observation is real even on an incomplete population;
            // do not dilute it by the number of unscanned packages. Absence of
            // findings only contributes proportionally to observed coverage.
            let assessed=if risk>0.0{1.0}else{coverage};
            assessed_weight+=f64::from(points)*assessed;
            risk_points+=f64::from(points)*assessed*risk;
            if risk>0.0{drivers.push((f64::from(points)*risk,format!("{} ({:.0}/100)",c.title,risk*100.0)));}
            let priority=match test{
                "boot_chain"|"selinux"|"root_indicators"|"encryption" if risk>=0.80=>if risk>=0.95{75.0}else{60.0},
                "quark_security"|"quark_privacy" if risk>=0.75=>50.0,
                _=>0.0,
            };
            if priority>0.0{floor=floor.max(priority);priority_findings.push(c.title.to_owned());}
            // A CVE candidate is not an attested vulnerability. Retain urgent
            // review for severe overdue candidates without overriding the index.
            if test=="cve"&&risk>=0.60{priority_findings.push(c.title.to_owned());}
        }
        categories.push(CategoryScore{id,weight,risk_points,covered,assessed_weight});
    }
    let covered=categories.iter().map(|c|c.covered).sum::<f64>();
    let assessed=categories.iter().map(|c|c.assessed_weight).sum::<f64>();
    let risk=categories.iter().map(|c|c.risk_points).sum::<f64>();
    let coverage=covered.round().clamp(0.0,100.0) as u8;
    let score=if assessed>0.0&&(covered>=25.0||floor>0.0){Some((100.0*risk/assessed).max(floor).round().clamp(0.0,100.0) as u8)}else{None};
    let risk_level=match score{None=>"insufficient",Some(0..=19)=>"low",Some(20..=39)=>"moderate",Some(40..=59)=>"elevated",Some(60..=79)=>"high",Some(_)=>"very_high"};
    let critical_known=domain!="security"||["boot","lock","selinux","root_indicators","cve"].iter().all(|id|lookup(id).is_some_and(|c|check_coverage(c)>=0.99));
    let confidence=if covered>=90.0&&critical_known{"high"}else if covered>=60.0&&critical_known{"medium"}else{"low"};
    let detail=format!("Índice heurístico de riesgo observado: 0 menor, 100 mayor. Cobertura de pruebas activas: {coverage} %. {}. Los hallazgos observados se mantienen aunque falten otras comprobaciones. No estima probabilidad de compromiso ni acredita ausencia de amenazas.",if confidence=="high"{"Cobertura alta de esta metodología estática"}else if confidence=="medium"{"Estimación provisional"}else{"Confianza limitada; no interpretar un riesgo bajo como seguridad acreditada"});
    drivers.sort_by(|a,b|b.0.total_cmp(&a.0));
    let main_findings=drivers.into_iter().take(3).map(|(_,title)|title).collect();
    DomainAssessment{score,verdict:"inconclusive",coverage:Some(coverage),risk_level,confidence,control_coverage:None,priority_findings,main_findings,categories,detail}
}
fn security_score(checks:&[Check])->DomainAssessment{domain_score(checks,"security",SECURITY_CATEGORIES)}
fn privacy_score(checks:&[Check])->DomainAssessment{domain_score(checks,"privacy",PRIVACY_CATEGORIES)}
// Retained for future reactivation; dynamic tests do not run or score.
#[allow(dead_code)]
fn disabled_dynamic_checks()->Vec<Check>{
    vec![
        check("dynamic_security","network_security","Pruebas dinámicas de protección",Status::Disabled,"Desactivadas; sin captura ni puntuación.",vec![]),
        check("dynamic_privacy","network","Auditoría dinámica de privacidad",Status::Disabled,"Desactivada; sin captura ni puntuación.",vec![]),
    ]
}
fn risk_check(id:&'static str,module:&'static str,title:&'static str,coverage:f64,risk:f64,evidence:Vec<String>,detail:impl Into<String>)->Check{
    let status=if risk>0.0{Status::Warning}else if coverage>=0.999{Status::Pass}else{Status::Unknown};
    let mut c=check(id,module,title,status,detail,evidence);
    c.risk=if risk>0.0||coverage>0.0{Some(risk.clamp(0.0,1.0))}else{None};c.observed_fraction=Some(coverage.clamp(0.0,1.0));c
}
fn aggregate_check(checks:&[Check],id:&'static str,module:&'static str,title:&'static str,ids:&[&str])->Check{
    let found:Vec<_>=ids.iter().filter_map(|id|checks.iter().find(|c|c.id==*id)).collect();
    let coverage=found.iter().map(|c|check_coverage(c)).sum::<f64>()/ids.len() as f64;
    let risk=found.iter().map(|c|check_risk(c)).fold(0.0,f64::max);
    risk_check(id,module,title,coverage,risk,found.iter().map(|c|format!("{}: {:?} · {}",c.title,c.status,c.evidence.join(", "))).collect(),"Indicadores correlacionados de configuración; se usa el más severo, sin sumar manifestaciones de la misma exposición.")
}
#[derive(Serialize,Deserialize,Default)]
struct AppExposure{
    package:String,#[serde(default,skip_serializing_if="Option::is_none")] app_name:Option<String>,scope:String,granted:Vec<String>,privileged:Option<bool>,app_id:Option<u32>,
    fixed_runtime:Vec<String>,behavior:Vec<String>,trackers:Vec<String>,code_complete:bool,trackers_complete:bool,
    code_coverage:f64,trackers_coverage:f64,permissions_observed:bool,
    special_access:Vec<String>,
    control:AppControl, control_reason:String, launcher_visible:Option<bool>, enabled_state:Option<u8>,
}
#[derive(Serialize,Deserialize,Default,Clone,Copy,PartialEq,Eq,Debug)]
#[serde(rename_all="snake_case")]
enum AppControl { Uninstallable, Disableable, Integrated, #[default] Unknown }
impl AppControl{
    fn multiplier(self)->f64{match self{Self::Uninstallable=>0.50,Self::Disableable=>0.75,_=>1.0}}
}
fn classify_control(app:&AppExposure,d:&PermissionData)->(AppControl,String){
    use AppControl::*;
    let name=&app.package;
    let ctx=&d.control_context;
    let state=d.user_states.get(name);
    let Some(flags)=d.package_flags.get(name)else{return (Unknown,"Sin indicadores de paquete reconocidos.".into());};
    let system=flags.contains("SYSTEM")||flags.contains("UPDATED_SYSTEM_APP")||app.scope=="system";
    let protected=name=="android"||d.core_packages.contains(name)||flags.contains("PERSISTENT")||
        app.app_id.is_some_and(|id|id<10000)||
        ctx.homes.as_ref().is_some_and(|v|v.contains(name))||
        ctx.admins.as_ref().is_some_and(|v|v.contains(name))||
        app.special_access.iter().any(|v|matches!(v.as_str(),"default_input_method"|"owners"|"always_on_vpn_app"));
    if protected||ctx.user_restricted==Some(true)||state.is_some_and(|v|v.blocked==Some(true)||v.hidden==Some(true)){
        return (Integrated,"Componente esencial, función activa o restricción detectada; sin descuento ni recomendación de eliminación.".into());
    }
    if !state.is_some_and(|v|v.installed==Some(true)&&v.enabled.is_some()){
        return (Unknown,"Estado del paquete para el usuario no reconocido.".into());
    }
    // DISABLED_USER is Android's explicit per-user disabled state.
    if system&&state.is_some_and(|v|v.enabled==Some(3)){
        return (Disableable,"Android declara el estado desactivado por el usuario (DISABLED_USER).".into());
    }
    // The Settings UI is OEM-dependent. Only normal, visible applications
    // with recognized metadata and no observed controls are discount candidates.
    if ctx.user_restricted!=Some(false)||ctx.admins.is_none()||ctx.homes.is_none(){
        return (Unknown,"No se pudieron comprobar las restricciones de usuario, administración o inicio.".into());
    }
    if system&&app.privileged==Some(true)&&app.launcher_visible==Some(false){
        return (Integrated,"Componente privilegiado integrado sin actividad de inicio visible; no se presume que pueda retirarse sin afectar al sistema.".into());
    }
    if app.privileged==Some(true)||!app.fixed_runtime.is_empty(){
        return (Unknown,"Privilegios o permisos fijos; capacidad de eliminación no demostrada.".into());
    }
    if app.privileged.is_none()||app.launcher_visible!=Some(true){
        return (Unknown,"No se identificó como aplicación ordinaria visible; control no acreditado.".into());
    }
    if system{
        (Disableable,"Estimación: aplicación de sistema visible, no privilegiada, sin restricciones observadas; Puede inhabilitarse mediante ADB; la retirada para el usuario depende de la versión de Android y de las restricciones del fabricante. El APK de fábrica permanece en el sistema.".into())
    }else{
        (Uninstallable,"Estimación: aplicación ordinaria de terceros, visible y sin restricciones observadas; normalmente desinstalable desde Ajustes.".into())
    }
}
#[derive(Serialize)]
struct AppRecommendation{package:String,#[serde(skip_serializing_if="Option::is_none")] app_name:Option<String>,action:&'static str,reasons:Vec<String>,relevance:u8,control_reason:String}

fn valid_removal_package(name:&str)->bool{
    name.len()<=255&&name.contains('.')&&name.split('.').all(|part|{
        let mut bytes=part.bytes();
        bytes.next().is_some_and(|b|b.is_ascii_alphabetic())&&bytes.all(|b|b.is_ascii_alphanumeric()||b==b'_')
    })
}
/// Android 17 (API 37) refuses per-user system APK removal by the ADB
/// shell. A successful OS probe supplies eligibility, not a guarantee:
/// OEM restrictions on older versions are still enforced by Android.
fn system_uninstall_for_sdk(raw:&str)->Option<bool>{
    raw.trim().parse::<u32>().ok().filter(|sdk|*sdk>0).map(|sdk|sdk<37)
}
pub fn system_app_uninstall_allowed(path:&str,serial:&str)->Option<bool>{
    system_uninstall_for_sdk(&shell(path,serial,&["getprop","ro.build.version.sdk"]).ok()?)
}
pub fn validate_app_removal(path:&str,serial:&str,name:&str,action:&str,expected_user:Option<&str>)->Result<String,String>{
    if !valid_removal_package(name)||!matches!(action,"uninstall"|"disable"|"uninstall_user"|"disable_clean"){return Err("Aplicación o acción no válida.".into());}
    let user=shell(path,serial,&["am","get-current-user"])?;
    if user.parse::<u32>().is_err()||expected_user.is_some_and(|u|u!=user.as_str()){return Err("El usuario Android ha cambiado o no está identificado.".into());}
    let sys=packages(path,serial,&user,"-s")?;
    let third=packages(path,serial,&user,"-3")?;
    let scope=if sys.iter().any(|p|p==name){"system"}else if third.iter().any(|p|p==name){"third_party"}else{return Err("La aplicación ya no está instalada para este usuario.".into());};
    if (action=="uninstall"&&scope!="third_party")||(matches!(action,"disable"|"uninstall_user"|"disable_clean")&&scope!="system"){return Err("La acción ya no corresponde al tipo de aplicación detectado.".into());}
    if action=="uninstall_user"{
        match system_app_uninstall_allowed(path,serial){
            Some(true)=>{},
            Some(false)=>return Err("Android 17 o posterior no permite retirar aplicaciones del sistema mediante ADB sin root. Usa Inhabilitar.".into()),
            None=>return Err("Versión de Android no verificada; usa Inhabilitar.".into()),
        }
    }
    let known=BTreeSet::from([name.to_owned()]);
    let (_,data)=permission_checks(path,serial,&user,&known);
    let d=data.ok_or("No se pudo verificar el control actual de la aplicación.")?;
    let mut app=AppExposure{package:name.into(),scope:scope.into(),..AppExposure::default()};
    app.privileged=d.privilege_observed.contains(name).then(||d.privileged.contains(name));
    app.app_id=d.app_ids.get(name).copied();
    app.fixed_runtime=d.fixed_runtime.get(name).into_iter().flatten().cloned().collect();
    app.launcher_visible=d.control_context.launchers.as_ref().map(|v|v.contains(name));
    app.enabled_state=d.user_states.get(name).and_then(|v|v.enabled);
    if app.enabled_state.is_some_and(|v|matches!(v,2|3|4)){return Err("La aplicación ya está inhabilitada.".into());}
    let refers=|s:&str|s.split(|x:char|!x.is_ascii_alphanumeric()&&x!='.'&&x!='_').any(|p|p==name);
    for key in ["enabled_accessibility_services","enabled_notification_listeners","enabled_input_methods","default_input_method","always_on_vpn_app"]{
        let value=shell(path,serial,&["settings","--user",&user,"get","secure",key])?;
        if value.is_empty()||value.contains('\n')||value.contains("Exception")||value.contains("Error")||value.contains("Permission denial"){return Err("No se pudo verificar un acceso especial actual.".into());}
        if refers(&value){return Err("La aplicación tiene un acceso especial activo. No se modifica.".into());}
    }
    let (owners,_source)=read_owners(path,serial,&user)?;
    if owners.iter().any(|p|p==name){return Err("La aplicación tiene funciones de administración. No se modifica.".into());}
    let (control,reason)=classify_control(&app,&d);
    if (action=="uninstall"&&control!=AppControl::Uninstallable)||(matches!(action,"disable"|"uninstall_user"|"disable_clean")&&control!=AppControl::Disableable){return Err(format!("La aplicación ya no reúne las condiciones de retirada: {reason}"));}
    Ok(user)
}
pub fn execute_app_removal(path:&str,serial:&str,user:&str,name:&str,action:&str)->Result<String,String>{
    if !valid_removal_package(name)||user.parse::<u32>().is_err()||!matches!(action,"uninstall"|"disable"|"uninstall_user"){return Err("Acción no válida.".into());}
    if shell(path,serial,&["am","get-current-user"])?!=user{return Err("El usuario Android ha cambiado.".into());}
    let uninstall=matches!(action,"uninstall"|"uninstall_user");
    let op=if uninstall{"uninstall"}else{"disable-user"};
    let (code,out,err)=adb::capture(if path.is_empty(){"adb"}else{path},&["-s",serial,"shell","pm",op,"--user",user,name],std::time::Duration::from_secs(60))?;
    if uninstall&&(out.contains("only root can delete system app for a particular user")||err.contains("only root can delete system app for a particular user")){
        return Err("Android no permite retirar aplicaciones del sistema mediante ADB sin root. Usa Inhabilitar.".into());
    }
    if code!=0||out.contains("Failure")||out.contains("Error")||!err.trim().is_empty(){return Err(format!("Android no confirmó la operación: {} {}",out.trim(),err.trim()));}
    let confirmed=if uninstall{out.trim()=="Success"&&!parse_packages(&shell(path,serial,&["pm","list","packages","--user",user,name])?)?.iter().any(|p|p==name)}
        else{packages(path,serial,user,"-d")?.iter().any(|p|p==name)};
    if !confirmed{return Err("No se pudo verificar el resultado en Android. Comprueba el estado antes de reintentar.".into());}
    Ok((if action=="uninstall_user"{"Retirada del usuario"}else if action=="uninstall"{"Desinstalada"}else{"Inhabilitada"}).into())
}
// Identify the full UID, including the Android user, to detect custom process names.
fn package_uid(raw:&str,name:&str,user:u32)->Result<u32,String>{
    let wanted=format!("package:{name}");
    let mut found=None;
    for line in raw.lines().filter(|l|!l.trim().is_empty()){
        let mut fields=line.split_whitespace();
        let package=fields.next().ok_or("Inventario de UID inválido.")?;
        if !package.starts_with("package:"){return Err("Inventario de UID no reconocido.".into());}
        let uid=fields.next().and_then(|f|f.strip_prefix("uid:")).and_then(|v|v.parse::<u32>().ok()).ok_or("UID de paquete no reconocido.")?;
        if fields.next().is_some(){return Err("Inventario de UID no reconocido.".into());}
        if package==wanted.as_str()&&found.replace(uid).is_some(){return Err("UID de paquete ambiguo.".into());}
    }
    found.filter(|uid|*uid/100000==user&&*uid%100000>=10000).ok_or("UID de aplicación no verificable para este usuario.".into())
}
fn visible_app_processes(raw:&str,name:&str,uid:u32)->Result<usize,String>{
    let mut lines=raw.lines().filter(|l|!l.trim().is_empty());
    let header=lines.next().ok_or("Inventario de procesos vacío.")?;
    if header.split_whitespace().collect::<Vec<_>>()!=["UID","NAME"]{return Err("Formato de procesos no reconocido.".into());}
    let mut rows=0;let mut associated=0;
    for line in lines{
        let mut fields=line.split_whitespace();
        let process_uid=fields.next().and_then(|s|s.parse::<u32>().ok()).ok_or("UID de proceso no reconocido.")?;
        let process=fields.next().ok_or("Nombre de proceso no disponible.")?;
        rows+=1;
        if process_uid==uid||(process_uid/100000==uid/100000&&(process==name||process.strip_prefix(name).is_some_and(|s|s.starts_with(':')))){
            associated+=1;
        }
    }
    if rows==0{return Err("Inventario de procesos sin filas.".into());}
    Ok(associated)
}
pub fn execute_app_cleanup(path:&str,serial:&str,user:&str,name:&str,ensure_target:impl Fn()->Result<(),String>)->Result<String,String>{
    if !valid_removal_package(name)||user.parse::<u32>().is_err(){return Err("Aplicación o usuario no válido.".into());}
    let check_target=||{
        ensure_target()?;
        if shell(path,serial,&["am","get-current-user"])?!=user{return Err("El usuario Android ha cambiado.".into());}
        Ok::<(),String>(())
    };
    let run=|cmd:&[&str],expect_success:bool|->Result<(),String>{
        let mut args=vec!["-s",serial,"shell"];args.extend_from_slice(cmd);
        let (code,out,err)=adb::capture(if path.is_empty(){"adb"}else{path},&args,std::time::Duration::from_secs(60))?;
        let ok=if expect_success{out.trim()=="Success"}else{out.trim().is_empty()};
        if code!=0||!ok||!err.trim().is_empty(){return Err(format!("Android no confirmó la operación: {} {}",out.trim(),err.trim()));}
        Ok(())
    };
    check_target()?;
    let uid=package_uid(&shell(path,serial,&["pm","list","packages","-U","--user",user,name])?,name,user.parse::<u32>().map_err(|e|e.to_string())?)?;
    check_target()?;
    run(&["am","force-stop","--user",user,name],false).map_err(|e|format!("No se confirmó la detención; no se inicia la limpieza: {e}"))?;
    check_target()?;
    execute_app_removal(path,serial,user,name,"disable").map_err(|e|format!("No se confirmó la inhabilitación; no se borran datos: {e}"))?;
    // Verify the same device, user and disabled state before clearing data.
    check_target().map_err(|e|format!("Inhabilitada; no se inicia el borrado de datos: {e}"))?;
    if !packages(path,serial,user,"-d").map_err(|e|format!("Inhabilitación previa confirmada; estado actual no verificable; no se borran datos: {e}"))?.iter().any(|p|p==name){
        return Err("La aplicación ya no figura como inhabilitada; no se borran datos.".into());
    }
    run(&["pm","clear","--user",user,name],true).map_err(|e|format!("Inhabilitada; borrado de datos y caché no confirmado: {e}"))?;
    let partial="Inhabilitación previa y borrado de datos confirmados por Android";
    for attempt in 0..3{
        if attempt>0{std::thread::sleep(std::time::Duration::from_millis(300));}
        check_target().map_err(|e|format!("{partial}; comprobación de procesos pendiente: {e}"))?;
        let raw=shell(path,serial,&["ps","-A","-o","UID,NAME"]).map_err(|e|format!("{partial}; procesos no verificables: {e}"))?;
        let count=visible_app_processes(&raw,name,uid).map_err(|e|format!("{partial}; procesos no verificables: {e}"))?;
        if count==0{
            check_target().map_err(|e|format!("{partial}; identidad final no verificada: {e}"))?;
            if !packages(path,serial,user,"-d").map_err(|e|format!("{partial}; estado final no verificable: {e}"))?.iter().any(|p|p==name){
                return Err(format!("{partial}; Android no mantiene la aplicación inhabilitada."));
            }
            return Ok("Inhabilitada, datos y caché borrados según Android; sin procesos con UID o nombre asociado detectados".into());
        }
    }
    Err(format!("{partial}; todavía se detectan procesos con el UID o nombre asociado (posible UID compartido)."))
}
fn app_coverage(p:&privacy::PackageResult,engine:&str)->f64{
    if p.error.is_some(){return 0.0;}
    if p.apks.is_empty(){return 0.0;}
    p.apks.iter().filter(|a|a.error.is_none()&&a.sha256.is_some()).filter_map(|a|a.engines.iter().find(|e|e.engine==engine)).map(|e|match e.status{"info"|"finding"|"clear"=>1.0,"partial"=>e.coverage_fraction.unwrap_or(0.0),_=>0.0}).sum::<f64>()/p.apks.len() as f64
}
fn app_exposures(known:&BTreeSet<String>,system:&[String],data:Option<&PermissionData>,analysis:&privacy::ScanReport,checks:&[Check])->Vec<AppExposure>{
    known.iter().map(|name|{
        let p=analysis.packages.iter().find(|p|&p.package==name);
        let mut app=AppExposure{package:name.clone(),scope:if system.contains(name){"system".into()}else{"third_party".into()},..AppExposure::default()};
        if let Some(d)=data{
            app.permissions_observed=d.packages.contains(name)&&d.user_packages.contains(name);
            app.granted=d.grants.get(name).into_iter().flatten().cloned().collect();
            app.privileged=d.privilege_observed.contains(name).then(||d.privileged.contains(name));
            app.app_id=d.app_ids.get(name).copied();
            app.fixed_runtime=d.fixed_runtime.get(name).into_iter().flatten().cloned().collect();
        }
        if let Some(p)=p{
            app.app_name=p.metadata.as_ref().and_then(|m|m.name.clone());
            app.code_coverage=app_coverage(p,"Quark");
            app.trackers_coverage=app_coverage(p,"Exodus");
            app.code_complete=app.code_coverage>=1.0;
            app.trackers_complete=app.trackers_coverage>=1.0;
            let mut behavior=BTreeSet::new();let mut trackers=BTreeSet::new();
            for e in p.apks.iter().flat_map(|a|a.engines.iter()){
                if e.engine=="Quark"&&matches!(e.status,"info"|"finding"|"partial"){behavior.extend(e.evidence.iter().cloned());}
                if e.engine=="Exodus"&&matches!(e.status,"info"|"finding"|"partial"){trackers.extend(e.evidence.iter().filter(|v|v.starts_with("Rastreador ")).cloned());}
            }
            app.behavior=behavior.into_iter().collect();app.trackers=trackers.into_iter().collect();
        }
        for id in ["enabled_accessibility_services","enabled_notification_listeners","enabled_input_methods","default_input_method","always_on_vpn_app","owners"]{
            if checks.iter().find(|c|c.id==id&&c.status!=Status::Unknown).is_some_and(|c|c.evidence.iter().any(|e|e.split(|x:char|!x.is_ascii_alphanumeric()&&x!='.'&&x!='_').any(|part|part==name.as_str()))){
                app.special_access.push(id.into());
            }
        }
        if let Some(d)=data{
            app.launcher_visible=d.control_context.launchers.as_ref().map(|v|v.contains(name));
            app.enabled_state=d.user_states.get(name).and_then(|v|v.enabled);
            let (control,reason)=classify_control(&app,d);app.control=control;app.control_reason=reason;
        }else{app.control_reason="Metadatos de control no disponibles.".into();}
        app
    }).collect()
}
const MIC_CAMERA:&[&str]=&["RECORD_AUDIO","CAMERA","CAPTURE_AUDIO_OUTPUT","CAPTURE_VIDEO_OUTPUT","CAPTURE_AUDIO_HOTWORD"];
const COMMUNICATIONS:&[&str]=&["READ_SMS","RECEIVE_SMS","SEND_SMS","READ_CALL_LOG","WRITE_CALL_LOG","READ_CONTACTS","WRITE_CONTACTS","READ_CALENDAR","WRITE_CALENDAR"];
const LOCATION:&[&str]=&["ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION"];
const FILES_IDS:&[&str]=&["READ_MEDIA_IMAGES","READ_MEDIA_VIDEO","READ_MEDIA_AUDIO","READ_MEDIA_VISUAL_USER_SELECTED","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","MANAGE_EXTERNAL_STORAGE","READ_PHONE_NUMBERS","READ_PHONE_STATE","READ_PRIVILEGED_PHONE_STATE","GET_ACCOUNTS","READ_LOGS","ACCESS_MEDIA_LOCATION"];
fn has_any(app:&AppExposure,permissions:&[&str])->bool{app.granted.iter().any(|p|permissions.contains(&p.as_str()))}
// The catalogue is derived from the reviewed 282 definitions, not rule
// descriptions or labels. A changed definition is not silently interpreted.
#[derive(Clone,Copy)]
struct ReviewedRule{level:u8,family:&'static str,security:bool,privacy:bool}
fn canonical_json(v:&serde_json::Value)->String{
    match v{
        serde_json::Value::Object(m)=>{
            let sorted:BTreeMap<_,_>=m.iter().collect();
            format!("{{{}}}",sorted.into_iter().map(|(k,v)|format!("{}:{}",serde_json::to_string(k).unwrap_or_default(),canonical_json(v))).collect::<Vec<_>>().join(","))
        },
        serde_json::Value::Array(a)=>format!("[{}]",a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        _=>v.to_string(),
    }
}
// Restore only the reviewed numeric score before hashing. This is equivalent
// to a score-independent semantic fingerprint, but retains the original
// reviewed SHA-256 as the trust anchor. Missing/non-numeric scores are rejected.
fn reviewed_digest(mut v:serde_json::Value,score:&str)->Option<String>{
    let obj=v.as_object_mut()?;
    if !obj.get("score")?.is_number(){return None;}
    let original:serde_json::Value=serde_json::from_str(score).ok()?;
    if !original.is_number(){return None;}
    obj.insert("score".into(),original);
    Some(format!("{:x}",Sha256::digest(canonical_json(&v).as_bytes())))
}
struct RuleCatalog{
    reviewed:BTreeMap<String,ReviewedRule>,expected:usize,installed:usize,
    new_rules:usize,modified:usize,missing:usize,inventory:Option<String>,
}
impl RuleCatalog{
    fn detail(&self)->String{format!("{} de {} reglas revisadas compatibles; {} instaladas. Nuevas: {}; modificadas o ilegibles: {}; ausentes: {}. Se ignora únicamente la ponderación numérica score de Quark; los cambios funcionales no puntúan.",self.reviewed.len(),self.expected,self.installed,self.new_rules,self.modified,self.missing)}
    fn inventory_evidence(&self)->Option<String>{self.inventory.as_ref().map(|h|format!("Reglas JSON: {}; SHA-256 del inventario: {h}",self.installed))}
}
fn reviewed_definitions()->BTreeMap<&'static str,(ReviewedRule,&'static str,&'static str)>{
    let mut definitions=BTreeMap::new();
    for line in include_str!("quark_risk_catalog.tsv").lines().filter(|l|!l.starts_with('#')){
        let fields:Vec<_>=line.split('\t').collect();
        if fields.len()!=6{continue;}
        let Ok(level)=fields[1].parse::<u8>()else{continue;};
        definitions.insert(fields[0],(ReviewedRule{level,family:fields[2],security:fields[4].contains("seguridad"),privacy:fields[4].contains("privacidad")},fields[3],fields[5]));
    }

    definitions
}
// Raw inventory hashes verified against all 285 upstream files in revision
// 5812c95... and the exact score-only reverse patch to revision 9dbe0d0....
// This permits recovery even if the updater has removed those snapshots.
fn known_historical_catalog(proof:&str)->Option<RuleCatalog>{
    let (installed,hash)=match proof{
        "Reglas JSON: 285; SHA-256 del inventario: 6a3cc6ec086a3d5acffb8e4d09886f1171355cb3f45fb106a162b55a6fbcb7ed"=>(285,"6a3cc6ec086a3d5acffb8e4d09886f1171355cb3f45fb106a162b55a6fbcb7ed"),
        "Reglas JSON: 282; SHA-256 del inventario: 0dd21ea303c9a88312769e0313e3a5cdfc80f34edc7d64f0924bd473df911591"=>(282,"0dd21ea303c9a88312769e0313e3a5cdfc80f34edc7d64f0924bd473df911591"),
        _=>return None,
    };
    let definitions=reviewed_definitions();
    let expected=definitions.len();
    let reviewed=definitions.into_iter().filter(|(id,_)|id.trim_end_matches(".json").parse::<usize>().is_ok_and(|n|n<=installed))
        .map(|(id,(rule,_,_))|(id.to_owned(),rule)).collect::<BTreeMap<_,_>>();
    if reviewed.len()!=installed{return None;}
    Some(RuleCatalog{reviewed,expected,installed,new_rules:0,modified:0,missing:expected.saturating_sub(installed),inventory:Some(hash.into())})
}
fn inspect_rules(dir:&std::path::Path)->RuleCatalog{
    let definitions=reviewed_definitions();
    let mut c=RuleCatalog{reviewed:BTreeMap::new(),expected:definitions.len(),installed:0,new_rules:0,modified:0,missing:definitions.len(),inventory:None};
    let Ok(entries)=std::fs::read_dir(dir)else{return c;};
    let Ok(mut paths)=entries.map(|e|e.map(|e|e.path())).collect::<Result<Vec<_>,_>>()else{return c;};
    paths.retain(|p|p.extension().is_some_and(|x|x=="json"));paths.sort();
    c.installed=paths.len();let mut hash=Sha256::new();let mut complete=true;
    for path in paths{
        let Some(name)=path.file_name().and_then(|n|n.to_str())else{complete=false;continue;};
        let definition=definitions.get(name);
        if definition.is_some(){c.missing-=1;}else{c.new_rules+=1;}
        let Ok(bytes)=std::fs::read(&path)else{complete=false;if definition.is_some(){c.modified+=1;}continue;};
        hash.update(name.as_bytes());hash.update(format!("{:x}",Sha256::digest(&bytes)).as_bytes());
        let Some(&(rule,digest,score))=definition else{continue;};
        let actual=serde_json::from_slice(&bytes).ok().and_then(|v|reviewed_digest(v,score));
        if actual.as_deref()==Some(digest){c.reviewed.insert(name.to_owned(),rule);}else{c.modified+=1;}
    }
    if complete&&c.installed>0{c.inventory=Some(format!("{:x}",hash.finalize()));}
    c
}
fn permission_risk(app:&AppExposure,group:&[&str])->f64{
    if !has_any(app,group){return 0.0;}
    // A grant is a capability, not misuse. Score elevated exposure, not
    // mere app count or the presence of a tracking library (scored separately).
    let elevated=app.privileged==Some(true)||has_any(app,&["READ_PRIVILEGED_PHONE_STATE","CAPTURE_AUDIO_OUTPUT","CAPTURE_VIDEO_OUTPUT","CAPTURE_AUDIO_HOTWORD","READ_LOGS","MANAGE_EXTERNAL_STORAGE","ACCESS_BACKGROUND_LOCATION"]);
    (if elevated{0.40}else{0.15})*app.control.multiplier()
}
fn rule_risk(app:&AppExposure,rule:ReviewedRule,confidence:&str)->(&'static str,f64){
    let family=rule.family;
    // Consolidate related rule IDs and splits into a single capability.
    let (group,corroborated)=match family{
        "camara"=>("captura",has_any(app,&["CAMERA","CAPTURE_VIDEO_OUTPUT"])),
        "grabacion"=>("captura",has_any(app,&["RECORD_AUDIO","CAPTURE_AUDIO_OUTPUT","CAPTURE_AUDIO_HOTWORD"])),
        "pantalla"=>("captura",has_any(app,&["CAPTURE_VIDEO_OUTPUT"])||app.special_access.iter().any(|v|v=="enabled_accessibility_services")),
        "sms_reenvio"=>("sms",has_any(app,&["READ_SMS","RECEIVE_SMS"])&&has_any(app,&["SEND_SMS"])),
        "sms_envio"|"sms_lectura"|"sms_datos"|"red_sms"=>("sms",has_any(app,&["READ_SMS","RECEIVE_SMS","SEND_SMS"])),
        "ubicacion"=>("ubicacion",has_any(app,LOCATION)),
        "llamadas"=>("llamadas",has_any(app,&["READ_CALL_LOG","WRITE_CALL_LOG","READ_PHONE_STATE"])),
        "identificadores"|"cuentas"|"inventario"=>("identidad",has_any(app,FILES_IDS)),
        "accesibilidad_control"|"accesibilidad_lectura"=>("accesibilidad",app.special_access.iter().any(|v|v=="enabled_accessibility_services")),
        "notificaciones_lectura"=>("notificaciones",app.special_access.iter().any(|v|v=="enabled_notification_listeners")),
        "ejecucion"|"dex"|"web_bridge"=>("ejecucion",app.privileged==Some(true)||has_any(app,&["WRITE_SECURE_SETTINGS","INSTALL_PACKAGES","INTERACT_ACROSS_USERS_FULL"])),
        "servidor"=>("servidor",has_any(app,&["INTERNET"])),
        "transferencia_posible"=>("transferencia",has_any(app,&["INTERNET"])&&(has_any(app,COMMUNICATIONS)||has_any(app,FILES_IDS)||has_any(app,LOCATION)||has_any(app,MIC_CAMERA))),
        "portapapeles"=>("portapapeles",app.special_access.iter().any(|v|v=="default_input_method"||v=="enabled_accessibility_services")),
        "nfc_datos"=>("nfc",false),
        _=>(family,false),
    };
    let risk=match rule.level{
        0|1=>0.0,
        2 if corroborated=>if confidence=="100%"{0.45}else{0.30},
        2=>if confidence=="100%"{0.20}else{0.10},
        3 if corroborated&&confidence=="100%"=>0.80,
        3 if corroborated=>0.60,
        3=>if confidence=="100%"{0.50}else{0.35},
        _=>0.0,
    };
    (group,risk)
}
fn quark_check(apps:&[AppExposure],inventory:f64,rules:&RuleCatalog,security:bool)->Check{
    let catalog=&rules.reviewed;
    let mut evidence=vec![];let mut risk:f64=0.0;
    for app in apps{
        let mut families:BTreeMap<&str,(f64,&str)>=BTreeMap::new();
        for entry in &app.behavior{
            let mut fields=entry.splitn(3," · ");
            let confidence=fields.next().unwrap_or("");
            let id=fields.next().unwrap_or("");
            if !matches!(confidence,"80%"|"100%"){continue;}
            let Some(&rule)=catalog.get(id)else{continue;};
            if (security&&!rule.security)||(!security&&!rule.privacy)||rule.level<2{continue;}
            let (family,raw)=rule_risk(app,rule,confidence);
            let severity=raw*if security{1.0}else{app.control.multiplier()};
            let current=families.entry(family).or_insert((0.0,entry.as_str()));
            if severity>current.0{*current=(severity,entry.as_str());}
        }
        for (family,(severity,entry)) in families{
            risk=risk.max(severity);
            evidence.push(format!("{} · {} · {} · relevancia {:.0}/100{} · {entry}",app.package,app.scope,family,severity*100.0,if security{String::new()}else{format!(" · control ×{}",app.control.multiplier())}));
        }
    }
    let coverage=inventory*if apps.is_empty(){0.0}else{apps.iter().map(|a|a.code_coverage*if a.permissions_observed{1.0}else{0.75}).sum::<f64>()/apps.len() as f64}*fraction(catalog.len(),rules.expected.max(rules.installed));
    risk_check(if security{"quark_security"}else{"quark_privacy"},if security{"security_code"}else{"code"},if security{"Quark: capacidades de seguridad"}else{"Quark: capacidades sensibles de privacidad"},coverage,risk,evidence,
        format!("{} Máxima relevancia por capacidad y paquete; 80/100 % es coincidencia de API, no probabilidad. Niveles 0 y 1 no puntúan; nivel 2 se contextualiza; nivel 3 requiere revisión prioritaria. No prueba ejecución ni transferencia.",rules.detail()))
}
fn tracking_classes(path:&std::path::Path)->BTreeMap<String,String>{
    // Use the catalogue's declared categories, not guessed company names.
    let Some(value)=std::fs::read(path).ok().and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok())else{return BTreeMap::new();};
    value.get("trackers").and_then(|v|v.as_object()).into_iter().flat_map(|v|v.values()).filter_map(|v|{
        let id=v.get("id")?.as_u64()?.to_string();
        let categories=v.get("categories")?.as_array()?;
        let words=categories.iter().filter_map(|x|x.as_str()).map(|x|x.to_ascii_lowercase()).collect::<Vec<_>>().join(" ");
        Some((id,words))
    }).collect()
}
fn tracker_id(entry:&str)->Option<&str>{entry.strip_prefix("Rastreador ").and_then(|v|v.split_once(" · ").map(|x|x.0))}
fn tracker_severity(category:&str)->f64{
    if category.contains("advertis")||category.contains("profil")||category.contains("identification"){0.55}
    else if category.contains("analytics")||category.contains("telemetry"){0.35}
    else if category.contains("crash"){0.15}else{0.20}
}
fn app_recommendations(apps:&[AppExposure],catalog:&BTreeMap<String,ReviewedRule>,tracking:&BTreeMap<String,String>)->Vec<AppRecommendation>{
    let mut recommendations=vec![];
    for a in apps{
        let mut reasons=BTreeSet::new();
        let mut severity:f64=0.0;
        for t in &a.trackers{
            if let Some(category)=tracker_id(t).and_then(|id|tracking.get(id)){
                // Advertising/profile/identification are actionable; routine
                // crash reporting alone is not a reason to remove an app.
                let r=tracker_severity(category);
                if r>=0.55{severity=severity.max(r);reasons.insert(format!("{t} ({category})"));}
            }
        }
        for entry in &a.behavior{
            let mut fields=entry.splitn(3," · ");
            let match_confidence=fields.next().unwrap_or("");
            if !matches!(match_confidence,"80%"|"100%"){continue;}
            let Some(&rule)=fields.next().and_then(|id|catalog.get(id))else{continue;};
            if !(rule.privacy||rule.security)||rule.level<2{continue;}
            let (family,r)=rule_risk(a,rule,match_confidence);
            // Do not recommend removal for an ordinary permission alone.
            // Sensitive contextual capability or stronger reviewed rule.
            if (rule.privacy&&r>=0.45)||(rule.security&&r>=0.60){severity=severity.max(r);reasons.insert(format!("Quark: {family} · {entry}"));}
        }
        if severity==0.0{continue;}
        if a.enabled_state.is_some_and(|v|matches!(v,2|3|4)){continue;}
        // No destructive advice for active special-role packages, components
        // without a launcher, or items with unknown/protected control.
        let action=if !a.special_access.is_empty()||a.launcher_visible!=Some(true){"review"}else{
            match a.control{AppControl::Uninstallable=>"uninstall",AppControl::Disableable=>"disable",_=>"review"}
        };
        recommendations.push(AppRecommendation{package:a.package.clone(),app_name:a.app_name.clone(),action,reasons:reasons.into_iter().collect(),relevance:(severity*100.0).round() as u8,control_reason:a.control_reason.clone()});
    }
    let order=|action:&str|match action{"uninstall"=>0,"disable"=>1,_=>2};
    recommendations.sort_by(|a,b|order(a.action).cmp(&order(b.action)).then(b.relevance.cmp(&a.relevance)).then(a.package.cmp(&b.package)));
    recommendations
}
fn control_coverage(apps:&[AppExposure],catalog:&BTreeMap<String,ReviewedRule>)->Option<u8>{
    let relevant:Vec<_>=apps.iter().filter(|a|!a.trackers.is_empty()||
        [MIC_CAMERA,COMMUNICATIONS,LOCATION,FILES_IDS].iter().any(|g|has_any(a,g))||
        a.behavior.iter().any(|entry|entry.split(" · ").nth(1).and_then(|id|catalog.get(id)).is_some_and(|r|r.privacy&&r.level>=2))).collect();
    if relevant.is_empty(){return None;}
    Some((100.0*fraction(relevant.iter().filter(|a|a.control!=AppControl::Unknown).count(),relevant.len())).round() as u8)
}
fn static_checks(checks:&[Check],data:Option<&PermissionData>,apps:&[AppExposure],rules:&RuleCatalog,tracking:&BTreeMap<String,String>)->Vec<Check>{
    let mut result=vec![
        aggregate_check(checks,"boot_chain","integrity","Cadena de arranque y compilación",&["boot","lock","verity","build_type","tags"]),
        aggregate_check(checks,"debug_exposure","administration","Protección de depuración",&["debug","secure"]),
        check("update_policy","patch","Política de actualizaciones",Status::Disabled,"Desactivada: sin fuente fiable por modelo.",vec![]),
    ];
    let inventory=fraction(["system_packages","third_party_packages"].iter().filter(|id|checks.iter().any(|c|c.id==**id&&c.status==Status::Info)).count(),2);
    let app_fraction=|f:fn(&AppExposure)->bool|inventory*fraction(apps.iter().filter(|a|f(a)).count(),apps.len());
    let permissions=app_fraction(|a|a.permissions_observed);
    let privileged_coverage=app_fraction(|a|a.permissions_observed&&a.privileged.is_some());
    let mut uid_packages:BTreeMap<u32,Vec<&AppExposure>>=BTreeMap::new();
    for a in apps{if let Some(id)=a.app_id{uid_packages.entry(id).or_default().push(a);}}
    let shared:Vec<_>=uid_packages.iter().filter(|(_,p)|p.len()>1&&p.iter().any(|a|a.scope=="third_party")).map(|(id,p)|format!("UID {id}: {}",p.iter().map(|a|a.package.as_str()).collect::<Vec<_>>().join(", "))).collect();
    result.push(risk_check("shared_identity","isolation","Identidades compartidas de aplicaciones",app_fraction(|a|a.app_id.is_some()),if shared.is_empty(){0.0}else{0.45},shared,"UID compartidos con aplicaciones de terceros. No demuestra ruptura del aislamiento."));
    let privileged:Vec<_>=apps.iter().filter(|a|a.privileged==Some(true)&&has_any(a,&["WRITE_SECURE_SETTINGS","INTERACT_ACROSS_USERS_FULL","MANAGE_USERS"])&&(has_any(a,MIC_CAMERA)||has_any(a,COMMUNICATIONS))).map(|a|format!("{}: {}",a.package,a.granted.join(", "))).collect();
    result.push(risk_check("elevated_privileges","isolation","Combinaciones de privilegios elevados",privileged_coverage,if privileged.is_empty(){0.0}else{0.45},privileged,"Combinación de permisos administrativos y sensibles; puede corresponder a una función legítima."));
    let mut install_risk:f64=0.0;let mut installers=vec![];
    for a in apps.iter().filter(|a|has_any(a,&["INSTALL_PACKAGES","DELETE_PACKAGES"])){
        install_risk=install_risk.max(if a.scope=="third_party"{0.65}else{0.20});
        installers.push(format!("{} · {} · {}",a.package,a.scope,a.granted.join(", ")));
    }
    result.push(risk_check("silent_install","configuration","Capacidad privilegiada de instalar paquetes",permissions,install_risk,installers,"Permisos de instalación o eliminación concedidos; no demuestra instalación silenciosa."));
    for (id,title,group) in [("camera_mic","Micrófono y cámara",MIC_CAMERA),("communications_data","Contactos, mensajes y llamadas",COMMUNICATIONS),("location_data","Ubicación",LOCATION),("files_identifiers","Archivos e identificadores",FILES_IDS)]{
        let mut risk:f64=0.0;let mut evidence=vec![];
        for a in apps{
            let r=permission_risk(a,group);
            if r==0.0{continue;}
            risk=risk.max(r);
            let grants=a.granted.iter().filter(|p|group.contains(&p.as_str())).cloned().collect::<Vec<_>>().join(", ");
            evidence.push(format!("{} · {} · {} · control ×{} · exposición {:.0}/100",a.package,a.scope,grants,a.control.multiplier(),r*100.0));
        }
        result.push(risk_check(id,"permissions",title,privileged_coverage,risk,evidence,"Permisos concedidos: exposición ordinaria baja, elevada si hay privilegios o acceso especialmente amplio. No verifica AppOps ni actividad real."));
    }
    result.push(quark_check(apps,inventory,rules,true));
    result.push(quark_check(apps,inventory,rules,false));
    // Each special-access surface has independent coverage. A failed owner
    // query must not invalidate an observed keyboard or accessibility service.
    for (id,title,source,severity) in [
        ("accessibility_review","Servicios de accesibilidad","enabled_accessibility_services",0.55),
        ("notification_review","Lectores de notificaciones","enabled_notification_listeners",0.45),
        ("keyboard_review","Teclado predeterminado","default_input_method",0.35),
        ("owner_review","Propietarios de administración","owners",0.50),
    ]{
        let observed=checks.iter().find(|c|c.id==source&&c.status!=Status::Unknown);
        let mut risk:f64=0.0;let mut evidence=vec![];
        if let Some(c)=observed{for a in apps.iter().filter(|a|a.special_access.iter().any(|v|v==source)){
            let r=if a.scope=="third_party"{severity}else{severity*0.5};
            risk=risk.max(r);evidence.push(format!("{} · {} · acceso configurado",a.package,a.scope));
        }
        // Unattributed configured components remain evidence, without assuming
        // origin or suppressing the observed exposure.
        if !c.evidence.is_empty()&&evidence.is_empty(){risk=severity*0.5;evidence.extend(c.evidence.iter().cloned());}}
        result.push(risk_check(id,"permissions",title,if observed.is_some(){1.0}else{0.0},risk,evidence,"Acceso configurado en Android; no prueba de abuso. La procedencia se indica cuando puede atribuirse."));
    }
    let mut risk:f64=0.0;let mut evidence=vec![];let mut categorized=0;let mut total=0;
    for a in apps{
        for t in &a.trackers{
            total+=1;
            let Some(category)=tracker_id(t).and_then(|id|tracking.get(id))else{continue;};
            categorized+=1;
            let severity=tracker_severity(category)*a.control.multiplier();
            risk=risk.max(severity);
            evidence.push(format!("{} · {} · {t} · {category} · control ×{} · exposición {:.0}/100",a.package,a.scope,a.control.multiplier(),severity*100.0));
        }
    }
    let tracker_coverage=if apps.is_empty()||tracking.is_empty(){0.0}else{inventory*apps.iter().map(|a|a.trackers_coverage).sum::<f64>()/apps.len() as f64*if total==0{1.0}else{fraction(categorized,total)}};
    result.push(risk_check("tracking_exposure","tracking","Rastreadores y telemetría",tracker_coverage,risk,evidence,"Firmas Exodus por paquete, sin sumar SDK repetidos ni categorías solapadas. Publicidad, identificación y perfilado tienen mayor relevancia que diagnóstico de fallos. No demuestra comunicación efectiva."));
    let flags_cover=data.map_or(0.0,|d|inventory*fraction(apps.iter().filter(|a|a.permissions_observed&&d.runtime_grants.get(&a.package).map_or(true,|grants|d.runtime_flags_known.get(&a.package).is_some_and(|f|grants.is_subset(f)))).count(),apps.len()));
    let mut fixed_risk:f64=0.0;let mut fixed=vec![];
    for a in apps.iter().filter(|a|!a.fixed_runtime.is_empty()){
        fixed_risk=fixed_risk.max(if a.scope=="third_party"{0.55}else{0.30});fixed.push(format!("{} · {}: {}",a.package,a.scope,a.fixed_runtime.join(", ")));
    }
    result.push(risk_check("permission_control","user_control","Restricciones declaradas a la revocación",flags_cover,fixed_risk,fixed,"Flags SYSTEM_FIXED y POLICY_FIXED de permisos sensibles concedidos; no se prueba su revocación efectiva."));
    let classified=apps.iter().filter(|a|a.control!=AppControl::Unknown).count();
    let control_evidence=apps.iter().filter(|a|a.control!=AppControl::Unknown||!a.trackers.is_empty()).map(|a|
        format!("{} · {:?} · ×{} · {}",a.package,a.control,a.control.multiplier(),a.control_reason)).collect();
    result.push(check("uninstall_control","user_control","Control sobre las aplicaciones",if classified>0{Status::Info}else{Status::Unknown},
        format!("{classified}/{} paquetes clasificados. Desinstalable estimada ×0,50; inhabilitable estimada ×0,75; integrado/protegido o desconocido ×1. Se aplica a permisos, Quark de privacidad y Exodus, sin añadir puntos independientes. No se pulsa ni se comprueba el botón de Ajustes.",apps.len()),control_evidence));
    result
}
#[derive(Default)]
struct CveCandidate {base:bool,penalty:u8,variant_penalty:u8,details:BTreeSet<String>}
fn cve_penalty(severity:&str,kev:bool)->u8{
    // Provisional policy, not a probability or confirmed exploitability.
    if kev{return 20;}
    match severity.to_ascii_lowercase().as_str(){
        "critical"=>16,"high"=>12,"moderate"|"medium"=>8,"low"=>4,_=>12
    }
}
fn cve_grace_days(days:i64)->f64{
    match days{..=30=>0.25,31..=60=>0.50,61..=90=>0.75,_=>1.0}
}
fn cve_candidates(entries:&[serde_json::Value],version:&str,patch:NaiveDate,today:NaiveDate,nvd:Option<&serde_json::Map<String,serde_json::Value>>)->(usize,usize,BTreeMap<String,CveCandidate>){
    let major=version.split('.').next().unwrap_or(version);
    let mut exact=0usize;let mut variants=0usize;let mut findings:BTreeMap<String,CveCandidate>=BTreeMap::new();
    for row in entries{
        let Some(branch)=row.get("branch").and_then(|v|v.as_str())else{continue;};
        let same=branch==version||version.strip_suffix(".0")==Some(branch);
        let variant=!same&&(branch==major||branch.starts_with(&format!("{major}-"))||branch.starts_with(&format!("{major}.")));
        if !same&&!variant{continue;}
        let Some(fixed)=row.get("fixed").and_then(|v|v.as_str()).and_then(|s|NaiveDate::parse_from_str(s,"%Y-%m-%d").ok())else{continue;};
        if same{exact+=1;}else{variants+=1;}
        if fixed<=patch||fixed>today{continue;}
        // OSV published marks publication of the advisory, not a proven OEM
        // OTA release. Never date a correction before its declared patch level.
        // Old snapshots retain the explicit patch-date proxy.
        let published=row.get("published").and_then(|v|v.as_str()).and_then(|v|NaiveDate::parse_from_str(v,"%Y-%m-%d").ok());
        if published.is_some_and(|d|d>today){continue;}
        let correction=published.map_or(fixed,|d|d.max(fixed));
        let age=today.signed_duration_since(correction).num_days();
        let id=row.get("id").and_then(|v|v.as_str()).unwrap_or("?");
        let sev=row.get("severity").and_then(|v|v.as_str()).unwrap_or("Unknown");
        let component=row.get("component").and_then(|v|v.as_str()).unwrap_or("");
        let advisory_kev=row.get("kev").and_then(|v|v.as_bool())==Some(true);
        let mut ids=row.get("cves").and_then(|v|v.as_array()).map(|v|v.iter().filter_map(|x|x.as_str()).filter(|s|s.starts_with("CVE-")).collect::<BTreeSet<_>>()).unwrap_or_default();
        if ids.is_empty(){ids.insert(id);}
        let single_cve=ids.len()==1;
        for cve in ids{
            let kev=row.get("kev_cves").and_then(|v|v.as_array()).map_or(advisory_kev&&single_cve,|v|v.iter().any(|id|id.as_str()==Some(cve)));
            let candidate=findings.entry(cve.to_owned()).or_default();
            candidate.base|=same;
            // KEV is only exempt from grace for a matching base branch with
            // a known component. Variant-only candidates still get grace.
            let immediate=kev&&same&&component.starts_with("platform/");
            let factor=if immediate{1.0}else{cve_grace_days(age)};
            let adjusted=(f64::from(cve_penalty(sev,kev))*factor).round() as u8;
            if same{candidate.penalty=candidate.penalty.max(adjusted);}else{candidate.variant_penalty=candidate.variant_penalty.max(adjusted);}
            candidate.details.insert(format!("{id} · {sev} · {component} · rama {branch} · parche {fixed} · {} {correction} · {age} días · ×{factor} · {adjusted}/20{}{}",
                if published.is_some(){"fecha del aviso/parche"}else{"fecha de parche (aproximación)"},
                if kev{" · CISA KEV"}else{""},if same{""}else{" · variante sin confirmar"}));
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
    let (exact,variants,findings)=cve_candidates(entries,version,patch,now.date_naive(),nvd_entries);
    let base=findings.values().filter(|v|v.base).count();
    let variant_only=findings.len()-base;
    let penalty=findings.values().filter(|v|v.base).map(|v|v.penalty).max().unwrap_or(0);
    let variant_penalty=findings.values().filter(|v|!v.base).map(|v|v.variant_penalty).max().unwrap_or(0);
    // Stale or missing base data cannot produce a valid score, even if it
    // contains prior warnings. Variant-only candidates are not counted as base.
    let status=if stale||patch>now.date_naive()||exact==0{Status::Unknown}
        else if base>0{Status::Warning}
        else if variant_only>0{Status::Unknown}
        else{Status::Pass};
    let mut evidence:Vec<_>=findings.into_iter().map(|(id,c)|format!("{id} · {} | {}",if c.base{"rama base candidata"}else{"solo variantes sin confirmar"},c.details.into_iter().collect::<Vec<_>>().join(" | "))).collect();
    evidence.push(format!("Fuente: {}",data.get("sources").unwrap_or(&serde_json::Value::Null)));
    let detail=format!("{} CVE/avisos únicos: {base} candidatos en rama base y {variant_only} solo en variantes; {exact} registros de rama base, {variants} de variantes. Catálogo {}. Penalización por máxima gravedad candidata de rama base: {penalty}/20 tras margen de actualización (0–30 días ×0,25; 31–60 ×0,50; 61–90 ×0,75; más de 90 ×1; KEV de rama base y componente AOSP identificado sin margen). La fecha publicada del aviso OSV se utiliza cuando existe; si no, fecha de parche como aproximación. No acumulativa ni prueba de aplicabilidad. No verifica código, revisiones QPR, hardware ni correcciones adicionales del fabricante. NVD: {} (solo enriquecimiento).",base+variant_only,if stale{"desactualizado o fecha no válida"}else{"consultado recientemente"},if nvd_entries.is_none(){"no disponible"}else if nvd_age.is_some_and(|age|(0..=7).contains(&age)){"catálogo local disponible"}else{"catálogo local desactualizado o fecha no válida"});
    let mut result=check("cve","cve","Vulnerabilidades conocidas",status,detail,evidence);
    if penalty>0&&patch<=now.date_naive()&&exact>0{
        result.status=Status::Warning;result.penalty_points=Some(penalty);
        result.risk=Some(f64::from(penalty)/20.0*if stale{0.65}else{1.0});
        result.observed_fraction=Some(if stale{0.40}else{1.0});
    }else if variant_penalty>0&&patch<=now.date_naive(){
        result.status=Status::Warning;
        result.risk=Some(f64::from(variant_penalty)/20.0*if stale{0.25}else{0.40});
        result.observed_fraction=Some(if stale{0.20}else if exact>0{0.65}else{0.35});
        result.detail.push_str(" Las variantes no confirmadas solo aportan un indicio de exposición atenuado; no se atribuyen al firmware.");
    }
    result
}
pub fn run(path:&str,serial:&str,analyzers:&str,_capture_network:bool,progress:&(dyn Fn(String)+Sync),cancel:&std::sync::atomic::AtomicBool,_phone:&dyn Fn(Option<crate::phone_prompt::PhoneAction>),session:&mut Session,partial_mode:bool,cached_profile:Option<serde_json::Value>)->Result<Report,String>{
    // Missing local data must not stop independent observations.
    let gate=Gate::new(false,cancel);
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
    let technical_profile=if let Some(cached)=cached_profile{progress("Ficha técnica automatizada recuperada de la base local".into());cached}else{serde_json::to_value(crate::technical_profile::collect(path,serial,std::path::Path::new(analyzers),cancel,progress)).map_err(|e|e.to_string())?};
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
    let known=if system_packages.is_some()||third_party_packages.is_some(){Some(system_packages.iter().flatten().chain(third_party_packages.iter().flatten()).cloned().collect::<BTreeSet<_>>())}else{None};
    let mut root=root_check(path,serial,known.as_ref());
    if system_packages.is_none()||third_party_packages.is_none(){
        if root.status==Status::Pass{root.status=Status::Unknown;}
        root.observed_fraction=Some(if root.status==Status::Warning||root.evidence.iter().any(|e|e.starts_with("UID ADB:")){0.5}else{0.0});
    }
    checks.push(root);
    if user.is_none(){checks.push(unknown("unknown_sources","configuration","Instalación desde fuentes desconocidas","Usuario activo desconocido."));checks.push(unknown("screen_lock","configuration","Bloqueo de pantalla","Usuario activo desconocido."));}
    // Each index is independent: missing security evidence must not prevent
    // collecting privacy evidence. Only transport/cancellation can stop the run.
    let system=system_packages.as_deref().unwrap_or(&[]);
    let third=third_party_packages.as_deref().unwrap_or(&[]);
    let paths=crate::updates::paths(std::path::Path::new(analyzers));
    let rules=inspect_rules(&paths.rules);
    let mut engines=if gate.stopped(){vec![]}else{
        progress("Verificando disponibilidad de los motores locales".into());
        privacy::engine_metadata(analyzers)
    };
    if let Some(q)=engines.iter_mut().find(|e|e.engine=="Quark"){
        progress(format!("Quark: {}",rules.detail()));
        q.evidence.push(rules.detail());
        if q.status=="info"&&(rules.reviewed.is_empty()||rules.inventory_evidence().as_ref().is_none_or(|proof|!q.evidence.contains(proof))){
            q.status="unknown";q.detail="Quark omitido: no hay catálogo revisado verificable; se conservan las comprobaciones independientes.".into();
        }
    }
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
        match read_owners(path,serial,user){
            Ok((owners,source))=>checks.push(check("owners","permissions","Propietarios de administración",Status::Info,format!("{} · Fuente: {source}.",if owners.is_empty(){"Android no declara propietarios de dispositivo o perfil"}else{"Propietarios declarados; no enumera todos los administradores activos"}),owners)),
            Err(e)=>checks.push(unknown("owners","permissions","Propietarios de administración",e)),
        }
        if let Some(known)=known.as_ref(){
            let (permission_results,data)=permission_checks(path,serial,user,known);checks.extend(permission_results);permission_data=data;
        }else{checks.push(unknown("grants","permissions","Permisos sensibles concedidos","Inventario incompleto."));}
        }
    }
    // Dynamic tests are deliberately dormant and earn no points.
    session.clear_network();
    let mut network=privacy::empty_network("Captura de red desactivada. No contribuye al índice ni a la cobertura.");
    network.status="disabled";
    let analysis=if gate.stopped(){privacy::empty_analysis(system,third,engines,network,&gate)}else{
        privacy::scan(path,serial,user.as_deref().unwrap_or("0"),system,third,analyzers,network,engines,progress,cancel,&gate,session)
    };
    let empty_known=BTreeSet::new();
    let application_exposure=app_exposures(known.as_ref().unwrap_or(&empty_known),system,permission_data.as_ref(),&analysis,&checks);
    let tracking=tracking_classes(&paths.trackers);
    let static_results=static_checks(&checks,permission_data.as_ref(),&application_exposure,&rules,&tracking);
    let app_recommendations=app_recommendations(&application_exposure,&rules.reviewed,&tracking);
    checks.extend(static_results);
    checks.extend(disabled_dynamic_checks());
    // Export consistent risk/coverage values for each weighted check, including
    // raw property checks. Non-weighted evidence remains informational.
    for c in &mut checks{
        if SECURITY_CATEGORIES.iter().chain(PRIVACY_CATEGORIES.iter()).any(|(_,_,items)|items.iter().any(|(id,_)|*id==c.id)){
            let risk=check_risk(c);let covered=check_coverage(c);c.risk=if covered>0.0||risk>0.0{Some(risk)}else{None};c.observed_fraction=Some(covered);
        }
    }
    let blocker=gate.reason();
    let mut security=security_score(&checks);
    let mut privacy=privacy_score(&checks);
    finish_control(&mut privacy,&application_exposure,&rules.reviewed);
    if blocker.is_some()||analysis.cancelled{
        // A cancelled run is explicitly provisional. Never turn its partial
        // observations into a clean result; security and privacy remain separate.
        for assessment in [&mut security,&mut privacy]{
            assessment.confidence="low";
            if assessment.priority_findings.is_empty(){assessment.score=None;assessment.risk_level="insufficient";}
            assessment.detail=format!("Auditoría interrumpida. Solo se conserva una puntuación si hay indicios prioritarios observados. {}",assessment.detail);
        }
    }
    Ok(Report{methodology:"observed-risk-static-v2",blocker,partial_mode,android_user:user.clone(),observations,technical_profile,system_packages,third_party_packages,inventory_errors,checks,security,privacy,analysis,application_exposure,app_recommendations})
}

// Re-evaluate only derived fields; never recollect evidence or change the
// audit time, Android configuration, engine output, or independent checks.
#[derive(Deserialize)]
struct StoredCheck{
    title:String,status:Status,detail:String,evidence:Vec<String>,
    penalty_points:Option<u8>,risk:Option<f64>,observed_fraction:Option<f64>,
}
fn stored_check(values:&[serde_json::Value],domain:&'static str,id:&'static str)->Result<Check,String>{
    let mut found=values.iter().filter(|v|v["id"]==id&&v["domain"]==domain);
    let value=found.next().ok_or_else(||format!("Comprobación histórica ausente: {id}"))?;
    if found.next().is_some(){return Err(format!("Comprobación histórica duplicada: {id}"));}
    let c:StoredCheck=serde_json::from_value(value.clone()).map_err(|e|e.to_string())?;
    Ok(Check{domain,id,module:"historical",title:c.title,status:c.status,detail:c.detail,evidence:c.evidence,penalty_points:c.penalty_points,risk:c.risk,observed_fraction:c.observed_fraction})
}
fn historical_tracking(values:&[serde_json::Value])->Result<BTreeMap<String,String>,String>{
    // Use the original categorized Exodus evidence, not today's tracker list.
    let mut tracking=BTreeMap::new();
    for row in stored_check(values,"privacy","tracking_exposure")?.evidence{
        let (_,rest)=row.split_once(" · Rastreador ").ok_or("Evidencia histórica Exodus no reconocida")?;
        let (id,rest)=rest.split_once(" · ").ok_or("Identificador de rastreador ausente")?;
        let (name_category,_)=rest.rsplit_once(" · control ×").ok_or("Categoría histórica Exodus ausente")?;
        let (_,category)=name_category.rsplit_once(" · ").ok_or("Categoría histórica Exodus no reconocida")?;
        if let Some(old)=tracking.insert(id.to_owned(),category.to_owned()){
            if old!=category{return Err("Categorías históricas Exodus contradictorias".into());}
        }
    }
    Ok(tracking)
}
fn finish_control(privacy:&mut DomainAssessment,apps:&[AppExposure],catalog:&BTreeMap<String,ReviewedRule>){
    privacy.control_coverage=control_coverage(apps,catalog);
    if let Some(coverage)=privacy.control_coverage{
        if coverage<60{privacy.confidence="low";}
        else if coverage<90&&privacy.confidence=="high"{privacy.confidence="medium";}
        privacy.detail.push_str(&format!(" Control estimado de aplicaciones relevantes: {coverage} %. Control desconocido: sin descuento, confianza reducida."));
    }
}
/// Recognise only the legacy Quark compatibility assessment that lost coverage.
pub fn needs_quark_repair(report:&serde_json::Value)->bool{
    if report["methodology"]!="observed-risk-static-v2"||!report["blocker"].is_null()||report["analysis"]["cancelled"].as_bool()!=Some(false)||report["quark_recalculation"].is_object(){return false;}
    report["checks"].as_array().is_some_and(|checks|checks.iter().any(|c|{
        if !matches!(c["id"].as_str(),Some("quark_security"|"quark_privacy")){return false;}
        let Some((counts,suffix))=c["detail"].as_str().and_then(|s|s.split_once(" reglas revisadas coinciden con la definición local; ")) else{return false;};
        let Some((matched,expected))=counts.split_once(" de ") else{return false;};
        let (Ok(matched),Ok(expected),Some(installed))=(matched.parse::<usize>(),expected.parse::<usize>(),suffix.split_whitespace().next().and_then(|s|s.parse::<usize>().ok())) else{return false;};
        matched<expected||matched<installed
    }))
}
pub fn recalculate_quark(report:&mut serde_json::Value,root:&std::path::Path)->Result<bool,String>{
    if report["methodology"]!="observed-risk-static-v2"||!report["blocker"].is_null()||report["analysis"]["cancelled"].as_bool()!=Some(false){
        return Err("Informe incompatible o interrumpido; no se modifica.".into());
    }
    let engine=report["analysis"]["engines"].as_array().and_then(|a|a.iter().find(|e|e["engine"]=="Quark"&&e["status"]=="info")).ok_or("El informe no acredita una ejecución de Quark")?;
    let evidence=engine["evidence"].as_array().ok_or("Inventario de reglas histórico no disponible")?;
    let proof=evidence.iter().filter_map(|v|v.as_str()).find(|s|s.starts_with("Reglas JSON: ")&&s.contains("SHA-256 del inventario: ")).ok_or("Huella del inventario histórico ausente")?;
    let rules=known_historical_catalog(proof).or_else(||crate::updates::quark_catalog_candidates(root).into_iter().map(|p|inspect_rules(&p))
        .find(|c|c.inventory_evidence().as_deref()==Some(proof))).ok_or("No se conserva un catálogo de Quark con la huella exacta del informe. Los resultados se mantienen sin cambios.")?;
    recalculate_with_catalog(report,&rules)
}
fn recalculate_with_catalog(report:&mut serde_json::Value,rules:&RuleCatalog)->Result<bool,String>{
    if rules.reviewed.is_empty(){return Err("Ninguna regla histórica es compatible con el catálogo revisado".into());}
    let apps:Vec<AppExposure>=serde_json::from_value(report["application_exposure"].clone()).map_err(|e|format!("Exposición histórica incompatible: {e}"))?;
    if apps.is_empty()||apps.iter().any(|a|!a.code_coverage.is_finite()||!(0.0..=1.0).contains(&a.code_coverage)){
        return Err("Exposición histórica vacía o inválida".into());
    }
    let original=report["checks"].as_array().ok_or("Comprobaciones históricas ausentes")?;
    let inventory=fraction(["system_packages","third_party_packages"].iter().filter(|id|original.iter().any(|v|v["id"]==**id&&v["status"]=="info")).count(),2);
    let tracking=historical_tracking(original)?;
    let mut checks=Vec::new();
    for (domain,defs) in [("security",SECURITY_CATEGORIES),("privacy",PRIVACY_CATEGORIES)]{
        for (_,_,items) in defs{
            for &(id,_) in *items{if !matches!(id,"quark_security"|"quark_privacy"){checks.push(stored_check(original,domain,id)?);}}
        }
    }
    for id in ["boot","lock"]{checks.push(stored_check(original,"security",id)?);}
    let sec=quark_check(&apps,inventory,rules,true);let privc=quark_check(&apps,inventory,rules,false);
    for c in [&sec,&privc]{
        let prior=stored_check(original,c.domain,c.id)?;
        if check_coverage(c)+1e-12<check_coverage(&prior){return Err("El catálogo disponible reduciría la cobertura histórica; no se modifica.".into());}
    }
    let sec_value=serde_json::to_value(&sec).map_err(|e|e.to_string())?;
    let priv_value=serde_json::to_value(&privc).map_err(|e|e.to_string())?;
    checks.push(sec);checks.push(privc);
    let security=serde_json::to_value(security_score(&checks)).map_err(|e|e.to_string())?;
    let mut privacy=privacy_score(&checks);finish_control(&mut privacy,&apps,&rules.reviewed);
    let privacy=serde_json::to_value(privacy).map_err(|e|e.to_string())?;
    let recommendations=serde_json::to_value(app_recommendations(&apps,&rules.reviewed,&tracking)).map_err(|e|e.to_string())?;
    let mut rewritten=original.clone();
    for v in &mut rewritten{
        if v["id"]=="quark_security"&&v["domain"]=="security"{*v=sec_value.clone();}
        if v["id"]=="quark_privacy"&&v["domain"]=="privacy"{*v=priv_value.clone();}
    }
    if report["security"]==security&&report["privacy"]==privacy&&report["app_recommendations"]==recommendations&&*original==rewritten{return Ok(false);}
    let previous=if report["quark_recalculation"].is_object(){report["quark_recalculation"]["original"].clone()}else{
        serde_json::json!({"security":report["security"],"privacy":report["privacy"],"app_recommendations":report["app_recommendations"],
            "checks":original.iter().filter(|v|matches!(v["id"].as_str(),Some("quark_security"|"quark_privacy"))).collect::<Vec<_>>()})
    };
    report["quark_recalculation"]=serde_json::json!({"method":"quark-score-independent-v1","recalculated_at":Utc::now().to_rfc3339(),
        "reviewed":rules.reviewed.len(),"installed":rules.installed,"inventory_sha256":rules.inventory,
        "original":previous,"detail":"Recálculo de la evaluación, no una nueva auditoría. Evidencias y fecha originales conservadas."});
    report["security"]=security;report["privacy"]=privacy;report["app_recommendations"]=recommendations;report["checks"]=serde_json::Value::Array(rewritten);
    Ok(true)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn cleanup_process_checks_are_user_specific_and_fail_closed(){
        assert_eq!(package_uid("package:com.test uid:10123\npackage:com.test.other uid:10124","com.test",0).unwrap(),10123);
        assert!(package_uid("package:com.test uid:10123","com.test",10).is_err());
        assert!(package_uid("package:com.test uid:10123\npackage:com.test uid:10124","com.test",0).is_err());
        assert!(package_uid("Permission denied","com.test",0).is_err());
        assert_eq!(visible_app_processes("UID NAME\n0 init\n10124 com.test.other\n1010123 com.test","com.test",10123).unwrap(),0);
        assert_eq!(visible_app_processes("UID NAME\n0 init\n10123 custom.process\n99001 com.test:isolated","com.test",10123).unwrap(),2);
        for raw in ["","UID NAME","USER NAME\nroot init","UID NAME\nPermission denied"]{assert!(visible_app_processes(raw,"com.test",10123).is_err());}
    }
    #[test]fn live_enabled_inventory_rejects_empty_or_invalid_responses(){
        assert_eq!(parse_enabled_apps("package:com.example.one\npackage:com.example.one\npackage:android\n").unwrap(),vec!["android","com.example.one"]);
        for raw in ["","\n","Permission denied","package:android\nError: failure"]{
            assert!(parse_enabled_apps(raw).is_err());
        }
    }
    #[test]fn quark_statistical_score_change_does_not_invalidate_review(){
        let mut rule:serde_json::Value=serde_json::from_str(r#"{"crime":"Open the camera and take picture","permission":[],"api":[{"class":"Landroid/hardware/Camera;","method":"open","descriptor":"(I)Landroid/hardware/Camera;"},{"class":"Landroid/hardware/Camera;","method":"takePicture","descriptor":"(Landroid/hardware/Camera$ShutterCallback; Landroid/hardware/Camera$PictureCallback; Landroid/hardware/Camera$PictureCallback;)V"}],"score":0.95,"label":["camera"]}"#).unwrap();
        let definitions=reviewed_definitions();
        assert_eq!(definitions.len(),285);
        let (_,hash,score)=definitions["00002.json"];
        assert_eq!(reviewed_digest(rule.clone(),score).as_deref(),Some(hash));
        rule["score"]=serde_json::json!(-123.45);
        assert_eq!(reviewed_digest(rule.clone(),score).as_deref(),Some(hash));
        rule["api"][0]["method"]=serde_json::json!("differentMethod");
        assert_ne!(reviewed_digest(rule.clone(),score).as_deref(),Some(hash));
        rule["score"]=serde_json::json!("not numeric");
        assert!(reviewed_digest(rule,score).is_none());
    }
    #[test]fn historical_recalculation_uses_original_evidence(){
        let catalog=known_historical_catalog("Reglas JSON: 285; SHA-256 del inventario: 6a3cc6ec086a3d5acffb8e4d09886f1171355cb3f45fb106a162b55a6fbcb7ed").unwrap();
        assert_eq!(catalog.reviewed.len(),285);
        assert!(known_historical_catalog("Reglas JSON: 285; SHA-256 del inventario: unknown").is_none());
        let mut checks=vec![];
        for (domain,defs) in [("security",SECURITY_CATEGORIES),("privacy",PRIVACY_CATEGORIES)]{
            for (_,_,items) in defs{
                for &(id,_) in *items{
                    let mut c=check(id,"permissions",id,Status::Pass,"fixture",vec![]);c.domain=domain;
                    if id.starts_with("quark_"){c.status=Status::Unknown;c.risk=Some(0.0);c.observed_fraction=Some(1.0/285.0);c.detail="1 de 282 reglas revisadas coinciden con la definición local; 285 instaladas.".into();}
                    checks.push(c);
                }
            }
        }
        for id in ["boot","lock"]{checks.push(check(id,"integrity",id,Status::Pass,"fixture",vec![]));}
        for id in ["system_packages","third_party_packages"]{checks.push(check(id,"inventory",id,Status::Info,"fixture",vec![]));}
        let apps=vec![AppExposure{package:"com.test".into(),scope:"system".into(),permissions_observed:true,code_coverage:1.0,granted:vec!["CAMERA".into()],behavior:vec!["100% · 00002.json · camera".into()],..AppExposure::default()}];
        let mut report=serde_json::json!({"methodology":"observed-risk-static-v2","blocker":null,"analysis":{"cancelled":false,"engines":[{"engine":"Quark","status":"info","evidence":[catalog.inventory_evidence().unwrap()]}],"elapsed_seconds":42},
            "application_exposure":apps,"checks":checks,"security":{"score":0},"privacy":{"score":0},"app_recommendations":[]});
        assert!(needs_quark_repair(&report));
        let original=report["analysis"].clone();let tmp=tempfile::tempdir().unwrap();
        // Exercise the real startup database migration, including revision and
        // identity preservation, rather than only testing the scoring function.
        let db=crate::device_db::open(tmp.path()).unwrap();
        db.execute("INSERT INTO devices(id,manufacturer,model,last_seen) VALUES ('test','Test','Device','original')",[]).unwrap();
        db.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,payload) VALUES ('test','fw','security','original',?1)",[report.to_string()]).unwrap();
        let original_row:(i64,String,i64)=db.query_row("SELECT id,sync_id,sync_revision FROM records",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
        let migration=crate::device_db::repair_quark_history(tmp.path(),tmp.path()).unwrap();
        assert_eq!(migration.repaired,1);assert!(migration.errors.is_empty());
        let migrated:(i64,String,i64,String,String)=db.query_row("SELECT id,sync_id,sync_revision,recorded_at,payload FROM records",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
        assert_eq!((migrated.0,migrated.1,migrated.2),(original_row.0,original_row.1,original_row.2+1));
        assert_eq!(migrated.3,"original");
        let migrated_report:serde_json::Value=serde_json::from_str(&migrated.4).unwrap();
        assert_eq!(migrated_report["analysis"],original);
        assert!(!needs_quark_repair(&migrated_report));
        let again=crate::device_db::repair_quark_history(tmp.path(),tmp.path()).unwrap();
        assert_eq!(again.repaired,0);assert!(again.errors.is_empty());
        let revision:i64=db.query_row("SELECT sync_revision FROM records",[],|r|r.get(0)).unwrap();
        assert_eq!(revision,original_row.2+1);

        assert!(recalculate_quark(&mut report,tmp.path()).unwrap());
        assert_eq!(report["analysis"],original);
        assert_eq!(report["privacy"]["coverage"],100);
        assert!(report["privacy"]["score"].as_u64().unwrap()>0);
        assert_eq!(report["quark_recalculation"]["original"]["privacy"]["score"],0);
        assert!(!needs_quark_repair(&report));
        let saved=report.clone();assert!(!recalculate_quark(&mut report,tmp.path()).unwrap());assert_eq!(report,saved);
    }
    #[test]fn owners_parser_accepts_aosp_and_rejects_missing_or_malformed_output(){
        for value in ["no owners","0 owners:","0 owners"]{assert_eq!(parse_dpm_owners(value),Some(vec![]));}
        assert_eq!(parse_dpm_owners("1 owner:\nUser  0: admin=com.test/.Admin,DeviceOwner"),Some(vec!["com.test".into()]));
        for value in ["","Permission denied","no owners\nError","1 owner:\nno owners","2 owners:\nUser 0: admin=com.test/.Admin,DeviceOwner"]{assert!(parse_dpm_owners(value).is_none());}
        let empty="Current Device Policy Manager state:\n Enabled Device Admins (User 0, provisioningState: 0):\n mPasswordOwner=-1";
        assert_eq!(parse_dump_owners(empty,"0"),Some(vec![]));
        let owned="Current Device Policy Manager state:\n Device Owner:\n  admin=ComponentInfo{com.test/.Admin}\n  package=com.test\n\n Enabled Device Admins (User 0, provisioningState: 3):\n mPasswordOwner=-1";
        assert_eq!(parse_dump_owners(owned,"0"),Some(vec!["com.test".into()]));
        assert!(parse_dump_owners(empty,"10").is_none());
        assert!(parse_dump_owners("Current Device Policy Manager state:","0").is_none());
    }
    #[test]fn system_uninstall_depends_on_android_api(){
        assert_eq!(system_uninstall_for_sdk("36"),Some(true));
        assert_eq!(system_uninstall_for_sdk("37"),Some(false));
        assert_eq!(system_uninstall_for_sdk("38"),Some(false));
        for unknown in ["","0","not available"]{assert_eq!(system_uninstall_for_sdk(unknown),None);}
    }
    #[test]fn removal_package_validation(){
        assert!(valid_removal_package("com.test.app"));
        for invalid in ["android","com.test;reboot","com..test","--user","com.test app","com.test\n"]{assert!(!valid_removal_package(invalid));}
    }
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
        let (_,_,findings)=cve_candidates(data.as_array().unwrap(),"17",patch,NaiveDate::from_ymd_opt(2026,12,16).unwrap(),None);
        assert_eq!(findings.len(),2);
        assert!(findings["CVE-2026-1234"].base);
        assert_eq!(findings["CVE-2026-1234"].penalty,3);
        assert!(!findings["CVE-2026-1235"].base);
        assert_eq!(findings["CVE-2026-1235"].penalty,0);
    }
    #[test]fn cve_grace_period_and_no_severity_floor(){
        for (days,factor) in [(0,0.25),(30,0.25),(31,0.50),(60,0.50),(61,0.75),(90,0.75),(91,1.0)]{
            assert_eq!(cve_grace_days(days),factor);
        }
        let patch=NaiveDate::from_ymd_opt(2026,11,5).unwrap();
        let today=NaiveDate::from_ymd_opt(2026,12,16).unwrap();
        let rows=serde_json::json!([
            {"id":"ASB-1","cves":["CVE-1"],"branch":"17","fixed":"2026-12-01","published":"2026-12-07","severity":"Critical","component":"platform/frameworks/base"},
            {"id":"ASB-2","cves":["CVE-2"],"branch":"17","fixed":"2026-12-01","severity":"Critical","component":"platform/frameworks/base","kev":true},
            {"id":"ASB-3","cves":["CVE-3"],"branch":"17-qpr2","fixed":"2026-12-01","severity":"Critical","component":"platform/frameworks/base","kev":true}
        ]);
        let (_,_,findings)=cve_candidates(rows.as_array().unwrap(),"17",patch,today,None);
        assert_eq!(findings["CVE-1"].penalty,4);
        assert!(findings["CVE-1"].details.iter().any(|d|d.contains("9 días")));
        assert_eq!(findings["CVE-2"].penalty,20);
        assert_eq!(findings["CVE-3"].variant_penalty,5);
        let mut checks:Vec<_>=SECURITY_CATEGORIES.iter().flat_map(|(_,_,items)|items.iter())
            .map(|(id,_)|{let mut c=check(id,"integrity",id,Status::Pass,"fixture",vec![]);if *id=="cve"{c.status=Status::Warning;c.risk=Some(0.8);}c}).collect();
        let score=security_score(&checks);
        assert_eq!(score.score,Some(16)); // 20 weighted points × .8, never 55
        assert!(!score.priority_findings.is_empty());
        checks.iter_mut().find(|c|c.id=="cve").unwrap().risk=Some(0.2);
        assert_eq!(security_score(&checks).score,Some(4));
    }
    #[test]fn user_control_parser_and_optional_apps(){
        let known=BTreeSet::from(["com.test.app".to_owned()]);
        let raw="Packages:\n  Package [com.test.app] (123):\n    flags=[ HAS_CODE ]\n    privateFlags=[ ]\n    appId=10234\n    User 0: installed=true hidden=false enabled=0\n    User 10: installed=true blockUninstall=true enabled=0";
        let mut d=parse_permissions(raw,"0",&known);
        d.control_context=ControlContext{launchers:Some(known.clone()),homes:Some(BTreeSet::new()),admins:Some(BTreeSet::new()),user_restricted:Some(false)};
        let mut app=AppExposure{package:"com.test.app".into(),scope:"third_party".into(),privileged:Some(false),app_id:Some(10234),launcher_visible:Some(true),granted:vec!["RECORD_AUDIO".into()],..AppExposure::default()};
        app.control=classify_control(&app,&d).0;
        assert_eq!(app.control,AppControl::Uninstallable);
        assert_eq!(permission_risk(&app,MIC_CAMERA),0.075);
        app.scope="system".into();
        app.control=classify_control(&app,&d).0;
        assert_eq!(app.control,AppControl::Disableable);
        assert!((permission_risk(&app,MIC_CAMERA)-0.1125).abs()<0.000001);
        d.control_context.homes=Some(known.clone());
        assert_eq!(classify_control(&app,&d).0,AppControl::Integrated);
        d.control_context.homes=None;
        assert_eq!(classify_control(&app,&d).0,AppControl::Unknown);
        assert_eq!(user_control_restriction("UserInfo{0:Owner:13}\n Effective restrictions:\n   none\nUserInfo{10:Other:0}\n Effective restrictions:\n   no_uninstall_apps","0"),Some(false));
        assert_eq!(user_control_restriction("UserInfo{0:Owner:13}\n Effective restrictions:\n   no_control_apps","0"),Some(true));
        assert_eq!(user_control_restriction("UserInfo{0:Owner:13}\n Effective restrictions:\n   null","0"),None);
        assert_eq!(activity_packages("com.test.app/.Main"),Some(known));
        assert!(activity_packages("Error: unknown command").is_none());
        assert_eq!(admin_packages("Current Device Policy Manager state:\n Enabled Device Admins (User 0, provisioningState: 0):\n Enabled Device Admins (User 10):\n com.test.app/.Admin:","0"),Some(BTreeSet::new()));
    }
    #[test]fn recommendations_are_actionable_and_not_permission_only(){
        let mut app=AppExposure{package:"com.test".into(),control:AppControl::Uninstallable,launcher_visible:Some(true),trackers:vec!["Rastreador 1 · Ads".into()],..AppExposure::default()};
        let tracking=BTreeMap::from([("1".to_owned(),"advertising".to_owned())]);
        let catalog=BTreeMap::new();
        assert_eq!(app_recommendations(std::slice::from_ref(&app),&catalog,&tracking)[0].action,"uninstall");
        app.control=AppControl::Disableable;
        assert_eq!(app_recommendations(std::slice::from_ref(&app),&catalog,&tracking)[0].action,"disable");
        app.special_access.push("default_input_method".into());
        assert_eq!(app_recommendations(std::slice::from_ref(&app),&catalog,&tracking)[0].action,"review");
        app.enabled_state=Some(3);
        assert!(app_recommendations(std::slice::from_ref(&app),&catalog,&tracking).is_empty());
        app.enabled_state=Some(0);app.trackers.clear();app.granted.push("RECORD_AUDIO".into());
        assert!(app_recommendations(&[app],&catalog,&tracking).is_empty());
    }
    #[test]fn score_missing_never_passes(){
        let a=security_score(&[]);assert_eq!(a.score,None);assert_eq!(a.coverage,Some(0));assert_eq!(a.verdict,"inconclusive");
        let p=privacy_score(&disabled_dynamic_checks());assert_eq!(p.score,None);assert_eq!(p.coverage,Some(0));
    }
    #[test]fn active_weights_and_coverage_are_separate(){
        for (domain,defs) in [("security",SECURITY_CATEGORIES),("privacy",PRIVACY_CATEGORIES)]{
            assert_eq!(defs.iter().map(|(_,w,_)|u16::from(*w)).sum::<u16>(),100);
            let mut checks:Vec<_>=defs.iter().flat_map(|(_,w,items)|{assert_eq!(items.iter().map(|(_,p)|u16::from(*p)).sum::<u16>(),u16::from(*w));items.iter()}).map(|(id,_)|{let mut c=check(id,"permissions",id,Status::Pass,"fixture",vec![]);c.domain=domain;c}).collect();
            checks.extend(disabled_dynamic_checks());
            let score=domain_score(&checks,domain,defs);assert_eq!(score.score,Some(0));assert_eq!(score.coverage,Some(100));
            checks[0].status=Status::Unknown;
            let score=domain_score(&checks,domain,defs);assert_eq!(score.score,Some(0));assert!(score.coverage.unwrap()<100);
        }
    }
    #[test]fn partial_positive_evidence_is_retained(){
        let c=risk_check("quark_privacy","code","Quark",0.1,0.8,vec!["candidate".into()],"fixture");
        assert_eq!(c.status,Status::Warning);
        let p=privacy_score(&[c]);assert_eq!(p.coverage,Some(3));assert_eq!(p.score,Some(80));assert_eq!(p.confidence,"low");
    }
    #[test]fn routine_permission_is_lower_than_privileged_access(){
        let mut app=AppExposure{package:"com.test".into(),granted:vec!["RECORD_AUDIO".into()],..AppExposure::default()};
        assert_eq!(permission_risk(&app,MIC_CAMERA),0.15);
        app.privileged=Some(true);assert_eq!(permission_risk(&app,MIC_CAMERA),0.40);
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
