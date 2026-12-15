use crate::{adb,privacy,audit_gate::{Blocker,Gate},audit_session::Session};
use chrono::{NaiveDate, Utc};
use serde::Serialize;
use std::collections::{BTreeMap,BTreeSet};

#[derive(Serialize)]
pub struct Observation { id: &'static str, label: &'static str, value: Option<String>, error: Option<String> }
#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all="snake_case")]
enum Status { Pass, Warning, Info, Unknown }
#[derive(Serialize)]
struct Check { domain: &'static str, id: &'static str, module: &'static str, title: &'static str, status: Status, detail: String, evidence: Vec<String>, #[serde(skip_serializing_if="Option::is_none")] penalty_points:Option<u8> }
#[derive(Serialize)]
struct DomainAssessment { score: Option<u8>, verdict: &'static str, coverage: Option<u8>, categories: Vec<CategoryScore>, detail:String }
#[derive(Serialize)]
struct CategoryScore { id: &'static str, weight:u8, earned:f64, covered:f64 }
impl DomainAssessment {
    fn inconclusive() -> Self { Self { score: None, verdict: "inconclusive", coverage:None,categories:vec![],detail:"Metodología pendiente de validación.".into() } }
}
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
    Check{domain: if matches!(module,"integrity"|"patch"|"external_malware"|"cve"|"root"|"configuration") {"security"} else {"privacy"},id,module,title,status,detail:detail.into(),evidence,penalty_points:None}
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
fn malware_check(analysis:&privacy::ScanReport,third:Option<&[String]>)->Check{
    let Some(third)=third else{return unknown("third_party_local","external_malware","Análisis local de aplicaciones de terceros","Inventario de terceros no disponible.");};
    let mut findings=Vec::new();let mut complete=0usize;
    for name in third{
        let Some(p)=analysis.packages.iter().find(|p|&p.package==name&&p.scope=="third_party")else{continue;};
        let mut ok=p.error.is_none()&&!p.apks.is_empty();
        for a in &p.apks{
            if a.error.is_some()||a.sha256.is_none(){ok=false;}
            for engine in ["ClamAV","Quark"]{
                match a.engines.iter().find(|e|e.engine==engine){
                    Some(e) if crate::scan_policy::mandatory_result(engine,e.status)=>{
                        if engine=="ClamAV"&&e.status=="finding"{findings.push(format!("{name} · {engine} · {} · {}",e.detail,e.evidence.join(" | ")));}
                    },
                    _=>ok=false,
                }
            }
        }
        if ok{complete+=1;}
    }
    let status=if complete!=third.len(){Status::Unknown}else if !findings.is_empty(){Status::Warning}else{Status::Pass};
    check("third_party_local","external_malware","Análisis local de aplicaciones de terceros",status,format!("{complete}/{} paquetes con todos los APK y resultados de ambos motores. Solo las coincidencias de firmas de ClamAV penalizan esta categoría; Quark aporta evidencia de comportamiento, no diagnóstico de malware. Ambos análisis deben estar completos. Una coincidencia no compensa la falta de cobertura de otros APK. La clasificación Android no prueba que la app se instalara después de la compra.",third.len()),findings)
}
const SECURITY_CATEGORIES:&[(&str,u8,&[(&str,u8)])]=&[
        ("malware",30,&[("third_party_local",30)]),
        ("cve",20,&[("cve",20)]),
        ("integrity",20,&[("boot",5),("lock",4),("verity",2),("selinux",4),("debug",2),("secure",1),("build_type",1),("tags",1)]),
        ("patch",15,&[("patch_age",15)]),
        ("root",10,&[("root_indicators",10)]),
        ("configuration",5,&[("encryption",2),("unknown_sources",1),("screen_lock",2)]),
    ];
const SECURITY_CRITICAL:&[&str]=&["third_party_local","cve","boot","lock","selinux","root_indicators"];
fn observed(c:&Check)->bool{matches!(c.status,Status::Pass|Status::Warning)}
fn security_preflight(checks:&[Check])->Option<(String,String)>{
    // Malware is still pending. Assume the best possible result for that one
    // test, but never turn another unknown into a pass.
    let available=|id:&str|id=="third_party_local"||checks.iter().any(|c|c.domain=="security"&&c.id==id&&observed(c));
    let missing=SECURITY_CRITICAL.iter().filter(|id|!available(id)).map(|id|{
        checks.iter().find(|c|c.id==*id).map(|c|format!("{}: {}",c.title,c.detail)).unwrap_or_else(||format!("{id}: sin resultado"))
    }).collect::<Vec<_>>();
    if !missing.is_empty(){return Some(("Comprobaciones críticas no concluyentes".into(),missing.join("\n")));}
    let possible:u16=SECURITY_CATEGORIES.iter().flat_map(|(_,_,items)|items.iter()).filter(|(id,_)|available(id)).map(|(_,weight)|u16::from(*weight)).sum();
    if possible<80{Some(("Cobertura insuficiente".into(),format!("Incluso completando el análisis de malware, la cobertura máxima es del {possible} %. Se exige el 80 %.")))}else{None}
}
fn security_score(checks:&[Check])->DomainAssessment{
    // Provisional policy: 100 points, unknown tests earn zero and lower coverage.
    // Warning means evidence of a risk, not proof of compromise.
    let lookup=|id:&str| checks.iter().find(|c|c.domain=="security"&&c.id==id).map(|c|c.status).unwrap_or(Status::Unknown);
    let mut categories=Vec::new();
    for &(id,weight,items) in SECURITY_CATEGORIES{
        let mut earned=0.0;let mut covered=0.0;
        for &(test,points) in items{
            match lookup(test){Status::Pass=>{earned+=f64::from(points);covered+=f64::from(points);},Status::Warning=>{covered+=f64::from(points);if let Some(penalty)=checks.iter().find(|c|c.domain=="security"&&c.id==test).and_then(|c|c.penalty_points){earned+=f64::from(points.saturating_sub(penalty));}},_=>{}}
        }
        categories.push(CategoryScore{id,weight,earned,covered});
    }
    let covered=categories.iter().map(|c|c.covered).sum::<f64>() as u8;
    let earned=categories.iter().map(|c|c.earned).sum::<f64>() as u8;
    let missing=SECURITY_CRITICAL.iter().any(|id|!matches!(lookup(id),Status::Pass|Status::Warning));
    let warnings=checks.iter().any(|c|c.domain=="security"&&c.status==Status::Warning);
    let score=if covered>=80&&!missing{Some(earned)}else{None};
    let verdict=if score==Some(100)&&covered==100&&!warnings{"passed"}else{"inconclusive"};
    DomainAssessment{score,verdict,coverage:Some(covered),categories,detail:if score.is_none(){
        "Índice no emitido: cobertura inferior al 80 % o comprobaciones críticas no concluyentes.".into()
    }else{"Índice provisional de evidencias observadas; no es una probabilidad de seguridad. Las pruebas desconocidas no suman puntos.".into()}}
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
pub fn run(path:&str,serial:&str,analyzers:&str,capture_network:bool,progress:&(dyn Fn(String)+Sync),cancel:&std::sync::atomic::AtomicBool,phone:&dyn Fn(Option<crate::phone_prompt::PhoneAction>),session:&mut Session,partial_mode:bool)->Result<Report,String>{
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
    if user.is_none()||third_party_packages.is_none(){
        gate.block("preflight","Inventario de seguridad incompleto",inventory_errors.join("\n"));
    }
    if let Some((title,detail))=security_preflight(&checks){gate.block("preflight",title,detail);}
    let system=system_packages.as_deref().unwrap_or(&[]);
    let third=third_party_packages.as_deref().unwrap_or(&[]);
    let engines=if gate.stopped(){vec![]}else{
        progress("Verificando disponibilidad de los motores locales".into());
        privacy::engine_metadata(analyzers)
    };
    if !third.is_empty(){
        for name in ["ClamAV","Quark"]{
            if !engines.iter().any(|e|e.engine==name&&e.status=="info"){
                let detail=engines.iter().find(|e|e.engine==name).map(|e|e.detail.clone()).unwrap_or_else(||"Motor no disponible.".into());
                gate.block("preflight",format!("Motor obligatorio: {name}"),detail);
            }
        }
    }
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
            checks.extend(permission_checks(path,serial,user,&known));
        }else{checks.push(unknown("grants","permissions","Permisos sensibles concedidos","Inventario incompleto."));}
        }
    }
    let network=if gate.stopped(){
        privacy::empty_network("Captura no realizada: auditoría interrumpida antes del análisis de red.")
    }else if !capture_network{
        session.clear_network();
        privacy::empty_network("Captura automática desactivada.")
    }else{
        // Reuse a historical sample only within the same device/session,
        // same boot/user/inventory and unchanged tracker signatures.
        let key=match (user.as_deref(),get(&observations,"fingerprint"),privacy::network_revision(analyzers),shell(path,serial,&["cat","/proc/sys/kernel/random/boot_id"]).ok()){
            (Some(user),Some(fingerprint),Some(rev),Some(boot)) if !boot.is_empty()&&system_packages.is_some()&&third_party_packages.is_some()=>serde_json::to_string(&(serial,user,fingerprint,boot,system,third,rev)).ok(),
            _=>None,
        };
        if let Some(cached)=key.as_deref().and_then(|k|session.network(k)){
            progress("Recuperando muestra de red de esta sesión".into());cached
        }else{
            session.clear_network();
            let captured=privacy::automatic_network(path,serial,user.as_deref(),system,third,analyzers,true,progress,cancel,phone);
            if let Some(key)=key{session.save_network(key,&captured);}
            captured
        }
    };
    let analysis=if gate.stopped(){privacy::empty_analysis(system,third,engines,network,&gate)}else{
        privacy::scan(path,serial,user.as_deref().unwrap_or("0"),system,third,analyzers,network,engines,progress,cancel,&gate,session)
    };
    let engine_findings=analysis.packages.iter().filter(|p|p.scope=="system").flat_map(|p|p.apks.iter().flat_map(move |a|a.engines.iter().filter(|e|e.status=="finding").map(move |e|format!("{} · {} · {}",p.package,e.engine,e.detail)))).collect::<Vec<_>>();
    checks.push(check("local_engines","malware","Análisis local de APK",if !engine_findings.is_empty(){Status::Warning}else{Status::Unknown},format!("{} paquetes procesados; {} sin procesar. Véase el informe por aplicación. El origen fabricante/usuario no está confirmado.",analysis.packages.len(),analysis.unprocessed),engine_findings));
    checks.push(malware_check(&analysis,third_party_packages.as_deref()));
    checks.push(check("network_import","network","Conexiones PCAPdroid",if analysis.network.status=="finding"{Status::Warning}else if analysis.network.status=="info"{Status::Info}else{Status::Unknown},analysis.network.detail.clone(),vec![]));
    let blocker=gate.reason();
    let mut security=security_score(&checks);
    if let Some(reason)=&blocker{security.score=None;security.verdict="inconclusive";security.detail=format!("Auditoría interrumpida: {}. {}",reason.title,reason.detail);}else if analysis.cancelled{security.score=None;security.verdict="inconclusive";security.detail="Auditoría cancelada: informe parcial, sin índice de seguridad.".into();}
    Ok(Report{methodology:"security-evidence-v0.7",blocker,partial_mode,observations,system_packages,third_party_packages,inventory_errors,checks,security,privacy:DomainAssessment::inconclusive(),analysis})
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
    #[test]fn preflight_does_not_require_malware_before_scan(){
        let mut checks:Vec<_>=SECURITY_CATEGORIES.iter().flat_map(|(module,_,items)|items.iter().map(move |(id,_)|check(id,if *module=="malware"{"external_malware"}else{module},id,Status::Pass,"fixture",vec![]))).filter(|c|c.id!="third_party_local").collect();
        assert!(security_preflight(&checks).is_none());
        checks.iter_mut().find(|c|c.id=="boot").unwrap().status=Status::Warning;
        assert!(security_preflight(&checks).is_none());
        checks.iter_mut().find(|c|c.id=="boot").unwrap().status=Status::Unknown;
        assert!(security_preflight(&checks).is_some());
    }
    #[test]fn finding_does_not_hide_incomplete_malware_coverage(){
        let first=privacy::PackageResult{package:"a".into(),scope:"third_party",installer:None,origin_hint:"unknown",error:None,apks:vec![privacy::ApkResult{remote_path:"/a.apk".into(),sha256:Some("sha".into()),bytes:Some(1),error:None,engines:vec![privacy::EngineResult{elapsed_ms:None,engine:"ClamAV",status:"finding",detail:"fixture".into(),evidence:vec![]},privacy::EngineResult{elapsed_ms:None,engine:"Quark",status:"info",detail:"fixture".into(),evidence:vec![]}]}]};
        let analysis=privacy::ScanReport{engine_times_ms:BTreeMap::new(),cancelled:false,cache_hits:0,transfers_reused:0,packages:vec![first],engines:vec![],network:privacy::empty_network("fixture"),elapsed_seconds:0,unprocessed:1};
        let check=malware_check(&analysis,Some(&["a".into(),"b".into()]));
        assert_eq!(check.status,Status::Unknown);assert!(!check.evidence.is_empty());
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
        let a=security_score(&[]);assert_eq!(a.score,None);assert_eq!(a.coverage,Some(0));
        assert_eq!(a.verdict,"inconclusive");
    }
    #[test]fn score_complete_and_warning(){
        let ids=[("third_party_local","external_malware"),("cve","cve"),("boot","integrity"),("lock","integrity"),("verity","integrity"),("selinux","integrity"),("debug","integrity"),("secure","integrity"),("build_type","integrity"),("tags","integrity"),("patch_age","patch"),("root_indicators","root"),("encryption","configuration"),("unknown_sources","configuration"),("screen_lock","configuration")];
        let mut checks:Vec<_>=ids.iter().map(|&(id,module)|check(id,module,id,Status::Pass,"fixture",vec![])).collect();
        let a=security_score(&checks);assert_eq!(a.score,Some(100));assert_eq!(a.coverage,Some(100));
        checks[0].status=Status::Warning;let a=security_score(&checks);assert_eq!(a.score,Some(70));assert_eq!(a.verdict,"inconclusive");
        checks[0].status=Status::Unknown;assert_eq!(security_score(&checks).score,None);
        checks[0].status=Status::Pass;checks[1].status=Status::Warning;checks[1].penalty_points=Some(12);assert_eq!(security_score(&checks).score,Some(88));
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
