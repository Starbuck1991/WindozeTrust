use crate::adb;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,io::{Read,BufReader},path::{Path,PathBuf},time::{Duration,Instant},net::IpAddr};

const MAX_APK:u64=512*1024*1024;
const MAX_PACKAGE:u64=1024*1024*1024;
const MAX_JSON:u64=16*1024*1024;
const ENGINES:[&str;4]=["ClamAV","Quark","APKiD","Exodus"];

#[derive(Serialize)]
pub struct EngineResult { pub engine:&'static str, pub status:&'static str, pub detail:String, pub evidence:Vec<String> }
#[derive(Serialize)]
pub struct ApkResult { pub remote_path:String,pub sha256:Option<String>,pub bytes:Option<u64>,pub error:Option<String>,pub engines:Vec<EngineResult> }
#[derive(Serialize)]
pub struct PackageResult { pub package:String,pub scope:&'static str,pub installer:Option<String>,pub origin_hint:&'static str,pub apks:Vec<ApkResult>,pub error:Option<String> }
#[derive(Serialize)]
pub struct NetworkResult { pub status:&'static str,pub detail:String,pub connections:usize,pub invalid_rows:usize,pub network_rules:usize,pub skipped_network_rules:usize,pub destinations:Vec<Destination> }
#[derive(Serialize)]
pub struct Destination { pub uid:Option<i32>,pub host_evidence:Vec<String>,pub package:String,pub scope:&'static str,pub ip:String,pub port:u16,pub protocol:String,pub host:Option<String>,pub trackers:Vec<String>,pub connections:usize,pub sent:u64,pub received:u64,pub malicious_flag:bool }
#[derive(Serialize)]
pub struct ScanReport { pub packages:Vec<PackageResult>,pub engines:Vec<EngineResult>,pub network:NetworkResult,pub elapsed_seconds:u64,pub unprocessed:usize }
fn result(engine:&'static str,status:&'static str,detail:impl Into<String>,evidence:Vec<String>)->EngineResult{EngineResult{engine,status,detail:detail.into(),evidence}}
fn missing(engine:&'static str,detail:impl Into<String>)->EngineResult{result(engine,"unknown",detail,vec![])}
fn utf8(p:&Path)->Result<&str,String>{p.to_str().ok_or("Ruta local no válida".into())}
fn shell(adb_path:&str,serial:&str,cmd:&[&str])->Result<String,String>{
    let mut args=vec!["-s",serial,"shell"];args.extend_from_slice(cmd);
    adb::run(adb_path,&args).map(|s|s.trim().to_owned())
}
fn hash(path:&Path)->Result<String,String>{
    let mut f=BufReader::new(fs::File::open(path).map_err(|e|e.to_string())?);let mut h=Sha256::new();
    let mut buf=[0u8;65536];loop{let n=f.read(&mut buf).map_err(|e|e.to_string())?;if n==0{break;}h.update(&buf[..n]);}
    Ok(format!("{:x}",h.finalize()))
}
fn valid_remote(path:&str)->bool{
    path.starts_with('/')&&path.ends_with(".apk")&&path.len()<4096
    &&path.split('/').all(|c|c!=".."&&c!=".")
    &&path.bytes().all(|c|c.is_ascii_alphanumeric()||b"/._-+=~@".contains(&c))
}
fn parse_paths(raw:&str)->Result<Vec<String>,String>{
    let paths=raw.lines().filter(|l|!l.trim().is_empty()).map(|l|{
        let p=l.trim().strip_prefix("package:").ok_or("Respuesta pm path no reconocida")?;
        if !valid_remote(p){return Err("Ruta APK no admitida");}Ok(p.to_owned())
    }).collect::<Result<BTreeSet<_>,_>>().map_err(str::to_owned)?;
    if paths.is_empty()||paths.len()>128{return Err("Sin APK legibles o demasiados splits".into());}
    Ok(paths.into_iter().collect())
}
fn installer_map(raw:&str)->BTreeMap<String,String>{
    raw.lines().filter_map(|l|{
        let (p,i)=l.trim().strip_prefix("package:")?.split_once(" installer=")?;
        if p.is_empty()||i.is_empty()||i=="null"{return None;}
        Some((p.to_owned(),i.to_owned()))
    }).collect()
}
fn run_engine(exe:&Path,args:&[&str],seconds:u64)->Result<(i32,String,String),String>{
    adb::capture(utf8(exe)?,args,Duration::from_secs(seconds))
}
fn json_file(path:&Path)->Result<Value,String>{
    if fs::metadata(path).map_err(|e|e.to_string())?.len()>MAX_JSON{return Err("Informe JSON demasiado grande".into());}
    serde_json::from_reader(BufReader::new(fs::File::open(path).map_err(|e|e.to_string())?)).map_err(|e|e.to_string())
}
fn arr<'a>(v:&'a Value,key:&str)->Result<&'a Vec<Value>,String>{v.get(key).and_then(Value::as_array).ok_or(format!("Informe sin campo {key}"))}
fn short(s:&str)->String{s.chars().take(400).collect()}
struct Tools { paths:crate::updates::Paths }
impl Tools {
    fn new(root:&str)->Self{Self{paths:crate::updates::paths(Path::new(root))}}
    fn clam(&self)->PathBuf{self.paths.engines.join("clamav").join("clamscan.exe")}
    fn db(&self)->PathBuf{self.paths.db.clone()}
    fn quark(&self)->PathBuf{self.paths.engines.join("quark").join("Scripts").join("quark.exe")}
    fn rules(&self)->PathBuf{self.paths.rules.clone()}
    fn apkid(&self)->PathBuf{self.paths.engines.join("apkid").join("Scripts").join("apkid.exe")}
    fn python(&self)->PathBuf{self.paths.engines.join("exodus").join("Scripts").join("python.exe")}
    fn trackers(&self)->PathBuf{self.paths.trackers.clone()}
    fn ready(&self,engine:&str)->bool{match engine{
        "ClamAV"=>self.clam().is_file()&&self.db().is_dir(),
        "Quark"=>self.quark().is_file()&&fs::read_dir(self.rules()).ok().is_some_and(|mut d|d.any(|e|e.ok().is_some_and(|e|e.path().extension().is_some_and(|x|x=="json")))),
        "APKiD"=>self.apkid().is_file(),
        "Exodus"=>self.python().is_file()&&self.trackers().is_file(),
        _=>false,
    }}
    fn metadata(&self)->Vec<EngineResult>{
        ENGINES.iter().map(|&name|{
            if !self.ready(name){return missing(name,"Motor o datos locales no disponibles. Consulte la preparación de analizadores.");}
            let version=match name{
                "ClamAV"=>run_engine(&self.clam(),&["--version"],15),
                "Quark"=>run_engine(&self.quark(),&["--version"],15),
                "APKiD"=>run_engine(&self.apkid(),&["--help"],15),
                _=>run_engine(&self.python(),&["-I","-c","from importlib.metadata import version; print('Exodus public signatures / Androguard '+version('androguard'))"],15),
            };
            match version{
                Ok((0,out,_))=>{let mut evidence=vec![short(out.trim())];
                    if name=="Exodus"{if let Ok(h)=hash(&self.trackers()){evidence.push(format!("trackers.json SHA-256: {h}"));}}
                    if name=="Quark"{
                        if let Ok(entries)=fs::read_dir(self.rules()){
                            let mut rules:Vec<_>=entries.flatten().map(|e|e.path()).filter(|p|p.extension().is_some_and(|x|x=="json")).collect();rules.sort();
                            let mut h=Sha256::new();let mut count=0;for p in rules{if let Ok(d)=hash(&p){h.update(p.file_name().unwrap_or_default().to_string_lossy().as_bytes());h.update(d.as_bytes());count+=1;}}
                            evidence.push(format!("Reglas JSON: {count}; SHA-256 del inventario: {:x}",h.finalize()));
                        }
                    }
                    result(name,"info","Motor disponible; la disponibilidad no acredita la cobertura.",evidence)
                },
                Ok((_,_,err))=>missing(name,short(&err)),
                Err(e)=>missing(name,e),
            }
        }).collect()
    }
    fn scan(&self,name:&'static str,apk:&Path,work:&Path)->EngineResult{
        if !self.ready(name){return missing(name,"Motor o base de reglas no disponible.");}
        match self.scan_inner(name,apk,work){
            Ok(r)=>r,Err(e)=>missing(name,short(&e)),
        }
    }
    fn scan_inner(&self,name:&'static str,apk:&Path,work:&Path)->Result<EngineResult,String>{
        let file=utf8(apk)?;
        match name{
            "ClamAV"=>{
                let db=self.db();let (code,out,err)=run_engine(&self.clam(),&["--database",utf8(&db)?,"--official-db-only=yes","--fail-if-cvd-older-than=7","--alert-exceeds-max=yes","--alert-encrypted=yes","--max-filesize=512M","--max-scansize=1024M","--no-summary",file],180)?;
                let findings:Vec<_>=out.lines().filter(|s|s.ends_with(" FOUND")).map(short).collect();
                if code==1&&!findings.is_empty(){let limited=findings.iter().any(|s|s.contains("Heuristics.Limits")||s.contains("Heuristics.Encrypted"));return Ok(result(name,if limited{"unknown"}else{"finding"},"Coincidencia de firma o alerta del motor; confirmar su naturaleza.",findings));}
                if code==0&&out.lines().any(|s|s.ends_with(": OK"))&&!err.to_ascii_lowercase().contains("error"){
                    return Ok(result(name,"clear","Sin coincidencias en las firmas oficiales disponibles.",vec![]));
                }
                Err(format!("ClamAV código {code}: {} {}",short(&out),short(&err)))
            }
            "Quark"=>{
                let output=work.join("quark.json");let _=fs::remove_file(&output);
                let rules=self.rules();let (code,_,err)=run_engine(&self.quark(),&["-a",file,"-r",utf8(&rules)?,"-o",utf8(&output)?],180)?;
                if code!=0{return Err(format!("Quark código {code}: {err}"));}
                let v=json_file(&output)?;let crimes=arr(&v,"crimes")?;
                if crimes.is_empty(){return Err("Quark no informó reglas evaluadas; cobertura no demostrada.".into());}
                let mut findings=Vec::new();for c in crimes{
                    let confidence=c.get("confidence").and_then(Value::as_str).ok_or("Confianza Quark no reconocida")?;
                    if confidence=="100%"||confidence=="80%"{findings.push(short(&format!("{} · {} · {}",confidence,c.get("rule").and_then(Value::as_str).unwrap_or("?"),c.get("crime").and_then(Value::as_str).unwrap_or("?"))));}
                }
                Ok(result(name,if findings.is_empty(){"clear"}else{"finding"},format!("{} reglas informadas; coincidencias de 80–100 % de confianza: {}. La confianza de Quark no es probabilidad de malware.",crimes.len(),findings.len()),findings))
            }
            "APKiD"=>{
                let (code,out,err)=run_engine(&self.apkid(),&["-j",file],120)?;if code!=0{return Err(format!("APKiD código {code}: {err}"));}
                let v:Value=serde_json::from_str(&out).map_err(|e|e.to_string())?;
                let rows=arr(&v,"files")?;let mut evidence=Vec::new();
                for f in rows{if let Some(matches)=f.get("matches").and_then(Value::as_object){for (kind,values) in matches{
                    evidence.push(short(&format!("{} · {}: {}",f.get("filename").and_then(Value::as_str).unwrap_or("APK"),kind,values)));
                }}}
                Ok(result(name,"info","Indicadores de compilación, empaquetado y ofuscación; no son veredicto de malware.",evidence))
            }
            "Exodus"=>{
                let script=work.join("exodus_local.py");fs::write(&script,include_str!("exodus_local.py")).map_err(|e|e.to_string())?;
                let output=work.join("exodus.json");let _=fs::remove_file(&output);
                let trackers=self.trackers();
                let (code,_,err)=run_engine(&self.python(),&["-I",utf8(&script)?,file,utf8(&trackers)?,utf8(&output)?],120)?;
                if code!=0{return Err(format!("Exodus código {code}: {err}"));}
                let v=json_file(&output)?;let trackers=arr(&v,"trackers")?;
                let mut evidence=Vec::new();for t in trackers{evidence.push(short(&format!("Rastreador {} · {}",t.get("id").unwrap_or(&Value::Null),t.get("name").and_then(Value::as_str).unwrap_or("?"))));}
                for c in arr(&v,"certificate_sha256")?{if let Some(s)=c.as_str(){evidence.push(format!("Certificado declarado SHA-256: {s}"));}}
                for p in arr(&v,"permissions")?{if let Some(s)=p.as_str(){evidence.push(format!("Permiso solicitado: {s}"));}}
                Ok(result(name,if trackers.is_empty(){"info"}else{"finding"},format!("{} firmas de rastreadores coincidentes. Su presencia no prueba que se ejecuten ni que envíen datos. Certificados extraídos, no verificados.",trackers.len()),evidence))
            }
            _=>Err("Motor desconocido".into())
        }
    }
}
fn acquire(adb_path:&str,serial:&str,remote:&str,local:&Path,remaining:u64)->Result<(u64,String),String>{
    let size=shell(adb_path,serial,&["stat","-c","%s",remote])?.parse::<u64>().map_err(|_|"Tamaño remoto no verificable")?;
    if size==0||size>MAX_APK||size>remaining{return Err("Tamaño APK fuera de límites de adquisición".into());}
    let program=if adb_path.is_empty(){"adb"}else{adb_path};
    let (code,_,err)=adb::capture(program,&["-s",serial,"pull",remote,utf8(local)?],Duration::from_secs(180))?;
    if code!=0{return Err(format!("ADB pull: {err}"));}
    if fs::metadata(local).map_err(|e|e.to_string())?.len()!=size{return Err("Tamaño del APK cambiado durante la adquisición".into());}
    Ok((size,hash(local)?))
}
fn origin_hint(paths:&[String],scope:&str)->&'static str{
    const PARTITIONS:&[&str]=&["/system/","/system_ext/","/product/","/vendor/","/odm/","/oem/","/apex/"];
    if paths.iter().any(|p|PARTITIONS.iter().any(|prefix|p.starts_with(prefix))){"factory_partition"}
    else if scope=="system"{"system_updated_or_other"}else{"unknown"}
}
fn domain_from_info(info:&str)->Option<String>{
    let s=info.trim();
    let candidate=if s.starts_with("https://")||s.starts_with("http://"){
        url::Url::parse(s).ok()?.host_str()?.to_owned()
    }else{s.to_owned()};
    let name=candidate.trim_end_matches('.').to_ascii_lowercase();
    if name.len()>253||name.parse::<IpAddr>().is_ok()||!name.contains('.')||
        !name.split('.').all(|label|!label.is_empty()&&label.len()<=63&&!label.starts_with('-')&&!label.ends_with('-')&&label.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')){return None;}
    Some(name)
}
fn network_rules(db:&Path)->(Vec<(String,regex::Regex)>,usize){
    let Ok(v)=json_file(db)else{return (vec![],0)};
    let Some(t)=v.get("trackers").and_then(Value::as_object)else{return (vec![],0)};
    let mut rules=Vec::new();let mut skipped=0;
    for tracker in t.values(){
        let Some(sig)=tracker.get("network_signature").and_then(Value::as_str)else{continue;};
        if sig.trim().is_empty(){continue;}
        let name=short(tracker.get("name").and_then(Value::as_str).unwrap_or("Rastreador desconocido"));
        match regex::RegexBuilder::new(sig).size_limit(1024*1024).build(){
            Ok(re)=>rules.push((name,re)),Err(_)=>skipped+=1,
        }
    }
    (rules,skipped)
}
fn scope(package:&str,system:&BTreeSet<String>,third:&BTreeSet<String>)->&'static str{
    if system.contains(package){"system"}else if third.contains(package){"third_party"}else{"unknown"}
}
pub fn network_csv(raw:&str,system:&BTreeSet<String>,third:&BTreeSet<String>,trackers:&Path)->NetworkResult{
    let mut result=NetworkResult{status:"unknown",detail:"Sin captura de red importada.".into(),connections:0,invalid_rows:0,network_rules:0,skipped_network_rules:0,destinations:vec![]};
    if raw.trim().is_empty(){return result;}
    if raw.len()>16*1024*1024{result.detail="CSV demasiado grande.".into();return result;}
    let mut reader=csv::ReaderBuilder::new().flexible(false).from_reader(raw.trim_start_matches('\u{feff}').as_bytes());
    let headers=match reader.headers(){Ok(h)=>h.clone(),Err(e)=>{result.detail=e.to_string();return result;}};
    let expected=["IPProto","SrcIP","SrcPort","DstIp","DstPort","UID","App","PackageName","Proto","Status","Info","BytesSent","BytesRcvd","PktsSent","PktsRcvd","FirstSeen","LastSeen"];
    if !(headers.len()==17||headers.len()==18)||!headers.iter().take(17).eq(expected)||headers.get(17).is_some_and(|x|x!="Malicious"){
        result.detail="Cabecera PCAPdroid no reconocida; no se interpretan los datos.".into();return result;
    }
    let (rules,skipped)=network_rules(trackers);result.network_rules=rules.len();result.skipped_network_rules=skipped;
    let mut data:BTreeMap<(String,String,u16,String,Option<String>),Destination>=BTreeMap::new();
    for row in reader.records(){
        let Ok(r)=row else{result.invalid_rows+=1;continue;};
        let (Ok(ip),Ok(port),Ok(sent),Ok(received))=(r[3].parse::<IpAddr>(),r[4].parse::<u16>(),r[11].parse::<u64>(),r[12].parse::<u64>())else{result.invalid_rows+=1;continue;};
        let package=short(&r[7]);let protocol=short(&r[8]);let ip=ip.to_string();
        let host=domain_from_info(&r[10]);
        let k=(package.clone(),ip.clone(),port,protocol.clone(),host.clone());
        let d=data.entry(k).or_insert_with(||{
            let trackers=host.as_ref().map(|h|rules.iter().filter(|(_,r)|r.is_match(h)).map(|(name,_)|name.clone()).collect()).unwrap_or_default();
            Destination{uid:None,host_evidence:vec![],scope:scope(&package,system,third),package,ip,port,protocol,host,trackers,connections:0,sent:0,received:0,malicious_flag:false}
        });
        d.connections+=1;d.sent=d.sent.saturating_add(sent);d.received=d.received.saturating_add(received);d.malicious_flag|=r.get(17)==Some("yes");result.connections+=1;
    }
    result.destinations=data.into_values().collect();
    result.status=if result.connections==0||result.invalid_rows>0{"unknown"}else if result.destinations.iter().any(|d|d.malicious_flag||!d.trackers.is_empty()){"finding"}else{"info"};
    result.detail=format!("{} conexiones, {} filas inválidas. Captura aportada por el usuario; dispositivo, duración, cobertura, procedencia de las apps y actividad real no autenticados. Las alertas PCAPdroid y coincidencias de dominios requieren revisión; {} reglas de red Exodus, {} incompatibles.",result.connections,result.invalid_rows,result.network_rules,result.skipped_network_rules);
    result
}
pub fn automatic_network(path:&str,serial:&str,user:Option<&str>,system:&[String],third:&[String],root:&str,enabled:bool,progress:&dyn Fn(String))->NetworkResult{
    let mut result=NetworkResult{status:"unknown",detail:"Captura automática desactivada.".into(),connections:0,invalid_rows:0,network_rules:0,skipped_network_rules:0,destinations:vec![]};
    if !enabled{return result;}
    let Some(user)=user else{result.detail="Usuario Android desconocido; no se inició captura.".into();return result;};
    let capture=match crate::pcap::capture(path,serial,user,root,progress){Ok(c)=>c,Err(e)=>{result.detail=e;return result;}};
    let sys:BTreeSet<_>=system.iter().cloned().collect();let third:BTreeSet<_>=third.iter().cloned().collect();
    let (rules,skipped)=network_rules(&Tools::new(root).trackers());
    result.network_rules=rules.len();result.skipped_network_rules=skipped;
    let unattributed=capture.flows.iter().filter(|f|f.package.is_empty()).count();
    let mut data:BTreeMap<(i32,String,String,u16,String),Destination>=BTreeMap::new();
    for flow in capture.flows{
        let k=(flow.uid,flow.package.clone(),flow.ip.clone(),flow.port,flow.protocol.clone());
        let d=data.entry(k).or_insert_with(||Destination{uid:Some(flow.uid),host_evidence:vec![],scope:scope(&flow.package,&sys,&third),package:flow.package.clone(),ip:flow.ip.clone(),port:flow.port,protocol:flow.protocol.clone(),host:None,trackers:vec![],connections:0,sent:0,received:0,malicious_flag:false});
        d.connections+=1;d.sent=d.sent.saturating_add(flow.sent);d.received=d.received.saturating_add(flow.received);
        for h in flow.hosts{
            if h.kind=="TLS SNI"&&d.host.is_none(){d.host=Some(h.name.clone());}
            let evidence=format!("{}: {}",h.kind,h.name);
            if !d.host_evidence.contains(&evidence){d.host_evidence.push(evidence);}
            for (name,rule) in &rules{if rule.is_match(&h.name)&&!d.trackers.contains(name){d.trackers.push(name.clone());}}
        }
        result.connections+=1;
    }
    result.destinations=data.into_values().collect();result.invalid_rows=capture.skipped;
    result.status=if result.destinations.iter().any(|d|!d.trackers.is_empty()){"finding"}else if result.connections==0||capture.skipped>0||unattributed>0||capture.capped||rules.is_empty(){"unknown"}else{"info"};
    result.detail=format!("Captura local automática PCAPdroid: {} s, {} paquetes de red, {} flujos observados, {} paquetes no interpretados, {} flujos sin atribución única. {} reglas Exodus, {} incompatibles. Bytes IP observados, no volumen de datos personales. DNS son consultas, no prueba de conexión al dominio; SNI solo visible en ClientHello completo. Sin descifrado ni inspección de QUIC; muestra temporal no exhaustiva. {}{}{}",capture.seconds,capture.packets,result.connections,capture.skipped,unattributed,rules.len(),skipped,if capture.installed{"PCAPdroid instalado durante la auditoría; permanece en el teléfono. "}else{""},if capture.capped{"Límite de captura alcanzado. "}else{""},capture.cleanup_warning.unwrap_or_default());
    result
}
pub fn scan(adb_path:&str,serial:&str,user:&str,system:&[String],third:&[String],root:&str,network:NetworkResult,progress:&dyn Fn(String))->ScanReport{
    let started=Instant::now();let tools=Tools::new(root);
    let system:BTreeSet<_>=system.iter().cloned().collect();let third:BTreeSet<_>=third.iter().cloned().collect();
    let mut packages=Vec::new();let engines=tools.metadata();
    let mut names:Vec<_>=third.iter().filter(|p|!system.contains(*p)).chain(system.iter()).cloned().collect();
    let total=names.len();
    let enabled:Vec<_>=engines.iter().filter(|r|r.status=="info").map(|r|r.engine).collect();
    if enabled.is_empty(){return ScanReport{packages,engines,network,elapsed_seconds:started.elapsed().as_secs(),unprocessed:total};}
    let installers=shell(adb_path,serial,&["pm","list","packages","-i","--user",user]).map(|s|installer_map(&s)).unwrap_or_default();
    for (n,p) in names.drain(..).enumerate(){
        if started.elapsed()>Duration::from_secs(1800){break;}
        progress(format!("Paquete {}/{}: {} · localizando APK",n+1,total,p));
        let mut item=PackageResult{scope:scope(&p,&system,&third),installer:installers.get(&p).cloned(),package:p,origin_hint:"unknown",apks:vec![],error:None};
        let paths=shell(adb_path,serial,&["pm","path","--user",user,&item.package]).and_then(|s|parse_paths(&s));
        match (paths,tempfile::Builder::new().prefix("windozetrust-").tempdir()){
            (Ok(paths),Ok(tmp))=>{
                item.origin_hint=origin_hint(&paths,item.scope);
                let mut remaining=MAX_PACKAGE;
                let splits=paths.len();
                for (i,remote) in paths.into_iter().enumerate(){
                    progress(format!("Paquete {}/{}: {} · APK {}/{} · copiando y verificando",n+1,total,item.package,i+1,splits));
                    let local=tmp.path().join(format!("{i}.apk"));
                    let mut record=ApkResult{remote_path:remote,sha256:None,bytes:None,error:None,engines:vec![]};
                    if started.elapsed()>Duration::from_secs(1800){record.error=Some("Límite global de duración alcanzado".into());}
                    else{match acquire(adb_path,serial,&record.remote_path,&local,remaining){
                        Ok((size,h))=>{remaining-=size;record.bytes=Some(size);record.sha256=Some(h);
                            for name in ENGINES{
                                progress(format!("Paquete {}/{}: {} · APK {}/{} · {}",n+1,total,item.package,i+1,splits,name));
                                record.engines.push(if !enabled.contains(&name){missing(name,"Motor no validado en esta ejecución.")}
                                else if started.elapsed()>Duration::from_secs(1800){missing(name,"Límite global de duración alcanzado.")}
                                else{tools.scan(name,&local,tmp.path())});
                                if let Some(result)=record.engines.last(){progress(format!("Paquete {}/{}: {} · APK {}/{} · {}: {}",n+1,total,item.package,i+1,splits,name,result.status));}
                            }
                        },
                        Err(e)=>record.error=Some(e),
                    }}
                    let _=fs::remove_file(&local);item.apks.push(record);
                }
            },
            (Err(e),_)=>item.error=Some(e),
            (_,Err(e))=>item.error=Some(e.to_string()),
        }
        packages.push(item);
    }
    progress(format!("Análisis APK finalizado: {}/{} paquetes recorridos",packages.len(),total));
    ScanReport{unprocessed:total-packages.len(),packages,engines,network,elapsed_seconds:started.elapsed().as_secs()}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn paths_are_safe(){assert!(parse_paths("package:/system/app/Test/Test.apk\npackage:/data/app/~~Ab=/com.test-xy/base.apk").is_ok());assert!(parse_paths("package:/data/../bad.apk").is_err());assert!(parse_paths("package:/x;echo.apk").is_err());}
    #[test]fn csv_scope_and_invalid_rows(){
        let sys=BTreeSet::from(["com.test".to_owned()]);let third=BTreeSet::new();
        let input="IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info,BytesSent,BytesRcvd,PktsSent,PktsRcvd,FirstSeen,LastSeen,Malicious\n6,10.0.0.1,1000,1.2.3.4,443,100,App,com.test,TLS,Closed,host,100,200,1,1,a,b,yes\n";
        let result=network_csv(input,&sys,&third,Path::new("nonexistent.json"));assert_eq!(result.status,"finding");assert_eq!(result.destinations[0].scope,"system");assert_eq!(result.destinations[0].sent,100);
        assert_eq!(network_csv("bad",&sys,&third,Path::new("nonexistent.json")).status,"unknown");
    }
}
