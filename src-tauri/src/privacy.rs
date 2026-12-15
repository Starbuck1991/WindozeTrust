use crate::adb;
use serde::{Serialize,Deserialize};
use std::sync::atomic::{AtomicBool,Ordering};
use crate::{audit_gate::Gate,scan_policy as policy};
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{collections::{BTreeMap,BTreeSet},fs,io::{Read,BufReader},path::{Path,PathBuf},time::{Duration,Instant},net::IpAddr};

const MAX_APK:u64=512*1024*1024;
const MAX_PACKAGE:u64=1024*1024*1024;
const MAX_JSON:u64=16*1024*1024;
const ENGINES:[&str;4]=["ClamAV","Quark","APKiD","Exodus"];

#[derive(Serialize,Clone)]
pub struct EngineResult { pub elapsed_ms:Option<u64>, pub engine:&'static str, pub status:&'static str, pub detail:String, pub evidence:Vec<String> }
#[derive(Serialize)]
pub struct ApkResult { pub remote_path:String,pub sha256:Option<String>,pub bytes:Option<u64>,pub error:Option<String>,pub engines:Vec<EngineResult> }
#[derive(Serialize)]
pub struct PackageResult { pub package:String,pub scope:&'static str,pub installer:Option<String>,pub origin_hint:&'static str,pub apks:Vec<ApkResult>,pub error:Option<String> }
#[derive(Serialize,Clone)]
pub struct NetworkResult { pub status:&'static str,pub detail:String,pub connections:usize,pub invalid_rows:usize,pub network_rules:usize,pub skipped_network_rules:usize,pub destinations:Vec<Destination> }
#[derive(Serialize,Clone)]
pub struct Destination { pub uid:Option<i32>,pub host_evidence:Vec<String>,pub package:String,pub scope:&'static str,pub ip:String,pub port:u16,pub protocol:String,pub host:Option<String>,pub trackers:Vec<String>,pub connections:usize,pub sent:u64,pub received:u64,pub malicious_flag:bool }
#[derive(Serialize)]
pub struct ScanReport { pub engine_times_ms:BTreeMap<String,u64>,pub cancelled:bool,pub cache_hits:usize,pub transfers_reused:usize,pub packages:Vec<PackageResult>,pub engines:Vec<EngineResult>,pub network:NetworkResult,pub elapsed_seconds:u64,pub unprocessed:usize }
fn result(engine:&'static str,status:&'static str,detail:impl Into<String>,evidence:Vec<String>)->EngineResult{EngineResult{elapsed_ms:None,engine,status,detail:detail.into(),evidence}}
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
        let mut fields=l.trim().strip_prefix("package:")?.split_whitespace();
        let p=fields.next()?;
        let i=fields.find_map(|f|f.strip_prefix("installer="))?;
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
    fn clamd(&self)->PathBuf{self.paths.engines.join("clamav/clamd.exe")}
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
    fn python_for(&self,name:&str)->PathBuf{
        match name{"Quark"=>self.paths.engines.join("quark/Scripts/python.exe"),"APKiD"=>self.paths.engines.join("apkid/Scripts/python.exe"),_=>self.python()}
    }
    fn fingerprint(&self,name:&str)->Option<String>{
        let mut h=Sha256::new();
        if matches!(name,"APKiD"|"Exodus"){h.update(b"WT-cache-v3");}else{h.update(b"WT-cache-v4-validity");}
        if name=="Quark"{h.update(b"rule-inventory-v1");}
        if name=="ClamAV"{h.update(b"resident-policy-v1");if self.clamd().is_file(){h.update(hash(&self.clamd()).ok()?.as_bytes());}}
        h.update(name.as_bytes());
        // Managed engine slots are immutable; include slot and the actual
        // signature bytes, so a rules change invalidates only its own engine.
        h.update(self.paths.engines.to_string_lossy().as_bytes());
        h.update(include_bytes!("analyzer_worker.py"));
        match name{
            "ClamAV"=>{h.update(hash(&self.clam()).ok()?.as_bytes());let mut paths=fs::read_dir(self.db()).ok()?.filter_map(|e|e.ok().map(|e|e.path())).filter(|p|p.extension().and_then(|x|x.to_str()).is_some_and(|x|matches!(x,"cvd"|"cld"|"cud"))).collect::<Vec<_>>();paths.sort();if paths.is_empty(){return None;}for p in paths{h.update(p.file_name()?.to_string_lossy().as_bytes());h.update(hash(&p).ok()?.as_bytes());}},
            "Quark"=>{let mut paths=fs::read_dir(self.rules()).ok()?.filter_map(|e|e.ok().map(|e|e.path())).filter(|p|p.extension().is_some_and(|x|x=="json")).collect::<Vec<_>>();paths.sort();if paths.is_empty(){return None;}for p in paths{h.update(p.file_name()?.to_string_lossy().as_bytes());h.update(hash(&p).ok()?.as_bytes());}},
            "APKiD"=>{h.update(hash(&self.apkid()).ok()?.as_bytes());},
            "Exodus"=>{h.update(hash(&self.trackers()).ok()?.as_bytes());h.update(include_bytes!("exodus_local.py"));},
            _=>return None,
        }
        Some(format!("{:x}",h.finalize()))
    }
}
fn quark_rule_names(dir:&Path)->Result<BTreeSet<String>,String>{
    let mut names=BTreeSet::new();
    for entry in fs::read_dir(dir).map_err(|e|e.to_string())?{let entry=entry.map_err(|e|e.to_string())?;if entry.path().extension().is_some_and(|x|x=="json"){
        let name=entry.file_name().into_string().map_err(|_|"Nombre de regla inválido")?;names.insert(name);
    }}
    if names.is_empty(){return Err("Inventario de reglas Quark vacío".into());}Ok(names)
}
fn validate_quark_rules(crimes:&[Value],expected:&BTreeSet<String>)->Result<(),String>{
    let mut actual=BTreeSet::new();
    for c in crimes{let id=c.get("rule").and_then(Value::as_str).ok_or("Resultado Quark sin regla identificable")?;if !actual.insert(id.to_owned()){return Err(format!("Regla Quark duplicada: {id}"));}}
    if &actual!=expected{return Err(format!("Cobertura Quark incompleta o distinta del catálogo: {}/{} reglas.",actual.len(),expected.len()));}Ok(())
}
fn parse_worker(name:&'static str,output:&Path,expected:Option<&BTreeSet<String>>)->Result<EngineResult,String>{
    let v=json_file(output)?;
    match name{
        "Quark"=>{
            let crimes=arr(&v,"crimes")?;
            validate_quark_rules(crimes,expected.ok_or("Inventario de reglas Quark no disponible")?)?;
            let mut findings=Vec::new();
            for c in crimes{
                let confidence=c.get("confidence").and_then(Value::as_str).ok_or("Confianza Quark no reconocida")?;
                if !matches!(confidence,"0%"|"20%"|"40%"|"60%"|"80%"|"100%"){return Err("Confianza Quark no reconocida".into());}
                if confidence=="100%"||confidence=="80%"{findings.push(short(&format!("{} · {} · {}",confidence,c.get("rule").and_then(Value::as_str).unwrap_or("?"),c.get("crime").and_then(Value::as_str).unwrap_or("?"))));}
            }
            Ok(result(name,"info",format!("{} reglas evaluadas; {} coincidencias de comportamiento de 80–100 %. No son firmas de malware ni una probabilidad de infección.",crimes.len(),findings.len()),findings))
        },
        "APKiD"=>{
            let mut evidence=Vec::new();
            for f in arr(&v,"files")?{if let Some(matches)=f.get("matches").and_then(Value::as_object){for (kind,values) in matches{evidence.push(short(&format!("{} · {}: {}",f.get("filename").and_then(Value::as_str).unwrap_or("APK"),kind,values)));}}}
            Ok(result(name,"info","Indicadores de compilación, empaquetado y ofuscación; no son veredicto de malware.",evidence))
        },
        "Exodus"=>{
            let trackers=arr(&v,"trackers")?;let mut evidence=Vec::new();
            for t in trackers{evidence.push(short(&format!("Rastreador {} · {}",t.get("id").unwrap_or(&Value::Null),t.get("name").and_then(Value::as_str).unwrap_or("?"))));}
            for c in arr(&v,"certificate_sha256")?{if let Some(s)=c.as_str(){evidence.push(format!("Certificado declarado SHA-256: {s}"));}}
            for p in arr(&v,"permissions")?{if let Some(s)=p.as_str(){evidence.push(format!("Permiso solicitado: {s}"));}}
            Ok(result(name,if trackers.is_empty(){"info"}else{"finding"},format!("{} firmas de rastreadores coincidentes. Su presencia no prueba que se ejecuten ni que envíen datos. Certificados extraídos, no verificados.",trackers.len()),evidence))
        },
        _=>Err("Motor desconocido".into())
    }
}
#[derive(Deserialize)]
struct Cached{status:String,detail:String,evidence:Vec<String>}
fn cache_path(root:&Path,engine:&str,rev:&str,sha:&str)->PathBuf{root.join(if matches!(engine,"APKiD"|"Exodus"){"scan-cache-v3"}else{"scan-cache-v4"}).join(engine).join(rev).join(format!("{sha}.json"))}
fn read_cache(root:&Path,engine:&'static str,rev:Option<&str>,sha:&str)->Option<EngineResult>{
    let p=cache_path(root,engine,rev?,sha);
    if fs::metadata(&p).ok()?.len()>1024*1024{return None;}
    let c:Cached=serde_json::from_slice(&fs::read(p).ok()?).ok()?;
    let status=match c.status.as_str(){"clear"=>"clear","finding"=>"finding","info"=>"info",_=>return None};
    Some(result(engine,status,c.detail,c.evidence))
}
fn write_cache(root:&Path,rev:Option<&str>,sha:&str,r:&EngineResult){
    if !matches!(r.status,"clear"|"finding"|"info"){return;}
    let Some(rev)=rev else{return;};let p=cache_path(root,r.engine,rev,sha);
    let Some(dir)=p.parent()else{return;};if fs::create_dir_all(dir).is_err(){return;}
    let Ok(data)=serde_json::to_vec(r)else{return;};if data.len()>1024*1024{return;}
    use std::io::Write;
    if let Ok(mut f)=tempfile::NamedTempFile::new_in(dir){if f.write_all(&data).is_ok(){let _=f.persist(&p);}}
}
#[derive(Clone)]
struct Job{package:usize,apk:usize,file:PathBuf,sha:String,size:u64,required:bool,label:String,cached:Vec<EngineResult>}
fn apk_label(package:&str,remote:&str)->String{format!("{package} · {}",remote.rsplit('/').next().unwrap_or(remote))}
fn job_cache(root:&Path,job:&Job,name:&'static str,rev:Option<&str>)->Option<EngineResult>{job.cached.iter().find(|r|r.engine==name).cloned().or_else(||read_cache(root,name,rev,&job.sha))}
fn mandatory_engine(name:&str)->bool{matches!(name,"ClamAV"|"Quark")}
fn valid_malware_result(r:&EngineResult)->bool{policy::mandatory_result(r.engine,r.status)}
fn check_job(gate:&Gate<'_>,job:&Job,r:&EngineResult){if job.required&&mandatory_engine(r.engine)&&!valid_malware_result(r){gate.block("apk",format!("{} · {}",job.label,r.engine),format!("{} No se puede completar la comprobación obligatoria de malware. Corrige el problema y reintenta.",r.detail));}}
type Outcomes=Vec<(usize,EngineResult,bool)>;
fn python_batch(name:&'static str,tools:&Tools,jobs:&[Job],root:&Path,work:&Path,script:&Path,helper:&Path,rev:Option<&str>,worker:&mut Option<crate::scan_worker::Worker>,cancel:&AtomicBool,progress:&(dyn Fn(String)+Sync),done:usize,total:usize,offset:usize,gate:&Gate<'_>)->Outcomes{
    let mut outcomes=Vec::new();
    let config=match name{"Quark"=>tools.rules(),"Exodus"=>tools.trackers(),_=>work.to_path_buf()};
    let exe=tools.python_for(name);
    let expected=if name=="Quark"{quark_rule_names(&config).ok()}else{None};
    let mut consecutive_failures=0u8;
    for (local_n,j) in jobs.iter().enumerate(){
        let n=offset+local_n;
        if cancel.load(Ordering::Relaxed){break;}
        if let Some(r)=job_cache(root,j,name,rev){check_job(gate,j,&r);outcomes.push((n,r,true));continue;}
        let seconds=policy::python_seconds(name,j.size);
        if consecutive_failures>=3{let r=missing(name,"Motor suspendido en este lote tras tres fallos de ejecución consecutivos; se reintentará en el siguiente lote.");check_job(gate,j,&r);outcomes.push((n,r,false));continue;}
        progress(format!("Paquetes {done}/{total} · {name}: APK {}/{} · {} MiB · límite {} s",local_n+1,jobs.len(),j.size.div_ceil(1024*1024),seconds));
        let started=Instant::now();
        let output=work.join(format!("{name}-{n}.json"));let _=fs::remove_file(&output);
        if worker.is_none(){*worker=crate::scan_worker::Worker::new(&exe,script,name,&config,helper).ok();}
        let mut r=match worker.as_mut(){
            Some(w)=>match w.scan(&j.file,&output,Duration::from_secs(seconds),cancel){
                Ok(())=>{consecutive_failures=0;parse_worker(name,&output,expected.as_ref()).unwrap_or_else(|e|missing(name,e))},
                Err(e)=>{if e.contains("sin respuesta")||e.contains("Protocolo"){consecutive_failures=consecutive_failures.saturating_add(1);}else{consecutive_failures=0;}*worker=None;missing(name,e)}
            },
            None=>{consecutive_failures=consecutive_failures.saturating_add(1);missing(name,"No se pudo iniciar el trabajador del motor.")}
        };
        let _=fs::remove_file(&output);
        r.elapsed_ms=Some(started.elapsed().as_millis() as u64);
        write_cache(root,rev,&j.sha,&r);
        check_job(gate,j,&r);
        outcomes.push((n,r,false));
    }
    outcomes
}
fn clam_batch_once(tools:&Tools,jobs:&[Job],root:&Path,work:&Path,rev:Option<&str>,validated:&mut bool,cancel:&AtomicBool,progress:&(dyn Fn(String)+Sync),done:usize,total:usize,limit:u64)->Outcomes{
    let mut outcomes=Vec::new();
    let mut pending=Vec::new();let mut hits=Vec::new();
    for (n,j) in jobs.iter().enumerate(){
        if let Some(r)=job_cache(root,j,"ClamAV",rev){hits.push((n,r,true));}else{pending.push(n);}
    }
    if pending.is_empty()&&*validated{return hits;}
    if cancel.load(Ordering::Relaxed){return outcomes;}
    let probe=work.join("wt-freshness-probe.txt");
    let list=work.join("clamav-files.txt");
    let Ok(probe_str)=utf8(&probe)else{return outcomes;};
    let Ok(list_str)=utf8(&list)else{return outcomes;};
    let Ok(exe)=utf8(&tools.clam()).map(str::to_owned)else{return outcomes;};
    let db=tools.db();let Ok(db_str)=utf8(&db)else{return outcomes;};
    if fs::write(&probe,b"WindozeTrust benign signature freshness validation").is_err(){return outcomes;}
    let mut names=vec![probe_str.to_owned()];
    for &n in &pending{let Ok(f)=utf8(&jobs[n].file)else{return outcomes;};if f.contains('\n')||f.contains('\r'){return outcomes;}names.push(f.to_owned());}
    if fs::write(&list,names.join("\n")+"\n").is_err(){return outcomes;}
    progress(format!("Paquetes {done}/{total} · ClamAV: {} APK en un lote, cargando firmas una vez",pending.len()));
    let limit_arg=format!("--max-scantime={limit}");
    let files_arg=if limit==policy::CLAM_RETRY_MS{"--max-files=200000"}else{"--max-files=50000"};
    let deadline=120+(pending.len() as u64)*(limit/1000+15);
    let response=adb::capture_cancel(&exe,&["--database",db_str,"--official-db-only=yes","--fail-if-cvd-older-than=7","--alert-exceeds-max=yes","--alert-encrypted=yes","--max-filesize=512M","--max-scansize=1536M",files_arg,&limit_arg,"--no-summary","--file-list",list_str],Duration::from_secs(deadline),Some(cancel));
    let (code,out,err)=match response{Ok(v)=>v,Err(e)=>{for n in pending{outcomes.push((n,missing("ClamAV",e.clone()),false));}for (n,_,_) in hits{outcomes.push((n,missing("ClamAV","No se validó la vigencia de las firmas."),false));}return outcomes;}};
    // Unique local filenames avoid ambiguous matching across APK paths.
    let mut lines:BTreeMap<String,Vec<String>>=BTreeMap::new();
    for line in out.lines(){
        let Some((path,message))=line.rsplit_once(": ")else{continue;};
        let name=path.rsplit(['\\','/']).next().unwrap_or(path).to_owned();
        lines.entry(name).or_default().push(message.to_owned());
    }
    let healthy=matches!(code,0|1)&&!err.to_ascii_lowercase().contains("error")&&lines.get("wt-freshness-probe.txt").is_some_and(|v|v.len()==1&&v[0]=="OK");
    *validated=healthy;
    for (n,r,_) in hits{outcomes.push(if healthy{(n,r,true)}else{(n,missing("ClamAV","No se validó la vigencia de las firmas."),false)});}
    for n in pending{
        let file=jobs[n].file.file_name().and_then(|s|s.to_str()).unwrap_or("");
        let rows=lines.get(file);
        let findings:Vec<_>=rows.into_iter().flatten().filter(|s|s.ends_with(" FOUND")).map(|s|short(s)).collect();
        let r=if !findings.is_empty(){let limited=findings.iter().any(|s|policy::clam_limit(s));result("ClamAV",if limited{"unknown"}else{"finding"},if limited{"Análisis incompleto por límite del motor o contenido cifrado; no es una detección de malware."}else{"Coincidencia con firma del motor; requiere revisión."},findings)}
            else if healthy&&rows.is_some_and(|v|v.len()==1&&v[0]=="OK"){result("ClamAV","clear","Sin coincidencias en las firmas oficiales disponibles.",vec![])}
            else{missing("ClamAV",format!("Sin resultado verificable (código {code}): {}",short(&err)))};
        if healthy{write_cache(root,rev,&jobs[n].sha,&r);}
        outcomes.push((n,r,false));
    }
    outcomes
}

fn resident_batch(daemon:&mut crate::clam_resident::Daemon,jobs:&[Job],root:&Path,rev:Option<&str>,cancel:&AtomicBool,progress:&(dyn Fn(String)+Sync),done:usize,total:usize,gate:&Gate<'_>)->Outcomes{
    let mut rows=Vec::new();let mut pending=Vec::new();
    if !daemon.alive(){return rows;}
    for (n,j) in jobs.iter().enumerate(){
        if let Some(r)=job_cache(root,j,"ClamAV",rev){rows.push((n,r,true));}else{pending.push(n);}
    }
    let addr=daemon.address();
    for group in pending.chunks(crate::clam_resident::workers()){
        if cancel.load(Ordering::Relaxed){break;}
        let group_rows=std::thread::scope(|s|{
            let threads:Vec<_>=group.iter().map(|&n|s.spawn(move||{
                let j=&jobs[n];let started=Instant::now();
                progress(format!("Paquetes {done}/{total} · ClamAV · {}",j.label));
                let mut r=match crate::clam_resident::scan_at(addr,&j.file,cancel){
                    Ok(msg) if msg=="OK"=>result("ClamAV","clear","Sin coincidencias en las firmas oficiales disponibles.",vec![]),
                    Ok(msg) if policy::clam_limit(&msg)=>result("ClamAV","unknown","Análisis incompleto por límite del motor o contenido cifrado.",vec![msg]),
                    Ok(msg)=>result("ClamAV","finding","Coincidencia con firma del motor; requiere revisión.",vec![msg]),
                    Err(e)=>missing("ClamAV",e),
                };
                r.elapsed_ms=Some(started.elapsed().as_millis() as u64);
                (n,r,false)
            })).collect();
            threads.into_iter().filter_map(|t|t.join().ok()).collect::<Outcomes>()
        });
        if !daemon.alive(){break;}
        for (n,r,cached) in group_rows{
            write_cache(root,rev,&jobs[n].sha,&r);
            if r.status=="unknown"&&!r.evidence.is_empty(){check_job(gate,&jobs[n],&r);}
            rows.push((n,r,cached));
        }
    }
    rows
}
fn clam_batch(tools:&Tools,jobs:&[Job],root:&Path,work:&Path,rev:Option<&str>,validated:&mut bool,cancel:&AtomicBool,progress:&(dyn Fn(String)+Sync),done:usize,total:usize)->Outcomes{
    let mut rows=clam_batch_once(tools,jobs,root,work,rev,validated,cancel,progress,done,total,policy::CLAM_MS);
    let retry:Vec<usize>=rows.iter().filter(|(_,r,_)|r.status=="unknown"&&r.evidence.iter().any(|e|policy::retryable_clam_limit(e))).map(|(n,_,_)|*n).collect();
    if !retry.is_empty()&&!cancel.load(Ordering::Relaxed){
        let candidates:Vec<_>=retry.iter().map(|&n|jobs[n].clone()).collect();
        progress(format!("Paquetes {done}/{total} · ClamAV: {} APK con límites excedidos; reintento conjunto",candidates.len()));
        // Load the signatures once for all retry candidates, not once per APK.
        let next=clam_batch_once(tools,&candidates,root,work,rev,validated,cancel,progress,done,total,policy::CLAM_RETRY_MS);
        for (index,mut r,cached) in next{
            let Some(&n)=retry.get(index)else{continue;};
            if let Some(row)=rows.iter_mut().find(|(i,_,_)|*i==n){
                let had_signature=row.1.evidence.iter().any(|e|e.ends_with(" FOUND")&&!policy::clam_limit(e));
                if had_signature&&r.status!="finding"{
                    r.status="unknown";r.detail="Resultado contradictorio entre intentos; se conserva la alerta inicial.".into();
                    if let Some(rev)=rev{let _=fs::remove_file(cache_path(root,"ClamAV",rev,&jobs[n].sha));}
                }
                if r.status=="unknown"{r.evidence.extend(row.1.evidence.iter().cloned());}
                *row=(n,r,cached);
            }
        }
    }
    rows
}
fn acquire(adb_path:&str,serial:&str,remote:&str,local:&Path,remaining:u64,cancel:&AtomicBool)->Result<(u64,String),String>{
    let size=shell(adb_path,serial,&["stat","-c","%s",remote])?.parse::<u64>().map_err(|_|"Tamaño remoto no verificable")?;
    if size==0||size>MAX_APK||size>remaining{return Err("Tamaño APK fuera de límites de adquisición".into());}
    let program=if adb_path.is_empty(){"adb"}else{adb_path};
    let (code,_,err)=adb::capture_cancel(program,&["-s",serial,"pull",remote,utf8(local)?],Duration::from_secs((30+size.div_ceil(2*1024*1024)).clamp(45,300)),Some(cancel))?;
    if code!=0{
        if cancel.load(Ordering::Relaxed)||!err.to_ascii_lowercase().contains("permission denied"){return Err(format!("ADB pull: {err}"));}
        let _=fs::remove_file(local);
        adb::copy_shell_file(program,serial,remote,local,size,cancel).map_err(|e|format!("ADB pull: {}; lectura shell: {e}",err.trim()))?;
    }
    if fs::metadata(local).map_err(|e|e.to_string())?.len()!=size{return Err("Tamaño del APK cambiado durante la adquisición".into());}
    Ok((size,hash(local)?))
}
fn remote_digest(raw:&str,remote:&str)->Option<String>{
    let mut lines=raw.lines();let line=lines.next()?;
    if lines.any(|l|!l.trim().is_empty()){return None;}
    let (digest,name)=line.split_once(char::is_whitespace)?;
    if name.trim_start()!=remote||digest.len()!=64||!digest.bytes().all(|b|b.is_ascii_hexdigit()){return None;}
    Some(digest.to_ascii_lowercase())
}
fn revalidate_remote(adb_path:&str,serial:&str,remote:&str,expected:&str,cancel:&AtomicBool)->bool{
    if !valid_remote(remote)||cancel.load(Ordering::Relaxed){return false;}
    let program=if adb_path.is_empty(){"adb"}else{adb_path};
    match adb::capture_cancel(program,&["-s",serial,"shell","sha256sum",remote],Duration::from_secs(30),Some(cancel)){
        Ok((0,out,_))=>remote_digest(&out,remote).as_deref()==Some(expected),_=>false,
    }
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
pub fn empty_network(detail:impl Into<String>)->NetworkResult{
    NetworkResult{status:"unknown",detail:detail.into(),connections:0,invalid_rows:0,network_rules:0,skipped_network_rules:0,destinations:vec![]}
}
pub fn engine_metadata(root:&str)->Vec<EngineResult>{Tools::new(root).metadata()}
pub fn network_revision(root:&str)->Option<String>{hash(&Tools::new(root).trackers()).ok()}
pub fn empty_analysis(system:&[String],third:&[String],engines:Vec<EngineResult>,network:NetworkResult,gate:&Gate<'_>)->ScanReport{
    let total=system.iter().chain(third).collect::<BTreeSet<_>>().len();
    ScanReport{engine_times_ms:BTreeMap::new(),cancelled:gate.user_cancelled(),cache_hits:0,transfers_reused:0,packages:vec![],engines,network,elapsed_seconds:0,unprocessed:total}
}
pub fn automatic_network(path:&str,serial:&str,user:Option<&str>,system:&[String],third:&[String],root:&str,enabled:bool,progress:&dyn Fn(String),cancel:&AtomicBool,phone:&dyn Fn(Option<crate::phone_prompt::PhoneAction>))->NetworkResult{
    let mut result=NetworkResult{status:"unknown",detail:"Captura automática desactivada.".into(),connections:0,invalid_rows:0,network_rules:0,skipped_network_rules:0,destinations:vec![]};
    if !enabled{return result;}
    let Some(user)=user else{result.detail="Usuario Android desconocido; no se inició captura.".into();return result;};
    let capture=match crate::pcap::capture(path,serial,user,root,progress,cancel,phone){Ok(c)=>c,Err(e)=>{result.detail=e;return result;}};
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
    result.status=if result.connections==0||capture.skipped>0||unattributed>0||capture.capped||rules.is_empty(){"unknown"}else{"info"};
    result.detail=format!("Captura local automática PCAPdroid: {} s, {} paquetes de red, {} flujos observados, {} paquetes no interpretados, {} flujos sin atribución única. {} reglas Exodus, {} incompatibles. Coincidencias de expresiones Exodus se conservan como candidatos informativos; una expresión amplia puede abarcar servicios legítimos del mismo proveedor. Bytes IP observados, no volumen de datos personales. DNS son consultas, no prueba de conexión al dominio; SNI solo visible en ClientHello completo. Sin descifrado ni inspección de QUIC; muestra temporal no exhaustiva. {}{}{}",capture.seconds,capture.packets,result.connections,capture.skipped,unattributed,rules.len(),skipped,if capture.installed{"PCAPdroid instalado durante la auditoría; permanece en el teléfono. "}else{""},if capture.capped{"Límite de captura alcanzado. "}else{""},capture.cleanup_warning.unwrap_or_default());
    result
}
struct Prepared{first:usize,next:usize,packages:Vec<PackageResult>,jobs:Vec<Job>,transfers_reused:usize,elapsed_ms:u64}
fn prepare_batch(adb_path:&str,serial:&str,user:&str,names:&[String],system:&BTreeSet<String>,third:&BTreeSet<String>,installer:&BTreeMap<String,String>,root:&Path,work:&Path,enabled:&BTreeSet<&str>,revs:&BTreeMap<&str,Option<String>>,cancel:&AtomicBool,gate:&Gate<'_>,session:&mut crate::audit_session::Session,mut cursor:usize,progress:&(dyn Fn(String)+Sync))->Prepared{
    let started=Instant::now();let rev=|name:&str|revs.get(name).and_then(|v|v.as_deref());
        let total=names.len();let first=cursor;
        let mut packages=Vec::new();let mut transfers_reused=0;
        let mut jobs=Vec::new();let mut batch_bytes=0u64;
        // Bound local staging by APK count, disk use, and package size.
        while cursor<total&&jobs.len()<policy::MAX_BATCH_APKS&&cursor-first<policy::MAX_BATCH_APKS&&batch_bytes<1024*1024*1024&&!cancel.load(Ordering::Relaxed){
            if cursor>first&&scope(&names[cursor],&system,&third)!=scope(&names[first],&system,&third){break;}
            let name=&names[cursor];
            progress(format!("Adquisición · preparando {} ({}/{})",name,cursor+1,total));
            let mut item=PackageResult{package:name.clone(),scope:scope(name,&system,&third),installer:installer.get(name).cloned(),origin_hint:"unknown",apks:vec![],error:None};
            match shell(adb_path,serial,&["pm","path","--user",user,name]).and_then(|s|parse_paths(&s)){
                Ok(paths)=>{
                    item.origin_hint=origin_hint(&paths,item.scope);
                    let mut remaining=MAX_PACKAGE;
                    for (i,remote) in paths.into_iter().enumerate(){
                        let file=work.join(format!("wt-{cursor}-{i}.apk"));
                        let mut record=ApkResult{remote_path:remote,sha256:None,bytes:None,error:None,engines:vec![]};
                        if cancel.load(Ordering::Relaxed){record.error=Some("Operación cancelada".into());}
                        else{
                            // A retry can avoid copying an APK only if it was previously
                            // acquired and hashed locally in this phone session, the current
                            // device-reported SHA-256 matches, and every enabled engine
                            // already has a reusable result under its current revision.
                            let reused=session.apk(&record.remote_path).and_then(|(size,sha)|{
                                if *size==0||*size>remaining||*size>MAX_APK{return None;}
                                let cached=ENGINES.iter().copied().filter(|name|enabled.contains(name)).map(|name|read_cache(root,name,rev(name),sha)).collect::<Option<Vec<_>>>()?;
                                if revalidate_remote(adb_path,serial,&record.remote_path,sha,cancel){Some((*size,sha.clone(),cached))}else{None}
                            });
                            let acquired=if let Some((size,sha,cached))=reused{
                                transfers_reused+=1;Ok((size,sha,cached))
                            }else if cancel.load(Ordering::Relaxed){Err("Operación interrumpida".into())}
                            else{acquire(adb_path,serial,&record.remote_path,&file,remaining,cancel).map(|(size,sha)|{
                                batch_bytes+=size;session.save_apk(record.remote_path.clone(),size,sha.clone());(size,sha,vec![])
                            })};
                            match acquired{
                                Ok((size,sha,cached))=>{remaining-=size;record.bytes=Some(size);record.sha256=Some(sha.clone());jobs.push(Job{package:packages.len(),apk:item.apks.len(),file,sha,size,required:item.scope=="third_party",label:apk_label(&item.package,&record.remote_path),cached});},
                                Err(e)=>{record.error=Some(e);let _=fs::remove_file(&file);}
                            }
                        }
                        if item.scope=="third_party"{if let Some(error)=record.error.as_ref(){gate.block("apk",format!("{} · adquisición del APK",item.package),format!("{}: {error}",record.remote_path));}}
                    item.apks.push(record);
                    }
                },
                Err(e)=>{if item.scope=="third_party"{gate.block("apk",format!("{} · inventario APK",item.package),e.clone());}item.error=Some(e)}
            }
            packages.push(item);cursor+=1;
        }
    Prepared{first,next:cursor,packages,jobs,transfers_reused,elapsed_ms:started.elapsed().as_millis() as u64}
}
pub fn scan(adb_path:&str,serial:&str,user:&str,system:&[String],third:&[String],root:&str,network:NetworkResult,engines:Vec<EngineResult>,progress:&(dyn Fn(String)+Sync),cancel:&AtomicBool,gate:&Gate<'_>,session:&mut crate::audit_session::Session)->ScanReport{
    let started=Instant::now();let tools=Tools::new(root);let root=Path::new(root);
    let system:BTreeSet<_>=system.iter().cloned().collect();let third:BTreeSet<_>=third.iter().cloned().collect();
    let mut packages=Vec::new();let mut cache_hits=0;let mut transfers_reused=0;let mut engine_times_ms:BTreeMap<String,u64>=BTreeMap::new();
    let names:Vec<_>=third.iter().filter(|p|!system.contains(*p)).chain(system.iter()).cloned().collect();
    let total=names.len();
    let enabled:BTreeSet<_>=engines.iter().filter(|r|r.status=="info").map(|r|r.engine).collect();
    if enabled.is_empty(){return ScanReport{engine_times_ms,cancelled:gate.user_cancelled(),cache_hits,transfers_reused,packages,engines,network,elapsed_seconds:started.elapsed().as_secs(),unprocessed:total};}
    let installer=shell(adb_path,serial,&["pm","list","packages","-i","--user",user]).map(|s|installer_map(&s)).unwrap_or_default();
    let work=match tempfile::Builder::new().prefix("windozetrust-batch-").tempdir(){Ok(t)=>t,Err(e)=>{gate.block("apk","Carpeta temporal no disponible",e.to_string());return ScanReport{engine_times_ms,cancelled:gate.user_cancelled(),cache_hits,transfers_reused,packages,engines,network,elapsed_seconds:started.elapsed().as_secs(),unprocessed:total};}};
    let script=work.path().join("analyzer_worker.py");let helper=work.path().join("exodus_local.py");
    let worker_ready=fs::write(&script,include_str!("analyzer_worker.py")).and_then(|_|fs::write(&helper,include_str!("exodus_local.py"))).is_ok();
    if !worker_ready&&!third.is_empty(){gate.block("apk","No se pudieron preparar los trabajadores","No se pudieron crear los scripts temporales de los motores.");}
    progress(format!("Paquetes 0/{total} · verificando versiones y firmas para la caché"));
    let revs:BTreeMap<_,_>=ENGINES.iter().map(|&name|(name,if enabled.contains(name){tools.fingerprint(name)}else{None})).collect();
    let rev=|name:&str|revs.get(name).and_then(|x|x.as_deref());
    let mut quark=None;let mut quark2=None;let mut apkid=None;let mut exodus=None;let mut clam_validated=false;
    let mut resident=if enabled.contains("ClamAV")&&!gate.stopped(){progress("ClamAV: cargando firmas una vez para la auditoría".into());match crate::clam_resident::Daemon::start(&tools.clamd(),&tools.db(),work.path(),cancel){Ok(d)=>Some(d),Err(e)=>{progress(format!("ClamAV: modo por lotes alternativo · {e}"));None}}}else{None};
    let parallel_quark=std::thread::available_parallelism().map(|n|n.get()>=8).unwrap_or(false);
    let mut batch=prepare_batch(adb_path,serial,user,&names,&system,&third,&installer,root,work.path(),&enabled,&revs,cancel,gate,session,0,progress);
    loop{
        let Prepared{first,next:cursor,packages:mut records,mut jobs,transfers_reused:reused,elapsed_ms}=batch;
        if records.is_empty(){break;}
        *engine_times_ms.entry("ADB".into()).or_default()+=elapsed_ms;
        transfers_reused+=reused;
        let base=packages.len();
        for j in &mut jobs{j.package+=base;}
        packages.append(&mut records);
        // Only prefetch the next batch from the same scope. Do not start
        // acquiring system APKs before mandatory third-party tests succeed.
        let prefetch=cursor<total&&!gate.stopped()&&scope(&names[cursor],&system,&third)==scope(&names[first],&system,&third);
        let next_batch=std::thread::scope(|pipeline|{
            let pending=if prefetch{Some(pipeline.spawn(||prepare_batch(adb_path,serial,user,&names,&system,&third,&installer,root,work.path(),&enabled,&revs,cancel,gate,session,cursor,&|msg|progress(format!("Paquetes {first}/{total} · {msg}")))))}else{None};
        let mut aliases:BTreeMap<String,Vec<(usize,usize)>>=BTreeMap::new();
        let mut unique:Vec<Job>=Vec::new();
        for job in jobs.drain(..){
            let entry=aliases.entry(job.sha.clone()).or_default();
            entry.push((job.package,job.apk));
            if entry.len()==1{unique.push(job);}else{if job.required{if let Some(first)=unique.iter_mut().find(|j|j.sha==job.sha){first.required=true;}}let _=fs::remove_file(job.file);}
        }
        let jobs=unique;
        // Separate heavy signature and DEX analyses to reduce resource contention.
        let t=Instant::now();
        let clam=if enabled.contains("ClamAV"){
            if let Some(d)=resident.as_mut(){
                let rows=resident_batch(d,&jobs,root,rev("ClamAV"),cancel,progress,first,total,gate);
                if !gate.stopped()&&(!d.alive()||rows.len()!=jobs.len()||rows.iter().any(|(_,r,_)|r.status=="unknown"&&r.evidence.is_empty())){
                    resident=None;progress("ClamAV: recuperación mediante escáner por lotes".into());
                    // Never downgrade or discard an already verified signature.
                    let mut fallback=clam_batch(&tools,&jobs,root,work.path(),rev("ClamAV"),&mut clam_validated,cancel,progress,first,total);
                    for (n,r,cached) in rows{if r.status!="unknown"{if let Some(row)=fallback.iter_mut().find(|(i,_,_)|*i==n){*row=(n,r,cached);}else{fallback.push((n,r,cached));}}}
                    fallback
                }else{rows}
            }else{clam_batch(&tools,&jobs,root,work.path(),rev("ClamAV"),&mut clam_validated,cancel,progress,first,total)}
        }else{vec![]};
        *engine_times_ms.entry("ClamAV".into()).or_default()+=t.elapsed().as_millis() as u64;
        for (n,r,_) in &clam{if let Some(job)=jobs.get(*n){check_job(gate,job,r);}}
        let split=if parallel_quark{jobs.len().div_ceil(2)}else{jobs.len()};
        let t=Instant::now();
        let [q,q2]=std::thread::scope(|s|{
            let q=s.spawn(||if !gate.stopped()&&worker_ready&&enabled.contains("Quark"){python_batch("Quark",&tools,&jobs[..split],root,work.path(),&script,&helper,rev("Quark"),&mut quark,cancel,progress,first,total,0,gate)}else{vec![]});
            let q2=s.spawn(||if !gate.stopped()&&worker_ready&&enabled.contains("Quark")&&split<jobs.len(){python_batch("Quark",&tools,&jobs[split..],root,work.path(),&script,&helper,rev("Quark"),&mut quark2,cancel,progress,first,total,split,gate)}else{vec![]});
            [q.join().unwrap_or_default(),q2.join().unwrap_or_default()]
        });
        *engine_times_ms.entry("Quark".into()).or_default()+=t.elapsed().as_millis() as u64;
        let a=if !gate.stopped()&&worker_ready&&enabled.contains("APKiD"){let t=Instant::now();let rows=python_batch("APKiD",&tools,&jobs,root,work.path(),&script,&helper,rev("APKiD"),&mut apkid,cancel,progress,first,total,0,gate);*engine_times_ms.entry("APKiD".into()).or_default()+=t.elapsed().as_millis() as u64;rows}else{vec![]};
        let e=if !gate.stopped()&&worker_ready&&enabled.contains("Exodus"){let t=Instant::now();let rows=python_batch("Exodus",&tools,&jobs,root,work.path(),&script,&helper,rev("Exodus"),&mut exodus,cancel,progress,first,total,0,gate);*engine_times_ms.entry("Exodus".into()).or_default()+=t.elapsed().as_millis() as u64;rows}else{vec![]};
        let outcomes=[clam,q,q2,a,e];
        for rows in outcomes{for (n,r,cached) in rows{if let Some(job)=jobs.get(n){if let Some(targets)=aliases.get(&job.sha){for &(pi,ai) in targets{packages[pi].apks[ai].engines.push(r.clone());if cached{cache_hits+=1;}}}}}}
        for job in &jobs{
            if let Some(targets)=aliases.get(&job.sha){for &(pi,ai) in targets{let apk=&mut packages[pi].apks[ai];
                for name in ENGINES{if !apk.engines.iter().any(|r|r.engine==name){let r=missing(name,if cancel.load(Ordering::Relaxed){"Operación interrumpida"}else{"Motor no disponible o sin resultado"});check_job(gate,job,&r);apk.engines.push(r);}}
            }}
            let _=fs::remove_file(&job.file);
        }
        let next=pending.map(|thread|thread.join().map_err(|_|"Falló la adquisición en paralelo"));
        progress(format!("Paquetes {cursor}/{total} · lote recorrido · {cache_hits} resultados reutilizados"));
        next
        });
        if gate.stopped(){
            // Preserve any prefetched inventory and local identities in the
            // partial report, but do not label it as analyzed.
            if let Some(Ok(mut next))=next_batch{
                transfers_reused+=next.transfers_reused;
                *engine_times_ms.entry("ADB".into()).or_default()+=next.elapsed_ms;
                for item in &mut next.packages{for apk in &mut item.apks{
                    if apk.error.is_none(){for name in ENGINES{apk.engines.push(missing(name,"Adquirido antes de la interrupción; análisis pendiente."));}}
                }}
                packages.append(&mut next.packages);
            }
            break;
        }
        if cursor>=total{break;}
        batch=match next_batch{
            Some(Ok(next))=>next,
            Some(Err(e))=>{gate.block("apk","Adquisición interrumpida",e);break;},
            None=>prepare_batch(adb_path,serial,user,&names,&system,&third,&installer,root,work.path(),&enabled,&revs,cancel,gate,session,cursor,progress),
        };
    }
    let cancelled=gate.user_cancelled();
    ScanReport{engine_times_ms,unprocessed:total-packages.len(),cancelled,cache_hits,transfers_reused,packages,engines,network,elapsed_seconds:started.elapsed().as_secs()}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn quark_rule_inventory_must_match_exactly(){
        let expected=BTreeSet::from(["00001.json".to_owned(),"00002.json".to_owned()]);
        let one=serde_json::json!({"rule":"00001.json"});
        let two=serde_json::json!({"rule":"00002.json"});
        assert!(validate_quark_rules(&[one.clone(),two],&expected).is_ok());
        assert!(validate_quark_rules(&[one.clone()],&expected).is_err());
        assert!(validate_quark_rules(&[one.clone(),one],&expected).is_err());
    }
    #[test]fn apk_progress_label_uses_basename(){
        assert_eq!(apk_label("com.block.juggle","/data/app/~~example/com.block.juggle-example/split_config.arm64_v8a.apk"),"com.block.juggle · split_config.arm64_v8a.apk");
    }
    #[test]fn installer_whitespace(){
        let m=installer_map("package:com.test  installer=com.android.vending\npackage:com.other installer=null\n");
        assert_eq!(m.get("com.test").map(String::as_str),Some("com.android.vending"));
        assert!(!m.contains_key("com.other"));
    }
    #[test]fn remote_hash_requires_exact_file_and_hex(){
        let sha="a".repeat(64);
        assert_eq!(remote_digest(&format!("{sha}  /base.apk\n"),"/base.apk").as_deref(),Some(sha.as_str()));
        assert!(remote_digest(&format!("{sha}  /other.apk"),"/base.apk").is_none());
        assert!(remote_digest(&format!("{sha}  /base.apk\nunexpected"),"/base.apk").is_none());
        assert!(remote_digest("error /base.apk","/base.apk").is_none());
    }
    #[test]fn only_unavailable_mandatory_third_party_results_block(){
        let cancel=AtomicBool::new(false);
        let gate=Gate::new(true,&cancel);
        let mut job=Job{package:0,apk:0,file:PathBuf::new(),sha:"sha".into(),size:1,required:true,label:"com.test".into(),cached:vec![]};
        check_job(&gate,&job,&result("Quark","info","fixture",vec![]));
        check_job(&gate,&job,&missing("Exodus","fixture"));
        assert!(!gate.stopped());
        job.required=false;
        check_job(&gate,&job,&missing("ClamAV","fixture"));
        assert!(!gate.stopped());
        job.required=true;
        check_job(&gate,&job,&missing("ClamAV","fixture"));
        assert!(gate.stopped());
        assert_eq!(gate.reason().unwrap().stage,"apk");
    }
    #[test]fn preserve_compatible_cache_directories(){
        assert_eq!(cache_path(Path::new("root"),"APKiD","rev","sha"),Path::new("root").join("scan-cache-v3/APKiD/rev/sha.json"));
        assert_eq!(cache_path(Path::new("root"),"Exodus","rev","sha"),Path::new("root").join("scan-cache-v3/Exodus/rev/sha.json"));
        assert_eq!(cache_path(Path::new("root"),"Quark","rev","sha"),Path::new("root").join("scan-cache-v4/Quark/rev/sha.json"));
    }
    #[test]fn cache_is_versioned_and_does_not_store_unknown(){
        let t=tempfile::tempdir().unwrap();
        let r=result("Quark","clear","fixture",vec![]);
        write_cache(t.path(),Some("rev1"),"sha",&r);
        assert!(read_cache(t.path(),"Quark",Some("rev1"),"sha").is_some());
        assert!(read_cache(t.path(),"Quark",Some("rev2"),"sha").is_none());
        write_cache(t.path(),Some("rev1"),"missing",&missing("Quark","timeout"));
        assert!(read_cache(t.path(),"Quark",Some("rev1"),"missing").is_none());
    }
    #[test]fn paths_are_safe(){assert!(parse_paths("package:/system/app/Test/Test.apk\npackage:/data/app/~~Ab=/com.test-xy/base.apk").is_ok());assert!(parse_paths("package:/data/../bad.apk").is_err());assert!(parse_paths("package:/x;echo.apk").is_err());}
    #[test]fn csv_scope_and_invalid_rows(){
        let sys=BTreeSet::from(["com.test".to_owned()]);let third=BTreeSet::new();
        let input="IPProto,SrcIP,SrcPort,DstIp,DstPort,UID,App,PackageName,Proto,Status,Info,BytesSent,BytesRcvd,PktsSent,PktsRcvd,FirstSeen,LastSeen,Malicious\n6,10.0.0.1,1000,1.2.3.4,443,100,App,com.test,TLS,Closed,host,100,200,1,1,a,b,yes\n";
        let result=network_csv(input,&sys,&third,Path::new("nonexistent.json"));assert_eq!(result.status,"finding");assert_eq!(result.destinations[0].scope,"system");assert_eq!(result.destinations[0].sent,100);
        assert_eq!(network_csv("bad",&sys,&third,Path::new("nonexistent.json")).status,"unknown");
    }
}
