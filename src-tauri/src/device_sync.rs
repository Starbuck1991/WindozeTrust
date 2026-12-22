//! Opt-in one-way replication of local audit records. No network request is made
//! until the owner configures an endpoint and explicitly enables it.
use crate::device_db;
use reqwest::blocking::{Client,Response};
use rusqlite::{Connection,params};
use serde::{Deserialize,Serialize};
use serde_json::Value;
use sha2::{Sha256,Digest};
use std::{io::Read,path::Path,time::{Duration,Instant}};
use url::Url;

const SERVICE:&str="com.doctorwindoze.windozetrust.sync";
const PROTOCOL:u32=1;
const BATCH:usize=25;
const MAX_RESPONSE:u64=64*1024;
#[derive(Clone,Deserialize)]
pub struct Settings{pub endpoint:String,pub enabled:bool,pub ca_file:String,pub token:Option<String>}
#[derive(Clone)]
struct Config{endpoint:String,enabled:bool,ca_file:String,namespace:String,last_attempt:Option<String>,last_success:Option<String>,last_error:Option<String>}
#[derive(Serialize)]
pub struct Status{pub endpoint:String,pub enabled:bool,pub ca_file:String,pub credential_configured:bool,pub pending:u64,pub total:u64,pub last_attempt:Option<String>,pub last_success:Option<String>,pub last_error:Option<String>}
#[derive(Deserialize)]
struct Handshake{service:String,protocol:u32,namespace_id:String}
#[derive(Deserialize)]
struct Receipt{record_id:String,revision:u64,accepted:bool,stored_revision:u64}
#[derive(Serialize)]
struct Record{
    protocol:u32,record_id:String,revision:u64,device_id:String,manufacturer:String,model:String,
    firmware_hash:String,kind:String,recorded_at:String,profile_collected_at:Option<String>,
    phase_complete:Option<bool>,payload:Value,
}
fn now()->String{chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis,true)}
fn digest(s:&str)->String{format!("{:x}",Sha256::digest(s.as_bytes()))}
fn db_err(e:impl std::fmt::Display)->String{format!("Sincronización local: {e}")}
fn normalize(endpoint:&str)->Result<String,String>{
    let u=Url::parse(endpoint.trim()).map_err(|_|"Introduce una URL de servidor válida.")?;
    if u.host_str().is_none()||!u.username().is_empty()||u.password().is_some()||u.query().is_some()||u.fragment().is_some(){return Err("La URL no puede incluir credenciales, parámetros ni fragmentos.".into());}
    let local=matches!(u.host_str(),Some("localhost"|"127.0.0.1"|"[::1]"|"::1"));
    if u.scheme()!="https"&&!(u.scheme()=="http"&&local){return Err("El servidor debe usar HTTPS. HTTP solo se permite para pruebas en localhost.".into());}
    Ok(u.as_str().trim_end_matches('/').to_owned())
}
fn config(conn:&Connection)->Result<Config,String>{
    conn.query_row("SELECT endpoint,enabled,ca_file,namespace,last_attempt,last_success,last_error FROM sync_config WHERE singleton=1",[],|r|Ok(Config{endpoint:r.get(0)?,enabled:r.get(1)?,ca_file:r.get(2)?,namespace:r.get(3)?,last_attempt:r.get(4)?,last_success:r.get(5)?,last_error:r.get(6)?})).map_err(db_err)
}
fn destination(c:&Config)->String{digest(&format!("windozetrust-sync-v1\0{}\0{}",c.endpoint,c.namespace))}
#[cfg(windows)]
fn credential(endpoint:&str)->Result<keyring::Entry,String>{keyring::Entry::new(SERVICE,&digest(endpoint)).map_err(|_|"No se pudo acceder al Administrador de credenciales de Windows.".into())}
#[cfg(windows)]
fn load_token(endpoint:&str)->Result<Option<String>,String>{match credential(endpoint)?.get_password(){Ok(v)=>Ok(Some(v)),Err(keyring::Error::NoEntry)=>Ok(None),Err(_)=>Err("No se pudo leer la credencial de sincronización.".into())}}
#[cfg(windows)]
fn save_token(endpoint:&str,token:&str)->Result<(),String>{credential(endpoint)?.set_password(token).map_err(|_|"No se pudo guardar la credencial de sincronización.".into())}
#[cfg(not(windows))]
fn load_token(_: &str)->Result<Option<String>,String>{Ok(None)}
#[cfg(not(windows))]
fn save_token(_: &str,_:&str)->Result<(),String>{Err("El almacenamiento de credenciales de sincronización requiere Windows.".into())}
fn pending(conn:&Connection,dest:&str)->Result<u64,String>{
    conn.query_row("SELECT COUNT(*) FROM records r LEFT JOIN sync_ack a ON a.record_id=r.sync_id AND a.destination=?1 WHERE a.revision IS NULL OR a.revision<r.sync_revision",params![dest],|r|r.get(0)).map_err(db_err)
}
pub fn status(root:&Path)->Result<Status,String>{
    let conn=device_db::open(root)?;let c=config(&conn)?;
    let total=conn.query_row("SELECT COUNT(*) FROM records",[],|r|r.get(0)).map_err(db_err)?;
    let queued=if c.namespace.is_empty(){total}else{pending(&conn,&destination(&c))?};
    let (has_token,credential_error)=if c.endpoint.is_empty(){(false,None)}else{match load_token(&c.endpoint){Ok(v)=>(v.is_some(),None),Err(e)=>(false,Some(e))}};
    Ok(Status{endpoint:c.endpoint,enabled:c.enabled,ca_file:c.ca_file,credential_configured:has_token,pending:queued,total,last_attempt:c.last_attempt,last_success:c.last_success,last_error:credential_error.or(c.last_error)})
}
pub fn save(root:&Path,s:Settings)->Result<Status,String>{
    let conn=device_db::open(root)?;let old=config(&conn)?;
    let endpoint=if s.endpoint.trim().is_empty()&&!s.enabled{String::new()}else{normalize(&s.endpoint)?};
    let ca_file=s.ca_file.trim().to_owned();
    if !ca_file.is_empty(){let _=certificate(&ca_file)?;}
    if let Some(token)=s.token.as_ref().filter(|v|!v.is_empty()){
        if endpoint.is_empty(){return Err("Indica el servidor antes de guardar su credencial.".into());}
        if token.len()>2048||!token.bytes().all(|b|b.is_ascii_graphic()){return Err("El token debe contener únicamente caracteres ASCII visibles, sin espacios.".into());}
        save_token(&endpoint,token)?;
    }
    if s.enabled&&(endpoint.is_empty()||load_token(&endpoint)?.is_none()){return Err("Se necesita un token de acceso para habilitar la sincronización.".into());}
    let namespace=if old.endpoint==endpoint{old.namespace}else{String::new()};
    conn.execute("UPDATE sync_config SET endpoint=?1,enabled=?2,ca_file=?3,namespace=?4,last_attempt=CASE WHEN endpoint=?1 THEN last_attempt ELSE NULL END,last_success=CASE WHEN endpoint=?1 THEN last_success ELSE NULL END,last_error=NULL WHERE singleton=1",params![endpoint,s.enabled,ca_file,namespace]).map_err(db_err)?;
    status(root)
}
fn certificate(path:&str)->Result<reqwest::Certificate,String>{
    let p=Path::new(path);
    let meta=std::fs::metadata(p).map_err(|_|"No se pudo abrir el certificado CA.")?;
    if !meta.is_file()||meta.len()>1024*1024{return Err("El certificado CA debe ser un archivo PEM de hasta 1 MiB.".into());}
    let bytes=std::fs::read(p).map_err(|_|"No se pudo leer el certificado CA.")?;
    reqwest::Certificate::from_pem(&bytes).map_err(|_|"Certificado CA PEM no válido.".into())
}
fn client(c:&Config)->Result<Client,String>{
    let mut builder=Client::builder().connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(12)).redirect(reqwest::redirect::Policy::none()).no_proxy();
    if !c.ca_file.is_empty(){builder=builder.add_root_certificate(certificate(&c.ca_file)?);}
    builder.build().map_err(|_|"No se pudo crear el cliente HTTPS.".into())
}
fn response<T:serde::de::DeserializeOwned>(r:Response)->Result<T,String>{
    let code=r.status();
    if !code.is_success(){return Err(format!("Servidor HTTP {}. Los registros siguen pendientes.",code.as_u16()));}
    let mut bytes=Vec::new();r.take(MAX_RESPONSE+1).read_to_end(&mut bytes).map_err(|_|"Respuesta del servidor interrumpida.")?;
    if bytes.len() as u64>MAX_RESPONSE{return Err("Respuesta del servidor demasiado grande.".into());}
    serde_json::from_slice(&bytes).map_err(|_|"Respuesta de sincronización no compatible.".into())
}
fn network_error(e:reqwest::Error)->String{
    if e.is_timeout(){"Tiempo de espera del servidor agotado; se reintentará.".into()}
    else if e.is_connect(){"No se pudo conectar al servidor o validar su certificado HTTPS.".into()}
    else{"La petición al servidor no se pudo completar.".into()}
}
fn handshake(net:&Client,c:&Config,token:&str)->Result<String,String>{
    let h:Handshake=response(net.get(format!("{}/api/v1/status",c.endpoint)).bearer_auth(token).send().map_err(network_error)?)?;
    if h.service!="windozetrust"||h.protocol!=PROTOCOL||h.namespace_id.is_empty()||h.namespace_id.len()>128||!h.namespace_id.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){
        return Err("El servidor no implementa el protocolo WindozeTrust v1.".into());
    }Ok(h.namespace_id)
}
fn next_record(conn:&Connection,dest:&str)->Result<Option<Record>,String>{
    let mut q=conn.prepare("SELECT r.sync_id,r.sync_revision,r.device_id,d.manufacturer,d.model,r.firmware,r.kind,r.recorded_at,r.profile_at,r.valid,r.payload,r.telemetry_csv
      FROM records r JOIN devices d ON d.id=r.device_id LEFT JOIN sync_ack a ON a.record_id=r.sync_id AND a.destination=?1
      WHERE a.revision IS NULL OR a.revision<r.sync_revision ORDER BY r.id LIMIT 1").map_err(db_err)?;
    let mut rows=q.query(params![dest]).map_err(db_err)?;
    let Some(row)=rows.next().map_err(db_err)? else{return Ok(None);};
    let kind:String=row.get(6).map_err(db_err)?;
    let valid:bool=row.get(9).map_err(db_err)?;
    let serialized:String=row.get(10).map_err(db_err)?;
    let mut payload:Value=serde_json::from_str(&serialized).map_err(db_err)?;
    let csv:Option<String>=row.get(11).map_err(db_err)?;
    if kind=="battery"{
        if let Some(text)=csv{
            let obj=payload.as_object_mut().ok_or("Informe de batería no válido")?;
            obj.insert("telemetry_csv".into(),Value::String(text));
        }
    }
    Ok(Some(Record{protocol:PROTOCOL,record_id:row.get(0).map_err(db_err)?,revision:row.get(1).map_err(db_err)?,device_id:row.get(2).map_err(db_err)?,manufacturer:row.get(3).map_err(db_err)?,model:row.get(4).map_err(db_err)?,firmware_hash:row.get(5).map_err(db_err)?,kind:kind.clone(),recorded_at:row.get(7).map_err(db_err)?,profile_collected_at:row.get(8).map_err(db_err)?,phase_complete:matches!(kind.as_str(),"profile"|"verification").then_some(valid),payload}))
}
fn ack(conn:&Connection,dest:&str,r:&Record,receipt:&Receipt)->Result<(),String>{
    if !receipt.accepted||receipt.record_id!=r.record_id||receipt.revision!=r.revision||receipt.stored_revision<r.revision{return Err("La confirmación no corresponde al registro enviado; queda pendiente.".into());}
    conn.execute("INSERT INTO sync_ack(destination,record_id,revision) VALUES(?1,?2,?3) ON CONFLICT(destination,record_id) DO UPDATE SET revision=MAX(revision,excluded.revision)",params![dest,r.record_id,r.revision]).map_err(db_err)?;Ok(())
}
fn upload(conn:&Connection,c:&mut Config)->Result<(),String>{
    let token=load_token(&c.endpoint)?.ok_or("No hay credencial de acceso al servidor.")?;
    upload_authenticated(conn,c,&token)
}
fn upload_authenticated(conn:&Connection,c:&mut Config,token:&str)->Result<(),String>{
    let net=client(c)?;
    c.namespace=handshake(&net,c,token)?;
    conn.execute("UPDATE sync_config SET namespace=?1 WHERE singleton=1",params![c.namespace]).map_err(db_err)?;
    let dest=destination(c);let start=Instant::now();
    for _ in 0..BATCH{
        if start.elapsed()>Duration::from_secs(35){break;}
        let Some(record)=next_record(conn,&dest)? else{break;};
        let reply:Receipt=response(net.post(format!("{}/api/v1/records",c.endpoint)).bearer_auth(token).json(&record).send().map_err(network_error)?)?;
        ack(conn,&dest,&record,&reply)?;
    }Ok(())
}
pub fn run(root:&Path)->Result<Status,String>{
    let conn=device_db::open(root)?;let mut c=config(&conn)?;
    if !c.enabled{return status(root);}
    conn.execute("UPDATE sync_config SET last_attempt=?1 WHERE singleton=1",params![now()]).map_err(db_err)?;
    match upload(&conn,&mut c){
        Ok(())=>{conn.execute("UPDATE sync_config SET last_success=?1,last_error=NULL WHERE singleton=1",params![now()]).map_err(db_err)?;},
        Err(e)=>{conn.execute("UPDATE sync_config SET last_error=?1 WHERE singleton=1",params![e]).map_err(db_err)?;}
    }status(root)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn endpoint_requires_https_except_loopback(){
        assert_eq!(normalize("https://server.example/sub/").unwrap(),"https://server.example/sub");
        assert!(normalize("https://user:pass@server.example").is_err());
        assert!(normalize("http://192.168.1.50:8080").is_err());
        assert!(normalize("http://127.0.0.1:8080").is_ok());
        assert!(normalize("https://server.example/?token=x").is_err());
    }
    #[test]fn localhost_protocol_roundtrip(){
        use std::{io::{BufRead,BufReader,Write},net::TcpListener,thread};
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint=format!("http://{}",listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let server=thread::spawn(move||{
            for step in 0..2{
                let began=Instant::now();
                let mut stream=loop{match listener.accept(){Ok((s,_))=>break s,Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&began.elapsed()<Duration::from_secs(8)=>thread::sleep(Duration::from_millis(10)),Err(e)=>panic!("mock server: {e}")}};
                // Accepted sockets may inherit the listener’s non-blocking mode on Windows.
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut reader=BufReader::new(&mut stream);let mut line=String::new();reader.read_line(&mut line).unwrap();
                assert!(line.starts_with(if step==0{"GET /api/v1/status "}else{"POST /api/v1/records "}));
                let mut length=0usize;let mut authorized=false;
                loop{line.clear();if reader.read_line(&mut line).unwrap()==0||line.trim().is_empty(){break;}
                    if let Some((key,value))=line.split_once(':'){if key.eq_ignore_ascii_case("content-length"){length=value.trim().parse().unwrap();}if key.eq_ignore_ascii_case("authorization"){authorized=value.trim()=="Bearer test-token";}}
                }
                assert!(authorized);
                let mut body=vec![0;length];reader.read_exact(&mut body).unwrap();
                let reply=if step==0{serde_json::json!({"service":"windozetrust","protocol":1,"namespace_id":"fixture"})}
                    else{let v:Value=serde_json::from_slice(&body).unwrap();assert_eq!(v["kind"],"security");assert_eq!(v["payload"]["privacy"]["score"],42);serde_json::json!({"accepted":true,"record_id":v["record_id"],"revision":v["revision"],"stored_revision":v["revision"]})};
                let bytes=serde_json::to_vec(&reply).unwrap();drop(reader);
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len()).unwrap();stream.write_all(&bytes).unwrap();
            }
        });
        let dir=tempfile::tempdir().unwrap();let db=device_db::open(dir.path()).unwrap();
        db.execute("INSERT INTO devices VALUES('dev','OEM','Model','date')",[]).unwrap();
        db.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,payload) VALUES('dev','fw','security','2026-01-01',?1)",params![r#"{"privacy":{"score":42}}"#]).unwrap();
        let mut c=config(&db).unwrap();c.endpoint=endpoint;
        upload_authenticated(&db,&mut c,"test-token").unwrap();assert_eq!(c.namespace,"fixture");assert_eq!(pending(&db,&destination(&c)).unwrap(),0);
        server.join().unwrap();
    }
    #[test]fn battery_csv_added_to_pending_revision(){
        let dir=tempfile::tempdir().unwrap();let db=device_db::open(dir.path()).unwrap();
        db.execute("INSERT INTO devices VALUES('dev','OEM','Model','date')",[]).unwrap();
        db.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,payload) VALUES('dev','fw','battery','2026-01-01','{}')",[]).unwrap();
        let first=next_record(&db,"server").unwrap().unwrap();
        assert!(first.payload.get("telemetry_csv").is_none());
        let receipt=Receipt{accepted:true,record_id:first.record_id.clone(),revision:1,stored_revision:1};
        ack(&db,"server",&first,&receipt).unwrap();
        let text="utc,elapsed_s\r\nfirst,0\r\nlast,5\r\n";
        db.execute("UPDATE records SET telemetry_csv=?1",params![text]).unwrap();
        let next=next_record(&db,"server").unwrap().unwrap();
        assert_eq!(next.record_id,first.record_id);assert_eq!(next.revision,2);
        assert_eq!(next.payload["telemetry_csv"].as_str(),Some(text));
        let wire=serde_json::to_string(&next).unwrap();
        let decoded:Value=serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded["payload"]["telemetry_csv"].as_str(),Some(text));
    }
    #[test]fn durable_queue_revisions_and_destinations(){
        let dir=tempfile::tempdir().unwrap();
        let db=device_db::open(dir.path()).unwrap();
        db.execute("INSERT INTO devices VALUES('dev','OEM','Model','date')",[]).unwrap();
        db.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,profile_at,valid,payload) VALUES('dev','fw','verification','2026-01-01','profile',0,'{}')",[]).unwrap();
        let first=next_record(&db,"server-a").unwrap().unwrap();assert_eq!(first.revision,1);assert_eq!(first.record_id.len(),32);
        let bad=Receipt{accepted:true,record_id:"other".into(),revision:1,stored_revision:1};assert!(ack(&db,"server-a",&first,&bad).is_err());
        let good=Receipt{accepted:true,record_id:first.record_id.clone(),revision:1,stored_revision:1};ack(&db,"server-a",&first,&good).unwrap();
        assert_eq!(pending(&db,"server-a").unwrap(),0);assert_eq!(pending(&db,"server-b").unwrap(),1);
        db.execute("UPDATE records SET payload='{\"complete\":true}',valid=1",[]).unwrap();drop(db);
        let db=device_db::open(dir.path()).unwrap();let next=next_record(&db,"server-a").unwrap().unwrap();
        assert_eq!(next.record_id,first.record_id);assert_eq!(next.revision,2);assert_eq!(next.phase_complete,Some(true));
        ack(&db,"server-a",&first,&good).unwrap();assert_eq!(pending(&db,"server-a").unwrap(),1);
        let receipt=Receipt{accepted:true,record_id:next.record_id.clone(),revision:2,stored_revision:2};ack(&db,"server-a",&next,&receipt).unwrap();assert_eq!(pending(&db,"server-a").unwrap(),0);
    }
}
