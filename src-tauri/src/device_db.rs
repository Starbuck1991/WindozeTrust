//! Local, versioned audit database. Raw hardware serial numbers are never stored.
use crate::adb;
use rusqlite::{Connection,OptionalExtension,params};
use serde::Serialize;
use serde_json::Value;
use sha2::{Sha256,Digest};
use std::{path::Path,time::Duration};

#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Identity{pub key:String,pub firmware:String,pub model:String,pub manufacturer:String}
impl Identity{pub fn token(&self)->String{digest(&format!("{}\0{}",self.key,self.firmware))}}
fn digest(s:&str)->String{format!("{:x}",Sha256::digest(s.as_bytes()))}
fn valid_serial(s:&str)->bool{
    let l=s.to_ascii_lowercase();
    (4..=128).contains(&s.len())&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b))&&
        !matches!(l.as_str(),"unknown"|"null"|"none"|"0123456789abcdef"|"0123456789"|"1234567890"|"123456789"|"default"|"android"|"serialno"|"abcdef"|"ffffffff"|"notavailable")&&
        !l.starts_with("emulator-")&&!l.contains("_adb-tls")&&!l.ends_with(".local")&&
        s.chars().any(|c|!c.eq_ignore_ascii_case(&s.chars().next().unwrap_or('0')))&&l.parse::<std::net::IpAddr>().is_err()
}
fn identity_from(serial:&str,boot:&str,prop:&str,manufacturer:&str,model:&str,product:&str,fingerprint:&str)->Option<Identity>{
    // Do not infer identity from IP, transport ID, model, or a Wi-Fi pairing name.
    let hardware=[boot,prop,serial].into_iter().find(|s|valid_serial(s))?;
    if manufacturer.trim().is_empty()||product.trim().is_empty(){return None;}
    let key=digest(&format!("windozetrust-device-v1\0{}\0{}\0{}",manufacturer.trim().to_ascii_lowercase(),product.trim().to_ascii_lowercase(),hardware));
    let firmware=if fingerprint.trim().is_empty(){"unknown".into()}else{digest(fingerprint.trim())};
    Some(Identity{key,firmware,model:model.trim().to_owned(),manufacturer:manufacturer.trim().to_owned()})
}
pub fn identify(path:&str,serial:&str)->Result<Option<Identity>,String>{identify_with_transport(path,serial,true)}
// Discovery must use a real device property, never a transport alias.
pub fn identify_physical(path:&str,serial:&str)->Result<Option<Identity>,String>{identify_with_transport(path,serial,false)}
fn identify_with_transport(path:&str,serial:&str,allow_transport:bool)->Result<Option<Identity>,String>{
    if serial.is_empty(){return Ok(None);}
    let cmd="for k in ro.boot.serialno ro.serialno ro.product.manufacturer ro.product.model ro.product.device ro.build.fingerprint; do printf '%s=' \"$k\"; getprop \"$k\"; done";
    let (code,out,_)=adb::capture(if path.is_empty(){"adb"}else{path},&["-s",serial,"shell",cmd],Duration::from_secs(8))?;
    if code!=0{return Err("No se pudo identificar el terminal autorizado.".into());}
    let get=|key:&str|out.lines().find_map(|l|{let(k,v)=l.split_once('=')?;(k==key).then_some(v.trim())}).unwrap_or("");
    Ok(identity_from(if allow_transport{serial}else{""},get("ro.boot.serialno"),get("ro.serialno"),get("ro.product.manufacturer"),get("ro.product.model"),get("ro.product.device"),get("ro.build.fingerprint")))
}
fn now()->String{chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis,true)}
fn err(e:impl std::fmt::Display)->String{format!("Base de datos de auditorías: {e}")}
pub fn open(root:&Path)->Result<Connection,String>{
    std::fs::create_dir_all(root).map_err(err)?;
    let mut conn=Connection::open(root.join("device-audits.sqlite3")).map_err(err)?;
    conn.busy_timeout(Duration::from_secs(8)).map_err(err)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
      CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, manufacturer TEXT NOT NULL, model TEXT NOT NULL, last_seen TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS app_display_metadata(device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, firmware TEXT NOT NULL, android_user TEXT NOT NULL, package TEXT NOT NULL, observed_at TEXT NOT NULL, name TEXT, icon_png_base64 TEXT, PRIMARY KEY(device_id,firmware,android_user,package));
      CREATE TABLE IF NOT EXISTS records(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id), firmware TEXT NOT NULL, kind TEXT NOT NULL, recorded_at TEXT NOT NULL, profile_at TEXT, valid INTEGER NOT NULL DEFAULT 0, payload TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS records_device_kind ON records(device_id,kind,id DESC);
      CREATE INDEX IF NOT EXISTS records_phase ON records(device_id,firmware,kind,profile_at);
      CREATE UNIQUE INDEX IF NOT EXISTS profile_once ON records(device_id,firmware,profile_at) WHERE kind='profile';
      CREATE UNIQUE INDEX IF NOT EXISTS verification_once ON records(device_id,firmware,profile_at) WHERE kind='verification';").map_err(err)?;
    // Migrate old databases transactionally. IDs survive restarts/exports and
    // revisions advance even when a phase-2 checkpoint updates an existing row.
    {
        let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(err)?;
        let columns={let mut st=tx.prepare("PRAGMA table_info(records)").map_err(err)?;let rows=st.query_map([],|r|r.get::<_,String>(1)).map_err(err)?;rows.collect::<Result<Vec<_>,_>>().map_err(err)?};
        if !columns.iter().any(|c|c=="sync_id"){tx.execute_batch("ALTER TABLE records ADD COLUMN sync_id TEXT;").map_err(err)?;}
        if !columns.iter().any(|c|c=="sync_revision"){tx.execute_batch("ALTER TABLE records ADD COLUMN sync_revision INTEGER NOT NULL DEFAULT 1;").map_err(err)?;}
        if !columns.iter().any(|c|c=="telemetry_csv"){tx.execute_batch("ALTER TABLE records ADD COLUMN telemetry_csv TEXT;").map_err(err)?;}
        tx.execute_batch("UPDATE records SET sync_id=lower(hex(randomblob(16))) WHERE sync_id IS NULL;
          CREATE UNIQUE INDEX IF NOT EXISTS records_sync_id ON records(sync_id);
          CREATE TRIGGER IF NOT EXISTS records_sync_insert AFTER INSERT ON records WHEN NEW.sync_id IS NULL BEGIN
            UPDATE records SET sync_id=lower(hex(randomblob(16))) WHERE id=NEW.id;
          END;
          CREATE TRIGGER IF NOT EXISTS records_sync_update AFTER UPDATE OF recorded_at,valid,payload ON records
          WHEN OLD.recorded_at IS NOT NEW.recorded_at OR OLD.valid IS NOT NEW.valid OR OLD.payload IS NOT NEW.payload
          BEGIN UPDATE records SET sync_revision=OLD.sync_revision+1 WHERE id=NEW.id; END;
          CREATE TRIGGER IF NOT EXISTS records_sync_csv AFTER UPDATE OF telemetry_csv ON records
          WHEN OLD.telemetry_csv IS NOT NEW.telemetry_csv AND NEW.sync_revision=OLD.sync_revision
          BEGIN UPDATE records SET sync_revision=OLD.sync_revision+1 WHERE id=NEW.id; END;
          CREATE TRIGGER IF NOT EXISTS devices_sync_metadata AFTER UPDATE OF manufacturer,model ON devices
          WHEN OLD.manufacturer IS NOT NEW.manufacturer OR OLD.model IS NOT NEW.model
          BEGIN UPDATE records SET sync_revision=sync_revision+1 WHERE device_id=NEW.id; END;
          CREATE TABLE IF NOT EXISTS sync_config(singleton INTEGER PRIMARY KEY CHECK(singleton=1), endpoint TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 0, ca_file TEXT NOT NULL DEFAULT '', namespace TEXT NOT NULL DEFAULT '', last_attempt TEXT, last_success TEXT, last_error TEXT);
          INSERT OR IGNORE INTO sync_config(singleton) VALUES(1);
          CREATE TABLE IF NOT EXISTS sync_ack(destination TEXT NOT NULL, record_id TEXT NOT NULL REFERENCES records(sync_id), revision INTEGER NOT NULL, PRIMARY KEY(destination,record_id));").map_err(err)?;
        tx.commit().map_err(err)?;
    }
    Ok(conn)
}
fn touch(conn:&Connection,id:&Identity)->Result<(),String>{
    conn.execute("INSERT INTO devices(id,manufacturer,model,last_seen) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET manufacturer=excluded.manufacturer,model=excluded.model,last_seen=excluded.last_seen",params![id.key,id.manufacturer,id.model,now()]).map_err(err)?;Ok(())
}
fn json(v:&Value)->Result<String,String>{serde_json::to_string(v).map_err(err)}
fn decode(s:String)->Result<Value,String>{serde_json::from_str(&s).map_err(err)}
fn profile_valid(v:&Value)->bool{
    v["schema"].as_u64()==Some(crate::technical_profile::PROFILE_SCHEMA as u64)&&v["cancelled"].as_bool()==Some(false)&&v["observed_fields"].as_u64().unwrap_or(0)>0&&v["sections"].is_array()&&v["collected_at"].as_str().is_some_and(|s|!s.is_empty())
}
fn put_profile(conn:&Connection,id:&Identity,v:&Value)->Result<(),String>{
    let at=v["collected_at"].as_str().ok_or("Ficha sin fecha de recopilación")?;
    conn.execute("INSERT OR IGNORE INTO records(device_id,firmware,kind,recorded_at,profile_at,valid,payload) VALUES(?1,?2,'profile',?3,?4,?5,?6)",params![id.key,id.firmware,now(),at,profile_valid(v),json(v)?]).map_err(err)?;Ok(())
}
pub fn save_profile(root:&Path,id:&Identity,v:&Value)->Result<(),String>{
    let mut conn=open(root)?;let tx=conn.transaction().map_err(err)?;touch(&tx,id)?;put_profile(&tx,id,v)?;tx.commit().map_err(err)
}
/// Update only the benchmark within the existing inventory. The inventory
/// timestamp is also the foreign reference of the camera/screen verification.
pub fn replace_storage_benchmark(root:&Path,id:&Identity,profile_at:&str,benchmark:&crate::storage_bench::StorageBenchmark)->Result<Value,String>{
    if id.firmware=="unknown"{return Err("No se puede identificar el firmware.".into());}
    let mut conn=open(root)?;let tx=conn.transaction().map_err(err)?;
    let mut v=get_profile(&tx,id,true)?.ok_or("No hay una ficha completa reutilizable.")?;
    if v["collected_at"].as_str()!=Some(profile_at){return Err("La ficha del terminal ha cambiado.".into());}
    let sections=v["sections"].as_array_mut().ok_or("Ficha sin secciones")?;
    let fields=sections.iter_mut().find(|s|s["id"]=="storage").and_then(|s|s["fields"].as_array_mut()).ok_or("Ficha sin sección de almacenamiento")?;
    for (kind,label) in [("seq_read","Lectura secuencial"),("seq_write","Escritura secuencial"),("rand_read","Lectura aleatoria 4 KiB"),("rand_write","Escritura aleatoria 4 KiB")]{
        let key=format!("benchmark_{kind}");let value=benchmark.summary(kind);let status=if value.is_some(){"observed"}else{"unavailable"};
        let field=serde_json::json!({"id":key,"label":label,"source":"WT-STORAGE-1.0 · E/S directa en /data/local/tmp","value":value,"status":status,"note":"Mediana de tres ensayos válidos; latencia media por operación. Consultar resultados individuales en la prueba de almacenamiento."});
        if let Some(old)=fields.iter_mut().find(|f|f["id"].as_str()==Some(key.as_str())){*old=field;}else{fields.push(field);}
    }
    let requested=sections.iter().filter_map(|s|s["fields"].as_array()).map(Vec::len).sum::<usize>();
    let observed=sections.iter().filter_map(|s|s["fields"].as_array()).flatten().filter(|f|!f["value"].is_null()).count();
    let inventory=v["inventory_elapsed_ms"].as_u64().unwrap_or_else(||v["elapsed_ms"].as_u64().unwrap_or(0).saturating_sub(v["storage_benchmark"]["elapsed_ms"].as_u64().unwrap_or(0)));
    v["storage_benchmark"]=serde_json::to_value(benchmark).map_err(err)?;
    v["storage_benchmark_at"]=serde_json::json!(now());
    v["inventory_elapsed_ms"]=serde_json::json!(inventory);
    v["elapsed_ms"]=serde_json::json!(inventory.saturating_add(benchmark.elapsed_ms));
    v["observed_fields"]=serde_json::json!(observed);v["requested_fields"]=serde_json::json!(requested);
    let count=tx.execute("UPDATE records SET payload=?1 WHERE device_id=?2 AND firmware=?3 AND kind='profile' AND profile_at=?4 AND valid=1",params![json(&v)?,id.key,id.firmware,profile_at]).map_err(err)?;
    if count!=1{return Err("No se pudo actualizar la ficha de almacenamiento.".into());}
    tx.commit().map_err(err)?;Ok(v)
}
pub fn save_security(root:&Path,id:&Identity,v:&Value)->Result<(),String>{
    let mut conn=open(root)?;let tx=conn.transaction().map_err(err)?;touch(&tx,id)?;
    let p=&v["technical_profile"];if p.is_object(){put_profile(&tx,id,p)?;}
    tx.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,profile_at,payload) VALUES(?1,?2,'security',?3,?4,?5)",params![id.key,id.firmware,now(),p["collected_at"].as_str(),json(v)?]).map_err(err)?;
    tx.commit().map_err(err)
}
fn historical_user_matches(v:&Value,user:&str)->bool{
    // Reports without an explicit user precede multi-user metadata support.
    v["android_user"].as_str().map_or(user=="0",|u|u==user)
}
fn package_proof(p:&Value)->Option<Vec<String>>{
    if !p["error"].is_null(){return None;}
    let apks=p["apks"].as_array()?;
    if apks.is_empty()||apks.len()>128{return None;}
    let mut hashes=apks.iter().map(|a|{
        if !a["error"].is_null(){return None;}
        a["sha256"].as_str().filter(|s|crate::app_metadata::valid_hash(s)).map(str::to_ascii_lowercase)
    }).collect::<Option<Vec<_>>>()?;
    hashes.sort();Some(hashes)
}
fn needs_metadata(p:&Value)->bool{
    p["metadata"]["name"].as_str().is_none_or(str::is_empty)||p["metadata"]["icon_png_base64"].as_str().is_none_or(str::is_empty)
}
fn metadata_reports(conn:&Connection,id:&Identity)->Result<Vec<i64>,String>{
    let mut st=conn.prepare("SELECT id FROM records WHERE kind='security' AND device_id=?1 ORDER BY id").map_err(err)?;
    let rows=st.query_map([&id.key],|r|r.get(0)).map_err(err)?;
    rows.collect::<Result<Vec<_>,_>>().map_err(err)
}
#[derive(Clone,Debug,Serialize)]
pub struct CurrentMetadata{pub name:Option<String>,pub icon_png_base64:Option<String>,pub observed_at:String}
fn current_metadata(conn:&Connection,id:&Identity,user:&str)->Result<std::collections::BTreeMap<String,CurrentMetadata>,String>{
    let mut stmt=conn.prepare("SELECT package,name,icon_png_base64,observed_at FROM app_display_metadata WHERE device_id=?1 AND firmware=?2 AND android_user=?3").map_err(err)?;
    let rows=stmt.query_map(params![id.key,id.firmware,user],|r|Ok((r.get::<_,String>(0)?,CurrentMetadata{name:r.get(1)?,icon_png_base64:r.get(2)?,observed_at:r.get(3)?}))).map_err(err)?;
    rows.collect::<Result<_,_>>().map_err(err)
}
// Current metadata is for presentation only: it is not exported or synced
// as evidence of the originally audited APKs.
pub fn save_current_metadata(root:&Path,id:&Identity,user:&str,rows:&std::collections::BTreeMap<String,crate::app_metadata::Recovered>)->Result<usize,String>{
    let mut conn=open(root)?;let tx=conn.transaction().map_err(err)?;
    touch(&tx,id)?;
    let at=now();let mut count=0;
    for (name,row) in rows{
        if row.name.is_none()&&row.icon_png_base64.is_none(){continue;}
        tx.execute("INSERT INTO app_display_metadata(device_id,firmware,android_user,package,observed_at,name,icon_png_base64) VALUES(?1,?2,?3,?4,?5,?6,?7)
          ON CONFLICT(device_id,firmware,android_user,package) DO UPDATE SET observed_at=excluded.observed_at,name=excluded.name,icon_png_base64=excluded.icon_png_base64",
          params![id.key,id.firmware,user,name,at,row.name,row.icon_png_base64]).map_err(err)?;
        count+=1;
    }
    tx.commit().map_err(err)?;Ok(count)
}
pub fn metadata_targets(root:&Path,id:&Identity,user:&str)->Result<(std::collections::BTreeSet<String>,std::collections::BTreeSet<String>),String>{
    let conn=open(root)?;let display=current_metadata(&conn,id,user)?;
    let mut repair=std::collections::BTreeSet::new();let mut proof=std::collections::BTreeSet::new();
    let mut latest=std::collections::BTreeSet::new();let mut latest_at=String::new();
    for row in metadata_reports(&conn,id)?{
        let (payload,at):(String,String)=conn.query_row("SELECT payload,recorded_at FROM records WHERE id=?1",[row],|r|Ok((r.get(0)?,r.get(1)?))).map_err(err)?;
        let Ok(report)=decode(payload)else{continue;};
        if !historical_user_matches(&report,user){continue;}
        latest.clear();latest_at=at;
        for key in ["system_packages","third_party_packages"]{
            if let Some(packages)=report[key].as_array(){for p in packages{
                if let Some(name)=p.as_str().filter(|n|crate::app_metadata::valid_package(n)){latest.insert(name.to_owned());}
            }}
        }
        if let Some(packages)=report["analysis"]["packages"].as_array(){
            for p in packages{
                let Some(name)=p["package"].as_str().filter(|n|crate::app_metadata::valid_package(n))else{continue;};
                latest.insert(name.to_owned());
                if !needs_metadata(p){continue;}
                if package_proof(p).is_some(){proof.insert(name.to_owned());repair.insert(name.to_owned());}
                else if display.get(name).is_none_or(|m|m.name.is_none()||m.icon_png_base64.is_none()){repair.insert(name.to_owned());}
            }
        }
        for key in ["app_recommendations","application_exposure"]{
            if let Some(packages)=report[key].as_array(){for p in packages{
                if let Some(name)=p["package"].as_str().filter(|n|crate::app_metadata::valid_package(n)){latest.insert(name.to_owned());}
            }}
        }
    }
    // Prefer Android-rendered icons, even when static PNG metadata exists.
    // Reuse a complete display observation until a new audit/firmware, but
    // incomplete observations are eligible on the next connection.
    repair.extend(latest.into_iter().filter(|n|display.get(n).is_none_or(|m|m.name.is_none()||m.icon_png_base64.is_none()||m.observed_at<latest_at)));
    Ok((repair,proof))
}
fn merge_app_metadata(report:&mut Value,rows:&std::collections::BTreeMap<String,crate::app_metadata::Recovered>,user:&str)->usize{
    if !historical_user_matches(report,user){return 0;}
    let Some(packages)=report["analysis"]["packages"].as_array_mut()else{return 0;};
    let mut count=0;let mut names=std::collections::BTreeMap::new();
    for p in packages{
        if !needs_metadata(p){continue;}
        let Some(row)=p["package"].as_str().and_then(|name|rows.get(name))else{continue;};
        if package_proof(p).as_ref()!=Some(&row.hashes)||row.hashes.is_empty()||(row.name.is_none()&&row.icon_png_base64.is_none()){continue;}
        if !p["metadata"].is_object(){p["metadata"]=serde_json::json!({});}
        let m=p["metadata"].as_object_mut().unwrap();
        let mut fields=Vec::new();
        if m.get("name").and_then(Value::as_str).is_none_or(str::is_empty){
            if let Some(name)=row.name.as_ref(){m.insert("name".into(),Value::String(name.clone()));m.insert("locale".into(),Value::String("es-ES solicitado; reserva Android".into()));fields.push("name");}
        }
        if m.get("icon_png_base64").and_then(Value::as_str).is_none_or(str::is_empty){
            if let Some(icon)=row.icon_png_base64.as_ref(){m.insert("icon_png_base64".into(),Value::String(icon.clone()));fields.push("icon_png_base64");}
        }
        if fields.is_empty(){continue;}
        if !m.contains_key("source")||m["source"].is_null(){m.insert("source".into(),Value::String("android_package_manager_verified_apk".into()));}
        m.insert("recovery".into(),serde_json::json!({"verified":true,"at":now(),"fields":fields,"source":"android_package_manager_verified_apk","user":user}));
        if let Some(name)=m.get("name").and_then(Value::as_str){names.insert(row.package.clone(),name.to_owned());}
        count+=1;
    }
    for key in ["application_exposure","app_recommendations"]{
        if let Some(apps)=report[key].as_array_mut(){for app in apps{
            if app["app_name"].as_str().is_none_or(str::is_empty){
                if let Some(name)=app["package"].as_str().and_then(|p|names.get(p)){app["app_name"]=Value::String(name.clone());}
            }
        }}
    }
    count
}
pub fn apply_recovered_metadata(root:&Path,id:&Identity,user:&str,rows:&std::collections::BTreeMap<String,crate::app_metadata::Recovered>)->Result<(usize,usize),String>{
    let mut conn=open(root)?;let ids=metadata_reports(&conn,id)?;
    let mut reports=0;let mut packages=0;
    for row in ids{
        let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(err)?;
        let payload:Option<String>=tx.query_row("SELECT payload FROM records WHERE id=?1 AND device_id=?2 AND kind='security'",params![row,id.key],|r|r.get(0)).optional().map_err(err)?;
        let Some(payload)=payload else{continue;};
        let Ok(mut report)=decode(payload)else{continue;};
        let n=merge_app_metadata(&mut report,rows,user);
        if n>0{
            tx.execute("UPDATE records SET payload=?1 WHERE id=?2 AND device_id=?3",params![json(&report)?,row,id.key]).map_err(err)?;
            reports+=1;packages+=n;
        }
        tx.commit().map_err(err)?;
    }
    Ok((reports,packages))
}
/// Startup migration: preserve identifiers, dates and raw evidence. The sync
/// trigger increments the revision only when a report actually changes.
#[derive(Clone,Default,Serialize)]
pub struct QuarkRepairSummary{pub repaired:usize,pub errors:Vec<String>}
pub fn repair_quark_history(root:&Path,analyzers:&Path)->Result<QuarkRepairSummary,String>{
    let mut conn=open(root)?;
    let ids={
        let mut st=conn.prepare("SELECT id FROM records WHERE kind='security' AND instr(payload,'reglas revisadas coinciden con la definición local')>0 ORDER BY id").map_err(err)?;
        let rows=st.query_map([],|r|r.get::<_,i64>(0)).map_err(err)?;
        rows.collect::<Result<Vec<_>,_>>().map_err(err)?
    };
    let mut summary=QuarkRepairSummary::default();
    for row in ids{
        let result=(||->Result<bool,String>{
            let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(err)?;
            let payload:Option<String>=tx.query_row("SELECT payload FROM records WHERE id=?1 AND kind='security'",params![row],|r|r.get(0)).optional().map_err(err)?;
            let Some(payload)=payload else{return Ok(false);};
            let mut report=decode(payload)?;
            if !crate::audit::needs_quark_repair(&report){return Ok(false);}
            let changed=crate::audit::recalculate_quark(&mut report,analyzers)?;
            if changed{tx.execute("UPDATE records SET payload=?1 WHERE id=?2 AND kind='security'",params![json(&report)?,row]).map_err(err)?;}
            tx.commit().map_err(err)?;
            Ok(changed)
        })();
        match result{Ok(true)=>summary.repaired+=1,Ok(false)=>{},Err(e)=>summary.errors.push(format!("Registro {row}: {e}"))}
    }
    Ok(summary)
}
/// Preserve the original UTF-8 bytes (including line endings). Validation
/// ensures that we attach the complete telemetry of this particular run.
pub fn validate_battery_csv(v:&Value,text:&str)->Result<(),String>{
    let expected=v["sample_count"].as_u64().filter(|n|*n>0).ok_or("Informe sin muestras de batería")?;
    let first=v["first_sample"]["utc"].as_str().ok_or("Informe sin primera muestra")?;
    let last=v["last_sample"]["utc"].as_str().ok_or("Informe sin última muestra")?;
    let mut reader=csv::Reader::from_reader(text.as_bytes());
    let utc=reader.headers().map_err(err)?.iter().position(|h|h=="utc").ok_or("CSV sin columna utc")?;
    let mut count=0u64;let mut final_utc=String::new();
    for row in reader.records(){
        let row=row.map_err(err)?;
        let timestamp=row.get(utc).ok_or("CSV sin marca temporal")?;
        if timestamp.is_empty()||(count==0&&timestamp!=first){return Err("La primera muestra o una fecha del CSV no coincide".into());}
        count+=1;final_utc.clear();final_utc.push_str(timestamp);
    }
    if count!=expected||final_utc!=last{return Err("El CSV no coincide con el número de muestras o la fecha final del informe".into());}
    Ok(())
}
pub fn read_battery_csv_file(v:&Value)->Result<String,String>{
    let path=Path::new(v["csv_path"].as_str().ok_or("Informe sin ruta de telemetría")?);
    if path.file_name().and_then(|p|p.to_str())!=Some("telemetria.csv"){return Err("Nombre de archivo CSV inesperado".into());}
    let text=std::fs::read_to_string(path).map_err(err)?;
    validate_battery_csv(v,&text)?;
    Ok(text)
}
pub fn save_battery(root:&Path,id:&Identity,v:&Value,csv:Option<&str>)->Result<(),String>{
    let mut conn=open(root)?;let tx=conn.transaction().map_err(err)?;touch(&tx,id)?;
    tx.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,valid,payload,telemetry_csv) VALUES(?1,?2,'battery',?3,?4,?5,?6)",params![id.key,id.firmware,now(),v["reason"].as_str()==Some("Objetivo alcanzado"),json(v)?,csv]).map_err(err)?;
    tx.commit().map_err(err)
}
pub fn read_record_with_csv(root:&Path,id:&Identity,row:i64)->Result<(Value,Option<String>),String>{
    let conn=open(root)?;
    let (kind,at,payload,csv):(String,String,String,Option<String>)=conn.query_row("SELECT kind,recorded_at,payload,telemetry_csv FROM records WHERE id=?1 AND device_id=?2",params![row,id.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(err)?.ok_or("Registro no encontrado para este terminal")?;
    Ok((serde_json::json!({"kind":kind,"recorded_at":at,"result":decode(payload)?}),csv))
}
fn get_profile(conn:&Connection,id:&Identity,complete:bool)->Result<Option<Value>,String>{
    // Without a known build fingerprint we keep historical records but never silently reuse them.
    if id.firmware=="unknown"{return Ok(None);}
    let sql=if complete{"SELECT payload FROM records WHERE device_id=?1 AND firmware=?2 AND kind='profile' AND valid=1 ORDER BY id DESC"}else{"SELECT payload FROM records WHERE device_id=?1 AND firmware=?2 AND kind='profile' ORDER BY valid DESC,id DESC"};
    let mut stmt=conn.prepare(sql).map_err(err)?;
    let rows=stmt.query_map(params![id.key,id.firmware],|r|r.get::<_,String>(0)).map_err(err)?;
    for row in rows{let v=decode(row.map_err(err)?)?;if v["schema"].as_u64()!=Some(crate::technical_profile::PROFILE_SCHEMA as u64){continue;}if !complete||profile_valid(&v){return Ok(Some(v));}}Ok(None)
}
pub fn reusable(root:&Path,id:&Identity)->Result<Option<Value>,String>{get_profile(&open(root)?,id,true)}
pub fn save_verification(root:&Path,id:&Identity,v:&Value)->Result<(),String>{
    let at=v["profile_collected_at"].as_str().ok_or("Verificación sin referencia a la fase 1")?;
    let timestamp=v["completed_at"].as_str().ok_or("Verificación sin fecha")?;
    if v["schema"].as_u64()!=Some(1)||!v["entries"].is_array(){return Err("Formato de verificación no válido".into());}
    let mut conn=open(root)?;let tx=conn.transaction().map_err(err)?;touch(&tx,id)?;
    let exists:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE device_id=?1 AND firmware=?2 AND kind='profile' AND profile_at=?3 AND valid=1)",params![id.key,id.firmware,at],|r|r.get(0)).map_err(err)?;
    if !exists{return Err("No existe la fase 1 correspondiente a este terminal y firmware".into());}
    // Checkpoints replace only the same phase-2 record; older firmware/profile records remain intact.
    let current:Option<(i64,String)>=tx.query_row("SELECT id,payload FROM records WHERE device_id=?1 AND firmware=?2 AND kind='verification' AND profile_at=?3",params![id.key,id.firmware,at],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(err)?;
    if let Some((row,old))=current{
        let old=decode(old)?;
        let prior=old["completed_at"].as_str().unwrap_or("");
        if prior<timestamp||prior==timestamp&&(!old["complete"].as_bool().unwrap_or(false)||v["complete"].as_bool().unwrap_or(false)){
            tx.execute("UPDATE records SET recorded_at=?1,payload=?2,valid=?3 WHERE id=?4",params![now(),json(v)?,v["complete"].as_bool().unwrap_or(false),row]).map_err(err)?;
        }
    }else{
        tx.execute("INSERT INTO records(device_id,firmware,kind,recorded_at,profile_at,valid,payload) VALUES(?1,?2,'verification',?3,?4,?5,?6)",params![id.key,id.firmware,now(),at,v["complete"].as_bool().unwrap_or(false),json(v)?]).map_err(err)?;
    }
    tx.commit().map_err(err)
}
#[derive(Serialize)]
pub struct RecordSummary{pub id:i64,pub kind:String,pub recorded_at:String,pub current_firmware:bool,pub complete:bool,pub battery_sample_count:Option<u64>}
#[derive(Serialize,Default)]
pub struct History{pub current_app_metadata:std::collections::BTreeMap<String,CurrentMetadata>,pub system_app_uninstall_allowed:Option<bool>,pub device_key:Option<String>,pub token:Option<String>,pub profile:Option<Value>,pub verification:Option<Value>,pub report:Option<Value>,pub report_at:Option<String>,pub report_current_firmware:bool,pub records:Vec<RecordSummary>,pub warning:Option<String>}
pub fn history(root:&Path,id:&Identity)->Result<History,String>{
    let conn=open(root)?;touch(&conn,id)?;
    let profile=get_profile(&conn,id,false)?;
    let verification=if let Some(at)=profile.as_ref().and_then(|v|v["collected_at"].as_str()){
        conn.query_row("SELECT payload FROM records WHERE device_id=?1 AND firmware=?2 AND kind='verification' AND profile_at=?3",params![id.key,id.firmware,at],|r|r.get::<_,String>(0)).optional().map_err(err)?.map(decode).transpose()?
    }else{None};
    let recent:Option<(String,String,String)>=conn.query_row("SELECT payload,recorded_at,firmware FROM records WHERE device_id=?1 AND kind='security' ORDER BY id DESC LIMIT 1",params![id.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(err)?;
    let (report,report_at,report_current_firmware)=match recent{Some((v,at,fw))=>(Some(decode(v)?),Some(at),fw==id.firmware&&fw!="unknown"),None=>(None,None,false)};
    let mut stmt=conn.prepare("SELECT id,kind,recorded_at,firmware,valid,CASE WHEN kind='battery' THEN json_extract(payload,'$.sample_count') END FROM records WHERE device_id=?1 ORDER BY id DESC").map_err(err)?;
    let records=stmt.query_map(params![id.key],|r|{let fw:String=r.get(3)?;Ok(RecordSummary{id:r.get(0)?,kind:r.get(1)?,recorded_at:r.get(2)?,current_firmware:fw==id.firmware&&fw!="unknown",complete:r.get(4)?,battery_sample_count:r.get(5)?})}).map_err(err)?.collect::<Result<Vec<_>,_>>().map_err(err)?;
    let current_app_metadata=if let Some(v)=report.as_ref(){current_metadata(&conn,id,v["android_user"].as_str().unwrap_or("0"))?}else{Default::default()};
    Ok(History{current_app_metadata,system_app_uninstall_allowed:None,device_key:Some(id.key.clone()),token:Some(id.token()),profile,verification,report,report_at,report_current_firmware,records,warning:(id.firmware=="unknown").then(||"No se pudo identificar la compilación Android; no se reutilizan automáticamente fichas anteriores.".into())})
}
#[derive(Serialize)]
pub struct SavedDevice{pub key:String,pub manufacturer:String,pub model:String,pub last_seen:String,pub records:Vec<RecordSummary>}
pub fn saved_devices(root:&Path)->Result<Vec<SavedDevice>,String>{
    let conn=open(root)?;
    let mut devices=conn.prepare("SELECT id,manufacturer,model,last_seen FROM devices WHERE EXISTS(SELECT 1 FROM records WHERE device_id=devices.id) ORDER BY last_seen DESC").map_err(err)?;
    let rows=devices.query_map([],|r|Ok(SavedDevice{key:r.get(0)?,manufacturer:r.get(1)?,model:r.get(2)?,last_seen:r.get(3)?,records:Vec::new()})).map_err(err)?;
    let mut records=conn.prepare("SELECT id,kind,recorded_at,valid,CASE WHEN kind='battery' THEN json_extract(payload,'$.sample_count') END FROM records WHERE device_id=?1 ORDER BY id DESC").map_err(err)?;
    let mut result=Vec::new();
    for row in rows{
        let mut device=row.map_err(err)?;
        device.records=records.query_map(params![device.key],|r|Ok(RecordSummary{id:r.get(0)?,kind:r.get(1)?,recorded_at:r.get(2)?,current_firmware:false,complete:r.get(3)?,battery_sample_count:r.get(4)?})).map_err(err)?.collect::<Result<Vec<_>,_>>().map_err(err)?;
        result.push(device);
    }
    Ok(result)
}
/// Only previous tests of this physical terminal and exact known firmware.
pub fn recent_battery_reports(root:&Path,id:&Identity)->Result<Vec<Value>,String>{
    if id.firmware=="unknown"{return Ok(Vec::new());}
    let conn=open(root)?;
    let mut stmt=conn.prepare("SELECT payload FROM records WHERE device_id=?1 AND firmware=?2 AND kind='battery' ORDER BY id DESC LIMIT 10").map_err(err)?;
    let rows=stmt.query_map(params![id.key,id.firmware],|r|r.get::<_,String>(0)).map_err(err)?;
    let mut out=Vec::new();
    for row in rows{out.push(decode(row.map_err(err)?)?);}
    Ok(out)
}
pub fn saved_identity(root:&Path,key:&str)->Result<Identity,String>{
    let conn=open(root)?;
    conn.query_row("SELECT id,manufacturer,model FROM devices WHERE id=?1",params![key],|r|Ok(Identity{key:r.get(0)?,manufacturer:r.get(1)?,model:r.get(2)?,firmware:"unknown".into()})).optional().map_err(err)?.ok_or("Terminal no encontrado en la base de datos".into())
}
/// Forget all local audit records for exactly this physical device, across
/// firmware versions. The remote replication API has no deletion operation.
pub fn delete_device_history(root:&Path,id:&Identity)->Result<usize,String>{
    let mut conn=open(root)?;
    let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(err)?;
    // Acknowledgements reference sync_id, without ON DELETE CASCADE.
    tx.execute("DELETE FROM sync_ack WHERE record_id IN (SELECT sync_id FROM records WHERE device_id=?1)",params![id.key]).map_err(err)?;
    let count=tx.execute("DELETE FROM records WHERE device_id=?1",params![id.key]).map_err(err)?;
    tx.execute("DELETE FROM devices WHERE id=?1",params![id.key]).map_err(err)?;
    tx.commit().map_err(err)?;
    Ok(count)
}
pub fn read_record(root:&Path,id:&Identity,row:i64)->Result<Value,String>{
    let conn=open(root)?;
    let (kind,at,payload):(String,String,String)=conn.query_row("SELECT kind,recorded_at,payload FROM records WHERE id=?1 AND device_id=?2",params![row,id.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(err)?.ok_or("Registro no encontrado para este terminal")?;
    Ok(serde_json::json!({"kind":kind,"recorded_at":at,"result":decode(payload)?}))
}
#[cfg(test)]
mod tests{
    use super::*;
    fn id(s:&str,fw:&str)->Identity{identity_from(s,s,s,"OUKITEL","P6 Plus","P6","").map(|mut i|{i.firmware=fw.into();i}).unwrap()}
    fn profile(at:&str,cancelled:bool)->Value{serde_json::json!({"schema":crate::technical_profile::PROFILE_SCHEMA,"collected_at":at,"cancelled":cancelled,"observed_fields":5,"sections":[]})}
    #[test]fn storage_repeat_preserves_inventory_and_camera_record(){
        let tmp=tempfile::tempdir().unwrap();let device=id("ABC12345","fw1");
        let mut p=profile("2026-01-01T00:00:00Z",false);
        p["inventory_elapsed_ms"]=serde_json::json!(1000);
        p["sections"]=serde_json::json!([{"id":"storage","fields":[{"id":"chip","value":"UFS"},{"id":"benchmark_seq_read","value":"old"}]},{"id":"cpu","fields":[{"id":"model","value":"ARM"}]}]);
        save_profile(tmp.path(),&device,&p).unwrap();
        let verification=serde_json::json!({"schema":1,"profile_collected_at":p["collected_at"],"completed_at":"2026-01-01T01:00:00Z","entries":[],"complete":true});
        save_verification(tmp.path(),&device,&verification).unwrap();
        let b=crate::storage_bench::run("","",None,&std::sync::atomic::AtomicBool::new(false));
        assert!(replace_storage_benchmark(tmp.path(),&device,"wrong",&b).is_err());
        let next=replace_storage_benchmark(tmp.path(),&device,p["collected_at"].as_str().unwrap(),&b).unwrap();
        assert_eq!(next["collected_at"],p["collected_at"]);
        assert_eq!(next["inventory_elapsed_ms"],p["inventory_elapsed_ms"]);
        assert_eq!(next["sections"][1],p["sections"][1]);
        assert_eq!(next["sections"][0]["fields"][0],p["sections"][0]["fields"][0]);
        assert!(next["sections"][0]["fields"][1]["value"].is_null());
        let h=history(tmp.path(),&device).unwrap();
        assert_eq!(h.verification,Some(verification));assert_eq!(h.profile,Some(next));assert_eq!(h.records.len(),2);
        let conn=open(tmp.path()).unwrap();
        let rev:i64=conn.query_row("SELECT sync_revision FROM records WHERE kind='profile'",[],|r|r.get(0)).unwrap();
        assert_eq!(rev,2);
    }
    #[test]fn metadata_enrichment_requires_exact_apks_and_preserves_audit(){
        let tmp=tempfile::tempdir().unwrap();let device=id("ABC12345","fw1");
        let hash="a".repeat(64);
        let report=serde_json::json!({"analysis":{"packages":[{"package":"com.test","apks":[{"sha256":hash}]}]},
            "security":{"score":18},"privacy":{"score":38},"application_exposure":[{"package":"com.test"}],"app_recommendations":[{"package":"com.test"}]});
        save_security(tmp.path(),&device,&report).unwrap();
        let conn=open(tmp.path()).unwrap();
        let original:(i64,String,i64,String)=conn.query_row("SELECT id,sync_id,sync_revision,recorded_at FROM records",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        let mut rows=std::collections::BTreeMap::from([("com.test".to_owned(),crate::app_metadata::Recovered{package:"com.test".into(),hashes:vec!["b".repeat(64)],name:Some("Test".into()),icon_png_base64:None,warnings:vec![]})]);
        assert_eq!(apply_recovered_metadata(tmp.path(),&device,"0",&rows).unwrap(),(0,0));
        rows.get_mut("com.test").unwrap().hashes=vec!["a".repeat(64)];
        assert_eq!(apply_recovered_metadata(tmp.path(),&device,"10",&rows).unwrap(),(0,0));
        assert_eq!(metadata_targets(tmp.path(),&device,"0").unwrap().0.len(),1);
        assert_eq!(apply_recovered_metadata(tmp.path(),&device,"0",&rows).unwrap(),(1,1));
        assert_eq!(apply_recovered_metadata(tmp.path(),&device,"0",&rows).unwrap(),(0,0));
        let current:(i64,String,i64,String)=conn.query_row("SELECT id,sync_id,sync_revision,recorded_at FROM records",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(current,(original.0,original.1,original.2+1,original.3));
        let migrated=read_record(tmp.path(),&device,original.0).unwrap();
        assert_eq!(migrated["result"]["security"],report["security"]);
        assert_eq!(migrated["result"]["privacy"],report["privacy"]);
        assert_eq!(migrated["result"]["app_recommendations"][0]["app_name"],"Test");
        // A historical recovery of only the name must not suppress the icon retry.
        assert!(metadata_targets(tmp.path(),&device,"0").unwrap().0.contains("com.test"));
        let different=rows.get_mut("com.test").unwrap();different.hashes=vec!["b".repeat(64)];different.icon_png_base64=Some("iVBORw0KGgo".into());
        assert_eq!(save_current_metadata(tmp.path(),&device,"0",&rows).unwrap(),1);
        assert_eq!(apply_recovered_metadata(tmp.path(),&device,"0",&rows).unwrap(),(0,0));
        let history=history(tmp.path(),&device).unwrap();
        assert!(history.current_app_metadata["com.test"].icon_png_base64.is_some());
        assert!(history.report.unwrap()["analysis"]["packages"][0]["metadata"]["icon_png_base64"].is_null());
        assert_eq!(delete_device_history(tmp.path(),&device).unwrap(),1);
        assert!(current_metadata(&conn,&device,"0").unwrap().is_empty());
    }
    #[test]fn telemetry_persists_without_original_file(){
        let tmp=tempfile::tempdir().unwrap();
        let a=id("ABC12345","fw1");let other=id("ABC12346","fw1");
        let csv="utc,elapsed_s,current_ma\r\nfirst,0,500\r\nlast,5,600\r\n";
        let path=tmp.path().join("telemetria.csv");std::fs::write(&path,csv).unwrap();
        let report=serde_json::json!({"sample_count":2,"first_sample":{"utc":"first"},"last_sample":{"utc":"last"},"csv_path":path.to_string_lossy()});
        let original=read_battery_csv_file(&report).unwrap();
        assert_eq!(original,csv);
        assert!(validate_battery_csv(&report,"utc,elapsed_s\nfirst,0\n").is_err());
        assert!(validate_battery_csv(&report,"utc,elapsed_s\nfirst,0\nwrong,5\n").is_err());
        save_battery(tmp.path(),&a,&report,Some(&original)).unwrap();
        std::fs::remove_file(path).unwrap();
        let row=history(tmp.path(),&a).unwrap().records[0].id;
        let (stored,telemetry)=read_record_with_csv(tmp.path(),&a,row).unwrap();
        assert_eq!(stored["result"],report);assert_eq!(telemetry.as_deref(),Some(csv));
        assert!(read_record_with_csv(tmp.path(),&other,row).is_err());
        let conn=open(tmp.path()).unwrap();
        conn.execute("UPDATE records SET telemetry_csv=NULL WHERE id=?1",params![row]).unwrap();
        let revision:u64=conn.query_row("SELECT sync_revision FROM records WHERE id=?1",params![row],|r|r.get(0)).unwrap();
        assert_eq!(revision,2);
        conn.execute("UPDATE records SET telemetry_csv=?1,sync_revision=sync_revision+1 WHERE id=?2",params![csv,row]).unwrap();
        let revision:u64=conn.query_row("SELECT sync_revision FROM records WHERE id=?1",params![row],|r|r.get(0)).unwrap();
        assert_eq!(revision,3);
    }
    #[test]fn identity_ignores_transport_and_distinguishes_devices(){
        let a=identity_from("192.168.1.4:5555","ABC12345","","OEM","Phone","p","fw").unwrap();
        let b=identity_from("ABC12345","ABC12345","","OEM","Phone","p","fw2").unwrap();
        assert_eq!(a.key,b.key);assert_ne!(a.token(),b.token());
        assert!(identity_from("192.168.1.4:5555","unknown","","OEM","Phone","p","fw").is_none());
        assert_ne!(a.key,identity_from("ABC12346","ABC12346","","OEM","Phone","p","fw").unwrap().key);
    }
    #[test]fn delete_history_only_for_selected_physical_device(){
        let tmp=tempfile::tempdir().unwrap();
        let a=id("ABC12345","fw1");let changed=id("ABC12345","fw2");let b=id("ABC12346","fw1");
        save_profile(tmp.path(),&a,&profile("first",false)).unwrap();
        save_profile(tmp.path(),&changed,&profile("second",false)).unwrap();
        save_security(tmp.path(),&a,&serde_json::json!({"privacy":{"score":42}})).unwrap();
        save_verification(tmp.path(),&a,&serde_json::json!({"schema":1,"profile_collected_at":"first","completed_at":"2026-01-01","entries":[],"complete":true})).unwrap();
        save_battery(tmp.path(),&a,&serde_json::json!({"metrics":{}}),None).unwrap();
        save_profile(tmp.path(),&b,&profile("other",false)).unwrap();
        let conn=open(tmp.path()).unwrap();
        conn.execute("INSERT INTO sync_ack(destination,record_id,revision) SELECT 'test',sync_id,1 FROM records",[]).unwrap();drop(conn);
        assert_eq!(delete_device_history(tmp.path(),&a).unwrap(),5);
        assert!(history(tmp.path(),&a).unwrap().records.is_empty());
        assert!(history(tmp.path(),&changed).unwrap().records.is_empty());
        assert!(reusable(tmp.path(),&a).unwrap().is_none());
        assert_eq!(history(tmp.path(),&b).unwrap().records.len(),1);
        let conn=open(tmp.path()).unwrap();
        let ack:i64=conn.query_row("SELECT COUNT(*) FROM sync_ack",[],|r|r.get(0)).unwrap();
        assert_eq!(ack,1);
    }
    #[test]fn history_persists_and_separates_firmware_and_terminal(){
        let tmp=tempfile::tempdir().unwrap();let a=id("ABC12345","fw1");let b=id("ABC12346","fw1");let changed=id("ABC12345","fw2");
        let p=profile("first",false);save_profile(tmp.path(),&a,&p).unwrap();
        save_profile(tmp.path(),&a,&profile("cancelled",true)).unwrap();
        assert_eq!(reusable(tmp.path(),&a).unwrap(),Some(p.clone()));
        let v=serde_json::json!({"schema":1,"profile_collected_at":"first","completed_at":"2026-01-01","entries":[],"complete":true});
        save_verification(tmp.path(),&a,&v).unwrap();
        save_security(tmp.path(),&a,&serde_json::json!({"technical_profile":p,"security":{"score":42},"privacy":{"score":33}})).unwrap();
        save_battery(tmp.path(),&a,&serde_json::json!({"metrics":{"capacity":5000}}),None).unwrap();
        save_battery(tmp.path(),&a,&serde_json::json!({"metrics":{"capacity":5100},"reason":"Objetivo alcanzado"}),None).unwrap();
        let h=history(tmp.path(),&a).unwrap();assert_eq!(h.verification,Some(v));assert_eq!(h.report.unwrap()["privacy"]["score"],33);assert_eq!(h.records.len(),6);
        assert!(history(tmp.path(),&b).unwrap().records.is_empty());assert!(reusable(tmp.path(),&changed).unwrap().is_none());assert!(history(tmp.path(),&changed).unwrap().verification.is_none());
        assert!(read_record(tmp.path(),&b,h.records[0].id).is_err());
        let saved=saved_devices(tmp.path()).unwrap();assert_eq!(saved.len(),1);assert_eq!(saved[0].key,a.key);assert_eq!(saved[0].records.iter().filter(|r|r.kind=="battery").count(),2);assert_eq!(saved[0].records.iter().filter(|r|r.kind=="battery"&&r.complete).count(),1);
        let offline=saved_identity(tmp.path(),&a.key).unwrap();assert_eq!(read_record(tmp.path(),&offline,h.records[0].id).unwrap()["kind"],"battery");
        assert_eq!(delete_device_history(tmp.path(),&offline).unwrap(),6);assert!(saved_devices(tmp.path()).unwrap().is_empty());
    }
}
