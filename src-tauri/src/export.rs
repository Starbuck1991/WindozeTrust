use serde::Serialize;
use std::{fs,io::Write,path::{Path,PathBuf}};
#[derive(Serialize)]
pub struct ExportResult { pub path:Option<String>,pub copied:bool,pub errors:Vec<String> }

/// Human-readable name only, not a filesystem path or device identity.
pub fn terminal_label(manufacturer:&str,model:&str)->String{
    let clean=|raw:&str|{
        let mut out=String::new();
        for c in raw.chars().take(120){
            if c.is_alphanumeric(){out.push(c);}else if !out.is_empty()&&!out.ends_with('-'){out.push('-');}
        }
        out.trim_matches('-').to_owned()
    };
    let maker=clean(manufacturer);let model=clean(model);
    let known=|s:&str|!s.is_empty()&&!matches!(s.to_ascii_lowercase().as_str(),"unknown"|"null"|"none"|"desconocido");
    let label=if !known(&model){if known(&maker){maker}else{"Terminal-desconocido".into()}}
    else if !known(&maker)||model.eq_ignore_ascii_case(&maker)||model.to_lowercase().starts_with(&format!("{}-",maker.to_lowercase())){model}
    else{format!("{maker}-{model}")};
    label.chars().take(80).collect::<String>().trim_end_matches('-').to_owned()
}
pub fn report_folder(downloads:&Path,category:&str,terminal:&str)->Result<PathBuf,String>{
    folder_for_date(downloads,category,terminal,&chrono::Local::now().format("%Y-%m-%d").to_string())
}
fn folder_for_date(downloads:&Path,category:&str,terminal:&str,date:&str)->Result<PathBuf,String>{
    if !matches!(category,"Auditoria"|"Bateria"){return Err("Categoría de informe inválida".into());}
    let root=downloads.join("WindozeTrust").join(category);
    fs::create_dir_all(&root).map_err(|e|e.to_string())?;
    let prefix=format!("{}-{date}-",terminal_label("",terminal));
    let mut last=0u32;
    let prefix_lower=prefix.to_lowercase();
    for entry in fs::read_dir(&root).map_err(|e|e.to_string())?{
        let entry=entry.map_err(|e|e.to_string())?;
        let name=entry.file_name();let name=name.to_string_lossy().to_lowercase();
        if let Some(n)=name.strip_prefix(prefix_lower.as_str()).and_then(|v|v.parse::<u32>().ok()){last=last.max(n);}
    }
    loop{
        last=last.checked_add(1).ok_or("Secuencia de informes agotada")?;
        let folder=root.join(format!("{prefix}{last:02}"));
        match fs::create_dir(&folder){
            Ok(())=>return Ok(folder),
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>continue,
            Err(e)=>return Err(e.to_string()),
        }
    }
}
pub fn save(downloads:&Path,category:&str,terminal:&str,json:&str)->Result<String,String>{
    let folder=report_folder(downloads,category,terminal)?;
    let result=(||->Result<String,String>{
        let path=folder.join(if category=="Bateria"{"resultado.json"}else{"informe.json"});
        write_in_folder(&path,json)?;
        Ok(path.to_string_lossy().into_owned())
    })();
    if result.is_err(){let _=fs::remove_dir(&folder);}
    result
}
fn write_in_folder(path:&Path,json:&str)->Result<(),String>{
    let folder=path.parent().ok_or("Ruta de informe inválida")?;
    let mut file=tempfile::NamedTempFile::new_in(folder).map_err(|e|e.to_string())?;
    file.write_all(json.as_bytes()).map_err(|e|e.to_string())?;
    file.as_file().sync_all().map_err(|e|e.to_string())?;
    file.persist_noclobber(path).map_err(|e|e.error.to_string())?;
    Ok(())
}
// Rebuild using only the stored JSON and optional original CSV from SQLite.
// Original filesystem paths are never used.
fn recover_battery(dir:&Path,terminal:&str,mut value:serde_json::Value,csv:Option<&str>)->Result<(String,String,Vec<String>),String>{
    if !value.is_object(){return Err("Informe JSON inválido".into());}
    let folder=report_folder(dir,"Bateria",terminal)?;
    let path=folder.join("resultado.json");
    let (files,mut errors)=crate::battery_test::regenerate_charts(&folder,&value);
    let csv_path=if let Some(text)=csv{
        let target=folder.join("telemetria.csv");
        match crate::device_db::validate_battery_csv(&value,text).and_then(|_|write_in_folder(&target,text)){
            Ok(())=>Some(target.to_string_lossy().into_owned()),
            Err(e)=>{errors.push(format!("No se pudo recuperar el CSV: {e}"));None}
        }
    }else{None};
    let obj=value.as_object_mut().ok_or("Informe JSON inválido")?;
    obj.insert("json_path".into(),serde_json::json!(path.to_string_lossy()));
    obj.insert("csv_path".into(),serde_json::json!(&csv_path));
    obj.insert("chart_files".into(),serde_json::json!(files));
    obj.insert("chart_export_errors".into(),serde_json::json!(&errors));
    obj.insert("telemetry_format".into(),serde_json::json!(if csv_path.is_some(){
        "Informe y CSV original completo recuperados de la base de datos. Una fila por muestra; JSON resumido con serie de gráficos."
    }else{
        "Informe recuperado de la base de datos. Incluye la serie de gráficos almacenada, si existe. CSV completo no disponible."
    }));
    let json=serde_json::to_string_pretty(&value).map_err(|e|e.to_string())?;
    write_in_folder(&path,&json)?;
    Ok((path.to_string_lossy().into_owned(),json,errors))
}
pub fn run(dir:&Path,category:&str,terminal:&str,json:&str)->Result<ExportResult,String>{
    run_with_csv(dir,category,terminal,json,None)
}
pub(crate) fn run_with_csv(dir:&Path,category:&str,terminal:&str,json:&str,csv:Option<&str>)->Result<ExportResult,String>{
    if json.len()>128*1024*1024{return Err("Informe demasiado grande para exportar".into());}
    let value:serde_json::Value=serde_json::from_str(json).map_err(|e|e.to_string())?;
    if !value.is_object(){return Err("Informe JSON inválido".into());}
    let mut out=ExportResult{path:None,copied:false,errors:vec![]};
    let recovered;
    let clipboard=if category=="Bateria"{
        let (path,text,errors)=recover_battery(dir,terminal,value,csv)?;
        out.path=Some(path);out.errors.extend(errors);if csv.is_none(){out.errors.push("CSV original no almacenado en la base de datos.".into());}recovered=text;recovered.as_str()
    }else{
        match save(dir,category,terminal,json){Ok(p)=>out.path=Some(p),Err(e)=>out.errors.push(format!("No se pudo guardar: {e}"))}
        json
    };
    match copy_json(clipboard){Ok(())=>out.copied=true,Err(e)=>out.errors.push(e)}
    Ok(out)
}
pub(crate) fn copy_json(json:&str)->Result<(),String>{
    if json.len()>128*1024*1024{return Err("Informe demasiado grande para copiar".into());}
    // Use native clipboard, not WebView permissions.
    let mut last=String::new();
    for _ in 0..5{
        match arboard::Clipboard::new().and_then(|mut c|c.set_text(json)){
            Ok(())=>return Ok(()),
            Err(e)=>{last=e.to_string();std::thread::sleep(std::time::Duration::from_millis(100));}
        }
    }
    Err(format!("No se pudo copiar al portapapeles: {last}"))
}
#[cfg(test)]
mod tests{
    #[test]fn folder_names_and_sequences(){
        let t=tempfile::tempdir().unwrap();
        assert_eq!(super::terminal_label("OUKITEL","OUKITEL P6 Plus"),"OUKITEL-P6-Plus");
        assert_eq!(super::terminal_label("OUKITEL","P6 Plus"),"OUKITEL-P6-Plus");
        assert_eq!(super::terminal_label("","../A:B"),"A-B");
        let a=super::folder_for_date(t.path(),"Auditoria","OUKITEL P6 Plus","2026-12-18").unwrap();
        let b=super::folder_for_date(t.path(),"Auditoria","OUKITEL P6 Plus","2026-12-18").unwrap();
        let c=super::folder_for_date(t.path(),"Bateria","OUKITEL P6 Plus","2026-12-18").unwrap();
        assert!(a.ends_with("WindozeTrust/Auditoria/OUKITEL-P6-Plus-2026-12-18-01"));
        assert!(b.ends_with("WindozeTrust/Auditoria/OUKITEL-P6-Plus-2026-12-18-02"));
        assert!(c.ends_with("WindozeTrust/Bateria/OUKITEL-P6-Plus-2026-12-18-01"));
        assert!(super::folder_for_date(t.path(),"../x","Test","2026-12-18").is_err());
    }
    #[test]fn battery_recovery_without_original_files(){
        let t=tempfile::tempdir().unwrap();
        let data=serde_json::json!({"reason":"Objetivo alcanzado","sample_count":14400,
            "json_path":"missing-original/resultado.json","csv_path":"missing-original/telemetria.csv",
            "chart_files":["old.png"],"metrics":{"elapsed_s":72000}});
        let (path,text,errors)=super::recover_battery(t.path(),"P6",data,None).unwrap();
        let value:serde_json::Value=serde_json::from_str(&text).unwrap();
        assert_eq!(value["reason"],"Objetivo alcanzado");
        assert_eq!(value["sample_count"],14400);
        assert!(value["csv_path"].is_null());
        assert_eq!(value["json_path"].as_str(),Some(path.as_str()));
        assert_eq!(value["chart_files"],serde_json::json!([]));
        assert!(errors.is_empty());
        assert_eq!(std::fs::read_to_string(path).unwrap(),text);
    }
    #[test]fn recover_exact_csv_bytes(){
        let t=tempfile::tempdir().unwrap();
        let csv="utc,elapsed_s,current_ma\r\nfirst,0,500\r\nlast,5,600\r\n";
        let data=serde_json::json!({"sample_count":2,"first_sample":{"utc":"first"},"last_sample":{"utc":"last"},"csv_path":"missing-original/telemetria.csv"});
        let (path,text,errors)=super::recover_battery(t.path(),"P6",data,Some(csv)).unwrap();
        assert!(errors.is_empty());
        let v:serde_json::Value=serde_json::from_str(&text).unwrap();
        let recovered=std::path::Path::new(v["csv_path"].as_str().unwrap());
        assert_eq!(recovered.parent(),std::path::Path::new(&path).parent());
        assert_eq!(std::fs::read(recovered).unwrap(),csv.as_bytes());
        assert!(v.get("telemetry_csv").is_none());
    }
    #[test]fn exact_bytes_and_unique_files(){
        let t=tempfile::tempdir().unwrap();
        let data="{\n  \"texto\": \"áé漢字\"\n}";
        let a=super::save(t.path(),"Auditoria","OUKITEL P6 Plus",data).unwrap();let b=super::save(t.path(),"Auditoria","OUKITEL P6 Plus",data).unwrap();
        assert_ne!(a,b);assert_eq!(std::fs::read(a).unwrap(),data.as_bytes());
        assert_eq!(std::fs::read(b).unwrap(),data.as_bytes());
    }
}
