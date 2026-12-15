use serde::Serialize;
use std::{fs,io::Write,path::Path};
#[derive(Serialize)]
pub struct ExportResult { pub path:Option<String>,pub copied:bool,pub errors:Vec<String> }

pub fn save(dir:&Path,json:&str)->Result<String,String>{
    fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    let prefix=format!("windozetrust-audit-{}-",chrono::Local::now().format("%Y%m%d-%H%M%S"));
    let mut file=tempfile::Builder::new().prefix(&prefix).suffix(".json").tempfile_in(dir).map_err(|e|e.to_string())?;
    file.write_all(json.as_bytes()).map_err(|e|e.to_string())?;
    file.as_file().sync_all().map_err(|e|e.to_string())?;
    let (_,path)=file.keep().map_err(|e|e.error.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}
pub fn run(dir:&Path,json:&str)->Result<ExportResult,String>{
    if json.len()>128*1024*1024{return Err("Informe demasiado grande para exportar".into());}
    let value:serde_json::Value=serde_json::from_str(json).map_err(|e|e.to_string())?;
    if !value.is_object(){return Err("Informe JSON inválido".into());}
    let mut out=ExportResult{path:None,copied:false,errors:vec![]};
    match save(dir,json){Ok(p)=>out.path=Some(p),Err(e)=>out.errors.push(format!("No se pudo guardar: {e}"))}
    // Use the native clipboard, not WebView permissions or a blob download.
    let mut last=String::new();
    for _ in 0..5{
        match arboard::Clipboard::new().and_then(|mut c|c.set_text(json)){
            Ok(())=>{out.copied=true;break;},
            Err(e)=>{last=e.to_string();std::thread::sleep(std::time::Duration::from_millis(100));}
        }
    }
    if !out.copied{out.errors.push(format!("No se pudo copiar al portapapeles: {last}"));}
    Ok(out)
}
#[cfg(test)]
mod tests{
    #[test]fn exact_bytes_and_unique_files(){
        let t=tempfile::tempdir().unwrap();
        let data="{\n  \"texto\": \"áé漢字\"\n}";
        let a=super::save(t.path(),data).unwrap();let b=super::save(t.path(),data).unwrap();
        assert_ne!(a,b);assert_eq!(std::fs::read(a).unwrap(),data.as_bytes());
        assert_eq!(std::fs::read(b).unwrap(),data.as_bytes());
    }
}
