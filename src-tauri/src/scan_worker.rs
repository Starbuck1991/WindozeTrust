use serde_json::{json,Value};
use std::{io::{BufRead,BufReader,Write},path::Path,process::{Child,ChildStdin,Command,Stdio},sync::{atomic::{AtomicBool,Ordering},mpsc},thread,time::{Duration,Instant}};
pub struct Worker{child:Child,input:ChildStdin,rx:mpsc::Receiver<String>}
impl Worker{
    pub fn new(exe:&Path,script:&Path,mode:&str,config:&Path,helper:&Path)->Result<Self,String>{
        let mut cmd=Command::new(exe);
        if mode=="Quark"{
            // -I would ignore the hash seed used in the equivalence tests.
            for (key,_) in std::env::vars_os(){if key.to_string_lossy().to_ascii_uppercase().starts_with("PYTHON"){cmd.env_remove(key);}}
            cmd.env("PYTHONHASHSEED","20261215").arg("-P").arg("-s");
        }else{cmd.arg("-I");}
        cmd.arg("-u").arg(script).arg(mode).arg(config).arg(helper).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]{use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
        let mut child=cmd.spawn().map_err(|e|e.to_string())?;
        let input=child.stdin.take().ok_or("Worker stdin ausente")?;
        let stdout=child.stdout.take().ok_or("Worker stdout ausente")?;
        let (tx,rx)=mpsc::sync_channel(16);
        thread::spawn(move||{
            let mut reader=BufReader::new(stdout);
            let mut line=Vec::new();
            loop{
                let b=match reader.fill_buf(){Ok(b) if !b.is_empty()=>b,_=>break};
                let n=b.iter().position(|&x|x==b'\n').map(|i|i+1).unwrap_or(b.len());
                let end=b[n-1]==b'\n';
                let keep=n.min(8192usize.saturating_sub(line.len()));line.extend_from_slice(&b[..keep]);reader.consume(n);
                if end{
                    if line.starts_with(b"WT_RESULT ")&&tx.send(String::from_utf8_lossy(&line).trim().to_owned()).is_err(){break;}
                    line.clear();
                }
            }
        });
        Ok(Self{child,input,rx})
    }
    pub fn scan(&mut self,apk:&Path,out:&Path,timeout:Duration,cancel:&AtomicBool)->Result<(),String>{
        let request=json!({"apk":apk,"output":out});
        writeln!(self.input,"{request}").and_then(|_|self.input.flush()).map_err(|e|e.to_string())?;
        let start=Instant::now();
        loop{
            if cancel.load(Ordering::Relaxed){return Err("Operación cancelada".into());}
            if start.elapsed()>=timeout{return Err(format!("Motor excedió {} s por APK",timeout.as_secs()));}
            match self.rx.recv_timeout(Duration::from_millis(100)){
                Ok(s)=>{
                    let v:Value=serde_json::from_str(s.strip_prefix("WT_RESULT ").ok_or("Protocolo no válido")?).map_err(|e|e.to_string())?;
                    if v.get("ok").and_then(Value::as_bool)==Some(true){return Ok(());}
                    return Err(v.get("error").and_then(Value::as_str).unwrap_or("Motor no concluyente").to_owned());
                },
                Err(mpsc::RecvTimeoutError::Disconnected)=>return Err("Proceso de análisis terminado sin respuesta".into()),
                Err(mpsc::RecvTimeoutError::Timeout)=>{},
            }
        }
    }
}
impl Drop for Worker{
    fn drop(&mut self){
        if self.child.try_wait().ok().flatten().is_none(){
            #[cfg(windows)]{
                use std::os::windows::process::CommandExt;
                if let Some(root)=std::env::var_os("SystemRoot"){let _=Command::new(std::path::PathBuf::from(root).join("System32/taskkill.exe")).args(["/PID",&self.child.id().to_string(),"/T","/F"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x08000000).status();}
            }
            let _=self.child.kill();let _=self.child.wait();
        }
    }
}
