use serde::Serialize;
use std::{io::{BufRead,BufReader,Read},process::{Command,Stdio},sync::mpsc,time::{Duration,Instant},thread};
#[derive(Clone,Serialize)]
pub struct Progress {pub stage:String,pub completed:u8,pub total:u8,pub detail:String,pub elapsed_seconds:u64}
fn reader<R:Read+Send+'static>(r:R,tx:mpsc::SyncSender<String>){
    thread::spawn(move||{
        let mut r=BufReader::new(r);
        // Keep only a bounded fragment of each line; drain very long lines.
        let mut line=Vec::with_capacity(4096);
        loop{
            let available=match r.fill_buf(){Ok(b) if !b.is_empty()=>b,_=>break};
            let n=available.iter().position(|b|*b==b'\n'||*b==b'\r').map(|n|n+1).unwrap_or(available.len());
            let end=matches!(available[n-1],b'\n'|b'\r');
            let keep=n.min(8192usize.saturating_sub(line.len()));line.extend_from_slice(&available[..keep]);
            r.consume(n);
            if end{if !line.is_empty(){let msg=String::from_utf8_lossy(&line).trim().to_owned();if !msg.is_empty()&&tx.send(msg).is_err(){return;}}line.clear();}
        }
        if !line.is_empty(){let _=tx.send(String::from_utf8_lossy(&line).trim().to_owned());}
    });
}
fn parse(line:&str,p:&mut Progress)->bool{
    if let Some(s)=line.strip_prefix("WT_STAGE|"){
        let parts:Vec<_>=s.splitn(4,'|').collect();
        if parts.len()!=4{return false;}
        if let (Ok(done),Ok(total))=(parts[1].parse::<u8>(),parts[2].parse::<u8>()){
            if total==0||done>total{return false;}
            p.stage=parts[0].to_owned();p.completed=done;p.total=total;p.detail=parts[3].to_owned();return true;
        }
    }
    if let Some(s)=line.strip_prefix("WT_DETAIL|"){p.detail=s.to_owned();return true;}
    if line.ends_with(" updated")||line.starts_with("WARNING:")||line.starts_with("NVD "){p.detail=line.chars().take(400).collect();return true;}
    false
}
pub fn capture(program:&str,args:&[&str],timeout:Duration,emit:&dyn Fn(Progress))->Result<(i32,String,String),String>{
    let mut cmd=Command::new(program);cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)] {use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
    let mut child=cmd.spawn().map_err(|e|e.to_string())?;
    let (tx,rx)=mpsc::sync_channel(256);
    reader(child.stdout.take().ok_or("stdout no disponible")?,tx.clone());reader(child.stderr.take().ok_or("stderr no disponible")?,tx);
    let start=Instant::now();let mut last=Instant::now();let mut tail=std::collections::VecDeque::new();
    let mut p=Progress{stage:"starting".into(),completed:0,total:6,detail:"Starting updater".into(),elapsed_seconds:0};
    emit(p.clone());
    let mut exited=None;let mut pipe_closed=false;
    loop{
        match rx.recv_timeout(Duration::from_millis(100)){
            Ok(line)=>{if tail.len()==80{tail.pop_front();}tail.push_back(line.clone());
                if parse(&line,&mut p){p.elapsed_seconds=start.elapsed().as_secs();emit(p.clone());last=Instant::now();}}
            Err(mpsc::RecvTimeoutError::Disconnected)=>{pipe_closed=true;thread::sleep(Duration::from_millis(50));},
            Err(mpsc::RecvTimeoutError::Timeout)=>{},
        }
        if last.elapsed()>=Duration::from_secs(2){p.elapsed_seconds=start.elapsed().as_secs();emit(p.clone());last=Instant::now();}
        if exited.is_none(){if let Some(s)=child.try_wait().map_err(|e|e.to_string())?{exited=Some((s,Instant::now()));}}
        if let Some((status,at))=exited.as_ref(){
            if pipe_closed||at.elapsed()>=Duration::from_secs(3){return Ok((status.code().unwrap_or(-1),tail.into_iter().collect::<Vec<_>>().join("\n"),String::new()));}
        }
        if start.elapsed()>=timeout{
            // Stop the PowerShell process tree so no child keeps modifying a candidate.
            #[cfg(windows)]{
                use std::os::windows::process::CommandExt;
                if let Some(root)=std::env::var_os("SystemRoot"){let _=Command::new(std::path::PathBuf::from(root).join("System32/taskkill.exe")).args(["/PID",&child.id().to_string(),"/T","/F"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(0x08000000).status();}
            }
            let _=child.kill();let _=child.wait();
            return Err(format!("Actualización: tiempo máximo agotado ({} s), fase: {}",timeout.as_secs(),p.stage));
        }
    }
}
#[cfg(test)]
mod tests{
    #[test]fn parses_real_stages(){
        let mut p=super::Progress{stage:String::new(),completed:0,total:6,detail:String::new(),elapsed_seconds:0};
        assert!(super::parse("WT_STAGE|nvd|5|6|Checking nvd",&mut p));
        assert_eq!(p.completed,5);
        assert!(super::parse("WT_DETAIL|NVD 2025: downloading official feed",&mut p));
        assert_eq!(p.stage,"nvd");assert!(!super::parse("WT_STAGE|bad|7|6|bad",&mut p));
    }
}
