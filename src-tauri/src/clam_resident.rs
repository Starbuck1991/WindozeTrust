use std::{fs,io::{Read,Write},net::{TcpListener,TcpStream,SocketAddr},path::Path,process::{Child,Command,Stdio},sync::atomic::{AtomicBool,Ordering},thread,time::{Duration,Instant}};
pub fn workers()->usize{match thread::available_parallelism().map(|n|n.get()).unwrap_or(1){0..=7=>1,_=>2}}
#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)]
impl Job{
    fn attach(child:&Child)->Result<Self,String>{
        use std::{mem::{size_of,zeroed},os::windows::io::AsRawHandle};
        use windows_sys::Win32::System::JobObjects::*;
        unsafe{
            let handle=CreateJobObjectW(std::ptr::null(),std::ptr::null());
            if handle.is_null(){return Err("No se pudo crear el objeto de trabajo de ClamAV".into());}
            let job=Self(handle);
            let mut info:JOBOBJECT_EXTENDED_LIMIT_INFORMATION=zeroed();
            info.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(handle,JobObjectExtendedLimitInformation,&info as *const _ as *const _,size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32)==0||
               AssignProcessToJobObject(handle,child.as_raw_handle() as _)==0{return Err("No se pudo garantizar la limpieza del proceso ClamAV".into());}
            Ok(job)
        }
    }
}
#[cfg(windows)]
impl Drop for Job{fn drop(&mut self){unsafe{windows_sys::Win32::Foundation::CloseHandle(self.0);}}}
pub struct Daemon{child:Child,addr:SocketAddr,#[cfg(windows)] _job:Job}
fn config_path(p:&Path)->Result<String,String>{
    let s=p.to_str().ok_or("Ruta ClamAV inválida")?;
    if s.contains(['\r','\n','"','\0']){return Err("Ruta ClamAV no representable".into());}
    Ok(format!("\"{s}\""))
}
fn request(addr:SocketAddr,command:&str,timeout:Duration,cancel:&AtomicBool)->Result<String,String>{
    if cancel.load(Ordering::Relaxed){return Err("Operación interrumpida".into());}
    let mut socket=TcpStream::connect_timeout(&addr,Duration::from_secs(2)).map_err(|e|e.to_string())?;
    socket.set_read_timeout(Some(Duration::from_millis(250))).map_err(|e|e.to_string())?;
    socket.set_write_timeout(Some(Duration::from_secs(2))).map_err(|e|e.to_string())?;
    socket.write_all(command.as_bytes()).and_then(|_|socket.write_all(&[0])).map_err(|e|e.to_string())?;
    let started=Instant::now();let mut data=Vec::new();let mut buf=[0u8;4096];
    loop{
        if cancel.load(Ordering::Relaxed){return Err("Operación interrumpida".into());}
        if started.elapsed()>=timeout{return Err("ClamAV residente excedió el límite de respuesta".into());}
        match socket.read(&mut buf){
            Ok(0)=>return Err("ClamAV residente cerró la conexión sin respuesta completa".into()),
            Ok(n)=>{
                if let Some(end)=buf[..n].iter().position(|&b|b==0){
                    data.extend_from_slice(&buf[..end]);return String::from_utf8(data).map_err(|e|e.to_string());
                }
                data.extend_from_slice(&buf[..n]);if data.len()>16384{return Err("Respuesta ClamAV demasiado extensa".into());}
            },
            Err(e) if matches!(e.kind(),std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock)=>{},
            Err(e)=>return Err(e.to_string()),
        }
    }
}
fn owns_listener(addr:SocketAddr,pid:u32)->bool{
    #[cfg(windows)]{
        let Some(root)=std::env::var_os("SystemRoot")else{return false;};
        let path=std::path::PathBuf::from(root).join("System32/netstat.exe");
        let Some(path)=path.to_str()else{return false;};
        let Ok((0,out,_))=crate::adb::capture(path,&["-ano","-p","tcp"],Duration::from_secs(8))else{return false;};
        let address=addr.to_string();let pid=pid.to_string();
        out.lines().any(|line|{let f:Vec<_>=line.split_whitespace().collect();f.len()==5&&f[0]=="TCP"&&f[1]==address&&f[2]=="0.0.0.0:0"&&f[4]==pid})
    }
    #[cfg(not(windows))]{let _=(addr,pid);false}
}
impl Daemon{
    pub fn start(exe:&Path,db:&Path,work:&Path,cancel:&AtomicBool)->Result<Self,String>{Self::start_inner(exe,db,work,cancel,true)}
    fn start_inner(exe:&Path,db:&Path,work:&Path,cancel:&AtomicBool,official:bool)->Result<Self,String>{
        if !exe.is_file(){return Err("clamd.exe no disponible en la distribución local".into());}
        let addr=TcpListener::bind("127.0.0.1:0").and_then(|s|s.local_addr()).map_err(|e|e.to_string())?;
        let config=work.join("wt-clamd.conf");let tmp=work.join("clamd-temp");
        fs::create_dir_all(&tmp).map_err(|e|e.to_string())?;
        // Use the higher retry limits from the outset: no second database load
        // or repeated scan for the same time/file limits.
        fs::write(&config,format!("DatabaseDirectory {}\nTemporaryDirectory {}\nTCPSocket {}\nTCPAddr 127.0.0.1\nForeground yes\n{}MaxThreads {}\nMaxQueue 8\nMaxScanTime 300000\nMaxFiles 200000\nMaxFileSize 512M\nMaxScanSize 1536M\nAlertExceedsMax yes\nAlertEncrypted yes\nEnableShutdownCommand no\nEnableReloadCommand no\nEnableSelfCheckCommand no\nEnableStatsCommand no\nConcurrentDatabaseReload no\nSelfCheck 86400\n",config_path(db)?,config_path(&tmp)?,addr.port(),if official{"OfficialDatabaseOnly yes\nFailIfCvdOlderThan 7\n"}else{""},workers())).map_err(|e|e.to_string())?;
        let log=fs::File::create(work.join("wt-clamd.log")).map_err(|e|e.to_string())?;
        let mut cmd=Command::new(exe);
        cmd.arg(format!("--config-file={}",config.display())).arg("--foreground").current_dir(exe.parent().ok_or("Ruta motor inválida")?).stdin(Stdio::null()).stdout(Stdio::from(log.try_clone().map_err(|e|e.to_string())?)).stderr(Stdio::from(log));
        #[cfg(windows)]{use std::os::windows::process::CommandExt;cmd.creation_flags(0x08000000);}
        let mut child=cmd.spawn().map_err(|e|e.to_string())?;
        #[cfg(windows)]let job=match Job::attach(&child){Ok(j)=>j,Err(e)=>{let _=child.kill();let _=child.wait();return Err(e);}};
        let mut this=Self{child,addr,#[cfg(windows)]_job:job};
        let started=Instant::now();
        while started.elapsed()<Duration::from_secs(150)&&!cancel.load(Ordering::Relaxed){
            if this.child.try_wait().map_err(|e|e.to_string())?.is_some(){break;}
            // Never send an APK path or trust a verdict from a foreign listener.
            if owns_listener(addr,this.child.id())&&request(addr,"zPING",Duration::from_secs(2),cancel).ok().as_deref()==Some("PONG"){
                let probe=work.join("wt-daemon-probe.txt");
                fs::write(&probe,b"WindozeTrust benign signature freshness validation").map_err(|e|e.to_string())?;
                if this.scan(&probe,cancel)?=="OK"{return Ok(this);}
                return Err("La prueba de salud de ClamAV residente no fue satisfactoria".into());
            }
            thread::sleep(Duration::from_millis(500));
        }
        let log=fs::read_to_string(work.join("wt-clamd.log")).unwrap_or_default();
        Err(format!("ClamAV residente no disponible: {}",log.chars().rev().take(500).collect::<Vec<_>>().into_iter().rev().collect::<String>()))
    }
    pub fn address(&self)->SocketAddr{self.addr}
    pub fn scan(&self,file:&Path,cancel:&AtomicBool)->Result<String,String>{scan_at(self.addr,file,cancel)}
    pub fn alive(&mut self)->bool{self.child.try_wait().ok().is_some_and(|s|s.is_none())}
}
impl Drop for Daemon{fn drop(&mut self){let _=self.child.kill();let _=self.child.wait();}}
pub fn scan_at(addr:SocketAddr,file:&Path,cancel:&AtomicBool)->Result<String,String>{
    let p=file.to_str().ok_or("Ruta APK inválida")?;
    if p.contains(['\r','\n','\0']){return Err("Ruta APK no admitida por ClamAV".into());}
    let raw=request(addr,&format!("zSCAN {p}"),Duration::from_secs(330),cancel)?;
    parse_reply(&raw,p)
}
fn parse_reply(raw:&str,path:&str)->Result<String,String>{
    let (returned,msg)=raw.rsplit_once(": ").ok_or("Respuesta ClamAV sin resultado")?;
    if returned.replace('\\',"/")!=path.replace('\\',"/")||msg.contains(['\r','\n','\0']){return Err("Respuesta ClamAV no corresponde al APK solicitado".into());}
    if msg=="OK"||msg.ends_with(" FOUND"){Ok(msg.to_owned())}else{Err(format!("ClamAV: {msg}"))}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn live_resident_equivalence(){
        // CI supplies the actual portable Windows executable and pinned fixture.
        // Never allow the test database to be selected by production startup.
        let Some(root)=std::env::var_os("WT_CLAMD_TEST_ROOT")else{return;};
        let root=std::path::PathBuf::from(root);
        let apk=std::path::PathBuf::from(std::env::var_os("WT_CLAMD_TEST_APK").unwrap());
        let work=tempfile::tempdir().unwrap();
        let db=work.path().join("db");fs::create_dir(&db).unwrap();
        let bytes=fs::read(&apk).unwrap();
        // Fixture hash supplied by the existing clamscan compatibility test.
        let digest=std::env::var("WT_CLAMD_TEST_MD5").unwrap();
        fs::write(db.join("fixture.hdb"),format!("{digest}:{}:WindozeTrust.TestFixture\n",bytes.len())).unwrap();
        let cancel=AtomicBool::new(false);
        let started=Instant::now();
        let d=Daemon::start_inner(&root.join("clamav/clamd.exe"),&db,work.path(),&cancel,false).unwrap();
        let startup=started.elapsed();
        let clean=work.path().join("clean.txt");fs::write(&clean,b"benign fixture").unwrap();
        let begin=Instant::now();
        let addr=d.address();
        let rows=thread::scope(|s|{
            let a=s.spawn(||scan_at(addr,&apk,&cancel));
            let b=s.spawn(||scan_at(addr,&clean,&cancel));
            [a.join().unwrap().unwrap(),b.join().unwrap().unwrap()]
        });
        assert!(rows[0].contains("WindozeTrust.TestFixture")&&rows[0].ends_with(" FOUND"));
        assert_eq!(rows[1],"OK");
        assert_eq!(d.scan(&clean,&cancel).unwrap(),"OK");
        println!("Resident ClamAV startup {:?}; three requests {:?}",startup,begin.elapsed());
        drop(d);
        assert!(TcpStream::connect_timeout(&addr,Duration::from_secs(1)).is_err());
    }
    #[test]fn reply_must_be_for_requested_file(){
        assert_eq!(parse_reply("C:\\tmp\\a.apk: OK","C:\\tmp\\a.apk").unwrap(),"OK");
        assert!(parse_reply("C:\\tmp\\b.apk: OK","C:\\tmp\\a.apk").is_err());
        assert!(parse_reply("C:\\tmp\\a.apk: Access denied ERROR","C:\\tmp\\a.apk").is_err());
        assert!(parse_reply("C:\\tmp\\a.apk: Test FOUND","C:\\tmp\\a.apk").is_ok());
    }
}
