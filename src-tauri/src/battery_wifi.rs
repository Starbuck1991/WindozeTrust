//! Private, session-bound synthetic streaming server. No files are exposed.
use std::{io::{Read,Write},net::{Ipv4Addr,IpAddr,SocketAddr,TcpListener,TcpStream,UdpSocket},sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}},thread,time::{Duration,Instant}};

pub(super) const BURST_BYTES:u64=5_000_000;
pub(super) const PERIOD_MS:u64=10_000;
pub(super) struct Server{
    pub(super) address:SocketAddr,
    sent:Arc<AtomicU64>,stop:Arc<AtomicBool>,worker:Option<thread::JoinHandle<()>>,
}
impl Server{
    pub(super) fn start(phone:Ipv4Addr,token:&str)->Result<Self,String>{
        let route=UdpSocket::bind("0.0.0.0:0").map_err(|e|e.to_string())?;
        // UDP connect selects the route/interface without sending a datagram.
        route.connect((phone,9)).map_err(|e|format!("No hay ruta LAN hacia el teléfono: {e}"))?;
        let ip=route.local_addr().map_err(|e|e.to_string())?.ip();
        if !matches!(ip,IpAddr::V4(v) if v.is_private()){return Err("La ruta del PC hacia el teléfono no usa una IPv4 privada.".into());}
        let listener=TcpListener::bind(SocketAddr::new(ip,0)).map_err(|e|format!("No se pudo abrir el servidor Wi-Fi local: {e}"))?;
        Self::listen(listener,IpAddr::V4(phone),token).map_err(|e|e.to_string())
    }
    fn listen(listener:TcpListener,peer:IpAddr,token:&str)->std::io::Result<Self>{
        listener.set_nonblocking(true)?;
        let address=listener.local_addr()?;
        let stop=Arc::new(AtomicBool::new(false));let sent=Arc::new(AtomicU64::new(0));
        let stopping=stop.clone();let counter=sent.clone();
        let request=format!("GET /{token}/segment HTTP/1.");
        let worker=thread::Builder::new().name("wt-battery-wifi".into()).spawn(move||{
            // Same incompressible, deterministic payload for every segment. No disk reads.
            let mut payload=vec![0u8;65536];let mut state=0x5e7823cbu32;
            for b in &mut payload{state^=state<<13;state^=state>>17;state^=state<<5;*b=state as u8;}
            let mut last_request:Option<Instant>=None;
            while !stopping.load(Ordering::Relaxed){
                match listener.accept(){
                    Ok((socket,addr)) if addr.ip()==peer=>{
                        // Only the selected phone and secret session path may request data.
                        // A valid request cannot be repeated faster than the target cadence.
                        if let Err(e)=serve(socket,&request,&payload,&counter,&stopping,&mut last_request){
                            if !stopping.load(Ordering::Relaxed){eprintln!("WindozeTrust battery Wi-Fi segment: {e}");}
                        }
                    }
                    Ok(_)=>{},
                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(20)),
                    Err(_)=>break,
                }
            }
        })?;
        Ok(Self{address,sent,stop,worker:Some(worker)})
    }
    pub(super) fn sent(&self)->u64{self.sent.load(Ordering::Relaxed)}
}
impl Drop for Server{
    fn drop(&mut self){
        self.stop.store(true,Ordering::Relaxed);
        if let Some(worker)=self.worker.take(){let _=worker.join();}
    }
}
fn serve(mut s:TcpStream,request:&str,payload:&[u8],sent:&AtomicU64,stop:&AtomicBool,last:&mut Option<Instant>)->std::io::Result<()>{
    // Nonblocking send reports the actual bytes accepted or WouldBlock. A
    // Windows blocking send timeout can have transferred bytes before error;
    // retrying such a write can duplicate part of the HTTP body.
    s.set_nonblocking(true)?;
    s.set_read_timeout(None)?;
    s.set_write_timeout(None)?;
    let begun=Instant::now();let mut header=Vec::new();let mut buf=[0u8;1024];
    while header.len()<8192 && !stop.load(Ordering::Relaxed)&&begun.elapsed()<Duration::from_secs(2){
        let n=match s.read(&mut buf){
            Ok(n)=>n,
            Err(e) if transient(&e)=>{thread::sleep(Duration::from_millis(2));continue;},
            Err(e)=>return Err(e),
        };if n==0{return Ok(());}
        header.extend_from_slice(&buf[..n]);if header.windows(4).any(|w|w==b"\r\n\r\n"){break;}
    }
    if !header.windows(4).any(|w|w==b"\r\n\r\n"){return Ok(());}
    let line=header.split(|b|*b==b'\n').next().unwrap_or_default();
    let line=std::str::from_utf8(line).unwrap_or("").trim_end_matches('\r');
    if line!=format!("{request}0")&&line!=format!("{request}1"){return Ok(());}
    if last.is_some_and(|t|t.elapsed()<Duration::from_secs(7)){return Ok(());}
    *last=Some(Instant::now());
    let header=format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {BURST_BYTES}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n");
    let deadline=Instant::now()+Duration::from_secs(9);
    send_exact(&mut s,header.as_bytes(),None,stop,deadline)?;
    let mut remaining=BURST_BYTES;
    while remaining>0{
        let n=remaining.min(payload.len() as u64) as usize;
        send_exact(&mut s,&payload[..n],Some(sent),stop,deadline)?;
        remaining-=n as u64;
    }
    s.shutdown(std::net::Shutdown::Write)?;
    Ok(())
}
fn send_exact(s:&mut TcpStream,mut bytes:&[u8],sent:Option<&AtomicU64>,stop:&AtomicBool,deadline:Instant)->std::io::Result<()>{
    while !bytes.is_empty(){
        if stop.load(Ordering::Relaxed)||Instant::now()>=deadline{return Err(std::io::Error::new(std::io::ErrorKind::TimedOut,"segment deadline exceeded"));}
        match s.write(bytes){
            Ok(0)=>return Err(std::io::Error::new(std::io::ErrorKind::WriteZero,"segment socket closed")),
            Ok(n)=>{bytes=&bytes[n..];if let Some(counter)=sent{counter.fetch_add(n as u64,Ordering::Relaxed);}},
            Err(e) if transient(&e)=>thread::sleep(Duration::from_millis(2)),
            Err(e)=>return Err(e),
        }
    }
    Ok(())
}
fn transient(e:&std::io::Error)->bool{
    matches!(e.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::Interrupted)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn session_server_restricts_path_and_counts_bytes(){
        let s=Server::listen(TcpListener::bind("127.0.0.1:0").unwrap(),"127.0.0.1".parse().unwrap(),"secret").unwrap();
        let mut bad=TcpStream::connect(s.address).unwrap();
        bad.write_all(b"GET /wrong/segment HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        bad.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut response=Vec::new();bad.read_to_end(&mut response).unwrap();
        assert!(response.is_empty());assert_eq!(s.sent(),0);
        let mut client=TcpStream::connect(s.address).unwrap();
        client.write_all(b"GET /secret/segment HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Force a pause in the receiving side; a full send buffer must not truncate the segment.
        thread::sleep(Duration::from_millis(650));
        client.read_to_end(&mut response).unwrap();
        let index=response.windows(4).position(|w|w==b"\r\n\r\n").unwrap()+4;
        assert_eq!(response.len()-index,BURST_BYTES as usize);
        assert_eq!(s.sent(),BURST_BYTES);
        let mut again=TcpStream::connect(s.address).unwrap();
        again.write_all(b"GET /secret/segment HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        again.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut rejected=Vec::new();again.read_to_end(&mut rejected).unwrap();
        assert!(rejected.is_empty());
    }
}
