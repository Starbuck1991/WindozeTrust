//! Device-local direct-I/O benchmark; the ADB link carries only an executable and small result records.
use crate::adb;
use serde::Serialize;
use std::{sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};

const FILE_BYTES:u64=256*1024*1024;
const SEQ_BYTES:u64=1024*1024;
const RANDOM_BYTES:u64=4096;
const RANDOM_OPS:u64=1024;
const KINDS:[&str;4]=["seq_read","seq_write","rand_read","rand_write"];
const ABI_BINARIES:[(&str,&[u8]);4]=[
    ("arm64-v8a",include_bytes!(concat!(env!("OUT_DIR"),"/storage-arm64-v8a"))),
    ("armeabi-v7a",include_bytes!(concat!(env!("OUT_DIR"),"/storage-armeabi-v7a"))),
    ("x86_64",include_bytes!(concat!(env!("OUT_DIR"),"/storage-x86_64"))),
    ("x86",include_bytes!(concat!(env!("OUT_DIR"),"/storage-x86"))),
];
#[derive(Serialize,Clone,Debug)]
pub struct Trial{
    pub round:u8,pub status:String,pub reason:Option<String>,pub errno:Option<i32>,
    pub bytes:Option<u64>,pub operations:Option<u64>,pub io_ns:Option<u64>,pub sync_ns:Option<u64>,
    pub mb_s:Option<f64>,pub iops:Option<f64>,pub latency_us:Option<f64>,
}
impl Trial{
    fn absent(round:u8,reason:&str,errno:Option<i32>)->Self{
        Self{round,status:"unavailable".into(),reason:Some(reason.into()),errno,bytes:None,operations:None,io_ns:None,sync_ns:None,mb_s:None,iops:None,latency_us:None}
    }
}
#[derive(Serialize,Debug)]
pub struct Measurement{
    pub kind:String,pub block_bytes:u64,pub operations_per_trial:u64,pub trials:Vec<Trial>,
    pub median_mb_s:Option<f64>,pub median_iops:Option<f64>,pub median_latency_us:Option<f64>,
}
#[derive(Serialize,Debug)]
pub struct StorageBenchmark{
    pub methodology:&'static str,pub status:String,pub reason:Option<String>,pub elapsed_ms:u64,
    pub directory:&'static str,pub file_bytes:u64,pub free_bytes_before:Option<u64>,pub minimum_free_bytes:u64,
    pub filesystem:Option<String>,pub data_partition_verified:Option<bool>,pub abi:Option<String>,
    pub queue_depth:u8,pub runs_per_test:u8,pub access:&'static str,pub cache_verification:&'static str,
    pub data_pattern:&'static str,pub timing:&'static str,pub cleanup:String,pub measurements:Vec<Measurement>,
}
fn median(trials:&[Trial],value:impl Fn(&Trial)->Option<f64>)->Option<f64>{
    let mut nums=trials.iter().filter_map(value).collect::<Vec<_>>();
    if nums.len()!=3{return None;}
    nums.sort_by(f64::total_cmp);Some(nums[1])
}
fn empty_measurement(kind:&str,reason:&str)->Measurement{
    let random=kind.starts_with("rand");
    Measurement{kind:kind.into(),block_bytes:if random{RANDOM_BYTES}else{SEQ_BYTES},
        operations_per_trial:if random{RANDOM_OPS}else{FILE_BYTES/SEQ_BYTES},
        trials:(1..=3).map(|r|Trial::absent(r,reason,None)).collect(),
        median_mb_s:None,median_iops:None,median_latency_us:None}
}
impl StorageBenchmark{
    fn new()->Self{
        Self{methodology:"WT-STORAGE-1.0",status:"unavailable".into(),reason:None,elapsed_ms:0,
            directory:"/data/local/tmp (partición de datos interna; directorio temporal exclusivo)",file_bytes:FILE_BYTES,
            free_bytes_before:None,minimum_free_bytes:FILE_BYTES+1024*1024*1024,
            filesystem:None,data_partition_verified:None,abi:None,queue_depth:1,runs_per_test:3,
            access:"O_DIRECT; fsync de datos (fdatasync) al final de cada escritura; sin alternativa en caché",
            cache_verification:"mincore antes y después; se invalida la medición si hay páginas residentes o no puede verificarse",
            data_pattern:"PRNG xorshift64* determinista con etiquetas únicas por bloque; sin ceros repetidos; offsets aleatorios sin repetición por ronda",
            timing:"CLOCK_MONOTONIC en el teléfono; MB/s decimales (10^6); IOPS y MB/s de escritura incluyen fdatasync final; latencia media por E/S excluye dicho vaciado; QD1",
            cleanup:"not_needed".into(),measurements:KINDS.iter().map(|k|empty_measurement(k,"not_run")).collect()}
    }
    fn finish(&mut self,reason:&str){
        self.reason=Some(reason.into());
        for m in &mut self.measurements{
            for t in &mut m.trials{if t.reason.as_deref()==Some("not_run"){t.reason=Some(reason.into());}}
            m.median_mb_s=median(&m.trials,|t|t.mb_s);
            m.median_iops=median(&m.trials,|t|t.iops);
            m.median_latency_us=median(&m.trials,|t|t.latency_us);
        }
        let count=self.measurements.iter().filter(|m|m.median_mb_s.is_some()).count();
        let any=self.measurements.iter().any(|m|m.trials.iter().any(|t|t.mb_s.is_some()));
        self.status=if count==4{"complete"}else if any{"partial"}else{"unavailable"}.into();
        if reason=="complete"{self.reason=if self.status=="complete"{None}else{Some("one_or_more_trials_unavailable".into())};}
    }
    pub fn summary(&self,kind:&str)->Option<String>{
        let m=self.measurements.iter().find(|m|m.kind==kind)?;
        let mut line=format!("{:.2} MB/s",m.median_mb_s?);
        if kind.starts_with("rand"){line.push_str(&format!(" · {:.0} IOPS",m.median_iops?));}
        line.push_str(&format!(" · {:.1} µs",m.median_latency_us?));
        Some(line)
    }
}
fn parse_output(out:&str,b:&mut StorageBenchmark)->String{
    let mut reason="incomplete_output".to_string();
    let mut seen=[[false;3];4];
    for line in out.lines(){
        let c=line.trim_end_matches('\r').split('\t').collect::<Vec<_>>();
        match c.as_slice(){
            ["WT_META",free,fs,verified]=>{
                b.free_bytes_before=free.parse().ok();
                b.filesystem=match *fs{"ef53"=>Some("ext4".into()),"f2f52010"=>Some("f2fs".into()),_=>None};
                b.data_partition_verified=match *verified{"1"=>Some(true),"0"=>Some(false),_=>None};
            }
            ["WT_DONE",r] if r.len()<80&&r.bytes().all(|v|v.is_ascii_lowercase()||v==b'_')=>reason=(*r).to_string(),
            ["WT_TRIAL",kind,round,..]=>{
                let Some(i)=KINDS.iter().position(|k|k==kind)else{continue;};
                let Ok(round)=round.parse::<u8>()else{continue;};
                if !(1..=3).contains(&round){continue;}
                let j=round as usize-1;
                let m=&mut b.measurements[i];
                if seen[i][j]{m.trials[j]=Trial::absent(round,"duplicate_record",None);continue;}
                seen[i][j]=true;
                let t=match c.as_slice(){
                    [_,_,_,"ok",bytes,ops,io,sync]=>{
                        match (bytes.parse::<u64>(),ops.parse::<u64>(),io.parse::<u64>(),sync.parse::<u64>()){
                            (Ok(bytes),Ok(ops),Ok(io),Ok(sync)) if ops==m.operations_per_trial&&bytes==ops*m.block_bytes&&io>0
                                &&io<=145_000_000_000&&sync<=145_000_000_000&&
                                ((kind.ends_with("write")&&sync>0)||(kind.ends_with("read")&&sync==0))=>{
                                let total=(io+sync) as f64/1e9;
                                Trial{round,status:"measured".into(),reason:None,errno:None,bytes:Some(bytes),operations:Some(ops),
                                    io_ns:Some(io),sync_ns:Some(sync),mb_s:Some(bytes as f64/1e6/total),
                                    iops:Some(ops as f64/total),latency_us:Some(io as f64/ops as f64/1000.0)}
                            }
                            _=>Trial::absent(round,"invalid_measurement",None),
                        }
                    }
                    [_,_,_,r,e] if r.len()<80&&r.bytes().all(|v|v.is_ascii_lowercase()||v==b'_')=>Trial::absent(round,r,e.parse::<i32>().ok().filter(|e|*e>0)),
                    _=>Trial::absent(round,"invalid_record",None),
                };
                m.trials[j]=t;
            }
            _=>{}
        }
    }
    reason
}
fn shell(path:&str,serial:&str,cmd:&str,seconds:u64,cancel:Option<&AtomicBool>)->Result<String,String>{
    let (code,out,_)=adb::capture_cancel(path,&["-s",serial,"shell",cmd],Duration::from_secs(seconds),cancel)?;
    if code!=0{return Err("Comando ADB no completado".into());}Ok(out)
}
pub fn run(path:&str,serial:&str,abis:Option<&str>,cancel:&AtomicBool)->StorageBenchmark{
    let started=Instant::now();
    let mut b=StorageBenchmark::new();
    let path=if path.is_empty(){"adb"}else{path};
    let mut owned_dir=None::<String>;
    let execution=(||->Result<String,String>{
        if cancel.load(Ordering::Relaxed){return Err("cancelled".into());}
        let abi=abis.unwrap_or("").split(',').map(str::trim).find_map(|a|ABI_BINARIES.iter().find(|(k,_)|*k==a));
        let Some((abi,bin))=abi else{return Err("abi_unavailable".into());};
        b.abi=Some((*abi).to_string());
        if bin.is_empty(){return Err("native_helper_not_packaged".into());}
        let local=tempfile::Builder::new().prefix("wt-storage-").tempdir().map_err(|_|"host_temp_failed")?;
        let name=local.path().file_name().and_then(|v|v.to_str()).filter(|v|v.bytes().all(|c|c.is_ascii_alphanumeric()||b"-_".contains(&c))).ok_or("invalid_temp_name")?;
        let remote=format!("/data/local/tmp/{name}");let exe=format!("{remote}/bench");
        let binary=local.path().join("bench");
        std::fs::write(&binary,bin).map_err(|_|"host_temp_failed")?;
        // Never reuse an existing target. Once mkdir succeeds, all paths below
        // are ours; no wildcards or recursive removals on the phone.
        shell(path,serial,&format!("umask 077; mkdir {remote}"),5,Some(cancel)).map_err(|_|"device_temp_unavailable")?;
        owned_dir=Some(remote.clone());
        let (code,_,_)=adb::capture_cancel(path,&["-s",serial,"push",binary.to_str().ok_or("host_temp_failed")?,&exe],Duration::from_secs(12),Some(cancel)).map_err(|_|"push_failed")?;
        if code!=0{return Err("push_failed".into());}
        shell(path,serial,&format!("chmod 700 {exe}"),5,Some(cancel)).map_err(|_|"chmod_failed")?;
        let run=format!("printf '%s' $$ > {remote}/pid && exec {exe} {remote}");
        let (code,out,_)=adb::capture_cancel(path,&["-s",serial,"shell",&run],Duration::from_secs(152),Some(cancel)).map_err(|_|"native_timeout_or_interruption")?;
        let reason=parse_output(&out,&mut b);
        Ok(if code==0{reason}else{"native_interrupted".into()})
    })();
    if let Some(remote)=owned_dir{
        // If ADB was cancelled, terminate only the recorded process whose argv[0]
        // still identifies our unique executable. Never kill a PID by number alone.
        let exe=format!("{remote}/bench");
        let cleanup=format!("if [ -f {remote}/pid ]; then p=$(cat {remote}/pid); case \"$p\" in ''|*[!0-9]*) ;; *) if [ \"$(tr '\\000' '\\n' < /proc/$p/cmdline 2>/dev/null | head -n 1)\" = '{exe}' ]; then kill -TERM \"$p\" 2>/dev/null; fi;; esac; fi; rm -f {remote}/bench {remote}/payload {remote}/pid; rmdir {remote} 2>/dev/null; if [ ! -e {remote} ]; then echo WT_CLEAN; fi");
        b.cleanup=if shell(path,serial,&cleanup,5,None).is_ok_and(|s|s.lines().any(|x|x.trim()=="WT_CLEAN")){"confirmed"}else{"unconfirmed; native unlink/watchdog active if it started"}.into();
    }
    let reason=if cancel.load(Ordering::Relaxed){"cancelled".into()}else{execution.unwrap_or_else(|e|e)};
    b.finish(&reason);
    b.elapsed_ms=started.elapsed().as_millis() as u64;
    b
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn three_valid_samples_median_and_units(){
        let mut b=StorageBenchmark::new();
        let raw="WT_META\t3000000000\tef53\t1\nWT_TRIAL\trand_read\t1\tok\t4194304\t1024\t1000000000\t0\nWT_TRIAL\trand_read\t2\tok\t4194304\t1024\t2000000000\t0\nWT_TRIAL\trand_read\t3\tok\t4194304\t1024\t500000000\t0\nWT_DONE\tcomplete";
        let reason=parse_output(raw,&mut b);b.finish(&reason);
        let m=&b.measurements[2];assert_eq!(m.median_mb_s,Some(4.194304));assert_eq!(m.median_iops,Some(1024.0));
        assert_eq!(m.median_latency_us,Some(976.5625));assert_eq!(b.status,"partial");assert_eq!(b.data_partition_verified,Some(true));
    }
    #[test]fn no_median_for_failed_or_malformed_trial(){
        let mut b=StorageBenchmark::new();
        let reason=parse_output("WT_TRIAL\trand_write\t1\tok\t4194304\t1024\t1000000000\t1000000000\nWT_TRIAL\trand_write\t2\tcache_unverified_after\t0\nWT_TRIAL\trand_write\t3\tok\t4194304\t1024\t1000000000\t0\nWT_DONE\tcomplete",&mut b);
        b.finish(&reason);assert_eq!(b.measurements[3].median_mb_s,None);
        assert_eq!(b.measurements[3].trials[0].mb_s,Some(2.097152));
        assert_eq!(b.measurements[3].trials[2].status,"unavailable");
    }
}
