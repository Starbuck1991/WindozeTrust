//! Optional, isolated discharge experiment. Does not modify audit scores.
use crate::adb;
use serde::{Deserialize,Serialize};
use serde_json::{Value,json};
use std::{fs,io::Write,net::Ipv4Addr,path::{Path,PathBuf},sync::atomic::{AtomicBool,Ordering},thread,time::{Duration,Instant}};
use sha2::{Sha256,Digest};
#[path="battery_wifi.rs"]
mod battery_wifi;
const PACKAGE:&str="org.windozetrust.batterytest";
const APK:&[u8]=include_bytes!(concat!(env!("OUT_DIR"),"/battery-helper.apk"));
const VIDEO_HASH:&str="3e36cae32e27449f75d5af92c4e46e8448270251e0ad9679157d9d751e365505";
const PROBE:&str=r#"
echo WT_BATTERY
dumpsys battery
echo WT_PROPERTIES
dumpsys batteryproperties 2>/dev/null | head -80
echo WT_SYS
for p in /sys/class/power_supply/*; do
 [ -d "$p" ] || continue
 name=$(basename "$p")
 type=$(cat "$p/type" 2>/dev/null)
 printf "WT_SUPPLY\t%s\t%s\n" "$name" "$type"
 for key in charge_counter charge_full charge_full_design current_now current_avg voltage_now energy_now capacity temp cycle_count status health technology; do
  if v=$(cat "$p/$key" 2>/dev/null); then printf "WT_VALUE\t%s\t%s\t%s\n" "$name" "$key" "$v"; fi
 done
done
echo WT_IP
ip -o -4 addr show 2>/dev/null
"#;
#[derive(Clone,Serialize,Deserialize,Debug,Default)]
pub struct Probe {
    model:String,manufacturer:String,ip:Option<String>,soc:Option<f64>,plugged:Option<bool>,temperature_c:Option<f64>,status:Option<i64>,
    charge_counter_uah:Option<f64>,sys_counter_uah:Option<f64>,sys_counter_source:Option<String>,sys_energy_uwh:Option<f64>,sys_energy_source:Option<String>,design_mah:Option<f64>,controller_full_mah:Option<f64>,
    sources:Vec<String>,secure_available:bool,
}
fn call(path:&str,args:&[&str],secs:u64,cancel:Option<&AtomicBool>)->Result<String,String>{
    let (code,out,err)=adb::capture_cancel(if path.is_empty(){"adb"}else{path},args,Duration::from_secs(secs),cancel)?;
    if code!=0{return Err(format!("ADB ({code}): {}",err.trim().chars().take(400).collect::<String>()));}
    Ok(out)
}
fn shell(path:&str,serial:&str,cmd:&str,secs:u64,cancel:Option<&AtomicBool>)->Result<String,String>{
    call(path,&["-s",serial,"shell",cmd],secs,cancel)
}
fn getprop(path:&str,serial:&str,key:&str)->String{
    shell(path,serial,&format!("getprop {key}"),5,None).unwrap_or_default().trim().chars().take(100).collect()
}
fn local_ip(ip:&str)->Option<Ipv4Addr>{ip.parse::<Ipv4Addr>().ok().filter(Ipv4Addr::is_private)}
fn parse_probe(raw:&str)->Probe{
    let mut p=Probe::default();let mut external=[None,None,None];let mut scale=100.0;
    let mut section="";let mut supply=std::collections::BTreeMap::new();
    let mut counters=Vec::new();let mut energies=Vec::new();let mut full=Vec::new();let mut design=Vec::new();
    for l in raw.lines().map(str::trim){
        if ["WT_BATTERY","WT_PROPERTIES","WT_SYS","WT_IP"].contains(&l){section=l;continue;}
        if section=="WT_BATTERY"{
            if let Some((k,v))=l.split_once(':'){
                let v=v.trim();match k.trim(){
                    "AC powered"=>external[0]=v.parse::<bool>().ok(),
                    "USB powered"=>external[1]=v.parse::<bool>().ok(),
                    "Wireless powered"=>external[2]=v.parse::<bool>().ok(),
                    "level"=>p.soc=v.parse::<f64>().ok().filter(|n|(0.0..=100000.0).contains(n)),
                    "scale"=>scale=v.parse::<f64>().ok().filter(|n|*n>0.0).unwrap_or(100.0),
                    "temperature"=>p.temperature_c=v.parse::<f64>().ok().map(|n|n/10.0).filter(|n|(-20.0..=100.0).contains(n)),
                    "status"=>p.status=v.parse::<i64>().ok(),
                    "Charge counter"=>p.charge_counter_uah=plausible_charge(v.parse().ok()),
                    _=>{}
                }
            }
        }else if section=="WT_SYS"{
            let parts=l.split('\t').collect::<Vec<_>>();
            if parts.len()==3&&parts[0]=="WT_SUPPLY"&&parts[1].bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b)){
                supply.insert(parts[1],parts[2]);
            }else if parts.len()==4&&parts[0]=="WT_VALUE"&&supply.get(parts[1]).is_some_and(|t|t.eq_ignore_ascii_case("battery")||parts[1].eq_ignore_ascii_case("bms")){
                let k=parts[2];let v=parts[3];
                if ["charge_counter","charge_full","charge_full_design","current_now","current_avg","voltage_now","energy_now","capacity","temp","cycle_count","status","health","technology"].contains(&k)&&v.len()<80&&v.chars().all(|c|c.is_ascii_alphanumeric()||" ._+-".contains(c)){
                    p.sources.push(format!("sysfs {}/{} = {} (unidades nativas; no siempre verificables)",parts[1],k,v));
                    let charge=plausible_charge(v.parse().ok()).filter(|n|*n>=100000.0);
                    match k{
                        "charge_counter"=>{if let Some(n)=charge{counters.push((n,parts[1].to_owned()))}},
                        "energy_now"=>{if let Some(n)=v.parse::<f64>().ok().filter(|n|(1000.0..=500_000_000.0).contains(n)){energies.push((n,parts[1].to_owned()))}},
                        "charge_full"=>{if let Some(n)=charge{full.push(n/1000.0)}},
                        "charge_full_design"=>{if let Some(n)=charge{design.push(n/1000.0)}},
                        _=>{}
                    }
                }
            }
        }else if section=="WT_IP"{
            let c=l.split_whitespace().collect::<Vec<_>>();
            if c.len()>3&&(c[1].starts_with("wlan")||c[1].starts_with("wifi"))&&c[2]=="inet"{
                if let Some(ip)=c[3].split('/').next().and_then(local_ip){p.ip=Some(ip.to_string());}
            }
        }else if section=="WT_PROPERTIES"&&l.len()<160&&["charge","current","energy","voltage","capacity"].iter().any(|k|l.to_ascii_lowercase().contains(k)){
            if l.chars().all(|c|c.is_ascii_alphanumeric()||" ._+-:=,[]".contains(c)){p.sources.push(format!("batteryproperties: {l}"));}
        }
    }
    p.soc=p.soc.map(|n|n*100.0/scale).filter(|n|(0.0..=100.0).contains(n));
    p.plugged=if external.iter().any(|x|*x==Some(true)){Some(true)}else if external.iter().all(|x|*x==Some(false)){Some(false)}else{None};
    fn consistent(nums:&[f64])->Option<f64>{let first=*nums.first()?;nums.iter().all(|n|(n-first).abs()<first*0.05).then_some(first)}
    p.design_mah=consistent(&design);p.controller_full_mah=consistent(&full);
    if p.charge_counter_uah.is_some(){p.sources.push("dumpsys battery: contador de carga (µAh)".into());}
    if let Some(full)=p.controller_full_mah.or(p.design_mah){
        let candidates=counters.iter().map(|(n,_)|*n).collect::<Vec<_>>();
        if let Some(n)=consistent(&candidates){
            if p.soc.is_some_and(|soc|(n/(full*1000.0)-soc/100.0).abs()<=0.20){
                p.sys_counter_uah=Some(n);p.sys_counter_source=counters.first().map(|(_,name)|format!("sysfs {name}/charge_counter (µAh plausibles por SOC y capacidad declarada)"));
            }
        }
    }
    let candidates=energies.iter().map(|(n,_)|*n).collect::<Vec<_>>();
    p.sys_energy_uwh=consistent(&candidates);
    p.sys_energy_source=energies.first().map(|(_,name)|format!("sysfs {name}/energy_now (µWh contrastados con carga y tensión)"));
    if raw.contains("UPDATES STOPPED"){p.plugged=None;p.sources.push("Android indica que se han detenido las actualizaciones de batería; telemetría simulada no aceptada.".into());}
    p
}
pub fn probe(path:&str,serial:&str)->Result<Probe,String>{
    if !adb::devices(path)?.iter().any(|d|d.serial==serial&&d.state=="device"){return Err("Dispositivo no disponible o no autorizado".into());}
    if serial.contains(':')||serial.ends_with(".local")||serial.contains("_adb-tls"){return Err("Selecciona la conexión USB inicial del teléfono.".into());}
    let mut p=parse_probe(&shell(path,serial,PROBE,20,None)?);
    p.model=getprop(path,serial,"ro.product.model");p.manufacturer=getprop(path,serial,"ro.product.manufacturer");
    p.secure_available=getprop(path,serial,"ro.build.version.sdk").parse::<u32>().is_ok_and(|n|n>=30);
    Ok(p)
}
fn charge_status(path:&str,serial:&str,cancel:Option<&AtomicBool>)->Result<Probe,String>{
    let raw=shell(path,serial,"dumpsys battery",8,cancel)?;
    Ok(parse_probe(&format!("WT_BATTERY\n{raw}")))
}
fn plausible_charge(v:Option<f64>)->Option<f64>{v.filter(|n|n.is_finite()&&(0.0..=100_000_000.0).contains(n))}
#[derive(Deserialize,Clone)]
pub struct Config{
    pub mode:String,pub legacy:bool,pub legacy_consent:bool,pub port:Option<u16>,pub pair_port:Option<u16>,pub pair_code:Option<String>,pub commercial_mah:Option<f64>,
}
impl Config{
    fn levels(&self)->Result<(u8,u8),String>{match self.mode.as_str(){"quick"=>Ok((80,60)),"standard"=>Ok((100,20)),"complete"=>Ok((100,10)),_=>Err("Modalidad desconocida".into())}}
}
#[derive(Clone,Serialize,Deserialize,Debug,Default)]
pub struct Sample{
    utc:String,elapsed_s:f64,device_elapsed_ms:Option<u64>,soc:Option<f64>,current_ma:Option<f64>,average_ma:Option<f64>,voltage_v:Option<f64>,temperature_c:Option<f64>,
    charge_uah:Option<f64>,energy_wh:Option<f64>,charge_source:Option<String>,energy_source:Option<String>,plugged:Option<bool>,workload:bool,connected:bool,
    brightness_system_raw:Option<u64>,brightness_mode:Option<u64>,brightness_verified:Option<bool>,refresh_hz:Option<f64>,display_reported_hz:Option<f64>,refresh_verified:Option<bool>,refresh_min_hz:Option<f64>,refresh_peak_hz:Option<f64>,media_volume:Option<u64>,media_volume_max:Option<u64>,wifi_verified:Option<bool>,wifi_bytes:Option<u64>,wifi_bursts:Option<u64>,wifi_age_ms:Option<u64>,wifi_host_bytes:Option<u64>,foreground_verified:Option<bool>,focus_epoch:Option<u64>,focus_recovery_ms:Option<u64>,thermal_status:Option<u64>,health:Option<u64>,reason:String,
}
impl Sample{
    fn power(&self)->Option<f64>{Some(self.voltage_v?*self.current_ma?/1000.0)}
}
fn number(v:&Value,key:&str,min:f64,max:f64)->Option<f64>{v.get(key)?.as_f64().filter(|n|n.is_finite()&&*n>=min&&*n<=max)}
fn parse_sample(v:&Value,token:&str,elapsed:f64)->Result<Sample,String>{
    if v["token"].as_str()!=Some(token){return Err("La telemetría no corresponde a esta sesión".into());}
    let charge=number(v,"charge_uah",0.0,100_000_000.0);
    // Android BatteryManager specifies positive = charging, negative = discharging.
    // The exported normalized current is positive for net discharge, not abs().
    let current=number(v,"current_ua",-50_000_000.0,50_000_000.0).map(|n|-n/1000.0);
    Ok(Sample{utc:chrono::Utc::now().to_rfc3339(),elapsed_s:elapsed,device_elapsed_ms:v["elapsed_ms"].as_u64(),soc:number(v,"soc",0.0,100.0),
        current_ma:current,average_ma:number(v,"current_avg_ua",-50_000_000.0,50_000_000.0).map(|n|-n/1000.0),
        voltage_v:number(v,"voltage_mv",2000.0,20000.0).map(|n|n/1000.0),
        temperature_c:number(v,"temperature_deci_c",-200.0,1000.0).map(|n|n/10.0),
        charge_uah:charge,charge_source:charge.map(|_|"BatteryManager CHARGE_COUNTER (µAh)".into()),
        energy_wh:number(v,"energy_nwh",0.0,1e12).map(|n|n/1e9),energy_source:number(v,"energy_nwh",0.0,1e12).map(|_|"BatteryManager ENERGY_COUNTER (nWh)".into()),
        plugged:v["plugged"].as_i64().filter(|n|*n>=0).map(|n|n!=0),workload:v["workload"].as_bool().unwrap_or(false),connected:true,
        brightness_system_raw:v["brightness_system_raw"].as_u64().filter(|n|*n<=255),brightness_mode:v["brightness_mode"].as_u64().filter(|n|*n<=1),brightness_verified:v["brightness_verified"].as_bool(),
        refresh_hz:number(v,"refresh_hz",1.0,1000.0),display_reported_hz:number(v,"display_reported_hz",1.0,1000.0),refresh_verified:v["refresh_verified"].as_bool(),refresh_min_hz:None,refresh_peak_hz:None,media_volume:v["media_volume"].as_u64().filter(|n|*n<=1000),media_volume_max:v["media_volume_max"].as_u64().filter(|n|*n<=1000),wifi_verified:v["wifi_verified"].as_bool(),wifi_bytes:v["wifi_bytes"].as_u64(),wifi_bursts:v["wifi_bursts"].as_u64(),wifi_age_ms:v["wifi_age_ms"].as_u64(),wifi_host_bytes:None,foreground_verified:v["foreground_verified"].as_bool(),focus_epoch:v["focus_epoch"].as_u64(),focus_recovery_ms:v["focus_recovery_ms"].as_u64(),thermal_status:v["thermal_status"].as_u64(),health:v["health"].as_u64(),reason:v["reason"].as_str().unwrap_or("unknown").chars().take(80).collect()})
}
fn brightness_ok(s:&Sample)->bool{
    s.brightness_verified==Some(true)&&s.brightness_mode==Some(0)&&matches!(s.brightness_system_raw,Some(127|128))
}
fn near_60(hz:Option<f64>)->bool{hz.is_some_and(|v|(v-60.0).abs()<=0.25)}
fn refresh_ok(s:&Sample)->bool{
    s.refresh_verified==Some(true)&&near_60(s.refresh_hz)&&
        // At the terminal snapshot, the helper may already have restored the
        // limits when ADB reads them. Its reported mode was captured before restoration.
        (s.reason=="target_reached"||(near_60(s.refresh_min_hz)&&near_60(s.refresh_peak_hz)))
}
fn audio_ok(s:&Sample)->bool{s.media_volume==Some(0)}
fn wifi_ok(s:&Sample)->bool{
    s.wifi_verified==Some(true)&&s.wifi_age_ms.is_some_and(|age|age<=19_000)&&
    s.wifi_bursts.zip(s.wifi_bytes).is_some_and(|(bursts,bytes)|bursts>0&&bursts.checked_mul(battery_wifi::BURST_BYTES)==Some(bytes))&&
    s.wifi_bytes.zip(s.wifi_host_bytes).is_some_and(|(received,sent)|received<=sent.saturating_add(65_536))
}
fn conditions_ok(s:&Sample)->bool{brightness_ok(s)&&refresh_ok(s)&&audio_ok(s)&&wifi_ok(s)&&s.foreground_verified==Some(true)&&s.focus_epoch.is_some()}
fn valid_start(soc:Option<f64>,target:u8)->bool{
    soc.is_some_and(|n|n.is_finite()&&n<=100.0&&n>target as f64)
}
fn safety(s:&Sample,target:u8)->Option<&'static str>{
    if s.plugged!=Some(false){return Some("Alimentación externa o estado no verificable");}
    if s.temperature_c.is_none_or(|t|t>=45.0){return Some("Temperatura de batería ≥45 °C o no verificable");}
    if s.health!=Some(2)||s.thermal_status.is_some_and(|t|t>=3){return Some("Estado de batería o térmico no seguro");}
    if s.soc.is_none(){return Some("Porcentaje de batería no disponible");}
    if matches!(s.reason.as_str(),"wifi_setup_failed"|"wifi_stream_failed"){return Some("No se pudo mantener la carga Wi-Fi; comprueba el cortafuegos del PC y la red local");}
    if s.reason=="refresh_60_unsupported"{return Some("La pantalla no ofrece un modo de 60 Hz a la resolución actual");}
    if !brightness_ok(s){return Some("Brillo manual al 50 % no aplicado, modificado o no verificable");}
    if !audio_ok(s){return Some("Volumen multimedia al 0 % no aplicado, modificado o no verificable");}
    if s.reason=="focus_recovery_timeout"{return Some("No se pudo recuperar el foco del reproductor en 45 segundos");}
    if s.reason=="target_reached"{return Some("Objetivo alcanzado");}
    if s.reason=="recovering_focus"{
        // Safety interlocks above still apply; Wi-Fi must remain healthy.
        if !wifi_ok(s){return Some("Transferencias Wi-Fi incompletas durante la recuperación");}
        return None;
    }
    if !refresh_ok(s){return Some("Frecuencia de 60 Hz no aplicada, modificada o no verificable");}
    if !wifi_ok(s){return Some("Transferencias Wi-Fi incompletas, no verificadas o interrumpidas; comprueba el cortafuegos del PC y la red local");}
    if s.reason=="target_reached"||s.soc.is_some_and(|n|n<=target as f64){return Some("Objetivo alcanzado");}
    if !s.workload||s.foreground_verified!=Some(true){return Some("Reproducción interrumpida");}
    None
}
#[derive(Serialize,Clone,Default,Debug)]
pub struct Metrics{
    elapsed_s:f64,initial_soc:Option<f64>,final_soc:Option<f64>,progress_pct:Option<f64>,remaining_s:Option<f64>,
    charge_integrated_mah:Option<f64>,charge_counter_mah:Option<f64>,energy_integrated_wh:Option<f64>,energy_counter_wh:Option<f64>,
    capacity_current_mah:Option<f64>,capacity_counter_mah:Option<f64>,avg_w:Option<f64>,avg_ma:Option<f64>,autonomy_extrapolated_s:Option<f64>,
    temp_avg_c:Option<f64>,temp_max_c:Option<f64>,wifi_received_bytes:Option<u64>,wifi_avg_mbps:Option<f64>,current_coverage:f64,energy_coverage:f64,workload_coverage:f64,
    counter_valid:bool,energy_counter_valid:bool,counter_soc_derived:bool,focus_interruptions:u64,focus_recovery_s:f64,excluded_s:f64,discrepancy_pct:Option<f64>,quality:String,
}
// A fuel gauge may expose charge_counter synthesized from integer SOC and
// full/design capacity. Detect an exact proportional staircase, rather than
// treating it as independent coulomb-counting evidence.
fn soc_linked_counter(samples:&[Sample])->bool{
    let mut baseline=None::<f64>;let mut levels=std::collections::BTreeSet::new();let mut count=0usize;
    for s in samples.iter().filter(|s|s.connected){
        let Some((soc,q))=s.soc.zip(s.charge_uah)else{continue;};
        if soc<=0.0||soc.fract()!=0.0||q<=0.0{return false;}
        let full=q*100.0/soc;
        if let Some(b)=baseline{if (full-b).abs()>100.0{return false;}}else{baseline=Some(full);}
        levels.insert(soc as u8);count+=1;
    }
    levels.len()>=3&&count>=levels.len()*2
}
fn metrics(samples:&[Sample],target:u8)->Metrics{
    let mut m=Metrics::default();m.quality="insuficiente".into();
    let (Some(first),Some(last))=(samples.first(),samples.last())else{return m;};
    m.elapsed_s=(last.elapsed_s-first.elapsed_s).max(0.0);m.initial_soc=first.soc;m.final_soc=samples.iter().rev().find_map(|s|s.soc);
    let delta=match (m.initial_soc,m.final_soc){(Some(a),Some(b))=>(a-b).max(0.0),_=>0.0};
    if let Some(a)=m.initial_soc{if a>target as f64{m.progress_pct=Some((100.0*delta/(a-target as f64)).clamp(0.0,100.0));}}
    let mut mah=0.0;let mut wh=0.0;let mut cur_time=0.0;let mut energy_time=0.0;let mut work_time=0.0;
    let mut counter_ok=first.charge_uah.is_some()&&first.charge_source.is_some();let mut energy_ok=first.energy_wh.is_some();
    let mut temp_time=0.0;let mut temp_sum=0.0;
    for s in samples{if let Some(t)=s.temperature_c{m.temp_max_c=Some(m.temp_max_c.map_or(t,|v|v.max(t)));}}
    for w in samples.windows(2){
        let (a,b)=(&w[0],&w[1]);let dt=b.elapsed_s-a.elapsed_s;
        let endpoint=b.reason=="target_reached";
        let valid=dt>0.0&&dt<=12.0&&a.connected&&b.connected&&a.workload&&(b.workload||endpoint)&&conditions_ok(a)&&conditions_ok(b)&&a.plugged==Some(false)&&b.plugged==Some(false)&&a.device_elapsed_ms.zip(b.device_elapsed_ms).is_some_and(|(x,y)|y>x)&&a.focus_epoch.zip(b.focus_epoch).is_some_and(|(x,y)|x==y);
        if !valid{counter_ok=false;energy_ok=false;continue;}
        work_time+=dt;
        if let (Some(x),Some(y))=(a.current_ma,b.current_ma){mah+=(x+y)*0.5*dt/3600.0;cur_time+=dt;}
        if let (Some(x),Some(y))=(a.power(),b.power()){wh+=(x+y)*0.5*dt/3600.0;energy_time+=dt;}
        if let (Some(x),Some(y))=(a.temperature_c,b.temperature_c){temp_sum+=(x+y)*0.5*dt;temp_time+=dt;}
        // Bound jumps by 50 A and a 2 mAh quantization allowance; an increasing
        // counter or changing source invalidates the independent endpoint method.
        counter_ok &= a.charge_source==b.charge_source&&a.charge_uah.zip(b.charge_uah).is_some_and(|(x,y)|x>=y&&x-y<=50_000_000.0*dt/3600.0+2000.0);
        energy_ok &= a.energy_source.is_some()&&a.energy_source==b.energy_source&&a.energy_wh.zip(b.energy_wh).is_some_and(|(x,y)|x>=y&&x-y<=1000.0*dt/3600.0+0.01);
    }
    let duration=m.elapsed_s;
    m.focus_interruptions=samples.iter().filter_map(|s|s.focus_epoch).max().unwrap_or(0);
    m.focus_recovery_s=samples.iter().filter_map(|s|s.focus_recovery_ms).max().unwrap_or(0) as f64/1000.0;
    m.excluded_s=(duration-work_time).max(0.0);
    if let Some((a,b))=first.wifi_bytes.zip(last.wifi_bytes){
        m.wifi_received_bytes=b.checked_sub(a);
        if duration>0.0{m.wifi_avg_mbps=m.wifi_received_bytes.map(|n|n as f64*8.0/duration/1e6);}
    }
    if duration>0.0{m.current_coverage=cur_time/duration;m.energy_coverage=energy_time/duration;m.workload_coverage=work_time/duration;}
    if cur_time>0.0&&(mah>0.0){m.charge_integrated_mah=Some(mah);m.avg_ma=Some(mah*3600.0/cur_time);}
    if energy_time>0.0&&wh>0.0{m.energy_integrated_wh=Some(wh);m.avg_w=Some(wh*3600.0/energy_time);}
    m.counter_soc_derived=soc_linked_counter(samples);
    if counter_ok&&!m.counter_soc_derived&&samples.len()>1{m.charge_counter_mah=first.charge_uah.zip(last.charge_uah).map(|(a,b)|(a-b)/1000.0).filter(|x|*x>0.0);}
    if energy_ok&&samples.len()>1{m.energy_counter_wh=first.energy_wh.zip(last.energy_wh).map(|(a,b)|a-b).filter(|x|*x>0.0);}
    m.counter_valid=m.charge_counter_mah.is_some();m.energy_counter_valid=m.energy_counter_wh.is_some();
    if temp_time>0.0{m.temp_avg_c=Some(temp_sum/temp_time);}
    // No extrapolation on a tiny SOC range or poorly covered workload.
    let wifi_cadence_ok=duration>=60.0&&m.wifi_received_bytes.is_some_and(|bytes|{
        let expected=duration*1e3/battery_wifi::PERIOD_MS as f64*battery_wifi::BURST_BYTES as f64;
        (bytes as f64-expected).abs()<=battery_wifi::BURST_BYTES as f64*2.0
    });
    if delta>=10.0&&m.workload_coverage>=0.95&&wifi_cadence_ok{
        if m.current_coverage>=0.95{m.capacity_current_mah=m.charge_integrated_mah.map(|q|q*100.0/delta);}
        m.capacity_counter_mah=m.charge_counter_mah.map(|q|q*100.0/delta);
        m.autonomy_extrapolated_s=Some(duration*100.0/delta);
    }
    if delta>=2.0&&duration>0.0{if let Some(b)=m.final_soc{m.remaining_s=Some((b-target as f64).max(0.0)*duration/delta);}}
    if let (Some(a),Some(b))=(m.capacity_current_mah,m.capacity_counter_mah){m.discrepancy_pct=Some((a-b).abs()/((a+b)*0.5)*100.0);}
    m.quality=if delta<10.0||m.workload_coverage<0.8||!wifi_cadence_ok{"insuficiente"}else if m.capacity_current_mah.is_none()&&m.capacity_counter_mah.is_none(){"baja (solo autonomía)"}else if delta>=70.0&&m.current_coverage>=0.98&&m.workload_coverage>=0.98&&m.discrepancy_pct.is_some_and(|d|d<=10.0){"alta"}else if delta>=40.0&&m.workload_coverage>=0.95&&m.discrepancy_pct.is_none_or(|d|d<=20.0){"media"}else{"baja"}.into();
    m
}
#[derive(Serialize,Clone)]
pub struct Progress{phase:String,detail:String,latest:Option<Sample>,metrics:Option<Metrics>}
fn emit_phase(emit:&dyn Fn(Progress),phase:&str,detail:&str){emit(Progress{phase:phase.into(),detail:detail.into(),latest:None,metrics:None});}
#[derive(Serialize)]
pub struct Report{
    methodology:String,workload_hash:String,helper_hash:String,device:Probe,mode:String,start_target:Option<f64>,recommended_start:u8,end_target:u8,
    connection_mode:String,commercial_mah:Option<f64>,metrics:Metrics,comparisons:Value,reason:String,restoration:Vec<String>,
    samples:Vec<Sample>,sample_count:usize,first_sample:Option<Sample>,last_sample:Option<Sample>,csv_path:String,json_path:String,limitations:Vec<String>,
}
impl Report {
    pub fn summary_json(&self)->Result<Value,String>{
    let mut summary=serde_json::to_value(self).map_err(|e|e.to_string())?;
    if let Some(obj)=summary.as_object_mut(){
        obj.remove("samples"); // CSV is the single source of full telemetry.
        obj.insert("telemetry_format".into(),json!("CSV completo, una fila por muestra; JSON resumido con primera y última muestra"));
    }
        Ok(summary)
    }
}
#[derive(Clone,Copy,Debug,Serialize,PartialEq,Eq)]
struct ScreenSettings{brightness:u8,mode:u8}
fn parse_screen_settings(raw:&str)->Result<ScreenSettings,String>{
    let vals=raw.lines().map(str::trim).filter(|v|!v.is_empty()).collect::<Vec<_>>();
    if vals.len()!=2{return Err("No se pudieron leer los ajustes originales de brillo.".into());}
    let brightness=vals[0].parse::<u8>().map_err(|_|"Escala de brillo no reconocida (se requiere 0–255).")?;
    let mode=vals[1].parse::<u8>().ok().filter(|m|*m<=1).ok_or("Modo de brillo no reconocido.")?;
    Ok(ScreenSettings{brightness,mode})
}
fn read_screen_settings(path:&str,serial:&str,cancel:Option<&AtomicBool>)->Result<ScreenSettings,String>{
    parse_screen_settings(&shell(path,serial,"settings --user current get system screen_brightness; settings --user current get system screen_brightness_mode",8,cancel)?)
}
fn restore_screen_settings(path:&str,serial:&str,previous:ScreenSettings)->Result<(),String>{
    let cmd=format!("settings --user current put system screen_brightness {} && settings --user current put system screen_brightness_mode {}",previous.brightness,previous.mode);
    shell(path,serial,&cmd,8,None)?;
    let now=read_screen_settings(path,serial,None)?;
    if now.mode!=previous.mode||(previous.mode==0&&now.brightness!=previous.brightness){return Err("La lectura posterior no coincide con los ajustes originales.".into());}
    Ok(())
}
#[derive(Clone,Debug,Serialize,PartialEq,Eq)]
struct RefreshLimits{min:Option<String>,peak:Option<String>}
fn parse_refresh_value(raw:&str)->Result<Option<String>,String>{
    let s=raw.trim();
    if s=="null"{return Ok(None);}
    if !s.is_empty()&&s.len()<=32&&s.bytes().all(|b|b.is_ascii_digit()||b".+-eE".contains(&b))&&
        s.parse::<f64>().is_ok_and(|v|v.is_finite()&&(0.0..=1000.0).contains(&v)){return Ok(Some(s.to_owned()));}
    Err("Valor original de frecuencia de pantalla no reconocido.".into())
}
fn parse_refresh_limits(raw:&str)->Result<RefreshLimits,String>{
    let vals=raw.lines().map(str::trim).filter(|v|!v.is_empty()).collect::<Vec<_>>();
    if vals.len()!=2{return Err("No se pudieron leer los límites originales de frecuencia.".into());}
    Ok(RefreshLimits{min:parse_refresh_value(vals[0])?,peak:parse_refresh_value(vals[1])?})
}
const REFRESH_READ:&str="settings --user current get system min_refresh_rate; settings --user current get system peak_refresh_rate";
fn read_refresh_limits(path:&str,serial:&str,cancel:Option<&AtomicBool>)->Result<RefreshLimits,String>{
    parse_refresh_limits(&shell(path,serial,REFRESH_READ,8,cancel)?)
}
fn rate_number(v:&Option<String>)->Option<f64>{v.as_deref()?.parse().ok()}
fn rate_equal(a:&Option<String>,b:&Option<String>)->bool{
    match (rate_number(a),rate_number(b)){(Some(x),Some(y))=>(x-y).abs()<0.001,(None,None)=>a.is_none()&&b.is_none(),_=>false}
}
fn write_refresh_limits(path:&str,serial:&str,limits:&RefreshLimits,cancel:Option<&AtomicBool>)->Result<(),String>{
    fn command(key:&str,value:&Option<String>)->String{
        match value{Some(v)=>format!("settings --user current put system {key} {v}"),None=>format!("settings --user current delete system {key}")}
    }
    // Try both writes even if the first fails; each is then read back.
    let a=shell(path,serial,&command("peak_refresh_rate",&limits.peak),8,cancel);
    let b=shell(path,serial,&command("min_refresh_rate",&limits.min),8,cancel);
    a?;b?;
    let actual=read_refresh_limits(path,serial,cancel)?;
    if !rate_equal(&actual.min,&limits.min)||!rate_equal(&actual.peak,&limits.peak){return Err("Android no confirmó los límites de frecuencia solicitados.".into());}
    Ok(())
}
fn parse_media_volume(raw:&str)->Option<u64>{
    raw.lines().find_map(|line|line.split_once("volume is ").and_then(|(_,v)|v.split_whitespace().next()).and_then(|v|v.parse::<u64>().ok()).filter(|v|*v<=1000))
}
fn read_media_volume(path:&str,serial:&str,cancel:Option<&AtomicBool>)->Result<u64,String>{
    for cmd in ["cmd media_session volume --stream 3 --get","media volume --stream 3 --get"]{
        if let Ok(raw)=shell(path,serial,cmd,8,cancel){if let Some(v)=parse_media_volume(&raw){return Ok(v);}}
    }
    Err("No se pudo leer el volumen multimedia original.".into())
}
fn restore_media_volume(path:&str,serial:&str,volume:u64)->Result<(),String>{
    if read_media_volume(path,serial,None).ok()==Some(volume){return Ok(());}
    for prefix in ["cmd media_session volume","media volume"]{
        let _=shell(path,serial,&format!("{prefix} --stream 3 --set {volume}"),8,None);
        if read_media_volume(path,serial,None).ok()==Some(volume){return Ok(());}
    }
    Err("No se pudo verificar el volumen multimedia restaurado.".into())
}
struct Connection<'a>{path:&'a str,usb:&'a str,endpoint:String,legacy:bool,tcp_enabled:bool,verified:bool,installed:bool,marker:String,brightness_previous:Option<ScreenSettings>,refresh_previous:Option<RefreshLimits>,volume_previous:Option<u64>}
impl Connection<'_>{
    fn clean(&mut self)->Vec<String>{
        let mut out=Vec::new();
        // Recheck identity before sending cleanup commands to a potentially reused IP.
        let remote=if self.verified&&shell(self.path,&self.endpoint,&format!("cat /data/local/tmp/{}",self.marker),5,None).is_ok_and(|v|v.trim()==self.marker){Some(self.endpoint.as_str())}else{None};
        let usb=if shell(self.path,self.usb,&format!("cat /data/local/tmp/{}",self.marker),5,None).is_ok_and(|v|v.trim()==self.marker){Some(self.usb)}else{None};
        let selected=remote.or(usb);
        // Stop the helper before restoring via ADB, so it cannot change settings again.
        if self.installed{if let Some(s)=selected{let _=shell(self.path,s,&format!("am force-stop {PACKAGE}"),8,None);}}
        if let Some(previous)=self.brightness_previous{
            if let Some(s)=selected{
                match restore_screen_settings(self.path,s,previous){
                    Ok(())=>out.push(format!("Brillo restaurado: valor original {}, modo {} (si automático, el valor puede variar).",previous.brightness,previous.mode)),
                    Err(e)=>out.push(format!("No se confirmó la restauración del brillo: {e}. Restablece manualmente valor {} y modo {} (0 manual, 1 automático).",previous.brightness,previous.mode))
                }
            }else{out.push(format!("No se pudo verificar la restauración del brillo por ADB. El vigilante local intenta restaurarlo. Ajustes originales: valor {}, modo {} (0 manual, 1 automático).",previous.brightness,previous.mode));}
        }
        if let Some(ref previous)=self.refresh_previous{
            if let Some(s)=selected{
                match write_refresh_limits(self.path,s,previous,None){
                    Ok(())=>out.push(format!("Límites de frecuencia restaurados: mínimo {:?}, máximo {:?}.",previous.min,previous.peak)),
                    Err(e)=>out.push(format!("No se confirmó restauración de frecuencia: {e}. Originales: mínimo {:?}, máximo {:?}; null significa eliminar el ajuste.",previous.min,previous.peak))
                }
            }else{out.push(format!("No se pudo verificar la restauración de frecuencia por ADB. Originales: mínimo {:?}, máximo {:?}. Consulta ajustes-pantalla-originales.json.",previous.min,previous.peak));}
        }
        if let Some(volume)=self.volume_previous{
            if let Some(s)=selected{
                match restore_media_volume(self.path,s,volume){
                    Ok(())=>out.push(format!("Volumen multimedia original restaurado: {volume}.")),
                    Err(e)=>out.push(format!("{e} Valor original: {volume}."))
                }
            }else{out.push(format!("No se pudo verificar el volumen restaurado por ADB. Valor original: {volume}."));}
        }
        if self.installed{
            if let Some(s)=selected{
                // Remove the special settings access even if uninstall subsequently fails.
                let revoke=shell(self.path,s,&format!("appops set --user current {PACKAGE} WRITE_SETTINGS default"),8,None);
                let result=call(self.path,&["-s",s,"uninstall",PACKAGE],25,None);
                if result.is_ok_and(|v|v.contains("Success")){out.push("Reproductor temporal eliminado.".into());}
                else{out.push("No se pudo verificar la eliminación del reproductor; desinstala WindozeTrust Battery Test manualmente.".into());if revoke.is_err(){out.push("No se pudo confirmar la revocación del acceso a modificar ajustes del sistema.".into());}}
            }else{out.push("No se pudo restaurar por ADB. El vigilante local detiene el vídeo en 25 s; desinstala WindozeTrust Battery Test manualmente.".into());}
        }
        if self.tcp_enabled{
            if let Some(s)=selected{
                // adb usb restarts adbd on USB, not just the client connection.
                let _=shell(self.path,s,&format!("rm -f /data/local/tmp/{}",self.marker),5,None);
                let result=call(self.path,&["-s",s,"usb"],15,None);
                if result.is_ok_and(|v|v.to_ascii_lowercase().contains("restarting in usb")){out.push("Se solicitó volver a ADB USB; verifica en Opciones de desarrollador que TCP/IP está desactivado.".into());}
                else{out.push("No se pudo confirmar la desactivación de ADB TCP/IP. Reconecta USB y ejecuta adb -s SERIAL usb o desactiva depuración USB.".into());}
            }else{out.push("ADB TCP/IP puede seguir habilitado. Desactiva la depuración desde el teléfono o reconecta USB y ejecuta adb -s SERIAL usb.".into());}
        }else if let Some(s)=selected{let _=shell(self.path,s,&format!("rm -f /data/local/tmp/{}",self.marker),5,None);}
        if !self.endpoint.is_empty(){let _=call(self.path,&["disconnect",&self.endpoint],8,None);}
        if !self.legacy{out.push("Si activaste Depuración inalámbrica para la prueba, desactívala manualmente en Android; no se modificó ese ajuste.".into());}
        out
    }
}
fn mdns_port(path:&str,ip:&str)->Option<u16>{
    let r=call(path,&["mdns","services"],8,None).ok()?;
    let ports=r.lines().filter(|l|l.contains("_adb-tls-connect")).filter_map(|l|l.split_whitespace().last()).filter_map(|v|v.rsplit_once(':')).filter(|(a,_)|*a==ip).filter_map(|(_,p)|p.parse::<u16>().ok()).collect::<std::collections::BTreeSet<_>>();
    (ports.len()==1).then(||*ports.iter().next().unwrap())
}
fn wait_cancel(cancel:&AtomicBool,duration:Duration)->bool{
    let i=Instant::now();while i.elapsed()<duration{if cancel.load(Ordering::Relaxed){return false;}thread::sleep(Duration::from_millis(100));}true
}
fn request_focus(c:&Connection,token:&str,cancel:&AtomicBool){
    let command=format!("if [ \"$(cat /data/local/tmp/{})\" = \"{}\" ]; then am start -n {PACKAGE}/.BatteryActivity -f 0x30020000 --es token {token} --ez recover_only true; fi",c.marker,c.marker);
    let _=shell(c.path,&c.endpoint,&command,5,Some(cancel));
}
fn checked_sample(c:&Connection,token:&str,elapsed:f64,cancel:&AtomicBool)->Result<Sample,String>{
    // One scoped ADB command supplies a heartbeat, reads the app snapshot and
    // corroborates charge counter with dumpsys battery when API is unavailable.
    let sys=PROBE.split_once("echo WT_SYS").map(|(_,v)|v.split_once("echo WT_IP").map(|(a,_)|a).unwrap_or(v)).unwrap_or("");
    let command=format!("if [ \"$(cat /data/local/tmp/{})\" != \"{}\" ]; then exit 13; fi; am broadcast -a {PACKAGE}.HEARTBEAT -p {PACKAGE} --es token {token} >/dev/null 2>&1; run-as {PACKAGE} cat files/status.json; echo; echo WT_REFRESH; {REFRESH_READ}; echo WT_BATTERY; dumpsys battery; echo WT_SYS; {sys}",c.marker,c.marker);
    let raw=shell(c.path,&c.endpoint,&command,8,Some(cancel))?;
    let (j,rest)=raw.split_once("\nWT_REFRESH").ok_or("Telemetría del reproductor no disponible")?;
    let (limits,rest)=rest.split_once("\nWT_BATTERY").ok_or("Telemetría de frecuencia no disponible")?;
    let v:Value=serde_json::from_str(j.trim()).map_err(|_|"Telemetría del reproductor inválida")?;
    let mut s=parse_sample(&v,token,elapsed)?;
    if let Ok(r)=parse_refresh_limits(limits){s.refresh_min_hz=rate_number(&r.min);s.refresh_peak_hz=rate_number(&r.peak);}
    let p=parse_probe(&format!("WT_BATTERY\n{rest}"));
    if s.charge_uah.is_none(){
        s.charge_uah=p.charge_counter_uah;s.charge_source=s.charge_uah.map(|_|"dumpsys battery (µAh)".into());
        if s.charge_uah.is_none(){s.charge_uah=p.sys_counter_uah;s.charge_source=p.sys_counter_source;}
    }
    if s.energy_wh.is_none(){
        if let (Some(q),Some(v),Some(e))=(s.charge_uah,s.voltage_v,p.sys_energy_uwh){
            let expected=q*v/1e6;let wh=e/1e6;
            if expected>0.0&&(wh-expected).abs()<=0.40*expected{s.energy_wh=Some(wh);s.energy_source=p.sys_energy_source;}
        }
    }
    if p.sources.iter().any(|v|v.contains("telemetría simulada")){s.plugged=None;}
    if p.plugged==Some(true){s.plugged=Some(true);}
    Ok(s)
}
// The complete five-second samples are written once to CSV. Limit the IPC
// chart to 400 representative points; retain the final status, including failures.
fn chart_samples(samples:&[Sample])->Vec<Sample>{
    if samples.len()<=400{return samples.to_vec();}
    (0..400).map(|i|samples[i*(samples.len()-1)/399].clone()).collect()
}
fn csv_sample(writer:&mut csv::Writer<fs::File>,sample:&Sample)->Result<(),String>{writer.serialize(sample).map_err(|e|e.to_string())?;writer.flush().map_err(|e|e.to_string())}
fn comparison(m:&Metrics,p:&Probe,commercial:Option<f64>)->Value{
    let mut out=Vec::new();
    for (name,reference) in [("Diseño del controlador (sysfs, µAh)",p.design_mah),("Capacidad máxima del controlador (sysfs, µAh)",p.controller_full_mah),("Capacidad comercial introducida por el usuario",commercial)]{
        if let Some(r)=reference.filter(|n|*n>0.0){out.push(json!({"reference":name,"mah":r,"relative_current_pct":m.capacity_current_mah.map(|n|100.0*n/r),"relative_counter_pct":m.capacity_counter_mah.map(|n|100.0*n/r)}));}
    }
    json!(out)
}
pub fn run(path:&str,usb:&str,config:Config,dir:&Path,cancel:&AtomicBool,emit:&dyn Fn(Progress))->Result<Report,String>{
    let (recommended_start,target)=config.levels()?;
    if config.legacy&&!config.legacy_consent{return Err("Se necesita autorización explícita para ADB TCP/IP tradicional.".into());}
    if APK.is_empty(){return Err("Este ejecutable no contiene el reproductor Android. Instala el paquete compilado por CI.".into());}
    let p=probe(path,usb)?;
    let ip=p.ip.clone().ok_or("No se detectó una dirección IPv4 privada de Wi-Fi: conecta el teléfono a la misma LAN que el PC.")?;
    if !valid_start(p.soc,target){return Err(format!("El nivel inicial debe estar disponible y ser superior al objetivo de descarga ({target} %)."));}
    if p.temperature_c.is_none_or(|n|n>=45.0){return Err("Temperatura no segura o no disponible.".into());}
    if p.plugged!=Some(true){return Err("Conecta inicialmente el teléfono mediante USB y verifica la telemetría de alimentación.".into());}
    // Unique local path plus device-side witness, never identifying another phone by model alone.
    fs::create_dir_all(dir).map_err(|e|e.to_string())?;
    let work=tempfile::Builder::new().prefix("wtbattery-").tempdir().map_err(|e|e.to_string())?;
    let suffix=work.path().file_name().and_then(|v|v.to_str()).ok_or("Ruta temporal inválida")?;
    let token=format!("{}-{}",suffix,chrono::Utc::now().timestamp_millis());
    if !token.bytes().all(|b|b.is_ascii_alphanumeric()||b"-_".contains(&b)){return Err("Token de sesión inválido".into());}
    let folder=crate::export::report_folder(dir,"Bateria",&crate::export::terminal_label(&p.manufacturer,&p.model))?;
    let csv_path=folder.join("telemetria.csv");let json_path=folder.join("resultado.json");
    let mut writer=csv::Writer::from_path(&csv_path).map_err(|e|e.to_string())?;
    let apk_path=work.path().join("battery-helper.apk");fs::write(&apk_path,APK).map_err(|e|e.to_string())?;
    let marker=format!("{token}.id");
    shell(path,usb,&format!("printf '%s' '{marker}' > /data/local/tmp/{marker}"),8,Some(cancel))?;
    let mut c=Connection{path,usb,endpoint:String::new(),legacy:config.legacy,tcp_enabled:false,verified:false,installed:false,marker,brightness_previous:None,refresh_previous:None,volume_previous:None};
    let mut samples=Vec::new();
    let execution=(||->Result<String,String>{
        emit_phase(emit,"connecting","Estableciendo ADB inalámbrico para el dispositivo seleccionado");
        let port=if config.legacy{
            c.tcp_enabled=true;call(path,&["-s",usb,"tcpip","5555"],15,Some(cancel))?;5555
        }else{
            if let Some(port)=config.pair_port{
                let code=config.pair_code.as_deref().filter(|s|s.len()==6&&s.bytes().all(|b|b.is_ascii_digit())).ok_or("Código de vinculación de seis cifras requerido")?;
                let pair=format!("{ip}:{port}");
                let r=call(path,&["pair",&pair,code],30,Some(cancel))?;
                if !r.to_ascii_lowercase().contains("successfully paired"){return Err("No se pudo vincular la depuración segura. Comprueba el código y puerto de vinculación.".into());}
            }
            config.port.or_else(||mdns_port(path,&ip)).filter(|n|*n>0).ok_or("No se detectó el puerto TLS. Introduce el puerto de conexión que muestra Android; es distinto al de vinculación.")?
        };
        c.endpoint=format!("{ip}:{port}");
        let mut verified=false;
        for _ in 0..5{
            let _=call(path,&["connect",&c.endpoint],8,Some(cancel));
            if shell(path,&c.endpoint,&format!("cat /data/local/tmp/{}",c.marker),5,Some(cancel)).is_ok_and(|v|v.trim()==c.marker){verified=true;break;}
            if !wait_cancel(cancel,Duration::from_secs(2)){return Err("Cancelado".into());}
        }
        if !verified{return Err("No se pudo verificar que el destino inalámbrico es el mismo dispositivo USB. Comprueba la LAN, el aislamiento de clientes Wi-Fi y el puerto.".into());}
        c.verified=true;
        let phone=local_ip(&ip).ok_or("IPv4 Wi-Fi inválida")?;
        let wifi_server=battery_wifi::Server::start(phone,&token)?;
        let existing=shell(path,&c.endpoint,&format!("pm list packages {PACKAGE}"),8,Some(cancel))?;
        if existing.lines().any(|l|l.trim()==format!("package:{PACKAGE}")){return Err("Ya hay un reproductor WindozeTrust instalado. Elimínalo manualmente antes de la prueba; no se sobrescribirá.".into());}
        // Install while powered to avoid charging during the experimental interval.
        c.installed=true; // cleanup even if ADB is interrupted after package installation
        let result=call(path,&["-s",&c.endpoint,"install",apk_path.to_str().ok_or("Ruta APK inválida")?],60,Some(cancel))?;
        if !result.contains("Success"){return Err(format!("Instalación del reproductor rechazada: {result}"));}
        emit_phase(emit,"unplug","Desconecta físicamente el USB y cualquier cargador. Desbloquea el teléfono; la prueba comenzará al detectar que no recibe alimentación.");
        let now=Instant::now();
        loop{
            if cancel.load(Ordering::Relaxed){return Err("Cancelado".into());}
            let status=charge_status(path,&c.endpoint,Some(cancel))?;
            if status.plugged==Some(false){if !valid_start(status.soc,target){return Err(format!("El nivel real tras desconectar debe ser superior al objetivo ({target} %)."));}if status.temperature_c.is_none_or(|t|t>=45.0){return Err("Temperatura no segura o no disponible tras desconectar.".into());}break;}
            if now.elapsed()>Duration::from_secs(300){return Err("No se confirmó la desconexión de la alimentación externa.".into());}
            wait_cancel(cancel,Duration::from_secs(2));
        }
        emit_phase(emit,"starting","Configurando brillo al 50 %, audio a cero, pantalla a 60 Hz y carga Wi-Fi");
        let previous=read_screen_settings(path,&c.endpoint,Some(cancel))?;
        let refresh=read_refresh_limits(path,&c.endpoint,Some(cancel))?;
        let volume=read_media_volume(path,&c.endpoint,Some(cancel))?;
        // Persist the recovery values before any possible change, even if the host crashes.
        let mut recovery=fs::File::create(folder.join("ajustes-pantalla-originales.json")).map_err(|e|e.to_string())?;
        serde_json::to_writer_pretty(&mut recovery,&json!({"brightness":previous.brightness,"mode":previous.mode,"refresh":&refresh,"media_volume":volume})).map_err(|e|e.to_string())?;
        recovery.sync_all().map_err(|e|e.to_string())?;
        c.brightness_previous=Some(previous);
        c.refresh_previous=Some(refresh.clone());
        c.volume_previous=Some(volume);
        // Only the temporary helper gets the special setting access, and is uninstalled at the end.
        shell(path,&c.endpoint,&format!("appops set --user current {PACKAGE} WRITE_SETTINGS allow"),8,Some(cancel))?;
        // Private AOSP settings are configured by shell, not assumed to be writable by apps.
        write_refresh_limits(path,&c.endpoint,&RefreshLimits{min:Some("60.0".into()),peak:Some("60.0".into())},Some(cancel))?;
        shell(path,&c.endpoint,&format!("am start -n {PACKAGE}/.BatteryActivity --es token {token} --ei target {target} --ei original_brightness {} --ei original_brightness_mode {} --es original_min_rate {} --es original_peak_rate {} --ei original_media_volume {volume} --es wifi_host {} --ei wifi_port {} --es wifi_phone {ip}",previous.brightness,previous.mode,refresh.min.as_deref().unwrap_or("null"),refresh.peak.as_deref().unwrap_or("null"),wifi_server.address.ip(),wifi_server.address.port()),10,Some(cancel))?;
        let started=Instant::now();let mut last_good_device=None;let mut bad_since=None::<Instant>;let mut last_focus_attempt=None::<Instant>;
        loop{
            if cancel.load(Ordering::Relaxed){return Ok("Cancelación solicitada por el usuario".into());}
            if started.elapsed()>Duration::from_secs(24*3600){return Ok("Límite de 24 horas".into());}
            let next=started.elapsed().as_secs_f64();
            let sample=checked_sample(&c,&token,next,cancel).map(|mut s|{s.wifi_host_bytes=Some(wifi_server.sent());s});
            match sample{
                Ok(s) if s.device_elapsed_ms.is_some()&&s.device_elapsed_ms!=last_good_device=>{
                    last_good_device=s.device_elapsed_ms;bad_since=None;
                    // During player startup never count the initializing samples.
                    if samples.is_empty()&&!s.workload&&s.reason=="initializing"&&started.elapsed()<Duration::from_secs(30){wait_cancel(cancel,Duration::from_secs(1));continue;}
                    if samples.is_empty()&&s.reason=="recovering_focus"&&safety(&s,target).is_none(){
                        // The baseline must be the first verified playback sample,
                        // even if focus is lost before the host's first poll.
                        emit_phase(emit,"recovering_focus","Recuperando el reproductor antes de iniciar la medición");
                        if last_focus_attempt.is_none_or(|t|t.elapsed()>=Duration::from_secs(8)){
                            last_focus_attempt=Some(Instant::now());
                            request_focus(&c,&token,cancel);
                        }
                        wait_cancel(cancel,Duration::from_secs(1));continue;
                    }
                    if samples.is_empty()&&!valid_start(s.soc,target){return Err(format!("No se obtuvo una muestra inicial válida por encima del objetivo ({target} %)."));}
                    let reason=safety(&s,target);
                    csv_sample(&mut writer,&s)?;samples.push(s.clone());
                    let m=metrics(&samples,target);
                    let recovering=s.reason=="recovering_focus"&&reason.is_none();
                    emit(Progress{phase:if recovering{"recovering_focus"}else{"running"}.into(),detail:if recovering{"Recuperando el reproductor; intervalo excluido de la medición"}else{"Prueba en curso"}.into(),latest:Some(s),metrics:Some(m)});
                    if let Some(reason)=reason{return Ok(reason.into());}
                    // checked_sample has already proved identity using the witness.
                    // Bring the same activity to the front, not a new experiment.
                    if recovering&&last_focus_attempt.is_none_or(|t|t.elapsed()>=Duration::from_secs(8)){
                        last_focus_attempt=Some(Instant::now());
                        request_focus(&c,&token,cancel);
                    }
                },
                _=>{
                    if samples.is_empty(){if started.elapsed()<Duration::from_secs(30){wait_cancel(cancel,Duration::from_secs(1));continue;}return Err("No se obtuvo una muestra inicial válida de la carga de trabajo.".into());}
                    let at=*bad_since.get_or_insert_with(Instant::now);
                    let s=Sample{utc:chrono::Utc::now().to_rfc3339(),elapsed_s:next,reason:"ADB sin datos o instantánea repetida".into(),..Sample::default()};
                    csv_sample(&mut writer,&s)?;samples.push(s.clone());
                    emit(Progress{phase:"reconnecting".into(),detail:"ADB interrumpido; no se integran muestras ausentes".into(),latest:Some(s),metrics:Some(metrics(&samples,target))});
                    if at.elapsed()>=Duration::from_secs(20){return Ok("Pérdida prolongada de ADB; vigilante local detiene el vídeo".into());}
                    let _=call(path,&["connect",&c.endpoint],5,Some(cancel));
                    // No further commands if IP points to another device.
                    if let Ok(v)=shell(path,&c.endpoint,&format!("cat /data/local/tmp/{}",c.marker),4,Some(cancel)){if v.trim()!=c.marker{return Ok("El destino inalámbrico ya no se identifica inequívocamente".into());}}
                }
            }
            let remaining=5.0-(started.elapsed().as_secs_f64()-next);
            if remaining>0.0{wait_cancel(cancel,Duration::from_secs_f64(remaining));}
        }
    })();
    emit_phase(emit,"restoring","Deteniendo la carga de trabajo y restaurando el dispositivo");
    let restoration=c.clean();
    let reason=execution.unwrap_or_else(|e|e);
    let m=metrics(&samples,target);
    let commercial=config.commercial_mah.filter(|v|v.is_finite()&&(100.0..=100000.0).contains(v));
    let comparisons=comparison(&m,&p,commercial);
    let report=Report{methodology:"WT-BATTERY-1.6; nivel inicial medido en la primera muestra de descarga; vídeo H.264 1080p30 local en bucle, 10 s, patrón dinámico sin zonas fijas y recorte centrado a pantalla completa; simulación Wi-Fi: 5 MB cada 10 s (4 Mbps nominal), recibidos por la interfaz Wi-Fi y contrastados con el servidor LAN; aplicación auxiliar 1.5; recuperación de foco hasta 45 s con exclusión de los intervalos afectados; muestreo 5 s; límite 45 °C; brillo manual 128/255, multimedia 0 y modo de 60 Hz verificados".into(),
        workload_hash:VIDEO_HASH.into(),helper_hash:format!("{:x}",Sha256::digest(APK)),device:p,mode:config.mode,start_target:m.initial_soc,recommended_start,end_target:target,
        connection_mode:if config.legacy{"TCP/IP tradicional (LAN)"}else{"ADB TLS inalámbrico"} .into(),commercial_mah:commercial,metrics:m,comparisons,reason,restoration,sample_count:samples.len(),first_sample:samples.first().cloned(),last_sample:samples.last().cloned(),samples:chart_samples(&samples),csv_path:csv_path.to_string_lossy().into(),json_path:json_path.to_string_lossy().into(),
        limitations:vec!["Telemetría del circuito interno de batería, no una medición de laboratorio.".into(),"Brillo manual 128/255 (127–128 por redondeo) verificado en cada muestra; no equivale a igual luminancia física ni necesariamente a la mitad del recorrido del deslizador gráfico. Frecuencia del modo de pantalla comunicada por Android, no una medición física del panel; límites de 60 Hz verificados mediante ADB y volumen multimedia verificado por Android.".into(),"La extrapolación usa el intervalo de SOC realmente observado, no requiere partir del 100 % y no demuestra linealidad ni capacidad comercial. Un 100 % mostrado no garantiza carga electroquímica completa.".into(),"Las corrientes usan la convención BatteryManager; valores dudosos o ausentes no se sustituyen por cero. Contadores con saltos, fuentes cambiantes o patrones proporcionales al SOC entero se rechazan como estimación independiente.".into(),"La integración solo suma intervalos válidos de hasta 12 s, sin pérdida de foco (incluidas pérdidas entre muestras); la extrapolación exige al menos 95 % de cobertura de trabajo, una descarga de 10 puntos y cadencia Wi-Fi verificada durante al menos 60 s.".into(),"El vídeo se decodifica desde el archivo local y se simulan las descargas del búfer por separado (5 MB cada 10 s); no es un servicio de streaming real. No se contabiliza el tráfico ADB, cabeceras ni retransmisiones en los bytes de carga útil. La intensidad de radio depende de la cobertura Wi-Fi y del punto de acceso.".into()]};
    let mut file=fs::File::create(&json_path).map_err(|e|e.to_string())?;
    let summary=report.summary_json()?;
    serde_json::to_writer_pretty(&mut file,&summary).map_err(|e|e.to_string())?;file.flush().map_err(|e|e.to_string())?;
    Ok(report)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn s(t:f64,soc:f64,current:f64,charge:f64)->Sample{Sample{utc:"now".into(),elapsed_s:t,device_elapsed_ms:Some((t*1000.0) as u64),soc:Some(soc),current_ma:Some(current),charge_uah:Some(charge),charge_source:Some("api".into()),voltage_v:Some(4.0),temperature_c:Some(30.0),plugged:Some(false),workload:true,connected:true,health:Some(2),brightness_system_raw:Some(128),brightness_mode:Some(0),brightness_verified:Some(true),refresh_hz:Some(60.0),refresh_verified:Some(true),refresh_min_hz:Some(60.0),refresh_peak_hz:Some(60.0),media_volume:Some(0),wifi_verified:Some(true),wifi_bursts:Some((t/10.0).floor() as u64+1),wifi_bytes:Some(((t/10.0).floor() as u64+1)*battery_wifi::BURST_BYTES),wifi_host_bytes:Some(((t/10.0).floor() as u64+1)*battery_wifi::BURST_BYTES),wifi_age_ms:Some((t%10.0*1000.0) as u64),foreground_verified:Some(true),focus_epoch:Some(0),focus_recovery_ms:Some(0),..Sample::default()}}
    #[test]fn partial_charge_start_and_capacity(){
        assert!(valid_start(Some(99.0),20));assert!(valid_start(Some(75.0),60));assert!(valid_start(Some(25.0),20));
        assert!(!valid_start(Some(20.0),20));assert!(!valid_start(Some(19.0),20));assert!(!valid_start(None,20));
        let v=(0..=1422).map(|i|{let f=i as f64/1422.0;s(i as f64*10.0,99.0-79.0*f,1000.0,4_950_000.0-3_950_000.0*f)}).collect::<Vec<_>>();
        let m=metrics(&v,20);assert_eq!(m.initial_soc,Some(99.0));assert_eq!(m.final_soc,Some(20.0));
        assert!((m.capacity_current_mah.unwrap()-5000.0).abs()<0.001);assert!((m.capacity_counter_mah.unwrap()-5000.0).abs()<0.001);
        assert!(metrics(&[s(0.0,25.0,1000.0,1250000.0),s(5.0,24.0,1000.0,1248500.0)],20).capacity_current_mah.is_none());
    }
    #[test]fn integration_constant_irregular(){let mut v=vec![];for i in 0..=360{v.push(s(i as f64*10.0,100.0-i as f64/18.0,1000.0,5_000_000.0-i as f64*1_000_000.0/360.0));}
        let m=metrics(&v,80);assert!((m.charge_integrated_mah.unwrap()-1000.0).abs()<0.001);assert!((m.energy_integrated_wh.unwrap()-4.0).abs()<0.001);assert!((m.capacity_counter_mah.unwrap()-5000.0).abs()<0.001);}
    #[test]fn variable_irregular_current(){
        let a=s(0.0,100.0,1000.0,5_000_000.0);
        let b=s(3.0,100.0,2000.0,4_998_750.0);
        let c=s(10.0,100.0,4000.0,4_992_916.0);
        let m=metrics(&[a,b,c],20);
        assert!((m.charge_integrated_mah.unwrap()-(1500.0*3.0+3000.0*7.0)/3600.0).abs()<0.0001);
    }
    #[test]fn signs_and_sentinels(){let v=json!({"token":"abc","current_ua":-1000000,"voltage_mv":4000,"energy_nwh":20000000000i64,"charge_uah":4000000,"workload":true,"plugged":0,"temperature_deci_c":300,"health":2,"soc":80});
        let a=parse_sample(&v,"abc",5.0).unwrap();assert_eq!(a.current_ma,Some(1000.0));assert_eq!(a.energy_wh,Some(20.0));assert!(parse_sample(&v,"other",5.0).is_err());
        let v=json!({"token":"abc","current_ua":1000000});assert_eq!(parse_sample(&v,"abc",0.0).unwrap().current_ma,Some(-1000.0));}
    #[test]fn gaps_and_recalibration(){let mut a=s(0.0,100.0,1000.0,5000000.0);let b=s(5.0,99.0,1000.0,4900000.0);let c=s(60.0,80.0,1000.0,4000000.0);let m=metrics(&[a.clone(),b,c],20);assert!(m.capacity_current_mah.is_none()&&!m.counter_valid);
        a.temperature_c=Some(45.0);assert!(safety(&a,20).unwrap().contains("Temperatura"));a.temperature_c=Some(30.0);a.plugged=Some(true);assert!(safety(&a,20).unwrap().contains("Alimentación"));}
    #[test]fn screen_settings_and_invalid_brightness(){
        assert_eq!(parse_screen_settings("255\n1\n").unwrap(),ScreenSettings{brightness:255,mode:1});
        assert!(parse_screen_settings("1023\n0").is_err());
        assert!(parse_screen_settings("null\n1").is_err());
        let a=s(0.0,80.0,1000.0,5_000_000.0);
        let mut b=s(5.0,79.0,1000.0,4_998_000.0);
        assert!(brightness_ok(&a));
        b.brightness_system_raw=Some(255);
        assert!(safety(&b,60).unwrap().contains("Brillo"));
        assert_eq!(metrics(&[a,b],60).workload_coverage,0.0);
    }
    #[test]fn refresh_and_volume_verification(){
        let r=parse_refresh_limits("null\n120.0\n").unwrap();
        assert_eq!(r.min,None);assert_eq!(r.peak.as_deref(),Some("120.0"));
        assert!(parse_refresh_limits("60; echo x\n60").is_err());
        assert_eq!(parse_media_volume("[v] volume is 7 in range [0..15]"),Some(7));
        let a=s(0.0,80.0,1000.0,5000000.0);
        let mut b=s(5.0,79.0,1000.0,4998000.0);
        assert!(conditions_ok(&a));
        b.refresh_hz=Some(120.0);assert!(safety(&b,60).unwrap().contains("Frecuencia"));
        assert_eq!(metrics(&[a.clone(),b.clone()],60).workload_coverage,0.0);
        b.refresh_hz=Some(60.0);b.media_volume=Some(3);
        assert!(safety(&b,60).unwrap().contains("Volumen"));
        b.media_volume=Some(0);b.refresh_min_hz=None;
        assert!(!refresh_ok(&b));
    }
    #[test]fn focus_recovery_excludes_even_unobserved_interruptions(){
        let a=s(0.0,80.0,1000.0,5_000_000.0);
        let mut b=s(5.0,80.0,1000.0,4_998_000.0);b.focus_epoch=Some(1);b.focus_recovery_ms=Some(2000);
        assert_eq!(metrics(&[a.clone(),b.clone()],60).workload_coverage,0.0);
        b.reason="recovering_focus".into();b.workload=false;b.foreground_verified=Some(false);b.refresh_hz=Some(120.0);
        assert_eq!(safety(&b,60),None);
        b.temperature_c=Some(45.0);assert!(safety(&b,60).unwrap().contains("Temperatura"));
        b.temperature_c=Some(30.0);b.reason="focus_recovery_timeout".into();assert!(safety(&b,60).unwrap().contains("45 segundos"));
    }
    #[test]fn soc_staircase_is_not_independent(){
        let v=(0..6).map(|i|{let soc=100.0-(i/2) as f64;s(i as f64*5.0,soc,370.0,soc*82400.0)}).collect::<Vec<_>>();
        assert!(soc_linked_counter(&v));assert!(metrics(&v,10).counter_soc_derived);
        assert_eq!(metrics(&v,10).charge_counter_mah,None);
        assert_eq!(chart_samples(&v).len(),6);
        let many=(0..1000).map(|i|s(i as f64,80.0,300.0,4_000_000.0)).collect::<Vec<_>>();
        let chart=chart_samples(&many);assert_eq!(chart.len(),400);assert_eq!(chart.last().unwrap().elapsed_s,999.0);
    }
    #[test]fn wifi_verification_and_cadence(){
        let a=s(0.0,80.0,1000.0,5_000_000.0);
        let mut b=s(5.0,79.0,1000.0,4_998_000.0);
        assert!(wifi_ok(&a));b.wifi_host_bytes=Some(0);
        assert!(!wifi_ok(&b));assert_eq!(metrics(&[a.clone(),b],60).workload_coverage,0.0);
        let mut b=s(10.0,79.0,1000.0,4_998_000.0);b.wifi_age_ms=Some(20_000);
        assert!(!wifi_ok(&b));assert!(safety(&b,60).unwrap().contains("Wi-Fi"));
        let v=(0..=60).map(|i|s(i as f64*10.0,80.0-i as f64/3.0,1000.0,5_000_000.0-i as f64*2000.0)).collect::<Vec<_>>();
        let m=metrics(&v,60);assert_eq!(m.wifi_avg_mbps,Some(4.0));assert!(m.autonomy_extrapolated_s.is_some());
    }
    #[test]fn probe_and_lan(){let p=parse_probe("WT_BATTERY\nAC powered: false\nUSB powered: false\nWireless powered: false\nlevel: 100\nscale: 100\ntemperature: 315\nstatus: 5\nWT_SYS\nWT_SUPPLY\tbattery\tBattery\nWT_VALUE\tbattery\tcharge_full_design\t5000000\nWT_IP\n2: wlan0 inet 192.168.1.20/24 scope global");
        assert_eq!(p.plugged,Some(false));assert_eq!(p.design_mah,Some(5000.0));assert_eq!(p.ip.as_deref(),Some("192.168.1.20"));assert!(local_ip("8.8.8.8").is_none());}
}
