use crate::adb;
use serde::Serialize;
use serde_json::Value;
use regex::Regex;
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};

/// Informational only: nothing here participates in either risk index.
/// Never export full service dumps, device serials, MACs, IMEIs or user data.
#[derive(Serialize)]
pub struct TechnicalProfile{
    schema:u8,
    collected_at:String,
    elapsed_ms:u64,
    observed_fields:usize,
    requested_fields:usize,
    cancelled:bool,
    sections:Vec<TechnicalSection>,
}
#[derive(Serialize)]
struct TechnicalSection{id:&'static str,title:&'static str,fields:Vec<TechnicalField>}
#[derive(Serialize)]
struct TechnicalField{
    id:String,label:String,source:String,value:Option<String>,
    status:&'static str, #[serde(skip_serializing_if="Option::is_none")] note:Option<String>,
}
type Output=Result<String,String>;

struct Reader<'a>{path:&'a str,serial:&'a str,cancel:&'a AtomicBool,start:Instant}
impl Reader<'_>{
    fn read(&self,command:&str,seconds:u64)->Output{
        if self.cancel.load(Ordering::Relaxed){return Err("Consulta cancelada.".into());}
        // A nonessential inventory must not stall the security audit.
        let remaining=Duration::from_secs(75).saturating_sub(self.start.elapsed());
        if remaining.is_zero(){return Err("Límite de tiempo del inventario alcanzado.".into());}
        let (code,out,_)=adb::capture_cancel(if self.path.is_empty(){"adb"}else{self.path},
            &["-s",self.serial,"shell",command],remaining.min(Duration::from_secs(seconds)),Some(self.cancel))
            .map_err(|_|if self.cancel.load(Ordering::Relaxed){"Consulta cancelada.".to_owned()}else{"Lectura ADB no disponible o fuera de tiempo.".to_owned()})?;
        if code!=0||out.trim().is_empty(){return Err("Comando no disponible, denegado o sin salida.".into());}
        Ok(out)
    }
}
impl TechnicalSection{
    fn new(id:&'static str,title:&'static str)->Self{Self{id,title,fields:vec![]}}
    fn field(&mut self,id:&str,label:&str,source:&str,value:Option<String>,note:Option<String>){
        let value=value.map(|v|v.trim().to_owned()).filter(|v|!v.is_empty());
        let status=if value.is_some(){"observed"}else{"unavailable"};
        self.fields.push(TechnicalField{id:id.into(),label:label.into(),source:source.into(),value,status,note});
    }
    fn parsed(&mut self,id:&str,label:&str,source:&str,raw:&Output,parse:impl FnOnce(&str)->Option<String>,note:&str){
        let value=raw.as_ref().ok().and_then(|v|parse(v));
        let message=if let Err(e)=raw{Some(e.clone())}
            else if value.is_none(){Some("Formato no reconocido o información no expuesta por Android.".into())}
            else if !note.is_empty(){Some(note.into())}else{None};
        self.field(id,label,source,value,message);
    }
    fn properties(&mut self,props:&Output,keys:&[(&str,&str)]){
        let parsed=props.as_ref().ok().map(|s|parse_props(s)).unwrap_or_default();
        for &(key,label) in keys{
            let value=parsed.get(key).cloned();
            let note=if value.is_none(){Some(props.as_ref().err().cloned().unwrap_or_else(||"Propiedad no publicada.".into()))}else{None};
            self.field(key,label,&format!("getprop {key}"),value,note);
        }
    }
}
fn parse_props(raw:&str)->BTreeMap<String,String>{
    raw.lines().filter_map(|line|{
        let (k,v)=line.strip_prefix('[')?.split_once("]: [")?;
        let v=v.strip_suffix(']')?.trim();
        if v.is_empty()||v=="unknown"||v=="null"||v.len()>4096{return None;}
        Some((k.into(),v.into()))
    }).collect()
}
fn lines_text<I:IntoIterator<Item=String>>(iter:I)->Option<String>{
    let out=iter.into_iter().collect::<Vec<_>>().join("\n");
    (!out.trim().is_empty()).then_some(out)
}
fn selected_colon(raw:&str,keys:&[&str])->Option<String>{
    lines_text(raw.lines().filter_map(|line|{
        let (k,v)=line.trim().split_once(':')?;
        keys.contains(&k.trim()).then(||format!("{}: {}",k.trim(),v.trim()))
    }))
}
fn cpu_info(raw:&str)->Option<String>{
    let allowed=["processor","Processor","Hardware","model name","BogoMIPS","Features","CPU implementer","CPU architecture","CPU variant","CPU part","CPU revision","Revision"];
    selected_colon(raw,&allowed)
}
fn mem_info(raw:&str)->Option<String>{
    let selected=selected_colon(raw,&["MemTotal","MemFree","MemAvailable","Buffers","Cached","SwapCached","Active","Inactive","Unevictable","Mlocked","SwapTotal","SwapFree","Zswap","Zswapped","CmaTotal","CmaFree","HugePages_Total","Hugepagesize"])?;
    lines_text(selected.lines().map(|line|{
        if let Some((key,value))=line.split_once(':'){
            if matches!(key,"MemTotal"|"MemAvailable"|"SwapTotal"|"SwapFree"){
                if let Some(n)=value.split_whitespace().next().and_then(|n|n.parse::<u64>().ok()){return format!("{line} ({:.2} GiB)",n as f64/1048576.0);}
            }
        }
        line.to_owned()
    }))
}
fn safe_kernel(raw:&str)->Option<String>{
    let value=raw.trim();
    (!value.is_empty()&&value.len()<=256&&value.chars().all(|c|c.is_ascii_alphanumeric()||".-_+ ".contains(c))).then(||value.into())
}
// The fixed script reads only known technical nodes. In particular no block
// device serial, CID, WWN, radio or networking address is ever requested.
const SYS_SCRIPT:&str=r#"
emit() { if [ -r "$1" ]; then v=$(cat "$1" 2>/dev/null); if [ -n "$v" ]; then printf "%s\t%s\n" "$1" "$v"; fi; fi; }
for x in present possible online offline; do emit "/sys/devices/system/cpu/$x"; done
for p in /sys/devices/system/cpu/cpufreq/policy*; do
  for x in affected_cpus related_cpus cpuinfo_min_freq cpuinfo_max_freq scaling_min_freq scaling_max_freq scaling_cur_freq scaling_governor scaling_available_frequencies scaling_available_governors; do emit "$p/$x"; done
done
for c in /sys/devices/system/cpu/cpu[0-9]*; do
  for x in cpu_capacity topology/core_id topology/physical_package_id cpufreq/cpuinfo_max_freq; do emit "$c/$x"; done
done
for c in /sys/class/kgsl/kgsl-3d0 /sys/class/devfreq/*gpu* /sys/class/devfreq/*mali*; do
  for x in gpu_model gpuclk max_gpuclk available_frequencies min_freq max_freq cur_freq governor; do emit "$c/$x"; done
done
for b in /sys/block/mmcblk[0-9] /sys/block/sd[a-z] /sys/block/nvme[0-9]n[0-9] /sys/block/zram[0-9]*; do
  for x in size removable ro queue/logical_block_size queue/physical_block_size queue/rotational queue/discard_max_bytes device/vendor device/model device/name device/type device/rev disksize comp_algorithm; do emit "$b/$x"; done
done
for b in /sys/class/power_supply/battery /sys/class/power_supply/bms; do
  for x in capacity charge_full_design charge_full charge_counter energy_full_design energy_full cycle_count technology status health voltage_now voltage_max_design current_now current_max temp; do emit "$b/$x"; done
done
for t in /sys/class/thermal/thermal_zone*; do
  for x in type temp; do emit "$t/$x"; done
done
true
"#;
fn sys_lines(raw:&str,prefixes:&[&str])->Option<String>{
    lines_text(raw.lines().filter_map(|line|{
        let (path,value)=line.split_once('\t')?;
        if !prefixes.iter().any(|prefix|path.starts_with(*prefix))||path.len()>256||value.is_empty()||value.len()>2048{return None;}
        let leaf=path.rsplit('/').next()?;
        // Never allow an OEM to add a serial/address field to the export.
        const ALLOWED:&[&str]=&["present","possible","online","offline","affected_cpus","related_cpus","cpuinfo_min_freq","cpuinfo_max_freq","scaling_min_freq","scaling_max_freq","scaling_cur_freq","scaling_governor","scaling_available_frequencies","scaling_available_governors","cpu_capacity","core_id","physical_package_id","gpu_model","gpuclk","max_gpuclk","available_frequencies","min_freq","max_freq","cur_freq","governor","size","removable","ro","logical_block_size","physical_block_size","rotational","discard_max_bytes","vendor","model","name","type","rev","disksize","comp_algorithm","capacity","charge_full_design","charge_full","charge_counter","energy_full_design","energy_full","cycle_count","technology","status","health","voltage_now","voltage_max_design","current_now","current_max","temp"];
        if !ALLOWED.contains(&leaf)||!path.chars().all(|c|c.is_ascii_alphanumeric()||"/._-:".contains(c)){return None;}
        let mut line=format!("{path}: {value}");
        let n=value.trim().parse::<u64>().ok();
        // Linux block size is expressed in 512-byte sectors regardless of logical block size.
        if leaf=="size"&&path.starts_with("/sys/block/"){if let Some(n)=n{line.push_str(&format!(" sectores de 512 B ({:.2} GB)",n as f64*512.0/1e9));}}
        if matches!(leaf,"charge_full_design"|"charge_full"|"charge_counter"){if let Some(n)=n{line.push_str(&format!(" µAh ({:.0} mAh)",n as f64/1000.0));}}
        if leaf=="disksize"{if let Some(n)=n{line.push_str(&format!(" B ({:.2} GiB)",n as f64/1073741824.0));}}
        if path.starts_with("/sys/devices/system/cpu/")&&matches!(leaf,"cpuinfo_max_freq"|"cpuinfo_min_freq"|"scaling_cur_freq"|"scaling_max_freq"|"scaling_min_freq"){
            if let Some(n)=n{line.push_str(&format!(" kHz ({:.0} MHz)",n as f64/1000.0));}
        }
        Some(line)
    }))
}
fn filesystems(raw:&str)->Option<String>{
    const MOUNTS:&[&str]=&["/","/data","/system","/vendor","/product","/system_ext","/metadata","/odm"];
    let mut seen=BTreeSet::new();
    lines_text(raw.lines().filter_map(|line|{
        let cols:Vec<_>=line.split_whitespace().collect();
        if cols.len()<6{return None;}
        let mount=*cols.last()?;
        if !MOUNTS.contains(&mount)||!seen.insert(mount){return None;}
        let total=cols[1].parse::<u64>().ok()?;
        let used=cols[2].parse::<u64>().ok()?;
        let free=cols[3].parse::<u64>().ok()?;
        Some(format!("{mount}: {total} KiB totales ({:.2} GiB), {used} KiB ocupados, {free} KiB disponibles",total as f64/1048576.0))
    }))
}
fn wm(raw:&str)->Option<String>{
    lines_text(raw.lines().map(str::trim).filter(|l|["Physical size:","Override size:","Physical density:","Override density:"].iter().any(|k|l.starts_with(*k))).map(str::to_owned))
}
// Split only top-level commas (display mode/HDR entries contain nested commas).
fn top_level_fields(raw:&str)->Vec<&str>{
    let mut parts=vec![];let mut start=0;let mut depth=0u32;let mut quoted=false;let mut escaped=false;
    for (i,c) in raw.char_indices(){
        if escaped{escaped=false;continue;}
        if quoted&&c=='\\'{escaped=true;continue;}
        if c=='"'{quoted=!quoted;continue;}
        if quoted{continue;}
        match c{'['|'{'|'('=>depth+=1,']'|'}'|')'=>depth=depth.saturating_sub(1),',' if depth==0=>{parts.push(raw[start..i].trim());start=i+1;},_=>{}}
    }
    parts.push(raw[start..].trim());parts
}
fn displays(raw:&str)->Option<String>{
    const KEYS:&[&str]=&["modeId ","defaultModeId ","renderFrameRate ","refreshRate ","supportedModes ","colorMode ","supportedColorModes ","HdrCapabilities ","hdrCapabilities ","density ","touch ","rotation ","type ","state ","committedState ","brightnessMinimum ","brightnessMaximum ","brightnessDefault ","allmSupported ","gameContentTypeSupported ","appVsyncOff ","presDeadline "];
    let dimensions=Regex::new(r"^\d+ x \d+(?:\.\d+)?(?: dpi)?$").ok()?;
    let dpi=Regex::new(r"^\d+(?:\.\d+)? x \d+(?:\.\d+)? dpi$").ok()?;
    let mut unique=BTreeSet::new();let mut result=vec![];
    for line in raw.lines(){
        let Some((_,tail))=line.split_once("DisplayDeviceInfo{")else{continue;};
        let fields=top_level_fields(tail.trim_end_matches('}'));
        // Cast/virtual display names and unique IDs may be personal. Only
        // physical internal displays, independently numbered in the report.
        if !fields.iter().any(|p|matches!(*p,"type INTERNAL"|"type BUILT_IN")){continue;}
        let mut selected=fields.iter().filter(|v|dimensions.is_match(v)||dpi.is_match(v)||KEYS.iter().any(|k|v.starts_with(*k))).copied().collect::<Vec<_>>().join("\n");
        let key=fields.iter().find(|v|v.contains("uniqueId=")).map(|v|v.to_string()).unwrap_or_else(||selected.clone());
        if let (Some(size),Some(density))=(fields.iter().find(|v|dimensions.is_match(v)&&!v.ends_with(" dpi")),fields.iter().find(|v|dpi.is_match(v))){
            let parse_pair=|v:&str|->Option<(f64,f64)>{let (a,b)=v.trim_end_matches(" dpi").split_once(" x ")?;Some((a.parse().ok()?,b.parse().ok()?))};
            if let (Some((w,h)),Some((xd,yd)))=(parse_pair(size),parse_pair(density)){
                if xd>0.0&&yd>0.0{
                    let diagonal=((w/xd).powi(2)+(h/yd).powi(2)).sqrt();
                    if (1.0..=30.0).contains(&diagonal){selected.push_str(&format!("\nDiagonal calculada a partir de DPI declarados: {diagonal:.2} pulgadas (estimación)"));}
                }
            }
        }
        if !selected.is_empty()&&unique.insert(key){
            result.push(format!("Pantalla interna {}\n{selected}",result.len()+1));
        }
    }
    lines_text(result)
}
fn gles(raw:&str)->Option<String>{
    lines_text(raw.lines().map(str::trim).filter(|v|v.starts_with("GLES:")&&v.len()<2048).map(str::to_owned))
}
fn vulkan(raw:&str)->Option<String>{
    let value:Value=serde_json::from_str(raw).ok()?;
    let devices=value.as_array().or_else(||value.get("devices")?.as_array())?;
    let mut safe=vec![];
    for dev in devices.iter().take(16){
        let Some(p)=dev.get("properties").and_then(Value::as_object)else{continue;};
        let mut selected=serde_json::Map::new();
        for key in ["deviceName","deviceType","vendorID","deviceID","apiVersion","driverVersion","limits","sparseProperties"]{
            if let Some(v)=p.get(key){selected.insert(key.into(),v.clone());}
        }
        if let Some(n)=p.get("apiVersion").and_then(Value::as_u64){
            selected.insert("apiVersionDecoded".into(),Value::String(format!("{}.{}.{}",(n>>22)&127,(n>>12)&1023,n&4095)));
        }
        // Only standard public Vulkan capabilities, never UUID/LUID/PCI/serial metadata.
        if let Some(f)=dev.get("features"){selected.insert("features".into(),f.clone());}
        if let Some(ext)=dev.get("extensions").and_then(Value::as_array){
            selected.insert("extensions".into(),Value::Array(ext.iter().filter_map(|e|{
                let name=e.get("extensionName")?.as_str()?;
                if !name.starts_with("VK_"){return None;}
                Some(serde_json::json!({"extensionName":name,"specVersion":e.get("specVersion")}))
            }).collect()));
        }
        if !selected.is_empty(){safe.push(Value::Object(selected));}
    }
    if safe.is_empty(){None}else{serde_json::to_string_pretty(&safe).ok()}
}
fn camera_metadata(raw:&str)->Option<String>{
    let tag=Regex::new(r"^(android\.[A-Za-z0-9_.]+)\s+\([^)]*\):").ok()?;
    const PREFIXES:&[&str]=&["android.sensor.info.","android.lens.info.","android.flash.info.","android.scaler.available","android.control.available","android.control.aeAvailable","android.control.afAvailable","android.control.awbAvailable","android.control.aeCompensation","android.control.maxRegions","android.request.availableCapabilities","android.request.maxNum","android.statistics.info.","android.jpeg.available","android.jpeg.maxSize","android.info.supported","android.sync.maxLatency","android.depth.available","android.distortionCorrection.available","android.logicalMultiCamera.sensorSyncType","android.heic.info.","android.tonemap.available","android.edge.available","android.noiseReduction.available","android.hotPixel.available","android.shading.available","android.sensor.available","android.sensor.max","android.sensor.orientation","android.lens.facing","android.lens.poseReference","android.reprocess.max","android.scaler.croppingType","android.scaler.streamUseCase"];
    let mut in_static=false;let mut capture=false;let mut pixel_array=false;let mut out=vec![];let mut tags=0;let mut value_lines=0;
    for raw_line in raw.lines(){
        let l=raw_line.trim();
        if l.starts_with("== Camera HAL device ")&&l.contains("static information:"){
            in_static=!l.contains("/external/");capture=false;
            if in_static{
                // Retain camera HAL version and numeric logical ID, never a
                // provider name supplied by an external device.
                let label=l.split_whitespace().nth(4).and_then(|v|v.rsplit('/').next()).filter(|v|v.chars().all(|c|c.is_ascii_digit())).unwrap_or("sin ID numérico");
                let version=l.split_whitespace().find(|v|v.starts_with("(v")&&v.ends_with(')')).unwrap_or("");
                out.push(format!("Cámara HAL {label} {version} · características estáticas"));
            }
            continue;
        }
        if l.starts_with("=="){in_static=false;capture=false;continue;}
        if !in_static{continue;}
        if l.starts_with("API2 camera characteristics:")||l.starts_with("Physical camera ")&&l.ends_with(" characteristics:"){
            if l.starts_with("Physical camera "){
                let id=l.split_whitespace().nth(2).filter(|v|v.chars().all(|c|c.is_ascii_digit())).unwrap_or("sin ID numérico");
                out.push(format!("Cámara física {id}"));
            }else{out.push(l.to_owned());}
            capture=false;continue;
        }
        if let Some(c)=tag.captures(l){
            let t=c.get(1).map(|v|v.as_str()).unwrap_or("");
            capture=PREFIXES.iter().any(|p|t.starts_with(*p));
            pixel_array=matches!(t,"android.sensor.info.pixelArraySize"|"android.sensor.info.pixelArraySizeMaximumResolution");
            value_lines=0;
            if capture{tags+=1;out.push(l.to_owned());}
            continue;
        }
        if capture&&l.starts_with('[')&&l.ends_with(']')&&value_lines<4096{
            out.push(format!("  {l}"));value_lines+=1;
            if pixel_array&&value_lines==1{
                let numbers=l.trim_matches(|c|c=='['||c==']').split(|c:char|c.is_whitespace()||c==',').filter_map(|v|v.parse::<u64>().ok()).collect::<Vec<_>>();
                if numbers.len()==2&&numbers.iter().all(|n|(1..=100000).contains(n)){out.push(format!("  Matriz del sensor: {} × {} ({:.2} Mpx, no resolución efectiva garantizada)",numbers[0],numbers[1],numbers[0] as f64*numbers[1] as f64/1e6));}
            }
        }else{capture=false;}
    }
    // A provider header alone is not proof of available camera properties.
    if tags==0{None}else{lines_text(out)}
}
fn sensors(raw:&str)->Option<String>{
    let handle=Regex::new(r"^0x[0-9a-fA-F]+\)").ok()?;
    let mut active=false;let mut out=vec![];
    for line in raw.lines().map(str::trim){
        if line=="Sensor List:"{active=true;continue;}
        if !active{continue;}
        if handle.is_match(line)&&line.contains(" | "){out.push(line.to_owned());continue;}
        if !out.is_empty()&&(line.contains("minRate=")||line.contains("maxRate=")||line.contains("FIFO (max,reserved)")||line.contains("no batching"))&&!line.contains("ts="){
            out.push(format!("  {line}"));continue;
        }
        if !line.is_empty(){if out.is_empty(){continue;}break;}
    }
    lines_text(out)
}
fn features(raw:&str)->Option<String>{
    lines_text(raw.lines().filter_map(|l|{
        let v=l.trim().strip_prefix("feature:")?;
        (!v.is_empty()&&v.len()<512&&v.chars().all(|c|c.is_ascii_alphanumeric()||"._=-".contains(c))).then(||v.to_owned())
    }))
}
fn wifi_features(raw:&str)->Option<String>{
    let names=Regex::new(r"\b(?:WIFI_FEATURE_[A-Z0-9_]+|wifi_softap_[a-z0-9_]+)\b").ok()?;
    let found=names.find_iter(raw).map(|v|v.as_str().to_owned()).collect::<BTreeSet<_>>();
    lines_text(found)
}
fn codec_files(raw:&str)->Option<String>{
    // Keep only device-side codec/profile declarations, not media use.
    let mut out=vec![];let mut count=0;
    for line in raw.lines().map(str::trim){
        if let Some(path)=line.strip_prefix("WT_CODEC_FILE:"){
            if ["/vendor/etc/","/odm/etc/","/system/etc/","/product/etc/"].iter().any(|p|path.starts_with(*p))&&path.ends_with(".xml"){
                out.push(format!("\n{path}"));continue;
            }
        }
        if ["<MediaCodec ","<Type ","<Limit ","<Feature ","<EncoderProfile ","<Video ","<Audio ","<VideoEncoderCap ","<AudioEncoderCap "].iter().any(|p|line.starts_with(*p))&&line.len()<4096{
            count+=1;out.push(line.to_owned());
        }
    }
    if count==0{None}else{lines_text(out)}
}
const CODEC_SCRIPT:&str=r#"
for d in /vendor/etc /odm/etc /system/etc /product/etc; do
  for f in "$d"/media_codecs*.xml "$d"/media_profiles*.xml; do
    if [ -r "$f" ]; then printf "WT_CODEC_FILE:%s\n" "$f"; cat "$f" 2>/dev/null; fi
  done
done
true
"#;
fn input_devices(raw:&str)->Option<String>{
    // getevent -lp may name paired peripherals and print the current axis
    // value. Keep only the declared multitouch ranges, never those values.
    let axis=Regex::new(r"^(ABS_MT_POSITION_X|ABS_MT_POSITION_Y|ABS_MT_TRACKING_ID|ABS_MT_PRESSURE|ABS_MT_TOUCH_MAJOR)\s*:").ok()?;
    let limits=Regex::new(r"(min|max|fuzz|flat|resolution)\s+(-?\d+)").ok()?;
    lines_text(raw.lines().filter_map(|line|{
        let l=line.trim();let name=axis.captures(l)?.get(1)?.as_str();
        let range=limits.captures_iter(l).map(|c|format!("{} {}",&c[1],&c[2])).collect::<Vec<_>>().join(", ");
        (!range.is_empty()).then(||format!("{name}: {range}"))
    }))
}
fn battery(raw:&str)->Option<String>{
    selected_colon(raw,&["AC powered","USB powered","Wireless powered","Dock powered","Max charging current","Max charging voltage","Charge counter","status","health","present","level","scale","voltage","temperature","technology","cycle count","charging state","charging policy","battery capacity level"])
}
fn thermal(raw:&str)->Option<String>{
    lines_text(raw.lines().map(str::trim).filter(|l|(l.starts_with("Temperature{")||l.starts_with("CoolingDevice{"))&&l.ends_with('}')&&l.len()<512).map(str::to_owned))
}
fn estimated_capacity(raw:&str)->Option<String>{
    lines_text(raw.lines().map(str::trim).filter(|l|l.starts_with("Estimated battery capacity:")&&l.len()<128).map(str::to_owned))
}

pub fn collect(path:&str,serial:&str,cancel:&AtomicBool,progress:&(dyn Fn(String)+Sync))->TechnicalProfile{
    let start=Instant::now();
    let collected_at=chrono::Utc::now().to_rfc3339();
    let r=Reader{path,serial,cancel,start};
    progress("Ficha técnica: plataforma, procesador y memoria".into());
    let props=r.read("getprop",6);
    let sys=r.read(SYS_SCRIPT,10);
    let mut identity=TechnicalSection::new("identity","Identificación y firmware");
    identity.properties(&props,&[
        ("ro.product.manufacturer","Fabricante"),("ro.product.brand","Marca"),("ro.product.model","Modelo"),("ro.product.name","Producto"),("ro.product.device","Dispositivo"),("ro.product.marketname","Nombre comercial declarado"),("ro.product.vendor.model","Modelo del firmware vendor"),("ro.product.odm.model","Modelo del firmware ODM"),
        ("ro.product.board","Placa"),("ro.board.platform","Plataforma"),("ro.hardware","Hardware"),("ro.boot.hardware.revision","Revisión de hardware"),("ro.boot.hwversion","Versión de hardware"),
        ("ro.build.fingerprint","Huella de compilación"),("ro.build.id","ID de compilación"),("ro.build.display.id","Versión de firmware visible"),("ro.build.version.incremental","Compilación incremental"),("ro.build.date","Fecha de compilación"),("ro.build.date.utc","Fecha de compilación UTC (epoch)"),
        ("ro.build.version.release","Android"),("ro.build.version.sdk","API Android"),("ro.build.version.security_patch","Parche Android"),("ro.vendor.build.security_patch","Parche vendor"),("ro.bootimage.build.fingerprint","Firmware de arranque"),("ro.vendor.build.fingerprint","Firmware vendor"),("ro.system.build.fingerprint","Firmware system"),("ro.product.build.fingerprint","Firmware product"),("ro.odm.build.fingerprint","Firmware ODM"),("ro.product.first_api_level","API original del producto"),("ro.vendor.api_level","API vendor"),("ro.build.type","Tipo de compilación"),("ro.build.tags","Etiquetas de compilación"),("ro.bootloader","Bootloader"),("gsm.version.baseband","Firmware de radio"),("ro.vndk.version","VNDK"),("ro.treble.enabled","Project Treble"),("ro.build.ab_update","Actualizaciones A/B"),("ro.virtual_ab.enabled","Virtual A/B"),("ro.boot.verifiedbootstate","Verified Boot"),("ro.boot.flash.locked","Bootloader bloqueado"),("ro.crypto.state","Cifrado"),("ro.crypto.type","Tipo de cifrado"),
    ]);
    identity.parsed("kernel","Versión del kernel","uname -r",&r.read("uname -r",4),safe_kernel,"Versión declarada por el kernel en ejecución.");
    identity.parsed("architecture","Arquitectura del kernel","uname -m",&r.read("uname -m",4),safe_kernel,"");
    let mut cpu=TechnicalSection::new("cpu","Procesador y arquitectura");
    cpu.properties(&props,&[("ro.soc.manufacturer","Fabricante del SoC"),("ro.soc.model","Modelo del SoC"),("ro.mediatek.platform","Plataforma MediaTek"),("ro.vendor.mediatek.platform","Plataforma MediaTek vendor"),("ro.vendor.soc.model","Modelo SoC vendor"),("ro.vendor.soc.manufacturer","Fabricante SoC vendor"),("ro.chipname","Nombre de chipset"),("ro.product.cpu.abi","ABI principal"),("ro.product.cpu.abilist","ABI disponibles"),("ro.product.cpu.abilist32","ABI de 32 bits"),("ro.product.cpu.abilist64","ABI de 64 bits")]);
    cpu.parsed("cpuinfo","Núcleos, arquitectura, implementador, modelo y extensiones","/proc/cpuinfo",&r.read("cat /proc/cpuinfo",5),cpu_info,"Los identificadores CPU part/implementer describen los núcleos; no se inventa el nombre comercial ni la litografía.");
    cpu.parsed("cpu_sysfs","Núcleos disponibles, agrupaciones, topología y frecuencias","/sys/devices/system/cpu",&sys,|s|sys_lines(s,&["/sys/devices/system/cpu/"]),"Frecuencias Linux cpufreq en kHz; cur_freq refleja el instante de consulta.");
    let mut memory=TechnicalSection::new("memory","Memoria RAM y expansión");
    memory.parsed("meminfo","Memoria utilizable, disponible, cachés y swap","/proc/meminfo",&r.read("cat /proc/meminfo",5),mem_info,"MemTotal es lo que ve Linux, no la capacidad comercial de los chips físicos. kB de /proc/meminfo son KiB.");
    memory.parsed("zram","Dispositivos zRAM y algoritmos de compresión","/sys/block/zram*",&sys,|s|sys_lines(s,&["/sys/block/zram"]),"El tamaño de zRAM no equivale a RAM física adicional.");
    let mut storage=TechnicalSection::new("storage","Almacenamiento");
    storage.properties(&props,&[("ro.boot.bootdevice","Dispositivo de arranque"),("ro.boot.boot_devices","Controladores de arranque"),("ro.hardware.fstype","Sistema de archivos declarado")]);
    storage.parsed("filesystems","Capacidad utilizable y espacio libre por partición","df -k",&r.read("df -k /data /system /vendor /product /system_ext /metadata /odm 2>/dev/null; true",6),filesystems,"Las particiones lógicas no deben sumarse como almacenamiento físico.");
    storage.parsed("block","Dispositivos de almacenamiento, fabricante, modelo y geometría","/sys/block",&sys,|s|sys_lines(s,&["/sys/block/mmcblk","/sys/block/sd","/sys/block/nvme"]),"Pueden ser varios LUN, memorias extraíbles o almacenamiento externo; no se suman automáticamente ni se presume UFS/eMMC sin evidencia.");
    progress("Ficha técnica: GPU, pantallas y cámaras".into());
    let mut graphics=TechnicalSection::new("graphics","GPU y gráficos");
    graphics.properties(&props,&[("ro.hardware.egl","Controlador EGL"),("ro.hardware.vulkan","Controlador Vulkan"),("ro.opengles.version","Versión OpenGL ES codificada"),("ro.gfx.driver.0","Controlador gráfico alternativo")]);
    graphics.parsed("gles","Fabricante, GPU, controlador y OpenGL ES","dumpsys SurfaceFlinger",&r.read("dumpsys SurfaceFlinger | grep -m 1 'GLES:'",8),gles,"Cadena que declara el controlador en ejecución.");
    graphics.parsed("gpu_sysfs","Relojes, modelo y frecuencias GPU","/sys/class/kgsl y devfreq",&sys,|s|sys_lines(s,&["/sys/class/kgsl/","/sys/class/devfreq/"]),"Unidades según el controlador; no todos los fabricantes exponen frecuencias.");
    graphics.parsed("vulkan","Propiedades, límites, capacidades y extensiones Vulkan","cmd gpu vkjson",&r.read("cmd gpu vkjson",8),vulkan,"Se omiten UUID y otros identificadores únicos.");
    let mut display=TechnicalSection::new("display","Pantallas y digitalizador");
    display.parsed("wm_size_density","Tamaño y densidad principal (físicos y modificados)","wm size; wm density",&r.read("wm size; wm density",5),wm,"La resolución lógica puede no coincidir con la matriz física. No mide ni garantiza tamaño en pulgadas.");
    display.parsed("modes","Pantallas internas, resolución, modo activo, frecuencias, HDR y color","dumpsys display",&r.read("dumpsys display",8),displays,"Modos declarados por Android. No mide brillo ni tecnología del panel; la densidad x/y puede ser aproximada.");
    display.parsed("touch","Rangos táctiles y resolución del digitalizador","getevent -lp",&r.read("getevent -lp",5),input_devices,"Solo rangos de ejes; no se registran nombres de dispositivos externos, posiciones actuales, pulsaciones ni gestos.");
    let mut cameras=TechnicalSection::new("cameras","Cámaras y capacidades fotográficas");
    cameras.parsed("camera2","Cámaras HAL, sensores, objetivos, resoluciones, formatos, FPS y estabilización","dumpsys media.camera",&r.read("dumpsys media.camera",12),camera_metadata,"Características estáticas Camera2 publicadas por el HAL, incluidas cámaras físicas expuestas. No mide calidad fotográfica ni garantiza acceso a todos los sensores.");
    progress("Ficha técnica: batería, sensores y conectividad".into());
    let mut power=TechnicalSection::new("power","Batería, carga y temperaturas");
    power.parsed("battery","Estado, nivel, ciclos, tensión, temperatura y carga","dumpsys battery",&r.read("dumpsys battery",5),battery,"Lectura instantánea. Tensión en mV, temperatura en décimas de °C, corriente máxima en µA, charge counter en µAh (cuando se declaran). No es la potencia nominal del cargador.");
    power.parsed("battery_sysfs","Capacidad de diseño, carga completa, ciclos y demás datos de batería","/sys/class/power_supply/{battery,bms}",&sys,|s|sys_lines(s,&["/sys/class/power_supply/"]),"charge_full_design/charge_full en µAh; energía normalmente en µWh. Datos del controlador, no una prueba de autonomía o salud.");
    power.parsed("estimated_capacity","Capacidad estimada del perfil de energía (mAh)","dumpsys batterystats",&r.read("dumpsys batterystats | grep -m 1 'Estimated battery capacity:'",8),estimated_capacity,"Estimación de configuración, no medida de capacidad física.");
    power.parsed("thermal_sysfs","Zonas térmicas y sus lecturas","/sys/class/thermal",&sys,|s|sys_lines(s,&["/sys/class/thermal/"]),"Sensores térmicos del controlador; temperatura normalmente en milésimas de °C.");
    power.parsed("thermal_service","Sensores térmicos y refrigeración HAL","dumpsys thermalservice",&r.read("dumpsys thermalservice",5),thermal,"Valores instantáneos declarados.");
    let mut sensors_section=TechnicalSection::new("sensors","Sensores");
    sensors_section.parsed("sensor_list","Inventario de sensores: nombre, fabricante, tipo y frecuencias","dumpsys sensorservice",&r.read("dumpsys sensorservice",8),sensors,"Solo tabla estática de sensores; sin historial de lecturas, movimiento ni aplicaciones activas.");
    let mut connectivity=TechnicalSection::new("connectivity","Conectividad, telefonía, audio y funciones");
    connectivity.properties(&props,&[("ro.radio.noril","Radio ausente (declarado)"),("ro.telephony.default_network","Modos de red configurados (códigos Android)"),("ro.multisim.simslotcount","Ranuras SIM"),("persist.radio.multisim.config","Configuración multi-SIM"),("ro.hardware.wifi","Hardware Wi-Fi"),("ro.bluetooth.library_name","Biblioteca Bluetooth"),("ro.hardware.nfc","Hardware NFC"),("ro.hardware.audio.primary","Controlador de audio"),("ro.audio.silent","Audio silencioso declarado"),("ro.config.media_vol_steps","Pasos de volumen multimedia")]);
    connectivity.parsed("features","Todas las funciones declaradas: telefonía, radios, NFC, GNSS, USB, audio, biometría, cámaras y sensores","pm list features",&r.read("pm list features",6),features,"Funciones de Android, no pruebas físicas de bandas 5G/Wi-Fi, versiones Bluetooth o accesorios.");
    connectivity.parsed("wifi_features","Funciones Wi-Fi y punto de acceso compatibles","cmd wifi get-wifi-supported-features / get-softap-supported-features",&r.read("cmd wifi get-wifi-supported-features; cmd wifi get-softap-supported-features",6),wifi_features,"Solo capacidades identificadas; sin redes guardadas, SSID, BSSID ni dirección MAC.");
    let mut media=TechnicalSection::new("media","Códecs multimedia y perfiles de captura");
    media.parsed("codec_config","Declaraciones de códecs, límites y perfiles de audio/vídeo","media_codecs*.xml / media_profiles*.xml",&r.read(CODEC_SCRIPT,8),codec_files,"Archivos de configuración de firmware; las declaraciones no prueban rendimiento real, aceleración física ni modos que la app de cámara permita seleccionar.");
    let sections=vec![identity,cpu,graphics,memory,storage,display,cameras,power,sensors_section,connectivity,media];
    let requested_fields=sections.iter().map(|s|s.fields.len()).sum();
    let observed_fields=sections.iter().flat_map(|s|s.fields.iter()).filter(|f|f.value.is_some()).count();
    TechnicalProfile{schema:1,collected_at,elapsed_ms:start.elapsed().as_millis() as u64,observed_fields,requested_fields,cancelled:cancel.load(Ordering::Relaxed),sections}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn no_unique_identifiers_in_properties_or_cpu(){
        let raw="[ro.soc.model]: [MT6789]\n[ro.serialno]: [SECRET]\n[ro.product.model]: [Test]";
        let mut section=TechnicalSection::new("cpu","CPU");
        section.properties(&Ok(raw.into()),&[("ro.soc.model","SoC"),("ro.soc.manufacturer","Fabricante")]);
        let json=serde_json::to_string(&section).unwrap();
        assert!(json.contains("MT6789"));assert!(!json.contains("SECRET"));assert!(json.contains("unavailable"));
        let cpu=cpu_info("processor : 0\nCPU part : 0xd05\nSerial : VERYSECRET").unwrap();
        assert!(cpu.contains("0xd05"));assert!(!cpu.contains("VERYSECRET"));
    }
    #[test]fn display_modes_without_private_id(){
        let raw=r#"DisplayDeviceInfo{"Private name": uniqueId="local:SECRET", 1080 x 2400, modeId 1, supportedModes [{id=1, width=1080, height=2400, fps=120.0}], density 440, 392.0 x 392.0 dpi, type INTERNAL, address {port=1}, state ON}"#;
        let result=displays(raw).unwrap();
        assert!(result.contains("120.0"));assert!(result.contains("1080 x 2400"));assert!(result.contains("392.0 x 392.0 dpi"));assert!(!result.contains("SECRET"));assert!(!result.contains("Private name"));assert!(!result.contains("address"));
        assert!(displays(&raw.replace("type INTERNAL","type WIFI")).is_none());
    }
    #[test]fn camera_only_static_metadata(){
        let raw="== Camera HAL device device@3.5/internal/0 (v3.5) static information: ==\n API2 camera characteristics:\n android.sensor.info.pixelArraySize (e0006): int32[2]\n [8000 6000]\n android.lens.info.availableApertures (90000): float[1]\n [1.8]\n android.jpeg.gpsCoordinates (70000): double[3]\n [SECRET]\n== Camera HAL device device@3.5/internal/0 dumpState: ==\n android.sensor.info.pixelArraySize (e0006): int32[2]\n [123 456]";
        let result=camera_metadata(raw).unwrap();assert!(result.contains("[8000 6000]"));assert!(result.contains("48.00 Mpx"));assert!(result.contains("[1.8]"));assert!(!result.contains("SECRET"));assert!(!result.contains("[123 456]"));
    }
    #[test]fn sensors_exclude_readings(){
        let raw="Sensor List:\n0x00000001) Accelerometer | Vendor | ver: 1 | type: android.sensor.accelerometer(1)\n continuous | minRate=12.5Hz | FIFO (max,reserved) = (100, 0) events\nAccelerometer: last 50 events\n ts=SECRET";
        let result=sensors(raw).unwrap();assert!(result.contains("Accelerometer"));assert!(result.contains("minRate"));assert!(!result.contains("SECRET"));
    }
    #[test]fn touch_ranges_do_not_report_current_positions_or_names(){
        let raw=r#"name: "PRIVATE KEYBOARD"
 ABS_MT_POSITION_X : value 999, min 0, max 4095, fuzz 0, flat 0, resolution 10"#;
        let result=input_devices(raw).unwrap();
        assert!(result.contains("max 4095"));assert!(!result.contains("999"));assert!(!result.contains("PRIVATE"));
    }
    #[test]fn storage_and_battery_units_and_vulkan_filter(){
        let body="/sys/block/sda/size\t500000000\n/sys/block/sda/device/serial\tSECRET\n/sys/class/power_supply/battery/charge_full_design\t10000000";
        let b=sys_lines(body,&["/sys/block/","/sys/class/power_supply/"]).unwrap();assert!(b.contains("256.00 GB"));assert!(b.contains("10000 mAh"));assert!(!b.contains("SECRET"));
        let v=vulkan(r#"{"devices":[{"properties":{"deviceName":"GPU","apiVersion":4202496,"pipelineCacheUUID":"SECRET"},"features":{"samplerAnisotropy":true}}]}"#).unwrap();assert!(v.contains("GPU"));assert!(!v.contains("SECRET"));
    }
}
