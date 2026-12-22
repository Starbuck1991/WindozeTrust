use crate::adb;
use serde::Serialize;
use serde_json::Value;
use regex::Regex;
use std::{collections::{BTreeMap,BTreeSet},sync::atomic::{AtomicBool,Ordering},time::{Duration,Instant}};

pub const PROFILE_SCHEMA:u8=3;

/// Informational only: nothing here participates in either risk index.
/// Never export full service dumps, device serials, MACs, IMEIs or user data.
#[derive(Serialize)]
pub struct TechnicalProfile{
    schema:u8,
    collected_at:String,
    elapsed_ms:u64,
    inventory_elapsed_ms:u64,
    storage_benchmark:crate::storage_bench::StorageBenchmark,
    storage_benchmark_at:String,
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
    fn optional_parsed(&mut self,id:&str,label:&str,source:&str,raw:&Output,parse:impl FnOnce(&str)->Option<String>,note:&str){
        if let Some(value)=raw.as_ref().ok().and_then(|v|parse(v)){
            self.field(id,label,source,Some(value),Some(note.into()));
        }
    }
    fn alternative(&mut self,props:&Output,id:&str,label:&str,keys:&[&str]){
        let values=props.as_ref().ok().map(|s|parse_props(s)).unwrap_or_default();
        let found=keys.iter().filter_map(|k|values.get(*k).map(|v|(*k,v))).collect::<Vec<_>>();
        let source=if found.is_empty(){format!("getprop: {}",keys.join(", "))}else{format!("getprop: {}",found.iter().map(|(k,_)|*k).collect::<Vec<_>>().join(", "))};
        let unique=found.iter().map(|(_,v)|normalize_property_comparison(id,v)).collect::<BTreeSet<_>>();
        let value=if unique.len()==1{found.first().map(|(_,v)|v.to_string())}else{lines_text(found.iter().map(|(k,v)|format!("{k}: {v}")))};
        let note=if value.is_none(){Some("Ninguna de las propiedades alternativas contiene un valor publicado.".into())}else if unique.len()>1{Some("Las fuentes declaran valores distintos; se conservan ambos.".into())}else{None};
        self.field(id,label,&source,value,note);
    }
    fn derived(&mut self,id:&str,label:&str,source:&str,value:Option<String>,note:&str){
        self.field(id,label,source,value,Some(note.into()));
        if let Some(f)=self.fields.last_mut(){if f.value.is_some(){f.status="derived";}}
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
// Canonicalize only semantically case-insensitive SoC identifiers, not paths,
// firmware build identifiers or free-form strings whose case may be meaningful.
fn normalize_property_comparison(id:&str,value:&str)->String{
    let trimmed=value.trim();
    if matches!(id,"soc_manufacturer"|"soc_model"|"soc_platform"){
        trimmed.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase()
    }else{trimmed.to_owned()}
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
// Vendor property discovery complements explicit fields. Only technical
// namespaces, tightly filtered keys/values, never full getprop in the report.
fn vendor_hardware(raw:&str,terms:&[&str])->Option<String>{
    let numeric=Regex::new(r"^-?\d{1,9}(?:\.\d{1,4})?$").ok()?;
    let model=Regex::new(r"^(?i:[a-z][a-z0-9._-]{0,40})$").ok()?;
    lines_text(parse_props(raw).into_iter().filter_map(|(k,v)|{
        if !["ro.","persist.vendor.","vendor."].iter().any(|p|k.starts_with(p)){return None;}
        let lower=k.to_ascii_lowercase();
        if ["serial","imei","imsi","iccid","uuid","macaddr","mac_address","ssid","bssid","account","fingerprint","build.display","release_or_preview","password","secret","token","key","path","deviceid","device_id","address","hostname","subscriber"].iter().any(|p|lower.contains(p)){return None;}
        let parts=lower.split(|c:char|!c.is_ascii_alphanumeric()).collect::<Vec<_>>();
        if !terms.iter().any(|term|parts.contains(term)){return None;}
        let is_model=["model","name","sensor","panel","lcm","chip","platform","type","vendor","manufacturer","driver"].iter().any(|t|parts.contains(t));
        if !(numeric.is_match(&v)||["true","false","yes","no"].contains(&v.as_str())||(is_model&&model.is_match(&v))){return None;}
        Some(format!("{k}: {v}"))
    }))
}
fn tiny_display(raw:&str)->Option<String>{
    let p=parse_props(raw);
    let read=|key:&str|p.get(key)?.parse::<u32>().ok().filter(|n|(1..=20000).contains(n));
    let mut out=vec![];
    if let (Some(w),Some(h))=(read("ro.tinylcd_main_screen_width"),read("ro.tinylcd_main_screen_height")){
        out.push(format!("Pantalla principal declarada: {w} × {h} píxeles"));
    }
    if let (Some(w),Some(h))=(read("ro.tinylcd_width"),read("ro.tinylcd_height")){
        out.push(format!("Pantalla auxiliar declarada: {w} × {h} píxeles"));
    }
    if let Some(v)=p.get("ro.tinylcd_support").filter(|v|v.as_str()=="1"||v.as_str()=="0"){
        out.push(format!("Soporte de pantalla auxiliar declarado: {}",if v=="1"{"sí"}else{"no"}));
    }
    lines_text(out)
}
// Factual catalog, versioned separately from the executable logic.
#[cfg(test)]
fn component_catalog()->Value{
    serde_json::from_str(crate::hardware_catalog::BUNDLED).expect("bundled hardware catalog JSON")
}
fn arm_core_models(raw:&str,catalog:&Value)->Option<String>{
    let mut groups=BTreeMap::<(String,String),BTreeSet<u32>>::new();
    let mut cpu=None;let mut imp=None::<String>;
    let normalize=|v:&str|u32::from_str_radix(v.trim().to_ascii_lowercase().strip_prefix("0x")?,16).ok().map(|n|format!("0x{n:x}"));
    for line in raw.lines(){
        let Some((k,v))=line.split_once(':')else{continue;};
        match k.trim(){
            "processor"=>{cpu=v.trim().parse::<u32>().ok();imp=None;},
            "CPU implementer"=>imp=normalize(v),
            "CPU part"=>{if let (Some(cpu),Some(imp),Some(part))=(cpu,imp.as_ref(),normalize(v)){groups.entry((imp.clone(),part)).or_default().insert(cpu);}},
            _=>{}
        }
    }
    lines_text(groups.into_iter().map(|((imp,part),cores)|{
        let key=format!("{imp}:{part}");
        let name=catalog["arm_cores"][key.as_str()].as_str().unwrap_or("Modelo sin identificar en catálogo");
        format!("{} × {} ({imp}/{part}) · CPU {}",cores.len(),name,cores.iter().map(u32::to_string).collect::<Vec<_>>().join(", "))
    }))
}
fn component_tokens(name:&str)->Vec<String>{
    name.split(|c:char|!c.is_ascii_alphanumeric()).filter(|v|!v.is_empty()).map(str::to_ascii_lowercase).collect()
}
fn component_driver_evidence(modules:&str,bus:&str,predicate:impl Fn(&str)->bool)->BTreeMap<String,(String,bool,bool)>{
    // Canonical key normalizes case and hyphens; retain the exact driver's spelling.
    let mut found=BTreeMap::<String,(String,bool,bool)>::new();
    for line in modules.lines(){
        let c=line.split_whitespace().collect::<Vec<_>>();
        if c.len()<5||c[4]!="Live"||!technical_driver_name(c[0])||!predicate(c[0]){continue;}
        let key=c[0].to_ascii_lowercase().replace('-',"_");
        found.entry(key).or_insert((c[0].into(),false,false)).1=true;
    }
    for line in bus.lines(){
        let c=line.split('\t').collect::<Vec<_>>();
        if c.len()!=3||c[0]!="WT_BOUND"||!technical_driver_name(c[2])||!predicate(c[2]){continue;}
        let key=c[2].to_ascii_lowercase().replace('-',"_");
        found.entry(key).or_insert((c[2].into(),false,false)).2=true;
    }
    found
}
fn panel_driver_name(v:&str)->bool{
    let t=component_tokens(v);
    t.iter().any(|v|v=="panel"||v=="lcm")&&!t.iter().any(|v|v=="ext"||v=="helper")&&!v.starts_with("drm_")
}
fn touch_driver_name(v:&str)->bool{
    let t=component_tokens(v);
    t.iter().any(|x|["goodix","hynitron","touchscreen","touchpanel","focaltech","novatek","ilitek","himax","cst0xx"].contains(&x.as_str()))
}
fn driver_level(loaded:bool,bound:bool)->&'static str{
    if bound&&loaded{"vinculado + módulo cargado (confianza alta)"}else if bound{"vinculado (confianza alta)"}else if loaded{"módulo cargado (sin vínculo comprobado)"}else{"sin verificar"}
}
fn panel_manufacturers(drivers:&BTreeMap<String,(String,bool,bool)>)->Option<String>{
    let names=[("boe","BOE"),("samsung","Samsung"),("tianma","Tianma"),("visionox","Visionox"),("sharp","Sharp"),("auo","AU Optronics"),("innolux","Innolux"),("jdi","Japan Display"),("lg","LG Display"),("csot","TCL CSOT"),("ebbg","EBBG")];
    let mut out=BTreeSet::new();
    for (_, (name,loaded,bound)) in drivers{
        let tokens=component_tokens(name);
        for (token,manufacturer) in names{
            if tokens.iter().any(|v|v.as_str()==token){out.insert(format!("{manufacturer} · {name} · {}",driver_level(*loaded,*bound)));}
        }
    }
    lines_text(out)
}
fn panel_catalog_matches(drivers:&BTreeMap<String,(String,bool,bool)>,catalog:&Value)->Option<String>{
    let entries=catalog["panels"].as_object()?;let mut out=BTreeSet::new();
    for (_, (name,loaded,bound)) in drivers{
        let tokens=component_tokens(name);
        for (model,record) in entries{
            if !tokens.iter().any(|t|t==model){continue;}
            let technology=record["technology"].as_str()?;let manufacturer=record["manufacturer"].as_str()?;
            out.insert(format!("{} ({manufacturer}) · tecnología de catálogo: {technology} · {}\nEspecificación del chip, no del teléfono: {}\nFuente: {}",model.to_ascii_uppercase(),driver_level(*loaded,*bound),record["specification"].as_str().unwrap_or("No disponible"),record["source"].as_str().unwrap_or("")));
        }
    }
    lines_text(out)
}
fn panel_technology(drivers:&BTreeMap<String,(String,bool,bool)>,catalog:&Value)->Option<String>{
    let mut out=BTreeSet::new();
    for (name,l,b) in drivers.values(){
        let tokens=component_tokens(name);
        for (model,record) in catalog["panels"].as_object()?{
            if tokens.iter().any(|t|t==model){
                if let Some(tech)=record["technology"].as_str(){
                    out.insert(format!("{tech} · {} · {} · {}",model.to_ascii_uppercase(),driver_level(*l,*b),record["source"].as_str().unwrap_or("")));
                }
            }
        }
    }
    lines_text(out)
}
fn touch_manufacturers(drivers:&BTreeMap<String,(String,bool,bool)>,catalog:&Value)->Option<String>{
    let mut out=BTreeSet::new();
    for (_, (name,loaded,bound)) in drivers{
        let tokens=component_tokens(name);
        for (token,rec) in catalog["touch"].as_object()?{
            if !tokens.iter().any(|t|t==token){continue;}
            let manufacturer=rec["manufacturer"].as_str()?;
            // Model tokens remain as declared. CST0xx is a family, not a SKU.
            let models=tokens.iter().filter(|v|v.starts_with("gt")||v.starts_with("cst")).cloned().collect::<Vec<_>>();
            out.insert(format!("{manufacturer} · {} · {name} · {}\nFuente: {}",if models.is_empty(){"modelo sin determinar".into()}else{models.join(", ").to_ascii_uppercase()},driver_level(*loaded,*bound),rec["source"].as_str().unwrap_or("")));
        }
    }
    lines_text(out)
}
fn sensor_correlation(runtime:&str,firmware:&str,catalog:&Value)->Option<String>{
    let re=Regex::new(r"^Índice HAL del fabricante (\d+): ([A-Z0-9_]+)").ok()?;
    let mut out=BTreeSet::new();
    for line in runtime.lines(){
        if line.contains("identificación cambiante"){continue;}
        let Some(c)=re.captures(line)else{continue;};
        let model=&c[2];
        let matched=firmware.lines().any(|l|l.split_once(':').is_some_and(|(m,_)|m.eq_ignore_ascii_case(model)));
        let mode=line.contains("Modos de recorte usados:");
        let source=if matched&&mode{"controlador en ejecución + modo observado + biblioteca específica (confianza alta)"}else if matched{"controlador enumera el sensor + biblioteca específica"}else if mode{"modo observado por el controlador; biblioteca no corroborada"}else{"enumerado por el controlador; actividad no corroborada"};
        let catalogued=if catalog["sensors"][model].is_null(){"sin ficha de catálogo"}else{"con ficha de catálogo"};
        out.insert(format!("Índice {}: {model} · {source} · {catalogued}",&c[1]));
    }
    lines_text(out)
}
fn nominal_sensors(runtime:&str,catalog:&Value)->Option<String>{
    let re=Regex::new(r"^Índice HAL del fabricante (\d+): ([A-Z0-9_]+)").ok()?;
    let mut out=BTreeSet::new();
    for l in runtime.lines(){
        if l.contains("identificación cambiante"){continue;}
        let Some(c)=re.captures(l)else{continue;};
        let model=&c[2];let rec=&catalog["sensors"][model];
        if rec.is_null(){out.insert(format!("Índice {}: {model} · sin ficha en catálogo",&c[1]));continue;}
        let mp=rec["mp"].as_u64()?;
        let size=match(rec["width"].as_u64(),rec["height"].as_u64()){(Some(w),Some(h))=>format!(" · {w} × {h}"),_=>String::new()};
        out.insert(format!("Índice {}: {model} · {} · {mp} Mpx nominales{size}\nFuente: {}",&c[1],rec["manufacturer"].as_str().unwrap_or("Fabricante desconocido"),rec["source"].as_str().unwrap_or("")));
    }
    lines_text(out)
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
for c in /sys/class/kgsl/kgsl-3d0 /sys/class/devfreq/*gpu* /sys/class/devfreq/*mali* /sys/devices/platform/*mali*/devfreq/* /sys/devices/platform/*gpu*/devfreq/*; do
  for x in gpu_model gpuclk max_gpuclk available_frequencies min_freq max_freq cur_freq governor; do emit "$c/$x"; done
done
for b in /sys/block/mmcblk[0-9] /sys/block/sd[a-z] /sys/block/nvme[0-9]n[0-9] /sys/block/zram[0-9]* /sys/class/block/zram[0-9]*; do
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
const UFS_SCRIPT:&str=r#"
emit_ufs() { v=$(cat "$2" 2>/dev/null) && [ -n "$v" ] && printf 'WT_UFS\t%s\t%s\n' "$1" "$v"; }
for base in /sys/bus/platform/devices/*ufs* /sys/bus/platform/drivers/ufshcd*/* /sys/class/ufs/* /sys/class/scsi_host/host*/device /sys/class/scsi_host/host*/device/../; do
  for key in manufacturer_name product_name product_revision; do emit_ufs "$key" "$base/string_descriptors/$key"; done
  for key in specification_version manufacturer_id; do emit_ufs "$key" "$base/device_descriptor/$key"; done
  emit_ufs raw_device_capacity "$base/geometry_descriptor/raw_device_capacity"
done
# Only classify SCSI LUNs whose sysfs path demonstrably belongs to UFS.
for p in /sys/block/sd[a-z]/device; do
  target=$(readlink -f "$p" 2>/dev/null)
  case "$target" in *ufs*|*UFS*)
    emit_ufs scsi_vendor "$p/vendor"; emit_ufs scsi_model "$p/model"; emit_ufs scsi_revision "$p/rev";;
  esac
done
true
"#;
fn ufs_fields(raw:&str,keys:&[&str])->Option<String>{
    let mut out=BTreeSet::new();
    for l in raw.lines(){
        let mut c=l.splitn(3,'\t');if c.next()!=Some("WT_UFS"){continue;}
        let (Some(k),Some(v))=(c.next(),c.next())else{continue;};let v=v.trim();
        if !keys.contains(&k)||v.is_empty()||v.len()>100||!v.chars().all(|c|c.is_ascii_alphanumeric()||" ._-+/".contains(c)){continue;}
        if k=="specification_version"{
            let n=if let Some(h)=v.strip_prefix("0x").or_else(||v.strip_prefix("0X")){u32::from_str_radix(h,16).ok()}else{v.parse::<u32>().ok()};
            if let Some(n)=n.filter(|n|(0x100..=0x9ff).contains(n)&&(n&0xf)<=9&&((n>>4)&0xf)<=9){out.insert(format!("UFS {}.{}{} · descriptor {v}",n>>8,(n>>4)&0xf,if n&0xf==0{String::new()}else{format!(".{}",n&0xf)}));}
            else if Regex::new(r"^[1-9]\.[0-9](?:\.[0-9])?$").unwrap().is_match(v){out.insert(format!("UFS {v} · descriptor de dispositivo"));}
            else{out.insert(format!("Versión bruta no interpretada: {v}"));}
        }else{out.insert(format!("{k}: {v}"));}
    }
    lines_text(out)
}
const EMMC_SCRIPT:&str=r#"
emit_mmc() { v=$(cat "$2" 2>/dev/null) && [ -n "$v" ] && printf 'WT_MMC\t%s\t%s\n' "$1" "$v"; }
for b in /sys/block/mmcblk[0-9] /sys/block/mmcblk[0-9][0-9]; do
  [ "$(cat "$b/removable" 2>/dev/null)" = 0 ] || continue
  [ "$(cat "$b/device/type" 2>/dev/null)" = MMC ] || continue
  for key in type manfid name fwrev hwrev ext_csd_rev ext_csd_revision; do emit_mmc "$key" "$b/device/$key"; done
done
true
"#;
fn emmc_fields(raw:&str,keys:&[&str])->Option<String>{
    let mut out=BTreeSet::new();
    for line in raw.lines(){
        let mut c=line.splitn(3,'\t');
        if c.next()!=Some("WT_MMC"){continue;}
        let (Some(k),Some(v))=(c.next(),c.next())else{continue;};
        let v=v.trim();
        if !keys.contains(&k)||v.is_empty()||v.len()>80||!v.chars().all(|c|c.is_ascii_alphanumeric()||" ._-+".contains(c)){continue;}
        if k=="manfid"{
            let n=v.strip_prefix("0x").or_else(||v.strip_prefix("0X")).and_then(|h|u32::from_str_radix(h,16).ok()).or_else(||v.parse().ok());
            let name=match n{Some(0x11)=>Some("Toshiba/Kioxia"),Some(0x15)=>Some("Samsung"),Some(0x45)=>Some("SanDisk"),Some(0x90)=>Some("SK hynix"),_=>None};
            out.insert(name.map(|n|format!("{n} · manfid {v}")).unwrap_or_else(||format!("manfid {v}")));
        }else if matches!(k,"ext_csd_rev"|"ext_csd_revision"){
            let n=v.strip_prefix("0x").and_then(|h|u32::from_str_radix(h,16).ok()).or_else(||v.parse::<u32>().ok());
            let spec=match n{Some(5)=>Some("4.41"),Some(6)=>Some("4.5"),Some(7)=>Some("5.0"),Some(8)=>Some("5.1"),_=>None};
            out.insert(spec.map(|n|format!("eMMC {n} · EXT_CSD_REV {v}")).unwrap_or_else(||format!("EXT_CSD_REV sin interpretar: {v}")));
        }else{out.insert(format!("{k}: {v}"));}
    }
    lines_text(out)
}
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
        if let Some(n)=p.get("apiVersion").and_then(|v|v.as_u64().or_else(||v.as_f64().filter(|n|n.is_finite()&&*n>=0.0&&*n<=u32::MAX as f64&&n.fract()==0.0).map(|n|n as u64))){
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

fn camera_capability_fields(metadata:&str)->BTreeMap<String,BTreeMap<String,Vec<String>>>{
    let mut out=BTreeMap::<String,BTreeMap<String,Vec<String>>>::new();
    let mut camera=String::new();let mut field=String::new();
    for line in metadata.lines(){
        let l=line.trim();
        if l.starts_with("Cámara HAL ")||l.starts_with("Cámara física "){
            camera=l.to_owned();field.clear();continue;
        }
        if l.starts_with("android."){
            field=l.split_whitespace().next().unwrap_or("").into();continue;
        }
        if camera.is_empty()||field.is_empty(){continue;}
        if let Some(v)=l.strip_prefix('[').and_then(|v|v.strip_suffix(']')){
            out.entry(camera.clone()).or_default().entry(field.clone()).or_default().extend(v.split(|c:char|c.is_whitespace()||c==',').filter(|v|!v.is_empty()).map(str::to_owned));
        }
    }
    out
}
fn camera_capability_summary(metadata:&str,kind:&str)->Option<String>{
    let mut lines=Vec::new();
    for (camera,fields) in camera_capability_fields(metadata){
        let get=|name:&str|fields.get(name).map(Vec::as_slice).unwrap_or(&[]);
        let mut results=BTreeSet::<String>::new();
        match kind{
            "photo"=>{
                for (suffix,label) in [("","Normal"),("MaximumResolution","Máxima resolución HAL")]{
                    let tag=format!("android.scaler.availableStreamConfigurations{suffix}");
                    let mut sizes=BTreeSet::new();
                    for c in get(&tag).chunks_exact(4){
                        if !matches!(c[0].as_str(),"33"|"256"|"BLOB"|"JPEG")||!matches!(c[3].as_str(),"0"|"OUTPUT"){continue;}
                        if let (Ok(w),Ok(h))=(c[1].parse::<u64>(),c[2].parse::<u64>()){
                            if (1..=100000).contains(&w)&&(1..=100000).contains(&h){sizes.insert((w*h,w,h));}
                        }
                    }
                    if !sizes.is_empty(){results.insert(format!("{label}: {}",sizes.iter().rev().map(|(area,w,h)|format!("{w} × {h} ({:.2} Mpx)",*area as f64/1e6)).collect::<Vec<_>>().join("; ")));}
                }
            },
            "video"=>{
                let mut sizes=BTreeSet::new();
                for c in get("android.scaler.availableStreamConfigurations").chunks_exact(4){
                    if !matches!(c[0].as_str(),"34"|"IMPLEMENTATION_DEFINED"|"PRIVATE")||!matches!(c[3].as_str(),"0"|"OUTPUT"){continue;}
                    if let (Ok(w),Ok(h))=(c[1].parse::<u64>(),c[2].parse::<u64>()){if (1..=100000).contains(&w)&&(1..=100000).contains(&h){sizes.insert((w,h));}}
                }
                for c in get("android.scaler.availableMinFrameDurations").chunks_exact(4){
                    if !matches!(c[0].as_str(),"34"|"IMPLEMENTATION_DEFINED"|"PRIVATE"){continue;}
                    if let (Ok(w),Ok(h),Ok(ns))=(c[1].parse::<u64>(),c[2].parse::<u64>(),c[3].parse::<u64>()){
                        if ns>0&&sizes.remove(&(w,h)){results.insert(format!("PRIVATE {w} × {h}: {:.2} FPS teóricos por duración mínima",1e9/ns as f64));}
                    }
                }
                for (w,h) in sizes{results.insert(format!("PRIVATE {w} × {h}: FPS sin determinar"));}
                let fps=get("android.control.aeAvailableTargetFpsRanges").chunks_exact(2).filter_map(|c|Some(format!("{}–{}",c[0].parse::<u32>().ok()?,c[1].parse::<u32>().ok()?))).collect::<Vec<_>>();
                if !fps.is_empty(){results.insert(format!("Rangos AE (FPS): {}",fps.join("; ")));}
                for c in get("android.control.availableHighSpeedVideoConfigurations").chunks_exact(5){
                    if c.iter().all(|v|v.parse::<u32>().is_ok()){results.insert(format!("Alta velocidad HAL: {} × {}, {}–{} FPS, lote {}",c[0],c[1],c[2],c[3],c[4]));}
                }
            },
            "stabilization"|"antibanding"=>{
                let modes=if kind=="stabilization"{
                    vec![("android.control.availableVideoStabilizationModes","EIS",vec![("0","OFF"),("1","ON"),("2","PREVIEW_STABILIZATION")]),("android.lens.info.availableOpticalStabilization","OIS",vec![("0","OFF"),("1","ON")])]
                }else{vec![("android.control.aeAvailableAntibandingModes","Antiparpadeo",vec![("0","OFF"),("1","50 Hz"),("2","60 Hz"),("3","AUTO")])]};
                for (tag,label,map) in modes{
                    let vals=get(tag);
                    if !vals.is_empty(){results.insert(format!("{label}: {}",vals.iter().map(|v|map.iter().find(|(k,_)|*k==v.as_str()).map(|(_,n)|*n).unwrap_or(v.as_str())).collect::<Vec<_>>().join(", ")));}
                }
            },
            _=>{}
        }
        if !results.is_empty(){lines.push(format!("{camera}\n{}",results.into_iter().collect::<Vec<_>>().join("\n")));}
    }
    lines_text(lines)
}
fn media_video_profiles(raw:&str)->Option<String>{
    let comments=Regex::new(r"(?s)<!--.*?-->").ok()?;
    let tags=Regex::new(r"(?s)<(/?)(CamcorderProfiles|EncoderProfile|Video)\b([^>]*)>").ok()?;
    let attrs=Regex::new(r#"([A-Za-z][A-Za-z0-9]*)\s*=\s*["']([A-Za-z0-9_.-]+)["']"#).ok()?;
    let mut out=BTreeSet::new();
    for part in raw.split("WT_CODEC_FILE:").skip(1){
        let Some((path,xml))=part.split_once('\n')else{continue;};
        let path=path.trim();
        if !path.rsplit('/').next().is_some_and(|p|p.starts_with("media_profiles")&&p.ends_with(".xml")){continue;}
        let xml=comments.replace_all(xml,"");
        let mut camera=String::new();let mut quality=String::new();
        for tag in tags.captures_iter(&xml){
            let attributes=attrs.captures_iter(&tag[3]).map(|c|(c[1].to_owned(),c[2].to_owned())).collect::<BTreeMap<_,_>>();
            let val=|k:&str|attributes.get(k).map(String::as_str).unwrap_or("");
            match (&tag[1],&tag[2]){
                ("","CamcorderProfiles")=>{camera=val("cameraId").to_owned();quality.clear();},
                ("/","CamcorderProfiles")=>{camera.clear();quality.clear();},
                ("","EncoderProfile")=>quality=val("quality").to_owned(),
                ("/","EncoderProfile")=>quality.clear(),
                ("","Video") if !camera.is_empty()&&!quality.is_empty()&&camera.parse::<u32>().is_ok()=>{
                    if let (Ok(w),Ok(h),Ok(fps))=(val("width").parse::<u32>(),val("height").parse::<u32>(),val("frameRate").parse::<u32>()){
                        if w>0&&h>0&&fps>0{out.insert(format!("Cámara {camera} · {quality} · {w} × {h} @ {fps} FPS · {} · bitrate {} bit/s · {path}",val("codec"),val("bitRate")));}
                    }
                },
                _=>{}
            }
        }
    }
    lines_text(out)
}

// Read-only, bounded enumeration. Do not copy binaries, dump full logs, clear
// logcat, or start a camera without the user's intervention.
const CAMERA_LOG_SCRIPT:&str=r#"
logcat -d -b main -b system -v brief NormalPipe:V af_mgr_v3:V '*:S' 2>/dev/null |
grep -E 'SensorName=SENSOR_DRVNAME_|queryIQTable|AF-config'
"#;
const HARDWARE_FILES_SCRIPT:&str=r#"
find /vendor /odm /vendor_dlkm /odm_dlkm /system_dlkm -type f 2>/dev/null |
grep -Ei '/[^/]*(imgsensor|libCamera_|gc[0-9][0-9]|ov[0-9][0-9]|imx[0-9][0-9]|s5k[0-9a-z]|hi[0-9][0-9]|sc[0-9][0-9]|bf[0-9][0-9]|os[0-9][0-9]|ar[0-9][0-9]|lcm|panel|touchpanel|touchscreen)[^/]*$' 
"#;
const CAMERA_PROC_SCRIPT:&str=r#"
for f in /proc/driver/camera_info /proc/driver/camsensor /proc/driver/camsensor[2-9] /proc/driver/imgsensor_status_info; do
  if [ -e "$f" ]; then
    printf 'WT_CAMERA_NODE:%s\n' "$f"
    if cat "$f" 2>/dev/null; then printf '\n'; else printf 'WT_DENIED\n'; fi
  fi
done
true
"#;
const PANEL_NODES_SCRIPT:&str=r#"
for f in /proc/devinfo/lcd /proc/devinfo/tp /sys/class/lcd/panel/name /sys/class/graphics/fb0/lcd_name /sys/class/graphics/fb0/panel_name /sys/class/drm/card*-*/panel_name; do
  if [ -r "$f" ]; then printf 'WT_PANEL_NODE:%s\n' "$f"; cat "$f" 2>/dev/null; printf '\n'; fi
done
for base in /proc/device-tree /sys/firmware/devicetree/base; do
  if [ -d "$base" ]; then
    find "$base" -type d \( -iname '*panel*' -o -iname '*lcm*' -o -iname '*camera*' -o -iname '*imgsensor*' -o -iname '*touchscreen*' \) 2>/dev/null | head -n 150
    break
  fi
done
true
"#;
fn camera_sensor_pattern()->Regex{
    Regex::new(r"(?i)(?:^|[^a-z0-9])((?:gc|ov|imx|hi|sc|bf|os|ar)[0-9][0-9a-z]{2,9}|s5k[0-9][0-9a-z]{1,9})(?:[^a-z0-9]|mipiraw|pdaf|$)").expect("static sensor regex")
}
fn camera_firmware(raw:&str)->Option<String>{
    // Match sensor-specific tuning/scene libraries, generic PDAF separately.
    // No claim that a compatible sensor is actually present.
    let re=Regex::new(r"(?i)^(?:libcamera_)?((?:gc|ov|imx|hi|sc|bf|os|ar)[0-9][0-9a-z]{2,8}|s5k[0-9][0-9a-z]{1,8})(?:_mipi_raw_|mipiraw_)").ok()?;
    let pdaf=Regex::new(r"(?i)^lib(?:sony)?(imx[0-9]{3,4})pdaflibrary(?:wrapper)?\.so$").ok()?;
    let mut models=BTreeMap::<String,BTreeSet<&str>>::new();
    let mut generic=BTreeSet::new();
    for path in raw.lines().map(str::trim){
        if !path.starts_with("/vendor/")&&!path.starts_with("/odm/"){continue;}
        let Some(name)=path.rsplit('/').next()else{continue;};
        if name.len()>180||!name.chars().all(|c|c.is_ascii_alphanumeric()||"_.-".contains(c)){continue;}
        if let Some(c)=re.captures(name){
            let model=c.get(1)?.as_str().to_ascii_uppercase();
            let lower=name.to_ascii_lowercase();
            let kind=if lower.ends_with("_tuning.so"){"calibración/tuning"}else if lower.ends_with("_idxmgr.so"){"gestión de índices"}else if lower.starts_with("libcamera_"){ "procesamiento de imagen" }else{continue;};
            models.entry(model).or_default().insert(kind);
        }else if let Some(c)=pdaf.captures(name){generic.insert(c.get(1)?.as_str().to_ascii_uppercase());}
    }
    let mut out=models.iter().map(|(model,kinds)|format!("{model}: {}",kinds.iter().copied().collect::<Vec<_>>().join(", "))).collect::<Vec<_>>();
    if !generic.is_empty(){out.push(format!("Bibliotecas PDAF genéricas (no prueban instalación): {}",generic.into_iter().collect::<Vec<_>>().join(", ")));}
    lines_text(out)
}
fn camera_proc(raw:&str)->Option<String>{
    let re=camera_sensor_pattern();let mut node="";let mut out=BTreeSet::new();
    for l in raw.lines().map(str::trim){
        if let Some(path)=l.strip_prefix("WT_CAMERA_NODE:"){
            node=path.rsplit('/').next().filter(|v|v.starts_with("camsensor")||*v=="camera_info"||*v=="imgsensor_status_info").unwrap_or("");
            continue;
        }
        if node.is_empty(){continue;}
        if l=="WT_DENIED"{out.insert(format!("{node}: acceso de lectura denegado o no disponible"));continue;}
        for c in re.captures_iter(l){if let Some(v)=c.get(1){out.insert(format!("{node}: {}",v.as_str().to_ascii_uppercase()));}}
    }
    lines_text(out)
}
#[derive(Default)]
struct RuntimeCamera {
    models:BTreeSet<String>,
    device_ids:BTreeSet<u32>,
    modes:BTreeSet<(u32,u32)>,
}
fn runtime_map(raw:&str)->BTreeMap<u32,RuntimeCamera>{
    let create=Regex::new(r"(?i)\bSensorId\s*:\s*(\d{1,4})\s*,\s*SensorName\s*=\s*SENSOR_DRVNAME_([A-Z0-9_]{3,64})\b").unwrap();
    let dev=Regex::new(r"\bDevId\s*=\s*(\d{1,4})\b").unwrap();
    let mode=Regex::new(r"\bsensorIdx\((\d{1,4})\)").unwrap();
    let dims=Regex::new(r"\bimg_crop_w\((\d{1,5})\)\s+img_crop_h\((\d{1,5})\)").unwrap();
    let mut by_idx=BTreeMap::<u32,RuntimeCamera>::new();
    let lines=raw.lines().collect::<Vec<_>>();
    for (i,l) in lines.iter().enumerate(){
        if !l.contains("NormalPipe"){continue;}
        // PowerShell can wrap one log entry; only accept the specific continuation.
        let next=lines.get(i+1).map(|v|v.trim()).unwrap_or("");
        if let Some(c)=create.captures(l){
            let Ok(idx)=c[1].parse::<u32>()else{continue;};
            let model=c[2].to_ascii_uppercase();
            let name=model.strip_suffix("_MIPI_RAW").unwrap_or(&model).to_owned();
            let entry=by_idx.entry(idx).or_default();entry.models.insert(name);
            let d=dev.captures(l).or_else(||if next.starts_with("Type="){dev.captures(next)}else{None});
            if let Some(d)=d.and_then(|m|m[1].parse::<u32>().ok()){entry.device_ids.insert(d);}
        }
        if l.contains("[queryIQTable]"){
            let Some(idx)=mode.captures(l).and_then(|c|c[1].parse::<u32>().ok())else{continue;};
            let d=dims.captures(l).or_else(||if next.starts_with("img_crop_w("){dims.captures(next)}else{None});
            if let Some(d)=d{
                if let (Ok(w),Ok(h))=(d[1].parse::<u32>(),d[2].parse::<u32>()){
                    if (1..=20000).contains(&w)&&(1..=20000).contains(&h){by_idx.entry(idx).or_default().modes.insert((w,h));}
                }
            }
        }
    }
    by_idx
}
pub(crate) fn camera_runtime(raw:&str)->Option<String>{
    let by_idx=runtime_map(raw);
    lines_text(by_idx.iter().filter(|(_,r)|!r.models.is_empty()).map(|(idx,r)|{
        let mut line=format!("Índice HAL del fabricante {idx}: {}",r.models.iter().cloned().collect::<Vec<_>>().join(" / "));
        if r.models.len()>1{line.push_str(" (identificación cambiante: revisar)");}
        if !r.device_ids.is_empty(){line.push_str(&format!(" · DevId {}",r.device_ids.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")));}
        if !r.modes.is_empty(){line.push_str(&format!(" · Modos de recorte usados: {}",r.modes.iter().map(|(w,h)|format!("{w} × {h}")).collect::<Vec<_>>().join(", ")));}
        else{line.push_str(" · Enumerado por el controlador; no se observó modo activo en el registro disponible");}
        line
    }))
}
#[derive(Serialize)]
pub(crate) struct SensorObservation{
    pub index:u32,pub models:Vec<String>,pub device_ids:Vec<u32>,pub modes:Vec<(u32,u32)>,pub nominal:Vec<Value>,
}
pub(crate) fn camera_observations(raw:&str,catalog:&Value)->Vec<SensorObservation>{
    runtime_map(raw).into_iter().map(|(index,r)|{
        let nominal=r.models.iter().filter_map(|m|{
            let rec=catalog["sensors"].get(m.as_str())?;
            if rec["mp"].as_u64().is_none(){return None;}
            Some(serde_json::json!({"model":m,"manufacturer":rec["manufacturer"],"mp":rec["mp"],"width":rec["width"],"height":rec["height"],"source":rec["source"]}))
        }).collect();
        SensorObservation{index,models:r.models.into_iter().collect(),device_ids:r.device_ids.into_iter().collect(),modes:r.modes.into_iter().collect(),nominal}
    }).collect()
}
// Compare fingerprints of actual modes with Camera2 static resolutions;
// never assume vendor index == Camera2 camera ID.
fn camera_alignment(runtime:&str,metadata:&str)->Option<String>{
    let id=Regex::new(r"^Cámara HAL (\d+)").ok()?;
    let pixels=Regex::new(r"^\s*\[(\d+)\s+(\d+)\s*\]").ok()?;
    let r_id=Regex::new(r"^Índice HAL del fabricante (\d+): ([A-Z0-9_]+)").ok()?;
    let dim=Regex::new(r"(\d+) × (\d+)").ok()?;
    let mut meta=BTreeMap::<(u32,u32),BTreeSet<String>>::new();
    let mut cam=None::<String>;let mut pending=false;
    for l in metadata.lines(){
        if let Some(c)=id.captures(l){cam=Some(c[1].to_owned());pending=false;continue;}
        if l.starts_with("Cámara física "){cam=None;pending=false;continue;}
        if l.starts_with("android.sensor.info.pixelArraySize ("){pending=true;continue;}
        if pending{
            if let (Some(c),Some(cam))=(pixels.captures(l),cam.as_ref()){
                if let (Ok(w),Ok(h))=(c[1].parse::<u32>(),c[2].parse::<u32>()){meta.entry((w,h)).or_default().insert(cam.clone());}
            }
            pending=false;
        }
    }
    let mut matches=BTreeMap::<String,BTreeSet<String>>::new();
    for l in runtime.lines(){
        if l.contains("identificación cambiante"){continue;}
        let Some(c)=r_id.captures(l)else{continue;};
        let model=c[2].to_owned();
        for m in dim.captures_iter(l){
            if let (Ok(w),Ok(h))=(m[1].parse::<u32>(),m[2].parse::<u32>()){
                if let Some(ids)=meta.get(&(w,h)).filter(|ids|ids.len()==1){
                    if let Some(cam)=ids.iter().next(){matches.entry(cam.clone()).or_default().insert(model.clone());}
                }
            }
        }
    }
    let mut counts=BTreeMap::<String,usize>::new();
    for m in matches.values(){for model in m{*counts.entry(model.clone()).or_default()+=1;}}
    lines_text(matches.iter().filter(|(_,m)|m.len()==1).filter_map(|(id,m)|{
        let model=m.iter().next()?;
        (counts.get(model)==Some(&1)).then(||format!("Cámara Camera2 {id}: {model} (coincidencia única de resolución observada)"))
    }))
}
// Kernel and bus discovery complement Android property/HAL naming.
// Do not export physical addresses, EDID serials, bus device IDs or raw logs.
const HARDWARE_BUS_SCRIPT:&str=r#"
mipi_found=0
for bus in mipi-dsi i2c spi platform; do
  for p in /sys/bus/"$bus"/drivers/*; do
    [ -d "$p" ] || continue
    printf 'WT_REGISTERED\t%s\t%s\n' "$bus" "${p##*/}"
  done
  for p in /sys/bus/"$bus"/devices/*; do
    driver=$(readlink "$p/driver" 2>/dev/null)
    if [ -z "$driver" ]; then driver=$(readlink -f "$p/driver" 2>/dev/null); fi
    case "$driver" in */driver|*/drivers|*\*) continue;; esac
    if [ -n "$driver" ]; then
      printf 'WT_BOUND\t%s\t%s\n' "$bus" "${driver##*/}"
      [ "$bus" = mipi-dsi ] && mipi_found=1
    fi
  done
done
# Some vendor kernels expose the binding through the driver directory only.
if [ "$mipi_found" = 0 ]; then
# Derive DSI peripheral names from platform DSI hosts when device enumeration is restricted.
for host in /sys/bus/platform/devices/*dsi*; do
  name=${host##*/}
  case "$name" in *\*) continue;; esac
  for n in 0 1; do
    driver=$(readlink -f "/sys/bus/mipi-dsi/devices/$name.$n/driver" 2>/dev/null)
    case "$driver" in /sys/bus/mipi-dsi/drivers/*) printf 'WT_BOUND\t%s\t%s\n' mipi-dsi "${driver##*/}"; mipi_found=1;; esac
  done
done
fi
if [ "$mipi_found" = 0 ]; then
for p in /sys/bus/mipi-dsi/drivers/*/*; do
  case "$p" in */bind|*/unbind|*/uevent|*/module|*/new_id|*/remove_id) continue;; esac
  target=$(readlink -f "$p" 2>/dev/null)
  case "$target" in /sys/devices/*)
    driver=$(readlink -f "$target/driver" 2>/dev/null)
    case "$driver" in /sys/bus/mipi-dsi/drivers/*) printf 'WT_BOUND\t%s\t%s\n' mipi-dsi "${driver##*/}";; esac;;
  esac
done
fi
for p in /sys/class/drm/card*-*; do
  [ -d "$p" ] || continue
  name=${p##*/}
  printf 'WT_DRM\t%s\n' "$name"
  for leaf in status enabled modes; do
    if [ -r "$p/$leaf" ]; then
      v=$(cat "$p/$leaf" 2>/dev/null)
      if [ -n "$v" ]; then
        printf '%s\n' "$v" | while IFS= read -r line; do printf 'WT_DRM_VALUE\t%s\t%s\t%s\n' "$name" "$leaf" "$line"; done
      fi
    fi
  done
done
true
"#;
const VENDOR_HWINFO_SCRIPT:&str=r#"
for base in /sys/devices/platform/*hwinfo* /sys/devices/platform/*hardware_info* /sys/class/*hwinfo* /sys/class/*hardware_info* /proc/hwinfo /proc/hardware_info /proc/hct; do
  [ -d "$base" ] || continue
  printf 'WT_HWINFO_SOURCE\t%s\n' "$base"
  entries=$(ls "$base" 2>/dev/null)
  for key in cam0_name cam1_name cam2_name cam3_name cam4_name camera0_name camera1_name camera2_name fp_name fingerprint_name lcm_name panel_name lcd_name tp_name tiny_tp_name touch_name; do
    path="$base/$key"
    if [ -e "$path" ] || [ -L "$path" ]; then
      if value=$(cat "$path" 2>/dev/null); then
        printf 'WT_HWINFO_VALUE\t%s\t%s\t%s\n' "$base" "$key" "$value"
      else
        printf 'WT_HWINFO_DENIED\t%s\t%s\n' "$base" "$key"
      fi
    elif printf "%s\n" "$entries" | grep -Fxq "$key"; then
      printf 'WT_HWINFO_DENIED\t%s\t%s\n' "$base" "$key"
    fi
  done
done
true
"#;
fn technical_driver_name(v:&str)->bool{
    !v.is_empty()&&v.len()<=150&&v.chars().all(|c|c.is_ascii_alphanumeric()||"_.-".contains(c))&&v.chars().any(|c|c.is_ascii_alphabetic())
}
fn display_driver_name(v:&str)->bool{
    let l=v.to_ascii_lowercase();
    ["panel","lcm","mipi_dsi","mipi-dsi","dsi","_drm","drm_","touchscreen","touchpanel","goodix","cst0","focaltech","ft5","ft8","novatek","ilitek","himax","backlight"].iter().any(|p|l.contains(p))
}
fn kernel_modules(raw:&str,predicate:impl Fn(&str)->bool)->Option<String>{
    let mut out=BTreeSet::new();
    for line in raw.lines(){
        let c=line.split_whitespace().collect::<Vec<_>>();
        if c.len()<5||!technical_driver_name(c[0])||!predicate(c[0])||c[4]!="Live"{continue;}
        let (Ok(bytes),Ok(refs))=(c[1].parse::<u64>(),c[2].parse::<i64>())else{continue;};
        let deps=c[3].trim_end_matches(',').split(',').filter(|v|*v!="-"&&technical_driver_name(v)).collect::<Vec<_>>();
        let mut v=format!("{} · {} KiB · referencias: {}",c[0],bytes/1024,refs);
        if !deps.is_empty(){v.push_str(&format!(" · módulos dependientes: {}",deps.join(", ")));}
        out.insert(v);
    }
    lines_text(out)
}
fn bus_drivers(raw:&str,only_display:bool)->Option<String>{
    let mut found=BTreeMap::<(String,String),(bool,usize)>::new();
    for line in raw.lines(){
        let c=line.split('\t').collect::<Vec<_>>();
        if c.len()!=3||!["mipi-dsi","i2c","spi","platform"].contains(&c[1])||!technical_driver_name(c[2]){continue;}
        if only_display&&c[1]!="mipi-dsi"&&!display_driver_name(c[2]){continue;}
        match c[0]{
            "WT_REGISTERED"=>{found.entry((c[1].into(),c[2].into())).or_default().0=true;},
            "WT_BOUND"=>{found.entry((c[1].into(),c[2].into())).or_default().1+=1;},
            _=>{}
        }
    }
    lines_text(found.into_iter().map(|((bus,driver),(registered,bound))|{
        if bound>0{format!("{bus}: {driver} · vinculado a {bound} dispositivo(s)")}
        else if registered{format!("{bus}: {driver} · registrado; vínculo no comprobado")}
        else{format!("{bus}: {driver} · estado no determinado")}
    }))
}
fn drm_connectors(raw:&str)->Option<String>{
    let mode=Regex::new(r"^\d{1,5}x\d{1,5}(?:i|p)?$").ok()?;
    let connector=Regex::new(r"^card\d+-[a-zA-Z0-9-]{1,60}$").ok()?;
    let mut found=BTreeMap::<String,BTreeSet<String>>::new();
    for line in raw.lines(){
        let c=line.split('\t').collect::<Vec<_>>();
        if c.len()<2||!connector.is_match(c[1]){continue;}
        if c[0]=="WT_DRM"&&c.len()==2{found.entry(c[1].to_owned()).or_default();continue;}
        if c[0]!="WT_DRM_VALUE"||c.len()!=4{continue;}
        let ok=match c[2]{
            "status"=>["connected","disconnected","unknown"].contains(&c[3]),
            "enabled"=>["enabled","disabled"].contains(&c[3]),
            "modes"=>mode.is_match(c[3]),
            _=>false,
        };
        if ok{found.entry(c[1].to_owned()).or_default().insert(format!("{}: {}",c[2],c[3]));}
    }
    lines_text(found.into_iter().map(|(name,v)|if v.is_empty(){format!("{name} · enumerado, atributos no accesibles")}else{format!("{name} · {}",v.into_iter().collect::<Vec<_>>().join(" · "))}))
}
const BACKLIGHT_SCRIPT:&str=r#"
[ -d /sys/class/backlight ] || exit 1
entries=$(ls -1 /sys/class/backlight 2>/dev/null) || exit 1
if [ -z "$entries" ]; then printf '0\n'; else printf '%s\n' "$entries" | wc -l; fi
"#;
fn backlight_count(raw:&str)->Option<String>{
    let n=raw.trim().parse::<u32>().ok()?;
    Some(if n==0{"0 (ninguno detectado)".into()}else{n.to_string()})
}
fn panel_boot_hints(raw:&str)->Option<String>{
    let mut found=BTreeSet::new();
    for token in raw.split_whitespace(){
        let Some((key,value))=token.split_once('=')else{continue;};
        let key=key.trim();let value=value.trim_matches('"');
        if ["lcm","lcm_name","panel","panel_name","panel_id","androidboot.lcm","androidboot.lcm_name","androidboot.panel","androidboot.panel_name","androidboot.panel_id","androidboot.lcd"].contains(&key)
            &&technical_driver_name(value){found.insert(format!("{key}: {value}"));}
    }
    lines_text(found)
}
fn vendor_hwinfo(raw:&str)->Option<String>{
    let bases=["/proc/hwinfo","/proc/hardware_info","/proc/hct"];
    let keys=["cam0_name","cam1_name","cam2_name","cam3_name","cam4_name","camera0_name","camera1_name","camera2_name","fp_name","fingerprint_name","lcm_name","panel_name","lcd_name","tp_name","tiny_tp_name","touch_name"];
    let mut out=BTreeSet::new();
    for l in raw.lines(){
        let c=l.split('\t').collect::<Vec<_>>();
        if c.len()<2{continue;}
        let base_ok=bases.contains(&c[1])||["/sys/devices/platform/","/sys/class/"].iter().any(|prefix|c[1].strip_prefix(*prefix).is_some_and(|v|technical_driver_name(v)&&(v.contains("hwinfo")||v.contains("hardware_info"))));
        if !base_ok{continue;}
        if c[0]=="WT_HWINFO_SOURCE"&&c.len()==2{out.insert(format!("Interfaz presente: {}",c[1]));continue;}
        if c.len()<3||!keys.contains(&c[2]){continue;}
        if c[0]=="WT_HWINFO_DENIED"&&c.len()==3{out.insert(format!("{}/{}: acceso de lectura denegado o no disponible",c[1],c[2]));}
        if c[0]=="WT_HWINFO_VALUE"&&c.len()==4&&technical_driver_name(c[3]){out.insert(format!("{}/{}: {}",c[1],c[2],c[3]));}
    }
    lines_text(out)
}
fn panel_firmware(raw:&str)->Option<String>{
    // Only named panel/digitizer assets. Do not expose arbitrary display files.
    let re=Regex::new(r"(?i)(?:^|[_-])(?:lcm|panel|touchpanel|touchscreen)(?:[_-]|[0-9])").ok()?;
    let mut out=BTreeSet::new();
    for l in raw.lines().map(str::trim){
        if !["/vendor/","/odm/","/vendor_dlkm/","/odm_dlkm/","/system_dlkm/"].iter().any(|p|l.starts_with(p)){continue;}
        let Some(name)=l.rsplit('/').next()else{continue;};
        if name.len()<160&&re.is_match(name)&&name.chars().all(|c|c.is_ascii_alphanumeric()||"_.-".contains(c)){
            out.insert(name.to_owned());
        }
    }
    lines_text(out.into_iter().take(100))
}
fn panel_nodes(raw:&str)->Option<String>{
    let mut out=BTreeSet::new();let mut direct=false;
    for l in raw.lines().map(str::trim){
        if l.starts_with("WT_PANEL_NODE:"){direct=true;continue;}
        if l.starts_with("/proc/device-tree/")||l.starts_with("/sys/firmware/devicetree/base/"){
            direct=false;
            if let Some(v)=l.rsplit('/').next().filter(|v|v.len()<100&&v.chars().all(|c|c.is_ascii_alphanumeric()||"_.-@,".contains(c))){
                let lower=v.to_ascii_lowercase();
                if ["panel","lcm","camera","imgsensor","touchscreen"].iter().any(|key|lower.contains(key)){out.insert(format!("Nodo del árbol de dispositivos: {v}"));}
            }
        }else if direct&&l.len()<100&&!l.is_empty()&&l.chars().all(|c|c.is_ascii_alphanumeric()||"_.-".contains(c))&&["panel","lcm","mipi","lcd","oled","touch"].iter().any(|k|l.to_ascii_lowercase().contains(k)){
            out.insert(format!("Nombre del controlador declarado: {l}"));
        }
    }
    lines_text(out)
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
    let mut out=vec![];let mut count=0;let mut sample=false;
    for line in raw.lines().map(str::trim){
        if let Some(path)=line.strip_prefix("WT_CODEC_FILE:"){
            if ["/vendor/etc/","/odm/etc/","/system/etc/","/product/etc/"].iter().any(|p|path.starts_with(*p))&&path.ends_with(".xml"){
                out.push(format!("\n{path}"));continue;
            }
        }
        if sample{if line.contains("</MediaCodec>"){sample=false;}continue;}
        if line.contains("OMX.foo.bar")||line.contains("something/interesting"){
            if line.starts_with("<MediaCodec ")&&!line.contains("/>")&&!line.contains("</MediaCodec>"){sample=true;}
            continue;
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
    let axis=Regex::new(r"^(ABS_MT_POSITION_X|ABS_MT_POSITION_Y|ABS_MT_TRACKING_ID|ABS_MT_SLOT|ABS_MT_PRESSURE|ABS_MT_TOUCH_MAJOR)\s*:").ok()?;
    let limits=Regex::new(r"(min|max|fuzz|flat|resolution)\s+(-?\d+)").ok()?;
    let mut groups=Vec::<Vec<String>>::new();let mut current=Vec::<String>::new();
    for line in raw.lines(){
        let l=line.trim();
        if l.starts_with("add device ")||l.starts_with("add device:"){
            if !current.is_empty(){groups.push(std::mem::take(&mut current));}
            continue;
        }
        let Some(c)=axis.captures(l)else{continue;};
        let name=c.get(1)?.as_str();
        let range=limits.captures_iter(l).map(|c|format!("{} {}",&c[1],&c[2])).collect::<Vec<_>>().join(", ");
        if !range.is_empty(){current.push(format!("{name}: {range}"));}
    }
    if !current.is_empty(){groups.push(current);}
    lines_text(groups.iter().enumerate().map(|(i,g)|format!("Dispositivo táctil {}\n{}",i+1,g.join("\n"))))
}
fn swap_devices(raw:&str)->Option<String>{
    let mut n=0;
    lines_text(raw.lines().filter_map(|line|{
        let cols=line.split_whitespace().collect::<Vec<_>>();
        if cols.len()<5{return None;}
        let size=cols[2].parse::<u64>().ok()?;let used=cols[3].parse::<u64>().ok()?;
        let kind=if cols[0].rsplit('/').next().is_some_and(|v|v.starts_with("zram")&&v[4..].chars().all(|c|c.is_ascii_digit())){"zRAM"}else if cols[1]=="file"{"Archivo de intercambio"}else if cols[1]=="partition"{"Partición de intercambio"}else{return None;};
        n+=1;Some(format!("{kind} {n}: {size} KiB ({:.2} GiB), {used} KiB usados",size as f64/1048576.0))
    }))
}
fn zram_registered(raw:&str)->Option<String>{
    let re=Regex::new(r"^zram[0-9]+$").ok()?;
    let devices=raw.lines().map(str::trim).filter(|v|re.is_match(v)).map(str::to_owned).collect::<BTreeSet<_>>();
    lines_text(devices)
}
fn zram_meminfo(raw:&str)->Option<String>{
    lines_text(raw.lines().map(str::trim).filter(|l|l.starts_with("ZRAM:")&&l.len()<512).map(str::to_owned))
}
fn data_capacity(raw:&str)->Option<String>{
    for line in raw.lines(){
        let c=line.split_whitespace().collect::<Vec<_>>();
        if c.len()<6{continue;}
        if let (Ok(total),Ok(used),Ok(free))=(c[1].parse::<u64>(),c[2].parse::<u64>(),c[3].parse::<u64>()){
            return Some(format!("{total} KiB totales ({:.2} GiB), {used} KiB ocupados, {free} KiB disponibles",total as f64/1048576.0));
        }
    }
    None
}
fn mounts_types(raw:&str)->Option<String>{
    let mut seen=BTreeSet::new();
    lines_text(raw.lines().filter_map(|l|{
        let c=l.split_whitespace().collect::<Vec<_>>();
        if c.len()<3||!["/data","/","/system","/vendor","/product","/system_ext","/odm","/metadata"].contains(&c[1])||!seen.insert(c[1])||!c[2].chars().all(|x|x.is_ascii_alphanumeric()||x=='_'||x=='-'){return None;}
        Some(format!("{}: {}",c[1],c[2]))
    }))
}
fn declared_radio(raw:&str,features:&[&str])->Option<String>{
    let found=raw.lines().filter_map(|l|l.trim().strip_prefix("feature:")).filter(|v|features.contains(v)).collect::<BTreeSet<_>>();
    lines_text(found.into_iter().map(str::to_owned))
}
fn wifi_dump_features(raw:&str)->Option<String>{
    let re=Regex::new(r"^\s*(?:mSupportedFeatureSet|mSupportedFeatures|mSupportedWifiFeatures|Supported feature set|Supported features)\s*[:=]\s*(?:0[xX][0-9a-fA-F]+|[0-9]+)\s*$").ok()?;
    lines_text(raw.lines().filter(|l|re.is_match(l)).map(|l|l.trim().to_owned()))
}
fn physical_display_count(raw:&str)->Option<String>{
    let p=Regex::new(r"^\s*Display\s+([0-9]+)\s+\(").ok()?;
    let ids=raw.lines().filter_map(|l|p.captures(l)).filter_map(|c|c.get(1).map(|m|m.as_str())).collect::<BTreeSet<_>>();
    (!ids.is_empty()).then(||format!("{} pantallas físicas enumeradas por SurfaceFlinger",ids.len()))
}
fn battery(raw:&str)->Option<String>{
    selected_colon(raw,&["AC powered","USB powered","Wireless powered","Dock powered","Max charging current","Max charging voltage","Charge counter","status","health","present","level","scale","voltage","temperature","technology","cycle count","charging state","charging policy","battery capacity level"])
}
fn thermal(raw:&str)->Option<String>{
    let mut seen=BTreeSet::new();let mut out=vec![];let mut heading="";
    for line in raw.lines().map(str::trim){
        if ["Cached temperatures:","Current temperatures from HAL:","Current cooling devices from HAL:"].contains(&line){heading=line;continue;}
        if !(line.starts_with("Temperature{")||line.starts_with("CoolingDevice{"))||!line.ends_with('}')||line.len()>=512{continue;}
        if line.starts_with("Temperature{"){
            let Some(v)=line.split("mValue=").nth(1).and_then(|x|x.split(',').next()).and_then(|x|x.parse::<f64>().ok())else{continue;};
            if !v.is_finite()||v<=-100.0||v>250.0{continue;}
        }
        let value=if heading.is_empty(){line.to_owned()}else{format!("{heading} {line}")};
        if seen.insert(value.clone()){out.push(value);}
    }
    lines_text(out)
}
fn estimated_capacity(raw:&str)->Option<String>{
    lines_text(raw.lines().map(str::trim).filter(|l|l.starts_with("Estimated battery capacity:")&&l.len()<128).map(str::to_owned))
}

pub fn collect(path:&str,serial:&str,catalog_root:&std::path::Path,cancel:&AtomicBool,progress:&(dyn Fn(String)+Sync))->TechnicalProfile{
    let start=Instant::now();
    let collected_at=chrono::Utc::now().to_rfc3339();
    let r=Reader{path,serial,cancel,start};
    progress("Ficha técnica: plataforma, procesador y memoria".into());
    // Capture the volatile hardware evidence early, before other dumps.
    let camera_log=r.read(CAMERA_LOG_SCRIPT,8);
    let (catalog,catalog_source)=crate::hardware_catalog::load(catalog_root);
    let modules=r.read("cat /proc/modules",5);
    let bus_evidence=r.read(HARDWARE_BUS_SCRIPT,8);
    let vendor_info=r.read(VENDOR_HWINFO_SCRIPT,5);
    let props=r.read("getprop",6);
    let sys=r.read(SYS_SCRIPT,10);
    let mut identity=TechnicalSection::new("identity","Identificación y firmware");
    identity.field("hardware_catalog_version","Versión del catálogo de componentes",catalog_source,catalog["version"].as_str().map(str::to_owned),Some("Catálogo parcial y versionado; las identificaciones sin entrada se conservan sin atribuir especificaciones.".into()));
    identity.properties(&props,&[
        ("ro.product.manufacturer","Fabricante"),("ro.product.brand","Marca"),("ro.product.model","Modelo"),("ro.product.name","Producto"),("ro.product.device","Dispositivo"),("ro.product.vendor.model","Modelo del firmware vendor"),("ro.product.odm.model","Modelo del firmware ODM"),
        ("ro.product.board","Placa"),("ro.board.platform","Plataforma"),("ro.hardware","Hardware"),
        ("ro.build.fingerprint","Huella de compilación"),("ro.build.id","ID de compilación"),("ro.build.display.id","Versión de firmware visible"),("ro.build.version.incremental","Compilación incremental"),("ro.build.date","Fecha de compilación"),("ro.build.date.utc","Fecha de compilación UTC (epoch)"),
        ("ro.build.version.release","Android"),("ro.build.version.sdk","API Android"),("ro.build.version.security_patch","Parche Android"),("ro.vendor.build.security_patch","Parche vendor"),("ro.bootimage.build.fingerprint","Firmware de arranque"),("ro.vendor.build.fingerprint","Firmware vendor"),("ro.system.build.fingerprint","Firmware system"),("ro.product.build.fingerprint","Firmware product"),("ro.odm.build.fingerprint","Firmware ODM"),("ro.product.first_api_level","API original del producto"),("ro.vendor.api_level","API vendor"),("ro.build.type","Tipo de compilación"),("ro.build.tags","Etiquetas de compilación"),("gsm.version.baseband","Firmware de radio"),("ro.vndk.version","VNDK"),("ro.treble.enabled","Project Treble"),("ro.build.ab_update","Actualizaciones A/B"),("ro.virtual_ab.enabled","Virtual A/B"),("ro.boot.verifiedbootstate","Verified Boot"),("ro.boot.flash.locked","Bootloader bloqueado"),("ro.crypto.state","Cifrado"),("ro.crypto.type","Tipo de cifrado"),
    ]);
    identity.optional_parsed("ro.product.marketname","Nombre comercial declarado","getprop ro.product.marketname",&props,|v|parse_props(v).get("ro.product.marketname").cloned(),"Nombre publicado por el firmware.");
    identity.alternative(&props,"hardware_revision","Revisión de hardware",&["ro.boot.hardware.revision","ro.boot.hwversion","ro.hardware.revision"]);
    identity.alternative(&props,"bootloader","Bootloader",&["ro.bootloader","ro.boot.bootloader","ro.vendor.bootloader"]);
    identity.parsed("kernel","Versión del kernel","uname -r",&r.read("uname -r",4),safe_kernel,"Versión declarada por el kernel en ejecución.");
    identity.parsed("architecture","Arquitectura del kernel","uname -m",&r.read("uname -m",4),safe_kernel,"");
    let mut cpu=TechnicalSection::new("cpu","Procesador y arquitectura");
    cpu.alternative(&props,"soc_manufacturer","Fabricante del SoC",&["ro.soc.manufacturer","ro.vendor.soc.manufacturer"]);
    cpu.alternative(&props,"soc_model","Modelo del SoC",&["ro.soc.model","ro.vendor.soc.model","ro.chipname"]);
    cpu.alternative(&props,"soc_platform","Plataforma del SoC",&["ro.board.platform","ro.mediatek.platform","ro.vendor.mediatek.platform"]);
    cpu.properties(&props,&[("ro.product.cpu.abi","ABI principal"),("ro.product.cpu.abilist","ABI disponibles")]);
    let abi=props.as_ref().ok().map(|v|parse_props(v)).and_then(|p|p.get("ro.product.cpu.abilist").cloned());
    cpu.derived("abi32","Compatibilidad ABI de 32 bits","getprop ro.product.cpu.abilist",abi.as_ref().map(|v|if v.split(',').any(|a|matches!(a.trim(),"armeabi"|"armeabi-v7a"|"x86"|"mips")){"Sí".into()}else{"No declarada".into()}),"ABI disponibles declaradas por Android; no describe todas las capacidades físicas del procesador.");
    if let Some(f)=cpu.fields.iter_mut().find(|f|f.id=="abi32"){
        if abi.as_deref().is_some_and(|v|!v.is_empty()&&v.split(',').all(|a|matches!(a.trim(),"arm64-v8a"|"x86_64"|"riscv64"|"mips64"))){f.status="unsupported";f.value=Some("No compatible con ABI de aplicaciones de 32 bits según Android".into());}
    }
    let cpu_raw=r.read("cat /proc/cpuinfo",5);
    cpu.derived("arm_core_models","Modelos comerciales de los núcleos ARM","/proc/cpuinfo + catálogo ARM (util-linux)",cpu_raw.as_ref().ok().and_then(|v|arm_core_models(v,&catalog)),"Cruce de implementador y part ID por núcleo; no identifica por sí solo el SoC.");
    cpu.parsed("cpuinfo","Núcleos, arquitectura, implementador, modelo y extensiones","/proc/cpuinfo",&cpu_raw,cpu_info,"Los identificadores CPU part/implementer describen los núcleos; no se inventa el nombre comercial ni la litografía.");
    cpu.parsed("cpu_sysfs","Núcleos disponibles, agrupaciones, topología y frecuencias","/sys/devices/system/cpu",&sys,|s|sys_lines(s,&["/sys/devices/system/cpu/"]),"Frecuencias Linux cpufreq en kHz; cur_freq refleja el instante de consulta.");
    let mut memory=TechnicalSection::new("memory","Memoria RAM y expansión");
    memory.parsed("meminfo","Memoria utilizable, disponible, cachés y swap","/proc/meminfo",&r.read("cat /proc/meminfo",5),mem_info,"MemTotal es lo que ve Linux, no la capacidad comercial de los chips físicos. kB de /proc/meminfo son KiB.");
    memory.parsed("zram","Dispositivos zRAM y algoritmos de compresión","/sys/block/zram*",&sys,|s|sys_lines(s,&["/sys/block/zram","/sys/class/block/zram"]),"El tamaño de zRAM no equivale a RAM física adicional.");
    memory.parsed("swap_devices","Tipo y tamaño de los dispositivos de intercambio","/proc/swaps",&r.read("cat /proc/swaps",4),swap_devices,"No se exportan rutas de archivos de intercambio.");
    memory.parsed("zram_registered","Dispositivos zRAM detectados en el kernel","/sys/block y /sys/class/block",&r.read("for p in /sys/block/zram[0-9]* /sys/class/block/zram[0-9]*; do if [ -d \"$p\" ]; then basename \"$p\"; fi; done; true",4),zram_registered,"Existencia del dispositivo, no prueba de que esté activo. Se contrasta con /proc/swaps.");
    memory.parsed("zram_runtime","Uso y compresión zRAM","dumpsys meminfo",&r.read("dumpsys meminfo | grep -m 1 'ZRAM:'",6),zram_meminfo,"Si Android publica esta línea; no representa RAM física adicional.");
    memory.optional_parsed("memory_vendor","Configuración de memoria del fabricante","getprop (propiedades técnicas filtradas)",&props,|v|vendor_hardware(v,&["ram","dram","zram","swap","memory"]),"Configuración declarada por el firmware; no equivale a una medición.");
    let mut storage=TechnicalSection::new("storage","Almacenamiento");
    let ufs=r.read(UFS_SCRIPT,7);
    let emmc=r.read(EMMC_SCRIPT,6);
    let ufs_detected=ufs.as_ref().ok().and_then(|v|ufs_fields(v,&["manufacturer_name","manufacturer_id","product_name","specification_version","scsi_vendor","scsi_model"])).is_some();
    let emmc_detected=emmc.as_ref().ok().and_then(|v|emmc_fields(v,&["type"])).is_some();
    storage.field("storage_detected_type","Tecnología de almacenamiento detectada","Descriptores UFS y dispositivos MMC internos",match (ufs_detected,emmc_detected){(true,false)=>Some("UFS".into()),(false,true)=>Some("eMMC".into()),(true,true)=>Some("UFS y eMMC detectados; no se atribuye automáticamente /data a uno de ellos".into()),_=>None},Some("Identificación de interfaces; nunca se deduce de la velocidad.".into()));
    storage.parsed("ufs_manufacturer","Fabricante del almacenamiento UFS","Descriptores UFS / proveedor de LUN SCSI",&ufs,|v|ufs_fields(v,&["manufacturer_name","manufacturer_id","scsi_vendor"]),"Proveedor SCSI no equivale necesariamente al fabricante físico.");
    storage.parsed("ufs_model","Modelo del almacenamiento UFS","Descriptores UFS / modelo SCSI",&ufs,|v|ufs_fields(v,&["product_name","scsi_model"]),"Modelo declarado; los datos SCSI identifican un LUN.");
    storage.parsed("emmc_manufacturer","Fabricante del almacenamiento eMMC","sysfs mmcblk no extraíble de tipo MMC",&emmc,|v|emmc_fields(v,&["manfid"]),"Identificador del fabricante; nombres conocidos según identificadores CID del kernel Linux.");
    storage.parsed("emmc_model","Modelo y revisión del almacenamiento eMMC","sysfs mmcblk no extraíble de tipo MMC",&emmc,|v|emmc_fields(v,&["name","fwrev","hwrev"]),"Revisión de producto/firmware, no versión de la especificación.");
    storage.parsed("emmc_generation","Versión de la especificación eMMC","EXT_CSD_REV (si el kernel lo publica)",&emmc,|v|emmc_fields(v,&["ext_csd_rev","ext_csd_revision"]),"No se infiere a partir de velocidades ni revisiones de firmware.");
    storage.parsed("ufs_chip","Identificación del chip UFS","Descriptores UFS y LUN SCSI vinculados a UFS",&ufs,|v|ufs_fields(v,&["manufacturer_name","manufacturer_id","product_name","product_revision","scsi_vendor","scsi_model","scsi_revision"]),"Los datos SCSI son identificación del LUN; no equivalen necesariamente al modelo comercial del chip.");
    storage.parsed("ufs_generation","Versión de la especificación UFS","device_descriptor/specification_version",&ufs,|v|ufs_fields(v,&["specification_version"]),"Versión del dispositivo, no del controlador anfitrión ni velocidad medida.");
    storage.optional_parsed("ufs_geometry","Geometría UFS declarada","geometry_descriptor/raw_device_capacity",&ufs,|v|ufs_fields(v,&["raw_device_capacity"]),"Valor bruto de descriptor; no se confunde con capacidad de /data.");
    storage.alternative(&props,"boot_storage","Dispositivo/controlador de arranque",&["ro.boot.bootdevice","ro.boot.boot_devices"]);
    let data=r.read("df -k /data",5);
    if data.as_ref().ok().and_then(|v|data_capacity(v)).is_some(){
        storage.parsed("data_capacity","Capacidad utilizable de datos internos","df -k /data",&data,data_capacity,"Capacidad del sistema de archivos, no capacidad nominal del chip.");
    }else{
        storage.parsed("data_capacity","Capacidad utilizable del almacenamiento compartido","df -k /storage/emulated/0",&r.read("df -k /storage/emulated/0",5),data_capacity,"Fuente alternativa: almacenamiento compartido; no capacidad nominal del chip.");
    }
    storage.parsed("filesystem_types","Tipos de sistemas de archivos","/proc/mounts",&r.read("cat /proc/mounts",5),mounts_types,"Solo puntos de montaje y tipos, no rutas de dispositivos ni opciones privadas.");
    storage.optional_parsed("storage_vendor","Configuración de almacenamiento del fabricante","getprop (propiedades técnicas filtradas)",&props,|v|vendor_hardware(v,&["ufs","emmc","storage","nand"]),"Configuración declarada; no garantiza tipo ni capacidad nominal.");
    storage.parsed("filesystems","Capacidad utilizable y espacio libre por partición","df -k",&r.read("df -k /data /system /vendor /product /system_ext /metadata /odm 2>/dev/null; true",6),filesystems,"Las particiones lógicas no deben sumarse como almacenamiento físico.");
    storage.parsed("block","Dispositivos de almacenamiento, fabricante, modelo y geometría","/sys/block",&sys,|s|sys_lines(s,&["/sys/block/mmcblk","/sys/block/sd","/sys/block/nvme"]),"Pueden ser varios LUN, memorias extraíbles o almacenamiento externo; no se suman automáticamente ni se presume UFS/eMMC sin evidencia.");
    progress("Ficha técnica: GPU, pantallas y cámaras".into());
    let mut graphics=TechnicalSection::new("graphics","GPU y gráficos");
    graphics.properties(&props,&[("ro.hardware.egl","Controlador EGL"),("ro.hardware.vulkan","Controlador Vulkan"),("ro.opengles.version","Versión OpenGL ES codificada"),("ro.gfx.driver.0","Controlador gráfico alternativo")]);
    graphics.parsed("gles","Fabricante, GPU, controlador y OpenGL ES","dumpsys SurfaceFlinger",&r.read("dumpsys SurfaceFlinger | grep -m 1 'GLES:'",8),gles,"Cadena que declara el controlador en ejecución.");
    graphics.parsed("gpu_sysfs","Relojes, modelo y frecuencias GPU","/sys/class/kgsl y devfreq",&sys,|s|sys_lines(s,&["/sys/class/kgsl/","/sys/class/devfreq/","/sys/devices/platform/"]),"Unidades según el controlador; no todos los fabricantes exponen frecuencias.");
    graphics.parsed("vulkan","Propiedades, límites, capacidades y extensiones Vulkan","cmd gpu vkjson",&r.read("cmd gpu vkjson",8),vulkan,"Se omiten UUID y otros identificadores únicos.");
    let hardware_files=r.read(HARDWARE_FILES_SCRIPT,8);
    let mut display=TechnicalSection::new("display","Pantallas y digitalizador");
    display.parsed("wm_size_density","Tamaño y densidad principal (físicos y modificados)","wm size; wm density",&r.read("wm size; wm density",5),wm,"La resolución lógica puede no coincidir con la matriz física. No mide ni garantiza tamaño en pulgadas.");
    display.parsed("modes","Pantallas internas, resolución, modo activo, frecuencias, HDR y color","dumpsys display",&r.read("dumpsys display",8),displays,"Modos declarados por Android. No mide brillo ni tecnología del panel; la densidad x/y puede ser aproximada.");
    display.parsed("touch","Rangos táctiles y resolución del digitalizador","getevent -lp",&r.read("getevent -lp",5),input_devices,"Solo rangos de ejes; no se registran nombres de dispositivos externos, posiciones actuales, pulsaciones ni gestos.");
    display.optional_parsed("vendor_display_geometry","Dimensiones de pantallas declaradas por el fabricante","getprop ro.tinylcd_*",&props,tiny_display,"Información del firmware, independiente de DisplayManager. No identifica panel, brillo real ni tecnología física.");
    display.optional_parsed("vendor_display","Propiedades técnicas de pantallas del fabricante","getprop (lcm/panel/display/lcd/amoled/tinylcd)",&props,|v|vendor_hardware(v,&["lcm","panel","display","lcd","amoled","oled","tinylcd","touchpanel"]),"Las opciones PQ/HDR y valores de configuración no prueban la tecnología, brillo ni capacidad HDR física.");
    display.parsed("compositor_displays","Pantallas enumeradas por el compositor","dumpsys SurfaceFlinger --display-id",&r.read("dumpsys SurfaceFlinger --display-id",5),physical_display_count,"No se expone el identificador de cada pantalla; la pantalla auxiliar puede pertenecer a un controlador ajeno a SurfaceFlinger.");
    let modtext=modules.as_ref().map(String::as_str).unwrap_or("");
    let bustext=bus_evidence.as_ref().map(String::as_str).unwrap_or("");
    let panel_drivers=component_driver_evidence(modtext,bustext,panel_driver_name);
    let touch_drivers=component_driver_evidence(modtext,bustext,touch_driver_name);
    display.derived("panel_manufacturer","Fabricante del panel","Controlador vinculado / módulo cargado",panel_manufacturers(&panel_drivers),"Identificador del fabricante en el nombre del controlador; no es el modelo comercial del panel.");
    display.field("panel_driver","Controlador del panel (kernel)","/proc/modules + sysfs",lines_text(panel_drivers.values().map(|(name,l,b)|format!("{name} · {}",driver_level(*l,*b)))),Some("Se distinguen los controladores cargados de los vinculados a un dispositivo.".into()));
    display.derived("panel_controller_ic","Circuito controlador de pantalla (DDIC)","Identificador del controlador + catálogo",panel_catalog_matches(&panel_drivers,&catalog),"La ficha del circuito no sustituye los modos ni la resolución informados por el teléfono.");
    display.derived("panel_technology","Tecnología de pantalla","Controlador identificado + catálogo",panel_technology(&panel_drivers,&catalog),"No se deduce AMOLED de la ausencia de backlight; la identificación requiere un componente documentado.");
    display.field("touch_driver","Controlador táctil (kernel)","/proc/modules + sysfs",lines_text(touch_drivers.values().map(|(name,l,b)|format!("{name} · {}",driver_level(*l,*b)))),Some("Un controlador cargado no prueba por sí solo el modelo físico.".into()));
    display.derived("touch_controller","Fabricante y modelo o familia táctil","Controladores + catálogo",touch_manufacturers(&touch_drivers,&catalog),"Se conserva la familia si no puede verificarse el modelo exacto.");
    display.parsed("loaded_display_drivers","Controladores de pantalla y táctiles cargados por el kernel","/proc/modules",&modules,|v|kernel_modules(v,display_driver_name),"Un módulo cargado es evidencia del controlador disponible en el kernel; no garantiza el modelo físico exacto del panel. Se clasifican nombres de módulos, no coincidencias en las dependencias.");
    display.parsed("display_bus_drivers","Controladores registrados y vinculados a buses de pantalla/táctiles","/sys/bus/{mipi-dsi,i2c,spi,platform}",&bus_evidence,|v|bus_drivers(v,true),"Se distingue el registro del controlador de un vínculo verificable a un dispositivo. No se exportan direcciones de bus.");
    display.parsed("drm_connectors","Conectores gráficos DRM, estado y modos accesibles","/sys/class/drm",&bus_evidence,drm_connectors,"Los conectores Writeback son salidas de captura/composición, no pantallas adicionales. No se consulta EDID ni números de serie.");
    display.parsed("backlight_devices","Dispositivos de retroiluminación registrados","/sys/class/backlight",&r.read(BACKLIGHT_SCRIPT,4),backlight_count,"Recuento de dispositivos visibles; no determina la tecnología del panel. Si no se puede leer la interfaz, el dato queda sin verificar.");
    display.optional_parsed("panel_boot","Identificadores de pantalla en parámetros de arranque","/proc/cmdline y /proc/bootconfig",&r.read("cat /proc/cmdline; cat /proc/bootconfig 2>/dev/null; true",4),panel_boot_hints,"Solo claves explícitas de pantalla; no se exportan parámetros de arranque completos.");
    display.optional_parsed("panel_firmware","Nombres de componentes de pantalla en el firmware","find /vendor /odm (nombres de archivos filtrados)",&hardware_files,panel_firmware,"Indicios de compatibilidad; no acreditan el panel instalado ni su tecnología.");
    display.optional_parsed("panel_nodes","Controladores de pantalla y nodos de hardware declarados","/proc/devinfo, /sys y árbol de dispositivos",&r.read(PANEL_NODES_SCRIPT,5),panel_nodes,"Solo nombres técnicos disponibles sin privilegios; no se presupone que todo nodo del árbol esté activo.");
    let mut cameras=TechnicalSection::new("cameras","Cámaras y capacidades fotográficas");
    cameras.parsed("camera_runtime_identification","Identificación de sensores mediante el controlador en ejecución","logcat (NormalPipe, sin iniciar cámara ni borrar registros)",&camera_log,camera_runtime,"Evidencia del controlador en ejecución. No se exportan los registros originales. Si no hay datos, las pruebas de cámara capturan registros al activar cada cámara automáticamente. El índice del fabricante puede diferir del ID Camera2.");
    cameras.optional_parsed("camera_firmware_models","Sensores con bibliotecas de calibración/procesamiento en el firmware","find /vendor /odm (nombres de bibliotecas)",&hardware_files,camera_firmware,"Los componentes presentes en firmware son indicios de compatibilidad, no prueban instalación física. Las bibliotecas PDAF genéricas se distinguen.");
    cameras.optional_parsed("camera_kernel_nodes","Sensores y accesibilidad de los nodos del controlador","/proc/driver/camera_info, camsensor*, imgsensor_status_info",&r.read(CAMERA_PROC_SCRIPT,5),camera_proc,"Solo identificadores de modelos y diagnóstico de acceso; no se intenta eludir permisos.");
    cameras.optional_parsed("vendor_camera","Propiedades técnicas de cámaras del fabricante","getprop (camera/sensor/lens)",&props,|v|vendor_hardware(v,&["camera","cam","sensor","lens"]),"Propiedades declaradas; no identifican necesariamente el sensor físico utilizado.");
    cameras.derived("sensor_nominal_resolution","Sensores en ejecución: fabricante y resolución nominal","NormalPipe + catálogo de componentes",camera_log.as_ref().ok().and_then(|v|camera_runtime(v)).and_then(|v|nominal_sensors(&v,&catalog)),"Especificación del fabricante del sensor, no resolución efectiva de las fotos; no se asigna a un ID Camera2 sin correlación.");
    cameras.derived("sensor_evidence_correlation","Correlación de sensores fotográficos","NormalPipe + bibliotecas de calibración/procesamiento + catálogo",camera_log.as_ref().ok().and_then(|v|camera_runtime(v)).and_then(|runtime|sensor_correlation(&runtime,&hardware_files.as_ref().ok().and_then(|v|camera_firmware(v)).unwrap_or_default(),&catalog)),"La mera presencia de bibliotecas genéricas no se contabiliza como sensor instalado.");
    let camera_raw=r.read("dumpsys media.camera",12);
    cameras.parsed("camera2","Cámaras HAL, sensores, objetivos, resoluciones, formatos, FPS y estabilización","dumpsys media.camera",&camera_raw,camera_metadata,"Características estáticas Camera2 publicadas por el HAL, incluidas cámaras físicas expuestas. No mide calidad fotográfica ni garantiza acceso a todos los sensores.");
    let camera_static=camera_raw.as_ref().map_err(|e|e.clone()).and_then(|v|camera_metadata(v).ok_or_else(||"Características estáticas no disponibles.".to_owned()));
    for (id,label,kind,note) in [
        ("photo_output_sizes","Resoluciones fotográficas BLOB/JPEG declaradas","photo","Tamaños de salida HAL; no demuestran lectura nativa ni interpolación."),
        ("video_stream_sizes","Resoluciones y frecuencias de vídeo declaradas","video","Flujos PRIVATE, duraciones mínimas y rangos AE; el rendimiento y la grabación real no están verificados."),
        ("stabilization_modes","Estabilización electrónica y óptica (EIS/OIS)","stabilization","OFF como único modo significa que el HAL no declara soporte activable; ausencia de etiqueta significa no disponible."),
        ("antibanding_modes","Modos de antiparpadeo","antibanding","Modos declarados de exposición, no prueba de funcionamiento.")
    ]{cameras.parsed(id,label,"Camera2: características estáticas",&camera_static,|v|camera_capability_summary(v,kind),note);}
    if let (Some(runtime),Some(metadata))=(camera_log.as_ref().ok().and_then(|v|camera_runtime(v)),camera_raw.as_ref().ok().and_then(|v|camera_metadata(v))){
        if let Some(alignment)=camera_alignment(&runtime,&metadata){
            cameras.derived("camera_model_alignment","Correspondencia probable entre Camera2 y sensores","Cruce de logcat y características Camera2",Some(alignment),"Coincidencia única de dimensiones, no una identidad garantizada por el HAL. Si varios sensores presentan el mismo tamaño no se asigna automáticamente.");
        }
    }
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
    let feature_raw=r.read("pm list features",6);
    connectivity.parsed("features","Todas las funciones declaradas: telefonía, radios, NFC, GNSS, USB, audio, biometría, cámaras y sensores","pm list features",&feature_raw,features,"Funciones de Android, no pruebas físicas de bandas 5G/Wi-Fi, versiones Bluetooth o accesorios.");
    connectivity.parsed("wifi_features","Funciones Wi-Fi y punto de acceso compatibles","cmd wifi get-wifi-supported-features / get-softap-supported-features",&r.read("cmd wifi get-wifi-supported-features; cmd wifi get-softap-supported-features",6),wifi_features,"Solo capacidades identificadas; sin redes guardadas, SSID, BSSID ni dirección MAC.");
    for (id,label,keys) in [
        ("wifi_declared","Funciones Wi-Fi declaradas",&["android.hardware.wifi","android.hardware.wifi.direct","android.hardware.wifi.passpoint"][..]),
        ("bluetooth_declared","Funciones Bluetooth declaradas",&["android.hardware.bluetooth","android.hardware.bluetooth_le"][..]),
        ("nfc_declared","Funciones NFC declaradas",&["android.hardware.nfc","android.hardware.nfc.any","android.hardware.nfc.hce","android.hardware.nfc.uicc"][..])
    ]{connectivity.parsed(id,label,"pm list features",&feature_raw,|v|declared_radio(v,keys),"No identifica versión del estándar ni componente físico.");}
    if connectivity.fields.iter().find(|f|f.id=="wifi_features").is_some_and(|f|f.value.is_none()){
        let raw=r.read("dumpsys wifi | grep -iE 'SupportedFeatureSet|SupportedWifiFeatures|Supported feature set|Supported features'",6);
        if let Some(v)=raw.as_ref().ok().and_then(|v|wifi_dump_features(v)){
            if let Some(f)=connectivity.fields.iter_mut().find(|f|f.id=="wifi_features"){f.value=Some(v);f.status="observed";f.source="dumpsys wifi (máscara de capacidades)".into();f.note=Some("Máscara declarada, sin interpretar como una versión Wi-Fi.".into());}
        }
    }
    connectivity.optional_parsed("radio_vendor","Propiedades técnicas de conectividad del fabricante","getprop (wifi/bluetooth/nfc/radio/audio)",&props,|v|vendor_hardware(v,&["wifi","bluetooth","nfc","radio","audio"]),"No incluye redes, direcciones ni identificadores personales.");
    let mut media=TechnicalSection::new("media","Códecs multimedia y perfiles de captura");
    let codec_raw=r.read(CODEC_SCRIPT,8);
    media.parsed("video_profiles","Perfiles de grabación de vídeo declarados","media_profiles*.xml",&codec_raw,media_video_profiles,"Perfiles del firmware; pueden incluir intervalos, cámara lenta y modos no expuestos en la aplicación.");
    media.parsed("codec_config","Declaraciones de códecs, límites y perfiles de audio/vídeo","media_codecs*.xml / media_profiles*.xml",&codec_raw,codec_files,"Archivos de configuración de firmware; las declaraciones no prueban rendimiento real, aceleración física ni modos que la app de cámara permita seleccionar.");
    let mut kernel_devices=TechnicalSection::new("kernel_devices","Controladores del kernel y buses físicos");
    kernel_devices.parsed("loaded_kernel_modules","Inventario de módulos cargados","/proc/modules",&modules,|v|kernel_modules(v,|_|true),"Incluye los nombres, tamaño, referencias y dependencias declaradas; no se exportan direcciones de memoria. No identifica los controladores compilados directamente en el kernel.");
    kernel_devices.parsed("registered_bus_drivers","Controladores registrados y vinculados a dispositivos","/sys/bus/{mipi-dsi,i2c,spi,platform}",&bus_evidence,|v|bus_drivers(v,false),"Los controladores registrados sin vínculo comprobado son indicios de compatibilidad; los nombres de dispositivos y direcciones no se exportan.");
    kernel_devices.optional_parsed("vendor_hwinfo","Identificación de componentes mediante interfaces del fabricante","jzhkhwinfo / hwinfo / proc hct",&vendor_info,vendor_hwinfo,"Solo atributos de identificación técnica conocidos; los nodos protegidos se identifican como no accesibles, sin intentar eludir permisos.");
    let inventory_elapsed_ms=start.elapsed().as_millis() as u64;
    progress("Auditoría de hardware: midiendo almacenamiento interno (E/S directa; hasta 3 minutos)".into());
    let abi_primary=props.as_ref().ok().and_then(|v|parse_props(v).get("ro.product.cpu.abi").cloned());
    let storage_benchmark=crate::storage_bench::run(path,serial,abi.as_deref().or(abi_primary.as_deref()),cancel);
    for (kind,label) in [("seq_read","Lectura secuencial"),("seq_write","Escritura secuencial"),("rand_read","Lectura aleatoria 4 KiB"),("rand_write","Escritura aleatoria 4 KiB")]{
        storage.field(&format!("benchmark_{kind}"),label,"WT-STORAGE-1.0 · E/S directa en /data/local/tmp",storage_benchmark.summary(kind),Some("Mediana de tres ensayos válidos; latencia media por operación. Consultar resultados individuales en la prueba de almacenamiento.".into()));
    }
    let sections=vec![identity,cpu,graphics,memory,storage,display,cameras,power,sensors_section,connectivity,media,kernel_devices];
    let requested_fields=sections.iter().map(|s|s.fields.len()).sum();
    let observed_fields=sections.iter().flat_map(|s|s.fields.iter()).filter(|f|f.value.is_some()).count();
    TechnicalProfile{schema:PROFILE_SCHEMA,collected_at,elapsed_ms:start.elapsed().as_millis() as u64,observed_fields,requested_fields,cancelled:cancel.load(Ordering::Relaxed),inventory_elapsed_ms,storage_benchmark,storage_benchmark_at:chrono::Utc::now().to_rfc3339(),sections}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn emmc_identification_uses_only_reported_descriptor(){
        let v="WT_MMC\tmanfid\t0x000015\nWT_MMC\tname\tABC123\nWT_MMC\text_csd_rev\t8\nWT_MMC\tfwrev\t5.1\nWT_MMC\tserial\tSECRET";
        assert!(emmc_fields(v,&["manfid"]).unwrap().contains("Samsung"));
        assert!(emmc_fields(v,&["ext_csd_rev"]).unwrap().contains("eMMC 5.1"));
        assert!(emmc_fields(v,&["name"]).unwrap().contains("ABC123"));
        assert!(emmc_fields("WT_MMC\tfwrev\t5.1",&["ext_csd_rev"]).is_none());
    }
    #[test]fn ufs_descriptor_versions_and_context(){
        let raw="WT_UFS\tspecification_version\t0x0310\nWT_UFS\tproduct_name\tKLUDG4UH\nWT_UFS\tserial_number\tPRIVATE";
        assert!(ufs_fields(raw,&["specification_version"]).unwrap().contains("UFS 3.1"));
        assert!(ufs_fields(raw,&["product_name"]).unwrap().contains("KLUDG4UH"));
        assert!(ufs_fields("WT_UFS\tspecification_version\t0x0400",&["specification_version"]).unwrap().contains("UFS 4.0"));
        assert!(ufs_fields("WT_UFS\tspecification_version\t3.1",&["specification_version"]).unwrap().contains("UFS 3.1"));
    }
    #[test]fn runtime_keeps_mode_without_local_model(){
        let raw="I NormalPipe: [queryIQTable] sensorIdx(1) img_crop_w(3264) img_crop_h(2448)";
        let obs=camera_observations(raw,&component_catalog());
        assert_eq!(obs.len(),1);assert_eq!(obs[0].index,1);assert!(obs[0].models.is_empty());assert_eq!(obs[0].modes,vec![(3264,2448)]);
        let raw="I NormalPipe: SensorId:1, SensorName=SENSOR_DRVNAME_GC32E1_MIPI_RAW, DevId=2";
        let obs=camera_observations(raw,&component_catalog());
        assert_eq!(obs[0].models,vec!["GC32E1"]);assert_eq!(obs[0].nominal[0]["mp"].as_u64(),Some(32));
    }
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
    #[test]fn backlight_zero_is_a_valid_observation(){
        assert_eq!(backlight_count("0\n").as_deref(),Some("0 (ninguno detectado)"));
        assert_eq!(backlight_count(" 2\n").as_deref(),Some("2"));
        assert!(backlight_count("").is_none());
        assert!(backlight_count("Permission denied").is_none());
    }
    #[test]fn kernel_driver_names_and_bindings_distinguish_loaded_registered_and_bound(){
        let raw="tiny_lcm 184320 1 - Live 0xDEADBEEF (O)\ncst0xx_ts 450560 2 tiny_lcm, Live 0xDEADBEEF (O)\npanel_alpha_boe_vtdr6115_vdo_120hz_vfp 352256 1 goodix_ber_gt9916r_6789, Live 0xDEADBEEF (O)\nother_module 4096 1 panel_alpha_boe_vtdr6115_vdo_120hz_vfp, Live 0xDEADBEEF";
        let mods=kernel_modules(raw,display_driver_name).unwrap();
        assert!(mods.contains("panel_alpha_boe_vtdr6115_vdo_120hz_vfp")&&mods.contains("cst0xx_ts")&&mods.contains("tiny_lcm"));
        assert!(!mods.contains("other_module")&&!mods.contains("DEADBEEF"));
        let bus="WT_REGISTERED\tmipi-dsi\tpanel-alpha-boe-vtdr6115-vdo-120hz-vfp\nWT_BOUND\tmipi-dsi\tpanel-alpha-boe-vtdr6115-vdo-120hz-vfp\nWT_REGISTERED\ti2c\tgoodix\nWT_REGISTERED\tplatform\tunrelated\nWT_DRM\tcard0-DSI-1\nWT_DRM\tcard0-Writeback-1\nWT_DRM_VALUE\tcard0-DSI-1\tmodes\t1280x2772\nWT_DRM_VALUE\tcard0-DSI-1\tedid\tPRIVATE";
        let drv=bus_drivers(bus,true).unwrap();assert!(drv.contains("vinculado a 1")&&drv.contains("vínculo no comprobado")&&!drv.contains("unrelated"));
        let drm=drm_connectors(bus).unwrap();assert!(drm.contains("1280x2772")&&drm.contains("Writeback-1")&&!drm.contains("PRIVATE"));
        assert_eq!(panel_boot_hints("serialno=PRIVATE androidboot.panel_name=boe_vtdr6115").unwrap(),"androidboot.panel_name: boe_vtdr6115");
        let v=vendor_hwinfo("WT_HWINFO_SOURCE\t/sys/devices/platform/jzhkhwinfo\nWT_HWINFO_DENIED\t/sys/devices/platform/jzhkhwinfo\tcam0_name\nWT_HWINFO_VALUE\t/sys/devices/platform/jzhkhwinfo\tlcm_name\tboe_vtdr6115\nWT_HWINFO_VALUE\t/sys/devices/platform/jzhkhwinfo\tserial\tPRIVATE").unwrap();
        assert!(v.contains("boe_vtdr6115")&&v.contains("acceso de lectura denegado")&&!v.contains("PRIVATE"));
    }
    #[test]fn runtime_camera_models_and_usage_from_mediatek_logs(){
        let raw=r#"12-17 13:40:52.129 1358 1784 I NormalPipe: [CreateInsatnce] SensorId:0, SensorName=SENSOR_DRVNAME_OV64B40_MIPI_RAW,
Type=0, DevId=1
I/NormalPipe(1358): [CreateInsatnce] SensorId:1, SensorName=SENSOR_DRVNAME_GC32E1_MIPI_RAW, Type=0, DevId=2
I/NormalPipe(1358): [CreateInsatnce] SensorId:2, SensorName=SENSOR_DRVNAME_GC02M1_MIPI_RAW, Type=0, DevId=4
I/NormalPipe(1358): [queryIQTable] vInData: sensorIdx(0) scenarioId(0) mipi_rate(543895081)
img_crop_w(4608) img_crop_h(3456) tg_fps(300)
I/NormalPipe(1358): [queryIQTable] vInData: sensorIdx(1) scenarioId(1) img_crop_w(3264) img_crop_h(2448)
I/NormalPipe(1358): [CreateInsatnce] SensorId:1, SensorName=SENSOR_DRVNAME_GC32E1_MIPI_RAW, Type=0, DevId=2
I/SomeApp(123): [CreateInsatnce] SensorId:3, SensorName=SENSOR_DRVNAME_SECRET_MIPI_RAW
"#;
        let v=camera_runtime(raw).unwrap();
        assert!(v.contains("0: OV64B40")&&v.contains("4608 × 3456"));
        assert!(v.contains("1: GC32E1")&&v.contains("3264 × 2448"));
        assert!(v.contains("2: GC02M1")&&v.contains("no se observó modo activo"));
        assert!(!v.contains("SECRET")&&!v.contains("13:40")&&!v.contains("1358"));
        assert_eq!(v.matches("GC32E1").count(),1);
        let meta="Cámara HAL 9 (v1.3)\nandroid.sensor.info.pixelArraySize (f0006): int32[2]\n [4608 3456 ]\nCámara HAL 4 (v1.3)\nandroid.sensor.info.pixelArraySize (f0006): int32[2]\n [3264 2448 ]";
        let joined=camera_alignment(&v,meta).unwrap();
        assert!(joined.contains("Camera2 9: OV64B40")&&joined.contains("Camera2 4: GC32E1")&&!joined.contains("GC02M1"));
    }
    #[test]fn vendor_firmware_does_not_confuse_pdaf_with_camera_tuning(){
        let raw="/vendor/lib64/gc02m1_mipi_raw_IdxMgr.so\n/vendor/lib64/gc32e1_mipi_raw_tuning.so\n/vendor/lib64/libCamera_ov64b40mipiraw_E2EHDR_Preview.so\n/vendor/lib64/libSonyIMX519PdafLibrary.so\n/data/private/ov12345_mipi_raw_tuning.so";
        let v=camera_firmware(raw).unwrap();
        assert!(v.contains("GC02M1")&&v.contains("GC32E1")&&v.contains("OV64B40"));
        assert!(v.contains("Bibliotecas PDAF genéricas (no prueban instalación): IMX519"));
        assert!(!v.contains("OV12345")&&!v.contains("/vendor"));
        let nodes=camera_proc("WT_CAMERA_NODE:/proc/driver/camera_info\nWT_DENIED\nWT_CAMERA_NODE:/proc/driver/camsensor2\nsensor_name: gc32e1_mipi_raw\nserial: SECRET").unwrap();
        assert!(nodes.contains("acceso de lectura denegado")&&nodes.contains("GC32E1")&&!nodes.contains("SECRET"));
    }
    #[test]fn vendor_displays_are_declarations_and_exclude_private_properties(){
        let raw="[ro.tinylcd_support]: [1]\n[ro.tinylcd_width]: [240]\n[ro.tinylcd_height]: [284]\n[ro.tinylcd_main_screen_width]: [1280]\n[ro.tinylcd_main_screen_height]: [2772]\n[ro.vendor.display.serial]: [SECRET]\n[persist.vendor.sys.pq.mdp.vp.hdr10.panel.dtmo.panelnits.max]: [490]\n[ro.build.display.id]: [FIRMWARE]";
        let g=tiny_display(raw).unwrap();assert!(g.contains("240 × 284")&&g.contains("1280 × 2772"));
        let p=vendor_hardware(raw,&["tinylcd","display","panel"]).unwrap();assert!(p.contains("490")&&!p.contains("SECRET")&&!p.contains("FIRMWARE"));
    }
    #[test]fn touchscreen_groups_and_swap_and_storage(){
        let g=input_devices("add device 1: /dev/input/event1\n ABS_MT_POSITION_X : value 999, min 0, max 240\nadd device 2: /dev/input/event2\n ABS_MT_POSITION_X : value 999, min 0, max 1280").unwrap();
        assert!(g.contains("Dispositivo táctil 2")&&!g.contains("event1")&&!g.contains("999"));
        let sw=swap_devices("Filename Type Size Used Priority\n/dev/block/zram0 partition 4345184 100 32767\n/private/file file 100 20 -1").unwrap();
        assert!(sw.contains("4.14 GiB")&&sw.contains("Archivo de intercambio")&&!sw.contains("/private"));
        let data=data_capacity("Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/block/dm-1 100000 20000 80000 20% /mnt/other").unwrap();
        assert!(data.contains("100000")&&!data.contains("/mnt"));
        let fs=mounts_types("/dev/block/dm-4 /data f2fs rw 0 0\n/private /private ext4 rw 0 0").unwrap();assert_eq!(fs,"/data: f2fs");
    }
    #[test]fn vulkan_float_version_and_thermal_sentinel(){
        let v=vulkan(r#"{"devices":[{"properties":{"deviceName":"GPU","apiVersion":4206895.0}}]}"#).unwrap();
        assert!(v.contains("apiVersionDecoded"));
        let t=thermal("Temperature{mValue=-127.0, mType=4, mName=USB_PORT, mStatus=0}\nTemperature{mValue=45.2, mType=0, mName=CPU, mStatus=0}").unwrap();
        assert!(t.contains("45.2")&&!t.contains("-127"));
    }
    #[test]fn storage_and_battery_units_and_vulkan_filter(){
        let body="/sys/block/sda/size\t500000000\n/sys/block/sda/device/serial\tSECRET\n/sys/class/power_supply/battery/charge_full_design\t10000000";
        let b=sys_lines(body,&["/sys/block/","/sys/class/power_supply/"]).unwrap();assert!(b.contains("256.00 GB"));assert!(b.contains("10000 mAh"));assert!(!b.contains("SECRET"));
        let v=vulkan(r#"{"devices":[{"properties":{"deviceName":"GPU","apiVersion":4202496,"pipelineCacheUUID":"SECRET"},"features":{"samplerAnisotropy":true}}]}"#).unwrap();assert!(v.contains("GPU"));assert!(!v.contains("SECRET"));
    }

    #[test]fn normalization_retains_meaningful_distinctions(){
        assert_eq!(normalize_property_comparison("soc_model"," MT6877 "),normalize_property_comparison("soc_model","mt6877"));
        assert_ne!(normalize_property_comparison("soc_model","MT6877"),normalize_property_comparison("soc_model","MT6877T"));
        assert_ne!(normalize_property_comparison("bootloader","ABC"),normalize_property_comparison("bootloader","abc"));
    }
    #[test]fn structured_component_fields(){
        let catalog=component_catalog();
        let modules="panel_alpha_boe_vtdr6115_vdo_120hz_vfp 123 0 - Live 0x0\ncst0xx 100 0 - Live 0x0";
        let bus="WT_BOUND\tmipi-dsi\tpanel-alpha-boe-vtdr6115-vdo-120hz-vfp";
        let drivers=component_driver_evidence(modules,bus,panel_driver_name);
        assert_eq!(drivers.len(),1);
        assert!(panel_manufacturers(&drivers).unwrap().contains("BOE"));
        assert!(panel_technology(&drivers,&catalog).unwrap().contains("AMOLED"));
        let cpu=arm_core_models("processor : 0\nCPU implementer : 0x41\nCPU part : 0xD05\nprocessor : 1\nCPU implementer : 0x41\nCPU part : 0xd05",&catalog).unwrap();
        assert!(cpu.contains("2 × Cortex-A55"));
        assert_eq!(zram_registered("zram0\nzram0\nzram1\n").unwrap(),"zram0\nzram1");
    }
    #[test]fn structured_camera_modes(){
        let meta="Cámara HAL 0\nandroid.scaler.availableStreamConfigurations (d000a): int32[8]\n[33 9248 6944 OUTPUT]\n[34 1920 1080 OUTPUT]\nandroid.scaler.availableMinFrameDurations (d000b): int64[4]\n[34 1920]\n[1080 33333333]\nandroid.control.availableVideoStabilizationModes (1): byte[2]\n[0 1]\nandroid.lens.info.availableOpticalStabilization (2): byte[1]\n[0]\nandroid.control.aeAvailableAntibandingModes (3): byte[4]\n[0 1 2 3]";
        assert!(camera_capability_summary(meta,"photo").unwrap().contains("9248 × 6944"));
        assert!(camera_capability_summary(meta,"video").unwrap().contains("30.00 FPS"));
        assert!(camera_capability_summary(meta,"stabilization").unwrap().contains("OIS: OFF"));
        assert!(camera_capability_summary(meta,"antibanding").unwrap().contains("50 Hz"));
        let profiles=r#"WT_CODEC_FILE:/vendor/etc/media_profiles.xml
<CamcorderProfiles cameraId="0"><EncoderProfile quality="1080p"><Video codec="h264"
width="1920" height="1080" frameRate="30" bitRate="10000000"/></EncoderProfile></CamcorderProfiles>"#;
        assert!(media_video_profiles(profiles).unwrap().contains("1920 × 1080 @ 30 FPS"));
    }
}
