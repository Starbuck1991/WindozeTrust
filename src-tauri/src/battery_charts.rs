//! Compact battery plot data and deterministic local PNG exports.
//! The complete telemetry remains in the CSV; only chart columns are synced.
use plotters::prelude::*;
use plotters::coord::Shift;
use serde::{Deserialize,Serialize};
use std::path::Path;
use super::Sample;

const COLUMNS:[&str;5]=["elapsed_s","soc_pct","current_ma","power_w","temperature_c"];
const NAMES:[&str;5]=["graficos-bateria.png","nivel-bateria.png","intensidad-descarga.png","potencia.png","temperatura.png"];
const TITLES:[&str;4]=["Nivel de batería","Intensidad de descarga","Potencia","Temperatura"];
const UNITS:[&str;4]=["%","mA","W","°C"];
const COLORS:[RGBColor;4]=[RGBColor(28,139,92),RGBColor(40,109,193),RGBColor(126,72,194),RGBColor(204,109,35)];

#[derive(Clone,Debug,Serialize,Deserialize)]
pub(super) struct ChartData{
    schema:u32,columns:Vec<String>,sample_count:usize,points:Vec<(f64,Option<f64>,Option<f64>,Option<f64>,Option<f64>)>,
}
impl ChartData{
    pub(super) fn from_samples(samples:&[Sample],sample_count:usize)->Self{
        let first=samples.first().map_or(0.0,|s|s.elapsed_s);
        Self{schema:1,columns:COLUMNS.iter().map(|s|s.to_string()).collect(),sample_count,
            points:samples.iter().map(|s|((s.elapsed_s-first).max(0.0),s.soc,s.current_ma,s.power(),s.temperature_c)).collect()}
    }
    fn valid(&self)->bool{
        self.schema==1&&self.columns.iter().map(String::as_str).eq(COLUMNS)&&self.points.len()<=400&&self.sample_count>=self.points.len()
        &&self.points.iter().all(|p|p.0.is_finite()&&(0.0..=172800.0).contains(&p.0)&&[p.1,p.2,p.3,p.4].into_iter().flatten().all(|v|v.is_finite()&&v.abs()<=1e7))
        &&self.points.windows(2).all(|w|w[0].0<=w[1].0)
    }
}
#[derive(Default)]
pub(super) struct ChartFiles{pub files:Vec<String>,pub errors:Vec<String>}
fn plot(area:&DrawingArea<BitMapBackend<'_>,Shift>,data:&ChartData,index:usize)->Result<(),String>{
    area.fill(&WHITE).map_err(|e|e.to_string())?;
    let value=|p:&(f64,Option<f64>,Option<f64>,Option<f64>,Option<f64>)|match index{0=>p.1,1=>p.2,2=>p.3,_=>p.4};
    let mut lo=f64::INFINITY;let mut hi=f64::NEG_INFINITY;let mut count=0usize;
    for p in &data.points{if let Some(v)=value(p){lo=lo.min(v);hi=hi.max(v);count+=1;}}
    if count==0{
        area.titled(TITLES[index],("sans-serif",26)).map_err(|e|e.to_string())?;
        let (w,h)=area.dim_in_pixel();
        area.draw(&Text::new("Sin muestras válidas",(w as i32/4,h as i32/2),("sans-serif",20).into_font().color(&BLACK))).map_err(|e|e.to_string())?;
        return Ok(());
    }
    let padding=((hi-lo)*0.08).max(match index{0=>0.5,1=>1.0,2=>0.01,_=>0.1});
    let max_t=data.points.last().map_or(1.0,|p|(p.0/60.0).max(1.0/60.0));
    let mut chart=ChartBuilder::on(area).margin(18).caption(TITLES[index],("sans-serif",26))
        .x_label_area_size(42).y_label_area_size(76)
        .build_cartesian_2d(0.0f64..max_t,(lo-padding)..(hi+padding)).map_err(|e|e.to_string())?;
    chart.configure_mesh().x_desc("Tiempo (min)").y_desc(UNITS[index])
        .label_style(("sans-serif",15)).axis_desc_style(("sans-serif",16)).light_line_style(RGBColor(230,235,240)).draw().map_err(|e|e.to_string())?;
    let mut segment=Vec::new();
    let mut segments:Vec<Vec<(f64,f64)>>=Vec::new();
    for p in &data.points{
        if let Some(v)=value(p){segment.push((p.0/60.0,v));}
        else if !segment.is_empty(){segments.push(std::mem::take(&mut segment));}
    }
    if !segment.is_empty(){segments.push(segment);}
    for segment in segments{
        if segment.len()==1{chart.draw_series(std::iter::once(Circle::new(segment[0],3,COLORS[index].filled()))).map_err(|e|e.to_string())?;}
        else{chart.draw_series(LineSeries::new(segment,COLORS[index].stroke_width(3))).map_err(|e|e.to_string())?;}
    }
    Ok(())
}
fn render_one(path:&Path,data:&ChartData,index:Option<usize>)->Result<(),String>{
    let size=if index.is_some(){(1200,520)}else{(1800,1040)};
    let area=BitMapBackend::new(path,size).into_drawing_area();
    area.fill(&WHITE).map_err(|e|e.to_string())?;
    if let Some(i)=index{plot(&area,data,i)?;}
    else{
        let title=area.titled("WindozeTrust · Prueba de batería",("sans-serif",30)).map_err(|e|e.to_string())?;
        for (i,panel) in title.split_evenly((2,2)).iter().enumerate(){plot(panel,data,i)?;}
    }
    area.present().map_err(|e|e.to_string())
}
pub(super) fn render(folder:&Path,data:&ChartData)->ChartFiles{
    let mut out=ChartFiles::default();
    if !data.valid(){out.errors.push("Serie de gráficos inválida; no se han generado imágenes.".into());return out;}
    if data.points.is_empty(){return out;}
    for (i,name) in NAMES.iter().enumerate(){
        let path=folder.join(name);
        if path.exists(){out.errors.push(format!("{name}: el archivo ya existe"));continue;}
        let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||render_one(&path,data,i.checked_sub(1))));
        match result{
            Ok(Ok(()))=>out.files.push((*name).to_owned()),
            other=>{let _=std::fs::remove_file(&path);let reason=match other{Ok(Err(e))=>e,_=>"Error del generador de PNG".into()};out.errors.push(format!("{name}: {reason}"));}
        }
    }
    out
}
pub(super) fn regenerate(folder:&Path,value:&serde_json::Value)->Vec<String>{
    match serde_json::from_value::<ChartData>(value.clone()){
        Ok(data)=>render(folder,&data).errors,
        Err(e)=>vec![format!("No se pudieron reconstruir los gráficos: {e}")],
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn png_grid_and_individual_exports(){
        let dir=tempfile::tempdir().unwrap();
        let data=ChartData{schema:1,columns:COLUMNS.iter().map(|s|s.to_string()).collect(),sample_count:3,
            points:vec![(0.0,Some(90.0),Some(350.0),Some(1.5),Some(24.0)),(5.0,None,None,None,None),(10.0,Some(89.0),Some(400.0),Some(1.7),Some(25.0))]};
        let result=render(dir.path(),&data);assert!(result.errors.is_empty(),"{:?}",result.errors);assert_eq!(result.files.len(),5);
        for name in NAMES{let bytes=std::fs::read(dir.path().join(name)).unwrap();assert_eq!(&bytes[..8],b"\x89PNG\r\n\x1a\n");}
        let result=render(dir.path(),&data);assert_eq!(result.errors.len(),5);
    }
}
