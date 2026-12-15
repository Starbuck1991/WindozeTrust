use crate::privacy::NetworkResult;
use std::{time::Instant,collections::BTreeMap};

#[derive(Default)]
pub struct Session {
    device:Option<(String,String)>,
    network:Option<(String,Instant,NetworkResult)>,
    pub last_report:Option<serde_json::Value>,
    apk_hashes:BTreeMap<String,(u64,String)>,
}
impl Session {
    pub fn select(&mut self,path:&str,serial:&str){
        // A temporary disconnect or unauthorized state does not identify a different phone.
        if serial.is_empty(){return;}
        let key=Some((path.to_owned(),serial.to_owned()));
        if self.device!=key{
            *self=Self{device:key,..Self::default()};
        }
    }
    pub fn matches_device(&self,path:&str,serial:&str)->bool{
        !serial.is_empty()&&self.device.as_ref().is_some_and(|(p,s)|p==path&&s==serial)
    }
    pub fn network(&self,key:&str)->Option<NetworkResult>{
        let (old,at,value)=self.network.as_ref()?;
        if old!=key{return None;}
        let mut result=value.clone();
        result.detail=format!("Muestra recuperada de esta sesión (hace {} s; no es una captura nueva). {}",at.elapsed().as_secs(),result.detail);
        Some(result)
    }
    pub fn save_network(&mut self,key:String,value:&NetworkResult){
        // A failed/empty/incomplete capture must be retried, not cached as valid.
        if value.connections>0&&matches!(value.status,"info"|"finding"){
            self.network=Some((key,Instant::now(),value.clone()));
        }
    }
    pub fn clear_network(&mut self){self.network=None;}
    pub fn apk(&self,path:&str)->Option<&(u64,String)>{self.apk_hashes.get(path)}
    pub fn save_apk(&mut self,path:String,size:u64,sha:String){self.apk_hashes.insert(path,(size,sha));}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn session_survives_retry_not_device_change(){
        let mut s=Session::default();s.select("adb","A");
        let mut n=crate::privacy::empty_network("fixture");n.status="info";n.connections=1;
        s.save_network("key".into(),&n);
        s.last_report=Some(serde_json::json!({"test":true}));
        s.save_apk("/base.apk".into(),123,"digest".into());
        s.select("adb","");
        s.select("adb","A");
        assert!(s.matches_device("adb","A"));assert!(!s.matches_device("adb","B"));
        assert!(s.network("key").is_some());assert!(s.network("different").is_none());
        assert!(s.last_report.is_some());assert_eq!(s.apk("/base.apk").unwrap().0,123);
        s.select("adb","B");assert!(s.network("key").is_none());assert!(s.last_report.is_none());assert!(s.apk("/base.apk").is_none());
    }
    #[test]fn incomplete_network_is_not_reused(){
        let mut s=Session::default();
        let mut n=crate::privacy::empty_network("fixture");n.connections=3;
        s.save_network("key".into(),&n);assert!(s.network("key").is_none());
    }
}
