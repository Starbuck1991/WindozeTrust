use std::collections::BTreeMap;

#[derive(Default)]
pub struct Session {
    device:Option<(String,String)>,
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
    pub fn apk(&self,path:&str)->Option<&(u64,String)>{self.apk_hashes.get(path)}
    pub fn save_apk(&mut self,path:String,size:u64,sha:String){self.apk_hashes.insert(path,(size,sha));}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn session_survives_retry_not_device_change(){
        let mut s=Session::default();s.select("adb","A");
        s.last_report=Some(serde_json::json!({"test":true}));
        s.save_apk("/base.apk".into(),123,"digest".into());
        s.select("adb","");
        s.select("adb","A");
        assert!(s.matches_device("adb","A"));assert!(!s.matches_device("adb","B"));
        assert!(s.last_report.is_some());assert_eq!(s.apk("/base.apk").unwrap().0,123);
        s.select("adb","B");assert!(s.last_report.is_none());assert!(s.apk("/base.apk").is_none());
    }
}
