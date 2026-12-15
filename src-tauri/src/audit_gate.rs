use serde::Serialize;
use std::sync::{Mutex,atomic::{AtomicBool,Ordering}};

#[derive(Clone,Debug,Serialize,PartialEq,Eq)]
pub struct Blocker {
    pub domain:&'static str,
    pub stage:&'static str,
    pub title:String,
    pub detail:String,
}

// A single cancellation flag reaches the existing bounded ADB/engine waits.
// A distinct reason distinguishes a validity stop from a user cancellation.
pub struct Gate<'a>{
    enabled:bool,
    cancel:&'a AtomicBool,
    reason:Mutex<Option<Blocker>>,
}
impl<'a> Gate<'a>{
    pub fn new(enabled:bool,cancel:&'a AtomicBool)->Self{
        Self{enabled,cancel,reason:Mutex::new(None)}
    }
    pub fn block(&self,stage:&'static str,title:impl Into<String>,detail:impl Into<String>){
        if !self.enabled{return;}
        if let Ok(mut reason)=self.reason.lock(){
            if reason.is_none()&&!self.cancel.load(Ordering::Acquire){
                *reason=Some(Blocker{domain:"security",stage,title:title.into(),detail:detail.into()});
                self.cancel.store(true,Ordering::Release);
            }
        }
    }
    pub fn reason(&self)->Option<Blocker>{self.reason.lock().ok().and_then(|r|r.clone())}
    pub fn stopped(&self)->bool{self.cancel.load(Ordering::Acquire)}
    pub fn user_cancelled(&self)->bool{self.stopped()&&self.reason().is_none()}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn first_blocker_wins(){
        let cancel=AtomicBool::new(false);
        let gate=Gate::new(true,&cancel);
        gate.block("apk","first","detail");
        gate.block("apk","second","other");
        assert!(gate.stopped());assert!(!gate.user_cancelled());
        assert_eq!(gate.reason().unwrap().title,"first");
    }
    #[test]fn explicit_partial_mode_does_not_stop(){
        let cancel=AtomicBool::new(false);
        let gate=Gate::new(false,&cancel);
        gate.block("preflight","missing","detail");
        assert!(!gate.stopped());assert!(gate.reason().is_none());
    }
    #[test]fn user_cancel_is_not_a_validity_failure(){
        let cancel=AtomicBool::new(true);
        let gate=Gate::new(true,&cancel);
        gate.block("apk","not completed","detail");
        assert!(gate.user_cancelled());
    }
}
