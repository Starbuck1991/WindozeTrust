use serde::Serialize;

#[derive(Clone,Copy,Serialize)]
#[serde(rename_all="snake_case")]
pub enum PhoneAction {Install,CaptureStart,CaptureStop}

// Scope the notice to the actual operation. Even an early return or error
// clears it automatically. Never infer authorization from a progress string.
pub struct PhonePrompt<'a>{emit:&'a dyn Fn(Option<PhoneAction>)}
impl<'a> PhonePrompt<'a>{
    pub fn new(emit:&'a dyn Fn(Option<PhoneAction>),action:PhoneAction)->Self{
        emit(Some(action));Self{emit}
    }
}
impl Drop for PhonePrompt<'_>{fn drop(&mut self){(self.emit)(None);}}

#[cfg(test)]
mod tests{
    use super::*;
    use std::cell::RefCell;
    #[test]fn clears_on_early_return(){
        let events=RefCell::new(Vec::new());
        let emit=|v:Option<PhoneAction>|events.borrow_mut().push(serde_json::to_value(v).unwrap());
        fn fails(emit:&dyn Fn(Option<PhoneAction>))->Result<(),()>{
            let _prompt=PhonePrompt::new(emit,PhoneAction::CaptureStart);
            Err(())
        }
        assert!(fails(&emit).is_err());
        assert_eq!(*events.borrow(),vec![serde_json::json!("capture_start"),serde_json::Value::Null]);
    }
}
