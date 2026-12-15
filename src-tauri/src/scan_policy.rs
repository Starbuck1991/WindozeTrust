pub const MAX_BATCH_APKS:usize=24;
pub fn python_seconds(name:&str,size:u64)->u64{
    let mib=size.div_ceil(1024*1024);
    match name{
        "Quark"=>(90+4*mib).clamp(90,900),
        "Exodus"=>(30+2*mib).clamp(45,300),
        _=>(30+mib).clamp(45,180)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn time_budget_grows_with_file(){
        assert!(python_seconds("Quark",176_579_553)>python_seconds("Quark",82_329));
        assert_eq!(python_seconds("Quark",512*1024*1024),900);
        assert_eq!(python_seconds("Quark",254_615_298),900);
        assert_eq!(python_seconds("Quark",0),90);
        assert_eq!(python_seconds("Exodus",512*1024*1024),300);
        assert_eq!(python_seconds("APKiD",512*1024*1024),180);
    }
}
