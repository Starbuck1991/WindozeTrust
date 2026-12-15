// Conservative, bounded time budgets. ClamAV's internal time limit is per
// container (milliseconds), not the external batch deadline.
pub const CLAM_MS:u64=120_000;
pub const CLAM_RETRY_MS:u64=300_000;
pub const MAX_BATCH_APKS:usize=24;
pub fn python_seconds(name:&str,size:u64)->u64{
    let mib=size.div_ceil(1024*1024);
    match name{
        "Quark"=>(45+3*mib).clamp(60,420),
        "Exodus"=>(30+2*mib).clamp(45,300),
        _=>(30+mib).clamp(45,180)
    }
}
pub fn mandatory_result(name:&str,status:&str)->bool{
    match name{"ClamAV"=>matches!(status,"clear"|"finding"),"Quark"=>status=="info",_=>true}
}
pub fn clam_limit(message:&str)->bool{
    message.contains("Heuristics.Limits")||message.contains("Heuristics.Encrypted")
}
pub fn retryable_clam_limit(message:&str)->bool{
    message.contains("Heuristics.Limits.Exceeded.MaxScanTime")||message.contains("Heuristics.Limits.Exceeded.MaxFiles")
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn time_budget_grows_with_file(){
        assert!(python_seconds("Quark",176_579_553)>python_seconds("Quark",82_329));
        assert_eq!(python_seconds("Quark",512*1024*1024),420);
    }
    #[test]fn behavior_is_not_signature_detection(){
        assert!(mandatory_result("Quark","info"));
        assert!(!mandatory_result("Quark","finding"));
        assert!(!mandatory_result("Quark","unknown"));
        assert!(!mandatory_result("ClamAV","unknown"));
        assert!(mandatory_result("ClamAV","finding"));
    }
    #[test]fn limits_are_not_malware_signatures(){
        assert!(clam_limit("Heuristics.Limits.Exceeded.MaxScanTime FOUND"));
        assert!(retryable_clam_limit("Heuristics.Limits.Exceeded.MaxFiles FOUND"));
        assert!(!retryable_clam_limit("Heuristics.Encrypted.Zip FOUND"));
        assert!(!clam_limit("Android.Test FOUND"));
    }
}
