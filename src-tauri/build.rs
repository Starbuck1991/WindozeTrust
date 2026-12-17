fn main() {
    println!("cargo:rerun-if-changed=battery-helper.apk");
    let out=std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("battery-helper.apk");
    if std::path::Path::new("battery-helper.apk").is_file(){
        std::fs::copy("battery-helper.apk",&out).expect("copy battery helper");
    }else{
        // Non-release local builds can compile, but the battery module fails safely without the helper.
        std::fs::write(&out,b"").expect("create absent helper marker");
    }
    tauri_build::build()
}
