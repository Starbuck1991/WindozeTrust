fn main() {
    println!("cargo:rerun-if-changed=battery-helper.apk");
    let out=std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("battery-helper.apk");
    if std::path::Path::new("battery-helper.apk").is_file(){
        std::fs::copy("battery-helper.apk",&out).expect("copy battery helper");
    }else{
        // Non-release local builds can compile, but the battery module fails safely without the helper.
        std::fs::write(&out,b"").expect("create absent helper marker");
    }
    println!("cargo:rerun-if-changed=metadata-helper.apk");
    let target=std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("metadata-helper.apk");
    if std::path::Path::new("metadata-helper.apk").is_file(){std::fs::copy("metadata-helper.apk",target).expect("copy metadata helper");}else{std::fs::write(target,b"").expect("create absent metadata helper marker");}
    // Embed ABI-specific native Android executables. Local builds without
    // the NDK remain buildable but report storage performance unavailable.
    for abi in ["arm64-v8a","armeabi-v7a","x86_64","x86"]{
        let name=format!("storage-{abi}");
        let source=std::path::PathBuf::from("storage-binaries").join(&name);
        println!("cargo:rerun-if-changed={}",source.display());
        let target=std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR")).join(name);
        if source.is_file(){std::fs::copy(source,target).expect("copy storage benchmark");}
        else{std::fs::write(target,b"").expect("create absent storage benchmark marker");}
    }
    tauri_build::build()
}
