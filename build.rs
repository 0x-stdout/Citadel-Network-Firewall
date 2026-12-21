// Gives citadel.exe its icon in Explorer and the taskbar.
fn main() {
    println!("cargo:rerun-if-changed=citadel.rc");
    println!("cargo:rerun-if-changed=assets/citadel.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile("citadel.rc", embed_resource::NONE)
            .manifest_optional()
            .unwrap();
    }
}
