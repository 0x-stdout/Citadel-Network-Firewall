// Gives citadel.exe its icon in Explorer and the taskbar, and the details on the Details tab of its
// Properties window (description, version, product name, copyright). The version comes from
// Cargo.toml, so it only has to be changed there. citadel.rc is the template.
use std::path::PathBuf;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=citadel.rc");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=assets/citadel.ico");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let num = |key: &str| {
        env::var(key)
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
    };
    let (major, minor, patch) = (
        num("CARGO_PKG_VERSION_MAJOR"),
        num("CARGO_PKG_VERSION_MINOR"),
        num("CARGO_PKG_VERSION_PATCH"),
    );
    let icon = dir
        .join("assets")
        .join("citadel.ico")
        .to_string_lossy()
        .replace('\\', "/");
    let template = fs::read_to_string(dir.join("citadel.rc")).expect("citadel.rc");
    let text = template
        .replace("@ICON@", &icon)
        .replace("@VERSION_COMMA@", &format!("{major},{minor},{patch},0"))
        .replace("@FILE_VERSION@", &format!("{major}.{minor}.{patch}.0"))
        .replace(
            "@VERSION@",
            &env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION"),
        )
        // Plain ASCII on purpose: the resource compiler reads the script in the PC's own code page.
        .replace("@COPYRIGHT@", "Copyright (C) 2026 Mukhtar");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("citadel.rc");
    fs::write(&out, text).expect("write citadel.rc");
    embed_resource::compile(&out, embed_resource::NONE)
        .manifest_optional()
        .unwrap();
}
