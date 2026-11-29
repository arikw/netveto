// Embeds a manifest per program: the monitor and the engine ask Windows for administrator
// rights on start (audit policy, Security log, firewall); the tray runs as the plain user.
use std::{env, process::Command};

const PROGRAMS: &[(&str, &str)] = &[
    ("netveto-monitor", "admin"),
    ("netveto-engine", "admin"),
    ("netveto-tray", "user"),
];

fn main() {
    println!("cargo:rerun-if-changed=res");
    if !env::var("TARGET").unwrap_or_default().contains("windows") {
        return;
    }
    let out = env::var("OUT_DIR").unwrap();
    for kind in ["admin", "user"] {
        let obj = format!("{out}/{kind}.o");
        let ok = Command::new("x86_64-w64-mingw32-windres")
            .args([&format!("res/{kind}.rc"), "-O", "coff", "-o", &obj])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "windres failed on res/{kind}.rc");
        for (bin, k) in PROGRAMS {
            if *k == kind {
                println!("cargo:rustc-link-arg-bin={bin}={obj}");
            }
        }
    }
}
