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
    // The version, from Cargo.toml, in each program's file properties (Explorer → Details).
    let ver = env::var("CARGO_PKG_VERSION").unwrap();
    let nums: Vec<u32> = ver.split(['.', '-']).take(3).map(|p| p.parse().unwrap_or(0)).collect();
    let (a, b, c) = (nums[0], nums.get(1).copied().unwrap_or(0), nums.get(2).copied().unwrap_or(0));
    for kind in ["admin", "user"] {
        let base = std::fs::read_to_string(format!("res/{kind}.rc")).unwrap();
        let rc = format!(
            "{base}\n1 VERSIONINFO\nFILEVERSION {a},{b},{c},0\nPRODUCTVERSION {a},{b},{c},0\nBEGIN\n BLOCK \"StringFileInfo\"\n BEGIN\n  BLOCK \"040904b0\"\n  BEGIN\n   VALUE \"CompanyName\", \"Arik W.\"\n   VALUE \"FileDescription\", \"NetVeto\"\n   VALUE \"FileVersion\", \"{ver}\"\n   VALUE \"LegalCopyright\", \"Copyright (C) 2026 Arik W. GPL-3.0-or-later\"\n   VALUE \"ProductName\", \"NetVeto\"\n   VALUE \"ProductVersion\", \"{ver}\"\n  END\n END\n BLOCK \"VarFileInfo\"\n BEGIN\n  VALUE \"Translation\", 0x409, 1200\n END\nEND\n"
        );
        let rc_path = format!("{out}/{kind}.rc");
        std::fs::write(&rc_path, rc).unwrap();
        let obj = format!("{out}/{kind}.o");
        let ok = Command::new("x86_64-w64-mingw32-windres")
            .args([&rc_path, "-O", "coff", "-o", &obj])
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
