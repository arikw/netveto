//! Keys the user gives us (VirusTotal, Claude), in a file only SYSTEM and Administrators can
//! read: %ProgramData%\NetVeto\keys.json. The screens only learn whether a key is
//! set, never the key itself.

use std::collections::BTreeMap;

use windows::core::{w, HSTRING};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

fn path() -> std::path::PathBuf {
    super::fw::data_dir().join("keys.json")
}

fn load() -> BTreeMap<String, String> {
    std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Only SYSTEM and Administrators, not inherited from the folder (which Users may read).
pub(crate) fn protect(file: &std::path::Path) {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w!("D:P(A;;FA;;;SY)(A;;FA;;;BA)"), SDDL_REVISION_1, &mut sd, None).is_ok() {
            let _ = SetFileSecurityW(&HSTRING::from(file.as_os_str()), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
}

pub fn get(name: &str) -> Option<String> {
    load().get(name).cloned().filter(|k| !k.is_empty())
}

pub fn has(name: &str) -> bool {
    get(name).is_some()
}

/// Stores a key (empty: removes it).
pub fn set(name: &str, value: &str) -> Result<(), String> {
    let mut keys = load();
    let value = value.trim();
    if value.is_empty() {
        keys.remove(name);
    } else {
        keys.insert(name.to_string(), value.to_string());
    }
    let file = path();
    // Write an empty, protected file first, so the key never sits in a readable one.
    std::fs::write(&file, "{}").map_err(|e| e.to_string())?;
    protect(&file);
    std::fs::write(&file, serde_json::to_string(&keys).unwrap_or_default()).map_err(|e| e.to_string())
}

// ---- preferences (not secret): %ProgramData%\NetVeto\prefs.json

fn prefs_path() -> std::path::PathBuf {
    super::fw::data_dir().join("prefs.json")
}

pub fn prefs() -> serde_json::Value {
    let v: serde_json::Value = std::fs::read_to_string(prefs_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if v.is_object() { v } else { serde_json::json!({}) }
}

/// Only known preferences with allowed values.
pub fn set_pref(name: &str, value: &serde_json::Value) -> Result<(), String> {
    let ok = match name {
        "defaultDuration" => value.as_str().is_some_and(|d| ["once", "5m", "15m", "30m", "1h", "12h", "restart", "always"].contains(&d)),
        "quietFullscreen" => value.is_boolean(),
        "lang" => value.as_str().is_some_and(|l| ["en", "he"].contains(&l)),
        _ => false,
    };
    if !ok {
        return Err("unknown setting or value".into());
    }
    let mut p = prefs();
    p[name] = value.clone();
    std::fs::write(prefs_path(), serde_json::to_string_pretty(&p).unwrap_or_default()).map_err(|e| e.to_string())
}
