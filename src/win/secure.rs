//! Hardening against other programs on the same computer (security review, 2026-11-29).
//!
//! - System folders come from Windows (known folders), never from environment variables, which a
//!   user can set for their own sessions (`HKCU\Environment`) and so for the elevated tray.
//! - NetVeto's data folder (`%ProgramData%\NetVeto`) is SYSTEM and Administrators only. By default
//!   a folder there lets any user create files in it and own them, so a user could have planted a
//!   rules file, the saved firewall state or the key file before the service wrote it. Files not
//!   owned by SYSTEM or Administrators are moved aside, never trusted.
//! - The WebView2 variables (`WEBVIEW2_*`) are removed from the tray before its windows are made:
//!   they could open a debugging port into the elevated windows or load another browser.

use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use windows::core::{GUID, HSTRING, PWSTR};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::UI::Shell::{
    SHGetKnownFolderPath, FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_Windows, KF_FLAG_DEFAULT,
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

fn known(id: &GUID, fallback: &str) -> PathBuf {
    unsafe {
        match SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) {
            Ok(p) => {
                let s = p.to_string().unwrap_or_default();
                windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as *const _));
                if s.is_empty() { PathBuf::from(fallback) } else { PathBuf::from(s) }
            }
            Err(_) => PathBuf::from(fallback),
        }
    }
}

pub fn program_data() -> PathBuf {
    known(&FOLDERID_ProgramData, "C:\\ProgramData")
}
pub fn program_files() -> PathBuf {
    known(&FOLDERID_ProgramFiles, "C:\\Program Files")
}
pub fn local_app_data() -> PathBuf {
    known(&FOLDERID_LocalAppData, "")
}
pub fn windows_dir() -> String {
    known(&FOLDERID_Windows, "C:\\Windows").to_string_lossy().into_owned()
}

/// SYSTEM and Administrators only: full control, inherited by everything inside.
const DATA_SDDL: &str = "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Whether SYSTEM or Administrators own `path` (and so no ordinary user could have written it).
fn trusted_owner(path: &Path) -> bool {
    unsafe {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let r = GetNamedSecurityInfoW(&HSTRING::from(path.as_os_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            Some(&mut owner), None, None, None, &mut sd);
        if r.is_err() {
            return false;
        }
        let ok = IsWellKnownSid(owner, WinLocalSystemSid).as_bool() || IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool();
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        ok
    }
}

fn is_reparse(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Owner SYSTEM and the protected DACL above, on `path` (and, for a folder, inherited inside).
fn lock(path: &Path) -> bool {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(DATA_SDDL), SDDL_REVISION_1, &mut sd, None).is_err() {
            return false;
        }
        let mut present = windows::core::BOOL(0);
        let mut defaulted = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let _ = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let mut system = [0u8; 16];
        let mut len = system.len() as u32;
        let sys_sid = PSID(system.as_mut_ptr() as *mut _);
        let have_sys = windows::Win32::Security::CreateWellKnownSid(WinLocalSystemSid, None, Some(sys_sid), &mut len).is_ok();
        let r = SetNamedSecurityInfoW(
            PWSTR(HSTRING::from(path.as_os_str()).as_ptr() as *mut u16),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION | if have_sys { OWNER_SECURITY_INFORMATION } else { Default::default() },
            if have_sys { Some(sys_sid) } else { None },
            None,
            Some(dacl),
            None,
        );
        // An elevated administrator (not SYSTEM) may not hand ownership to SYSTEM: the DACL alone.
        let r = if r.is_err() && have_sys {
            SetNamedSecurityInfoW(PWSTR(HSTRING::from(path.as_os_str()).as_ptr() as *mut u16), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, None, None, Some(dacl), None)
        } else {
            r
        };
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        r.is_ok()
    }
}

/// Moves `path` aside as "<name>.untrusted-<time>" (kept for a look, never read).
fn set_aside(path: &Path, why: &str) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let to = path.with_file_name(format!("{}.untrusted-{t}", path.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()));
    let _ = std::fs::rename(path, &to);
    super::engine::log_line(&format!("set aside {} ({why}): {}", path.display(), to.display()));
}

/// The data folder, made safe once per process: an untrusted folder (a link, or one a user made)
/// is moved aside and made again; files a user could have written are moved aside; the rest are
/// locked to SYSTEM and Administrators.
pub fn secure_data_dir(dir: &Path) {
    if dir.exists() && (is_reparse(dir) || !trusted_owner(dir)) {
        set_aside(dir, if is_reparse(dir) { "a link" } else { "not made by SYSTEM or Administrators" });
    }
    let _ = std::fs::create_dir_all(dir);
    if !lock(dir) {
        super::engine::log_line(&format!("could not lock {}", dir.display()));
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if name.contains(".untrusted-") {
            continue;
        }
        if is_reparse(&p) || !trusted_owner(&p) {
            set_aside(&p, "not written by SYSTEM or Administrators");
        } else {
            lock(&p);
        }
    }
}

/// Whether a file of the old data folder may be copied over (written by SYSTEM or Administrators,
/// and not a link).
pub fn trusted_file(path: &Path) -> bool {
    !is_reparse(path) && trusted_owner(path)
}

/// Removes every WEBVIEW2_* variable from this process, before any WebView2 is made.
pub fn clear_webview2_env() {
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_") {
            std::env::remove_var(&k);
        }
    }
}

/// This process's user, as a SID string (S-1-5-21-…): for the logon task, instead of the
/// USERDOMAIN and USERNAME variables, which the user can set to anything.
pub fn current_user_sid() -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut need = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut need);
        let mut buf = vec![0u8; need.max(64) as usize];
        let ok = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut _), buf.len() as u32, &mut need).is_ok();
        let _ = CloseHandle(token);
        if !ok {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut s).ok()?;
        let out = s.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut _)));
        out
    }
}
