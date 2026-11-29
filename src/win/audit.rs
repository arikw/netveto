//! Turns on Windows' "Filtering Platform Connection" audit, which makes Windows write an event
//! for every allowed (5156) and blocked (5157) connection into the Security log, and puts the
//! previous setting back on exit.

use std::sync::atomic::{AtomicU32, Ordering};

use windows::core::{w, Error, Result, GUID};
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID};
use windows::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy, AUDIT_POLICY_INFORMATION,
    POLICY_AUDIT_EVENT_FAILURE, POLICY_AUDIT_EVENT_NONE, POLICY_AUDIT_EVENT_SUCCESS,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Audit subcategory "Filtering Platform Connection".
const SUBCATEGORY: GUID = GUID::from_u128(0x0cce9226_69ae_11d9_bed3_505054503030);
const BOTH: u32 = (POLICY_AUDIT_EVENT_SUCCESS | POLICY_AUDIT_EVENT_FAILURE) as u32;
/// Marker: nothing to restore.
const UNCHANGED: u32 = u32::MAX;

static PREVIOUS: AtomicU32 = AtomicU32::new(UNCHANGED);

/// Where the setting from before our first change is kept, so that a restart (the service
/// keeps auditing on across a Windows restart) still puts back the original one.
fn saved_path() -> std::path::PathBuf {
    super::fw::data_dir().join("saved-audit-policy.txt")
}

pub fn enable() -> Result<()> {
    enable_security_privilege()?;
    let previous = match std::fs::read_to_string(saved_path()).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
        Some(v) => v,
        None => {
            let v = query()?;
            let _ = std::fs::write(saved_path(), v.to_string());
            v
        }
    };
    set(BOTH)?;
    PREVIOUS.store(previous, Ordering::SeqCst);
    Ok(())
}

/// For the uninstaller: put back the saved setting even though this process never enabled.
pub fn restore_from_saved() {
    if let Some(v) = std::fs::read_to_string(saved_path()).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
        let _ = enable_security_privilege();
        PREVIOUS.store(v, Ordering::SeqCst);
        restore();
    }
}

/// Safe to call more than once; only the first call after `enable` does anything.
pub fn restore() {
    let previous = PREVIOUS.swap(UNCHANGED, Ordering::SeqCst);
    if previous == UNCHANGED {
        return;
    }
    // Clear first, then set what was there, so no flag of ours survives.
    let _ = set(POLICY_AUDIT_EVENT_NONE as u32);
    if previous & BOTH != 0 {
        let _ = set(previous & BOTH);
    }
    let _ = std::fs::remove_file(saved_path());
}

fn query() -> Result<u32> {
    unsafe {
        let mut info: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if !AuditQuerySystemPolicy(&[SUBCATEGORY], &mut info) {
            return Err(Error::from_win32());
        }
        let value = (*info).AuditingInformation;
        AuditFree(info as _);
        Ok(value)
    }
}

fn set(value: u32) -> Result<()> {
    let info = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: SUBCATEGORY,
        AuditingInformation: value,
        AuditCategoryGuid: GUID::zeroed(),
    };
    unsafe {
        if !AuditSetSystemPolicy(&[info]) {
            return Err(Error::from_win32());
        }
    }
    Ok(())
}

/// Changing the audit policy needs SeSecurityPrivilege; administrators have it, but disabled.
fn enable_security_privilege() -> Result<()> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)?;
        let result = (|| {
            let mut luid = LUID::default();
            LookupPrivilegeValueW(None, w!("SeSecurityPrivilege"), &mut luid)?;
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None)?;
            // Succeeds even when the privilege was not granted; that case shows up here.
            if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                return Err(Error::from(ERROR_NOT_ALL_ASSIGNED.to_hresult()));
            }
            Ok(())
        })();
        let _ = CloseHandle(token);
        result
    }
}
