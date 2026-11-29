//! Which Windows services run inside a given process (for svchost.exe), and the
//! program path of a process id.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const RELOAD_AFTER: Duration = Duration::from_secs(5);

pub struct ServiceMap {
    by_pid: HashMap<u32, Vec<String>>,
    loaded: Instant,
}

impl ServiceMap {
    pub fn load() -> Self {
        Self { by_pid: enumerate().unwrap_or_default(), loaded: Instant::now() }
    }

    /// Short service names running in `pid`, e.g. "Dnscache" or "wuauserv, BITS".
    pub fn names(&mut self, pid: u32) -> Option<String> {
        if !self.by_pid.contains_key(&pid) && self.loaded.elapsed() > RELOAD_AFTER {
            *self = Self::load();
        }
        self.by_pid.get(&pid).map(|v| v.join(", "))
    }
}

fn enumerate() -> windows::core::Result<HashMap<u32, Vec<String>>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)?;
        let mut needed = 0u32;
        let mut count = 0u32;
        // First call only reports the size needed.
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut needed,
            &mut count,
            None,
            PCWSTR::null(),
        );
        let mut buf = vec![0u8; needed as usize + 4096];
        let result = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            Some(&mut buf),
            &mut needed,
            &mut count,
            None,
            PCWSTR::null(),
        );
        let _ = CloseServiceHandle(scm);
        result?;
        let entries = std::slice::from_raw_parts(
            buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
            count as usize,
        );
        for e in entries {
            let pid = e.ServiceStatusProcess.dwProcessId;
            if pid != 0 {
                map.entry(pid).or_default().push(e.lpServiceName.to_string().unwrap_or_default());
            }
        }
    }
    Ok(map)
}

/// Full path of a running process, if it is still alive and we may ask.
pub fn process_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(h);
        ok.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

static NAMES: std::sync::OnceLock<std::sync::Mutex<HashMap<String, Option<String>>>> = std::sync::OnceLock::new();

fn cached(key: String, compute: impl FnOnce() -> Option<String>) -> Option<String> {
    let cache = NAMES.get_or_init(Default::default);
    if let Some(v) = cache.lock().ok().and_then(|c| c.get(&key).cloned()) {
        return v;
    }
    let v = compute();
    if let Ok(mut c) = cache.lock() {
        c.insert(key, v.clone());
    }
    v
}

/// "wuauserv" → "Windows Update".
pub fn display_name(service: &str) -> Option<String> {
    cached(format!("svc:{}", service.to_lowercase()), || unsafe {
        use windows::Win32::System::Services::GetServiceDisplayNameW;
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE).ok()?;
        let name = windows::core::HSTRING::from(service);
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let r = GetServiceDisplayNameW(scm, &name, Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut len);
        let _ = CloseServiceHandle(scm);
        r.ok()?;
        let s = String::from_utf16_lossy(&buf[..len as usize]);
        (!s.is_empty()).then_some(s)
    })
}

/// Whether a service by this name is installed now.
pub fn exists(service: &str) -> bool {
    unsafe {
        use windows::Win32::System::Services::{OpenServiceW, SERVICE_QUERY_STATUS};
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) else { return true };
        let found = match OpenServiceW(scm, &windows::core::HSTRING::from(service), SERVICE_QUERY_STATUS) {
            Ok(svc) => {
                let _ = CloseServiceHandle(svc);
                true
            }
            Err(_) => false,
        };
        let _ = CloseServiceHandle(scm);
        found
    }
}

/// What a service is for, as Windows describes it (in Windows' own language).
pub fn description(service: &str) -> Option<String> {
    cached(format!("desc:{}", service.to_lowercase()), || unsafe {
        use windows::Win32::System::Services::{OpenServiceW, QueryServiceConfig2W, SERVICE_CONFIG_DESCRIPTION, SERVICE_QUERY_CONFIG};
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE).ok()?;
        let result = (|| {
            let svc = OpenServiceW(scm, &windows::core::HSTRING::from(service), SERVICE_QUERY_CONFIG).ok()?;
            let mut need = 0u32;
            let _ = QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, None, &mut need);
            let mut buf = vec![0u8; need.max(8) as usize];
            let ok = QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, Some(&mut buf), &mut need).is_ok();
            let _ = CloseServiceHandle(svc);
            if !ok {
                return None;
            }
            let p = *(buf.as_ptr() as *const windows::core::PWSTR);
            if p.is_null() {
                return None;
            }
            let s = p.to_string().ok()?.trim().to_string();
            // Some descriptions point into a DLL ("@%SystemRoot%\...,-123"): read that text.
            let s = if s.starts_with('@') { indirect(&s) } else { s };
            (!s.is_empty()).then_some(s)
        })();
        let _ = CloseServiceHandle(scm);
        result
    })
}

fn indirect(text: &str) -> String {
    let src: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
    let mut out = vec![0u16; 1024];
    unsafe {
        if windows::Win32::UI::Shell::SHLoadIndirectString(PCWSTR(src.as_ptr()), &mut out, None).is_ok() {
            let len = out.iter().position(|&c| c == 0).unwrap_or(0);
            return String::from_utf16_lossy(&out[..len]);
        }
    }
    text.to_string()
}

/// From a program's version information: (company, product, description, version).
pub fn version_info(path: &str) -> [Option<String>; 4] {
    let keys = ["CompanyName", "ProductName", "FileDescription", "FileVersion"];
    keys.map(|k| version_string(path, k))
}

fn version_string(path: &str, field: &str) -> Option<String> {
    cached(format!("ver:{field}:{}", path.to_lowercase()), || unsafe {
        use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
        let wide = windows::core::HSTRING::from(path);
        let size = GetFileVersionInfoSizeW(&wide, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(&wide, None, size, data.as_mut_ptr() as *mut _).ok()?;
        let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        if !VerQueryValueW(data.as_ptr() as *const _, windows::core::w!("\\VarFileInfo\\Translation"), &mut ptr, &mut len).as_bool() || len < 4 {
            return None;
        }
        let lang = *(ptr as *const u16);
        let cp = *(ptr as *const u16).add(1);
        let key = windows::core::HSTRING::from(format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{field}"));
        if !VerQueryValueW(data.as_ptr() as *const _, &key, &mut ptr, &mut len).as_bool() || len == 0 {
            return None;
        }
        let text = std::slice::from_raw_parts(ptr as *const u16, len as usize);
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        let s = String::from_utf16_lossy(&text[..end]).trim().to_string();
        (!s.is_empty()).then_some(s)
    })
}

/// The "File description" from a program's version information, e.g. "Microsoft Edge".
pub fn file_description(path: &str) -> Option<String> {
    cached(format!("file:{}", path.to_lowercase()), || unsafe {
        use windows::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        };
        let wide = windows::core::HSTRING::from(path);
        let size = GetFileVersionInfoSizeW(&wide, None);
        if size == 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize];
        GetFileVersionInfoW(&wide, None, size, data.as_mut_ptr() as *mut _).ok()?;
        // Language and code page of the first translation.
        let mut ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let ok = VerQueryValueW(data.as_ptr() as *const _, windows::core::w!("\\VarFileInfo\\Translation"), &mut ptr, &mut len);
        if !ok.as_bool() || len < 4 {
            return None;
        }
        let lang = *(ptr as *const u16);
        let cp = *(ptr as *const u16).add(1);
        let key = windows::core::HSTRING::from(format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\FileDescription"));
        let ok = VerQueryValueW(data.as_ptr() as *const _, &key, &mut ptr, &mut len);
        if !ok.as_bool() || len == 0 {
            return None;
        }
        let text = std::slice::from_raw_parts(ptr as *const u16, len as usize);
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        let s = String::from_utf16_lossy(&text[..end]).trim().to_string();
        (!s.is_empty()).then_some(s)
    })
}
