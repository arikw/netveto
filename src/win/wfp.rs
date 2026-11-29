//! Who let a connection through: the Windows Filtering Platform filter named in the event.
//!
//! Event 5156 carries the id of the filter that allowed the connection (FilterRTID). A rule
//! of Windows Firewall shows up as a filter of the Windows Firewall provider, named like the
//! rule; other programs (WireGuard, VPNs, security products) add filters of their own, under
//! Windows Firewall, that it cannot override.

use std::collections::HashMap;
use std::sync::Mutex;

use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineOpen0, FwpmFilterGetById0, FwpmFreeMemory0, FwpmProviderGetByKey0, FWPM_FILTER0, FWPM_PROVIDER0,
    FWPM_PROVIDER_MPSSVC_WF, FWPM_PROVIDER_MPSSVC_WSH,
};

#[derive(Clone, Debug)]
pub struct Filter {
    pub name: String,
    /// The provider's name ("" if none).
    pub provider: String,
    /// One of Windows Firewall's own (a rule, or its built-in service hardening).
    pub windows_firewall: bool,
}

const RPC_C_AUTHN_WINNT: u32 = 10;

struct Wfp {
    engine: Option<isize>,
    cache: HashMap<u64, Option<Filter>>,
}

static WFP: Mutex<Option<Wfp>> = Mutex::new(None);

fn text(p: windows::core::PWSTR) -> String {
    if p.is_null() { String::new() } else { unsafe { p.to_string().unwrap_or_default() } }
}

/// The filter with this id, or None when it cannot be read (it may be gone already).
pub fn filter(id: u64) -> Option<Filter> {
    if id == 0 {
        return None;
    }
    let mut guard = WFP.lock().ok()?;
    let w = guard.get_or_insert_with(|| Wfp { engine: None, cache: HashMap::new() });
    if let Some(hit) = w.cache.get(&id) {
        return hit.clone();
    }
    if w.engine.is_none() {
        let mut h = HANDLE::default();
        let r = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut h) };
        if r != 0 {
            return None;
        }
        w.engine = Some(h.0 as isize);
    }
    let engine = HANDLE(w.engine.unwrap_or(0) as *mut _);
    let found = unsafe {
        let mut f: *mut FWPM_FILTER0 = std::ptr::null_mut();
        if FwpmFilterGetById0(engine, id, &mut f) != 0 || f.is_null() {
            None
        } else {
            let name = text((*f).displayData.name);
            let key = (*f).providerKey;
            let (provider, windows_firewall) = if key.is_null() {
                (String::new(), false)
            } else {
                let wf = *key == FWPM_PROVIDER_MPSSVC_WF || *key == FWPM_PROVIDER_MPSSVC_WSH;
                let mut p: *mut FWPM_PROVIDER0 = std::ptr::null_mut();
                let pname = if FwpmProviderGetByKey0(engine, key, &mut p) == 0 && !p.is_null() {
                    let n = text((*p).displayData.name);
                    FwpmFreeMemory0(&mut p as *mut _ as *mut *mut core::ffi::c_void);
                    n
                } else {
                    String::new()
                };
                (pname, wf)
            };
            FwpmFreeMemory0(&mut f as *mut _ as *mut *mut core::ffi::c_void);
            Some(Filter { name, provider, windows_firewall })
        }
    };
    if w.cache.len() > 5000 {
        w.cache.clear();
    }
    w.cache.insert(id, found.clone());
    found
}
