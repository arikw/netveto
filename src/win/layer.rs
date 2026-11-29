//! "Only our rules": our own filters in the Windows Filtering Platform (the layer under Windows
//! Firewall), so that allow rules of other programs in Windows Firewall stop working, without
//! touching them.
//!
//! How Windows decides: every new connection (going out: ALE_AUTH_CONNECT; coming in:
//! ALE_AUTH_RECV_ACCEPT) is checked by every sublayer; if any sublayer blocks, it is blocked.
//! Windows Firewall is one sublayer. Ours has
//! - a block for everything (weight 0), which beats every allow rule of Windows Firewall, and
//! - allows (weight 10) for what our rules allow and for what Windows needs to work.
//! Our own rules stay in Windows Firewall too, so both sublayers allow what we allow.
//!
//! The session is dynamic: when the engine process ends, Windows removes all of this by
//! itself, and Windows Firewall alone decides again. Nothing to remember or restore.
//!
//! Store apps (packaged apps) are covered too: here they are known by their program file like
//! any program, so our block stops them and our allows let them through. (Windows Firewall
//! lets them out by their declared abilities; our block is what overrides that.)
//!
//! Weights inside our sublayer (the highest matching one decides): our block rules 12,
//! allows 10, the block for everything 0.

use std::sync::Mutex;

use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{GetSecurityDescriptorLength, LookupAccountNameW, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE};

use super::fw::FwRule;

const SUBLAYER: GUID = GUID::from_u128(0x6b0f3a52_2c51_4f6e_9d1a_1f5c3e7b9a10);
const RPC_C_AUTHN_WINNT: u32 = 10;

struct State {
    engine: isize,
    /// Every filter we added (the first four are the blocks).
    ids: Vec<u64>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

/// One condition, owning whatever its value points to.
enum Cond {
    AppId(Vec<u8>),
    /// A security descriptor that matches one service's SID (svchost services).
    Service(Vec<u8>),
    Proto(u8),
    RemotePort(u16, u16),
    LocalPort(u16, u16),
    V4(u32, u32),
    V4Range(u32, u32),
    V6([u8; 16], u8),
    V6Range([u8; 16], [u8; 16]),
    Loopback,
}

struct Filter {
    name: String,
    layer: GUID,
    permit: bool,
    conds: Vec<Cond>,
    /// 0..15; inside our sublayer the highest matching filter decides.
    weight: u8,
}

/// Keeps the memory that conditions point to alive until the filter is added.
#[derive(Default)]
struct Arena {
    blobs: Vec<Box<FWP_BYTE_BLOB>>,
    bytes: Vec<Vec<u8>>,
    v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    a16: Vec<Box<FWP_BYTE_ARRAY16>>,
    ranges: Vec<Box<FWP_RANGE0>>,
}

impl Arena {
    fn blob(&mut self, data: &[u8]) -> *mut FWP_BYTE_BLOB {
        let mut v = data.to_vec();
        let b = Box::new(FWP_BYTE_BLOB { size: v.len() as u32, data: v.as_mut_ptr() });
        self.bytes.push(v);
        self.blobs.push(b);
        &mut **self.blobs.last_mut().unwrap() as *mut _
    }
    fn a16(&mut self, a: [u8; 16]) -> *mut FWP_BYTE_ARRAY16 {
        self.a16.push(Box::new(FWP_BYTE_ARRAY16 { byteArray16: a }));
        &mut **self.a16.last_mut().unwrap() as *mut _
    }
    fn range(&mut self, low: FWP_VALUE0, high: FWP_VALUE0) -> *mut FWP_RANGE0 {
        self.ranges.push(Box::new(FWP_RANGE0 { valueLow: low, valueHigh: high }));
        &mut **self.ranges.last_mut().unwrap() as *mut _
    }

    fn condition(&mut self, c: &Cond) -> FWPM_FILTER_CONDITION0 {
        let mut v = FWP_CONDITION_VALUE0::default();
        let (field, matching) = match c {
            Cond::AppId(blob) => {
                v.r#type = FWP_BYTE_BLOB_TYPE;
                v.Anonymous.byteBlob = self.blob(blob);
                (FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL)
            }
            Cond::Service(sd) => {
                v.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
                v.Anonymous.sd = self.blob(sd);
                (FWPM_CONDITION_ALE_USER_ID, FWP_MATCH_EQUAL)
            }
            Cond::Proto(p) => {
                v.r#type = FWP_UINT8;
                v.Anonymous.uint8 = *p;
                (FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL)
            }
            Cond::RemotePort(lo, hi) | Cond::LocalPort(lo, hi) => {
                let field = if matches!(c, Cond::RemotePort(..)) { FWPM_CONDITION_IP_REMOTE_PORT } else { FWPM_CONDITION_IP_LOCAL_PORT };
                if lo == hi {
                    v.r#type = FWP_UINT16;
                    v.Anonymous.uint16 = *lo;
                    (field, FWP_MATCH_EQUAL)
                } else {
                    let mut low = FWP_VALUE0 { r#type: FWP_UINT16, ..Default::default() };
                    low.Anonymous.uint16 = *lo;
                    let mut high = FWP_VALUE0 { r#type: FWP_UINT16, ..Default::default() };
                    high.Anonymous.uint16 = *hi;
                    v.r#type = FWP_RANGE_TYPE;
                    v.Anonymous.rangeValue = self.range(low, high);
                    (field, FWP_MATCH_RANGE)
                }
            }
            Cond::V4(addr, mask) => {
                self.v4.push(Box::new(FWP_V4_ADDR_AND_MASK { addr: *addr, mask: *mask }));
                v.r#type = FWP_V4_ADDR_MASK;
                v.Anonymous.v4AddrMask = &mut **self.v4.last_mut().unwrap() as *mut _;
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Cond::V4Range(lo, hi) => {
                let mut low = FWP_VALUE0 { r#type: FWP_UINT32, ..Default::default() };
                low.Anonymous.uint32 = *lo;
                let mut high = FWP_VALUE0 { r#type: FWP_UINT32, ..Default::default() };
                high.Anonymous.uint32 = *hi;
                v.r#type = FWP_RANGE_TYPE;
                v.Anonymous.rangeValue = self.range(low, high);
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_RANGE)
            }
            Cond::V6(addr, prefix) => {
                self.v6.push(Box::new(FWP_V6_ADDR_AND_MASK { addr: *addr, prefixLength: *prefix }));
                v.r#type = FWP_V6_ADDR_MASK;
                v.Anonymous.v6AddrMask = &mut **self.v6.last_mut().unwrap() as *mut _;
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL)
            }
            Cond::V6Range(lo, hi) => {
                let mut low = FWP_VALUE0 { r#type: FWP_BYTE_ARRAY16_TYPE, ..Default::default() };
                low.Anonymous.byteArray16 = self.a16(*lo);
                let mut high = FWP_VALUE0 { r#type: FWP_BYTE_ARRAY16_TYPE, ..Default::default() };
                high.Anonymous.byteArray16 = self.a16(*hi);
                v.r#type = FWP_RANGE_TYPE;
                v.Anonymous.rangeValue = self.range(low, high);
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_RANGE)
            }
            Cond::Loopback => {
                v.r#type = FWP_UINT32;
                v.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                (FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET)
            }
        };
        FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: matching, conditionValue: v }
    }
}

fn add(engine: HANDLE, f: &Filter) -> Result<u64, String> {
    let mut arena = Arena::default();
    let mut conds: Vec<FWPM_FILTER_CONDITION0> = f.conds.iter().map(|c| arena.condition(c)).collect();
    let mut name: Vec<u16> = format!("NetVeto: {}", f.name).encode_utf16().chain(Some(0)).collect();
    let mut filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() },
        layerKey: f.layer,
        subLayerKey: SUBLAYER,
        numFilterConditions: conds.len() as u32,
        filterCondition: if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() },
        ..Default::default()
    };
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = f.weight;
    filter.action.r#type = if f.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK };
    let mut id = 0u64;
    let r = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut id)) };
    drop(arena);
    if r == 0 { Ok(id) } else { Err(format!("{} (0x{r:08x})", f.name)) }
}

// ---- turning our rules into conditions

fn app_id(path: &str) -> Option<Vec<u8>> {
    if path.eq_ignore_ascii_case("System") {
        // The kernel's own traffic carries the name "System".
        return Some("System".encode_utf16().chain(Some(0)).flat_map(|u| u.to_le_bytes()).collect());
    }
    unsafe {
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        if FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut blob) != 0 || blob.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts((*blob).data, (*blob).size as usize).to_vec();
        FwpmFreeMemory0(&mut blob as *mut _ as *mut *mut core::ffi::c_void);
        Some(v)
    }
}

/// A security descriptor that a service's traffic matches ("NT SERVICE\<name>").
fn service_sd(service: &str) -> Option<Vec<u8>> {
    unsafe {
        let account = HSTRING::from(format!("NT SERVICE\\{service}"));
        let mut sid = vec![0u8; 256];
        let mut sid_len = sid.len() as u32;
        let mut domain = vec![0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut kind = SID_NAME_USE::default();
        LookupAccountNameW(
            PCWSTR::null(),
            &account,
            Some(PSID(sid.as_mut_ptr() as *mut _)),
            &mut sid_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut kind,
        )
        .ok()?;
        let mut text = PWSTR::null();
        ConvertSidToStringSidW(PSID(sid.as_mut_ptr() as *mut _), &mut text).ok()?;
        let sid_text = text.to_string().unwrap_or_default();
        let _ = LocalFree(Some(HLOCAL(text.0 as *mut _)));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(format!("O:SYD:(A;;CCRC;;;{sid_text})")),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .ok()?;
        let len = GetSecurityDescriptorLength(sd) as usize;
        let v = std::slice::from_raw_parts(sd.0 as *const u8, len).to_vec();
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        Some(v)
    }
}

fn ports(spec: &str) -> Vec<(u16, u16)> {
    spec.split(',')
        .filter_map(|p| {
            let p = p.trim();
            match p.split_once('-') {
                Some((a, b)) => Some((a.trim().parse().ok()?, b.trim().parse().ok()?)),
                None => p.parse().ok().map(|n| (n, n)),
            }
        })
        .collect()
}

/// Remote addresses split by family. None for a family = no address condition there; an
/// empty list for a family = the rule does not apply to that family at all.
fn addresses(spec: Option<&str>) -> Option<(Vec<Cond>, Vec<Cond>)> {
    let Some(spec) = spec.filter(|s| !s.trim().is_empty() && s.trim() != "*") else { return None };
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            match (a.trim().parse::<std::net::IpAddr>(), b.trim().parse::<std::net::IpAddr>()) {
                (Ok(std::net::IpAddr::V4(a)), Ok(std::net::IpAddr::V4(b))) => v4.push(Cond::V4Range(a.into(), b.into())),
                (Ok(std::net::IpAddr::V6(a)), Ok(std::net::IpAddr::V6(b))) => v6.push(Cond::V6Range(a.octets(), b.octets())),
                _ => {}
            }
            continue;
        }
        let (ip, prefix) = match part.split_once('/') {
            Some((ip, n)) => (ip, n.parse::<u8>().ok()),
            None => (part, None),
        };
        match ip.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(a)) => {
                let n = prefix.unwrap_or(32).min(32) as u32;
                let mask = if n == 0 { 0 } else { u32::MAX << (32 - n) };
                v4.push(Cond::V4(u32::from(a) & mask, mask));
            }
            Ok(std::net::IpAddr::V6(a)) => v6.push(Cond::V6(a.octets(), prefix.unwrap_or(128).min(128))),
            Err(_) => {} // a keyword such as LocalSubnet: not ours to translate
        }
    }
    Some((v4, v6))
}

/// Our rules as filters. Blocks too: Windows Firewall's copy of a block may not reach a
/// Store app, and a block must win over the same program's broader allow.
fn rule_filters(r: &FwRule) -> Vec<Filter> {
    let mut base = Vec::new();
    let Some(app) = app_id(&r.app) else { return vec![] }; // the program file is not there (yet)
    base.push(Cond::AppId(app));
    if let Some(svc) = &r.service {
        match service_sd(svc) {
            Some(sd) => base.push(Cond::Service(sd)),
            None => return vec![],
        }
    }
    if let Some(p) = r.proto {
        base.push(Cond::Proto(p as u8));
    }
    let port_conds: Vec<Cond> = if r.inbound {
        r.local_ports.as_deref().map(ports).unwrap_or_default().into_iter().map(|(a, b)| Cond::LocalPort(a, b)).collect()
    } else {
        r.remote_ports.as_deref().map(ports).unwrap_or_default().into_iter().map(|(a, b)| Cond::RemotePort(a, b)).collect()
    };
    let (l4, l6) = if r.inbound {
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)
    } else {
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6)
    };
    let fams: Vec<(GUID, Vec<Cond>)> = match addresses(r.remote_addresses.as_deref()) {
        None => vec![(l4, vec![]), (l6, vec![])],
        Some((v4, v6)) => {
            let mut f = Vec::new();
            if !v4.is_empty() {
                f.push((l4, v4));
            }
            if !v6.is_empty() {
                f.push((l6, v6));
            }
            f
        }
    };
    fams.into_iter()
        .map(|(layer, addr)| {
            // Conditions on the same field are "any of"; different fields must all match.
            let mut conds = Vec::new();
            for c in &base {
                conds.push(clone_cond(c));
            }
            conds.extend(addr);
            for c in &port_conds {
                conds.push(clone_cond(c));
            }
            Filter { name: r.name.clone(), layer, permit: r.allow, conds, weight: if r.allow { 10 } else { 12 } }
        })
        .collect()
}

fn clone_cond(c: &Cond) -> Cond {
    match c {
        Cond::AppId(v) => Cond::AppId(v.clone()),
        Cond::Service(v) => Cond::Service(v.clone()),
        Cond::Proto(p) => Cond::Proto(*p),
        Cond::RemotePort(a, b) => Cond::RemotePort(*a, *b),
        Cond::LocalPort(a, b) => Cond::LocalPort(*a, *b),
        Cond::V4(a, b) => Cond::V4(*a, *b),
        Cond::V4Range(a, b) => Cond::V4Range(*a, *b),
        Cond::V6(a, b) => Cond::V6(*a, *b),
        Cond::V6Range(a, b) => Cond::V6Range(*a, *b),
        Cond::Loopback => Cond::Loopback,
    }
}

/// What Windows needs to work on a network (Windows Firewall's own "Core Networking" rules
/// still decide the details; this only keeps our block out of their way).
fn essentials() -> Vec<Filter> {
    let svchost = super::secure::windows_dir() + "\\System32\\svchost.exe";
    let svc_app = app_id(&svchost);
    let out = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];
    let inn = [FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];
    let f = |name: &str, layer: GUID, conds: Vec<Cond>| Filter { name: name.into(), layer, permit: true, conds, weight: 10 };
    let mut v = Vec::new();
    for (i, layer) in out.iter().chain(inn.iter()).enumerate() {
        let v6 = i % 2 == 1;
        // Connections inside this computer.
        v.push(f("this computer to itself", *layer, vec![Cond::Loopback]));
        // Network control messages (too big, unreachable, neighbors and router for IPv6).
        v.push(f(if v6 { "ICMPv6" } else { "ICMP" }, *layer, vec![Cond::Proto(if v6 { 58 } else { 1 })]));
        if !v6 {
            v.push(f("IGMP (multicast groups)", *layer, vec![Cond::Proto(2)]));
        }
    }
    // An address from the router (DHCP).
    v.push(f("DHCP", out[0], vec![Cond::Proto(17), Cond::RemotePort(67, 67)]));
    v.push(f("DHCPv6", out[1], vec![Cond::Proto(17), Cond::RemotePort(547, 547)]));
    v.push(f("DHCP replies", inn[0], vec![Cond::Proto(17), Cond::LocalPort(68, 68)]));
    v.push(f("DHCPv6 replies", inn[1], vec![Cond::Proto(17), Cond::LocalPort(546, 546)]));
    if let Some(app) = svc_app {
        for layer in out {
            // Name lookups by Windows' DNS client, and the clock.
            v.push(f("DNS", layer, vec![Cond::AppId(app.clone()), Cond::RemotePort(53, 53)]));
            v.push(f("clock (NTP)", layer, vec![Cond::AppId(app.clone()), Cond::Proto(17), Cond::RemotePort(123, 123)]));
        }
    }
    v
}

fn open() -> Result<HANDLE, String> {
    unsafe {
        let mut name: Vec<u16> = "NetVeto".encode_utf16().chain(Some(0)).collect();
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR::null() },
            // Everything we add goes away when this process ends.
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut h = HANDLE::default();
        let r = FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut h);
        if r != 0 {
            return Err(format!("opening the filtering engine failed (0x{r:08x})"));
        }
        let mut sname: Vec<u16> = "NetVeto".encode_utf16().chain(Some(0)).collect();
        let sub = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(sname.as_mut_ptr()), description: PWSTR::null() },
            weight: 0x8000,
            ..Default::default()
        };
        let r = FwpmSubLayerAdd0(h, &sub, None);
        if r != 0 {
            let _ = FwpmEngineClose0(h);
            return Err(format!("adding our sublayer failed (0x{r:08x})"));
        }
        Ok(h)
    }
}

/// Turns the mode on, or brings it up to date with `rules` (all of it in one step).
/// Returns how many of our rules could not be expressed (their program file is missing, etc.).
pub fn apply(rules: &[FwRule]) -> Result<usize, String> {
    let mut guard = STATE.lock().map_err(|_| "lock")?;
    if guard.is_none() {
        *guard = Some(State { engine: open()?.0 as isize, ids: vec![] });
    }
    let st = guard.as_mut().unwrap();
    let engine = HANDLE(st.engine as *mut _);
    let blocks: Vec<Filter> = [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "block going out (IPv4)"),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "block going out (IPv6)"),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "block coming in (IPv4)"),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "block coming in (IPv6)"),
    ]
    .into_iter()
    .map(|(layer, name)| Filter { name: name.into(), layer, permit: false, conds: vec![], weight: 0 })
    .collect();
    let mut skipped = 0;
    let mut permits = essentials();
    for r in rules {
        let f = rule_filters(r);
        if f.is_empty() && r.allow {
            skipped += 1;
        }
        permits.extend(f);
    }
    unsafe {
        if FwpmTransactionBegin0(engine, 0) != 0 {
            return Err("cannot start a change".into());
        }
        for id in &st.ids {
            let _ = FwpmFilterDeleteById0(engine, *id);
        }
        let mut ids = Vec::new();
        // The blocks must go in; a permit that fails is skipped (and counted).
        for f in &blocks {
            match add(engine, f) {
                Ok(id) => ids.push(id),
                Err(e) => {
                    let _ = FwpmTransactionAbort0(engine);
                    return Err(format!("adding our block failed: {e}"));
                }
            }
        }
        for f in &permits {
            match add(engine, f) {
                Ok(id) => ids.push(id),
                Err(e) => {
                    skipped += 1;
                    super::engine::log_line(&format!("layer: skipped {e}"));
                }
            }
        }
        if FwpmTransactionCommit0(engine) != 0 {
            let _ = FwpmTransactionAbort0(engine);
            return Err("the change was not accepted".into());
        }
        st.ids = ids;
    }
    Ok(skipped)
}

/// Turns the mode off: our filters go, Windows Firewall alone decides.
pub fn off() {
    if let Ok(mut guard) = STATE.lock() {
        if let Some(st) = guard.take() {
            unsafe {
                // Closing a dynamic session removes everything it added.
                let _ = FwpmEngineClose0(HANDLE(st.engine as *mut _));
            }
        }
    }
}

pub fn is_on() -> bool {
    STATE.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// False when someone removed our block filters.
pub fn intact() -> bool {
    let Ok(guard) = STATE.lock() else { return true };
    let Some(st) = guard.as_ref() else { return true };
    let engine = HANDLE(st.engine as *mut _);
    st.ids.iter().take(4).all(|id| unsafe {
        let mut f: *mut FWPM_FILTER0 = std::ptr::null_mut();
        let ok = FwpmFilterGetById0(engine, *id, &mut f) == 0 && !f.is_null();
        if !f.is_null() {
            FwpmFreeMemory0(&mut f as *mut _ as *mut *mut core::ffi::c_void);
        }
        ok
    })
}
