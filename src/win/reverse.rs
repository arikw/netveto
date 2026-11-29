//! Reverse lookups (address → name) for addresses whose name we did not see in a DNS answer,
//! e.g. connections from Edge, which resolves names by itself. Done on a worker thread; the
//! answer shows up in `get` once it is known.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{channel, Sender};
use std::sync::{Mutex, OnceLock};


struct Reverse {
    /// None inside = looked up, no name.
    cache: Mutex<HashMap<IpAddr, Option<String>>>,
    tx: Mutex<Sender<IpAddr>>,
}

static REVERSE: OnceLock<Reverse> = OnceLock::new();

fn reverse() -> &'static Reverse {
    REVERSE.get_or_init(|| {
        let (tx, rx) = channel::<IpAddr>();
        std::thread::spawn(move || {
            for ip in rx {
                let name = lookup(ip);
                if let Some(r) = REVERSE.get() {
                    if let Ok(mut c) = r.cache.lock() {
                        c.insert(ip, name);
                    }
                }
            }
        });
        Reverse { cache: Mutex::new(HashMap::new()), tx: Mutex::new(tx) }
    })
}

/// The name for `ip` if known; starts a lookup the first time it is asked.
pub fn get(ip: IpAddr) -> Option<String> {
    let r = reverse();
    let mut cache = r.cache.lock().ok()?;
    match cache.get(&ip) {
        Some(found) => found.clone(),
        None => {
            cache.insert(ip, None);
            // Mark as pending by removing again once queued; a second ask before the answer
            // just returns None.
            if let Ok(tx) = r.tx.lock() {
                let _ = tx.send(ip);
            }
            None
        }
    }
}

/// PTR lookup through DNS only. (GetNameInfoW also falls back to NetBIOS, which makes Windows
/// send name queries on UDP 137 to the remote address itself: internet servers included.)
fn lookup(ip: IpAddr) -> Option<String> {
    use windows::Win32::NetworkManagement::Dns::{
        DnsFree, DnsQuery_W, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_RECORDA, DNS_TYPE_PTR,
        DnsFreeRecordList,
    };
    let name = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let hex: String = v6.octets().iter().map(|b| format!("{b:02x}")).collect();
            let mut parts: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            parts.push("ip6.arpa".into());
            parts.join(".")
        }
    };
    unsafe {
        let mut results: *mut DNS_RECORDA = std::ptr::null_mut();
        let status = DnsQuery_W(
            &windows::core::HSTRING::from(name),
            DNS_TYPE_PTR,
            DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST,
            None,
            &mut results,
            None,
        );
        if status.0 != 0 || results.is_null() {
            return None;
        }
        let mut found = None;
        let mut rec = results;
        while !rec.is_null() {
            if (*rec).wType == DNS_TYPE_PTR.0 {
                // DnsQuery_W fills the wide-string variant of the record.
                let p = (*rec).Data.PTR.pNameHost.0 as *const u16;
                if !p.is_null() {
                    let mut len = 0;
                    while *p.add(len) != 0 {
                        len += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len)).trim_end_matches('.').to_lowercase();
                    if !s.is_empty() {
                        found = Some(s);
                        break;
                    }
                }
            }
            rec = (*rec).pNext;
        }
        DnsFree(Some(results as *const _), DnsFreeRecordList);
        found
    }
}
