//! Listens to Windows' own DNS client trace (provider Microsoft-Windows-DNS-Client) to learn
//! which process asked for which host name and which addresses it got back.
//! Read-only: it never changes or delays an answer.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows::core::{w, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR, WNODE_FLAG_TRACED_GUID,
};

const SESSION: PCWSTR = w!("NetVeto-DNS");
const SESSION_STR: &str = "NetVeto-DNS";
/// Microsoft-Windows-DNS-Client.
const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// "DNS query is completed": QueryName, QueryType, QueryOptions, QueryStatus, QueryResults.
const EVENT_QUERY_COMPLETED: u16 = 3008;
const TRACE_LEVEL_VERBOSE: u8 = 5;
const KEEP: Duration = Duration::from_secs(15 * 60);

/// One answer seen in the trace.
pub struct Answer {
    pub pid: u32,
    /// The asking program's file (lower case), when it could be read.
    pub path: Option<String>,
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

#[derive(Default)]
struct Names {
    by_process: HashMap<(u32, IpAddr), (String, Instant)>,
    /// Every name seen for an address, newest last, with the asking program's file.
    any_process: HashMap<IpAddr, Vec<(String, Instant, Option<String>)>>,
    /// Answers not yet taken by `drain_answers` (for logging).
    fresh: Vec<Answer>,
}

static NAMES: OnceLock<Mutex<Names>> = OnceLock::new();

fn names() -> &'static Mutex<Names> {
    NAMES.get_or_init(Default::default)
}

/// How a connection's host name was found.
pub enum Lookup {
    /// The same process asked for this name and got this address.
    SameProcess(String),
    /// Some other process asked for it (e.g. the program resolved it another way).
    OtherProcess(String),
}

pub fn lookup(pid: u32, ip: &IpAddr) -> Option<Lookup> {
    let n = names().lock().ok()?;
    if let Some((name, _)) = n.by_process.get(&(pid, *ip)) {
        return Some(Lookup::SameProcess(name.clone()));
    }
    n.any_process.get(ip).and_then(|v| v.last()).map(|(name, _, _)| Lookup::OtherProcess(name.clone()))
}

/// All names seen for `ip` by any process, most recent first. For showing only: any program can
/// make Windows log "a name → an address", so these are never matched against rules.
pub fn names_for(ip: &IpAddr) -> Vec<String> {
    let Ok(n) = names().lock() else { return vec![] };
    n.any_process
        .get(ip)
        .map(|v| v.iter().rev().map(|(name, _, _)| name.clone()).collect())
        .unwrap_or_default()
}

/// The names that programs from this file (`path`) asked for and got `ip` back, most recent
/// first: another copy of the same program counts (a browser's helper processes), another
/// program does not.
pub fn names_for_program(ip: &IpAddr, path: &str) -> Vec<String> {
    let Ok(n) = names().lock() else { return vec![] };
    let path = path.to_lowercase();
    n.any_process
        .get(ip)
        .map(|v| v.iter().rev().filter(|(_, _, p)| p.as_deref() == Some(path.as_str())).map(|(name, _, _)| name.clone()).collect())
        .unwrap_or_default()
}

/// A process's file, lower case (cached for a minute: a pid is soon reused).
fn image_of(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
    static CACHE: OnceLock<Mutex<HashMap<u32, (Option<String>, Instant)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some((p, t)) = cache.lock().ok().and_then(|c| c.get(&pid).cloned()) {
        if t.elapsed() < Duration::from_secs(60) {
            return p;
        }
    }
    let path = unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok().and_then(|h| {
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
            let _ = CloseHandle(h);
            ok.then(|| String::from_utf16_lossy(&buf[..len as usize]).to_lowercase())
        })
    };
    if let Ok(mut c) = cache.lock() {
        if c.len() > 4096 {
            c.clear();
        }
        c.insert(pid, (path.clone(), Instant::now()));
    }
    path
}

/// The name this process asked for and got `ip` back, if any.
pub fn name_for_process(pid: u32, ip: &IpAddr) -> Option<String> {
    names().lock().ok()?.by_process.get(&(pid, *ip)).map(|(n, _)| n.clone())
}

/// Wakes the engine's loop the moment an answer arrives, so its addresses reach the rules at
/// once instead of at the next tick.
static WAKE: (Mutex<bool>, std::sync::Condvar) = (Mutex::new(false), std::sync::Condvar::new());

/// Waits until a DNS answer arrives, or `timeout` passes.
pub fn wait_for_answer(timeout: std::time::Duration) {
    let (lock, cv) = &WAKE;
    let Ok(guard) = lock.lock() else { std::thread::sleep(timeout); return };
    let (mut flag, _) = cv.wait_timeout_while(guard, timeout, |woken| !*woken).unwrap_or_else(|p| p.into_inner());
    *flag = false;
}

pub fn drain_answers() -> Vec<Answer> {
    names().lock().map(|mut n| std::mem::take(&mut n.fresh)).unwrap_or_default()
}

fn record(pid: u32, name: String, addresses: Vec<IpAddr>) {
    let path = image_of(pid);
    let Ok(mut n) = names().lock() else { return };
    let now = Instant::now();
    for ip in &addresses {
        n.by_process.insert((pid, *ip), (name.clone(), now));
        let list = n.any_process.entry(*ip).or_default();
        list.retain(|(existing, _, p)| !(existing == &name && p == &path));
        list.push((name.clone(), now, path.clone()));
        if list.len() > 16 {
            list.remove(0);
        }
    }
    n.fresh.push(Answer { pid, path, name, addresses });
    {
        let (lock, cv) = &WAKE;
        if let Ok(mut woken) = lock.lock() {
            *woken = true;
            cv.notify_all();
        }
    }
    if n.by_process.len() > 50_000 {
        n.by_process.retain(|_, (_, t)| now.duration_since(*t) < KEEP);
        n.any_process.retain(|_, v| {
            v.retain(|(_, t, _)| now.duration_since(*t) < KEEP);
            !v.is_empty()
        });
    }
}

/// A running trace session. Stops on drop.
pub struct DnsTrace {
    properties: Vec<u8>,
}

impl DnsTrace {
    pub fn start() -> std::result::Result<Self, String> {
        let mut properties = new_properties();
        let mut handle = CONTROLTRACE_HANDLE::default();
        unsafe {
            let mut status = StartTraceW(&mut handle, SESSION, props(&mut properties));
            if status == ERROR_ALREADY_EXISTS {
                // Left over from a run that did not exit cleanly.
                let _ = ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    SESSION,
                    props(&mut properties),
                    EVENT_TRACE_CONTROL_STOP,
                );
                properties = new_properties();
                status = StartTraceW(&mut handle, SESSION, props(&mut properties));
            }
            check(status, "StartTrace")?;
            let enabled = EnableTraceEx2(
                handle,
                &DNS_CLIENT,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_VERBOSE,
                0,
                0,
                0,
                None,
            );
            let trace = Self { properties };
            check(enabled, "EnableTraceEx2")?;

            std::thread::spawn(consume);
            Ok(trace)
        }
    }
}

impl Drop for DnsTrace {
    fn drop(&mut self) {
        unsafe {
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                SESSION,
                props(&mut self.properties),
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }
}

/// Stops the session by name; for the console-close handler, where `Drop` never runs.
/// Harmless if it is not running.
pub fn stop_session() {
    let mut properties = new_properties();
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            SESSION,
            props(&mut properties),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn check(status: WIN32_ERROR, what: &str) -> std::result::Result<(), String> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("{what} failed: {}", windows::core::Error::from(status.to_hresult())))
    }
}

fn new_properties() -> Vec<u8> {
    let header = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total = header + (SESSION_STR.len() + 1) * 2 + 64;
    let mut buf = vec![0u8; total];
    let p = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    unsafe {
        (*p).Wnode.BufferSize = total as u32;
        (*p).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*p).Wnode.ClientContext = 1; // QueryPerformanceCounter timestamps
        (*p).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*p).FlushTimer = 1; // deliver at least every second
        (*p).LoggerNameOffset = header as u32;
    }
    buf
}

fn props(buf: &mut [u8]) -> *mut EVENT_TRACE_PROPERTIES {
    buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
}

/// Runs on its own thread until the session is stopped.
fn consume() {
    let mut name: Vec<u16> = SESSION_STR.encode_utf16().chain(Some(0)).collect();
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = PWSTR(name.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(on_event);
    unsafe {
        let handle: PROCESSTRACE_HANDLE = OpenTraceW(&mut logfile);
        if handle.Value == u64::MAX {
            eprintln!("DNS trace: OpenTrace failed: {}", windows::core::Error::from_win32());
            return;
        }
        let _ = ProcessTrace(&[handle], None, None);
        let _ = CloseTrace(handle);
    }
}

unsafe extern "system" fn on_event(event: *mut EVENT_RECORD) {
    let Some(r) = event.as_ref() else { return };
    if r.EventHeader.ProviderId != DNS_CLIENT
        || r.EventHeader.EventDescriptor.Id != EVENT_QUERY_COMPLETED
    {
        return;
    }
    if property_u32(r, w!("QueryStatus")) != Some(0) {
        return;
    }
    let (Some(name), Some(results)) =
        (property_string(r, w!("QueryName")), property_string(r, w!("QueryResults")))
    else {
        return;
    };
    let addresses = parse_results(&results);
    if !addresses.is_empty() {
        record(r.EventHeader.ProcessId, name.trim_end_matches('.').to_lowercase(), addresses);
    }
}

/// "142.250.75.14;::ffff:1.2.3.4;type:  5 other.name;" → the addresses only.
fn parse_results(results: &str) -> Vec<IpAddr> {
    results
        .split(';')
        .filter_map(|part| {
            let part = part.trim();
            let part = part.strip_prefix("::ffff:").unwrap_or(part);
            part.parse::<IpAddr>().ok()
        })
        .collect()
}

unsafe fn property_bytes(r: &EVENT_RECORD, name: PCWSTR) -> Option<Vec<u8>> {
    let descriptor = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.0 as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    }];
    let mut size = 0u32;
    if TdhGetPropertySize(r, None, &descriptor, &mut size) != ERROR_SUCCESS.0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if TdhGetProperty(r, None, &descriptor, &mut buf) != ERROR_SUCCESS.0 {
        return None;
    }
    Some(buf)
}

unsafe fn property_string(r: &EVENT_RECORD, name: PCWSTR) -> Option<String> {
    let bytes = property_bytes(r, name)?;
    let wide: Vec<u16> =
        bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    Some(String::from_utf16_lossy(&wide[..end]))
}

unsafe fn property_u32(r: &EVENT_RECORD, name: PCWSTR) -> Option<u32> {
    let bytes = property_bytes(r, name)?;
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}
