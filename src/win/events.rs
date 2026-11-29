//! Live subscription to connection events 5156 (allowed) and 5157 (blocked) in the Security log.

use std::ffi::c_void;
use std::time::Duration;

use windows::core::{w, Result};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_OPERATION, ERROR_NO_MORE_ITEMS, HANDLE,
};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeToFutureEvents,
    EVT_HANDLE,
};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

pub struct Subscription {
    handle: EVT_HANDLE,
    signal: HANDLE,
}

impl Subscription {
    pub fn new() -> Result<Self> {
        Self::new_on(w!("Security"), w!("*[System[(EventID=5156 or EventID=5157)]]"))
    }

    /// Any channel and XPath query.
    pub fn new_on(channel: windows::core::PCWSTR, query: windows::core::PCWSTR) -> Result<Self> {
        unsafe {
            // Manual-reset event that Windows sets whenever new events are waiting.
            let signal = CreateEventW(None, true, false, None)?;
            let handle = EvtSubscribe(
                None,
                Some(signal),
                channel,
                query,
                None,
                None,
                None,
                EvtSubscribeToFutureEvents.0,
            );
            match handle {
                Ok(handle) => Ok(Self { handle, signal }),
                Err(e) => {
                    let _ = CloseHandle(signal);
                    Err(e)
                }
            }
        }
    }

    /// Waits up to `wait` for new events and returns each one rendered as XML.
    pub fn next_batch(&mut self, wait: Duration) -> Result<Vec<String>> {
        let mut out = Vec::new();
        unsafe {
            WaitForSingleObject(self.signal, wait.as_millis() as u32);
            // Reset before draining: an event that arrives while we drain sets it again.
            let _ = ResetEvent(self.signal);
            let mut raw = [0isize; 64];
            loop {
                let mut returned = 0u32;
                if let Err(e) = EvtNext(self.handle, &mut raw, 0, 0, &mut returned) {
                    // On a live subscription Windows reports "nothing waiting" either way
                    // (seen on the user's machine: 0x800710DD before any event arrived).
                    let code = e.code();
                    if code == ERROR_NO_MORE_ITEMS.to_hresult()
                        || code == ERROR_INVALID_OPERATION.to_hresult()
                    {
                        break;
                    }
                    return Err(e);
                }
                for &h in &raw[..returned as usize] {
                    let event = EVT_HANDLE(h);
                    if let Ok(xml) = render_xml(event) {
                        out.push(xml);
                    }
                    let _ = EvtClose(event);
                }
            }
        }
        Ok(out)
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        unsafe {
            let _ = EvtClose(self.handle);
            let _ = CloseHandle(self.signal);
        }
    }
}

unsafe fn render_xml(event: EVT_HANDLE) -> Result<String> {
    let (mut used, mut count) = (0u32, 0u32);
    if let Err(e) = EvtRender(None, event, EvtRenderEventXml.0, 0, None, &mut used, &mut count) {
        if e.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult() {
            return Err(e);
        }
    }
    let mut buf = vec![0u16; used as usize / 2 + 1];
    EvtRender(
        None,
        event,
        EvtRenderEventXml.0,
        (buf.len() * 2) as u32,
        Some(buf.as_mut_ptr() as *mut c_void),
        &mut used,
        &mut count,
    )?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Ok(String::from_utf16_lossy(&buf[..len]))
}

pub struct Connection {
    pub blocked: bool,
    pub outbound: bool,
    pub pid: u32,
    /// Kernel form, e.g. `\device\harddiskvolume3\windows\system32\svchost.exe`.
    pub application: String,
    pub remote_addr: String,
    pub remote_port: String,
    /// This computer's side (for incoming connections: the port the program listens on).
    pub local_addr: String,
    pub local_port: String,
    pub protocol: u32,
    /// The filter that allowed or blocked it (see `wfp`).
    pub filter_id: u64,
}

/// Field names are those of events 5156/5157. For outgoing connections the
/// "Source" fields are this computer and the "Dest" fields are the remote side.
pub fn parse(xml: &str) -> Option<Connection> {
    let event_id = between(xml, "<EventID>", "</EventID>")?;
    // %%14593 = outbound, %%14592 = inbound.
    let outbound = field(xml, "Direction")? == "%%14593";
    // "Source" is the side that sent the packet: this computer for outgoing connections, the
    // other computer for incoming ones (seen on the user's machine, 2026-11-25).
    let (remote, local) = if outbound { ("Dest", "Source") } else { ("Source", "Dest") };
    Some(Connection {
        blocked: event_id == "5157",
        outbound,
        pid: field(xml, "ProcessID")?.parse().ok()?,
        application: field(xml, "Application").unwrap_or_default(),
        remote_addr: field(xml, &format!("{remote}Address"))?,
        // ICMP (ping) has no ports: such events still count, with port 0.
        remote_port: field(xml, &format!("{remote}Port")).unwrap_or_else(|| "0".into()),
        local_addr: field(xml, &format!("{local}Address")).unwrap_or_default(),
        local_port: field(xml, &format!("{local}Port")).unwrap_or_default(),
        filter_id: field(xml, "FilterRTID").and_then(|f| f.parse().ok()).unwrap_or(0),
        protocol: field(xml, "Protocol")?.parse().ok()?,
    })
}

pub fn field(xml: &str, name: &str) -> Option<String> {
    between(xml, &format!("<Data Name='{name}'>"), "</Data>")
        .or_else(|| between(xml, &format!("<Data Name=\"{name}\">"), "</Data>"))
        .map(unescape)
}

pub fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
    let from = text.find(start)? + start.len();
    let len = text[from..].find(end)?;
    Some(&text[from..from + len])
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Past events of a channel, newest first (at most `max`), as XML.
pub fn past(channel: windows::core::PCWSTR, query: windows::core::PCWSTR, max: usize) -> Vec<String> {
    use windows::Win32::System::EventLog::{EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection};
    let mut out = Vec::new();
    unsafe {
        let Ok(h) = EvtQuery(None, channel, query, EvtQueryChannelPath.0 | EvtQueryReverseDirection.0) else { return out };
        'outer: while out.len() < max {
            let mut events = [0isize; 64];
            let mut got = 0u32;
            if EvtNext(h, &mut events, 0, 0, &mut got).is_err() || got == 0 {
                break;
            }
            for (i, &raw) in events[..got as usize].iter().enumerate() {
                let ev = EVT_HANDLE(raw);
                if out.len() < max {
                    if let Ok(xml) = render_xml(ev) {
                        out.push(xml);
                    }
                }
                let _ = EvtClose(ev);
                if out.len() >= max && i + 1 == got as usize {
                    break 'outer;
                }
            }
        }
        let _ = EvtClose(h);
    }
    out
}

/// `<TimeCreated SystemTime='2026-11-24T10:00:00.1234567Z'/>` as Unix seconds.
pub fn time_created(xml: &str) -> Option<u64> {
    let t = between(xml, "SystemTime='", "'").or_else(|| between(xml, "SystemTime=\"", "\""))?;
    let num = |a: usize, b: usize| t.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    // Days from civil (Howard Hinnant).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((days * 86400 + h * 3600 + mi * 60 + s) as u64)
}
