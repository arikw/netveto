use super::{audit, dns, events, paths, services};

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows::core::BOOL;
use windows::Win32::Foundation::TRUE;
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::Win32::System::SystemInformation::GetLocalTime;

/// The same connection (program + verdict + destination) is printed at most once per this window.
const REPEAT_WINDOW: Duration = Duration::from_secs(60);
/// Connections are held this long before printing, so the DNS answer that led to them
/// (delivered by its own trace, up to about a second late) has arrived.
const NAME_GRACE: Duration = Duration::from_millis(1500);

static STOP: AtomicBool = AtomicBool::new(false);

/// Ctrl+C, closing the window, logoff or shutdown: put the audit policy back and stop the
/// DNS trace session first,
/// because on window close Windows ends the process soon after this returns.
unsafe extern "system" fn on_console_event(_kind: u32) -> BOOL {
    audit::restore();
    dns::stop_session();
    STOP.store(true, Ordering::SeqCst);
    TRUE
}

pub fn run() -> Result<(), String> {
    println!("NetVeto monitor: shows which programs connect where. Nothing is blocked.");
    println!("Shows outgoing connections as Windows records them. Ctrl+C to stop.\n");

    audit::enable().map_err(|e| {
        format!("could not turn on Windows connection auditing ({e}). Run as administrator.")
    })?;
    // From here on, every exit path must restore the audit policy.
    let result = unsafe { SetConsoleCtrlHandler(Some(on_console_event), true) }
        .map_err(|e| format!("could not install the Ctrl+C handler: {e}"))
        .and_then(|_| watch());
    audit::restore();
    result
}

struct Pending {
    seen: Instant,
    date: String,
    time: String,
    conn: events::Connection,
}

fn open_log(name: &str) -> Result<(File, PathBuf), String> {
    let path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .unwrap_or_else(|| name.into());
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("could not open {}: {e}", path.display()))?;
    Ok((file, path))
}

fn watch() -> Result<(), String> {
    let mut subscription = events::Subscription::new()
        .map_err(|e| format!("could not read the Security event log: {e}"))?;
    let _dns_trace = match dns::DnsTrace::start() {
        Ok(t) => Some(t),
        Err(e) => {
            println!("Host names unavailable ({e}); showing addresses only.\n");
            None
        }
    };
    let mut device_paths = paths::DevicePaths::load();
    let mut service_map = services::ServiceMap::load();

    let (mut log, log_path) = open_log("netveto-monitor.log")?;
    let (mut dns_log, dns_log_path) = open_log("netveto-monitor-dns.log")?;
    println!("Also writing to {}", log_path.display());
    println!("        and to {}\n", dns_log_path.display());

    let mut last_shown: HashMap<String, Instant> = HashMap::new();
    let mut last_dns: HashMap<String, Instant> = HashMap::new();
    let mut pending: VecDeque<Pending> = VecDeque::new();
    let mut process_names: HashMap<u32, String> = HashMap::new();

    while !STOP.load(Ordering::SeqCst) {
        let batch = subscription
            .next_batch(Duration::from_millis(300))
            .map_err(|e| format!("reading events failed: {e}"))?;
        let now = Instant::now();

        for xml in batch {
            let Some(c) = events::parse(&xml) else { continue };
            if !c.outbound || is_loopback(&c.remote_addr) {
                continue;
            }
            let (date, time) = local_time();
            pending.push_back(Pending { seen: now, date, time, conn: c });
        }

        // DNS answers: logged once a minute per (process, name), for checking the trace works.
        for a in dns::drain_answers() {
            let exe = process_names
                .entry(a.pid)
                .or_insert_with(|| services::process_path(a.pid).unwrap_or_else(|| "?".into()))
                .clone();
            let key = format!("{}|{}", a.pid, a.name);
            if last_dns.get(&key).is_some_and(|t| now.duration_since(*t) < REPEAT_WINDOW) {
                continue;
            }
            last_dns.insert(key, now);
            let (date, time) = local_time();
            let addrs: Vec<String> = a.addresses.iter().map(|ip| ip.to_string()).collect();
            let _ = writeln!(
                dns_log,
                "{date} {time}\t{}\t{exe}\t{}\t{}",
                a.pid,
                a.name,
                addrs.join(" ")
            );
        }

        while pending.front().is_some_and(|p| now.duration_since(p.seen) >= NAME_GRACE) {
            let p = pending.pop_front().unwrap();
            let c = &p.conn;
            let path = device_paths.to_dos_path(&c.application);
            let verdict = if c.blocked { "BLOCKED" } else { "allowed" };
            let protocol = protocol_name(c.protocol);

            let key = format!("{verdict}|{path}|{}|{}|{protocol}", c.remote_addr, c.remote_port);
            if last_shown.get(&key).is_some_and(|t| now.duration_since(*t) < REPEAT_WINDOW) {
                continue;
            }
            last_shown.insert(key, now);

            let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
            let service = if name.eq_ignore_ascii_case("svchost.exe") {
                service_map.names(c.pid)
            } else {
                None
            };
            let who = match &service {
                Some(s) => format!("{name} [{s}]"),
                None => name.clone(),
            };
            // "=" : this process asked for the name; "~" : another process did.
            let (host, how) = match c.remote_addr.parse::<IpAddr>().ok().and_then(|ip| dns::lookup(c.pid, &ip)) {
                Some(dns::Lookup::SameProcess(h)) => (h, "="),
                Some(dns::Lookup::OtherProcess(h)) => (h, "~"),
                None => (String::new(), ""),
            };
            let remote = endpoint(&c.remote_addr, &c.remote_port);
            let shown_host = if host.is_empty() { String::new() } else { format!("{how}{host}  ") };
            println!(
                "{}  {verdict:7}  {who} (PID {})  ->  {shown_host}{remote} {protocol}",
                p.time, c.pid
            );
            let _ = writeln!(
                log,
                "{} {}\t{verdict}\t{}\t{path}\t{remote}\t{protocol}\t{}\t{how}{host}",
                p.date,
                p.time,
                c.pid,
                service.unwrap_or_default()
            );
        }

        if last_shown.len() > 20_000 {
            last_shown.retain(|_, t| now.duration_since(*t) < REPEAT_WINDOW);
        }
        if last_dns.len() > 20_000 {
            last_dns.retain(|_, t| now.duration_since(*t) < REPEAT_WINDOW);
            process_names.clear();
        }
    }
    println!("\nStopped. Windows connection auditing is back to how it was.");
    Ok(())
}

fn is_loopback(addr: &str) -> bool {
    addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn endpoint(addr: &str, port: &str) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

fn protocol_name(number: u32) -> String {
    match number {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        n => format!("proto-{n}"),
    }
}

fn local_time() -> (String, String) {
    let t = unsafe { GetLocalTime() };
    (
        format!("{:04}-{:02}-{:02}", t.wYear, t.wMonth, t.wDay),
        format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond),
    )
}
