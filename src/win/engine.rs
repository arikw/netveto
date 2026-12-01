//! The engine: turns blocked-connection events into questions, the user's answers into rules,
//! and the rules into Windows Firewall rules. Runs elevated.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::fw::{self, FwRule, FwWorker};
use super::{audit, dns, events, paths, reverse, services};
use crate::rules::{
    program_key, Attempt, Expiry, Fallback, Program, Proto, Rule, Source, Store, Target, Verdict,
};

/// Addresses of home and office networks (never on the internet).
const PRIVATE_V4: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16";
const PRIVATE_V6: &str = "fc00::/7,fe80::/10";

/// First run: protection turns itself off after this long unless the user keeps it.
const TRIAL: Duration = Duration::from_secs(5 * 60);
const LOG_SIZE: usize = 3000;
const RECENT_BLOCKED_WINDOW: u64 = 10 * 60;

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Boot time in unix seconds (rounded), to tell "until restart" rules apart from older boots.
pub fn boot_time() -> u64 {
    let up = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() } / 1000;
    (now_unix().saturating_sub(up) / 60) * 60
}

fn store_path() -> PathBuf {
    fw::data_dir().join("rules.json")
}

pub fn log_line(msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(fw::data_dir().join("engine.log")) {
        let _ = writeln!(f, "{} {msg}", now_unix());
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    pub time: u64,
    pub text: String,
}

fn push_alert(s: &mut State, text: String) {
    log_line(&format!("alert: {text}"));
    s.alerts.push_back(Alert { time: now_unix(), text });
    while s.alerts.len() > 30 {
        s.alerts.pop_front();
    }
}

/// One destination a waiting program tried to reach.
#[derive(Clone, Debug, Serialize)]
pub struct PendingItem {
    pub id: String,
    pub host: Option<String>,
    /// Other names seen for the same address.
    pub other_hosts: Vec<String>,
    /// True when the name came from a reverse lookup, not from a DNS answer.
    pub reverse_name: bool,
    pub ip: String,
    pub port: u16,
    pub proto: Option<Proto>,
    pub count: u32,
    pub last: u64,
    /// The process that tried, to find the name it looked up.
    pub pid: u32,
    /// More addresses of the same server, merged into this row.
    #[serde(default)]
    pub other_ips: Vec<String>,
    /// When this server was first tried (to show what is new).
    pub first: u64,
    /// Not shown until then: tried before its host name was known, by a program with rules by
    /// host name. The name usually arrives within a second or two and may answer it (a rule
    /// allows or blocks that name). Other questions show at once.
    #[serde(skip)]
    pub hold_until: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PendingProgram {
    pub key: String,
    pub path: String,
    pub service: Option<String>,
    pub name: String,
    pub known: bool,
    pub first: u64,
    pub items: Vec<PendingItem>,
    /// Attempts from outside to this program (key starts with "in:").
    pub inbound: bool,
    /// "Decide later": stays on the list, and no window opens for it until it tries again.
    pub snoozed: bool,
    /// When it was put off; attempts in the next few seconds (retries) do not reopen it.
    #[serde(skip)]
    pub snoozed_at: u64,
    /// The processes that had tried when it was put off: their retries do not reopen it, a
    /// new run of the program does at once.
    #[serde(skip)]
    pub snoozed_pids: Vec<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    pub first: u64,
    pub last: u64,
    pub allowed: bool,
    pub name: String,
    pub path: String,
    pub service: Option<String>,
    pub host: Option<String>,
    pub other_hosts: Vec<String>,
    pub reverse_name: bool,
    pub ip: String,
    pub port: u16,
    pub proto: Option<Proto>,
    pub count: u32,
    pub why: String,
    /// "rule", "program" (a decision on the whole program), "default" (no rule yet),
    /// "windows" (Windows' own rules), "off" (our protection is off).
    pub why_kind: String,
    /// From outside to this computer (`ip` is the other computer, `port` the port here).
    pub inbound: bool,
    /// The program whose rules decided (for "open the rule"), when ours did.
    pub pkey: Option<String>,
}

#[derive(Default)]
struct State {
    store: Store,
    pending: BTreeMap<String, PendingProgram>,
    /// key: program|ip|port|proto|verdict → index-free ring of grouped entries.
    log: VecDeque<LogEntry>,
    protecting: bool,
    paused_until: Option<u64>,
    trial_ends: Option<u64>,
    /// How many CSS px the question window's content is taller (+) or shorter (-) than the
    /// window shows, as last reported by the page; `prompt_fit_seq` counts the reports.
    prompt_missing: i32,
    prompt_fit_seq: u64,
    /// Bumped when a screen asks the tray to open the question window.
    open_prompt_seq: u64,
    /// The tray asks the open main window to show another screen.
    nav_seq: u64,
    nav_page: String,
    /// "Do not disturb": no question window opens by itself until then (u64::MAX: until
    /// turned off). Blocking and the waiting list go on as usual.
    quiet_until: Option<u64>,
    /// Programs whose questions are muted, until (unix seconds; u64::MAX: until the engine
    /// restarts).
    muted: HashMap<String, u64>,
    /// Per program key; saved every minute when changed.
    stats: HashMap<String, ProgStats>,
    stats_dirty: bool,
    /// "Only our rules" is on now (it may be on trial, not saved yet).
    only_ours: bool,
    /// Until when the trial of "only our rules" runs; it turns itself off then unless kept.
    only_ours_trial: Option<u64>,
    /// Our allow rules the layer could not express (program file missing, etc.).
    layer_skipped: usize,
    layer_error: Option<String>,
    /// Changes to Windows Firewall made by someone else (newest last).
    alerts: VecDeque<Alert>,
    last_error: Option<String>,
    /// A program outside Windows' own folder, with no rule, got out while we were protecting:
    /// Windows Firewall is not enforcing (usually another firewall product, such as ESET's,
    /// is still registered as the computer's firewall). (time, program name)
    not_enforcing: Option<(u64, String)>,
    /// Programs without a rule let out by another product's filter, per product: when one
    /// product lets out many different programs, it is acting as the firewall instead.
    outside_permits: HashMap<String, HashMap<String, u64>>,
}

#[derive(Clone)]
pub struct Engine {
    state: Arc<Mutex<State>>,
    fw: FwWorker,
    boot: u64,
    stop: Arc<AtomicBool>,
    /// Bumped on every change the screens or the tray care about; `wait_change` sleeps on it.
    version: Arc<(Mutex<u64>, std::sync::Condvar)>,
    /// Bumped when only the connection log changed (every connection does this); screens that
    /// do not show the log ignore it, so they do not redraw on every connection.
    log_version: Arc<std::sync::atomic::AtomicU64>,
}

/// How often a program reached for the network, kept across restarts (stats.json).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProgStats {
    pub first: u64,
    pub last: u64,
    pub out_allowed: u64,
    pub out_blocked: u64,
    pub in_allowed: u64,
    pub in_blocked: u64,
}

fn stats_path() -> PathBuf {
    fw::data_dir().join("stats.json")
}

/// Changes when the waiting list gains or loses a row (not when a row's count goes up).
/// Changes whenever the waiting questions do, attempt counts included (an open question
/// window shows them going up at once).
fn pending_sig(s: &State) -> usize {
    let now = now_unix();
    s.pending
        .values()
        .map(|p| {
            let shown = p.items.iter().filter(|i| i.hold_until <= now);
            100_000 + shown.clone().count() * 7919 + shown.map(|i| i.count as usize).sum::<usize>() + if p.snoozed { 1000 } else { 0 }
        })
        .sum()
}

/// One rule from an ESET export, as the import screen sends it.
#[derive(Debug, Deserialize)]
pub struct ImportItem {
    pub path: String,
    #[serde(default)]
    pub service: Option<String>,
    pub allow: bool,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub addresses: Option<String>,
}

/// "%SYSTEMROOT%\\x" → "C:\\Windows\\x".
fn expand_env(path: &str) -> String {
    let mut out = String::new();
    let mut rest = path;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// What a decision from the UI covers.
#[derive(Debug, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum Scope {
    All,
    Web,
    Items { ids: Vec<String> },
}

#[derive(Debug, Deserialize)]
pub struct Decision {
    pub key: String,
    pub allow: bool,
    #[serde(flatten)]
    pub scope: Scope,
    /// "once", "5m", "1h", "restart" or "always".
    pub duration: String,
    /// For chosen rows: true = any port; false = only the row's port and protocol.
    #[serde(default)]
    pub any_port: bool,
    /// For chosen rows: "host" (the exact name), "domain" (*.its main domain), "address",
    /// "network" (the /24 or /64 around the address). Missing = the name if there is one.
    #[serde(default)]
    pub target_kind: Option<String>,
}

/// "a.b.example.co.il" → "example.co.il"; "x.y.example.com" → "example.com".
pub fn base_domain(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let second = labels[labels.len() - 2];
    let tld = labels[labels.len() - 1];
    // Country domains with a second level, like co.il, org.uk, com.au.
    let take = if tld.len() == 2 && ["co", "com", "org", "net", "ac", "gov", "edu", "muni"].contains(&second) { 3 } else { 2 };
    labels[labels.len() - take.min(labels.len())..].join(".")
}

/// The /24 (IPv4) or /64 (IPv6) network an address is in.
fn network_of(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => ip.to_string(),
    }
}

pub fn display_name(path: &str, service: Option<&str>) -> String {
    if let Some(s) = service {
        return services::display_name(s).unwrap_or_else(|| s.to_string());
    }
    let file = path.rsplit('\\').next().unwrap_or(path);
    services::file_description(path).unwrap_or_else(|| file.to_string())
}

impl Engine {
    pub fn start() -> Result<Self, String> {
        super::i18n::set(super::settings::prefs()["lang"].as_str().unwrap_or("en"));
        let store: Store = std::fs::read_to_string(store_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        // "Only our rules" is always on (the user's choice, 2026-11-29): other programs' allow
        // rules in Windows Firewall never count.
        let mut store = store;
        store.only_ours = true;
        let only_ours = true;
        let stats: HashMap<String, ProgStats> =
            std::fs::read_to_string(stats_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let state = Arc::new(Mutex::new(State { store, only_ours, stats, ..Default::default() }));
        let version: Arc<(Mutex<u64>, std::sync::Condvar)> = Arc::new((Mutex::new(0), std::sync::Condvar::new()));
        let err_state = state.clone();
        let err_version = version.clone();
        let fw = FwWorker::start(Box::new(move |e| {
            log_line(&e);
            if let Ok(mut s) = err_state.lock() {
                s.last_error = Some(e);
            }
            bump(&err_version);
        }));
        let engine = Self { state, fw, boot: boot_time(), stop: Arc::new(AtomicBool::new(false)), version, log_version: Arc::new(std::sync::atomic::AtomicU64::new(0)) };

        audit::enable().map_err(|e| format!("could not turn on connection auditing: {e}"))?;
        // Host names; stopped in `shutdown` by name, so the handle is not kept.
        match dns::DnsTrace::start() {
            Ok(trace) => std::mem::forget(trace),
            Err(e) => log_line(&format!("DNS trace unavailable: {e}")),
        }
        let on = engine.with(|s| {
            let now = now_unix();
            s.store.prune(now, engine.boot);
            if s.store.protection_on && !s.store.trial_confirmed {
                s.trial_ends = Some(now + TRIAL.as_secs());
            }
            s.store.protection_on
        });
        if on {
            engine.protect();
        } else {
            // A run that ended without cleaning up (closed from Task Manager, a crash) can have
            // left Windows blocking. Off means off: put back what was saved, if anything.
            engine.fw.restore();
        }

        let e = engine.clone();
        std::thread::spawn(move || e.watch_events());
        let e = engine.clone();
        std::thread::spawn(move || e.tick_loop());
        let e = engine.clone();
        std::thread::spawn(move || e.watch_firewall_changes());
        let e = engine.clone();
        std::thread::spawn(move || e.backfill_created());
        Ok(engine)
    }

    /// Something changed: wake everyone waiting in `wait_change`.
    fn changed(&self) {
        bump(&self.version);
    }

    /// Screens should fetch the state again (e.g. a setting changed).
    pub fn notify_changed(&self) {
        self.changed();
    }

    /// Only the connection log changed.
    fn log_changed(&self) {
        self.log_version.fetch_add(1, Ordering::SeqCst);
        let (lock, cv) = &*self.version;
        let _guard = lock.lock().unwrap_or_else(|p| p.into_inner());
        cv.notify_all();
    }

    /// Waits until the state changes after version `seen` or the log after `seen_log`, or
    /// `timeout` passes. Returns both current versions.
    pub fn wait_change(&self, seen: u64, seen_log: u64, timeout: Duration) -> (u64, u64) {
        let (lock, cv) = &*self.version;
        let v = lock.lock().unwrap_or_else(|p| p.into_inner());
        let lv = &self.log_version;
        let (v, _) = cv
            .wait_timeout_while(v, timeout, |v| *v <= seen && lv.load(Ordering::SeqCst) <= seen_log)
            .unwrap_or_else(|p| p.into_inner());
        (*v, lv.load(Ordering::SeqCst))
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut s)
    }

    fn save(&self, s: &State) {
        self.changed();
        if let Ok(json) = serde_json::to_string_pretty(&s.store) {
            let tmp = store_path().with_extension("json.tmp");
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, store_path());
            }
        }
    }

    fn protect(&self) {
        self.with(|s| s.last_error = None);
        self.fw.protect();
        self.with(|s| s.protecting = true);
        self.sync();
        self.changed();
    }

    /// Back to how Windows Firewall was before we started.
    pub fn unprotect(&self) {
        super::layer::off();
        self.fw.restore();
        self.fw.flush();
        // Nothing is blocked by us any more, so nothing waits for a decision.
        self.with(|s| {
            s.protecting = false;
            s.pending.clear();
        });
        self.changed();
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.unprotect();
        audit::restore();
        dns::stop_session();
    }

    /// Windows is shutting down: stop, but leave the blocking (and auditing) on, so the
    /// computer is protected from the moment it starts again.
    pub fn shutdown_keep_blocking(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.fw.flush();
        dns::stop_session();
    }

    /// Rules from before their creation time was kept: take it from Windows Firewall's log of
    /// added rules (our rule names end with the rule id), where it still has them.
    fn backfill_created(&self) {
        let missing = self.with(|s| s.store.programs.values().flat_map(|p| p.rules.iter()).any(|r| r.created.is_none()));
        if !missing {
            return;
        }
        let xmls = events::past(
            windows::core::w!("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"),
            windows::core::w!("*[System[(EventID=2004 or EventID=2097)]]"),
            20000,
        );
        // Rule id → oldest time a Windows rule of it was added.
        let mut first: HashMap<String, u64> = HashMap::new();
        for xml in &xmls {
            let name = events::field(xml, "RuleName").unwrap_or_default();
            let Some(rest) = name.strip_prefix(fw::NAME_PREFIX) else { continue };
            let Some(t) = events::time_created(xml) else { continue };
            // "<who> · [in · ]<id>[ · n][ · hash]": the id is the part that looks like one.
            for part in rest.split(" · ") {
                let e = first.entry(part.to_string()).or_insert(t);
                *e = (*e).min(t);
            }
        }
        let changed = self.with(|s| {
            let mut changed = false;
            for p in s.store.programs.values_mut() {
                for r in p.rules.iter_mut().filter(|r| r.created.is_none()) {
                    if let Some(t) = first.get(&r.id) {
                        r.created = Some(*t);
                        changed = true;
                    }
                }
            }
            if changed {
                self.save(s);
            }
            changed
        });
        if changed {
            log_line("rule dates taken from Windows Firewall's log");
            self.changed();
        }
    }

    pub fn clear_alerts(&self) {
        self.with(|s| s.alerts.clear());
        self.changed();
    }

    /// Someone may have turned the blocking off or removed our rules behind our back:
    /// check, put things back, and say so.
    fn guard(&self) {
        let protecting = self.with(|s| s.protecting && s.paused_until.is_none());
        if !protecting {
            return;
        }
        if self.with(|s| s.only_ours) && super::layer::is_on() && !super::layer::intact() {
            self.with(|s| push_alert(s, super::i18n::tx("Someone removed the \"only our rules\" filters. They are back.", "מישהו הסיר את המסננים של \"רק החוקים שלנו\". החזרתי אותם.").to_string()));
            super::layer::off();
            self.sync();
            self.changed();
        }
        let Some((state, readded)) = self.fw.check() else { return };
        let mut alerts = Vec::new();
        if let Some(st) = state {
            if !st.enabled.iter().all(|e| *e) || !st.outbound_block.iter().all(|b| *b) {
                alerts.push(super::i18n::tx("Someone turned off Windows Firewall's blocking. It is back.", "מישהו כיבה את החסימה של חומת האש של Windows. החזרתי אותה.").to_string());
                self.fw.protect();
            }
        }
        if !readded.is_empty() {
            alerts.push(super::i18n::tf("Someone deleted {n} of our rules in Windows Firewall. They are back.", "מישהו מחק {n} מהחוקים שלנו בחומת האש של Windows. החזרתי אותם.", &[("n", &readded.len().to_string())]));
        }
        if !alerts.is_empty() {
            self.with(|s| alerts.into_iter().for_each(|a| push_alert(s, a)));
            self.changed();
        }
    }

    /// Windows Firewall's own log of rule and setting changes; changes not made by us are
    /// shown to the user.
    fn watch_firewall_changes(&self) {
        let query = windows::core::w!("*[System[(EventID=2004 or EventID=2005 or EventID=2006 or EventID=2003 or EventID=2097 or EventID=2099 or EventID=2052 or EventID=2082)]]");
        let channel = windows::core::w!("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall");
        let Ok(mut sub) = events::Subscription::new_on(channel, query) else {
            log_line("cannot watch Windows Firewall changes");
            return;
        };
        let me = std::env::current_exe().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
        while !self.stopped() {
            let Ok(batch) = sub.next_batch(Duration::from_millis(1000)) else { continue };
            for xml in batch {
                let id = events::between(&xml, "<EventID>", "</EventID>").unwrap_or("").to_string();
                let rule = events::field(&xml, "RuleName").unwrap_or_default();
                let app = events::field(&xml, "ModifyingApplication").unwrap_or_default();
                if rule.starts_with(fw::NAME_PREFIX) || app.to_lowercase() == me || app.to_lowercase().ends_with("\\netveto-engine.exe") {
                    continue;
                }
                let what = match id.as_str() {
                    "2004" | "2097" => super::i18n::tx("A rule was added", "נוסף חוק"),
                    "2005" | "2099" => super::i18n::tx("A rule was changed", "שונה חוק"),
                    "2006" | "2052" => super::i18n::tx("A rule was deleted", "נמחק חוק"),
                    _ => super::i18n::tx("A setting was changed", "שונתה הגדרה"),
                };
                let who = if app.is_empty() { String::new() } else { super::i18n::tf(" by {who}", " על ידי {who}", &[("who", app.rsplit('\\').next().unwrap_or(&app))]) };
                let text = if rule.is_empty() { super::i18n::tf("{what} in Windows Firewall{who}", "{what} בחומת האש של Windows{who}", &[("what", what), ("who", &who)]) } else { super::i18n::tf("{what} in Windows Firewall: \"{rule}\"{who}", "{what} \"{rule}\" בחומת האש של Windows{who}", &[("what", what), ("rule", &rule), ("who", &who)]) };
                self.with(|s| push_alert(s, text));
                self.changed();
            }
        }
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn sync(&self) {
        let (rules, only_ours) = self.with(|s| {
            if !s.protecting {
                return (None, false);
            }
            let mut rules = windows_rules(&s.store, now_unix(), self.boot);
            rules.extend(own_rule());
            (Some(rules), s.only_ours && s.paused_until.is_none())
        });
        let Some(rules) = rules else {
            super::layer::off();
            return;
        };
        if only_ours {
            let result = super::layer::apply(&rules);
            self.with(|s| match result {
                Ok(skipped) => {
                    s.layer_skipped = skipped;
                    s.layer_error = None;
                }
                Err(e) => {
                    log_line(&format!("layer: {e}"));
                    s.layer_error = Some(e);
                }
            });
        } else {
            super::layer::off();
        }
        self.fw.sync(rules);
    }

    /// "Only our rules" is always on; asking to turn it off is refused.
    pub fn set_only_ours(&self, on: bool) -> Result<(), String> {
        if !on {
            return Err(super::i18n::tx("\"Only our rules count\" is always on.", "\"רק החוקים שלנו קובעים\" פועל תמיד.").into());
        }
        self.with(|s| {
            s.only_ours = true;
            s.only_ours_trial = None;
            s.store.only_ours = true;
        });
        self.sync();
        self.changed();
        Ok(())
    }

    pub fn keep_only_ours(&self) {
        self.changed();
    }

    fn tick_loop(&self) {
        let mut last_prune = 0;
        let mut last_guard = now_unix();
        let mut shown_sig = 0usize;
        while !self.stopped() {
            // Every 300 ms, or at once when a DNS answer arrives (its addresses go to the rules
            // without waiting for the next tick).
            dns::wait_for_answer(Duration::from_millis(300));
            let now = now_unix();
            // Learn addresses of names that have host rules, before the program connects.
            self.refresh_pending();
            // A question held for its host name shows when the wait ends.
            let sig = self.with(|s| pending_sig(s));
            if sig != shown_sig {
                shown_sig = sig;
                self.changed();
            }
            let trial_over = self.with(|s| s.only_ours_trial.is_some_and(|t| now >= t));
            if trial_over {
                log_line("only-our-rules trial ended without being kept: off again");
                self.with(|s| {
                    s.only_ours = false;
                    s.only_ours_trial = None;
                });
                self.sync();
                self.changed();
            }
            if now >= last_guard + 20 {
                last_guard = now;
                // The per-program counts, at most every 20 seconds.
                let stats = self.with(|s| std::mem::take(&mut s.stats_dirty).then(|| serde_json::to_string(&s.stats).unwrap_or_default()));
                if let Some(text) = stats {
                    let _ = std::fs::write(stats_path(), text);
                }
                self.guard();
            }
            let answers = dns::drain_answers();
            let mut changed = false;
            if !answers.is_empty() {
                changed |= self.with(|s| learn_addresses(&mut s.store, &answers));
            }
            let (trial_over, pause_over) = self.with(|s| {
                (
                    s.trial_ends.is_some_and(|t| now >= t),
                    s.paused_until.is_some_and(|t| now >= t),
                )
            });
            if trial_over {
                log_line("trial ended without confirmation; protection off");
                self.with(|s| {
                    s.trial_ends = None;
                    s.store.protection_on = false;
                    self.save(s);
                });
                self.unprotect();
            }
            if pause_over {
                self.with(|s| s.paused_until = None);
                self.protect();
            }
            if now >= last_prune + 5 {
                last_prune = now;
                changed |= self.with(|s| {
                    let c = s.store.prune(now, self.boot);
                    if c {
                        self.save(s);
                    }
                    c
                });
            }
            if changed {
                self.with(|s| self.save(s));
                self.sync();
            }
        }
    }

    fn watch_events(&self) {
        let mut sub = match events::Subscription::new() {
            Ok(s) => s,
            Err(e) => {
                self.with(|s| s.last_error = Some(format!("cannot read the Security log: {e}")));
                return;
            }
        };
        let mut devices = paths::DevicePaths::load();
        let mut svc = services::ServiceMap::load();
        while !self.stopped() {
            if let Ok(batch) = sub.next_batch(Duration::from_millis(250)) {
                for xml in batch {
                    let Some(c) = events::parse(&xml) else { continue };
                    if is_loopback(&c.remote_addr) {
                        continue;
                    }
                    // Handled at once; a host name that arrives a moment later is filled in
                    // by `refresh_pending`.
                    let path = devices.to_dos_path(&c.application);
                    let service = if path.to_lowercase().ends_with("\\svchost.exe") {
                        svc.names(c.pid).filter(|n| !n.contains(','))
                    } else {
                        None
                    };
                    if c.outbound {
                        self.on_connection(&c, &path, service.as_deref());
                    } else {
                        self.on_inbound(&c, &path, service.as_deref());
                    }
                }
            }
        }
    }

    /// Fills in host names that arrived after the connection, and drops waiting rows that a
    /// rule now answers (a host rule could not match before the name was known).
    fn refresh_pending(&self) {
        let now = now_unix();
        // The connection log too: recent rows tried before their host name was known get it.
        let log_named = self.with(|s| {
            let mut named = false;
            for e in s.log.iter_mut().rev().take(400) {
                if now.saturating_sub(e.last) > 120 {
                    break;
                }
                if e.host.is_some() && !e.reverse_name {
                    continue;
                }
                let Ok(ip) = e.ip.parse::<IpAddr>() else { continue };
                let mut all = dns::names_for(&ip);
                if let Some(h) = all.first().cloned() {
                    all.retain(|n| n != &h);
                    e.host = Some(h);
                    e.other_hosts = all;
                    e.reverse_name = false;
                    named = true;
                }
            }
            named
        });
        if log_named {
            self.log_changed();
        }
        let sig = |s: &State| s.pending.values().map(|p| p.items.iter().map(|i| i.host.as_deref().unwrap_or("").len() + 1).sum::<usize>() + 1000).sum::<usize>();
        let before = self.with(|s| sig(s));
        let learned = self.with(|s| {
            let mut learned = false;
            let keys: Vec<String> = s.pending.keys().cloned().collect();
            for key in keys {
                let Some(p) = s.pending.get_mut(&key) else { continue };
                for it in p.items.iter_mut().filter(|it| it.host.is_none() || it.reverse_name) {
                    let Ok(ip) = it.ip.parse::<IpAddr>() else { continue };
                    let own = dns::name_for_process(it.pid, &ip);
                    let mut all = dns::names_for_program(&ip, &p.path);
                    if let Some(h) = own.or_else(|| all.first().cloned()) {
                        all.retain(|n| n != &h);
                        it.host = Some(h);
                        it.other_hosts = all;
                        it.reverse_name = false;
                        // Its name is known: no reason to keep it back any longer.
                        it.hold_until = 0;
                    } else if it.host.is_none() {
                        if let Some(r) = reverse::get(ip) {
                            it.host = Some(r);
                            it.reverse_name = true;
                        }
                    }
                }
                // Rows that turn out to be the same server (its name arrived after the first
                // attempts, or it has several addresses) become one row.
                let mut merged: Vec<PendingItem> = Vec::new();
                for it in p.items.drain(..) {
                    let same = merged.iter_mut().find(|m| {
                        m.port == it.port
                            && m.proto == it.proto
                            && match (&m.host, &it.host) {
                                (Some(a), Some(b)) if !m.reverse_name && !it.reverse_name => a == b,
                                _ => m.ip == it.ip,
                            }
                    });
                    match same {
                        Some(m) => {
                            m.count += it.count;
                            if it.last > m.last {
                                m.last = it.last;
                                m.ip = it.ip.clone();
                                m.pid = it.pid;
                            }
                            for ip in std::iter::once(it.ip.clone()).chain(it.other_ips.iter().cloned()) {
                                if ip != m.ip && !m.other_ips.contains(&ip) {
                                    m.other_ips.push(ip);
                                }
                            }
                        }
                        None => merged.push(it),
                    }
                }
                p.items = merged;
                let (path, service, inbound) = (p.path.clone(), p.service.clone(), p.inbound);
                let items = p.items.clone();
                let lookup = [program_key(&path, service.as_deref()), program_key(crate::rules::file_name(&path), service.as_deref())]
                    .into_iter()
                    .find(|k| s.store.programs.contains_key(k));
                let mut keep = Vec::new();
                for it in items {
                    let Ok(ip) = it.ip.parse::<IpAddr>() else { continue };
                    // Reverse-lookup names are hints only: never matched against rules.
                    let hosts: Vec<String> = it.host.iter().filter(|_| !it.reverse_name).cloned().chain(it.other_hosts.iter().cloned()).collect();
                    let a = Attempt { ip, port: it.port, proto: it.proto, hosts: &hosts };
                    let v = match lookup.as_ref().and_then(|k| s.store.programs.get_mut(k)) {
                        Some(prog) => {
                            if inbound {
                                prog.verdict_in(&a, now, self.boot)
                            } else {
                                let v = prog.verdict(&a, now, self.boot);
                                if v == Verdict::Allow {
                                    learned |= learn_for_attempt(prog, &a, now, self.boot);
                                }
                                v
                            }
                        }
                        None => Verdict::Ask,
                    };
                    if v == Verdict::Ask {
                        keep.push(it);
                    } else {
                        log_line(&format!("answered later: {} -> {}:{} host={:?} now {:?} by its rules", p_name(&path, service.as_deref()), it.ip, it.port, it.host, v));
                    }
                }
                match s.pending.get_mut(&key) {
                    Some(p) if keep.is_empty() => {
                        let _ = p;
                        s.pending.remove(&key);
                    }
                    Some(p) => p.items = keep,
                    None => {}
                }
            }
            if learned {
                self.save(s);
            }
            learned
        });
        if learned {
            self.sync();
        }
        if self.with(|s| sig(s)) != before {
            self.changed();
        }
    }

    fn on_connection(&self, c: &events::Connection, path: &str, service: Option<&str>) {
        let Ok(ip) = c.remote_addr.parse::<IpAddr>() else { return };
        let Ok(port) = c.remote_port.parse::<u16>() else { return };
        let proto = Proto::from_number(c.protocol);
        let own = dns::name_for_process(c.pid, &ip);
        // Only names this program asked for: any program can make Windows log "a name → an
        // address", and a name from another program would stretch this one's rules to it.
        let mut all = dns::names_for_program(&ip, path);
        let mut reverse_name = false;
        let host = match own.clone().or_else(|| all.first().cloned()) {
            Some(h) => Some(h),
            None => {
                let r = reverse::get(ip);
                reverse_name = r.is_some();
                r
            }
        };
        if let Some(h) = &host {
            all.retain(|n| n != h);
        }
        // A name from a reverse lookup is chosen by whoever owns the address (anyone can make
        // theirs say "download.microsoft.com"): shown as a hint, never matched against rules.
        let hosts: Vec<String> = host.iter().filter(|_| !reverse_name).cloned().chain(all.iter().cloned()).collect();
        let now = now_unix();
        let key = program_key(path, service);

        // Who let it through, when it got through (read before taking the lock).
        let permit = if c.blocked { None } else { super::wfp::filter(c.filter_id) };
        // Who blocked it: kept in engine.log when it becomes a question (to tell, later, our
        // layer from Windows Firewall from another program's filters).
        let blocker = if c.blocked { super::wfp::filter(c.filter_id) } else { None };
        let (sync, waiting_changed) = self.with(|s| {
            let sig = pending_sig(s);
            let paused = s.paused_until.is_some() || !s.protecting;
            let attempt = Attempt { ip, port, proto, hosts: &hosts };
            // Rules may be under the full path, or (imported from ESET) under the file name only.
            let mut path_learned = false;
            let lookup = if s.store.programs.contains_key(&key) {
                key.clone()
            } else {
                // A rule kept by file name only (an ESET import) binds to the first path the
                // program is seen running from. The same name in another folder (say a planted
                // Teams.exe in a temporary folder) is a new program and is asked about.
                let by_name = program_key(crate::rules::file_name(path), service);
                match s.store.programs.get_mut(&by_name) {
                    Some(p) if p.seen_paths.is_empty() => {
                        p.seen_paths.push(path.to_string());
                        path_learned = true;
                        log_line(&format!("rule by file name {by_name} bound to its first path: {path}"));
                        by_name
                    }
                    Some(p) if p.seen_paths.iter().any(|x| x.eq_ignore_ascii_case(path)) => by_name,
                    _ => key.clone(),
                }
            };
            let (v, why, learned) = match s.store.programs.get_mut(&lookup) {
                Some(p) => {
                    let v = p.verdict(&attempt, now, self.boot);
                    // An allowed host rule seeing a new address: teach Windows the address.
                    let learned = if v == Verdict::Allow { learn_for_attempt(p, &attempt, now, self.boot) } else { false };
                    let why = explain(p, &attempt, &v, now, self.boot);
                    (v, why, learned)
                }
                None => (Verdict::Ask, ("default", super::i18n::tx("No rule: blocked until you decide", "אין חוק: חסום עד שתחליט").to_string()), false),
            };
            // A rule on svchost.exe without a service (e.g. imported from ESET) holds for every
            // service in it, as it does in Windows Firewall. Its blocks win; its allows count
            // when the service itself has nothing to say.
            let general = if service.is_some() { s.store.programs.get(&program_key(path, None)) } else { None };
            let general_key = program_key(path, None);
            let mut decided_by = lookup.clone();
            let (v, why) = match general.map(|g| (g.verdict(&attempt, now, self.boot), g)) {
                Some((Verdict::Block, g)) if v != Verdict::Block && g.rules.iter().any(|r| !r.allow && r.target.matches(&attempt)) => {
                    { let (k, t) = explain(g, &attempt, &Verdict::Block, now, self.boot); decided_by = general_key.clone(); (Verdict::Block, (k, format!("{t} · {}", super::i18n::tx("svchost, all services", "svchost, כל השירותים")))) }
                }
                Some((Verdict::Allow, g)) if v == Verdict::Ask => {
                    { let (k, t) = explain(g, &attempt, &Verdict::Allow, now, self.boot); decided_by = general_key.clone(); (Verdict::Allow, (k, format!("{t} · {}", super::i18n::tx("svchost, all services", "svchost, כל השירותים")))) }
                }
                _ => (v, why),
            };
            // Windows says which filter blocked it. When that is one of our block rules for this
            // program, the rule has answered already (by its addresses), even if the host name that
            // our own matching needs has not arrived yet: no question.
            let (v, why) = match (&v, c.blocked, blocker.as_ref().and_then(|f| our_rule_id(&f.name))) {
                (Verdict::Ask, true, Some(rid)) => match s.store.programs.get(&lookup).and_then(|p| p.rules.iter().find(|r| r.id == rid && !r.allow && !r.inbound)) {
                    Some(r) => (Verdict::Block, ("rule", format!("{}: {}", super::i18n::tx("Your rule blocks", "חוק שלך חוסם"), r.target.host.clone().or(r.target.address.clone()).unwrap_or_else(|| super::i18n::tx("everything", "הכול").into())))),
                    None => (v, why),
                },
                _ => (v, why),
            };
            let learned = learned || path_learned;
            if learned {
                self.save(s);
            }
            // The event itself tells what Windows did; when that differs from what our rules
            // say, it was Windows' own rules (or another program's), not ours.
            let allowed = !c.blocked;
            let (why_kind, why_text) = if paused {
                if allowed { ("off", super::i18n::tx("Our protection is off or paused", "ההגנה שלנו כבויה או מושהית").to_string()) } else { ("windows", super::i18n::tx("A Windows rule (our protection is off)", "חוק של Windows (ההגנה שלנו כבויה)").to_string()) }
            } else {
                match (&v, allowed) {
                    (Verdict::Allow, true) | (Verdict::Block, false) => (why.0, why.1.clone()),
                    (Verdict::Ask, false) => ("default", why.1.clone()),
                    (Verdict::Allow, false) => ("windows", super::i18n::tx("A Windows rule blocked it, though we allow it", "חוק של Windows חסם, אף שאצלנו מותר").to_string()),
                    (Verdict::Block, true) => ("windows", super::i18n::tx("A Windows rule allowed it (we have no address to block yet)", "חוק של Windows התיר (אצלנו עוד אין כתובת לחסום)").to_string()),
                    // No rule of ours, yet it got out: the filter that let it through says who.
                    (Verdict::Ask, true) => match &permit {
                        Some(f) if f.windows_firewall => (
                            "windows",
                            if f.name.is_empty() { super::i18n::tx("A Windows Firewall rule allows it", "חוק בחומת האש של Windows מתיר").to_string() } else { format!("{}: {}", super::i18n::tx("A Windows Firewall rule", "חוק בחומת האש של Windows"), f.name) },
                        ),
                        Some(f) => {
                            let who = if f.provider.is_empty() { f.name.clone() } else { f.provider.clone() };
                            let seen = s.outside_permits.entry(who.clone()).or_default();
                            seen.insert(key.clone(), now);
                            seen.retain(|_, t| now.saturating_sub(*t) < 600);
                            if seen.len() >= 3 {
                                s.not_enforcing = Some((now, who.clone()));
                            }
                            ("other", format!("{}: {}", super::i18n::tx("Another program's filter allowed it", "מסנן של תוכנה אחרת התיר"), if f.name.is_empty() || f.name == who { who } else { format!("{who} · {}", f.name) }))
                        }
                        None => {
                            let windir = super::secure::windows_dir().to_lowercase();
                            if path.to_lowercase().starts_with(&windir) || path.eq_ignore_ascii_case("System") {
                                ("windows", super::i18n::tx("A built-in Windows rule allows it", "חוק מובנה של Windows מתיר").to_string())
                            } else {
                                ("other", super::i18n::tx("Went through without a rule of ours; unknown who allowed it", "עבר בלי חוק שלנו; לא ידוע מי התיר").to_string())
                            }
                        }
                    },
                }
            };
            push_log(s, LogEntry {
                first: now,
                last: now,
                allowed,
                name: display_name(path, service),
                path: path.to_string(),
                service: service.map(str::to_string),
                host: host.clone(),
                other_hosts: all.clone(),
                reverse_name,
                ip: ip.to_string(),
                port,
                proto,
                count: 1,
                why_kind: why_kind.to_string(),
                why: why_text.clone(),
                inbound: false,
                pkey: matches!(why_kind, "rule" | "program").then(|| decided_by.clone()),
            });
            if c.blocked && v == Verdict::Ask && !paused {
                if !s.pending.get(&key).is_some_and(|p| p.items.iter().any(|it| it.ip == ip.to_string() && it.port == port)) {
                    log_line(&format!(
                        "ask: {} -> {}:{} {:?} host={:?} pid={} blocked by filter {} ({})",
                        display_name(path, service), ip, port, proto, host, c.pid, c.filter_id,
                        blocker.as_ref().map(|f| format!("{} / {}{}", f.provider, f.name, if f.windows_firewall { " / Windows Firewall" } else { "" })).unwrap_or_else(|| "unknown".into())
                    ));
                }
                add_pending(s, &key, path, service, PendingItem {
                    id: String::new(),
                    host: host.clone(),
                    other_hosts: all.clone(),
                    reverse_name,
                    ip: ip.to_string(),
                    port,
                    proto,
                    count: 1,
                    last: now,
                    pid: c.pid,
                    other_ips: vec![],
                    first: now,
                    hold_until: if host.is_none() && s.store.programs.get(&lookup).is_some_and(|p| p.rules.iter().any(|r| r.target.host.is_some())) { now + 2 } else { 0 },
                }, now);
            }
            let _ = (v, why);
            (learned, pending_sig(s) != sig)
        });
        if waiting_changed || sync {
            self.changed();
        } else {
            self.log_changed();
        }
        if sync {
            self.sync();
        }
    }

    /// A connection from outside to a program here.
    fn on_inbound(&self, c: &events::Connection, path: &str, service: Option<&str>) {
        // Only attempts at a program that waits for connections; not Windows itself (file
        // sharing and the like), and not broadcast or multicast chatter of other devices.
        if path.is_empty() || path == "-" || path.eq_ignore_ascii_case("System") || !(c.protocol == 6 || c.protocol == 17) {
            return;
        }
        let Ok(ip) = c.remote_addr.parse::<IpAddr>() else { return };
        let Ok(port) = c.local_port.parse::<u16>() else { return };
        let blocker = if c.blocked { super::wfp::filter(c.filter_id) } else { None };
        if ip.is_multicast() || ip.is_unspecified() {
            return;
        }
        if let Ok(local) = c.local_addr.parse::<IpAddr>() {
            let broadcast = matches!(local, IpAddr::V4(v4) if v4.octets()[3] == 255);
            if local.is_multicast() || local.is_unspecified() || broadcast {
                return;
            }
        }
        let proto = Proto::from_number(c.protocol);
        // A late reply to a connection the program opened itself (UDP has no "connection", so
        // Windows forgets it after a while and the reply looks like a new arrival): the
        // other side's port is the one this program went out to. Not someone connecting in.
        let remote_port: u16 = c.remote_port.parse().unwrap_or(0);
        let late_reply = self.with(|s| {
            s.log.iter().rev().take(500).any(|e| {
                !e.inbound && e.port == remote_port && e.ip == c.remote_addr && e.path.eq_ignore_ascii_case(path)
            })
        }) || (c.protocol == 17 && matches!(remote_port, 53 | 123 | 443 | 3478 | 5349));
        if late_reply {
            return;
        }
        let mut all = dns::names_for(&ip);
        let mut reverse_name = false;
        let host = match all.first().cloned() {
            Some(h) => Some(h),
            None => {
                let r = reverse::get(ip);
                reverse_name = r.is_some();
                r
            }
        };
        if let Some(h) = &host {
            all.retain(|n| n != h);
        }
        let now = now_unix();
        let store_key = program_key(path, service);
        let pending_key = format!("in:{store_key}");
        let waiting_changed = self.with(|s| {
            let sig = pending_sig(s);
            let paused = s.paused_until.is_some() || !s.protecting;
            let hosts: Vec<String> = vec![];
            let a = Attempt { ip, port, proto, hosts: &hosts };
            let v = s.store.programs.get(&store_key).map(|p| p.verdict_in(&a, now, self.boot)).unwrap_or(Verdict::Ask);
            // Blocked by one of our own block rules for this program (Windows tells): answered.
            let v = match (v, c.blocked, blocker.as_ref().and_then(|f| our_rule_id(&f.name))) {
                (Verdict::Ask, true, Some(rid)) if s.store.programs.get(&store_key).is_some_and(|p| p.rules.iter().any(|r| r.id == rid && !r.allow && r.inbound)) => Verdict::Block,
                (v, _, _) => v,
            };
            let allowed = !c.blocked;
            let (why_kind, why) = match (allowed, &v) {
                (true, Verdict::Allow) => ("rule", super::i18n::tx("Incoming: your rule allows it", "כניסה: חוק שלך מתיר")),
                (true, _) => ("windows", super::i18n::tx("Incoming: a Windows rule allows it", "כניסה: חוק של Windows מתיר")),
                (false, Verdict::Block) => ("rule", super::i18n::tx("Incoming: your rule blocks it", "כניסה: חוק שלך חוסם")),
                (false, Verdict::Allow) => ("windows", super::i18n::tx("Incoming: a Windows rule blocked it, though we allow it", "כניסה: חוק של Windows חסם, אף שאצלנו מותר")),
                (false, Verdict::Ask) => ("default", super::i18n::tx("Incoming with no rule: blocked until you decide", "כניסה מבחוץ בלי חוק: חסומה עד שתחליט")),
            };
            push_log(s, LogEntry {
                first: now,
                last: now,
                allowed,
                name: display_name(path, service),
                path: path.to_string(),
                service: service.map(str::to_string),
                host: host.clone(),
                other_hosts: all.clone(),
                reverse_name,
                ip: ip.to_string(),
                port,
                proto,
                count: 1,
                why_kind: why_kind.to_string(),
                why: why.to_string(),
                inbound: true,
                pkey: (why_kind == "rule").then(|| store_key.clone()),
            });
            if c.blocked && v == Verdict::Ask && !paused {
                add_pending(s, &pending_key, path, service, PendingItem {
                    id: String::new(),
                    host: host.clone(),
                    other_hosts: all.clone(),
                    reverse_name,
                    ip: ip.to_string(),
                    port,
                    proto,
                    count: 1,
                    last: now,
                    pid: c.pid,
                    other_ips: vec![],
                    first: now,
                    hold_until: 0,
                }, now);
            }
            pending_sig(s) != sig
        });
        if waiting_changed { self.changed() } else { self.log_changed() }
    }

    // ---- called from the UI ----

    fn expiry_for(&self, duration: &str, now: u64) -> Result<Expiry, String> {
        Ok(match duration {
            "once" => Expiry::At { unix: now + 60 },
            "5m" => Expiry::At { unix: now + 5 * 60 },
            "15m" => Expiry::At { unix: now + 15 * 60 },
            "30m" => Expiry::At { unix: now + 30 * 60 },
            "1h" => Expiry::At { unix: now + 60 * 60 },
            "12h" => Expiry::At { unix: now + 12 * 60 * 60 },
            "restart" => Expiry::UntilRestart { boot: self.boot },
            "always" => Expiry::Never,
            other => return Err(format!("unknown duration {other}")),
        })
    }

    /// Changes a rule in place (from "Programs and rules"): allow or block, what it is about,
    /// and how long it lasts ("keep": as it is).
    pub fn edit_rule(&self, key: &str, id: &str, v: &serde_json::Value) -> Result<(), String> {
        let now = now_unix();
        let text = |k: &str| v[k].as_str().map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
        let (host, address) = match v["kind"].as_str().unwrap_or("any") {
            "host" => {
                let h = text("what").ok_or(super::i18n::tx("A server name is missing", "חסר שם שרת"))?.to_lowercase();
                let bare = h.trim_start_matches("*.");
                if bare.is_empty() || !bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
                    return Err(format!("{}: {h}", super::i18n::tx("Not a valid server name", "שם שרת לא תקין")));
                }
                (Some(h), None)
            }
            "address" => {
                let a = text("what").ok_or(super::i18n::tx("An address is missing", "חסרה כתובת"))?;
                if !crate::rules::valid_addresses(&a) {
                    return Err(format!("{}: {a}", super::i18n::tx("Not a valid address", "כתובת לא תקינה")));
                }
                (None, Some(a))
            }
            _ => (None, None),
        };
        let proto = match v["proto"].as_str().unwrap_or("") {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            "icmp" => Some(Proto::Icmp),
            "icmpv6" => Some(Proto::Icmpv6),
            _ => None,
        };
        let ports = text("ports").filter(|_| proto.is_none_or(|p| p.has_ports()));
        if let Some(p) = &ports {
            if !p.split(',').all(|part| {
                let part = part.trim();
                match part.split_once('-') {
                    Some((a, b)) => matches!((a.trim().parse::<u16>(), b.trim().parse::<u16>()), (Ok(a), Ok(b)) if a <= b),
                    None => part.parse::<u16>().is_ok(),
                }
            }) {
                return Err(format!("{}: {p}", super::i18n::tx("Not a valid port", "פורט לא תקין")));
            }
        }
        let expiry = match v["duration"].as_str().unwrap_or("keep") {
            "keep" => None,
            d => Some(self.expiry_for(d, now)?),
        };
        self.with(|s| {
            let p = s.store.programs.get_mut(key).ok_or("unknown program")?;
            let before = p.clone();
            let fallback_allows = p.fallback == Fallback::Allow;
            let r = p.rules.iter_mut().find(|r| r.id == id).ok_or("unknown rule")?;
            if let Some(a) = v["allow"].as_bool() {
                r.allow = a;
            }
            let _ = fallback_allows;
            let web = r.target.web && proto.is_none() && ports.is_none() && v["kind"].as_str() == Some("web");
            let changed_target = Target { host: host.clone(), address, web, proto, ports };
            if changed_target.host != r.target.host {
                r.seen_addresses.clear();
            }
            r.target = changed_target;
            if let Some(e) = expiry {
                r.expiry = e;
            }
            r.source = Source::User;
            // A block by name that cannot hold after this change (same kind of traffic allowed
            // anyway): refused, before anything is saved.
            let unsafe_names = p.unsafe_name_blocks();
            if !unsafe_names.is_empty() {
                *p = before;
                return Err(super::i18n::tf("A block by server name cannot hold here ({names}): the same traffic is allowed anyway (everything else is allowed, or an allow rule to anywhere), so a new address of the server gets through. Block by address or network.", "חסימה לפי שם שרת לא תחזיק כאן ({names}): אותה תקשורת מותרת ממילא (כל השאר מותר, או חוק היתר לכל מקום), אז כתובת חדשה של השרת תעבור. חסום לפי כתובת או רשת.", &[("names", &unsafe_names.join(", "))]));
            }
            self.save(s);
            Ok::<(), String>(())
        })?;
        self.sync();
        self.changed();
        Ok(())
    }

    pub fn decide(&self, mut d: Decision) -> Result<(), String> {
        let now = now_unix();
        let expiry = self.expiry_for(&d.duration, now)?;
        let inbound = d.key.starts_with("in:");
        let store_key = d.key.trim_start_matches("in:").to_string();
        // A program whose everything-else is "allowed" gets no block by host name (a new address
        // of that host would pass): the block is by the address instead.
        if !d.allow && !inbound && matches!(d.target_kind.as_deref(), Some("host") | Some("domain"))
            && self.with(|s| s.store.programs.get(&store_key).is_some_and(|p| p.fallback == Fallback::Allow))
        {
            d.target_kind = Some("address".into());
        }
        self.with(|s| {
            let pending = s.pending.get(&d.key).cloned();
            // From outside, a decision is always about the rows (there is no "everything").
            let scope = match (&d.scope, inbound) {
                (Scope::Items { ids }, _) => Scope::Items { ids: ids.clone() },
                (_, true) => Scope::Items { ids: pending.as_ref().map(|p| p.items.iter().map(|i| i.id.clone()).collect()).unwrap_or_default() },
                (Scope::All, _) => Scope::All,
                (Scope::Web, _) => Scope::Web,
            };
            let (path, service) = match (&pending, s.store.programs.get(&store_key)) {
                (Some(p), _) => (p.path.clone(), p.service.clone()),
                (None, Some(p)) => (p.path.clone(), p.service.clone()),
                (None, None) => return Err("unknown program".to_string()),
            };
            let mut new_rules: Vec<(Target, Vec<String>)> = Vec::new();
            let mut set_fallback = None;
            match &scope {
                Scope::Items { ids } if inbound => {
                    let items = pending.as_ref().map(|p| p.items.clone()).unwrap_or_default();
                    for it in items.iter().filter(|i| ids.contains(&i.id)) {
                        // Who may come in: this computer, its network, any computer at home or at
                        // work (private addresses), or anyone; "anyone to any port" is the whole
                        // program, which the row does not offer.
                        let address = match d.target_kind.as_deref() {
                            Some("network") => Some(network_of(&it.ip)),
                            Some("lan") => Some(if it.ip.contains(':') { PRIVATE_V6 } else { PRIVATE_V4 }.to_string()),
                            Some("anywhere") if d.any_port => return Err(super::i18n::tx("From anywhere to any port is a decision about the whole program", "מכל מקום ולכל פורט זו החלטה על כל התוכנה").to_string()),
                            Some("anywhere") => None,
                            _ => Some(it.ip.clone()),
                        };
                        let icmp = it.proto.is_some_and(|p| !p.has_ports());
                        let (proto, ports) = if icmp { (it.proto, None) } else if d.any_port { (None, None) } else { (it.proto, Some(it.port.to_string())) };
                        let t = Target { address, proto, ports, ..Target::any() };
                        if !new_rules.iter().any(|(x, _)| x == &t) {
                            new_rules.push((t, vec![]));
                        }
                    }
                }
                Scope::All if expiry == Expiry::Never => {
                    set_fallback = Some(if d.allow { Fallback::Allow } else { Fallback::Block });
                }
                Scope::All => new_rules.push((Target::any(), vec![])),
                Scope::Web => new_rules.push((Target::web(), vec![])),
                Scope::Items { ids } => {
                    let items = pending.as_ref().map(|p| p.items.clone()).unwrap_or_default();
                    for it in items.iter().filter(|i| ids.contains(&i.id)) {
                        let icmp = it.proto.is_some_and(|p| !p.has_ports());
                        let (proto, ports) = if icmp { (it.proto, None) } else if d.any_port { (None, None) } else { (it.proto, Some(it.port.to_string())) };
                        let named = it.host.as_ref().filter(|_| !it.reverse_name);
                        let by_address = Target { address: Some(it.ip.clone()), proto, ports: ports.clone(), ..Target::any() };
                        let t = match (d.target_kind.as_deref().unwrap_or("auto"), named) {
                            // Only the kind of traffic (port), to any destination.
                            ("port", _) => Target { proto: it.proto, ports: (!icmp).then(|| it.port.to_string()), ..Target::any() },
                            ("host", Some(h)) | ("auto", Some(h)) => Target { host: Some(h.clone()), proto, ports, ..Target::any() },
                            ("domain", Some(h)) => Target { host: Some(format!("*.{}", base_domain(h))), proto, ports, ..Target::any() },
                            ("network", _) => Target { address: Some(network_of(&it.ip)), proto, ports, ..Target::any() },
                            // "address", or a name we cannot trust (reverse lookup) or do not have.
                            _ => by_address,
                        };
                        let seen = if t.host.is_some() { vec![it.ip.clone()] } else { vec![] };
                        if !new_rules.iter().any(|(x, _)| x == &t) {
                            new_rules.push((t, seen));
                        }
                    }
                }
            }
            let ids: Vec<String> = new_rules.iter().map(|_| s.store.new_rule_id()).collect();
            let prog = s.store.program_mut(&path, service.as_deref());
            if let Some(fb) = set_fallback {
                prog.fallback = fb;
                prog.fallback_source = Some(Source::User);
                prog.fallback_at = Some(now);
            }
            for ((target, seen), id) in new_rules.into_iter().zip(ids) {
                prog.rules.push(Rule {
                    id,
                    allow: d.allow,
                    target,
                    expiry,
                    source: Source::User,
                    seen_at: seen.iter().map(|ip| (ip.clone(), now)).collect(),
                    seen_addresses: seen,
                    inbound,
                    created: Some(now),
                });
            }
            // A block by name this decision leaves unable to hold (everything else allowed, or a
            // broad allow of the same traffic): it becomes a block of its learned addresses.
            let unsafe_names = prog.unsafe_name_blocks();
            if !unsafe_names.is_empty() {
                log_line(&format!("blocks by name that could not hold, now by address: {}", unsafe_names.join(", ")));
                name_blocks_to_addresses(prog, &unsafe_names);
            }
            // Drop what this decision answered from the waiting list.
            let prog = prog.clone();
            if let Some(p) = s.pending.get_mut(&d.key) {
                p.items.retain(|it| {
                    let ip: IpAddr = match it.ip.parse() {
                        Ok(ip) => ip,
                        Err(_) => return false,
                    };
                    // Reverse-lookup names are hints only: never matched against rules.
                    let hosts: Vec<String> = it.host.iter().filter(|_| !it.reverse_name).cloned().chain(it.other_hosts.iter().cloned()).collect();
                    let a = Attempt { ip, port: it.port, proto: it.proto, hosts: &hosts };
                    let v = if inbound { prog.verdict_in(&a, now, self.boot) } else { prog.verdict(&a, now, self.boot) };
                    v == Verdict::Ask
                });
                if p.items.is_empty() {
                    s.pending.remove(&d.key);
                }
            }
            self.save(s);
            Ok(())
        })?;
        self.sync();
        Ok(())
    }

    pub fn navigate(&self, page: &str) {
        self.with(|s| {
            s.nav_seq += 1;
            s.nav_page = page.to_string();
        });
        self.changed();
    }

    pub fn nav(&self) -> serde_json::Value {
        self.with(|s| serde_json::json!({ "seq": s.nav_seq, "page": s.nav_page }))
    }

    /// A screen asks for the question window; the tray opens it.
    pub fn request_prompt(&self) {
        self.with(|s| s.open_prompt_seq += 1);
        self.changed();
    }

    pub fn report_prompt_fit(&self, missing: i32) {
        self.with(|s| {
            s.prompt_missing = missing.clamp(-2000, 2000);
            s.prompt_fit_seq += 1;
        });
        self.changed();
    }

    /// "Decide later" for one program, or for all with key "*": it stays blocked and on the
    /// list, but no window opens for it by itself.
    /// Do not disturb for `minutes` (None: until turned off); `off` ends it.
    pub fn set_quiet(&self, minutes: Option<u64>, off: bool) {
        let until = if off { None } else { Some(minutes.map(|m| now_unix() + m * 60).unwrap_or(u64::MAX)) };
        self.with(|s| s.quiet_until = until);
        self.changed();
    }

    /// Mutes the questions of one program for `minutes` (None: until the engine restarts;
    /// Some(0): unmute).
    pub fn mute(&self, key: &str, minutes: Option<u64>) {
        self.with(|s| match minutes {
            Some(0) => {
                s.muted.remove(key);
            }
            Some(m) => {
                s.muted.insert(key.to_string(), now_unix() + m * 60);
            }
            None => {
                s.muted.insert(key.to_string(), u64::MAX);
            }
        });
        self.changed();
    }

    /// "Ignore", like "mark as read": off the waiting list now; its next attempt asks again.
    pub fn ignore(&self, key: &str) -> Result<(), String> {
        self.with(|s| s.pending.remove(key).map(|_| ()).ok_or("unknown program".to_string()))?;
        self.changed();
        Ok(())
    }

    pub fn dismiss(&self, key: &str) {
        log_line(&format!("put off: {key}"));
        self.with(|s| {
            for (k, p) in s.pending.iter_mut() {
                if key == "*" || k == key {
                    p.snoozed = true;
                    p.snoozed_at = now_unix();
                    p.snoozed_pids = p.items.iter().map(|it| it.pid).collect();
                }
            }
        });
        self.changed();
    }

    /// "Everything else: allowed" and blocks by host name do not go together: an address of that
    /// host not learned yet would pass. Such blocks must first become blocks by the addresses
    /// learned so far (`convert`), or "allowed" is refused with the list of them.
    pub fn set_fallback(&self, key: &str, fallback: Fallback, convert: bool) -> Result<(), String> {
        self.with(|s| {
            let p = s.store.programs.get_mut(key).ok_or("unknown program")?;
            let mut next = p.clone();
            next.fallback = fallback;
            let named = next.unsafe_name_blocks();
            if !named.is_empty() && !convert {
                return Err(format!("NAMED_BLOCKS:{}", named.join(", ")));
            }
            name_blocks_to_addresses(p, &named);
            p.fallback = fallback;
            p.fallback_source = Some(Source::User);
            p.fallback_at = Some(now_unix());
            self.save(s);
            Ok::<(), String>(())
        })?;
        self.sync();
        Ok(())
    }

    pub fn delete_rule(&self, key: &str, id: &str) -> Result<(), String> {
        self.with(|s| {
            let p = s.store.programs.get_mut(key).ok_or("unknown program")?;
            p.rules.retain(|r| r.id != id);
            self.save(s);
            Ok::<(), String>(())
        })?;
        self.sync();
        Ok(())
    }

    /// Forgets a program: all its rules and its "everything else" (asked again if it comes back).
    pub fn forget_program(&self, key: &str) -> Result<(), String> {
        self.with(|s| {
            s.store.programs.remove(key).ok_or("unknown program")?;
            s.pending.remove(key);
            self.save(s);
            Ok::<(), String>(())
        })?;
        log_line(&format!("program forgotten by the user: {key}"));
        self.sync();
        self.changed();
        Ok(())
    }

    pub fn make_permanent(&self, key: &str, id: &str) -> Result<(), String> {
        self.with(|s| {
            let p = s.store.programs.get_mut(key).ok_or("unknown program")?;
            let r = p.rules.iter_mut().find(|r| r.id == id).ok_or("unknown rule")?;
            r.expiry = Expiry::Never;
            self.save(s);
            Ok::<(), String>(())
        })?;
        self.sync();
        Ok(())
    }

    pub fn pause(&self, minutes: Option<u64>) {
        let until = minutes.map(|m| now_unix() + m * 60).unwrap_or(u64::MAX);
        self.with(|s| s.paused_until = Some(until));
        self.unprotect();
    }

    /// Ends a pause, or turns protection back on after the trial switched it off
    /// (starting a new trial if the user never confirmed).
    pub fn resume(&self) {
        let now = now_unix();
        self.with(|s| {
            s.paused_until = None;
            if !s.store.trial_confirmed && s.trial_ends.is_none() {
                s.trial_ends = Some(now + TRIAL.as_secs());
            }
            s.store.protection_on = true;
            self.save(s);
        });
        self.protect();
    }

    /// Turns protection off until the user turns it on again (also after a restart).
    pub fn turn_off(&self) {
        self.with(|s| {
            s.paused_until = None;
            s.trial_ends = None;
            s.store.protection_on = false;
            self.save(s);
        });
        self.unprotect();
    }

    /// Rules from an ESET export, already picked and simplified by the screen.
    pub fn import(&self, items: Vec<ImportItem>) -> Result<usize, String> {
        let added = self.with(|s| {
            let mut added = 0;
            for it in items {
                let mut path = expand_env(it.path.trim());
                if path.is_empty() || path.contains('%') || crate::rules::is_remote_path(&path) {
                    continue; // empty, an ESET-only variable such as %InstallDir%, or another computer's path
                }
                if path.eq_ignore_ascii_case("svchost.exe") {
                    let root = super::secure::windows_dir();
                    path = format!("{root}\\System32\\svchost.exe");
                }
                let addresses: Vec<String> = it
                    .addresses
                    .as_deref()
                    .unwrap_or("")
                    .split([',', ';', ' '])
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_string)
                    .collect();
                let ports = it.ports.filter(|p| !p.trim().is_empty());
                let proto = match it.proto.as_deref() {
                    Some("tcp") => Some(Proto::Tcp),
                    Some("udp") => Some(Proto::Udp),
                    _ => None,
                };
                let ids: Vec<String> = (0..addresses.len().max(1)).map(|_| s.store.new_rule_id()).collect();
                let prog = s.store.program_mut(&path, it.service.as_deref());
                if addresses.is_empty() && ports.is_none() {
                    // The whole program; a block decision wins over an allow one.
                    if !(prog.fallback == Fallback::Block && it.allow) {
                        prog.fallback = if it.allow { Fallback::Allow } else { Fallback::Block };
                        prog.fallback_source = Some(Source::Eset);
                        prog.fallback_at = Some(now_unix());
                    }
                    added += 1;
                    continue;
                }
                let targets: Vec<Target> = if addresses.is_empty() {
                    vec![Target { proto, ports: ports.clone(), ..Target::any() }]
                } else {
                    addresses
                        .iter()
                        .map(|a| Target { address: Some(a.clone()), proto, ports: ports.clone(), ..Target::any() })
                        .collect()
                };
                for (target, id) in targets.into_iter().zip(ids) {
                    if prog.rules.iter().any(|r| r.target == target && r.allow == it.allow) {
                        continue;
                    }
                    prog.rules.push(Rule {
                        id,
                        allow: it.allow,
                        target,
                        expiry: Expiry::Never,
                        source: Source::Eset,
                        seen_addresses: vec![],
                        seen_at: Default::default(),
                        inbound: false,
                        created: Some(now_unix()),
                    });
                    added += 1;
                }
            }
            self.save(s);
            added
        });
        self.sync();
        Ok(added)
    }

    /// Every permanent rule, as a file to keep or move to another computer.
    pub fn export(&self) -> serde_json::Value {
        self.with(|s| {
            let programs: Vec<Program> = s
                .store
                .programs
                .values()
                .map(|p| {
                    let mut p = p.clone();
                    // Temporary rules mean nothing on another day or computer.
                    p.rules.retain(|r| r.expiry == Expiry::Never);
                    p
                })
                .filter(|p| p.fallback != Fallback::Ask || !p.rules.is_empty())
                .collect();
            serde_json::json!({
                "format": "netveto-rules",
                "version": 1,
                "exported": now_unix(),
                "programs": programs,
            })
        })
    }

    /// Adds the rules of an exported file to ours. Rules we already have are skipped; a
    /// program's "everything else" is taken only where ours still asks.
    pub fn import_store(&self, v: &serde_json::Value) -> Result<usize, String> {
        // Files exported before the rename (2026-11-29) say "interactive-firewall-rules".
        if v["format"] != "netveto-rules" && v["format"] != "interactive-firewall-rules" {
            return Err(super::i18n::tx("This is not a rules file of this firewall", "זה לא קובץ חוקים של חומת האש הזו").into());
        }
        let programs: Vec<Program> =
            serde_json::from_value(v["programs"].clone()).map_err(|e| format!("{}: {e}", super::i18n::tx("The file is damaged", "הקובץ פגום")))?;
        let added = self.with(|s| {
            let mut added = 0;
            for p in programs {
                // A path on another computer is never imported (looking at it signs in there).
                if crate::rules::is_remote_path(&p.path) || p.seen_paths.iter().any(|x| crate::rules::is_remote_path(x)) {
                    continue;
                }
                let ids: Vec<String> = p.rules.iter().map(|_| s.store.new_rule_id()).collect();
                let mine = s.store.program_mut(&p.path, p.service.as_deref());
                if mine.fallback == Fallback::Ask && p.fallback != Fallback::Ask {
                    mine.fallback = p.fallback;
                    mine.fallback_source = p.fallback_source.clone();
                    mine.fallback_at = p.fallback_at;
                    added += 1;
                }
                for path in p.seen_paths {
                    if !mine.seen_paths.iter().any(|x| x.eq_ignore_ascii_case(&path)) {
                        mine.seen_paths.push(path);
                    }
                }
                for (mut r, id) in p.rules.into_iter().zip(ids) {
                    if r.expiry != Expiry::Never
                        || mine.rules.iter().any(|x| x.target == r.target && x.allow == r.allow && x.inbound == r.inbound)
                    {
                        continue;
                    }
                    r.id = id;
                    mine.rules.push(r);
                    added += 1;
                }
            }
            self.save(s);
            added
        });
        self.changed();
        self.sync();
        Ok(added)
    }

    pub fn confirm_trial(&self) {
        self.with(|s| {
            s.trial_ends = None;
            s.store.trial_confirmed = true;
            self.save(s);
        });
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let now = now_unix();
        self.with(|s| {
            let programs: Vec<serde_json::Value> = s
                .store
                .programs
                .iter()
                .map(|(key, p)| {
                    serde_json::json!({
                        "key": key,
                        "path": p.path,
                        "service": p.service,
                        "name": display_name(&p.path, p.service.as_deref()),
                        "fallback": p.fallback,
                        "fallbackSource": p.fallback_source,
                        "fallbackAt": p.fallback_at,
                        "byName": p.by_file_name(),
                        "seenPaths": p.seen_paths,
                        "rules": p.active_rules(now, self.boot).collect::<Vec<_>>(),
                        "waiting": s.pending.contains_key(key),
                        "installed": installed(p),
                    })
                })
                .collect();
            let temps: Vec<serde_json::Value> = s
                .store
                .programs
                .iter()
                .flat_map(|(key, p)| {
                    p.active_rules(now, self.boot).filter(|r| r.expiry != Expiry::Never).map(move |r| {
                        serde_json::json!({
                            "key": key,
                            "name": display_name(&p.path, p.service.as_deref()),
                            "path": p.path,
                            "service": p.service,
                            "rule": r,
                        })
                    })
                })
                .collect();
            let recent: Vec<&LogEntry> = s
                .log
                .iter()
                .filter(|e| !e.allowed && now.saturating_sub(e.last) <= RECENT_BLOCKED_WINDOW)
                .collect();
            serde_json::json!({
                "now": now,
                "version": env!("CARGO_PKG_VERSION"),
                "protecting": s.protecting,
                "protectionOn": s.store.protection_on,
                "pausedUntil": s.paused_until,
                "trialEnds": s.trial_ends,
                "error": s.last_error,
                // Shown while recent: a sign that Windows is not really blocking.
                "notEnforcing": s.not_enforcing.as_ref().filter(|(t, _)| s.protecting && now.saturating_sub(*t) < 300).map(|(_, n)| n.clone()),
                "alerts": s.alerts.iter().rev().collect::<Vec<_>>(),
                "keys": { "virustotal": super::settings::has("virustotal"), "anthropic": super::settings::has("anthropic") },
                "prefs": super::settings::prefs(),
                "onlyOurs": s.only_ours,
                "onlyOursActive": super::layer::is_on(),
                "onlyOursTrialEnds": s.only_ours_trial,
                "layerSkipped": s.layer_skipped,
                "layerError": s.layer_error,
                "promptMissing": s.prompt_missing,
                "promptFitSeq": s.prompt_fit_seq,
                "openPromptSeq": s.open_prompt_seq,
                "pending": s.pending.values().filter(|p| p.items.iter().any(|i| i.hold_until <= now)).map(|p| {
                    let mut v = serde_json::to_value(p).unwrap_or_default();
                    if let Some(items) = v["items"].as_array_mut() {
                        let shown: std::collections::HashSet<&str> = p.items.iter().filter(|i| i.hold_until <= now).map(|i| i.id.as_str()).collect();
                        items.retain(|i| i["id"].as_str().is_some_and(|id| shown.contains(id)));
                    }
                    let until = s.muted.get(&p.key).copied().filter(|t| *t > now);
                    v["muted"] = serde_json::json!(until.is_some());
                    v["mutedUntil"] = serde_json::json!(until.filter(|t| *t != u64::MAX));
                    v
                }).collect::<Vec<_>>(),
                "quiet": s.quiet_until.is_some_and(|t| t > now),
                "quietUntil": s.quiet_until.filter(|t| *t > now && *t != u64::MAX),
                "programs": programs,
                "temps": temps,
                "recentBlocked": recent,
            })
        })
    }

    /// What we know of one program's network use: counts kept over time, and from the recent
    /// log its main destinations.
    pub fn program_stats(&self, path: &str, service: Option<&str>) -> serde_json::Value {
        let key = program_key(path, service);
        self.with(|s| {
            let mut dest: HashMap<(String, u16, bool, bool), (u64, u64, String)> = HashMap::new();
            let mut since = u64::MAX;
            for e in s.log.iter() {
                since = since.min(e.first);
                if program_key(&e.path, e.service.as_deref()) != key {
                    continue;
                }
                let who = e.host.clone().unwrap_or_else(|| e.ip.clone());
                let d = dest.entry((who, e.port, e.inbound, e.allowed)).or_insert((0, 0, e.ip.clone()));
                d.0 += e.count as u64;
                d.1 = d.1.max(e.last);
            }
            let mut top: Vec<_> = dest.into_iter().collect();
            top.sort_by(|a, b| b.1 .0.cmp(&a.1 .0));
            let top: Vec<serde_json::Value> = top
                .into_iter()
                .take(12)
                .map(|((who, port, inbound, allowed), (count, last, ip))| {
                    serde_json::json!({ "who": who, "ip": ip, "port": port, "inbound": inbound, "allowed": allowed, "count": count, "last": last })
                })
                .collect();
            // Rules may be kept under the file name only (imported from ESET): that key is the
            // one the rules screen knows the program by.
            let by_name = program_key(crate::rules::file_name(path), service);
            let found_key = if s.store.programs.contains_key(&key) { key.clone() } else if s.store.programs.contains_key(&by_name) { by_name } else { key.clone() };
            let lookup = s.store.programs.get(&found_key);
            serde_json::json!({
                "ok": true,
                "now": now_unix(),
                "key": found_key,
                "name": display_name(path, service),
                "stats": s.stats.get(&key),
                "logSince": (since != u64::MAX).then_some(since),
                "destinations": top,
                "rules": lookup.map(|p| p.rules.len()).unwrap_or(0),
                "rulesOut": lookup.map(|p| p.rules.iter().filter(|r| !r.inbound).count()).unwrap_or(0),
                "rulesIn": lookup.map(|p| p.rules.iter().filter(|r| r.inbound).count()).unwrap_or(0),
                "fallback": lookup.map(|p| p.fallback),
                "known": lookup.is_some(),
                "waiting": s.pending.contains_key(&key) || s.pending.contains_key(&format!("in:{key}")),
            })
        })
    }

    pub fn log(&self) -> serde_json::Value {
        self.with(|s| serde_json::json!({ "now": now_unix(), "entries": s.log.iter().collect::<Vec<_>>() }))
    }
}

fn is_loopback(addr: &str) -> bool {
    addr.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// At most this many programs in the statistics (each new program file adds one; a flood of
/// made-up programs must not make the state too big to send).
const STATS_MAX: usize = 5000;
/// At most this many waiting programs, and rows per waiting program.
const PENDING_PROGRAMS_MAX: usize = 200;
const PENDING_ITEMS_MAX: usize = 60;

fn push_log(s: &mut State, e: LogEntry) {
    if s.stats.len() >= STATS_MAX && !s.stats.contains_key(&program_key(&e.path, e.service.as_deref())) {
        // The program seen longest ago makes room.
        if let Some(old) = s.stats.iter().min_by_key(|(_, v)| v.last).map(|(k, _)| k.clone()) {
            s.stats.remove(&old);
        }
    }
    let st = s.stats.entry(program_key(&e.path, e.service.as_deref())).or_default();
    if st.first == 0 {
        st.first = e.first;
    }
    st.last = e.last;
    match (e.inbound, e.allowed) {
        (false, true) => st.out_allowed += 1,
        (false, false) => st.out_blocked += 1,
        (true, true) => st.in_allowed += 1,
        (true, false) => st.in_blocked += 1,
    }
    s.stats_dirty = true;
    let key = format!("{}|{}|{}|{}|{:?}|{}|{}", e.path, e.service.as_deref().unwrap_or(""), e.ip, e.port, e.proto, e.allowed, e.inbound);
    if let Some(entry) = s.log.iter_mut().rev().take(200).find(|x| {
        format!("{}|{}|{}|{}|{:?}|{}|{}", x.path, x.service.as_deref().unwrap_or(""), x.ip, x.port, x.proto, x.allowed, x.inbound) == key
    }) {
        entry.count += 1;
        entry.last = e.last;
        entry.why = e.why;
        entry.why_kind = e.why_kind;
        if entry.host.is_none() {
            entry.host = e.host;
        }
        return;
    }
    s.log.push_back(e);
    while s.log.len() > LOG_SIZE {
        s.log.pop_front();
    }
}

/// Blocks by the given host names become blocks of the addresses learned for them (a name with
/// none learned yet is dropped: it was not blocking anything Windows knew).
fn name_blocks_to_addresses(p: &mut Program, names: &[String]) {
    p.rules.retain_mut(|r| {
        if r.allow || r.inbound || !r.target.host.as_ref().is_some_and(|h| names.contains(h)) {
            return true;
        }
        if r.seen_addresses.is_empty() {
            log_line(&format!("block of {:?} dropped: it could not hold, and no address was learned", r.target.host));
            return false;
        }
        r.target.address = Some(r.seen_addresses.join(","));
        r.target.host = None;
        r.seen_addresses.clear();
        true
    });
}

/// Whether the program is still on this computer: its file (any file seen, for a rule by file
/// name), or its service. Checked at most once a minute per program.
fn installed(p: &Program) -> bool {
    static SEEN: OnceLock<Mutex<HashMap<String, (bool, std::time::Instant)>>> = OnceLock::new();
    let key = format!("{}|{}", p.path, p.service.as_deref().unwrap_or(""));
    let cache = SEEN.get_or_init(Default::default);
    if let Some((v, t)) = cache.lock().ok().and_then(|c| c.get(&key).copied()) {
        if t.elapsed() < Duration::from_secs(60) {
            return v;
        }
    }
    let v = if let Some(svc) = &p.service {
        super::services::exists(svc)
    } else if p.path.eq_ignore_ascii_case("System") {
        true
    } else if p.by_file_name() {
        p.seen_paths.is_empty() || p.seen_paths.iter().any(|f| std::path::Path::new(f).exists())
    } else if p.path.starts_with('\\') {
        true // a device path, or another computer's (never looked at): not checked
    } else {
        std::path::Path::new(&p.path).exists()
    };
    if let Ok(mut c) = cache.lock() {
        c.insert(key, (v, std::time::Instant::now()));
    }
    v
}

fn our_rule_id(filter_name: &str) -> Option<String> {
    crate::rules::rule_id_in_filter_name(filter_name, fw::NAME_PREFIX)
}

fn p_name(path: &str, service: Option<&str>) -> String {
    display_name(path, service)
}

fn add_pending(s: &mut State, key: &str, path: &str, service: Option<&str>, mut item: PendingItem, now: u64) {
    // A flood of new programs (made up to fill the list) stops at a cap; they stay blocked.
    if !s.pending.contains_key(key) && s.pending.len() >= PENDING_PROGRAMS_MAX {
        return;
    }
    let known = s.store.programs.contains_key(key.trim_start_matches("in:"));
    let p = s.pending.entry(key.to_string()).or_insert_with(|| PendingProgram {
        key: key.to_string(),
        path: path.to_string(),
        service: service.map(str::to_string),
        name: display_name(path, service),
        known,
        first: now,
        items: vec![],
        inbound: key.starts_with("in:"),
        snoozed: false,
        snoozed_at: 0,
        snoozed_pids: vec![],
    });
    // A new attempt after "decide later" asks again: at once from a new process (curl run
    // again), and from the same one only after a few seconds (not its own retries).
    if p.snoozed && (now >= p.snoozed_at + 5 || !p.snoozed_pids.contains(&item.pid)) {
        log_line(&format!("asks again after being put off: {} ({}:{})", p.name, item.ip, item.port));
        p.snoozed = false;
    }
    // Same address, or same name, and same port: one row.
    let same = |it: &PendingItem| {
        it.port == item.port
            && it.proto == item.proto
            && (it.ip == item.ip || matches!((&it.host, &item.host), (Some(a), Some(b)) if a == b && !it.reverse_name && !item.reverse_name))
    };
    if let Some(it) = p.items.iter_mut().find(|it| same(it)) {
        it.count += 1;
        it.last = now;
        it.pid = item.pid;
        if (it.host.is_none() || it.reverse_name) && item.host.is_some() && !item.reverse_name {
            it.host = item.host;
            it.other_hosts = item.other_hosts;
            it.reverse_name = false;
        }
        return;
    }
    // Ids stay unique when old rows are dropped.
    let next = p.items.iter().filter_map(|it| it.id.trim_start_matches('i').parse::<u64>().ok()).max().unwrap_or(0) + 1;
    item.id = format!("i{next}");
    p.items.push(item);
    // A flood of destinations: the oldest rows go (they stay blocked; asked again if they return).
    if p.items.len() > PENDING_ITEMS_MAX {
        p.items.sort_by_key(|it| it.last);
        let extra = p.items.len() - PENDING_ITEMS_MAX;
        p.items.drain(..extra);
    }
}

/// Why a connection was allowed or blocked, in words: which rule, and who made it.
fn explain(p: &Program, a: &Attempt, v: &Verdict, now: u64, boot: u64) -> (&'static str, String) {
    let who = |src: Option<&Source>| match src {
        Some(Source::Eset) => super::i18n::tx(" (imported from ESET)", " (יובא מ-ESET)"),
        Some(Source::User) => super::i18n::tx(" (your decision)", " (החלטה שלך)"),
        Some(Source::Default) => super::i18n::tx(" (default)", " (ברירת מחדל)"),
        None => "",
    };
    for r in p.active_rules(now, boot).filter(|r| !r.inbound) {
        if r.target.matches(a) && (!r.allow || *v == Verdict::Allow) {
            let what = describe_target(&r.target);
            let verb = if r.allow { super::i18n::tx("Allows", "מתיר") } else { super::i18n::tx("Blocks", "חוסם") };
            let when = match r.expiry {
                Expiry::Never => String::new(),
                Expiry::UntilRestart { .. } => super::i18n::tx(", until restart", ", עד הפעלה מחדש").into(),
                Expiry::At { unix } => super::i18n::tf(", {n} more minutes", ", עוד {n} דקות", &[("n", &((unix.saturating_sub(now) + 59) / 60).to_string())]),
            };
            return ("rule", format!("{verb} {what}{when}{}", who(Some(&r.source))));
        }
    }
    match p.fallback {
        Fallback::Allow if p.rules.is_empty() => ("program", format!("{}{}", super::i18n::tx("The whole program is allowed", "כל התוכנה מותרת"), who(p.fallback_source.as_ref()))),
        Fallback::Allow => ("program", format!("{}{}", super::i18n::tx("Everything else is allowed", "כל השאר מותר"), who(p.fallback_source.as_ref()))),
        Fallback::Block if p.rules.is_empty() => ("program", format!("{}{}", super::i18n::tx("The whole program is blocked", "כל התוכנה חסומה"), who(p.fallback_source.as_ref()))),
        Fallback::Block => ("program", format!("{}{}", super::i18n::tx("Everything else is blocked", "כל השאר חסום"), who(p.fallback_source.as_ref()))),
        Fallback::Ask => ("default", super::i18n::tx("No rule: blocked until you decide", "אין חוק: חסום עד שתחליט").into()),
    }
}

pub fn describe_target(t: &Target) -> String {
    if t.is_any() {
        return super::i18n::tx("everything", "הכול").into();
    }
    let mut parts = vec![];
    if t.web {
        parts.push(super::i18n::tx("websites", "אתרים").to_string());
    }
    if let Some(h) = &t.host {
        parts.push(h.clone());
    }
    if let Some(a) = &t.address {
        parts.push(a.clone());
    }
    if let Some(p) = &t.ports {
        parts.push(format!("{} {p}", super::i18n::tx("port", "פורט")));
    }
    parts.join(" ")
}

/// A host rule allowed this attempt: remember the address so Windows Firewall lets it through.
fn learn_for_attempt(p: &mut Program, a: &Attempt, now: u64, boot: u64) -> bool {
    let ip = a.ip.to_string();
    let mut changed = false;
    for r in p.rules.iter_mut().filter(|r| r.expiry.active(now, boot)) {
        if r.target.host.is_some() && r.target.matches(a) {
            // Seen again: its week starts over.
            r.seen_at.insert(ip.clone(), now);
            if !r.seen_addresses.contains(&ip) {
                r.seen_addresses.push(ip.clone());
                changed = true;
            }
        }
    }
    changed
}

/// Whether a DNS answer was asked for by this program: its file, or one of the files seen for a
/// rule kept by file name. A Windows service's answers come from its svchost.
fn answer_is_from(p: &Program, a: &dns::Answer) -> bool {
    let Some(path) = a.path.as_deref() else { return false };
    if p.service.is_some() {
        return crate::rules::file_name(path).eq_ignore_ascii_case("svchost.exe");
    }
    p.path.eq_ignore_ascii_case(path) || p.seen_paths.iter().any(|x| x.eq_ignore_ascii_case(path))
}

/// New DNS answers for names that have host rules: add the addresses to those rules.
fn learn_addresses(store: &mut Store, answers: &[dns::Answer]) -> bool {
    let now = now_unix();
    let mut changed = false;
    for p in store.programs.values_mut() {
        // Which of the new answers this program asked for (decided before its rules change).
        let mine: Vec<&dns::Answer> = answers.iter().filter(|a| answer_is_from(p, a)).collect();
        if mine.is_empty() {
            continue;
        }
        for r in p.rules.iter_mut() {
            let Some(pattern) = &r.target.host else { continue };
            // Only answers this program asked for (see dns::names_for_program).
            for a in &mine {
                if crate::rules::host_matches(pattern, &a.name) {
                    for ip in &a.addresses {
                        let ip = ip.to_string();
                        r.seen_at.insert(ip.clone(), now);
                        if !r.seen_addresses.contains(&ip) {
                            r.seen_addresses.push(ip);
                            changed = true;
                        }
                    }
                }
            }
            if r.seen_addresses.len() > 64 {
                let extra = r.seen_addresses.len() - 64;
                for ip in r.seen_addresses.drain(..extra) {
                    r.seen_at.remove(&ip);
                }
            }
        }
    }
    changed
}

/// The Windows Firewall rules that express the store.
pub fn windows_rules(store: &Store, now: u64, boot: u64) -> Vec<FwRule> {
    let mut out = Vec::new();
    for p in store.programs.values() {
        if p.by_file_name() {
            // One copy of the program's rules per place it was seen running from.
            for (i, real) in p.seen_paths.iter().enumerate() {
                let mut copy = p.clone();
                copy.path = real.clone();
                copy.seen_paths.clear();
                let mut one = Store::default();
                one.programs.insert(format!("{i}"), copy);
                for mut r in windows_rules(&one, now, boot) {
                    r.name = format!("{} · {}", r.name, short_hash(real));
                    out.push(r);
                }
            }
            continue;
        }
        let base = |name: String, allow: bool, description: String| FwRule {
            name,
            description,
            app: p.path.clone(),
            service: p.service.clone(),
            allow,
            proto: None,
            remote_ports: None,
            remote_addresses: None,
            inbound: false,
            local_ports: None,
        };
        let who = display_name(&p.path, p.service.as_deref());
        if p.fallback == Fallback::Allow {
            let key = program_key(&p.path, p.service.as_deref());
            out.push(base(format!("{}{who} · all · {}", fw::NAME_PREFIX, short_hash(&key)), true, super::i18n::tx("Everything else: allowed", "כל השאר: מותר").into()));
        }
        for r in p.active_rules(now, boot).filter(|r| r.inbound) {
            // From outside: from that computer (or network), to this program's port.
            let name = format!("{}{who} · in · {}", fw::NAME_PREFIX, r.id);
            let desc = format!("{} {} {}", super::i18n::tx("Incoming:", "כניסה:"), if r.allow { super::i18n::tx("allowed", "מותר") } else { super::i18n::tx("blocked", "חסום") }, describe_target(&r.target));
            let protos: Vec<Option<u32>> = match (r.target.proto, &r.target.ports) {
                (Some(pr), _) => vec![Some(pr.number())],
                (None, Some(_)) => vec![Some(6), Some(17)],
                (None, None) => vec![None],
            };
            let many = protos.len() > 1;
            for (i, proto) in protos.into_iter().enumerate() {
                let mut fr = base(if many { format!("{name} · {}", i + 1) } else { name.clone() }, r.allow, desc.clone());
                fr.inbound = true;
                fr.proto = proto;
                fr.local_ports = r.target.ports.clone();
                fr.remote_addresses = r.target.address.clone();
                out.push(fr);
            }
        }
        for r in p.active_rules(now, boot).filter(|r| !r.inbound) {
            let name = format!("{}{who} · {}", fw::NAME_PREFIX, r.id);
            let desc = format!("{} {}", if r.allow { super::i18n::tx("Allowed", "מותר") } else { super::i18n::tx("Blocked", "חסום") }, describe_target(&r.target));
            let t = &r.target;
            let addresses = if t.host.is_some() {
                if r.seen_addresses.is_empty() {
                    continue; // no address known yet; the default block applies meanwhile
                }
                Some(r.seen_addresses.join(","))
            } else {
                t.address.clone()
            };
            let mut variants: Vec<(Option<u32>, Option<String>)> = Vec::new();
            if t.web {
                variants.push((Some(6), Some("80,443".into())));
                variants.push((Some(17), Some("443".into())));
            } else if let Some(p) = t.proto.filter(|p| !p.has_ports()) {
                variants.push((Some(p.number()), None));
            } else if let Some(ports) = &t.ports {
                match t.proto {
                    Some(pr) => variants.push((Some(pr.number()), Some(ports.clone()))),
                    None => {
                        variants.push((Some(6), Some(ports.clone())));
                        variants.push((Some(17), Some(ports.clone())));
                    }
                }
            } else {
                variants.push((t.proto.map(|p| p.number()), None));
            }
            let many = variants.len() > 1;
            for (i, (proto, ports)) in variants.into_iter().enumerate() {
                let mut fr = base(if many { format!("{name} · {}", i + 1) } else { name.clone() }, r.allow, desc.clone());
                fr.proto = proto;
                fr.remote_ports = ports;
                fr.remote_addresses = addresses.clone();
                out.push(fr);
            }
        }
    }
    out
}

/// Our own engine, for the checks the user asks for (CIRCL): HTTPS only.
fn own_rule() -> Option<FwRule> {
    let me = std::env::current_exe().ok()?.to_string_lossy().into_owned();
    Some(FwRule {
        name: format!("{}NetVeto · lookups", fw::NAME_PREFIX),
        description: super::i18n::tx("Checks you asked for (VirusTotal, Claude)", "בדיקות שביקשת (VirusTotal, Claude)").into(),
        app: me,
        service: None,
        allow: true,
        proto: Some(6),
        remote_ports: Some("443".into()),
        remote_addresses: None,
        inbound: false,
        local_ports: None,
    })
}

fn short_hash(s: &str) -> String {
    let mut h: u32 = 2166136261;
    for b in s.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    format!("{h:08x}")
}

fn bump(version: &(Mutex<u64>, std::sync::Condvar)) {
    let (lock, cv) = version;
    *lock.lock().unwrap_or_else(|p| p.into_inner()) += 1;
    cv.notify_all();
}

