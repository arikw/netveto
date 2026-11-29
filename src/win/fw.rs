//! Windows Defender Firewall, through its COM interface (INetFwPolicy2).
//!
//! All calls happen on one worker thread (`FwWorker`), which owns the COM objects. The engine
//! sends it the complete list of rules it wants; the worker adds, changes and removes rules in
//! our group so Windows matches that list.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Sender};

use serde::{Deserialize, Serialize};
use windows::core::{Interface, BSTR};
use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION, NET_FW_ACTION_ALLOW,
    NET_FW_ACTION_BLOCK, NET_FW_PROFILE2_ALL, NET_FW_PROFILE_TYPE2, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};

pub const GROUP: &str = "NetVeto";
/// Every rule we create starts with this, so they are easy to find and clean up.
pub const NAME_PREFIX: &str = "NetVeto ";
const PROFILES: [i32; 3] = [1, 2, 4]; // domain, private, public
const ANY_PROTOCOL: i32 = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FwRule {
    pub name: String,
    pub description: String,
    pub app: String,
    pub service: Option<String>,
    pub allow: bool,
    /// 6 = TCP, 17 = UDP, None = any.
    pub proto: Option<u32>,
    pub remote_ports: Option<String>,
    pub remote_addresses: Option<String>,
    /// From outside to this computer; `local_ports` is the port here.
    #[serde(default)]
    pub inbound: bool,
    #[serde(default)]
    pub local_ports: Option<String>,
}

/// Firewall settings before we changed them, per profile (domain, private, public).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedState {
    pub enabled: Vec<bool>,
    pub outbound_block: Vec<bool>,
    /// Windows' own "allow this app?" question turned off (we ask instead).
    #[serde(default)]
    pub notify_off: Vec<bool>,
}

pub fn data_dir() -> PathBuf {
    let base = super::secure::program_data();
    let dir = base.join("NetVeto");
    // Once per process: only SYSTEM and Administrators may write here (see secure.rs).
    static SECURED: std::sync::Once = std::sync::Once::new();
    SECURED.call_once(|| super::secure::secure_data_dir(&dir));
    migrate_old_name(&base.join("InteractiveFirewall"), &dir);
    dir
}

/// Once: rules, settings and keys from before the rename (the folder was "InteractiveFirewall"
/// until 2026-11-29) are copied over. Files already in the new folder are kept as they are; the
/// old folder is left for the user to delete.
fn migrate_old_name(old: &std::path::Path, new: &std::path::Path) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let marker = new.join("moved-from-InteractiveFirewall.txt");
        if marker.exists() || !old.is_dir() {
            return;
        }
        let Ok(entries) = std::fs::read_dir(old) else { return };
        let mut copied = vec![];
        for e in entries.flatten() {
            let (from, to) = (e.path(), new.join(e.file_name()));
            // Only what SYSTEM or Administrators wrote: a user could have planted files there.
            if from.is_file() && super::secure::trusted_file(&from) && !to.exists() && std::fs::copy(&from, &to).is_ok() {
                if e.file_name() == "keys.json" {
                    // The folder lets Users read; the keys stay for SYSTEM and Administrators only.
                    super::settings::protect(&to);
                }
                copied.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        let _ = std::fs::write(&marker, format!("Copied from {}: {}\n", old.display(), copied.join(", ")));
    });
}

fn saved_state_path() -> PathBuf {
    data_dir().join("saved-firewall-state.json")
}
fn applied_path() -> PathBuf {
    data_dir().join("applied-rules.json")
}

struct Fw {
    policy: INetFwPolicy2,
}

impl Fw {
    fn open() -> windows::core::Result<Self> {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?;
            Ok(Self { policy })
        }
    }

    fn state(&self) -> windows::core::Result<SavedState> {
        let mut s = SavedState { enabled: vec![], outbound_block: vec![], notify_off: vec![] };
        for p in PROFILES {
            unsafe {
                s.enabled.push(self.policy.get_FirewallEnabled(NET_FW_PROFILE_TYPE2(p))?.as_bool());
                s.outbound_block.push(
                    self.policy.get_DefaultOutboundAction(NET_FW_PROFILE_TYPE2(p))? == NET_FW_ACTION_BLOCK,
                );
                s.notify_off.push(self.policy.get_NotificationsDisabled(NET_FW_PROFILE_TYPE2(p))?.as_bool());
            }
        }
        Ok(s)
    }

    fn apply_state(&self, s: &SavedState) -> windows::core::Result<()> {
        for (i, p) in PROFILES.iter().enumerate() {
            let profile = NET_FW_PROFILE_TYPE2(*p);
            let action: NET_FW_ACTION =
                if s.outbound_block[i] { NET_FW_ACTION_BLOCK } else { NET_FW_ACTION_ALLOW };
            unsafe {
                self.policy.put_DefaultOutboundAction(profile, action)?;
                self.policy.put_FirewallEnabled(profile, if s.enabled[i] { VARIANT_TRUE } else { VARIANT_FALSE })?;
                if let Some(off) = s.notify_off.get(i) {
                    self.policy.put_NotificationsDisabled(profile, if *off { VARIANT_TRUE } else { VARIANT_FALSE })?;
                }
            }
        }
        Ok(())
    }

    fn exists(&self, name: &str) -> bool {
        unsafe { self.policy.Rules().and_then(|r| r.Item(&BSTR::from(name))).is_ok() }
    }

    fn remove(&self, name: &str) {
        unsafe {
            if let Ok(rules) = self.policy.Rules() {
                let _ = rules.Remove(&BSTR::from(name));
            }
        }
    }

    fn add(&self, r: &FwRule) -> windows::core::Result<()> {
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(r.name.as_str()))?;
            rule.SetDescription(&BSTR::from(r.description.as_str()))?;
            rule.SetGrouping(&BSTR::from(GROUP))?;
            if r.app.eq_ignore_ascii_case("System") {
                rule.SetApplicationName(&BSTR::from("System"))?;
            } else {
                rule.SetApplicationName(&BSTR::from(r.app.as_str()))?;
            }
            if let Some(s) = &r.service {
                rule.SetServiceName(&BSTR::from(s.as_str()))?;
            }
            rule.SetDirection(if r.inbound { windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIR_IN } else { NET_FW_RULE_DIR_OUT })?;
            rule.SetProtocol(r.proto.map(|p| p as i32).unwrap_or(ANY_PROTOCOL))?;
            if let Some(ports) = &r.local_ports {
                rule.SetLocalPorts(&BSTR::from(ports.as_str()))?;
            }
            if let Some(ports) = &r.remote_ports {
                rule.SetRemotePorts(&BSTR::from(ports.as_str()))?;
            }
            if let Some(addrs) = &r.remote_addresses {
                rule.SetRemoteAddresses(&BSTR::from(addrs.as_str()))?;
            }
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetAction(if r.allow { NET_FW_ACTION_ALLOW } else { NET_FW_ACTION_BLOCK })?;
            rule.SetEnabled(VARIANT_TRUE)?;
            self.policy.Rules()?.Add(&rule)?;
        }
        Ok(())
    }
}

enum Command {
    /// Turn the firewall on with outbound blocked by default (saving what was there first).
    Protect,
    /// Put back what `Protect` saved and remove every rule of ours.
    Restore,
    Sync(Vec<FwRule>),
    /// Replies once every earlier command has run.
    Flush(Sender<()>),
    /// Reads the firewall settings and puts back any of our rules someone removed.
    /// Replies (settings, names of rules that had to be put back).
    Check(Sender<(Option<SavedState>, Vec<String>)>),
}

/// Handle to the worker thread.
#[derive(Clone)]
pub struct FwWorker {
    tx: Sender<Command>,
}

pub type ErrorSink = Box<dyn Fn(String) + Send>;

impl FwWorker {
    pub fn start(on_error: ErrorSink) -> Self {
        let (tx, rx) = channel::<Command>();
        std::thread::spawn(move || {
            let fw = match Fw::open() {
                Ok(fw) => fw,
                Err(e) => {
                    on_error(format!("Windows Firewall could not be opened: {e}"));
                    return;
                }
            };
            let mut applied: BTreeMap<String, FwRule> = std::fs::read_to_string(applied_path())
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            let save_applied = |applied: &BTreeMap<String, FwRule>| {
                if let Ok(s) = serde_json::to_string_pretty(applied) {
                    let _ = std::fs::write(applied_path(), s);
                }
            };
            for cmd in rx {
                match cmd {
                    Command::Protect => {
                        // A saved state from a run that did not exit cleanly is the real original.
                        if !saved_state_path().exists() {
                            match fw.state() {
                                Ok(s) => {
                                    let _ = std::fs::write(
                                        saved_state_path(),
                                        serde_json::to_string_pretty(&s).unwrap_or_default(),
                                    );
                                }
                                Err(e) => on_error(format!("reading firewall state failed: {e}")),
                            }
                        }
                        // Saved by an older version, before we also turned off Windows' own
                        // question: add what that setting was, so it is put back too.
                        if let Some(mut saved) = std::fs::read_to_string(saved_state_path())
                            .ok()
                            .and_then(|t| serde_json::from_str::<SavedState>(&t).ok())
                            .filter(|s| s.notify_off.is_empty())
                        {
                            if let Ok(now) = fw.state() {
                                saved.notify_off = now.notify_off;
                                let _ = std::fs::write(saved_state_path(), serde_json::to_string_pretty(&saved).unwrap_or_default());
                            }
                        }
                        let on = SavedState { enabled: vec![true; 3], outbound_block: vec![true; 3], notify_off: vec![true; 3] };
                        if let Err(e) = fw.apply_state(&on) {
                            on_error(format!("turning on blocking failed: {e}"));
                        }
                        // Check that Windows really took it (another firewall product, or a
                        // group policy, can keep it from doing so).
                        match fw.state() {
                            Ok(now) if now.enabled.iter().all(|e| *e) && now.outbound_block.iter().all(|b| *b) => {}
                            Ok(_) => on_error(
                                super::i18n::tx("Windows Firewall did not switch to blocking. ESET's firewall (or another product) may still be active and managing it.", "חומת האש של Windows לא עברה לחסימה. ייתכן שחומת האש של ESET (או מוצר אחר) עדיין פעילה ומנהלת אותה.").into(),
                            ),
                            Err(e) => on_error(format!("reading firewall state failed: {e}")),
                        }
                    }
                    Command::Restore => {
                        restore_with(&fw, &mut applied);
                        save_applied(&applied);
                    }
                    Command::Sync(desired) => {
                        let wanted: BTreeMap<String, FwRule> =
                            desired.into_iter().map(|r| (r.name.clone(), r)).collect();
                        let stale: Vec<String> = applied
                            .iter()
                            .filter(|(n, r)| wanted.get(*n) != Some(*r))
                            .map(|(n, _)| n.clone())
                            .collect();
                        for name in stale {
                            fw.remove(&name);
                            applied.remove(&name);
                        }
                        for (name, rule) in wanted {
                            if applied.contains_key(&name) {
                                continue;
                            }
                            match fw.add(&rule) {
                                Ok(()) => {
                                    applied.insert(name, rule);
                                }
                                Err(e) => on_error(format!("adding rule '{name}' failed: {e}")),
                            }
                        }
                        save_applied(&applied);
                    }
                    Command::Flush(done) => {
                        let _ = done.send(());
                    }
                    Command::Check(reply) => {
                        let mut readded = Vec::new();
                        for (name, rule) in &applied {
                            if !fw.exists(name) && fw.add(rule).is_ok() {
                                readded.push(name.clone());
                            }
                        }
                        let _ = reply.send((fw.state().ok(), readded));
                    }
                }
            }
        });
        Self { tx }
    }

    pub fn protect(&self) {
        let _ = self.tx.send(Command::Protect);
    }
    pub fn restore(&self) {
        let _ = self.tx.send(Command::Restore);
    }
    pub fn sync(&self, rules: Vec<FwRule>) {
        let _ = self.tx.send(Command::Sync(rules));
    }
    /// See `Command::Check`. None if the worker does not answer in time.
    pub fn check(&self) -> Option<(Option<SavedState>, Vec<String>)> {
        let (tx, rx) = channel();
        let _ = self.tx.send(Command::Check(tx));
        rx.recv_timeout(std::time::Duration::from_secs(20)).ok()
    }

    /// Waits until every command sent before this one has run.
    pub fn flush(&self) {
        let (tx, rx) = channel();
        let _ = self.tx.send(Command::Flush(tx));
        let _ = rx.recv_timeout(std::time::Duration::from_secs(20));
    }
}

fn restore_with(fw: &Fw, applied: &mut BTreeMap<String, FwRule>) {
    for name in applied.keys() {
        fw.remove(name);
    }
    applied.clear();
    if let Some(saved) = std::fs::read_to_string(saved_state_path())
        .ok()
        .and_then(|s| serde_json::from_str::<SavedState>(&s).ok())
    {
        if fw.apply_state(&saved).is_ok() {
            let _ = std::fs::remove_file(saved_state_path());
        }
    }
}

/// For `netveto-engine --restore`: undo everything without starting the engine.
pub fn restore_now() -> Result<(), String> {
    let fw = Fw::open().map_err(|e| format!("Windows Firewall could not be opened: {e}"))?;
    let mut applied: BTreeMap<String, FwRule> = std::fs::read_to_string(applied_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    restore_with(&fw, &mut applied);
    let _ = std::fs::write(applied_path(), "{}");
    Ok(())
}

// ------------------------------------------------------------------ every rule in Windows Firewall

/// A rule as Windows Firewall has it (ours or anyone's).
#[derive(Clone, Debug, Serialize)]
pub struct WinRule {
    /// Stable id made from the rule's contents (Windows gives the COM side no id).
    pub key: String,
    pub name: String,
    pub description: String,
    /// Group as stored (`@FirewallAPI.dll,-25000` for Windows' own) and as shown.
    pub group_raw: String,
    pub group: String,
    pub app: String,
    pub service: String,
    /// Store app (package SID), if any.
    pub package: String,
    pub outbound: bool,
    pub allow: bool,
    pub enabled: bool,
    pub proto: i32,
    pub local_ports: String,
    pub remote_ports: String,
    pub remote_addresses: String,
    /// 1 domain, 2 private, 4 public.
    pub profiles: i32,
}

fn fnv(text: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// `@FirewallAPI.dll,-25000` → the text it points to.
fn indirect(text: &str) -> String {
    if !text.starts_with('@') {
        return text.to_string();
    }
    // Hundreds of rules share a few dozen of these; looking one up loads a DLL's resources.
    static MEMO: std::sync::Mutex<Option<std::collections::HashMap<String, String>>> = std::sync::Mutex::new(None);
    if let Some(hit) = MEMO.lock().ok().and_then(|m| m.as_ref().and_then(|m| m.get(text).cloned())) {
        return hit;
    }
    let resolved = resolve_indirect(text);
    if let Ok(mut m) = MEMO.lock() {
        m.get_or_insert_with(Default::default).insert(text.to_string(), resolved.clone());
    }
    resolved
}

fn resolve_indirect(text: &str) -> String {
    let src: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = vec![0u16; 512];
    unsafe {
        if windows::Win32::UI::Shell::SHLoadIndirectString(windows::core::PCWSTR(src.as_ptr()), &mut out, None).is_ok() {
            let len = out.iter().position(|&c| c == 0).unwrap_or(0);
            return String::from_utf16_lossy(&out[..len]);
        }
    }
    text.to_string()
}

unsafe fn read_rule(rule: &INetFwRule) -> WinRule {
    use windows::Win32::NetworkManagement::WindowsFirewall::INetFwRule3;
    let s = |r: windows::core::Result<BSTR>| r.map(|b| b.to_string()).unwrap_or_default();
    let name_raw = s(rule.Name());
    let group_raw = s(rule.Grouping());
    let package = rule.cast::<INetFwRule3>().ok().map(|r3| s(r3.LocalAppPackageId())).unwrap_or_default();
    let mut r = WinRule {
        key: String::new(),
        name: indirect(&name_raw),
        description: indirect(&s(rule.Description())),
        group: indirect(&group_raw),
        group_raw,
        app: s(rule.ApplicationName()),
        service: s(rule.ServiceName()),
        package,
        outbound: rule.Direction().map(|d| d == NET_FW_RULE_DIR_OUT).unwrap_or(false),
        allow: rule.Action().map(|a| a == NET_FW_ACTION_ALLOW).unwrap_or(false),
        enabled: rule.Enabled().map(|e| e.as_bool()).unwrap_or(false),
        proto: rule.Protocol().unwrap_or(ANY_PROTOCOL),
        local_ports: s(rule.LocalPorts()),
        remote_ports: s(rule.RemotePorts()),
        remote_addresses: s(rule.RemoteAddresses()),
        profiles: rule.Profiles().unwrap_or(0),
    };
    r.key = fnv(&format!(
        "{name_raw}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        r.group_raw, r.app.to_lowercase(), r.service.to_lowercase(), r.package, r.outbound, r.allow, r.proto,
        r.local_ports, r.remote_ports, r.remote_addresses, r.profiles, s(rule.LocalAddresses())
    ));
    r
}

/// Calls `f` for every rule in Windows Firewall.
fn each_rule(fw: &Fw, mut f: impl FnMut(&INetFwRule)) -> windows::core::Result<()> {
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::{VariantClear, VARIANT};
    unsafe {
        let en: IEnumVARIANT = fw.policy.Rules()?._NewEnum()?.cast()?;
        loop {
            let mut v = [VARIANT::default()];
            let mut got = 0u32;
            let _ = en.Next(&mut v, &mut got);
            if got == 0 {
                break;
            }
            let disp = &v[0].Anonymous.Anonymous.Anonymous.pdispVal;
            if let Some(d) = disp.as_ref() {
                if let Ok(rule) = d.cast::<INetFwRule>() {
                    f(&rule);
                }
            }
            let _ = VariantClear(&mut v[0]);
        }
    }
    Ok(())
}

/// Every rule in Windows Firewall, and the names of the rules we keep there now.
pub fn list_windows_rules() -> Result<(Vec<WinRule>, Vec<String>), String> {
    let fw = Fw::open().map_err(|e| format!("Windows Firewall could not be opened: {e}"))?;
    let mut out = Vec::new();
    each_rule(&fw, |r| out.push(unsafe { read_rule(r) })).map_err(|e| format!("reading the rules failed: {e}"))?;
    let applied: BTreeMap<String, FwRule> =
        std::fs::read_to_string(applied_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    Ok((out, applied.into_keys().collect()))
}

/// Rules of others that we turned off (key → name), so the uninstaller turns them back on.
fn disabled_path() -> PathBuf {
    data_dir().join("disabled-windows-rules.json")
}

/// Turns a rule on or off (`remove`: deletes it; only offered for leftovers of ours).
pub fn change_windows_rule(key: &str, enabled: bool, remove: bool) -> Result<String, String> {
    let fw = Fw::open().map_err(|e| format!("Windows Firewall could not be opened: {e}"))?;
    let mut found: Option<(INetFwRule, WinRule)> = None;
    each_rule(&fw, |r| {
        if found.is_none() {
            let w = unsafe { read_rule(r) };
            if w.key == key {
                found = Some((r.clone(), w));
            }
        }
    })
    .map_err(|e| e.to_string())?;
    let Some((rule, info)) = found else { return Err(super::i18n::tx("The rule is no longer in Windows Firewall", "החוק כבר לא נמצא בחומת האש של Windows").into()) };
    unsafe {
        if remove {
            if !info.name.starts_with(NAME_PREFIX) {
                return Err(super::i18n::tx("Only leftovers of our own program are deleted here", "מוחקים כאן רק שאריות של התוכנה שלנו").into());
            }
            let name = rule.Name().map_err(|e| e.to_string())?;
            fw.policy.Rules().and_then(|r| r.Remove(&name)).map_err(|e| e.to_string())?;
            return Ok(info.name);
        }
        rule.SetEnabled(if enabled { VARIANT_TRUE } else { VARIANT_FALSE }).map_err(|e| e.to_string())?;
    }
    let mut disabled: BTreeMap<String, String> =
        std::fs::read_to_string(disabled_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if enabled {
        disabled.remove(key);
    } else {
        disabled.insert(key.to_string(), info.name.clone());
    }
    let _ = std::fs::write(disabled_path(), serde_json::to_string_pretty(&disabled).unwrap_or_default());
    Ok(info.name)
}

/// Keys of other rules we turned off.
pub fn disabled_by_us() -> Vec<String> {
    let m: BTreeMap<String, String> =
        std::fs::read_to_string(disabled_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    m.into_keys().collect()
}

/// For the uninstaller: turn back on every rule of others that we turned off.
pub fn reenable_disabled() {
    let keys = disabled_by_us();
    if keys.is_empty() {
        return;
    }
    if let Ok(fw) = Fw::open() {
        let _ = each_rule(&fw, |rule| {
            let w = unsafe { read_rule(rule) };
            if keys.contains(&w.key) {
                let _ = unsafe { rule.SetEnabled(VARIANT_TRUE) };
            }
        });
    }
    let _ = std::fs::remove_file(disabled_path());
}

/// Rules every Windows needs to get an address and find the router (Core Networking).
fn essential(r: &WinRule) -> bool {
    r.group_raw.contains(",-25000") || r.group.eq_ignore_ascii_case("Core Networking")
}

/// Turns off every enabled allow rule of others in one direction (but the essential ones).
/// Returns how many. They are turned back on by the uninstaller.
pub fn disable_others(inbound: bool) -> Result<usize, String> {
    let fw = Fw::open().map_err(|e| format!("Windows Firewall could not be opened: {e}"))?;
    let mut disabled: BTreeMap<String, String> =
        std::fs::read_to_string(disabled_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut n = 0;
    each_rule(&fw, |rule| {
        let w = unsafe { read_rule(rule) };
        let ours = w.name.starts_with(NAME_PREFIX) || w.group_raw == GROUP;
        if !ours && w.enabled && w.allow && w.outbound != inbound && !essential(&w) {
            if unsafe { rule.SetEnabled(VARIANT_FALSE) }.is_ok() {
                disabled.insert(w.key.clone(), w.name.clone());
                n += 1;
            }
        }
    })
    .map_err(|e| e.to_string())?;
    let _ = std::fs::write(disabled_path(), serde_json::to_string_pretty(&disabled).unwrap_or_default());
    Ok(n)
}
