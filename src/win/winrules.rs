//! The "all rules" screen: every rule in Windows Firewall, with where it came from and,
//! where it can be known, when it was added and by which program.
//!
//! Windows keeps no creation date per rule. Two partial sources instead:
//! - Windows Firewall's own change log (events 2004 / 2097 "rule added"), which keeps only
//!   recent history;
//! - our own note of when each rule was first seen, from the first time this screen was used.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use windows::core::w;

use super::events;
use super::fw::{self, NAME_PREFIX};

#[derive(Default, Serialize, Deserialize)]
struct Seen {
    /// When we first listed the rules at all: rules seen then already existed before.
    first_listing: u64,
    seen: BTreeMap<String, u64>,
}

fn seen_path() -> std::path::PathBuf {
    fw::data_dir().join("seen-windows-rules.json")
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

type Added = (HashMap<(String, String), (u64, String)>, Option<u64>);

/// `added_events`, read again at most once a minute (reading the log takes a while).
fn added_events_cached() -> Added {
    static CACHE: std::sync::Mutex<Option<(u64, Added)>> = std::sync::Mutex::new(None);
    let t = now();
    if let Some((at, a)) = CACHE.lock().ok().and_then(|c| c.clone()) {
        if t < at + 60 {
            return a;
        }
    }
    let a = added_events();
    if let Ok(mut c) = CACHE.lock() {
        *c = Some((t, a.clone()));
    }
    a
}

/// "rule added" events: (rule name, lowercase app) → (time, program that added it).
fn added_events() -> Added {
    let xmls = events::past(
        w!("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"),
        w!("*[System[(EventID=2004 or EventID=2097)]]"),
        5000,
    );
    let mut map = HashMap::new();
    let mut oldest = None;
    // Newest first: keep the newest add for each rule.
    for xml in &xmls {
        let Some(t) = events::time_created(xml) else { continue };
        oldest = Some(oldest.map_or(t, |o: u64| o.min(t)));
        let name = events::field(xml, "RuleName").unwrap_or_default();
        let app = events::field(xml, "ApplicationPath").unwrap_or_default().to_lowercase();
        let by = events::field(xml, "ModifyingApplication").unwrap_or_default();
        map.entry((name, app)).or_insert((t, by));
    }
    (map, oldest)
}

/// Where a rule came from, as the screen filters it.
fn source(r: &fw::WinRule, ours_now: &[String]) -> &'static str {
    if r.name.starts_with(NAME_PREFIX) || r.group_raw == fw::GROUP {
        return if ours_now.iter().any(|n| *n == r.name) { "ours" } else { "leftover" };
    }
    if !r.package.is_empty() || r.group_raw.starts_with("@{") {
        return "store";
    }
    if r.group_raw.starts_with('@') {
        return "windows";
    }
    "program"
}

static LIST: std::sync::Mutex<Option<(std::time::Instant, serde_json::Value)>> = std::sync::Mutex::new(None);

/// Forget the kept list (after we changed a rule).
pub fn invalidate() {
    if let Ok(mut l) = LIST.lock() {
        *l = None;
    }
}

/// `list_fresh`, kept for 30 seconds: reading every rule from Windows takes a while.
pub fn list() -> serde_json::Value {
    if let Some((at, v)) = LIST.lock().ok().and_then(|l| l.clone()) {
        if at.elapsed() < std::time::Duration::from_secs(30) {
            return v;
        }
    }
    let v = list_fresh();
    if v["ok"] == true {
        if let Ok(mut l) = LIST.lock() {
            *l = Some((std::time::Instant::now(), v.clone()));
        }
    }
    v
}

fn list_fresh() -> serde_json::Value {
    let (rules, ours_now) = match fw::list_windows_rules() {
        Ok(x) => x,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }),
    };
    let t = now();
    let mut seen: Seen = std::fs::read_to_string(seen_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if seen.first_listing == 0 {
        seen.first_listing = t;
    }
    for r in &rules {
        seen.seen.entry(r.key.clone()).or_insert(t);
    }
    let _ = std::fs::write(seen_path(), serde_json::to_string(&seen).unwrap_or_default());
    let (added, log_from) = added_events_cached();
    let disabled = fw::disabled_by_us();
    // By name alone, for events whose program path is written differently.
    let mut by_name: HashMap<&str, &(u64, String)> = HashMap::new();
    for ((n, _), v) in &added {
        by_name.entry(n.as_str()).or_insert(v);
    }
    let out: Vec<serde_json::Value> = rules
        .iter()
        // Our current rules are shown from our own list, with their full meaning.
        .filter(|r| source(r, &ours_now) != "ours")
        .map(|r| {
            let ev = added
                .get(&(r.name.clone(), r.app.to_lowercase()))
                .or_else(|| by_name.get(r.name.as_str()).copied());
            let first_seen = seen.seen.get(&r.key).copied().unwrap_or(t);
            serde_json::json!({
                "rule": r,
                "source": source(r, &ours_now),
                "addedAt": ev.map(|e| e.0),
                "addedBy": ev.map(|e| e.1.clone()),
                // Seen at the very first listing: it was there before we started looking.
                "firstSeen": if first_seen <= seen.first_listing + 60 { None } else { Some(first_seen) },
                "disabledByUs": disabled.contains(&r.key),
            })
        })
        .collect();
    // When each of our current rules was added (Windows' log), for choices made before we kept
    // their dates.
    let ours_added: HashMap<&str, u64> = rules
        .iter()
        .filter(|r| source(r, &ours_now) == "ours")
        .filter_map(|r| by_name.get(r.name.as_str()).map(|e| (r.name.as_str(), e.0)))
        .collect();
    serde_json::json!({
        "ok": true,
        "now": t,
        "rules": out,
        "oursAdded": ours_added,
        "watchingSince": seen.first_listing,
        "logFrom": log_from,
    })
}

pub fn change(body: &str) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let key = v["key"].as_str().unwrap_or("");
    let enabled = v["enabled"].as_bool().unwrap_or(true);
    let remove = v["remove"].as_bool().unwrap_or(false);
    invalidate();
    match fw::change_windows_rule(key, enabled, remove) {
        Ok(name) => {
            super::engine::log_line(&format!(
                "windows rule {}: {name}",
                if remove { "removed" } else if enabled { "turned on" } else { "turned off" }
            ));
            serde_json::json!({ "ok": true })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e }),
    }
}
