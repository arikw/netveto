//! "Explain to me": asks Claude what a program is and why it goes to the network, in plain
//! the user's language, from what we know of it here (name, Windows' own description, publisher, signature,
//! main destinations). Sent only when the user presses the button, with the user's key.
//! The user's own folder name is taken out of paths before sending. Answers are kept per
//! program (and its file version) so the same question is not paid for twice.
//!
//! Raw HTTPS to the Messages API: there is no official Claude SDK for Rust.

use super::engine::Engine;

const MODEL: &str = "claude-opus-5-5";

fn cache_path() -> std::path::PathBuf {
    super::fw::data_dir().join("explain-cache.json")
}

/// C:\Users\<name>\... -> %USERPROFILE%\...
fn private_path(path: &str) -> String {
    let lower = path.to_lowercase();
    if let Some(rest) = lower.strip_prefix("c:\\users\\") {
        if let Some(i) = rest.find('\\') {
            return format!("%USERPROFILE%{}", &path["c:\\users\\".len() + i..]);
        }
    }
    path.to_string()
}

pub fn explain(engine: &Engine, path: &str, service: Option<&str>, name: &str, refresh: bool) -> serde_json::Value {
    let [company, product, description, version] = super::services::version_info(path);
    // One explanation per program version and language (English ones are kept apart from Hebrew).
    let lang = if super::i18n::is_hebrew() { "" } else { "|en" };
    let key = format!("{}|{}|{}{lang}", path.to_lowercase(), service.unwrap_or(""), version.clone().unwrap_or_default());
    let mut cache: serde_json::Map<String, serde_json::Value> =
        std::fs::read_to_string(cache_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    if !refresh {
        if let Some(hit) = cache.get(&key) {
            let mut v = hit.clone();
            v["cached"] = serde_json::json!(true);
            return v;
        }
    }
    let Some(api_key) = super::settings::get("anthropic") else {
        return serde_json::json!({ "ok": false, "needKey": true, "error": super::i18n::tx("A Claude key is needed (in Settings)", "צריך מפתח של Claude (במסך ההגדרות)") });
    };

    // What we know, as plain facts for the model.
    let sig = super::reputation::info(path);
    let stats = engine.program_stats(path, service);
    let dests: Vec<String> = stats["destinations"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(10)
                .map(|d| {
                    format!(
                        "{} {} port {} ({} times, {})",
                        if d["inbound"] == true { "from" } else { "to" },
                        d["who"].as_str().unwrap_or(""),
                        d["port"],
                        d["count"],
                        if d["allowed"] == true { "allowed" } else { "blocked" }
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let mut facts = vec![format!("Program name shown to the user: {name}"), format!("File: {}", private_path(path))];
    if let Some(s) = service {
        facts.push(format!("Windows service (inside svchost.exe): {s}"));
        if let Some(d) = super::services::description(s) {
            facts.push(format!("Windows' description of the service: {d}"));
        }
    }
    for (label, v) in [("Company", &company), ("Product", &product), ("File description", &description), ("Version", &version)] {
        if let Some(v) = v {
            facts.push(format!("{label}: {v}"));
        }
    }
    facts.push(match (sig.signature, &sig.signer) {
        ("signed", Some(who)) => format!("Digitally signed by: {who}"),
        ("signed", None) => "Digitally signed".into(),
        ("invalid", _) => "Has a digital signature that does not verify".into(),
        _ => "Not digitally signed".into(),
    });
    if !dests.is_empty() {
        facts.push(format!("Recent network connections:\n- {}", dests.join("\n- ")));
    }

    let system = format!("You help someone deciding, in a firewall, whether a program on their Windows computer may use the network. \
        Answer in {}, in plain words for a non-expert, in at most 6 short sentences: what the program (or Windows service) is, \
        why it typically connects to the network, what the listed destinations probably are, and whether allowing it is usually \
        needed, harmless, or worth blocking. If the facts are not enough to tell, say so instead of guessing. No headings, no lists.",
        if super::i18n::is_hebrew() { "Hebrew" } else { "English" });
    let body = serde_json::json!({
        "model": MODEL,
        "max_tokens": 4000,
        "output_config": { "effort": "low" },
        // If a safety classifier declines, the API retries on a suitable model by itself.
        "fallbacks": "default",
        "system": system,
        "messages": [{ "role": "user", "content": facts.join("\n") }],
    });
    let headers = [
        format!("x-api-key: {api_key}"),
        "anthropic-version: 2026-10-21".to_string(),
        "anthropic-beta: server-side-fallback-2026-07-01".to_string(),
        "content-type: application/json".to_string(),
    ];
    let answer = match super::reputation::https("POST", "api.anthropic.com", "/v1/messages", &headers, Some(&body.to_string()), 90000) {
        Ok((200, text)) => {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            if v["stop_reason"] == "refusal" {
                return serde_json::json!({ "ok": false, "error": super::i18n::tx("Claude declined to answer this.", "Claude סירב לענות על זה.") });
            }
            let out: String = v["content"]
                .as_array()
                .map(|blocks| blocks.iter().filter(|b| b["type"] == "text").filter_map(|b| b["text"].as_str()).collect::<Vec<_>>().join("\n"))
                .unwrap_or_default();
            if out.trim().is_empty() {
                return serde_json::json!({ "ok": false, "error": super::i18n::tx("No answer came.", "לא התקבלה תשובה.") });
            }
            serde_json::json!({ "ok": true, "text": out.trim(), "at": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0), "model": v["model"] })
        }
        Ok((401, _)) | Ok((403, _)) => return serde_json::json!({ "ok": false, "needKey": true, "error": super::i18n::tx("The Claude key was not accepted. Check it in Settings.", "המפתח של Claude לא התקבל. בדוק אותו במסך ההגדרות.") }),
        Ok((429, _)) => return serde_json::json!({ "ok": false, "error": super::i18n::tx("Too many requests to Claude right now. Try again shortly.", "יותר מדי בקשות ל-Claude כרגע. נסה שוב עוד מעט.") }),
        Ok((code, text)) => {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
            let msg = v["error"]["message"].as_str().unwrap_or("").to_string();
            return serde_json::json!({ "ok": false, "error": format!("{} {code} {msg}", super::i18n::tx("Claude answered", "Claude ענה")).trim().to_string() });
        }
        Err(e) => return serde_json::json!({ "ok": false, "error": format!("{}: {e}", super::i18n::tx("Could not reach Claude", "לא הצלחתי להגיע ל-Claude")) }),
    };
    cache.insert(key, answer.clone());
    let _ = std::fs::write(cache_path(), serde_json::to_string(&cache).unwrap_or_default());
    answer
}
