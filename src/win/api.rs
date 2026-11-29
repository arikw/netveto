//! The engine's API: one function, `route`, from (method, path, body) to a JSON answer.
//! It is reached only through the named pipe in `pipe.rs`, which only administrators and
//! SYSTEM may open, so a program running with ordinary rights cannot change anything.

use std::time::Duration;

use super::engine::{Decision, Engine, ImportItem};
use crate::rules::Fallback;

fn query_param(url: &str, name: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(str::to_string))
}

/// Answers one request. Errors come back as `{"ok": false, "error": "..."}`.
pub fn route(engine: &Engine, method: &str, url: &str, body: &str) -> serde_json::Value {
    let path = url.split('?').next().unwrap_or("");
    let ok = |extra: serde_json::Value| serde_json::json!({ "ok": true, "added": extra });
    let fail = |e: String| serde_json::json!({ "ok": false, "error": e });
    match (method, path) {
        ("GET", "/api/state") => engine.snapshot(),
        ("GET", "/api/log") => engine.log(),
        ("GET", "/api/winrules") => super::winrules::list(),
        ("GET", "/api/export") => {
            let mut v = engine.export();
            v["ok"] = serde_json::json!(true);
            v
        }
        ("GET", "/api/nav") => engine.nav(),
        // Answers when something changed after version `v` (or after 25 s).
        ("GET", "/api/wait") => {
            let seen = query_param(url, "v").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let seen_log = query_param(url, "lv").and_then(|v| v.parse::<u64>().ok()).unwrap_or(u64::MAX);
            let (v, lv) = engine.wait_change(seen, seen_log, Duration::from_secs(25));
            serde_json::json!({ "v": v, "lv": lv })
        }
        ("POST", p) => {
            let v: serde_json::Value = serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            let done = |r: Result<(), String>| match r {
                Ok(()) => ok(serde_json::Value::Null),
                Err(e) => fail(e),
            };
            match p {
                "/api/decide" => done(
                    serde_json::from_value::<Decision>(v.clone())
                        .map_err(|e| format!("bad decision: {e}"))
                        .and_then(|d| engine.decide(d)),
                ),
                "/api/ignore" => done(engine.ignore(&s("key"))),
                "/api/dismiss" => {
                    engine.dismiss(&s("key"));
                    ok(serde_json::Value::Null)
                }
                "/api/quiet" => {
                    engine.set_quiet(v.get("minutes").and_then(|m| m.as_u64()), v.get("off").and_then(|o| o.as_bool()).unwrap_or(false));
                    ok(serde_json::Value::Null)
                }
                "/api/mute" => {
                    engine.mute(&s("key"), v.get("minutes").and_then(|m| m.as_u64()));
                    ok(serde_json::Value::Null)
                }
                "/api/fallback" => {
                    let fb = match s("fallback").as_str() {
                        "allow" => Ok(Fallback::Allow),
                        "ask" => Ok(Fallback::Ask),
                        "block" => Ok(Fallback::Block),
                        other => Err(format!("unknown fallback {other}")),
                    };
                    done(fb.and_then(|fb| engine.set_fallback(&s("key"), fb, v["convert"].as_bool() == Some(true))))
                }
                "/api/rule/delete" => done(engine.delete_rule(&s("key"), &s("id"))),
                "/api/program/delete" => done(engine.forget_program(&s("key"))),
                "/api/rule/edit" => done(engine.edit_rule(&s("key"), &s("id"), &v)),
                "/api/rule/keep" => done(engine.make_permanent(&s("key"), &s("id"))),
                "/api/ui/navigate" => {
                    let page = s("page");
                    if ["now", "decide", "rules", "log", "temps"].contains(&page.as_str()) {
                        engine.navigate(&page);
                    }
                    ok(serde_json::Value::Null)
                }
                "/api/ui/open-prompt" => {
                    engine.request_prompt();
                    ok(serde_json::Value::Null)
                }
                "/api/pause" => {
                    engine.pause(v.get("minutes").and_then(|m| m.as_u64()));
                    ok(serde_json::Value::Null)
                }
                "/api/resume" => {
                    engine.resume();
                    ok(serde_json::Value::Null)
                }
                "/api/off" => {
                    engine.turn_off();
                    ok(serde_json::Value::Null)
                }
                "/api/import" => {
                    let items = v.get("items").cloned().unwrap_or(serde_json::Value::Null);
                    match serde_json::from_value::<Vec<ImportItem>>(items)
                        .map_err(|e| format!("bad import: {e}"))
                        .and_then(|items| engine.import(items))
                    {
                        Ok(n) => ok(serde_json::json!(n)),
                        Err(e) => fail(e),
                    }
                }
                "/api/trial/confirm" => {
                    engine.confirm_trial();
                    ok(serde_json::Value::Null)
                }
                "/api/winrule" => return super::winrules::change(body),
                "/api/program-info" => {
                    let path = s("path");
                    if crate::rules::is_remote_path(&path) {
                        return fail(super::i18n::tx("A path on another computer is not opened", "נתיב במחשב אחר לא נפתח").into());
                    }
                    let service = s("service");
                    let [company, product, description, version] = super::services::version_info(&path);
                    return serde_json::json!({
                        "ok": true,
                        "info": super::reputation::info(&path),
                        // What Windows itself says, for the "?" next to the name.
                        "about": {
                            "company": company, "product": product, "description": description, "version": version,
                            "service": (!service.is_empty()).then(|| super::services::display_name(&service)).flatten(),
                            "serviceDescription": (!service.is_empty()).then(|| super::services::description(&service)).flatten(),
                        },
                    });
                }
                "/api/lookup/virustotal" => return super::reputation::virustotal(&s("path"), v["refresh"].as_bool().unwrap_or(false)),
                "/api/explain" => {
                    let service = s("service");
                    return super::explain::explain(engine, &s("path"), (!service.is_empty()).then_some(service.as_str()), &s("name"), v["refresh"].as_bool().unwrap_or(false));
                }
                "/api/settings/pref" => {
                    return match super::settings::set_pref(&s("name"), &v["value"]) {
                        Ok(()) => {
                            if s("name") == "lang" {
                                super::i18n::set(v["value"].as_str().unwrap_or("en"));
                            }
                            engine.notify_changed();
                            ok(serde_json::Value::Null)
                        }
                        Err(e) => fail(e),
                    };
                }
                "/api/settings/key" => {
                    let name = s("name");
                    if name != "virustotal" && name != "anthropic" {
                        return fail("unknown key".into());
                    }
                    return match super::settings::set(&name, &s("value")) {
                        Ok(()) => ok(serde_json::Value::Null),
                        Err(e) => fail(e),
                    };
                }
                "/api/program-stats" => {
                    let service = s("service");
                    if crate::rules::is_remote_path(&s("path")) {
                        return fail(super::i18n::tx("A path on another computer is not opened", "נתיב במחשב אחר לא נפתח").into());
                    }
                    return engine.program_stats(&s("path"), (!service.is_empty()).then_some(service.as_str()));
                }
                "/api/only-ours" => done(engine.set_only_ours(v["on"].as_bool().unwrap_or(true))),
                "/api/only-ours/keep" => {
                    engine.keep_only_ours();
                    ok(serde_json::Value::Null)
                }
                "/api/import-file" => {
                    return match engine.import_store(&v) {
                        Ok(n) => ok(serde_json::json!(n)),
                        Err(e) => fail(e),
                    };
                }
                "/api/winrules/disable-others" => {
                    super::winrules::invalidate();
                    return match super::fw::disable_others(v["inbound"].as_bool().unwrap_or(true)) {
                        Ok(n) => {
                            super::engine::log_line(&format!("turned off {n} allow rules of others"));
                            ok(serde_json::json!(n))
                        }
                        Err(e) => fail(e),
                    };
                }
                "/api/alerts/clear" => {
                    engine.clear_alerts();
                    ok(serde_json::Value::Null)
                }
                _ => fail("not found".into()),
            }
        }
        _ => fail("not found".into()),
    }
}
