//! The tray program: the icon next to the clock, the question popup and the main window.
//!
//! It runs with administrator rights, started at logon by a scheduled task (no UAC prompt),
//! so that programs without those rights can neither drive its windows nor reach the engine.
//! It talks to the engine (the Windows service) only over the engine's pipe.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    ShellExecuteExW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
    DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, MessageBoxW, PostMessageW, PostQuitMessage,
    RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, SetMenuDefaultItem, TrackPopupMenu, TranslateMessage, IDI_SHIELD, IDYES,
    MB_ICONERROR, MB_ICONQUESTION, MB_OK, MB_YESNO, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MSGFLT_ALLOW, MSG,
    TPM_LAYOUTRTL, TPM_RETURNCMD, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_COMMAND,
    WM_CONTEXTMENU, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
};

use super::service::{install_dir, TASK_NAME};

const WM_TRAY: u32 = WM_APP + 1;
const WM_STATE: u32 = WM_APP + 2;
const WM_LOG: u32 = WM_APP + 3;

const CMD_PROMPT: usize = 1;
const CMD_NOW: usize = 2;
const CMD_RULES: usize = 3;
const CMD_LOG: usize = 4;
const CMD_PAUSE15: usize = 10;
const CMD_PAUSE60: usize = 11;
const CMD_RESUME: usize = 12;
const CMD_KEEP: usize = 13;
const CMD_OFF: usize = 14;
const CMD_QUIET60: usize = 15;
const CMD_QUIET_ON: usize = 16;
const CMD_QUIET_OFF: usize = 17;
const CMD_UNINSTALL: usize = 21;

#[derive(Default)]
struct Shared {
    /// Last state from the engine, or None when it does not answer.
    state: Option<serde_json::Value>,
    /// Waiting program keys already announced, so a popup opens once per new program.
    announced: Vec<String>,
    /// Last "open the question window" request from a screen that was handled.
    open_prompt_seq: Option<u64>,
    /// Time of the newest outside-change alert already shown.
    alert_seen: Option<u64>,
}

static SHARED: Mutex<Option<Arc<Mutex<Shared>>>> = Mutex::new(None);

fn shared() -> Arc<Mutex<Shared>> {
    SHARED.lock().unwrap_or_else(|p| p.into_inner()).clone().expect("tray started")
}

/// Diagnostics for the tray, in %LOCALAPPDATA%\NetVeto\tray.log.
pub(crate) fn tlog(msg: &str) {
    use std::io::Write;
    let dir = super::secure::local_app_data().join("NetVeto");
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("tray.log")) {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let _ = writeln!(f, "{t} {msg}");
    }
}

fn post(path: &str, body: &str) {
    let (path, body) = (path.to_string(), body.to_string());
    std::thread::spawn(move || {
        if super::pipe::request("POST", &path, &body).is_none() {
            tlog(&format!("engine did not answer {path}"));
        }
    });
}

static TRAY_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// Settings → Remove NetVeto: the same question and removal as before, from the tray.
pub fn uninstall_from_page() {
    let hwnd = tray_hwnd();
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_COMMAND, WPARAM(CMD_UNINSTALL), LPARAM(0));
    }
}

fn tray_hwnd() -> HWND {
    HWND(TRAY_HWND.load(std::sync::atomic::Ordering::SeqCst) as *mut _)
}

/// "prompt" / "prompt-all" open the question popup; anything else the main window.
fn open_page(page: &str) {
    match page {
        "prompt" | "prompt-all" => {
            let all = if page == "prompt-all" { "?all=1" } else { "" };
            let url = format!("{}/prompt.html{all}", super::webview::ORIGIN);
            if !super::popup::open(tray_hwnd().0 as isize, &url) {
                // No WebView2 for the popup: the waiting decisions in the main window instead.
                super::mainwin::show("decide");
            }
        }
        other => super::mainwin::show(other),
    }
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY,
        ..Default::default()
    };
    let badge = TRAY_ICON.load(std::sync::atomic::Ordering::SeqCst);
    nid.hIcon = if badge != 0 {
        windows::Win32::UI::WindowsAndMessaging::HICON(badge as *mut _)
    } else {
        super::icons::brand_icon(unsafe { windows::Win32::UI::WindowsAndMessaging::GetSystemMetrics(windows::Win32::UI::WindowsAndMessaging::SM_CXSMICON) }.max(16), super::webview::taskbar_dark())
            .unwrap_or_else(|| unsafe { LoadIconW(None, IDI_SHIELD).unwrap_or_default() })
    };
    nid
}

/// The icon next to the clock, with the number of programs waiting (0: the plain shield).
static TRAY_ICON: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
static TRAY_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);

fn set_badge(waiting: usize) {
    use std::sync::atomic::Ordering;
    if TRAY_COUNT.swap(waiting, Ordering::SeqCst) == waiting {
        return;
    }
    let old = TRAY_ICON.swap(super::icons::tray_icon(waiting).map(|i| i.0 as isize).unwrap_or(0), Ordering::SeqCst);
    if old != 0 {
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::DestroyIcon(windows::Win32::UI::WindowsAndMessaging::HICON(old as *mut _));
        }
    }
}

/// Something on the screen is full-screen (a film, a game, a presentation): questions wait.
fn screen_busy() -> bool {
    use windows::Win32::UI::Shell::{SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN};
    matches!(unsafe { SHQueryUserNotificationState() }, Ok(s) if s == QUNS_BUSY || s == QUNS_RUNNING_D3D_FULL_SCREEN || s == QUNS_PRESENTATION_MODE)
}

/// A question held back while the screen was full-screen; checked every few seconds until it
/// can show.
static HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const TIMER_HELD: usize = 7;

fn set_text(dst: &mut [u16], text: &str) {
    let w: Vec<u16> = text.encode_utf16().take(dst.len() - 1).collect();
    dst[..w.len()].copy_from_slice(&w);
    dst[w.len()] = 0;
}

fn status_text(state: &Option<serde_json::Value>) -> String {
    let Some(s) = state else { return super::i18n::tx("NetVeto: the service is not answering", "NetVeto: השירות לא עונה").into() };
    let pending = s["pending"].as_array().map(|a| a.len()).unwrap_or(0);
    let base = if s["pausedUntil"].is_number() {
        super::i18n::tx("NetVeto: paused", "NetVeto: מושהית")
    } else if s["protecting"].as_bool() == Some(true) {
        super::i18n::tx("NetVeto: protection on", "NetVeto: ההגנה פעילה")
    } else {
        super::i18n::tx("NetVeto: protection off (nothing is blocked)", "NetVeto: ההגנה כבויה (שום דבר לא נחסם)")
    };
    let base = if s["quiet"].as_bool() == Some(true) { format!("{base} · {}", super::i18n::tx("muted", "מושתק")) } else { base.to_string() };
    if pending > 0 { format!("{base} · {}", super::i18n::tx("{n} waiting for a decision", "{n} מחכות להחלטה").replace("{n}", &pending.to_string())) } else { base }
}

fn show_menu(hwnd: HWND) {
    let state = shared().lock().unwrap_or_else(|p| p.into_inner()).state.clone();
    let pending = state.as_ref().and_then(|s| s["pending"].as_array().map(|a| a.len())).unwrap_or(0);
    let paused = state.as_ref().is_some_and(|s| s["pausedUntil"].is_number());
    let trial = state.as_ref().is_some_and(|s| s["trialEnds"].is_number());
    let up = state.is_some();
    unsafe {
        let Ok(menu) = CreatePopupMenu() else { return };
        let add = |id: usize, text: &str, enabled: bool| {
            let flags = if enabled { MF_STRING } else { MF_STRING | MF_GRAYED };
            let _ = AppendMenuW(menu, flags, id, &HSTRING::from(text));
        };
        let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, &HSTRING::from(status_text(&state)));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        if trial {
            add(CMD_KEEP, super::i18n::tx("Keep protection on (trial run)", "השאר את ההגנה פעילה (הפעלה ניסיונית)"), true);
        }
        // Short (the user's choice, 2026-11-29): what is waiting, the window, and two lengths menus.
        // The screens are in the window's own side menu; removing NetVeto is in Settings.
        if pending > 0 {
            let text = if pending == 1 { super::i18n::tx("1 decision waiting", "החלטה אחת מחכה").to_string() }
                else { super::i18n::tx("{n} decisions waiting", "{n} החלטות מחכות").replace("{n}", &pending.to_string()) };
            add(CMD_PROMPT, &text, true);
        }
        add(CMD_NOW, super::i18n::tx("Open NetVeto", "פתח את NetVeto"), up);
        let _ = SetMenuDefaultItem(menu, if pending > 0 { CMD_PROMPT as u32 } else { CMD_NOW as u32 }, 0);
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let off = state.as_ref().is_some_and(|s| s["protecting"].as_bool() == Some(false));
        if paused {
            add(CMD_RESUME, super::i18n::tx("Resume protection", "חדש את ההגנה"), true);
        } else if off {
            add(CMD_RESUME, super::i18n::tx("Turn protection on", "הפעל את ההגנה"), up);
        } else if let Ok(sub) = CreatePopupMenu() {
            let _ = AppendMenuW(sub, MF_STRING, CMD_PAUSE15, &HSTRING::from(super::i18n::tx("For 15 minutes (everything allowed)", "ל-15 דקות (הכול מותר)")));
            let _ = AppendMenuW(sub, MF_STRING, CMD_PAUSE60, &HSTRING::from(super::i18n::tx("For an hour", "לשעה")));
            let _ = AppendMenuW(sub, MF_STRING, CMD_OFF, &HSTRING::from(super::i18n::tx("Until I turn it on again", "עד שאפעיל שוב")));
            let _ = AppendMenuW(menu, if up { MF_POPUP } else { MF_POPUP | MF_GRAYED }, sub.0 as usize, &HSTRING::from(super::i18n::tx("Pause protection", "השהה את ההגנה")));
        }
        if state.as_ref().is_some_and(|s| s["quiet"].as_bool() == Some(true)) {
            add(CMD_QUIET_OFF, super::i18n::tx("Unmute questions", "בטל את השתקת השאלות"), true);
        } else if let Ok(sub) = CreatePopupMenu() {
            let _ = AppendMenuW(sub, MF_STRING, CMD_QUIET60, &HSTRING::from(super::i18n::tx("For an hour", "לשעה")));
            let _ = AppendMenuW(sub, MF_STRING, CMD_QUIET_ON, &HSTRING::from(super::i18n::tx("Until I undo it", "עד שאבטל")));
            let _ = AppendMenuW(menu, if up { MF_POPUP } else { MF_POPUP | MF_GRAYED }, sub.0 as usize, &HSTRING::from(super::i18n::tx("Mute questions", "השתק שאלות")));
        }

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        // Right to left only in Hebrew.
        let layout = if super::i18n::is_hebrew() { TPM_LAYOUTRTL } else { Default::default() };
        let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | layout, pt.x, pt.y, Some(0), hwnd, None);
        // Lets the menu close properly when clicking elsewhere (documented TrackPopupMenu quirk).
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        handle_command(hwnd, cmd.0 as usize);
    }
}

fn handle_command(hwnd: HWND, cmd: usize) {
    match cmd {
        // In the main window, where the waiting programs are listed side by side.
        CMD_PROMPT => open_page("decide"),
        CMD_NOW => open_page("now"),
        CMD_RULES => open_page("rules"),
        CMD_LOG => open_page("log"),
        CMD_PAUSE15 => post("/api/pause", r#"{"minutes":15}"#),
        CMD_PAUSE60 => post("/api/pause", r#"{"minutes":60}"#),
        CMD_RESUME => post("/api/resume", "{}"),
        CMD_KEEP => post("/api/trial/confirm", "{}"),
        CMD_OFF => post("/api/off", "{}"),
        CMD_QUIET60 => post("/api/quiet", r#"{"minutes":60}"#),
        CMD_QUIET_ON => post("/api/quiet", "{}"),
        CMD_QUIET_OFF => post("/api/quiet", r#"{"off":true}"#),
        // From Settings (the page asks the tray: it is the one that can end itself and the icon).
        CMD_UNINSTALL => unsafe {
            let answer = MessageBoxW(
                None,
                &HSTRING::from(super::i18n::tx("Remove NetVeto from this computer?\n\nThe service and the icon are removed, and Windows Firewall goes back to how it was before the install. Your rules are kept, in case you install again.", "להסיר את NetVeto מהמחשב?\n\nהשירות והאייקון יוסרו, וחומת האש של Windows תחזור למצב שהיה לפני ההתקנה. החוקים שלך נשמרים, למקרה שתתקין שוב.")),
                &HSTRING::from("NetVeto"),
                MB_YESNO | MB_ICONQUESTION,
            );
            if answer == IDYES {
                let exe = install_dir().join("netveto-engine.exe");
                let _ = std::process::Command::new(exe).arg("--uninstall").spawn();
                let nid = icon_data(hwnd);
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
            }
        },
        _ => {}
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match std::panic::catch_unwind(|| wndproc_inner(hwnd, msg, wp, lp)) {
        Ok(r) => r,
        Err(_) => {
            tlog(&format!("panic while handling message 0x{msg:x}"));
            LRESULT(0)
        }
    }
}

static TASKBAR_CREATED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

unsafe fn wndproc_inner(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg != 0 && msg == TASKBAR_CREATED.load(std::sync::atomic::Ordering::SeqCst) {
        // Explorer restarted: put the icon back.
        let _ = Shell_NotifyIconW(NIM_ADD, &icon_data(hwnd));
        return LRESULT(0);
    }
    match msg {
        WM_TRAY => {
            match (lp.0 & 0xffff) as u32 {
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                // Always the main window; questions have their own popup and menu item.
                WM_LBUTTONUP => open_page("now"),
                _ => {}
            }
            LRESULT(0)
        }
        super::webview::WM_BRIDGE => {
            super::webview::deliver_answers();
            LRESULT(0)
        }
        super::webview::WM_ICON => {
            super::webview::deliver_icons();
            LRESULT(0)
        }
        WM_STATE => {
            on_state(hwnd);
            LRESULT(0)
        }
        windows::Win32::UI::WindowsAndMessaging::WM_TIMER if wp.0 == TIMER_HELD => {
            // The full screen ended: show the question that waited.
            if !screen_busy() {
                let _ = windows::Win32::UI::WindowsAndMessaging::KillTimer(Some(hwnd), TIMER_HELD);
                if HELD.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    let any = shared().lock().unwrap_or_else(|p| p.into_inner()).state.as_ref()
                        .and_then(|v| v["pending"].as_array().map(|a| a.iter().any(|p| p["snoozed"].as_bool() != Some(true) && p["muted"].as_bool() != Some(true))))
                        .unwrap_or(false);
                    if any && !super::popup::is_visible() {
                        open_page("prompt");
                    }
                }
            }
            LRESULT(0)
        }
        WM_LOG => {
            super::webview::broadcast_changed("log");
            LRESULT(0)
        }
        WM_COMMAND => {
            handle_command(hwnd, wp.0 & 0xffff);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn on_state(hwnd: HWND) {
    let sh = shared();
    // The user's language: the tray's own texts follow it, and open pages are loaded again in it.
    // Not chosen yet: Windows' display language decides, once (the service, running as SYSTEM,
    // cannot know the user's). Hebrew if Windows is in Hebrew, English otherwise.
    let (up, chosen) = {
        let s = sh.lock().unwrap_or_else(|p| p.into_inner());
        (s.state.is_some(), s.state.as_ref().and_then(|v| v["prefs"]["lang"].as_str().map(String::from)))
    };
    let lang = match chosen {
        Some(l) => l,
        None => {
            let windows_he = (unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() } & 0x3ff) == 0x0d;
            let l = if windows_he { "he" } else { "en" };
            if up {
                post("/api/settings/pref", &serde_json::json!({ "name": "lang", "value": l }).to_string());
            }
            l.to_string()
        }
    };
    if super::i18n::set(&lang) {
        super::webview::reload_all();
    }
    let (state, new_program, names, open_all, new_alert) = {
        let mut s = sh.lock().unwrap_or_else(|p| p.into_inner());
        // Only programs not put off ("decide later") or muted open a window by themselves.
        let pending = s.state.as_ref().and_then(|v| v["pending"].as_array().cloned()).unwrap_or_default();
        let keys: Vec<String> = pending
            .iter()
            .filter(|p| p["snoozed"].as_bool() != Some(true) && p["muted"].as_bool() != Some(true))
            .filter_map(|p| p["key"].as_str().map(str::to_string))
            .collect();
        let new_program = keys.iter().any(|k| !s.announced.contains(k));
        let names: Vec<String> = pending
            .iter()
            .filter(|p| p["key"].as_str().is_some_and(|k| !s.announced.iter().any(|a| a == k)))
            .filter_map(|p| p["name"].as_str().map(str::to_string))
            .collect();
        s.announced = keys;
        // A screen asked for the question window.
        let ask = s.state.as_ref().and_then(|v| v["openPromptSeq"].as_u64()).unwrap_or(0);
        let open_all = s.open_prompt_seq.is_some_and(|seen| ask > seen);
        s.open_prompt_seq = Some(ask);
        let newest = s.state.as_ref().and_then(|v| v["alerts"][0]["time"].as_u64());
        let new_alert = match (newest, s.alert_seen) {
            (Some(t), Some(seen)) if t > seen => s.state.as_ref().and_then(|v| v["alerts"][0]["text"].as_str().map(str::to_string)),
            (Some(t), None) if t + 120 > now_secs() => s.state.as_ref().and_then(|v| v["alerts"][0]["text"].as_str().map(str::to_string)),
            _ => None,
        };
        if newest.is_some() {
            s.alert_seen = newest;
        }
        (s.state.clone(), new_program, names, open_all, new_alert)
    };
    if let Some(text) = new_alert {
        unsafe {
            let mut info = icon_data(hwnd);
            info.uFlags = NIF_INFO;
            set_text(&mut info.szInfoTitle, super::i18n::tx("A change in Windows Firewall", "שינוי בחומת האש של Windows"));
            set_text(&mut info.szInfo, &text);
            info.dwInfoFlags = windows::Win32::UI::Shell::NIIF_WARNING;
            let _ = Shell_NotifyIconW(NIM_MODIFY, &info);
        }
    }
    super::webview::broadcast_changed("state");
    unsafe {
        let mut nid = icon_data(hwnd);
        set_text(&mut nid.szTip, &status_text(&state));
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
    if open_all {
        open_page("prompt-all");
    }
    let none_left = state
        .as_ref()
        .and_then(|v| v["pending"].as_array().map(|a| a.iter().all(|p| p["snoozed"].as_bool() == Some(true) || p["muted"].as_bool() == Some(true))))
        .unwrap_or(false);
    if none_left && super::popup::is_visible() {
        tlog(&format!("popup: closed by the tray, every question is put off: {}", names_all(&state)));
        super::popup::hide();
    }
    super::popup::set_waiting(state.as_ref().and_then(|v| v["pending"].as_array().map(|a| a.len())).unwrap_or(0));
    let quiet = state.as_ref().is_some_and(|v| v["quiet"].as_bool() == Some(true));
    // The number on the icon: programs waiting that were not put off or muted.
    // Every question still waiting, also those put off by closing the window: the count is the
    // reminder that they are there.
    let waiting = state.as_ref().and_then(|v| v["pending"].as_array().map(|a| a.len())).unwrap_or(0);
    set_badge(waiting);
    unsafe {
        // Only the picture: the hover text was set above.
        let mut nid = icon_data(hwnd);
        nid.uFlags = NIF_ICON;
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
    // Full screen (on by default in the settings): hold the question until it ends.
    let hold_fullscreen = state.as_ref().is_none_or(|v| v["prefs"]["quietFullscreen"].as_bool() != Some(false));
    if new_program && !quiet && hold_fullscreen && !super::popup::is_visible() && screen_busy() {
        HELD.store(true, std::sync::atomic::Ordering::SeqCst);
        unsafe {
            windows::Win32::UI::WindowsAndMessaging::SetTimer(Some(hwnd), TIMER_HELD, 3000, None);
        }
        return;
    }
    if new_program && !quiet {
        if super::popup::is_minimized() {
            super::popup::flash();
        }
        if super::popup::is_visible() {
            // The open popup shows the queue already; a small note is enough.
            unsafe {
                let mut info = icon_data(hwnd);
                info.uFlags = NIF_INFO;
                set_text(&mut info.szInfoTitle, super::i18n::tx("Another program is waiting for a decision", "עוד תוכנה מחכה להחלטה"));
                set_text(&mut info.szInfo, &names.join(", "));
                info.dwInfoFlags = NIIF_INFO;
                let _ = Shell_NotifyIconW(NIM_MODIFY, &info);
            }
        } else {
            // At once: the user wants no delay (2026-11-28). A question the engine answers by
            // itself a moment later is found from engine.log ("ask:" / "answered later:").
            open_page("prompt");
        }
    }
}


fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn error_box(text: &str) {
    unsafe {
        MessageBoxW(None, &HSTRING::from(text), &HSTRING::from("NetVeto"), MB_OK | MB_ICONERROR);
    }
}

fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

fn run_hidden(cmd: &str, args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    // By full path in System32 (not looked for in this program's folder first).
    let exe = std::path::PathBuf::from(super::secure::windows_dir()).join("System32").join(format!("{cmd}.exe"));
    std::process::Command::new(exe).args(args).creation_flags(0x0800_0000).status().map(|s| s.success()).unwrap_or(false)
}

/// The setup file (NetVeto-setup.exe) is this program with the others appended to its end
/// (scripts/make-setup.py): the plain program, and the appended files by name. None for the
/// plain program (as installed).
fn payload() -> Option<(Vec<u8>, Vec<(String, Vec<u8>)>)> {
    const MAGIC: &[u8] = b"NVSETUP1";
    let data = std::fs::read(std::env::current_exe().ok()?).ok()?;
    let tail = data.len().checked_sub(16)?;
    if &data[tail..tail + 8] != MAGIC {
        return None;
    }
    let offset = u64::from_le_bytes(data[tail + 8..].try_into().ok()?) as usize;
    if offset > tail {
        return None;
    }
    let mut files = vec![];
    let mut i = offset;
    while i < tail {
        let n = u16::from_le_bytes(data.get(i..i + 2)?.try_into().ok()?) as usize;
        let name = String::from_utf8(data.get(i + 2..i + 2 + n)?.to_vec()).ok()?;
        let len = u64::from_le_bytes(data.get(i + 2 + n..i + 10 + n)?.try_into().ok()?) as usize;
        let start = i + 10 + n;
        let body = data.get(start..start.checked_add(len)?)?.to_vec();
        // Only plain file names: nothing may land outside the folder it is unpacked into.
        if name.is_empty() || name.contains(['\\', '/', ':']) || name.starts_with('.') {
            return None;
        }
        files.push((name, body));
        i = start + len;
    }
    Some((data[..offset].to_vec(), files))
}

/// Runs `netveto-engine.exe --install` from this program's folder, with a UAC prompt if we
/// are not elevated. Returns once it finished.
fn install_from_here() -> bool {
    // The download folder may hold other files (a planted DLL that Windows would load into the
    // elevated installer). So the installer runs from a fresh folder that holds only our files.
    let Some(here) = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())) else { return false };
    let Some(stage) = stage_install_files(&here) else { return false };
    let exe = stage.join("netveto-engine.exe");
    let ok = install_with(&exe);
    let _ = std::fs::remove_dir_all(&stage);
    ok
}

/// The programs and their files, copied into a new, empty folder under %TEMP%.
fn stage_install_files(from: &std::path::Path) -> Option<std::path::PathBuf> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let stage = std::env::temp_dir().join(format!("NetVeto-setup-{}-{nonce:x}", std::process::id()));
    std::fs::create_dir(&stage).ok()?; // a new folder: fails if anything is already there
    // From NetVeto-setup.exe: the files it carries.
    if let Some((tray, files)) = payload() {
        let ok = std::fs::write(stage.join("netveto-tray.exe"), &tray).is_ok()
            && files.iter().all(|(name, body)| std::fs::write(stage.join(name), body).is_ok());
        if !ok {
            let _ = std::fs::remove_dir_all(&stage);
            return None;
        }
        return Some(stage);
    }
    for f in ["netveto-engine.exe", "netveto-tray.exe", "netveto-monitor.exe", "WebView2Loader.dll", "README.txt", "LICENSE.txt", "THIRD-PARTY-NOTICES.txt"] {
        let src = from.join(f);
        if src.exists() && std::fs::copy(&src, stage.join(f)).is_err() {
            let _ = std::fs::remove_dir_all(&stage);
            return None;
        }
    }
    Some(stage)
}

fn install_with(exe: &std::path::Path) -> bool {
    let me = std::process::id().to_string();
    if is_elevated() {
        return std::process::Command::new(&exe).args(["--install", "--spare", &me]).status().map(|s| s.success()).unwrap_or(false);
    }
    let file = HSTRING::from(exe.as_os_str());
    let params = HSTRING::from(format!("--install --spare {me}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: 0,
        ..Default::default()
    };
    unsafe {
        if ShellExecuteExW(&mut info).is_err() {
            return false;
        }
        use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        let _ = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        code == 0
    }
}

pub fn run() {
    tlog("tray starting");
    std::panic::set_hook(Box::new(|info| tlog(&format!("panic: {info}"))));

    // Not installed yet (run from the download folder): offer to install, which also starts
    // the installed tray through its logon task.
    if !super::service::installed() {
        let answer = unsafe {
            MessageBoxW(
                None,
                &HSTRING::from(super::i18n::tx("Install NetVeto?\n\nIt is installed in Program Files, runs as a Windows service that starts with the computer, and its icon starts when you sign in. You will be asked once to approve administrator rights.\n\nProtection starts off, until you turn it on.\n\nNetVeto is provided as is, without warranty. You use it at your own risk.", "להתקין את NetVeto?\n\nהיא תותקן בתיקיית Program Files, תפעל כשירות של Windows שעולה עם המחשב, והאייקון יעלה עם הכניסה למשתמש. תתבקש פעם אחת לאשר הרשאות מנהל.\n\nההגנה תתחיל כבויה, עד שתפעיל אותה.\n\nNetVeto ניתנת כמו שהיא, בלי אחריות. השימוש על אחריותך.")),
                &HSTRING::from("NetVeto"),
                MB_YESNO | MB_ICONQUESTION,
            )
        };
        if answer == IDYES && !install_from_here() {
            error_box(super::i18n::tx("The install did not succeed, or the request for administrator rights was cancelled. Details: C:\\ProgramData\\NetVeto\\engine.log", "ההתקנה לא הצליחה, או שבקשת הרשאות המנהל בוטלה. פרטים: C:\\ProgramData\\NetVeto\\engine.log"));
        }
        return;
    }
    // Installed, and this copy is a different one (a new version in the download folder):
    // offer to update the installed one. Rules and settings stay.
    let here = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let installed_dir = install_dir();
    let elsewhere = here.as_ref().is_some_and(|d| !d.to_string_lossy().eq_ignore_ascii_case(&installed_dir.to_string_lossy()));
    if elsewhere {
        let installed_tray = std::fs::read(installed_dir.join("netveto-tray.exe")).ok();
        let installed_engine = std::fs::read(installed_dir.join("netveto-engine.exe")).ok();
        let same = match payload() {
            // NetVeto-setup.exe: the programs it carries.
            Some((tray, files)) => {
                installed_tray.as_deref() == Some(&tray[..])
                    && installed_engine.as_deref() == files.iter().find(|(n, _)| n == "netveto-engine.exe").map(|(_, b)| &b[..])
            }
            None => {
                std::fs::read(here.as_ref().unwrap().join("netveto-tray.exe")).ok() == installed_tray
                    && std::fs::read(here.as_ref().unwrap().join("netveto-engine.exe")).ok() == installed_engine
            }
        };
        if !same {
            let answer = unsafe {
                MessageBoxW(
                    None,
                    &HSTRING::from(super::i18n::tx("NetVeto is already installed, and this version is different.\n\nUpdate the installed version to this one? Rules and settings are kept. You will be asked to approve administrator rights.", "NetVeto כבר מותקן, והגרסה הזו שונה ממנו.\n\nלעדכן את הגרסה המותקנת לזו? החוקים וההגדרות נשמרים. תתבקש לאשר הרשאות מנהל.")),
                    &HSTRING::from("NetVeto"),
                    MB_YESNO | MB_ICONQUESTION,
                )
            };
            if answer == IDYES && !install_from_here() {
                error_box(super::i18n::tx("The update did not succeed, or the request for administrator rights was cancelled. Details: C:\\ProgramData\\NetVeto\\engine.log", "העדכון לא הצליח, או שבקשת הרשאות המנהל בוטלה. פרטים: C:\\ProgramData\\NetVeto\\engine.log"));
            }
            return;
        }
    }
    // Installed, but started without administrator rights (e.g. from the Start menu): start
    // the elevated copy through the logon task instead (no UAC prompt).
    if !is_elevated() {
        if !run_hidden("schtasks", &["/Run", "/TN", TASK_NAME]) {
            error_box(super::i18n::tx("Could not start the icon through its scheduled task. You can install again: run NetVeto-setup.exe.", "לא הצלחתי להפעיל את האייקון דרך המשימה המתוזמנת. אפשר להתקין שוב: הפעל את NetVeto-setup.exe."));
        }
        return;
    }

    unsafe {
        use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
        use windows::Win32::System::Threading::CreateMutexW;
        let m = CreateMutexW(None, false, w!("Local\\NetVetoTray"));
        if GetLastError() == ERROR_ALREADY_EXISTS {
            return; // already running
        }
        std::mem::forget(m);
        // WebView2 needs a single-threaded COM apartment on this thread.
        use windows::Win32::System::Com::{CoInitializeEx, COINIT_APARTMENTTHREADED};
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }

    let sh = Arc::new(Mutex::new(Shared::default()));
    *SHARED.lock().unwrap_or_else(|p| p.into_inner()) = Some(sh.clone());

    unsafe {
        let instance = GetModuleHandleW(None).unwrap_or_default();
        let class = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: instance.into(), lpszClassName: w!("IfwTray"), ..Default::default() };
        RegisterClassW(&class);
        // A hidden top-level window: a message-only window cannot come to the foreground,
        // and then the right-click menu does not show.
        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0), w!("IfwTray"), w!("NetVeto"), WINDOW_STYLE(0),
            0, 0, 0, 0, None, None, Some(instance.into()), None,
        ) else {
            error_box(super::i18n::tx("Could not create the icon by the clock.", "לא הצלחתי ליצור את האייקון ליד השעון."));
            return;
        };
        TRAY_HWND.store(hwnd.0 as isize, std::sync::atomic::Ordering::SeqCst);
        super::webview::set_bridge_window(hwnd);
        // We run elevated; Explorer does not. Let its icon messages through.
        let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
        TASKBAR_CREATED.store(taskbar_created, std::sync::atomic::Ordering::SeqCst);
        for m in [WM_TRAY, taskbar_created] {
            let _ = ChangeWindowMessageFilterEx(hwnd, m, MSGFLT_ALLOW, None);
        }
        // The question window, hidden and ready, so the first question shows at once.
        super::popup::preload(hwnd.0 as isize, &format!("{}/prompt.html", super::webview::ORIGIN));
        let mut nid = icon_data(hwnd);
        set_text(&mut nid.szTip, super::i18n::tx("NetVeto: connecting to the service…", "NetVeto: מתחברת לשירות…"));
        let _ = Shell_NotifyIconW(NIM_ADD, &nid);

        // Follow the engine: state now, then again each time it reports a change.
        let hwnd_raw = hwnd.0 as isize;
        std::thread::spawn(move || {
            let (mut version, mut log_version): (u64, u64) = (0, 0);
            let mut fetch_state = true;
            loop {
                if !fetch_state {
                    // Only the connection log changed: tell the screens that show it.
                    let _ = PostMessageW(Some(HWND(hwnd_raw as *mut _)), WM_LOG, WPARAM(0), LPARAM(0));
                    std::thread::sleep(Duration::from_millis(1000));
                } else {

                let state = super::pipe::request("GET", "/api/state", "").and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok());
                let up = state.is_some();
                sh.lock().unwrap_or_else(|p| p.into_inner()).state = state;
                let _ = PostMessageW(Some(HWND(hwnd_raw as *mut _)), WM_STATE, WPARAM(0), LPARAM(0));
                // Act on a change at once, then gather the next ones for a moment.
                std::thread::sleep(Duration::from_millis(250));
                if !up {
                    // The service is starting or restarting; Windows restarts it if it failed.
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
                }
                match super::pipe::request("GET", &format!("/api/wait?v={version}&lv={log_version}"), "")
                    .and_then(|b| serde_json::from_str::<serde_json::Value>(&b).ok())
                {
                    Some(w) => {
                        let v = w["v"].as_u64().unwrap_or(version);
                        fetch_state = v != version;
                        version = v;
                        log_version = w["lv"].as_u64().unwrap_or(log_version);
                    }
                    None => {
                        fetch_state = true;
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            }
        });

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// The waiting programs' names, for the log (put-off ones marked).
fn names_all(state: &Option<serde_json::Value>) -> String {
    state.as_ref().and_then(|v| v["pending"].as_array().map(|a| a.iter().map(|p| format!("{}{}", p["name"].as_str().unwrap_or("?"), if p["snoozed"].as_bool() == Some(true) { " (put off)" } else { "" })).collect::<Vec<_>>().join(", "))).unwrap_or_default()
}
