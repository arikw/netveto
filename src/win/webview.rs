//! WebView2 for all our windows (the question popup and the main window).
//!
//! - The screens (`ui/`) are built into the program and served from `https://ifw.local/`,
//!   so nothing listens on the network.
//! - The pages reach the engine only through this program: they post
//!   `{"type":"api","id","method","path","body"}`, a worker thread forwards it over the
//!   engine's pipe, and the answer comes back as `{"type":"api","id","answer"}`.
//! - `broadcast_changed` tells every page that the engine has news.
//!
//! Everything WebView2 runs on the tray's window thread.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Mutex;

use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2, ICoreWebView2Controller, ICoreWebView2Environment,
    ICoreWebView2NavigationStartingEventArgs, ICoreWebView2NewWindowRequestedEventArgs,
    ICoreWebView2WebMessageReceivedEventArgs, ICoreWebView2WebResourceRequestedEventArgs,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
};
use webview2_com::{
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
    NavigationStartingEventHandler, NewWindowRequestedEventHandler, WebMessageReceivedEventHandler,
    WebResourceRequestedEventHandler,
};
use windows::core::{Interface, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Shell::SHCreateMemStream;
use windows::Win32::UI::WindowsAndMessaging::PostMessageW;

pub const ORIGIN: &str = "https://ifw.local";

const FILES: &[(&str, &str, &str)] = &[
    ("/prompt.html", "text/html; charset=utf-8", include_str!("../../ui/prompt.html")),
    ("/now.html", "text/html; charset=utf-8", include_str!("../../ui/now.html")),
    ("/decide.html", "text/html; charset=utf-8", include_str!("../../ui/decide.html")),
    ("/temps.html", "text/html; charset=utf-8", include_str!("../../ui/temps.html")),
    ("/rules.html", "text/html; charset=utf-8", include_str!("../../ui/rules.html")),
    ("/log.html", "text/html; charset=utf-8", include_str!("../../ui/log.html")),
    ("/allrules.html", "text/html; charset=utf-8", include_str!("../../ui/allrules.html")),
    ("/settings.html", "text/html; charset=utf-8", include_str!("../../ui/settings.html")),
    ("/app.css", "text/css; charset=utf-8", include_str!("../../ui/app.css")),
    ("/app.js", "text/javascript; charset=utf-8", include_str!("../../ui/app.js")),
    ("/i18n-en.js", "text/javascript; charset=utf-8", include_str!("../../ui/i18n-en.js")),
    ("/vendor/preact.min.js", "text/javascript; charset=utf-8", include_str!("../../ui/vendor/preact.min.js")),
    ("/ports.js", "text/javascript; charset=utf-8", include_str!("../../ui/ports.js")),
];

/// Message posted to the tray window when an icon is ready.
pub const WM_ICON: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 11;

thread_local! {
    /// Icons made so far (None: the file has none).
    static ICONS: RefCell<HashMap<String, Option<Vec<u8>>>> = RefCell::new(HashMap::new());
    /// Requests waiting for an icon: id -> (environment, request, deferral).
    static ICON_WAIT: RefCell<HashMap<u64, (ICoreWebView2Environment, ICoreWebView2WebResourceRequestedEventArgs, webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Deferral, String)>> = RefCell::new(HashMap::new());
    static ICON_SEQ: RefCell<u64> = const { RefCell::new(0) };
}
static ICON_DONE: Mutex<VecDeque<(u64, String, Option<Vec<u8>>)>> = Mutex::new(VecDeque::new());

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn respond_icon(env: &ICoreWebView2Environment, args: &ICoreWebView2WebResourceRequestedEventArgs, png: Option<&[u8]>) -> windows::core::Result<()> {
    let (status, reason, mime, body): (i32, &str, &str, &[u8]) = match png {
        Some(p) => (200, "OK", "image/png", p),
        None => (404, "Not Found", "text/plain", b"no icon"),
    };
    unsafe {
        let stream = SHCreateMemStream(Some(body));
        // The browser keeps icons for a day, so lists do not ask again on every screen.
        let headers = HSTRING::from(format!("Content-Type: {mime}\r\nCache-Control: max-age=86400"));
        let response = env.CreateWebResourceResponse(stream.as_ref(), status, &HSTRING::from(reason), &headers)?;
        args.SetResponse(&response)
    }
}

fn icon_request(env: &ICoreWebView2Environment, args: &ICoreWebView2WebResourceRequestedEventArgs, file: String) -> windows::core::Result<()> {
    if crate::rules::is_remote_path(&file) {
        return respond_icon(env, args, None); // never opened: it would sign in to that computer
    }
    let key = file.to_lowercase();
    if let Some(hit) = ICONS.with(|c| c.borrow().get(&key).cloned()) {
        return respond_icon(env, args, hit.as_deref());
    }
    let deferral = unsafe { args.GetDeferral()? };
    let id = ICON_SEQ.with(|s| {
        let mut s = s.borrow_mut();
        *s += 1;
        *s
    });
    ICON_WAIT.with(|w| w.borrow_mut().insert(id, (env.clone(), args.clone(), deferral, key.clone())));
    std::thread::spawn(move || {
        unsafe {
            let _ = windows::Win32::System::Com::CoInitializeEx(None, windows::Win32::System::Com::COINIT_APARTMENTTHREADED);
        }
        let png = super::icons::png_for(&file, 48);
        ICON_DONE.lock().unwrap_or_else(|p| p.into_inner()).push_back((id, key, png));
        let hwnd = BRIDGE_HWND.load(Ordering::SeqCst);
        unsafe {
            let _ = PostMessageW(Some(HWND(hwnd as *mut _)), WM_ICON, WPARAM(0), LPARAM(0));
        }
    });
    Ok(())
}

/// On the window thread, for WM_ICON: answer the requests whose icons are ready.
pub fn deliver_icons() {
    let done: Vec<_> = ICON_DONE.lock().unwrap_or_else(|p| p.into_inner()).drain(..).collect();
    for (id, key, png) in done {
        ICONS.with(|c| c.borrow_mut().insert(key, png.clone()));
        if let Some((env, args, deferral, _)) = ICON_WAIT.with(|w| w.borrow_mut().remove(&id)) {
            let _ = respond_icon(&env, &args, png.as_deref());
            unsafe {
                let _ = deferral.Complete();
            }
        }
    }
}

/// Message the worker threads post to the tray window when an answer is ready.
pub const WM_BRIDGE: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 10;
static BRIDGE_HWND: AtomicIsize = AtomicIsize::new(0);
/// (view id, request id, answer JSON)
static ANSWERS: Mutex<VecDeque<(u32, u64, String)>> = Mutex::new(VecDeque::new());

pub type MessageHandler = Rc<dyn Fn(&str)>;

thread_local! {
    static ENV: RefCell<Option<ICoreWebView2Environment>> = const { RefCell::new(None) };
    static ENV_STARTED: RefCell<bool> = const { RefCell::new(false) };
    static ENV_WAITERS: RefCell<Vec<Box<dyn FnOnce(Option<ICoreWebView2Environment>)>>> = const { RefCell::new(Vec::new()) };
    static VIEWS: RefCell<HashMap<u32, ICoreWebView2>> = RefCell::new(HashMap::new());
    static NEXT_VIEW: RefCell<u32> = const { RefCell::new(1) };
}

fn log(msg: &str) {
    super::tray::tlog(msg);
}

/// The window that receives WM_BRIDGE (the tray's hidden window).
pub fn set_bridge_window(hwnd: HWND) {
    BRIDGE_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
}

fn with_env(f: Box<dyn FnOnce(Option<ICoreWebView2Environment>)>) {
    if let Some(env) = ENV.with(|e| e.borrow().clone()) {
        f(Some(env));
        return;
    }
    ENV_WAITERS.with(|w| w.borrow_mut().push(f));
    if ENV_STARTED.with(|s| s.replace(true)) {
        return;
    }
    // The windows run elevated: no WEBVIEW2_* variable from the user's environment may reach them.
    super::secure::clear_webview2_env();
    let data = super::secure::local_app_data().join("NetVeto").join("WebView2");
    let done = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(
        |result: windows::core::Result<()>, env: Option<ICoreWebView2Environment>| {
            let env = match (result, env) {
                (Ok(()), Some(env)) => Some(env),
                (r, _) => {
                    log(&format!("webview: environment failed: {r:?}"));
                    None
                }
            };
            ENV.with(|e| *e.borrow_mut() = env.clone());
            let waiters: Vec<_> = ENV_WAITERS.with(|w| w.borrow_mut().drain(..).collect());
            for w in waiters {
                w(env.clone());
            }
            Ok(())
        },
    ));
    unsafe {
        if let Err(e) = create_environment(&HSTRING::from(data.as_os_str()), &done) {
            log(&format!("webview: cannot start: {e}"));
            let waiters: Vec<_> = ENV_WAITERS.with(|w| w.borrow_mut().drain(..).collect());
            for w in waiters {
                w(None);
            }
        }
    }
}

/// Creates a WebView2 inside `hwnd`. `on_message` gets the page's own messages (not the API
/// ones); `on_ready` gets the controller and view, or None when WebView2 cannot run here.
pub fn create(hwnd: HWND, on_message: MessageHandler, on_ready: Box<dyn FnOnce(Option<(ICoreWebView2Controller, ICoreWebView2)>)>) {
    let raw = hwnd.0 as isize;
    with_env(Box::new(move |env| {
        let Some(env) = env else {
            on_ready(None);
            return;
        };
        let env2 = env.clone();
        let done = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(
            move |result: windows::core::Result<()>, controller: Option<ICoreWebView2Controller>| {
                let Some(controller) = controller.filter(|_| result.is_ok()) else {
                    log(&format!("webview: controller failed: {result:?}"));
                    on_ready(None);
                    return Ok(());
                };
                match setup(&env2, &controller, on_message) {
                    Ok(view) => on_ready(Some((controller, view))),
                    Err(e) => {
                        log(&format!("webview: setup failed: {e}"));
                        on_ready(None);
                    }
                }
                Ok(())
            },
        ));
        unsafe {
            if let Err(e) = env.CreateCoreWebView2Controller(HWND(raw as *mut _), &done) {
                log(&format!("webview: cannot create controller: {e}"));
            }
        }
    }));
}

fn setup(env: &ICoreWebView2Environment, controller: &ICoreWebView2Controller, on_message: MessageHandler) -> windows::core::Result<ICoreWebView2> {
    unsafe {
        let view = controller.CoreWebView2()?;
        if let Ok(settings) = view.Settings() {
            // Lets a page region with CSS `app-region: drag` move the window (the popup).
            if let Ok(s9) = settings.cast::<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Settings9>() {
                let _ = s9.SetIsNonClientRegionSupportEnabled(true);
            }
            let _ = settings.SetAreDevToolsEnabled(false);
            let _ = settings.SetAreDefaultContextMenusEnabled(false);
            let _ = settings.SetIsStatusBarEnabled(false);
            let _ = settings.SetIsZoomControlEnabled(false);
        }
        if let Ok(c2) = controller.cast::<webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2Controller2>() {
            // The screens' own background (light or dark like Windows), so nothing flashes white.
            let (r, g, b) = background();
            let _ = c2.SetDefaultBackgroundColor(webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_COLOR { A: 255, R: r, G: g, B: b });
        }

        // The screens, from inside the program.
        view.AddWebResourceRequestedFilter(&HSTRING::from(format!("{ORIGIN}/*")), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)?;
        let env = env.clone();
        let mut token = 0i64;
        view.add_WebResourceRequested(
            &WebResourceRequestedEventHandler::create(Box::new(
                move |_sender: Option<ICoreWebView2>, args: Option<ICoreWebView2WebResourceRequestedEventArgs>| {
                    let Some(args) = args else { return Ok(()) };
                    let mut uri = PWSTR::null();
                    args.Request()?.Uri(&mut uri)?;
                    let uri = webview2_com::take_pwstr(uri);
                    let path = uri.strip_prefix(ORIGIN).unwrap_or("/").split(['?', '#']).next().unwrap_or("/").to_string();
                    if path == "/icon" {
                        // A program's icon: made on a worker thread, answered when ready.
                        let file = uri.split_once("?p=").map(|(_, q)| percent_decode(q.split('&').next().unwrap_or(""))).unwrap_or_default();
                        icon_request(&env, &args, file)?;
                        return Ok(());
                    }
                    let (status, reason, mime, body) = match FILES.iter().find(|(p, _, _)| *p == path) {
                        // A page starts in the user's language and its direction.
                        Some((_, mime, body)) if path.ends_with(".html") => {
                            (200, "OK", *mime, std::borrow::Cow::Owned(body.replacen(r#"<html lang="en" dir="ltr">"#, super::i18n::html_tag(), 1).into_bytes()))
                        }
                        Some((_, mime, body)) => (200, "OK", *mime, std::borrow::Cow::Borrowed(body.as_bytes())),
                        None => (404, "Not Found", "text/plain", std::borrow::Cow::Borrowed(&b"not found"[..])),
                    };
                    let stream = SHCreateMemStream(Some(&body));
                    // Pages may load only our own files: no script or frame from anywhere else.
                    let csp = if path.ends_with(".html") {
                        "\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
                    } else {
                        ""
                    };
                    let headers = HSTRING::from(format!("Content-Type: {mime}\r\nCache-Control: no-store{csp}"));
                    let response = env.CreateWebResourceResponse(stream.as_ref(), status, &HSTRING::from(reason), &headers)?;
                    args.SetResponse(&response)?;
                    Ok(())
                },
            )),
            &mut token,
        )?;

        let id = NEXT_VIEW.with(|n| {
            let mut n = n.borrow_mut();
            let id = *n;
            *n += 1;
            id
        });
        VIEWS.with(|v| v.borrow_mut().insert(id, view.clone()));
        // Only our own pages: no navigation elsewhere, no new windows (links to the web are opened
        // by the tray in the user's browser, through "open-url").
        let mut token = 0i64;
        view.add_NavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(
                move |_sender: Option<ICoreWebView2>, args: Option<ICoreWebView2NavigationStartingEventArgs>| {
                    let Some(args) = args else { return Ok(()) };
                    let mut uri = PWSTR::null();
                    args.Uri(&mut uri)?;
                    let uri = webview2_com::take_pwstr(uri);
                    if !(uri.starts_with(&format!("{ORIGIN}/")) || uri == "about:blank") {
                        log(&format!("webview: navigation refused: {uri}"));
                        args.SetCancel(true)?;
                    }
                    Ok(())
                },
            )),
            &mut token,
        )?;
        let mut token = 0i64;
        view.add_NewWindowRequested(
            &NewWindowRequestedEventHandler::create(Box::new(
                move |_sender: Option<ICoreWebView2>, args: Option<ICoreWebView2NewWindowRequestedEventArgs>| {
                    if let Some(args) = args {
                        args.SetHandled(true)?;
                    }
                    Ok(())
                },
            )),
            &mut token,
        )?;
        let mut token = 0i64;
        view.add_WebMessageReceived(
            &WebMessageReceivedEventHandler::create(Box::new(
                move |_sender: Option<ICoreWebView2>, args: Option<ICoreWebView2WebMessageReceivedEventArgs>| {
                    let Some(args) = args else { return Ok(()) };
                    // Messages only from our own pages.
                    let mut source = PWSTR::null();
                    args.Source(&mut source)?;
                    if !webview2_com::take_pwstr(source).starts_with(&format!("{ORIGIN}/")) {
                        return Ok(());
                    }
                    let mut text = PWSTR::null();
                    if args.TryGetWebMessageAsString(&mut text).is_err() {
                        return Ok(());
                    }
                    let text = webview2_com::take_pwstr(text);
                    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    if v["type"] == "api" {
                        bridge(id, &v);
                    } else if v["type"] == "show-program" {
                        // From the question window: the program panel, in the main window.
                        super::mainwin::show_program(&v);
                    } else if v["type"] == "open-url" {
                        // Only the VirusTotal page of a file fingerprint, in the user's browser.
                        let url = v["url"].as_str().unwrap_or("");
                        // Only pages we offer: a file's VirusTotal page, a web search, where to get keys.
                        let ok = url.strip_prefix("https://www.virustotal.com/gui/file/")
                            .is_some_and(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
                            || url.starts_with("https://www.google.com/search?q=")
                            || url == "https://www.virustotal.com/gui/my-apikey"
                            || url == "https://platform.claude.com/settings/keys";
                        if ok {
                            windows::Win32::UI::Shell::ShellExecuteW(None, windows::core::w!("open"), &HSTRING::from(url), PCWSTR::null(), PCWSTR::null(), windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL);
                        }
                    } else if v["type"] == "uninstall" {
                        super::tray::uninstall_from_page();
                    } else if v["type"] == "perf" {
                        // How long a screen took to appear (see app.js), for tray.log.
                        log(&format!("screen {}: {}", v["page"].as_str().unwrap_or("?"), v["text"].as_str().unwrap_or("")));
                    } else {
                        on_message(&text);
                    }
                    Ok(())
                },
            )),
            &mut token,
        )?;
        Ok(view)
    }
}

/// Whether Windows shows apps dark (Settings > Personalization > Colors).
pub fn dark_mode() -> bool {
    dark(windows::core::w!("AppsUseLightTheme"))
}

/// Whether the taskbar (and so the icon by the clock) is dark.
pub fn taskbar_dark() -> bool {
    dark(windows::core::w!("SystemUsesLightTheme"))
}

fn dark(value: windows::core::PCWSTR) -> bool {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    let mut v = 1u32;
    let mut len = 4u32;
    let r = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            windows::core::w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            value,
            RRF_RT_REG_DWORD,
            None,
            Some(&mut v as *mut _ as *mut _),
            Some(&mut len),
        )
    };
    r.is_ok() && v == 0
}

/// The screens' background colour (app.css --bg), light or dark.
pub fn background() -> (u8, u8, u8) {
    if dark_mode() { (0x11, 0x16, 0x1D) } else { (0xF3, 0xF5, 0xF8) }
}

/// Forwards one API request to the engine on a worker thread.
fn bridge(view: u32, v: &serde_json::Value) {
    let id = v["id"].as_u64().unwrap_or(0);
    let method = v["method"].as_str().unwrap_or("GET").to_string();
    let path = v["path"].as_str().unwrap_or("").to_string();
    let body = v["body"].as_str().unwrap_or("").to_string();
    // Only the engine's API, nothing else.
    if !path.starts_with("/api/") {
        return;
    }
    std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let answer = super::pipe::request(&method, &path, &body)
            .unwrap_or_else(|| serde_json::json!({ "ok": false, "error": super::i18n::tx("The engine is not answering", "המנוע לא עונה") }).to_string());
        let took = started.elapsed().as_millis();
        if took > 300 {
            log(&format!("slow: {method} {path} took {took} ms ({} bytes)", answer.len()));
        }
        ANSWERS.lock().unwrap_or_else(|p| p.into_inner()).push_back((view, id, answer));
        let hwnd = BRIDGE_HWND.load(Ordering::SeqCst);
        unsafe {
            let _ = PostMessageW(Some(HWND(hwnd as *mut _)), WM_BRIDGE, WPARAM(0), LPARAM(0));
        }
    });
}

/// On the window thread, for WM_BRIDGE: hand finished answers to their pages.
pub fn deliver_answers() {
    let answers: Vec<_> = ANSWERS.lock().unwrap_or_else(|p| p.into_inner()).drain(..).collect();
    for (view, id, answer) in answers {
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap_or(serde_json::Value::Null);
        let msg = serde_json::json!({ "type": "api", "id": id, "answer": answer }).to_string();
        VIEWS.with(|v| {
            if let Some(view) = v.borrow().get(&view) {
                unsafe {
                    let _ = view.PostWebMessageAsJson(&HSTRING::from(msg));
                }
            }
        });
    }
}

/// Loads every open page again (the language changed: the pages are served in the new one).
pub fn reload_all() {
    VIEWS.with(|v| {
        for view in v.borrow().values() {
            unsafe {
                let _ = view.Reload();
            }
        }
    });
}

/// Tells every page that the engine has news: "state" (rules, waiting decisions, settings)
/// or "log" (only new connections).
pub fn broadcast_changed(what: &str) {
    let msg = HSTRING::from(serde_json::json!({ "type": "changed", "what": what }).to_string());
    VIEWS.with(|v| {
        for view in v.borrow().values() {
            unsafe {
                let _ = view.PostWebMessageAsJson(&msg);
            }
        }
    });
}

/// WebView2Loader.dll is loaded only here, when the first window opens, and only from this
/// program's own folder (by full path). Linked the usual way, Windows would need it before the
/// program even starts: the single setup file (NetVeto-setup.exe), which carries it inside and
/// opens no window, could not start at all.
unsafe fn create_environment(
    data: &HSTRING,
    done: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
) -> windows::core::Result<()> {
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH};
    type Create = unsafe extern "system" fn(PCWSTR, PCWSTR, *mut core::ffi::c_void, *mut core::ffi::c_void) -> windows::core::HRESULT;
    let dll = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("WebView2Loader.dll")))
        .ok_or_else(windows::core::Error::from_win32)?;
    let module = LoadLibraryExW(&HSTRING::from(dll.as_os_str()), None, LOAD_WITH_ALTERED_SEARCH_PATH)?;
    let f = GetProcAddress(module, windows::core::s!("CreateCoreWebView2EnvironmentWithOptions")).ok_or_else(windows::core::Error::from_win32)?;
    let f: Create = std::mem::transmute(f);
    f(PCWSTR::null(), PCWSTR(data.as_ptr()), std::ptr::null_mut(), done.as_raw()).ok()
}
