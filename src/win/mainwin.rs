//! The main window (Now, waiting decisions, rules, log): an ordinary window of ours showing
//! the screens through WebView2. One window; opening a screen while it is open switches it.

use std::cell::RefCell;

use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2, ICoreWebView2Controller};
use windows::core::{w, HSTRING};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForSystem;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, GetClientRect, GetSystemMetrics, IsIconic, LoadCursorW, LoadIconW,
    RegisterClassW, SetForegroundWindow, ShowWindow, CW_USEDEFAULT, IDC_ARROW, IDI_SHIELD, SM_CXSCREEN,
    SM_CYSCREEN, SW_HIDE, SW_RESTORE, SW_SHOW, WINDOW_EX_STYLE, WM_CLOSE, WM_SIZE, WNDCLASSW,
    WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
};

struct Main {
    hwnd: HWND,
    controller: Option<ICoreWebView2Controller>,
    view: Option<ICoreWebView2>,
    waiting_url: Option<String>,
    /// One of our screens is loaded (not the blank page after closing): switch in place.
    loaded: bool,
}

thread_local! {
    static MAIN: RefCell<Option<Main>> = const { RefCell::new(None) };
}

fn url_for(page: &str) -> String {
    format!("{}/{page}.html", super::webview::ORIGIN)
}

/// Shows the main window at `page` (now, decide, rules, log, temps).
pub fn show(page: &str) {
    let url = url_for(page);
    let exists = MAIN.with(|m| m.borrow().is_some());
    if !exists && create().is_err() {
        return;
    }
    MAIN.with(|m| {
        let mut m = m.borrow_mut();
        let Some(m) = m.as_mut() else { return };
        unsafe {
            match &m.view {
                Some(v) if m.loaded => {
                    let msg = serde_json::json!({ "type": "open", "page": page }).to_string();
                    let _ = v.PostWebMessageAsJson(&HSTRING::from(msg));
                }
                Some(v) => {
                    let _ = v.Navigate(&HSTRING::from(url));
                    m.loaded = true;
                }
                None => m.waiting_url = Some(url),
            }
            if IsIconic(m.hwnd).as_bool() {
                let _ = ShowWindow(m.hwnd, SW_RESTORE);
            }
            let _ = ShowWindow(m.hwnd, SW_SHOW);
            let _ = SetForegroundWindow(m.hwnd);
        }
    });
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// Opens the main window with the panel of one program ({name, path, service}).
pub fn show_program(v: &serde_json::Value) {
    let msg = serde_json::json!({ "type": "program", "name": v["name"], "path": v["path"], "service": v["service"] });
    let loaded = MAIN.with(|m| m.borrow().as_ref().is_some_and(|m| m.loaded && m.view.is_some()));
    if loaded {
        show_page_only();
        MAIN.with(|m| {
            if let Some(view) = m.borrow().as_ref().and_then(|m| m.view.clone()) {
                unsafe {
                    let _ = view.PostWebMessageAsJson(&HSTRING::from(msg.to_string()));
                }
            }
        });
    } else {
        // Not open yet: open "Now" with the program in the address (the page opens the panel).
        let arg = serde_json::json!({ "name": v["name"], "path": v["path"], "service": v["service"] }).to_string();
        let url = format!("{}/now.html?program={}", super::webview::ORIGIN, percent_encode(&arg));
        if MAIN.with(|m| m.borrow().is_none()) && create().is_err() {
            return;
        }
        MAIN.with(|m| {
            if let Some(m) = m.borrow_mut().as_mut() {
                match &m.view {
                    Some(v) => unsafe {
                        let _ = v.Navigate(&HSTRING::from(url));
                        m.loaded = true;
                    },
                    None => m.waiting_url = Some(url),
                }
            }
        });
        show_page_only();
    }
}

/// Brings the window forward without changing its screen.
fn show_page_only() {
    MAIN.with(|m| {
        if let Some(m) = m.borrow().as_ref() {
            unsafe {
                if IsIconic(m.hwnd).as_bool() {
                    let _ = ShowWindow(m.hwnd, SW_RESTORE);
                }
                let _ = ShowWindow(m.hwnd, SW_SHOW);
                let _ = SetForegroundWindow(m.hwnd);
            }
        }
    });
}

fn create() -> windows::core::Result<()> {
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hIcon: super::icons::brand_icon(32, false).map_or_else(|| LoadIconW(None, IDI_SHIELD), Ok)?,
            lpszClassName: w!("IfwMain"),
            // Painted until WebView2 is ready: the screens' background, not white.
            hbrBackground: {
                let (r, g, b) = super::webview::background();
                windows::Win32::Graphics::Gdi::CreateSolidBrush(windows::Win32::Foundation::COLORREF(r as u32 | (g as u32) << 8 | (b as u32) << 16))
            },
            ..Default::default()
        };
        RegisterClassW(&class);
        let scale = GetDpiForSystem().max(96) as f64 / 96.0;
        let (sw, sh) = (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
        let w_px = ((1200.0 * scale) as i32).min(sw - 40);
        let h_px = ((820.0 * scale) as i32).min(sh - 80);
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("IfwMain"),
            &HSTRING::from("NetVeto"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            if sw > w_px { (sw - w_px) / 2 } else { CW_USEDEFAULT },
            if sh > h_px { (sh - h_px) / 3 } else { CW_USEDEFAULT },
            w_px,
            h_px,
            None,
            None,
            Some(instance.into()),
            None,
        )?;
        MAIN.with(|m| *m.borrow_mut() = Some(Main { hwnd, controller: None, view: None, waiting_url: None, loaded: false }));
        super::webview::create(
            hwnd,
            std::rc::Rc::new(|_text: &str| {}),
            Box::new(move |ready| {
                let Some((controller, view)) = ready else {
                    super::tray::tlog("main window: WebView2 is not available");
                    return;
                };
                let url = MAIN.with(|m| {
                    let mut m = m.borrow_mut();
                    let m = m.as_mut()?;
                    let mut rc = RECT::default();
                    let _ = GetClientRect(m.hwnd, &mut rc);
                    let _ = controller.SetBounds(rc);
                    m.controller = Some(controller.clone());
                    m.view = Some(view.clone());
                    m.loaded = m.waiting_url.is_some();
                    m.waiting_url.take()
                });
                if let Some(url) = url {
                    let _ = view.Navigate(&HSTRING::from(url));
                }
            }),
        );
    }
    Ok(())
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_SIZE => {
            MAIN.with(|m| {
                if let Ok(m) = m.try_borrow() {
                    if let Some(c) = m.as_ref().and_then(|m| m.controller.as_ref()) {
                        let mut rc = RECT::default();
                        let _ = GetClientRect(hwnd, &mut rc);
                        let _ = c.SetBounds(rc);
                    }
                }
            });
            LRESULT(0)
        }
        // Closing hides it (it opens again instantly) and stops the page.
        WM_CLOSE => {
            let _ = ShowWindow(hwnd, SW_HIDE);
            MAIN.with(|m| {
                if let Ok(mut m) = m.try_borrow_mut() {
                    if let Some(m) = m.as_mut() {
                        if let Some(v) = &m.view {
                            let _ = v.Navigate(w!("about:blank"));
                        }
                        m.loaded = false;
                    }
                }
            });
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
