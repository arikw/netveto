//! The question window as a real popup: our own borderless, always-on-top window above the
//! tray icon, showing `prompt.html` through WebView2 (the Edge engine that comes with
//! Windows). The page tells the window its height and when to close, through
//! `window.chrome.webview.postMessage`, so the window always fits its content.
//!
//! Everything here runs on the tray's window thread (WebView2 needs that thread).

use std::cell::RefCell;

use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2, ICoreWebView2Controller,
};
use windows::core::{w, HSTRING};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Shell::{Shell_NotifyIconGetRect, NOTIFYICONIDENTIFIER};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, GetClientRect, KillTimer, LoadCursorW, RegisterClassW, SetTimer, WM_EXITSIZEMOVE, WM_TIMER,
    SetForegroundWindow, SetWindowPos, ShowWindow, SystemParametersInfoW, CS_DROPSHADOW,
    HWND_TOPMOST, IDC_ARROW, SPI_GETWORKAREA, SWP_NOACTIVATE, SW_HIDE,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, WM_CLOSE, WM_SIZE, WNDCLASSW, WS_CLIPCHILDREN,
    WS_EX_TOPMOST, WS_POPUP,
};

const WIDTH_DIP: i32 = 560;
const SHOW_ANYWAY: usize = 1;

struct Popup {
    hwnd: HWND,
    tray_hwnd: isize,
    controller: Option<ICoreWebView2Controller>,
    webview: Option<ICoreWebView2>,
    /// Address to open once WebView2 is ready.
    waiting_url: Option<String>,
    height_dip: i32,
    /// Screen pixels per CSS pixel, as the page reports it (devicePixelRatio).
    ratio: f64,
    visible: bool,
    /// The user dragged the window: keep their position from now on.
    moved: bool,
    /// True from `open` until `hide`. Messages that arrive after a close (the page is still
    /// alive for a moment) must not show the window again: that was the white box.
    wanted: bool,
    /// prompt.html is loaded (it stays loaded while hidden, so showing it again is instant).
    loaded: bool,
    /// Where the user had put it, kept while it is drawn off screen before showing.
    saved_pos: Option<(i32, i32)>,
}

/// Before showing: the window goes on, but off screen, so the page draws the new question
/// there; it moves into view at its final size once the page reports its height. (Shown
/// straight away, it painted the last question, then resized and jumped.)
unsafe fn stage(p: &mut Popup) {
    let mut r = RECT::default();
    let _ = windows::Win32::UI::WindowsAndMessaging::GetWindowRect(p.hwnd, &mut r);
    if p.moved && r.left > -30000 {
        p.saved_pos = Some((r.left, r.top));
    }
    let _ = SetWindowPos(p.hwnd, Some(HWND_TOPMOST), -32000, -32000, (r.right - r.left).max(100), (r.bottom - r.top).max(100),
        SWP_NOACTIVATE | windows::Win32::UI::WindowsAndMessaging::SWP_SHOWWINDOW);
    if let Some(c) = &p.controller {
        let _ = c.SetIsVisible(true);
        let _ = c.NotifyParentWindowPositionChanged();
    }
}

thread_local! {
    static POPUP: RefCell<Option<Popup>> = const { RefCell::new(None) };
    /// Set when WebView2 cannot start here; the tray then uses an Edge window instead.
    static FAILED: RefCell<bool> = const { RefCell::new(false) };
}

fn log(msg: &str) {
    super::tray::tlog(msg);
}

/// Opens (or reloads) the question window at `url`. Returns false when WebView2 is not
/// available, so the caller can fall back to an Edge window.
pub fn open(tray_hwnd: isize, url: &str) -> bool {
    if FAILED.with(|f| *f.borrow()) {
        return false;
    }
    let exists = POPUP.with(|p| p.borrow().is_some());
    if !exists {
        match create(tray_hwnd) {
            Ok(()) => {}
            Err(e) => {
                log(&format!("popup: cannot create: {e}"));
                FAILED.with(|f| *f.borrow_mut() = true);
                return false;
            }
        }
    }
    POPUP.with(|p| {
        let mut p = p.borrow_mut();
        let Some(p) = p.as_mut() else { return };
        p.wanted = true;
        match p.webview.clone() {
            Some(wv) => {
                if p.visible {
                    // Already showing: just bring it forward (the page follows the engine).
                    unsafe {
                        if windows::Win32::UI::WindowsAndMessaging::IsIconic(p.hwnd).as_bool() {
                            let _ = ShowWindow(p.hwnd, windows::Win32::UI::WindowsAndMessaging::SW_RESTORE);
                        }
                        let _ = SetForegroundWindow(p.hwnd);
                    }
                } else {
                    unsafe {
                        stage(p);
                        if p.loaded {
                            // The page is there already: ask it to draw what waits now and report
                            // its height (then the window shows), instead of loading it again.
                            let msg = serde_json::json!({ "type": "show", "all": url.contains("all=1") }).to_string();
                            let _ = wv.PostWebMessageAsJson(&HSTRING::from(msg));
                        } else {
                            let _ = wv.Navigate(&HSTRING::from(url));
                            p.loaded = true;
                        }
                        // Shown once the page reports its height; this is the safety net.
                        SetTimer(Some(p.hwnd), SHOW_ANYWAY, 3000, None);
                    }
                }
            }
            None => p.waiting_url = Some(url.to_string()),
        }
    });
    true
}

/// Creates the popup hidden, with its page loaded, so the first question shows at once.
pub fn preload(tray_hwnd: isize, url: &str) {
    if FAILED.with(|f| *f.borrow()) || POPUP.with(|p| p.borrow().is_some()) {
        return;
    }
    if let Err(e) = create(tray_hwnd) {
        log(&format!("popup: cannot create: {e}"));
        FAILED.with(|f| *f.borrow_mut() = true);
        return;
    }
    POPUP.with(|p| {
        if let Some(p) = p.borrow_mut().as_mut() {
            // Not wanted yet: its height reports are ignored until `open`.
            p.waiting_url = Some(url.to_string());
        }
    });
}

pub fn hide() {
    POPUP.with(|p| {
        if let Some(p) = p.borrow_mut().as_mut() {
            // Also when not shown yet: the page may ask to close before it ever showed, and
            // the safety timer must not show an empty window afterwards (the stuck white box).
            unsafe {
                let _ = KillTimer(Some(p.hwnd), SHOW_ANYWAY);
            }
            p.wanted = false;
            {
                p.visible = false;
                unsafe {
                    let _ = ShowWindow(p.hwnd, SW_HIDE);
                    if let Some(c) = &p.controller {
                        let _ = c.SetIsVisible(false);
                    }
                }
            }
        }
    });
}

pub fn is_visible() -> bool {
    POPUP.with(|p| p.borrow().as_ref().is_some_and(|p| p.visible))
}

fn create(tray_hwnd: isize) -> windows::core::Result<()> {
    unsafe {
        let instance = GetModuleHandleW(None)?;
        let class = WNDCLASSW {
            style: CS_DROPSHADOW,
            lpfnWndProc: Some(wndproc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: w!("IfwPopup"),
            hIcon: super::icons::brand_icon(32, false)
                .map_or_else(|| windows::Win32::UI::WindowsAndMessaging::LoadIconW(None, windows::Win32::UI::WindowsAndMessaging::IDI_SHIELD), Ok)?,
            ..Default::default()
        };
        RegisterClassW(&class);
        let hwnd = CreateWindowExW(
            // Its own button on the taskbar, so it can be minimized and brought back.
            WS_EX_TOPMOST | windows::Win32::UI::WindowsAndMessaging::WS_EX_APPWINDOW,
            w!("IfwPopup"),
            &HSTRING::from(super::i18n::tx("NetVeto: a decision is waiting", "NetVeto: החלטה שמחכה")),
            // No title bar is drawn (the page has its own), but the system menu and minimize
            // box let the taskbar button minimize and restore it.
            WS_POPUP | WS_CLIPCHILDREN | windows::Win32::UI::WindowsAndMessaging::WS_SYSMENU | windows::Win32::UI::WindowsAndMessaging::WS_MINIMIZEBOX,
            0, 0, 10, 10,
            None, None, Some(instance.into()), None,
        )?;
        // Windows 11 rounded corners (ignored on Windows 10).
        let round = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &round as *const _ as *const _, std::mem::size_of_val(&round) as u32);

        POPUP.with(|p| {
            *p.borrow_mut() = Some(Popup {
                hwnd,
                tray_hwnd,
                controller: None,
                webview: None,
                waiting_url: None,
                height_dip: 400,
                ratio: 0.0,
                visible: false,
                moved: false,
                wanted: false,
                loaded: false,
                saved_pos: None,
            })
        });
        super::webview::create(
            hwnd,
            std::rc::Rc::new(|text: &str| on_message(text)),
            Box::new(|ready| match ready {
                Some((controller, view)) => on_ready(controller, view),
                None => FAILED.with(|f| *f.borrow_mut() = true),
            }),
        );
    }
    Ok(())
}

fn on_ready(controller: ICoreWebView2Controller, webview: ICoreWebView2) {
    log("popup: WebView2 ready");
    unsafe {
        let url = POPUP.with(|p| {
            let mut p = p.borrow_mut();
            let p = p.as_mut()?;
            let mut rc = RECT::default();
            let _ = GetClientRect(p.hwnd, &mut rc);
            let _ = controller.SetBounds(rc);
            p.controller = Some(controller.clone());
            p.webview = Some(webview.clone());
            let url = p.waiting_url.take();
            p.loaded = url.is_some();
            url
        });
        if let Some(url) = url {
            let _ = webview.Navigate(&HSTRING::from(url));
            POPUP.with(|p| {
                if let Some(p) = p.borrow().as_ref().filter(|p| p.wanted) {
                    SetTimer(Some(p.hwnd), SHOW_ANYWAY, 3000, None);
                }
            });
        }
    }
}

/// Messages from prompt.html: {"type":"height","h":<css px>} and {"type":"close"}.
fn on_message(text: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else { return };
    match v["type"].as_str() {
        Some("height") => {
            if let Some(r) = v["ratio"].as_f64().filter(|r| *r > 0.4 && *r < 8.0) {
                POPUP.with(|p| {
                    if let Some(p) = p.borrow_mut().as_mut() {
                        p.ratio = r;
                    }
                });
            }
            show_at(Some(v["h"].as_f64().unwrap_or(400.0).ceil() as i32))
        }
        Some("close") => {
            log(&format!("popup: closed by the page ({})", v["why"].as_str().unwrap_or("?")));
            hide()
        }
        Some("minimize") => POPUP.with(|p| {
            if let Some(p) = p.borrow().as_ref() {
                unsafe {
                    let _ = ShowWindow(p.hwnd, windows::Win32::UI::WindowsAndMessaging::SW_MINIMIZE);
                }
            }
        }),
        _ => {}
    }
}

/// Sizes the popup (to `height_dip`, or the last known height) and shows it if hidden.
fn show_at(height_dip: Option<i32>) {
    {
        {
            POPUP.with(|p| {
                if let Some(p) = p.borrow_mut().as_mut() {
                    if !p.wanted {
                        return;
                    }
                    if let Some(h) = height_dip {
                        p.height_dip = h.clamp(120, 2000);
                    }
                    unsafe {
                        let _ = KillTimer(Some(p.hwnd), SHOW_ANYWAY);
                        // Minimized: keep it so; the new height applies when it comes back.
                        if p.visible && windows::Win32::UI::WindowsAndMessaging::IsIconic(p.hwnd).as_bool() {
                            return;
                        }
                    }
                    place(p);
                    // From now on its own position (the user may drag it again).
                    p.saved_pos = None;
                    if !p.visible {
                        p.visible = true;
                        log(if height_dip.is_some() { "popup: shown" } else { "popup: shown without a height from the page" });
                        unsafe {
                            // Shown without taking the keyboard: someone typing elsewhere must
                            // not answer the question by accident (Enter, Space).
                            let _ = ShowWindow(p.hwnd, windows::Win32::UI::WindowsAndMessaging::SW_SHOWNOACTIVATE);
                            if let Some(c) = &p.controller {
                                // WebView2 must be told it is visible and that its window moved,
                                // or it may not paint (a black window).
                                let _ = c.SetIsVisible(true);
                                let _ = c.NotifyParentWindowPositionChanged();
                            }
                        }
                    }
                }
            });
        }
    }
}

/// Just above the tray icon, inside the work area, `height_dip` tall.
fn place(p: &Popup) {
    unsafe {
        let mut work = RECT::default();
        if SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut work as *mut _ as *mut _), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0)).is_err() {
            return;
        }
        let id = NOTIFYICONIDENTIFIER {
            cbSize: std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
            hWnd: HWND(p.tray_hwnd as *mut _),
            uID: 1,
            ..Default::default()
        };
        let center = Shell_NotifyIconGetRect(&id).map(|r| (r.left + r.right) / 2).unwrap_or(work.right - 20);
        // The page knows best how big a CSS pixel is on screen; fall back to the window's DPI.
        let scale = if p.ratio > 0.0 { p.ratio } else { GetDpiForWindow(p.hwnd).max(96) as f64 / 96.0 };
        let width = (WIDTH_DIP as f64 * scale).round() as i32;
        let height = ((p.height_dip as f64 * scale).round() as i32).min(work.bottom - work.top - 16);
        let (x, y) = if p.moved {
            // Where the user put it; only make sure it stays on screen.
            let (left, top) = p.saved_pos.unwrap_or_else(|| {
                let mut r = RECT::default();
                let _ = windows::Win32::UI::WindowsAndMessaging::GetWindowRect(p.hwnd, &mut r);
                (r.left, r.top)
            });
            (left.clamp(work.left, (work.right - width).max(work.left)), top.clamp(work.top, (work.bottom - height).max(work.top)))
        } else {
            (
                (center - width / 2).clamp(work.left + 8, (work.right - width - 8).max(work.left)),
                (work.bottom - height - 8).max(work.top),
            )
        };
        let _ = SetWindowPos(p.hwnd, Some(HWND_TOPMOST), x, y, width, height, SWP_NOACTIVATE);
        if let Some(c) = &p.controller {
            let _ = c.NotifyParentWindowPositionChanged();
        }
        // WM_SIZE cannot reach the popup state while we hold it, so resize the view here.
        if let Some(c) = &p.controller {
            let mut rc = RECT::default();
            let _ = GetClientRect(p.hwnd, &mut rc);
            let _ = c.SetBounds(rc);
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_SIZE => {
            const SIZE_MINIMIZED: usize = 1;
            let minimized = wp.0 == SIZE_MINIMIZED;
            let mut refit = false;
            POPUP.with(|p| {
                if let Ok(p) = p.try_borrow() {
                    if let Some(c) = p.as_ref().and_then(|p| p.controller.as_ref()) {
                        let _ = c.SetIsVisible(!minimized);
                        if !minimized {
                            let mut rc = RECT::default();
                            let _ = GetClientRect(hwnd, &mut rc);
                            let _ = c.SetBounds(rc);
                            let _ = c.NotifyParentWindowPositionChanged();
                            refit = true;
                        }
                    }
                }
            });
            if refit {
                // Back from the taskbar: the content may have grown while it was minimized.
                POPUP.with(|p| {
                    if let Ok(p) = p.try_borrow() {
                        if let Some(p) = p.as_ref().filter(|p| p.visible) {
                            place(p);
                        }
                    }
                });
            }
            LRESULT(0)
        }
        WM_TIMER if wp.0 == SHOW_ANYWAY => {
            let visible = POPUP.with(|p| p.try_borrow().ok().and_then(|p| p.as_ref().map(|p| p.visible)).unwrap_or(true));
            if !visible {
                show_at(None);
            }
            LRESULT(0)
        }
        // The user finished dragging the window.
        WM_EXITSIZEMOVE => {
            POPUP.with(|p| {
                if let Ok(mut p) = p.try_borrow_mut() {
                    if let Some(p) = p.as_mut() {
                        p.moved = true;
                    }
                }
            });
            LRESULT(0)
        }
        // Alt+F4 and the like: same as the page's own close (decide later is sent by the page).
        WM_CLOSE => {
            hide();
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

/// True while the popup is open but minimized to the taskbar.
pub fn is_minimized() -> bool {
    POPUP.with(|p| {
        p.borrow().as_ref().is_some_and(|p| p.visible && unsafe { windows::Win32::UI::WindowsAndMessaging::IsIconic(p.hwnd).as_bool() })
    })
}

/// The taskbar button's text: how many programs wait.
pub fn set_waiting(n: usize) {
    POPUP.with(|p| {
        if let Some(p) = p.borrow().as_ref() {
            let title = if n == 1 { super::i18n::tx("NetVeto: one decision is waiting", "NetVeto: החלטה אחת מחכה").to_string() } else { super::i18n::tx("NetVeto: {n} decisions are waiting", "NetVeto: {n} החלטות מחכות").replace("{n}", &n.to_string()) };
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(p.hwnd, &HSTRING::from(title));
            }
        }
    });
}

/// Something new while minimized: make the taskbar button blink until it is opened.
pub fn flash() {
    use windows::Win32::UI::WindowsAndMessaging::{FlashWindowEx, FLASHWINFO, FLASHW_TIMERNOFG, FLASHW_TRAY};
    POPUP.with(|p| {
        if let Some(p) = p.borrow().as_ref() {
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd: p.hwnd,
                dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            unsafe {
                let _ = FlashWindowEx(&info);
            }
        }
    });
}
