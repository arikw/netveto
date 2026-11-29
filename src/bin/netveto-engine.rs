//! The engine. Normally runs as the Windows service "NetVeto".
//!
//!   netveto-engine.exe --install     copy to Program Files, create the service and the logon task
//!   netveto-engine.exe --uninstall   remove them and put Windows Firewall back
//!   netveto-engine.exe --restore     put Windows Firewall back only (emergency)
//!   netveto-engine.exe --service     what the service manager runs
//!   netveto-engine.exe --console     run in the foreground (testing)
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    use netveto::win::{engine, fw, pipe, service};

    let args: Vec<String> = std::env::args().collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let result: Result<(), String> = if has("--service") {
        service::run_as_service()
    } else if has("--install") {
        let spare = args.iter().position(|a| a == "--spare").and_then(|i| args.get(i + 1)).and_then(|p| p.parse().ok());
        service::install(spare)
    } else if has("--uninstall") {
        service::uninstall()
    } else if has("--restore") {
        fw::restore_now()
    } else if has("--console") {
        engine::Engine::start().and_then(|e| {
            let r = pipe::serve(e.clone());
            e.shutdown();
            r
        })
    } else {
        Err("start netveto-tray.exe; this program is the service behind it".into())
    };
    if let Err(msg) = result {
        engine::log_line(&format!("{:?}: {msg}", args.get(1)));
        error_box(&msg);
        std::process::exit(1);
    }
}

#[cfg(windows)]
fn error_box(text: &str) {
    use windows::core::{w, HSTRING};
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    // The service has no desktop to show anything on.
    if std::env::args().any(|a| a == "--service") {
        return;
    }
    unsafe {
        MessageBoxW(None, &HSTRING::from(text), w!("NetVeto"), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("netveto-engine runs on Windows only.");
    std::process::exit(1);
}
