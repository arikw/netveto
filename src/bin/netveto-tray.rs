//! The icon next to the clock. Start this one: it starts the engine (asking for
//! administrator rights once) and opens the screens.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    netveto::win::tray::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("netveto-tray runs on Windows only.");
    std::process::exit(1);
}
