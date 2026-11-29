//! Stage 1 tool: shows which program connects where, by reading Windows' own connection
//! audit events. Blocks nothing.

#[cfg(windows)]
fn main() {
    if let Err(message) = netveto::win::monitor::run() {
        eprintln!("\nError: {message}");
        eprintln!("Press Enter to close.");
        let _ = std::io::stdin().read_line(&mut String::new());
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("netveto-monitor runs on Windows only.");
    std::process::exit(1);
}
