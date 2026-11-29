//! The only way to talk to the engine: the named pipe `\\.\pipe\NetVeto`.
//!
//! Its security descriptor lets only SYSTEM and Administrators in. A process of the same user
//! running without elevation (and so most malware) has the Administrators group only as
//! "deny", so Windows refuses it. One request per connection: a JSON line
//! `{"method","path","body"}` in, a JSON line out.

use std::time::Duration;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_SHARE_NONE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use super::engine::Engine;

pub const PIPE_NAME: PCWSTR = w!(r"\\.\pipe\NetVeto");
/// SYSTEM and Administrators: full access. Nobody else.
const PIPE_SDDL: PCWSTR = w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)");

fn read_line(h: HANDLE) -> Option<String> {
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let mut n = 0u32;
        unsafe { ReadFile(h, Some(&mut buf), Some(&mut n), None).ok()? };
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n as usize]);
        if data.last() == Some(&b'\n') || data.len() > 4 << 20 {
            break;
        }
    }
    String::from_utf8(data).ok()
}

fn write_all(h: HANDLE, text: &str) -> bool {
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        let mut n = 0u32;
        if unsafe { WriteFile(h, Some(rest), Some(&mut n), None) }.is_err() || n == 0 {
            return false;
        }
        rest = &rest[n as usize..];
    }
    true
}

/// Serves the pipe forever (one thread per connection, since /api/wait blocks).
pub fn serve(engine: Engine) -> Result<(), String> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PIPE_SDDL, SDDL_REVISION_1, &mut sd, None)
            .map_err(|e| format!("pipe security: {e}"))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let sa_ptr = &sa as *const SECURITY_ATTRIBUTES as usize;
        // The first instance must be ours: if another program made the pipe first (to pose as
        // the engine), Windows refuses this, and we say so instead of serving beside it.
        let mut first = true;
        let mut warned = false;
        while !engine.stopped() {
            let mode = if first {
                PIPE_ACCESS_DUPLEX | windows::Win32::Storage::FileSystem::FILE_FLAG_FIRST_PIPE_INSTANCE
            } else {
                PIPE_ACCESS_DUPLEX
            };
            let h = CreateNamedPipeW(
                PIPE_NAME,
                mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(sa_ptr as *const SECURITY_ATTRIBUTES),
            );
            if h.is_invalid() {
                if first && !warned {
                    warned = true;
                    super::engine::log_line("another program holds the pipe \\\\.\\pipe\\NetVeto: not serving until it is gone");
                }
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            first = false;
            let connected = ConnectNamedPipe(h, None).is_ok() || GetLastError() == ERROR_PIPE_CONNECTED;
            if !connected {
                let _ = CloseHandle(h);
                continue;
            }
            let e = engine.clone();
            let raw = h.0 as isize;
            std::thread::spawn(move || {
                let h = HANDLE(raw as *mut _);
                if let Some(line) = read_line(h) {
                    let req: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_default();
                    let method = req["method"].as_str().unwrap_or("GET");
                    let path = req["path"].as_str().unwrap_or("");
                    let body = req["body"].as_str().unwrap_or("");
                    let started = std::time::Instant::now();
                    let answer = super::api::route(&e, method, path, body);
                    let took = started.elapsed().as_millis();
                    if took > 200 && !path.starts_with("/api/wait") {
                        super::engine::log_line(&format!("slow: {method} {path} took {took} ms"));
                    }
                    let _ = write_all(h, &(answer.to_string() + "\n"));
                    let _ = FlushFileBuffers(h);
                }
                let _ = DisconnectNamedPipe(h);
                let _ = CloseHandle(h);
            });
        }
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    Ok(())
}

/// One request to the engine. None when it is not running or refuses us.
pub fn request(method: &str, path: &str, body: &str) -> Option<String> {
    unsafe {
        let mut tries = 0;
        let h = loop {
            // Identification only: the program at the other end may learn who we are, never act as us.
            let flags = windows::Win32::Storage::FileSystem::SECURITY_SQOS_PRESENT | windows::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
            match CreateFileW(PIPE_NAME, (GENERIC_READ | GENERIC_WRITE).0, FILE_SHARE_NONE, None, OPEN_EXISTING, flags, None) {
                Ok(h) => break h,
                Err(_) if GetLastError() == ERROR_PIPE_BUSY && tries < 20 => {
                    tries += 1;
                    let _ = WaitNamedPipeW(PIPE_NAME, 200);
                }
                // The server is between two pipe instances for a moment after each connection.
                Err(_) if GetLastError() == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        };
        // Only the real engine: the program at the other end must be the installed
        // netveto-engine.exe (a program that made the pipe while the service was restarting
        // would otherwise receive the keys typed in Settings and every decision).
        if !server_is_engine(h) {
            let _ = CloseHandle(h);
            return None;
        }
        let req = serde_json::json!({ "method": method, "path": path, "body": body }).to_string() + "\n";
        let answer = if write_all(h, &req) { read_line(h) } else { None };
        let _ = CloseHandle(h);
        answer.map(|a| a.trim_end().to_string())
    }
}

/// True when the engine's pipe exists (it may still refuse us).
pub fn engine_running() -> bool {
    unsafe { WaitNamedPipeW(PIPE_NAME, 0).as_bool() || GetLastError() == ERROR_PIPE_BUSY }
}

/// Whether the program serving the pipe is the installed engine (by its file), checked by the
/// tray before it sends anything.
fn server_is_engine(h: HANDLE) -> bool {
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let mut pid = 0u32;
        if GetNamedPipeServerProcessId(h, &mut pid).is_err() {
            return false;
        }
        let Ok(p) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else { return false };
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(p, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = CloseHandle(p);
        if !ok {
            return false;
        }
        let image = String::from_utf16_lossy(&buf[..len as usize]);
        let expected = super::service::install_dir().join("netveto-engine.exe");
        let same = image.eq_ignore_ascii_case(&expected.to_string_lossy());
        if !same {
            super::engine::log_line(&format!("pipe served by {image}, not the installed engine: refused"));
        }
        same
    }
}
