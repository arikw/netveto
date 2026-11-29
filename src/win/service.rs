//! The engine as a Windows service ("NetVeto"), and installing / removing it.
//!
//! Installed layout: `%ProgramFiles%\NetVeto\` holds the programs; the service
//! runs `netveto-engine.exe --service` as LocalSystem, starts with Windows and is restarted
//! by Windows if it fails. The tray starts at logon through a scheduled task that runs it
//! with administrator rights (no UAC prompt), so programs without those rights cannot reach
//! its windows or the engine.

use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Mutex;
use std::time::Duration;

use windows::core::{w, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, NO_ERROR};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    StartServiceW, SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_ALL_ACCESS, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use super::engine::{log_line, Engine};

pub const SERVICE_NAME: PCWSTR = w!("NetVeto");
pub const TASK_NAME: &str = "NetVeto Tray";
const DISPLAY_NAME: PCWSTR = w!("NetVeto");

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static STOP_TX: Mutex<Option<Sender<bool>>> = Mutex::new(None);

pub fn install_dir() -> PathBuf {
    let base = super::secure::program_files();
    base.join("NetVeto")
}

fn set_status(state: windows::Win32::System::Services::SERVICE_STATUS_CURRENT_STATE, accept: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst);
    if h == 0 {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accept,
        dwWin32ExitCode: NO_ERROR.0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 15000,
    };
    unsafe {
        let _ = SetServiceStatus(SERVICE_STATUS_HANDLE(h as *mut _), &status);
    }
}

unsafe extern "system" fn control_handler(control: u32, _: u32, _: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    match control {
        // Stop: put Windows Firewall back. Shutdown: keep blocking, so the computer is
        // protected from the moment it starts again (the service resumes then).
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            set_status(SERVICE_STOP_PENDING, 0);
            if let Some(tx) = STOP_TX.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
                let _ = tx.send(control == SERVICE_CONTROL_STOP);
            }
            NO_ERROR.0
        }
        _ => NO_ERROR.0,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let Ok(h) = RegisterServiceCtrlHandlerExW(SERVICE_NAME, Some(control_handler), None) else { return };
    STATUS_HANDLE.store(h.0 as isize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0);
    let (tx, rx) = channel::<bool>();
    *STOP_TX.lock().unwrap_or_else(|p| p.into_inner()) = Some(tx);

    let engine = match Engine::start() {
        Ok(e) => e,
        Err(msg) => {
            log_line(&format!("service: start failed: {msg}"));
            set_status(SERVICE_STOPPED, 0);
            return;
        }
    };
    let e = engine.clone();
    std::thread::spawn(move || {
        if let Err(msg) = super::pipe::serve(e) {
            log_line(&msg);
        }
    });
    set_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    log_line("service: running");

    let restore = rx.recv().unwrap_or(true);
    if restore {
        engine.shutdown();
        log_line("service: stopped, firewall restored");
    } else {
        engine.shutdown_keep_blocking();
        log_line("service: Windows is shutting down; blocking stays on");
    }
    set_status(SERVICE_STOPPED, 0);
}

/// Called for `netveto-engine.exe --service` (by the service control manager).
pub fn run_as_service() -> Result<(), String> {
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(SERVICE_NAME.0 as *mut _), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| format!("not started by the service manager: {e}"))
}

fn run(cmd: &str, args: &[&str]) -> bool {
    use std::os::windows::process::CommandExt;
    // By full path in System32: a bare name is looked for in this program's own folder first,
    // where (during install, the download folder) a planted schtasks.exe could be waiting.
    let exe = std::path::PathBuf::from(super::secure::windows_dir()).join("System32").join(format!("{cmd}.exe"));
    std::process::Command::new(exe)
        .args(args)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Stops the service and waits for it (the service puts the firewall back as it stops).
fn stop_and_delete_service() {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS) else { return };
        if let Ok(svc) = OpenServiceW(scm, SERVICE_NAME, SERVICE_ALL_ACCESS) {
            let mut status = SERVICE_STATUS::default();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            for _ in 0..60 {
                if QueryServiceStatus(svc, &mut status).is_err() || status.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            let _ = DeleteService(svc);
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
    }
}

/// `netveto-engine.exe --install` (elevated): copy the programs, create the service and the
/// logon task, start both.
/// `spare`: the tray process that asked for the install, so it can report how it went.
pub fn install(spare: Option<u32>) -> Result<(), String> {
    let src = std::env::current_exe().map_err(|e| e.to_string())?.parent().map(PathBuf::from).ok_or("no folder")?;
    let dst = install_dir();
    // An older install: stop it first so its files can be replaced.
    run("schtasks", &["/End", "/TN", TASK_NAME]);
    match spare {
        Some(pid) => run("taskkill", &["/F", "/IM", "netveto-tray.exe", "/FI", &format!("PID ne {pid}")]),
        None => run("taskkill", &["/F", "/IM", "netveto-tray.exe"]),
    };
    stop_and_delete_service();
    std::fs::create_dir_all(&dst).map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
    if src != dst {
        for f in ["netveto-engine.exe", "netveto-tray.exe", "WebView2Loader.dll", "netveto-monitor.exe", "README.txt", "LICENSE.txt", "THIRD-PARTY-NOTICES.txt"] {
            let from = src.join(f);
            if from.exists() {
                std::fs::copy(&from, dst.join(f)).map_err(|e| format!("cannot copy {f}: {e}"))?;
            }
        }
    }
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ALL_ACCESS).map_err(|e| format!("service manager: {e}"))?;
        let cmd = HSTRING::from(format!("\"{}\" --service", dst.join("netveto-engine.exe").display()));
        let svc = CreateServiceW(
            scm, SERVICE_NAME, DISPLAY_NAME, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL, &cmd, PCWSTR::null(), None, PCWSTR::null(), PCWSTR::null(), PCWSTR::null(),
        )
        .map_err(|e| format!("cannot create the service: {e}"))?;
        let mut desc: Vec<u16> = "Asks before programs reach the network; applies the answers to Windows Firewall."
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let d = SERVICE_DESCRIPTIONW { lpDescription: PWSTR(desc.as_mut_ptr()) };
        let _ = ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, Some(&d as *const _ as *const _));
        // If it ever stops on its own: start it again after 5 s (three times a day at most).
        let mut actions = [
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 },
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 },
            SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30000 },
        ];
        let fa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 24 * 3600,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let _ = ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, Some(&fa as *const _ as *const _));
        StartServiceW(svc, None).map_err(|e| format!("the service did not start: {e}"))?;
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    create_logon_task(&dst.join("netveto-tray.exe"))?;
    run("schtasks", &["/Run", "/TN", TASK_NAME]);
    log_line("installed");
    Ok(())
}

/// The tray at logon, with the highest rights the user has (administrator: no UAC prompt).
fn create_logon_task(tray: &std::path::Path) -> Result<(), String> {
    let user = super::secure::current_user_sid().ok_or("cannot read the current user")?;
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>NetVeto: the icon next to the clock and the question windows.</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>"{}"</Command></Exec></Actions>
</Task>"#,
        tray.display()
    );
    // In the data folder (SYSTEM and Administrators only), not %TEMP%, where the user's
    // programs could change the file between writing and reading it.
    let path = super::fw::data_dir().join("tray-task.xml");
    let mut bytes = vec![0xFF, 0xFE];
    for u in xml.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    let ok = run("schtasks", &["/Create", "/TN", TASK_NAME, "/XML", &path.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&path);
    if ok { Ok(()) } else { Err("could not create the logon task".into()) }
}

/// `netveto-engine.exe --uninstall` (elevated): remove the task and the service (which puts
/// Windows Firewall back), then the program folder. Rules in ProgramData stay.
pub fn uninstall() -> Result<(), String> {
    run("schtasks", &["/End", "/TN", TASK_NAME]);
    run("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"]);
    run("taskkill", &["/F", "/IM", "netveto-tray.exe"]);
    stop_and_delete_service();
    // In case the service was already gone or broken.
    let _ = super::fw::restore_now();
    // Other rules we turned off go back on.
    super::fw::reenable_disabled();
    super::audit::restore_from_saved();
    // The running program cannot delete its own folder: leave that to a short-lived cmd.
    let dir = install_dir();
    if dir.exists() {
        let sys = std::path::PathBuf::from(super::secure::windows_dir()).join("System32");
        let _ = std::process::Command::new(sys.join("cmd.exe"))
            .args(["/C", &format!("\"{}\" -n 3 127.0.0.1 >nul & rmdir /S /Q \"{}\"", sys.join("PING.EXE").display(), dir.display())])
            .spawn();
    }
    log_line("uninstalled");
    Ok(())
}

/// Whether the service is installed (any state).
pub fn installed() -> bool {
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), windows::Win32::System::Services::SC_MANAGER_CONNECT) else { return false };
        let r = match OpenServiceW(scm, SERVICE_NAME, windows::Win32::System::Services::SERVICE_QUERY_STATUS) {
            Ok(s) => {
                let _ = CloseServiceHandle(s);
                true
            }
            Err(e) => e.code() != ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() && false,
        };
        let _ = CloseServiceHandle(scm);
        r
    }
}
