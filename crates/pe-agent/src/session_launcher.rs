//! SYSTEM-level Console Session Supervisor (`--console-supervisor`).
//!
//! When installed via Task Scheduler (`ONSTART`, `RU SYSTEM`), this supervisor
//! runs in Session 0, prevents system sleep, monitors `WTSGetActiveConsoleSessionId()`,
//! and spawns a SYSTEM-privileged `pe-agent.exe` worker inside the active console
//! session (`WinSta0\Default` with full access to `Winlogon` lock/login desktop).
//! When a user logs off or switches sessions, the supervisor automatically relaunches
//! the worker into the new active console session so remote view & input stay alive.

#[cfg(windows)]
pub fn run_console_supervisor() -> anyhow::Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::time::Duration;
    use tracing::{error, info, warn};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, STILL_ACTIVE};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary,
        TokenSessionId, TOKEN_ALL_ACCESS,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken,
        TerminateProcess, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
    };

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn quote_arg(a: &str) -> String {
        if a.contains(' ') || a.contains('\t') || a.contains('"') {
            format!("\"{}\"", a.replace('"', "\\\""))
        } else {
            a.to_string()
        }
    }

    fn is_alive(h: HANDLE) -> bool {
        if h.is_null() {
            return false;
        }
        unsafe {
            let mut code: u32 = 0;
            if GetExitCodeProcess(h, &mut code) != 0 {
                code == STILL_ACTIVE as u32
            } else {
                false
            }
        }
    }

    fn spawn_in_session(session_id: u32, cmdline: &str) -> anyhow::Result<HANDLE> {
        unsafe {
            let mut cur_token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut cur_token) == 0 {
                anyhow::bail!(
                    "OpenProcessToken failed: {}",
                    std::io::Error::last_os_error()
                );
            }

            let mut dup_token: HANDLE = null_mut();
            let dup_ok = DuplicateTokenEx(
                cur_token,
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut dup_token,
            );
            CloseHandle(cur_token);
            if dup_ok == 0 {
                anyhow::bail!(
                    "DuplicateTokenEx failed: {}",
                    std::io::Error::last_os_error()
                );
            }

            let set_ok = SetTokenInformation(
                dup_token,
                TokenSessionId,
                &session_id as *const u32 as *const _,
                std::mem::size_of::<u32>() as u32,
            );
            if set_ok == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(dup_token);
                anyhow::bail!("SetTokenInformation(TokenSessionId={session_id}) failed: {err}");
            }

            let mut desktop_w = to_wide_null("winsta0\\default");
            let mut cmd_w = to_wide_null(cmdline);

            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop_w.as_mut_ptr();

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessAsUserW(
                dup_token,
                null(),
                cmd_w.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_NO_WINDOW,
                null(),
                null(),
                &si,
                &mut pi,
            );
            CloseHandle(dup_token);

            if created == 0 {
                anyhow::bail!(
                    "CreateProcessAsUserW(session={session_id}) failed: {}",
                    std::io::Error::last_os_error()
                );
            }

            CloseHandle(pi.hThread);
            info!(
                "[SUPERVISOR] Launched pe-agent worker (PID={}) in console session {}",
                pi.dwProcessId, session_id
            );
            Ok(pi.hProcess)
        }
    }

    let exe = std::env::current_exe()?;
    let mut parts = vec![quote_arg(&exe.to_string_lossy())];
    for arg in std::env::args().skip(1) {
        if arg == "--console-supervisor" {
            continue;
        }
        parts.push(quote_arg(&arg));
    }
    let worker_cmdline = parts.join(" ");

    info!("[SUPERVISOR] Starting Console Session Supervisor (sleep prevention + logon/lock desktop support)");
    crate::desktop::prevent_system_sleep();

    let mut current_session: Option<u32> = None;
    let mut worker_handle: HANDLE = null_mut();
    let mut tick: u32 = 0;

    loop {
        if tick % 15 == 0 {
            crate::desktop::prevent_system_sleep();
        }
        tick = tick.wrapping_add(1);

        let active_sid = unsafe { WTSGetActiveConsoleSessionId() };
        if active_sid == 0xFFFF_FFFF {
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }

        let need_spawn = match current_session {
            Some(sid) if sid == active_sid && is_alive(worker_handle) => false,
            _ => true,
        };

        if need_spawn {
            if !worker_handle.is_null() {
                if is_alive(worker_handle) {
                    warn!(
                        "[SUPERVISOR] Console session changed ({:?} -> {}), restarting worker...",
                        current_session, active_sid
                    );
                    unsafe {
                        TerminateProcess(worker_handle, 0);
                    }
                }
                unsafe {
                    CloseHandle(worker_handle);
                }
                worker_handle = null_mut();
            }

            match spawn_in_session(active_sid, &worker_cmdline) {
                Ok(h) => {
                    worker_handle = h;
                    current_session = Some(active_sid);
                }
                Err(e) => {
                    error!("[SUPERVISOR] Worker spawn failed (session={active_sid}): {e:#}");
                    current_session = None;
                }
            }
        }

        std::thread::sleep(Duration::from_secs(2));
    }
}

#[cfg(not(windows))]
pub fn run_console_supervisor() -> anyhow::Result<()> {
    anyhow::bail!("--console-supervisor is only supported on Windows");
}
