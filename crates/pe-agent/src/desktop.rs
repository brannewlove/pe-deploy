//! Win32 active desktop switching (Default <-> Winlogon lock/login/UAC)
//! and system sleep prevention / display wake helpers.

#[cfg(windows)]
pub fn switch_to_input_desktop() {
    use windows_sys::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, SetThreadDesktop,
    };

    // MAXIMUM_ALLOWED = 0x0200_0000
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

    unsafe {
        let hdesk = OpenInputDesktop(0, 0, MAXIMUM_ALLOWED);
        if !hdesk.is_null() {
            let _ = SetThreadDesktop(hdesk);
            let _ = CloseDesktop(hdesk);
        }
    }
}

#[cfg(not(windows))]
pub fn switch_to_input_desktop() {}

/// Prevent Windows from entering system sleep (S3/Modern Standby) while allowing
/// the monitor itself to turn off. Call periodically or at agent startup.
#[cfg(windows)]
pub fn prevent_system_sleep() {
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_AWAYMODE_REQUIRED, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
    };
    unsafe {
        SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_AWAYMODE_REQUIRED);
    }
}

#[cfg(not(windows))]
pub fn prevent_system_sleep() {}

/// Wake the display (if monitor was turned off by idle timeout) when remote input
/// or a remote control session arrives.
#[cfg(windows)]
pub fn wake_display() {
    use windows_sys::Win32::System::Power::{
        SetThreadExecutionState, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED,
    };
    unsafe {
        SetThreadExecutionState(ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED);
    }
}

#[cfg(not(windows))]
pub fn wake_display() {}
