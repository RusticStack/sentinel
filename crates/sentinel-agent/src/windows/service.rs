//! The agent as the system's service manager sees it.

use std::{io, ptr::null_mut, sync::OnceLock};

use windows_sys::{
    Win32::{
        Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR},
        System::Services::{
            RegisterServiceCtrlHandlerExW, SERVICE_CONTROL_INTERROGATE, SERVICE_RUNNING,
            SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
            SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
        },
    },
    core::{PWSTR, w},
};

static SERVE: OnceLock<fn() -> io::Result<()>> = OnceLock::new();

/// Runs `serve` as the service this process was started for. A program that is no service cannot.
pub(super) fn run(serve: fn() -> io::Result<()>) -> io::Result<()> {
    SERVE.get_or_init(|| serve);
    let table = [
        SERVICE_TABLE_ENTRYW {
            // A process with one service is not asked for its name.
            lpServiceName: w!("").cast_mut(),
            lpServiceProc: Some(service),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry and outlives the call, which returns when the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

extern "system" fn service(_count: u32, _arguments: *mut PWSTR) {
    // SAFETY: `control` has the form the manager calls, and needs no context.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(w!(""), Some(control), null_mut()) };
    if handle.is_null() {
        return;
    }
    report(handle, SERVICE_RUNNING, 0);
    let ended = SERVE.get().map(|serve| serve());
    // It serves for as long as the machine lives, so any end is a failure.
    let code = match ended {
        Some(Err(e)) => e.raw_os_error().map_or(1, i32::cast_unsigned),
        _ => 1,
    };
    report(handle, SERVICE_STOPPED, code);
}

/// It takes no order to stop: only the end of the machine ends it.
extern "system" fn control(
    control: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, failure: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: 0,
        dwWin32ExitCode: if failure == 0 {
            NO_ERROR
        } else {
            ERROR_SERVICE_SPECIFIC_ERROR
        },
        dwServiceSpecificExitCode: failure,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: `handle` is the one the manager gave out. There is nobody to tell of a failure.
    unsafe { SetServiceStatus(handle, &status) };
}
