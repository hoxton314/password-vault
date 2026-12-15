//! Bringing the running `pvault-desktop` window to the front (single instance, second launch).
//!
//! The second process finds the first one's top-level window with `EnumWindows` +
//! `GetWindowThreadProcessId` (by pid, which the instance lock file records; or, when the pid is
//! unknown, by window title and the owning process's exe name), restores it if minimised and
//! calls `SetForegroundWindow`.
//!
//! Windows only lets a process take the foreground under
//! [the rules of `SetForegroundWindow`](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setforegroundwindow):
//! a process the user just started (from the Start menu, a shortcut or a terminal) normally
//! qualifies, so it can hand the foreground to the first window. It also calls
//! `AllowSetForegroundWindow(<first pid>)` so the first process may take the foreground itself
//! if it ever tries. When Windows refuses anyway, it flashes the taskbar button instead.

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, TRUE};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, EnumWindows, FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx,
    GW_OWNER, GetWindow, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    SW_RESTORE, SetForegroundWindow, ShowWindow,
};

/// Which window to bring to the front.
#[derive(Debug, Clone, Copy)]
pub enum Find<'a> {
    /// The visible top-level window of this process.
    Pid(u32),
    /// A visible top-level window titled exactly `title`, of a process whose exe file name is
    /// `exe` (case-insensitive, e.g. `pvault-desktop.exe`).
    TitleAndExe {
        /// Window title.
        title: &'a str,
        /// Exe file name.
        exe: &'a str,
    },
}

/// What [`bring_to_front`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focused {
    /// The window is in the foreground now.
    Foreground,
    /// Windows refused the foreground change; the taskbar button flashes.
    Flashed,
}

struct Search<'a> {
    find: Find<'a>,
    found: Option<(HWND, u32)>,
}

fn window_title(hwnd: HWND) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: `buf` is writable for its length, which we pass.
    let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

/// The exe file name (no directory) of process `pid`.
fn exe_name(pid: u32) -> Option<String> {
    // SAFETY: no pointer arguments; null is checked.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `h` is a process handle we own; `buf`/`len` describe a writable buffer.
    let ok =
        unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    // SAFETY: `h` came from OpenProcess and is closed once.
    unsafe { CloseHandle(h) };
    if ok == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&buf[..len as usize]);
    full.rsplit(['\\', '/']).next().map(str::to_owned)
}

unsafe extern "system" fn visit(hwnd: HWND, lparam: LPARAM) -> i32 {
    // SAFETY: `lparam` is the `&mut Search` that `bring_to_front` passed to EnumWindows, alive
    // and not otherwise borrowed during the enumeration.
    let search = unsafe { &mut *(lparam as *mut Search<'_>) };
    // SAFETY: `hwnd` is a window handle EnumWindows gave us; the calls only query it.
    let candidate = unsafe { IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() };
    if !candidate {
        return TRUE;
    }
    let mut pid = 0u32;
    // SAFETY: `pid` is a valid out pointer.
    unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    let hit = match search.find {
        Find::Pid(want) => pid == want,
        Find::TitleAndExe { title, exe } => {
            window_title(hwnd) == title
                && exe_name(pid).is_some_and(|n| n.eq_ignore_ascii_case(exe))
        }
    };
    if hit {
        search.found = Some((hwnd, pid));
        return 0; // stop
    }
    TRUE
}

/// Finds the window and brings it to the front. `Err(NotFound)` if there is none.
pub fn bring_to_front(find: Find<'_>) -> io::Result<Focused> {
    let mut search = Search { find, found: None };
    // SAFETY: `visit` matches WNDENUMPROC and only uses `lparam` as the `Search` passed here,
    // which outlives the (synchronous) enumeration. EnumWindows returns 0 also when the callback
    // stops it, so its result is not an error signal here.
    unsafe { EnumWindows(Some(visit), &mut search as *mut Search<'_> as LPARAM) };
    let Some((hwnd, pid)) = search.found else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no Password Vault window found",
        ));
    };
    // SAFETY: plain calls on a window handle we just found (if it closed meanwhile they fail
    // harmlessly).
    unsafe {
        AllowSetForegroundWindow(pid);
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        if SetForegroundWindow(hwnd) != 0 {
            return Ok(Focused::Foreground);
        }
        let info = FLASHWINFO {
            cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
            hwnd,
            dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
            uCount: 0,
            dwTimeout: 0,
        };
        FlashWindowEx(&info);
    }
    Ok(Focused::Flashed)
}
