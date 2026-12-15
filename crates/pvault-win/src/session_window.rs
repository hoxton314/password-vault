//! The session window: a hidden window on a thread of its own that turns Windows' session, power
//! and end-session notifications (and the tray icon's menu) into [`SessionEvent`]s (TM-R47, D22).
//!
//! **A hidden top-level window, not a message-only one** (`HWND_MESSAGE`): message-only windows
//! get no broadcasts, and `WM_QUERYENDSESSION` / `WM_ENDSESSION` / `WM_POWERBROADCAST` are
//! broadcasts. The window is never shown (`WS_EX_TOOLWINDOW`, no `WS_VISIBLE`), so it has no
//! taskbar button.
//!
//! - **Screen lock / disconnect / logoff**: `WTSRegisterSessionNotification(NOTIFY_FOR_THIS_SESSION)`
//!   → `WM_WTSSESSION_CHANGE`. At logon this can fail with `RPC_S_INVALID_BINDING` until the Remote
//!   Desktop services are up (MS docs: wait for `Global\TermSrvReadyEvent`); the window retries
//!   every [`WTS_RETRY`] up to [`WTS_TRIES`] times and reports [`SessionEvent::Watching`] once.
//! - **Suspend**: `WM_POWERBROADCAST` / `PBT_APMSUSPEND`, broadcast to top-level windows; also
//!   registered with `RegisterSuspendResumeNotification(DEVICE_NOTIFY_WINDOW_HANDLE)` (Windows 8+),
//!   the documented way to get suspend/resume on systems where the broadcast is not enough. Both
//!   may arrive; locking twice is harmless. There is no delay inhibitor as on Linux: Windows allows
//!   "approximately two seconds" for the handler (MS docs, PBT_APMSUSPEND) and may interrupt the
//!   app after that, so the handler must lock **synchronously, before it returns** (the daemon's
//!   lock is a synchronous wipe, well under that). On Modern Standby (S0ix) machines the screen-off
//!   transition normally locks the session first (`WTS_SESSION_LOCK`), which locks the vault even
//!   if no suspend notification comes.
//! - **End of session**: `WM_QUERYENDSESSION` (lock, answer "yes, end it": we never block a
//!   shutdown) and `WM_ENDSESSION(TRUE)` (lock, then the owner stops). Windows may end the process
//!   as soon as `WM_ENDSESSION` returns, so again: lock in the handler.
//! - **Tray icon** (optional, design board 18 "Tray menu"): the key mark in the session's state
//!   (locked / unlocked / server unreachable, pixels from the owner, `crate::tray`), the tooltip
//!   `"Password Vault · <status>"`, and a native popup menu: status line, Open Password Vault
//!   (default), Lock now (greyed unless it can lock), Quit. The owner changes the look with
//!   [`TrayHandle::set`]. Re-added (and re-rendered at the current size) when Explorer restarts
//!   (`TaskbarCreated`) or the display / DPI changes.
//!
//! The handler runs on the window thread. It must be quick and must not panic (a panic is caught
//! and logged, the event is lost).

use std::cell::{Cell, RefCell};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    HPOWERNOTIFY, RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetCursorPos, GetMessageW,
    GetWindowLongPtrW, HWND_MESSAGE, IDI_SHIELD, KillTimer, LoadIconW, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
    SetMenuDefaultItem, SetTimer, SetWindowLongPtrW, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY,
    WM_DISPLAYCHANGE, WM_DPICHANGED, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL,
    WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_TIMER, WM_WTSSESSION_CHANGE, WNDCLASSW,
    WS_EX_TOOLWINDOW, WS_OVERLAPPED, WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT,
    WTS_REMOTE_CONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF,
    WTS_SESSION_LOGON, WTS_SESSION_UNLOCK,
};

use crate::icon::{self, OwnedIcon};
use crate::session::{self, SessionEvent, pbt, wts};
use crate::tray::{self as model, IconRenderer, MenuEntry, TrayLook};
use crate::wide::to_wide;

// The pure codes in `session` are the SDK's.
const _: () = {
    assert!(wts::CONSOLE_CONNECT == WTS_CONSOLE_CONNECT);
    assert!(wts::CONSOLE_DISCONNECT == WTS_CONSOLE_DISCONNECT);
    assert!(wts::REMOTE_CONNECT == WTS_REMOTE_CONNECT);
    assert!(wts::REMOTE_DISCONNECT == WTS_REMOTE_DISCONNECT);
    assert!(wts::SESSION_LOGON == WTS_SESSION_LOGON);
    assert!(wts::SESSION_LOGOFF == WTS_SESSION_LOGOFF);
    assert!(wts::SESSION_LOCK == WTS_SESSION_LOCK);
    assert!(wts::SESSION_UNLOCK == WTS_SESSION_UNLOCK);
    assert!(pbt::APM_SUSPEND == PBT_APMSUSPEND);
    assert!(pbt::APM_RESUME_SUSPEND == PBT_APMRESUMESUSPEND);
    assert!(pbt::APM_RESUME_AUTOMATIC == PBT_APMRESUMEAUTOMATIC);
};

/// Delay between `WTSRegisterSessionNotification` attempts at logon.
pub const WTS_RETRY: Duration = Duration::from_secs(2);
/// Attempts before giving up (two minutes).
pub const WTS_TRIES: u32 = 60;

const CLASS_NAME: &str = "PasswordVaultSessionWindow";
/// Our own "close the window now" (from [`SessionWindow::close`]; no event).
const WM_APP_QUIT: u32 = WM_APP + 1;
/// The tray icon's callback message.
const WM_APP_TRAY: u32 = WM_APP + 2;
/// The owner changed the tray's look ([`TrayHandle::set`]).
const WM_APP_TRAY_LOOK: u32 = WM_APP + 3;
const TIMER_WTS: usize = 1;
const TRAY_ID: u32 = 1;

/// The event handler (runs on the window thread).
pub type Handler = Box<dyn Fn(SessionEvent) + Send + 'static>;

/// Options of [`SessionWindow::start`].
#[derive(Debug, Clone, Default)]
pub struct SessionWindowOptions {
    /// Show a tray icon, starting with this look (`None`: no tray icon).
    pub tray: Option<TrayLook>,
}

/// The running session window; [`close`](Self::close) (or drop) destroys it and joins its thread.
#[derive(Debug)]
pub struct SessionWindow {
    /// The window handle as an integer (an `HWND` is a pointer, not `Send`).
    hwnd: isize,
    thread: Option<JoinHandle<()>>,
    tray: Arc<TrayShared>,
}

/// The tray's look, shared between the owner ([`TrayHandle`]) and the window thread.
#[derive(Debug)]
struct TrayShared {
    look: Mutex<Option<TrayLook>>,
    /// False once the window is destroyed: no more posts to its (possibly reused) handle.
    alive: AtomicBool,
}

/// Changes the tray icon's look from any thread (cheap to clone). Does nothing when the window
/// has no tray icon or is gone.
#[derive(Debug, Clone)]
pub struct TrayHandle {
    hwnd: isize,
    shared: Arc<TrayShared>,
}

impl TrayHandle {
    /// Shows `look` (icon, tooltip, menu); the window thread applies it. False once the window
    /// is gone or has no tray icon (the caller can stop updating).
    pub fn set(&self, look: TrayLook) -> bool {
        // `alive` is checked and posted under the lock WM_DESTROY clears it under, so the handle
        // can't be destroyed (and reused) in between.
        let mut cur = self.shared.look.lock().unwrap_or_else(|e| e.into_inner());
        let Some(cur) = cur.as_mut() else {
            return false;
        };
        if !self.shared.alive.load(Ordering::Acquire) {
            return false;
        }
        *cur = look;
        // SAFETY: the window is alive (checked under the lock above).
        unsafe { PostMessageW(self.hwnd as HWND, WM_APP_TRAY_LOOK, 0, 0) };
        true
    }
}

/// Per-window state, reached through `GWLP_USERDATA`. Shared (`&`) only: the window procedure can
/// be re-entered (a tray menu's modal loop dispatches messages), so nothing here is `&mut`.
struct State {
    handler: Handler,
    tray: Arc<TrayShared>,
    /// The icon the notification area shows now (kept alive while shown).
    tray_icon: RefCell<Option<OwnedIcon>>,
    taskbar_created: u32,
    wts_registered: Cell<bool>,
    wts_tries: Cell<u32>,
    power: Cell<HPOWERNOTIFY>,
}

impl State {
    fn emit(&self, ev: SessionEvent) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.handler)(ev)));
        if r.is_err() {
            tracing::error!("session window handler panicked");
        }
    }
}

impl SessionWindow {
    /// Creates the window on a new thread and starts its message loop. Returns once the window
    /// exists (session and power notifications are registered by then, or being retried).
    pub fn start(opts: SessionWindowOptions, handler: Handler) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<io::Result<isize>>();
        let tray = Arc::new(TrayShared {
            look: Mutex::new(opts.tray),
            alive: AtomicBool::new(true),
        });
        let t = tray.clone();
        let thread = std::thread::Builder::new()
            .name("pvault-session-window".into())
            .spawn(move || window_thread(t, handler, tx))?;
        match rx.recv() {
            Ok(Ok(hwnd)) => Ok(Self {
                hwnd,
                thread: Some(thread),
                tray,
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other("session window thread ended early"))
            }
        }
    }

    /// A handle that changes the tray icon's look.
    pub fn tray_handle(&self) -> TrayHandle {
        TrayHandle {
            hwnd: self.hwnd,
            shared: self.tray.clone(),
        }
    }

    /// Destroys the window (tray icon removed, notifications unregistered) and joins its thread.
    pub fn close(&mut self) {
        if let Some(t) = self.thread.take() {
            // SAFETY: posting to a window handle is safe even if the window is gone (fails).
            unsafe { PostMessageW(self.hwnd as HWND, WM_APP_QUIT, 0, 0) };
            let _ = t.join();
        }
    }
}

impl Drop for SessionWindow {
    fn drop(&mut self) {
        self.close();
    }
}

fn window_thread(tray: Arc<TrayShared>, handler: Handler, tx: mpsc::Sender<io::Result<isize>>) {
    // SAFETY: null = this process's module; no other preconditions.
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class = to_wide(CLASS_NAME);
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance,
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    // SAFETY: `wc` is fully initialised; `class` outlives the registration's use (the thread's
    // lifetime). A second registration in the same process fails with ERROR_CLASS_ALREADY_EXISTS,
    // which CreateWindowExW then tolerates (the class is the same).
    unsafe { RegisterClassW(&wc) };
    let title = to_wide("Password Vault");
    // SAFETY: class and title strings are NUL-terminated and alive; no parent, menu or params.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        let _ = tx.send(Err(io::Error::last_os_error()));
        return;
    }
    let tc = to_wide("TaskbarCreated");
    let state = Box::new(State {
        handler,
        tray,
        tray_icon: RefCell::new(None),
        // SAFETY: `tc` is NUL-terminated.
        taskbar_created: unsafe { RegisterWindowMessageW(tc.as_ptr()) },
        wts_registered: Cell::new(false),
        wts_tries: Cell::new(0),
        power: Cell::new(0),
    });
    let state_ptr = Box::into_raw(state);
    // SAFETY: `hwnd` is our window; the pointer stays valid until WM_DESTROY clears it and the
    // box is freed after the message loop (below).
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize) };
    // SAFETY: just stored; only shared references are made from it.
    let state = unsafe { &*state_ptr };

    try_register_wts(hwnd, state);
    if !state.wts_registered.get() {
        // SAFETY: our window; a timer without a callback posts WM_TIMER.
        unsafe { SetTimer(hwnd, TIMER_WTS, WTS_RETRY.as_millis() as u32, None) };
    }
    // SAFETY: `hwnd` is a valid window handle (DEVICE_NOTIFY_WINDOW_HANDLE).
    let power = unsafe { RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) };
    if power == 0 {
        tracing::warn!(error = %io::Error::last_os_error(), "RegisterSuspendResumeNotification failed; relying on the WM_POWERBROADCAST broadcast");
    }
    state.power.set(power);
    show_tray(hwnd, state, true);
    let _ = tx.send(Ok(hwnd as isize));

    let mut msg = MSG::default();
    // SAFETY: `msg` is a valid out buffer; messages for any window of this thread.
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: `msg` was filled by GetMessageW.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    // SAFETY: WM_DESTROY cleared GWLP_USERDATA, so no window procedure can reach the state now;
    // the box is freed exactly once.
    drop(unsafe { Box::from_raw(state_ptr) });
}

fn try_register_wts(hwnd: HWND, state: &State) {
    // SAFETY: `hwnd` is our window.
    if unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } != 0 {
        state.wts_registered.set(true);
        tracing::info!("session notifications registered");
        state.emit(SessionEvent::Watching(Ok(())));
        return;
    }
    let e = io::Error::last_os_error();
    let tries = state.wts_tries.get() + 1;
    state.wts_tries.set(tries);
    if tries >= WTS_TRIES {
        // SAFETY: our window and timer id (no-op if no timer).
        unsafe { KillTimer(hwnd, TIMER_WTS) };
        tracing::error!(error = %e, "WTSRegisterSessionNotification failed for good");
        state.emit(SessionEvent::Watching(Err(format!(
            "session notifications unavailable ({e}): the vault does not lock with the screen"
        ))));
    } else {
        tracing::debug!(error = %e, tries, "WTSRegisterSessionNotification failed; retrying");
    }
}

fn tray_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ID,
        ..Default::default()
    }
}

/// The current look, if the window has a tray icon.
fn current_look(state: &State) -> Option<TrayLook> {
    state
        .tray
        .look
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Adds the icon (`NIM_ADD`) or updates it (`NIM_MODIFY`) to the current look, rendered at the
/// current notification-area size.
fn show_tray(hwnd: HWND, state: &State, add: bool) {
    let Some(look) = current_look(state) else {
        return;
    };
    let icon = icon::render(&look.icon, icon::small_icon_size(hwnd));
    let mut nid = tray_data(hwnd);
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    nid.hIcon = match &icon {
        Some(i) => i.handle(),
        // SAFETY: a stock system icon (shared, never destroyed by us); only if ours failed.
        None => unsafe { LoadIconW(std::ptr::null_mut(), IDI_SHIELD) },
    };
    let tip = model::tooltip(&look.status_line);
    let n = tip.len().min(nid.szTip.len() - 1);
    nid.szTip[..n].copy_from_slice(&tip[..n]);
    nid.szTip[n] = 0;
    // SAFETY: `nid` is fully initialised and lives across the call; its icon stays alive below.
    let mut ok = unsafe { Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &nid) } != 0;
    if !ok {
        // Modify: not there (yet), the taskbar may have come up since. Add: already there.
        // SAFETY: as above.
        ok = unsafe { Shell_NotifyIconW(if add { NIM_MODIFY } else { NIM_ADD }, &nid) } != 0;
    }
    if ok {
        // The shell copied the icon; keep ours alive while shown anyway, free the previous one.
        *state.tray_icon.borrow_mut() = icon;
    } else {
        // No taskbar yet (early logon): TaskbarCreated adds it later.
        tracing::info!("tray icon not shown yet (no taskbar)");
    }
}

fn remove_tray(hwnd: HWND, state: &State) {
    if current_look(state).is_some() {
        let nid = tray_data(hwnd);
        // SAFETY: `nid` identifies our icon by window and id.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
    }
    state.tray_icon.borrow_mut().take();
}

/// Copies `text` into a fixed UTF-16 field, truncated, NUL-terminated.
fn fill_wide(dst: &mut [u16], text: &str) {
    let w: Vec<u16> = text
        .encode_utf16()
        .take(dst.len().saturating_sub(1))
        .collect();
    dst[..w.len()].copy_from_slice(&w);
    if let Some(z) = dst.get_mut(w.len()) {
        *z = 0;
    }
}

/// Shows a warning balloon (a notification on Windows 10/11) from a temporary tray icon drawn by
/// `icon` (the key mark; the stock shield if it can't be made), keeps it for `show_for`, then
/// removes the icon. For a process that has no session window of its own (`pvault-winsvc`
/// refusing to start). Blocks for `show_for`.
pub fn warning_balloon(
    title: &str,
    text: &str,
    icon: &IconRenderer,
    show_for: Duration,
) -> io::Result<()> {
    let class = to_wide("STATIC");
    // SAFETY: `class` is NUL-terminated UTF-16 alive for the call; STATIC needs no registration;
    // HWND_MESSAGE makes a message-only window (enough to own a notify icon without callbacks).
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if hwnd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut nid = tray_data(hwnd);
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
    // Lives until the end of the function, after NIM_DELETE.
    let key = icon::render(icon, icon::small_icon_size(hwnd));
    nid.hIcon = match &key {
        Some(i) => i.handle(),
        // SAFETY: a stock system icon (shared, never destroyed by us).
        None => unsafe { LoadIconW(std::ptr::null_mut(), IDI_SHIELD) },
    };
    fill_wide(&mut nid.szTip, "Password Vault");
    fill_wide(&mut nid.szInfoTitle, title);
    fill_wide(&mut nid.szInfo, text);
    nid.dwInfoFlags = NIIF_WARNING;
    // SAFETY: `nid` is fully initialised and lives across the call.
    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) } != 0;
    let r = if added {
        std::thread::sleep(show_for);
        // SAFETY: `nid` identifies our icon by window and id.
        unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
        Ok(())
    } else {
        Err(io::Error::other("no taskbar to show a notification"))
    };
    // SAFETY: a window this thread created, destroyed once.
    unsafe { DestroyWindow(hwnd) };
    r
}

/// Shows the popup menu for the current look at the cursor; the chosen command, if any.
fn tray_menu(hwnd: HWND, state: &State) -> Option<session::TrayCommand> {
    let look = current_look(state)?;
    let entries = model::menu(&look.status_line, look.can_lock);
    // Wide strings outlive the menu calls.
    let texts: Vec<Vec<u16>> = entries
        .iter()
        .map(|e| match e {
            MenuEntry::Info { text, .. } => to_wide(text),
            MenuEntry::Action { label, .. } => to_wide(label),
            MenuEntry::Separator => Vec::new(),
        })
        .collect();
    // SAFETY: plain menu calls on a menu we create and destroy here; strings NUL-terminated and
    // alive for the calls; TrackPopupMenu with TPM_RETURNCMD returns the chosen id (0 = none).
    let cmd = unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return None;
        }
        for (e, text) in entries.iter().zip(&texts) {
            match e {
                MenuEntry::Info { id, .. } => {
                    AppendMenuW(menu, MF_STRING | MF_GRAYED, *id, text.as_ptr());
                }
                MenuEntry::Separator => {
                    AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                }
                MenuEntry::Action {
                    id,
                    enabled,
                    default,
                    ..
                } => {
                    let flags = if *enabled {
                        MF_STRING
                    } else {
                        MF_STRING | MF_GRAYED
                    };
                    AppendMenuW(menu, flags, *id, text.as_ptr());
                    if *default {
                        // Bold, as Windows draws a default item.
                        SetMenuDefaultItem(menu, *id as u32, 0);
                    }
                }
            }
        }
        let mut pt = POINT::default();
        GetCursorPos(&mut pt);
        // Without this the menu doesn't close when clicking elsewhere (KB135788).
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        cmd
    };
    // Only an enabled action of the menu that was shown (a greyed Lock does nothing).
    model::command_for(&entries, cmd.max(0) as usize)
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: GWLP_USERDATA holds null or the `State` pointer set by `window_thread`, valid until
    // WM_DESTROY clears it (the box is freed only after the message loop ends).
    let state = unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const State).as_ref() };
    let Some(state) = state else {
        // SAFETY: default processing for our own window.
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    };
    match msg {
        WM_WTSSESSION_CHANGE => {
            if let Some(ev) = session::from_wts(wparam as u32) {
                state.emit(ev);
            }
            0
        }
        WM_POWERBROADCAST => {
            if let Some(ev) = session::from_power(wparam as u32) {
                state.emit(ev);
            }
            1
        }
        WM_QUERYENDSESSION => {
            state.emit(SessionEvent::EndingSession);
            // TRUE: never block the end of the session.
            1
        }
        WM_ENDSESSION => {
            if wparam != 0 {
                state.emit(SessionEvent::EndingSession);
            }
            0
        }
        WM_CLOSE => {
            state.emit(SessionEvent::Close);
            0
        }
        WM_TIMER if wparam == TIMER_WTS => {
            if state.wts_registered.get() {
                // SAFETY: our window and timer.
                unsafe { KillTimer(hwnd, TIMER_WTS) };
            } else {
                try_register_wts(hwnd, state);
                if state.wts_registered.get() {
                    // SAFETY: as above.
                    unsafe { KillTimer(hwnd, TIMER_WTS) };
                }
            }
            0
        }
        WM_APP_TRAY => {
            match (lparam & 0xffff) as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    state.emit(SessionEvent::Tray(session::TrayCommand::Open))
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => {
                    if let Some(cmd) = tray_menu(hwnd, state) {
                        state.emit(SessionEvent::Tray(cmd));
                    }
                }
                _ => {}
            }
            0
        }
        WM_APP_TRAY_LOOK => {
            show_tray(hwnd, state, false);
            0
        }
        WM_DPICHANGED | WM_DISPLAYCHANGE => {
            // The notification-area size may have changed: re-render.
            show_tray(hwnd, state, false);
            // SAFETY: default processing for our own window.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_APP_QUIT => {
            // SAFETY: our own window, on its thread.
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            {
                // Under the lock TrayHandle::set posts under (no post to a reused handle).
                let _g = state.tray.look.lock().unwrap_or_else(|e| e.into_inner());
                state.tray.alive.store(false, Ordering::Release);
            }
            remove_tray(hwnd, state);
            // SAFETY: our window; unregistering what was registered (no-ops otherwise).
            unsafe {
                if state.wts_registered.get() {
                    WTSUnRegisterSessionNotification(hwnd);
                }
                let p = state.power.replace(0);
                if p != 0 {
                    UnregisterSuspendResumeNotification(p);
                }
                KillTimer(hwnd, TIMER_WTS);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                PostQuitMessage(0);
            }
            0
        }
        m if m != 0 && m == state.taskbar_created => {
            show_tray(hwnd, state, true);
            0
        }
        // SAFETY: default processing for our own window.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// The window starts, reports that it watches the session, and closes cleanly.
    #[test]
    fn starts_watches_and_closes() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        let mut w = SessionWindow::start(
            SessionWindowOptions::default(),
            Box::new(move |ev| s.lock().unwrap().push(ev)),
        )
        .unwrap();
        w.close();
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, SessionEvent::Watching(_))),
            "a Watching event"
        );
    }

    /// WM_CLOSE from outside becomes a Close event (the window stays until `close`).
    #[test]
    fn wm_close_is_an_event() {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let mut w = SessionWindow::start(
            SessionWindowOptions::default(),
            Box::new(move |ev| {
                let _ = tx.lock().unwrap().send(ev);
            }),
        )
        .unwrap();
        // SAFETY: posting to our own live window.
        unsafe { PostMessageW(w.hwnd as HWND, WM_CLOSE, 0, 0) };
        let got = loop {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                SessionEvent::Watching(_) => continue,
                e => break e,
            }
        };
        assert_eq!(got, SessionEvent::Close);
        w.close();
    }
}
