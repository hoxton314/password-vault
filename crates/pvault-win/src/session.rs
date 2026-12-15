//! What the session window (`crate::window`, Windows) reports, and how raw Win32 notification
//! codes map to it. Pure: tested on Linux.
//!
//! | Win32 | [`SessionEvent`] |
//! |---|---|
//! | `WM_WTSSESSION_CHANGE` / `WTS_SESSION_LOCK` (Win+L, screen saver lock, lid with "sign-in on wake") | [`ScreenLocked`](SessionEvent::ScreenLocked) |
//! | `WTS_SESSION_UNLOCK` | [`ScreenUnlocked`](SessionEvent::ScreenUnlocked) (informs only: nothing unlocks the vault) |
//! | `WTS_CONSOLE_DISCONNECT`, `WTS_REMOTE_DISCONNECT` (fast user switching, RDP disconnect) | [`Disconnected`](SessionEvent::Disconnected) |
//! | `WTS_SESSION_LOGOFF` | [`LoggingOff`](SessionEvent::LoggingOff) |
//! | `WM_POWERBROADCAST` / `PBT_APMSUSPEND` | [`Suspending`](SessionEvent::Suspending) |
//! | `PBT_APMRESUMEAUTOMATIC`, `PBT_APMRESUMESUSPEND` | [`Resumed`](SessionEvent::Resumed) |
//! | `WM_QUERYENDSESSION`, `WM_ENDSESSION(TRUE)` | [`EndingSession`](SessionEvent::EndingSession) |
//! | `WM_CLOSE` | [`Close`](SessionEvent::Close) |
//!
//! The numeric values are the ones of `WinUser.h` / `WtsApi32.h`; the Windows build checks them
//! against `windows-sys` at compile time.

/// The `WTS_*` codes of `WM_WTSSESSION_CHANGE` (`wParam`).
pub mod wts {
    /// A session was connected to the console.
    pub const CONSOLE_CONNECT: u32 = 0x1;
    /// A session was disconnected from the console (fast user switching).
    pub const CONSOLE_DISCONNECT: u32 = 0x2;
    /// A session was connected to a remote terminal.
    pub const REMOTE_CONNECT: u32 = 0x3;
    /// A session was disconnected from a remote terminal.
    pub const REMOTE_DISCONNECT: u32 = 0x4;
    /// A user logged on.
    pub const SESSION_LOGON: u32 = 0x5;
    /// A user is logging off.
    pub const SESSION_LOGOFF: u32 = 0x6;
    /// The session was locked.
    pub const SESSION_LOCK: u32 = 0x7;
    /// The session was unlocked.
    pub const SESSION_UNLOCK: u32 = 0x8;
}

/// The `PBT_*` codes of `WM_POWERBROADCAST` (`wParam`).
pub mod pbt {
    /// The system is about to suspend (about two seconds to react).
    pub const APM_SUSPEND: u32 = 0x4;
    /// Resumed after user input.
    pub const APM_RESUME_SUSPEND: u32 = 0x7;
    /// Resumed (always sent).
    pub const APM_RESUME_AUTOMATIC: u32 = 0x12;
}

/// A tray menu choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    /// Open (or focus) the vault window.
    Open,
    /// Lock the vault now.
    Lock,
    /// Open (or switch) the vault window on its Settings screen (`pvault-desktop --open settings`).
    Settings,
    /// Stop the background process.
    Quit,
}

/// What the session window saw. Delivered on the window's thread; the handler must be quick, and
/// for [`Suspending`](Self::Suspending) and [`EndingSession`](Self::EndingSession) it must finish
/// the lock **before returning** (Windows may suspend or end the process right after).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Session notifications are registered (`Ok`), or failed for good (`Err`, why).
    Watching(Result<(), String>),
    /// The session locked.
    ScreenLocked,
    /// The session unlocked (information only).
    ScreenUnlocked,
    /// The session was disconnected from its console or remote terminal.
    Disconnected,
    /// The user is logging off.
    LoggingOff,
    /// The machine is about to sleep or hibernate.
    Suspending,
    /// The machine woke up.
    Resumed,
    /// Windows is ending the session (log off, restart, shutdown): lock, then exit.
    EndingSession,
    /// The window was asked to close (`WM_CLOSE`): stop.
    Close,
    /// A tray menu choice.
    Tray(TrayCommand),
}

/// `WM_WTSSESSION_CHANGE`'s `wParam` → event (`None`: not interesting).
pub fn from_wts(code: u32) -> Option<SessionEvent> {
    match code {
        wts::SESSION_LOCK => Some(SessionEvent::ScreenLocked),
        wts::SESSION_UNLOCK => Some(SessionEvent::ScreenUnlocked),
        wts::CONSOLE_DISCONNECT | wts::REMOTE_DISCONNECT => Some(SessionEvent::Disconnected),
        wts::SESSION_LOGOFF => Some(SessionEvent::LoggingOff),
        _ => None,
    }
}

/// `WM_POWERBROADCAST`'s `wParam` → event (`None`: not interesting, e.g. battery changes).
pub fn from_power(code: u32) -> Option<SessionEvent> {
    match code {
        pbt::APM_SUSPEND => Some(SessionEvent::Suspending),
        pbt::APM_RESUME_AUTOMATIC | pbt::APM_RESUME_SUSPEND => Some(SessionEvent::Resumed),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wts_codes() {
        assert_eq!(
            from_wts(wts::SESSION_LOCK),
            Some(SessionEvent::ScreenLocked)
        );
        assert_eq!(
            from_wts(wts::SESSION_UNLOCK),
            Some(SessionEvent::ScreenUnlocked)
        );
        assert_eq!(
            from_wts(wts::CONSOLE_DISCONNECT),
            Some(SessionEvent::Disconnected)
        );
        assert_eq!(
            from_wts(wts::REMOTE_DISCONNECT),
            Some(SessionEvent::Disconnected)
        );
        assert_eq!(
            from_wts(wts::SESSION_LOGOFF),
            Some(SessionEvent::LoggingOff)
        );
        for quiet in [
            wts::CONSOLE_CONNECT,
            wts::REMOTE_CONNECT,
            wts::SESSION_LOGON,
            0,
            0x9,
            0xb,
        ] {
            assert_eq!(from_wts(quiet), None, "{quiet}");
        }
    }

    #[test]
    fn power_codes() {
        assert_eq!(from_power(pbt::APM_SUSPEND), Some(SessionEvent::Suspending));
        assert_eq!(
            from_power(pbt::APM_RESUME_AUTOMATIC),
            Some(SessionEvent::Resumed)
        );
        assert_eq!(
            from_power(pbt::APM_RESUME_SUSPEND),
            Some(SessionEvent::Resumed)
        );
        // PBT_APMPOWERSTATUSCHANGE, PBT_POWERSETTINGCHANGE, PBT_APMQUERYSUSPEND (pre-Vista).
        for quiet in [0xa, 0x8013, 0x0] {
            assert_eq!(from_power(quiet), None, "{quiet}");
        }
    }
}
