//! Session events → the daemon's D22 lock policy (TM-R47): the Windows counterpart of
//! `pvault_daemon::logind::lock_reason`, with the same [`LockReason`]s (no protocol change). Pure:
//! tested on Linux.
//!
//! | Event | Locks when | Reason | Stops the process |
//! |---|---|---|---|
//! | screen locked (Win+L, screen saver, lid) | `on_screen_lock` | `ScreenLocked` | no |
//! | session disconnected (user switch, RDP) | `on_screen_lock` | `ScreenLocked` | no |
//! | about to sleep / hibernate | `on_suspend` | `Suspend` | no |
//! | user logging off | always | `Shutdown` | no (end-session follows) |
//! | end of session (log off, restart, shutdown) | always | `Shutdown` | yes |
//! | window closed / tray Quit / `--stop` | always (the exit path) | `Shutdown` | yes |
//! | unlocked, resumed, watching | never | | no |
//!
//! A disconnected session keeps running with nobody at it, which is the screen-lock case for the
//! vault. Logoff and end-session lock regardless of the policy: the session is going away.

use pvault_native::config::LockPolicy;
use pvault_native::ipc::LockReason;
use pvault_win::session::SessionEvent;

/// Whether `event` locks the vault under `policy`, and with which reason.
pub fn lock_reason(event: &SessionEvent, policy: &LockPolicy) -> Option<LockReason> {
    match event {
        SessionEvent::ScreenLocked | SessionEvent::Disconnected => {
            policy.on_screen_lock.then_some(LockReason::ScreenLocked)
        }
        SessionEvent::Suspending => policy.on_suspend.then_some(LockReason::Suspend),
        SessionEvent::LoggingOff | SessionEvent::EndingSession => Some(LockReason::Shutdown),
        SessionEvent::Watching(_)
        | SessionEvent::ScreenUnlocked
        | SessionEvent::Resumed
        | SessionEvent::Close
        | SessionEvent::Tray(_) => None,
    }
}

/// Whether `event` ends this logon (logoff, restart, shutdown): after the lock, the quick-unlock
/// record and its TPM key are deleted (crypto §8.3: Linux keeps the record on a tmpfs that a
/// logout clears; Windows' `run\` dir is on disk). Stopping only the process (`--stop`, tray Quit,
/// window closed) keeps it, like a Linux daemon restart within one boot.
pub fn ends_logon(event: &SessionEvent) -> bool {
    matches!(
        event,
        SessionEvent::LoggingOff | SessionEvent::EndingSession
    )
}

/// The shortest quick-unlock PIN on Windows, in characters (SPEC-DEVIATION from D60's 4, owner to
/// confirm). D60's argument for 4 leans on the desktop's fTPM lockout under Linux (32 tries, then one per 2 h); Windows
/// provisions its TPM's dictionary-attack parameters itself (32 tries, then one per 10 minutes on
/// current builds) and keeps the TPM owner/lockout authorisation, so an administrator on the
/// machine can also reset the lockout. 6 characters keeps direct TPM guessing out of reach there.
pub const WINDOWS_MIN_QUICK_PIN: usize = 6;

/// The message the desktop shows for a too-short PIN on Windows.
pub const WINDOWS_PIN_TOO_SHORT: &str =
    "On Windows the quick-unlock PIN needs at least 6 characters";

/// Whether `pin` is long enough for quick unlock on Windows ([`WINDOWS_MIN_QUICK_PIN`]).
pub fn windows_pin_long_enough(pin: &str) -> bool {
    pin.chars().count() >= WINDOWS_MIN_QUICK_PIN
}

/// Whether `event` ends the process (after the lock).
pub fn stops(event: &SessionEvent) -> bool {
    matches!(
        event,
        SessionEvent::EndingSession
            | SessionEvent::Close
            | SessionEvent::Tray(pvault_win::session::TrayCommand::Quit)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_win::session::TrayCommand;

    #[test]
    fn default_policy() {
        let p = LockPolicy::default();
        assert!(p.on_screen_lock && p.on_suspend, "D22 defaults");
        let cases = [
            (SessionEvent::ScreenLocked, Some(LockReason::ScreenLocked)),
            (SessionEvent::Disconnected, Some(LockReason::ScreenLocked)),
            (SessionEvent::Suspending, Some(LockReason::Suspend)),
            (SessionEvent::LoggingOff, Some(LockReason::Shutdown)),
            (SessionEvent::EndingSession, Some(LockReason::Shutdown)),
            (SessionEvent::ScreenUnlocked, None),
            (SessionEvent::Resumed, None),
            (SessionEvent::Watching(Ok(())), None),
            (SessionEvent::Close, None),
            (SessionEvent::Tray(TrayCommand::Open), None),
        ];
        for (ev, want) in cases {
            assert_eq!(lock_reason(&ev, &p), want, "{ev:?}");
        }
    }

    #[test]
    fn policy_off_but_session_end_still_locks() {
        let p = LockPolicy {
            on_screen_lock: false,
            on_suspend: false,
            ..LockPolicy::default()
        };
        assert_eq!(lock_reason(&SessionEvent::ScreenLocked, &p), None);
        assert_eq!(lock_reason(&SessionEvent::Disconnected, &p), None);
        assert_eq!(lock_reason(&SessionEvent::Suspending, &p), None);
        assert_eq!(
            lock_reason(&SessionEvent::LoggingOff, &p),
            Some(LockReason::Shutdown)
        );
        assert_eq!(
            lock_reason(&SessionEvent::EndingSession, &p),
            Some(LockReason::Shutdown)
        );
    }

    #[test]
    fn what_ends_the_logon() {
        assert!(ends_logon(&SessionEvent::LoggingOff));
        assert!(ends_logon(&SessionEvent::EndingSession));
        for ev in [
            SessionEvent::Close,
            SessionEvent::Tray(TrayCommand::Quit),
            SessionEvent::ScreenLocked,
            SessionEvent::Disconnected,
            SessionEvent::Suspending,
        ] {
            assert!(!ends_logon(&ev), "{ev:?}");
        }
    }

    #[test]
    fn windows_pin_minimum() {
        assert!(!windows_pin_long_enough("12345"));
        assert!(windows_pin_long_enough("123456"));
        assert!(!windows_pin_long_enough("ąęłóś"));
        assert!(windows_pin_long_enough("ąęłóśż"), "characters, not bytes");
    }

    #[test]
    fn what_stops() {
        assert!(stops(&SessionEvent::EndingSession));
        assert!(stops(&SessionEvent::Close));
        assert!(stops(&SessionEvent::Tray(TrayCommand::Quit)));
        for ev in [
            SessionEvent::LoggingOff,
            SessionEvent::ScreenLocked,
            SessionEvent::Suspending,
            SessionEvent::Tray(TrayCommand::Lock),
            SessionEvent::Tray(TrayCommand::Open),
        ] {
            assert!(!stops(&ev), "{ev:?}");
        }
    }
}
