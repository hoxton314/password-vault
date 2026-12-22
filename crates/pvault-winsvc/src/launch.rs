//! Opening the vault window when the daemon needs a UI and has none (the Windows counterpart of
//! Linux's `nudge.rs` window part; Windows has no prompt overlay yet).
//!
//! **When**: an app waits for the locked vault (`Event::UnlockRequested`), or an approval found no
//! UI to show it (no owner desktop: `Daemon::set_no_ui_hook`; that request still fails with "open
//! pvault-desktop", and the window that opens lets the owner unlock and retry). The tray's "Open"
//! and a paired browser's "Open the app" (`open_app`, which has its own limit) open it on request,
//! without the rate limit.
//!
//! **What**: `pvault-desktop.exe` **from our own directory**, by absolute path (`Command` with an
//! absolute program path does no `PATH` search), no arguments, stdio closed. A second window exits
//! at once (the desktop's single-instance lock), so a launch while one is open costs a process start.
//!
//! **How often**: at most once per [`MIN_INTERVAL`] for the automatic triggers, so a client that
//! retries in a loop can't keep spawning windows. Off with `PVAULT_UNLOCK_NUDGE=off`, like Linux.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The vault window's program, next to `pvault-winsvc.exe`.
pub const DESKTOP_EXE: &str = "pvault-desktop.exe";
/// The environment switch (`off` / `0` / `false` / `no` turn automatic opening off).
pub const ENV: &str = "PVAULT_UNLOCK_NUDGE";
/// The shortest time between two automatic launches.
pub const MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Whether automatic opening is on (`PVAULT_UNLOCK_NUDGE` unset, or anything but off/0/false/no).
pub fn enabled(var: Option<&str>) -> bool {
    !matches!(
        var.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("off" | "0" | "false" | "no")
    )
}

/// The desktop's arguments for the tray's "Settings" (fixed; nothing from outside goes in).
pub const SETTINGS_ARGS: &[&str] = &["--open", "settings"];

/// The desktop's path in `dir` (the daemon's own directory).
pub fn desktop_program(dir: &Path) -> PathBuf {
    dir.join(DESKTOP_EXE)
}

/// The rate limit of the automatic launches.
#[derive(Debug, Default)]
pub struct Limiter {
    last: Option<Instant>,
}

impl Limiter {
    /// Whether a launch may happen at `now` (and if so, records it).
    pub fn allow(&mut self, now: Instant) -> bool {
        match self.last {
            Some(t) if now.saturating_duration_since(t) < MIN_INTERVAL => false,
            _ => {
                self.last = Some(now);
                true
            }
        }
    }
}

/// Why the window should open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// An app waits for the locked vault.
    UnlockRequested,
    /// An approval had no UI to show it.
    NoUi,
    /// The owner asked (tray "Open", a paired browser's `open_app`): not rate-limited.
    User,
}

/// Starts `pvault-desktop.exe` from a fixed directory, rate-limited for automatic triggers.
#[cfg(windows)]
#[derive(Debug)]
pub struct DesktopLauncher {
    program: PathBuf,
    auto: bool,
    limiter: std::sync::Mutex<Limiter>,
}

#[cfg(windows)]
impl DesktopLauncher {
    /// A launcher for the desktop next to `dir`; `auto` = automatic triggers allowed.
    pub fn new(dir: &Path, auto: bool) -> Self {
        Self {
            program: desktop_program(dir),
            auto,
            limiter: std::sync::Mutex::new(Limiter::default()),
        }
    }

    /// Opens the window on its Settings screen, or switches the running window to it (tray
    /// "Settings"; `pvault-desktop --open settings`, a fixed argument: a desktop without `--open`
    /// ignores it and just opens). Always the user's own click, so not rate-limited.
    pub fn open_settings(&self) {
        self.spawn(Why::User, SETTINGS_ARGS);
    }

    /// Opens the window (see the module docs for when it doesn't).
    pub fn open(&self, why: Why) {
        if why != Why::User {
            if !self.auto {
                return;
            }
            let mut l = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
            if !l.allow(Instant::now()) {
                tracing::debug!(?why, "vault window opened recently; not again yet");
                return;
            }
        }
        self.spawn(why, &[]);
    }

    fn spawn(&self, why: Why, args: &[&str]) {
        let r = std::process::Command::new(&self.program)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        match r {
            // The child handle is closed on drop; the window runs on by itself.
            Ok(child) => tracing::info!(?why, pid = child.id(), "opened the vault window"),
            Err(e) => {
                tracing::warn!(?why, error = %e, program = %self.program.display(), "could not open the vault window")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch() {
        assert!(enabled(None));
        assert!(enabled(Some("on")));
        assert!(enabled(Some("")));
        for off in ["off", "OFF", " 0 ", "false", "no"] {
            assert!(!enabled(Some(off)), "{off}");
        }
    }

    #[test]
    fn rate_limit() {
        let mut l = Limiter::default();
        let t0 = Instant::now();
        assert!(l.allow(t0));
        assert!(!l.allow(t0 + Duration::from_secs(1)));
        assert!(!l.allow(t0 + MIN_INTERVAL - Duration::from_millis(1)));
        assert!(l.allow(t0 + MIN_INTERVAL));
        assert!(!l.allow(t0 + MIN_INTERVAL + Duration::from_secs(5)));
    }

    #[test]
    fn program_is_next_to_us() {
        // Absolute on every system ("/opt/pv" isn't on Windows).
        let dir = std::env::temp_dir();
        let p = desktop_program(&dir);
        assert_eq!(p, dir.join("pvault-desktop.exe"));
        assert!(p.is_absolute());
    }
}
