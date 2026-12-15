//! Opening the window and the picker from the tray.
//!
//! - **Focus or spawn** ([`decide`]): the window holds `$XDG_RUNTIME_DIR/pvault/desktop.lock`
//!   (`pvault_native::desktop`). Held: ask Hyprland to focus it (by the pid in the lock, else by
//!   app id). Free: start `pvault-desktop`. If focusing fails (no Hyprland, the window is gone
//!   between the check and the request), start it anyway: a running window then gets focused by
//!   the new process's own single-instance check, and exits.
//! - **Spawning**: the binary next to the daemon's own (`/opt/pvault/bin/` on the desktop, never `$PATH`),
//!   with the daemon's environment minus the systemd service variables, and the session's
//!   variables as the user manager has them now ([`crate::session_env`]; the daemon may have
//!   started before the session). Through `systemd-run --user --scope` when it exists,
//!   so the window lives in its own scope and survives a daemon restart (the daemon's unit kills
//!   its whole cgroup on stop); otherwise a direct child in its own process group.
//! - **D67**: `pvault-desktop` always gets a socket pair on its stdin (`--daemon-fd 0`) that the
//!   daemon serves as the owner connection ([`crate::window`]); `--open <screen>` for a screen. A
//!   launcher without a window server (none here in practice) starts it with `--direct`, so it
//!   opens as before instead of asking the daemon to start it ([`DIRECT_ARG`]).

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use crate::window::{DAEMON_FD, DAEMON_FD_ARG, WindowServer};

use pvault_native::desktop::{FocusTarget, focus_with, running_pid};
use pvault_native::paths::Paths;

/// What a click on "open" does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenPlan {
    /// A window runs: bring it to the front.
    Focus(FocusTarget),
    /// No window: start one.
    Spawn,
}

/// Focus or spawn, from the instance lock's state (`None`: free; `Some(pid)`: held).
pub fn decide(running: Option<Option<i32>>) -> OpenPlan {
    match running {
        None => OpenPlan::Spawn,
        Some(pid) => OpenPlan::Focus(FocusTarget::from_pid(pid)),
    }
}

/// Where the tray's actions go (a fake in tests).
pub trait Launcher: Send + Sync + 'static {
    /// Open or focus the window. Blocking.
    fn open_window(&self);
    /// D67: open or focus the window on `screen` (a [`crate::daemon::window_screen`] name).
    /// Blocking. The default ignores the screen.
    fn open_window_on(&self, _screen: Option<&'static str>) {
        self.open_window();
    }
    /// Start the picker. Blocking.
    fn open_picker(&self);
    /// Left click at `(x, y)`: open or close the quick-use panel. Blocking. Without a panel it
    /// opens the window.
    fn toggle_panel(&self, _x: i32, _y: i32) {
        self.open_window();
    }
}

/// The real launcher.
#[derive(Clone)]
pub struct SystemLauncher {
    paths: Paths,
    bin_dir: PathBuf,
    panel: Option<std::sync::Arc<dyn crate::panel::PanelToggle>>,
    /// D67: serves a new window's end of its socket pair as the owner connection.
    window: Option<Arc<WindowServer>>,
}

/// D67: tells `pvault-desktop` to open as before (no daemon connection on stdin, and not to ask
/// the daemon to start the window): a launcher without a window server.
pub const DIRECT_ARG: &str = "--direct";

impl std::fmt::Debug for SystemLauncher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemLauncher")
            .field("bin_dir", &self.bin_dir)
            .field("panel", &self.panel.is_some())
            .field("window", &self.window.is_some())
            .finish_non_exhaustive()
    }
}

/// Environment variables that belong to the daemon's service, not to an app it starts.
const DROP_ENV: &[&str] = &[
    "NOTIFY_SOCKET",
    "INVOCATION_ID",
    "JOURNAL_STREAM",
    "LISTEN_FDS",
    "LISTEN_PID",
    "LISTEN_FDNAMES",
    "WATCHDOG_PID",
    "WATCHDOG_USEC",
    "SYSTEMD_EXEC_PID",
    "MANAGERPID",
    "TSS2_LOG",
];

/// The directory of the running executable (`/proc/self/exe`, with the " (deleted)" suffix an
/// atomically replaced binary shows removed).
pub fn exe_dir() -> Option<PathBuf> {
    let exe = std::fs::read_link("/proc/self/exe").ok()?;
    let s = exe.to_str()?;
    let s = s.strip_suffix(" (deleted)").unwrap_or(s);
    Path::new(s).parent().map(Path::to_path_buf)
}

impl SystemLauncher {
    /// Binaries from `bin_dir`.
    pub fn new(paths: Paths, bin_dir: PathBuf) -> Self {
        Self {
            paths,
            bin_dir,
            panel: None,
            window: None,
        }
    }

    /// D67: the same launcher, serving each window it starts as the owner connection.
    pub fn with_window_server(mut self, server: Arc<WindowServer>) -> Self {
        self.window = Some(server);
        self
    }

    /// The same launcher with the quick-use panel on the left click.
    pub fn with_panel(mut self, panel: std::sync::Arc<dyn crate::panel::PanelToggle>) -> Self {
        self.panel = Some(panel);
        self
    }

    /// The directory the binaries come from.
    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }

    /// D67: starts `pvault-desktop` on its socket pair (or `--direct` without a window server),
    /// on `screen` if given.
    fn spawn_window(&self, screen: Option<&'static str>) {
        let mut args: Vec<&str> = Vec::new();
        if let Some(s) = screen {
            args.extend(["--open", s]);
        }
        let Some(server) = &self.window else {
            args.push(DIRECT_ARG);
            self.spawn_with("pvault-desktop", &args, None);
            return;
        };
        let (ours, theirs) = match UnixStream::pair() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "window not started: socket pair");
                return;
            }
        };
        // Registered before the process runs (it is the owner from its first request).
        if let Err(e) = server(ours) {
            tracing::warn!(error = %e, "window not started: its connection can't be served");
            return;
        }
        args.extend([DAEMON_FD_ARG, DAEMON_FD]);
        // `theirs` closes here if the start fails, which ends the served connection.
        self.spawn_with("pvault-desktop", &args, Some(theirs));
    }

    fn spawn(&self, bin: &str) {
        self.spawn_with(bin, &[], None);
    }

    fn spawn_with(&self, bin: &str, args: &[&str], stdin: Option<UnixStream>) {
        let mut exe = self.bin_dir.join(bin);
        if !exe.is_file() {
            tracing::warn!(path = %exe.display(), "tray: binary not found");
            return;
        }
        // A program handed a connection (D67: the window's owner socket) must be one the user
        // can't have replaced (audit run 1, major threat 2); the checked path is what runs. The
        // check logs why not.
        if stdin.is_some() {
            match crate::child_exe::check(&exe, bin) {
                Ok(real) => exe = real,
                Err(_) => return,
            }
        }
        let unit = format!(
            "app-{}-{}-{}",
            pvault_native::desktop::APP_ID,
            bin,
            std::process::id()
        );
        let scoped = which("systemd-run").map(|run| {
            let mut c = Command::new(run);
            c.args(["--user", "--scope", "--quiet", "--collect"])
                // A unique scope name per start: the pid of the daemon plus a counter.
                .arg(format!("--unit={unit}-{}", next_seq()))
                .arg("--")
                .arg(&exe)
                .args(args);
            c
        });
        let mut cmd = scoped.unwrap_or_else(|| {
            let mut c = Command::new(&exe);
            c.args(args);
            std::os::unix::process::CommandExt::process_group(&mut c, 0);
            c
        });
        for k in DROP_ENV {
            cmd.env_remove(k);
        }
        // The session as it is now (the daemon may have started before it).
        let env = crate::session_env::current();
        if let Some(why) = crate::session_env::missing_wayland(&env) {
            tracing::warn!(bin, "tray: not started: {why}");
            return;
        }
        env.apply(&mut cmd);
        let stdin = match stdin {
            Some(s) => Stdio::from(OwnedFd::from(s)),
            None => Stdio::null(),
        };
        cmd.stdin(stdin).stdout(Stdio::null()).stderr(Stdio::null());
        match cmd.spawn() {
            Ok(mut child) => {
                // Reap it in the background (systemd-run exits once the scope runs the app; a
                // direct child lives as long as the app).
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                tracing::info!(bin, "tray: started");
            }
            Err(e) => tracing::warn!(bin, error = %e, "tray: could not start"),
        }
    }
}

fn next_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// `name` in the fixed system directories (not `$PATH`: the daemon's env comes from the session).
fn which(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

impl crate::daemon::WindowOpener for SystemLauncher {
    fn open_window_on(&self, screen: Option<&'static str>) {
        Launcher::open_window_on(self, screen);
    }
}

impl Launcher for SystemLauncher {
    fn open_window(&self) {
        self.open_window_on(None);
    }

    fn open_window_on(&self, screen: Option<&'static str>) {
        match decide(running_pid(&self.paths)) {
            OpenPlan::Spawn => self.spawn_window(screen),
            // A screen for the open window: a new start passes it on (`--open`, through the
            // window's own single-instance check) and focuses it.
            OpenPlan::Focus(_) if screen.is_some() => self.spawn_window(screen),
            OpenPlan::Focus(target) => {
                let env = crate::session_env::current();
                if let Err(e) = focus_with(|k| env.get(k), target) {
                    tracing::info!(error = %e, "tray: focus failed; starting the window (it focuses the open one)");
                    self.spawn_window(None);
                }
            }
        }
    }

    fn open_picker(&self) {
        self.spawn("pvault-picker");
    }

    fn toggle_panel(&self, x: i32, y: i32) {
        match &self.panel {
            Some(p) => p.toggle(x, y),
            None => self.open_window(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focus_or_spawn() {
        assert_eq!(decide(None), OpenPlan::Spawn);
        assert_eq!(
            decide(Some(Some(1234))),
            OpenPlan::Focus(FocusTarget::Pid(1234))
        );
        assert_eq!(decide(Some(None)), OpenPlan::Focus(FocusTarget::AppId));
    }

    #[test]
    fn decide_follows_the_lock() {
        use pvault_native::desktop::{Acquired, InstanceLock, running_pid_at};
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("desktop.lock");
        assert_eq!(decide(running_pid_at(&p)), OpenPlan::Spawn);
        let Acquired::First(lock) = InstanceLock::acquire_at(&p).unwrap() else {
            panic!("first");
        };
        let me = i32::try_from(std::process::id()).unwrap();
        assert_eq!(
            decide(running_pid_at(&p)),
            OpenPlan::Focus(FocusTarget::Pid(me))
        );
        drop(lock);
        assert_eq!(decide(running_pid_at(&p)), OpenPlan::Spawn);
    }

    #[test]
    fn exe_dir_is_absolute() {
        let d = exe_dir().unwrap();
        assert!(d.is_absolute());
        assert!(!d.to_string_lossy().contains("(deleted)"));
    }
}
