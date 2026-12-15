//! One `pvault-desktop` window per session, and bringing it to the front (docs/linux-tray.md).
//!
//! - [`APP_ID`] is the window's Wayland app id, the `.desktop` file's basename, its
//!   `StartupWMClass` and the icon name. One string, so the launcher icon, the taskbar and
//!   focus-by-class all match.
//! - [`InstanceLock`]: the window takes an exclusive `flock` on `$XDG_RUNTIME_DIR/pvault/desktop.lock`
//!   for its lifetime and writes its pid there. A second start (Walker, the tray) sees the lock
//!   held, focuses the running window and exits; the daemon's tray reads the same lock to choose
//!   between focusing and starting ([`running_pid`]).
//! - [`focus`]: one `dispatch focuswindow` over Hyprland's command socket (the same checks as the
//!   daemon's fill: private `hypr/` dirs and a socket owned by us). Hyprland only; elsewhere the
//!   second start says so and exits.
//!
//! Same-uid code can hold the lock or fake the pid; that only steers which window gets focus
//! (same-uid code is outside the boundary, TM-R40).

use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::paths::Paths;

/// The desktop window's app id (Wayland `app_id`, X11 `WM_CLASS`), `.desktop` basename and icon:
/// the deployment profile's app id (`PVAULT_APP_ID`, compiled in by `pvault-core`'s build script).
pub const APP_ID: &str = pvault_core::deployment::APP_ID;

/// The prompt window's app id (`pvault-picker --prompt-overlay`): [`APP_ID`] + `.prompt`.
pub const PROMPT_APP_ID: &str = concat!(pvault_core::app_id!(), ".prompt");

/// The lock file's name in `$XDG_RUNTIME_DIR/pvault/`.
pub const LOCK_NAME: &str = "desktop.lock";

/// How long [`InstanceLock::acquire`] retries a held lock (a probe by [`running_pid`] holds it for
/// microseconds; a running window holds it for good).
const ACQUIRE_FOR: Duration = Duration::from_millis(300);

/// The lock file path.
pub fn lock_path(paths: &Paths) -> PathBuf {
    paths.runtime_dir.join(LOCK_NAME)
}

fn open_lock(path: &Path) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

/// Held by the running window; released (with the process) when dropped.
#[derive(Debug)]
pub struct InstanceLock {
    _file: std::fs::File,
}

/// The outcome of [`InstanceLock::acquire`].
#[derive(Debug)]
pub enum Acquired {
    /// This process is the window; keep the lock alive.
    First(InstanceLock),
    /// A window runs already (its pid, if it wrote one).
    Running(Option<i32>),
}

impl InstanceLock {
    /// Takes the lock (creating `$XDG_RUNTIME_DIR/pvault/` if needed) and writes our pid, or
    /// reports the window that holds it.
    pub fn acquire(paths: &Paths) -> io::Result<Acquired> {
        paths
            .ensure_runtime_dir()
            .map_err(|e| io::Error::other(e.to_string()))?;
        Self::acquire_at(&lock_path(paths))
    }

    /// [`acquire`](Self::acquire) at a given path (tests).
    pub fn acquire_at(path: &Path) -> io::Result<Acquired> {
        let mut file = open_lock(path)?;
        let start = std::time::Instant::now();
        loop {
            match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::WOULDBLOCK) if start.elapsed() < ACQUIRE_FOR => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    return Ok(Acquired::Running(read_pid(&mut file)));
                }
                Err(e) => return Err(e.into()),
            }
        }
        file.set_len(0)?;
        file.rewind()?;
        write!(file, "{}", std::process::id())?;
        file.flush()?;
        Ok(Acquired::First(InstanceLock { _file: file }))
    }
}

fn read_pid(file: &mut std::fs::File) -> Option<i32> {
    let mut s = String::new();
    file.rewind().ok()?;
    file.take(32).read_to_string(&mut s).ok()?;
    s.trim().parse::<i32>().ok().filter(|&p| p > 0)
}

/// D67: the daemon's connection a `pvault-desktop` started by the daemon got on its **stdin**
/// (`--daemon-fd 0`; the daemon serves the other end as the owner connection). The socket is
/// duplicated (close-on-exec) for this process, and `/dev/null` replaces it on fd 0, so a program
/// the window starts can't inherit the owner connection and nothing else holds it open. A
/// terminal, a file or a pipe on stdin: not started by the daemon.
pub fn take_daemon_stdin() -> Result<UnixStream, String> {
    use std::os::fd::AsFd;
    let stdin = io::stdin();
    let fd = stdin
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| format!("stdin: {e}"))?;
    let s = UnixStream::from(fd);
    s.local_addr()
        .map_err(|_| "stdin is not the daemon's socket (the daemon starts this mode)".to_owned())?;
    let null = std::fs::File::open("/dev/null").map_err(|e| format!("/dev/null: {e}"))?;
    rustix::stdio::dup2_stdin(&null).map_err(|e| format!("stdin: {e}"))?;
    Ok(s)
}

/// Whether a window runs, and its pid: `None` when nobody holds the lock (no window), `Some(pid)`
/// when one does (`pid` is `None` if it hasn't written it yet).
pub fn running_pid(paths: &Paths) -> Option<Option<i32>> {
    running_pid_at(&lock_path(paths))
}

/// [`running_pid`] at a given path (tests).
pub fn running_pid_at(path: &Path) -> Option<Option<i32>> {
    // A missing file means no window ever ran this session; don't create it from here.
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .ok()?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockShared) {
        Ok(()) => {
            let _ = rustix::fs::flock(&file, rustix::fs::FlockOperation::Unlock);
            None
        }
        Err(_) => Some(read_pid(&mut file)),
    }
}

/// Which window to focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusTarget {
    /// The window of this process (the pid in the lock file).
    Pid(i32),
    /// Any window with [`APP_ID`].
    AppId,
    /// The daemon's prompt window ([`PROMPT_APP_ID`]).
    PromptWindow,
}

impl FocusTarget {
    /// From the lock file's pid.
    pub fn from_pid(pid: Option<i32>) -> Self {
        pid.map_or(Self::AppId, Self::Pid)
    }

    /// The Hyprland command (`dispatch focuswindow <selector>`).
    pub fn hyprland_command(self) -> String {
        match self {
            Self::Pid(p) => format!("dispatch focuswindow pid:{p}"),
            Self::AppId => format!(
                "dispatch focuswindow class:^({})$",
                APP_ID.replace('.', "\\.")
            ),
            Self::PromptWindow => format!(
                "dispatch focuswindow class:^({})$",
                PROMPT_APP_ID.replace('.', "\\.")
            ),
        }
    }
}

/// Why focusing failed.
#[derive(Debug, thiserror::Error)]
pub enum FocusError {
    /// Not running under Hyprland (or its environment isn't imported).
    #[error("no Hyprland session ({0})")]
    NoCompositor(&'static str),
    /// The socket failed a check or the request failed.
    #[error("Hyprland ipc: {0}")]
    Ipc(String),
    /// Hyprland answered something other than `ok` (no such window, …).
    #[error("Hyprland refused the focus request")]
    Refused,
}

/// Hyprland's command socket from `$XDG_RUNTIME_DIR` and `$HYPRLAND_INSTANCE_SIGNATURE`.
pub fn hyprland_socket(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PathBuf, FocusError> {
    let runtime = get("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or(FocusError::NoCompositor("XDG_RUNTIME_DIR is not set"))?;
    let sig = get("HYPRLAND_INSTANCE_SIGNATURE")
        .and_then(|s| s.into_string().ok())
        .ok_or(FocusError::NoCompositor(
            "HYPRLAND_INSTANCE_SIGNATURE is not set",
        ))?;
    if sig.is_empty() || sig.contains('/') || sig == "." || sig == ".." {
        return Err(FocusError::NoCompositor("bad HYPRLAND_INSTANCE_SIGNATURE"));
    }
    Ok(runtime.join("hypr").join(sig).join(".socket.sock"))
}

fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn check_dir(p: &Path) -> Result<(), FocusError> {
    let md = std::fs::symlink_metadata(p).map_err(|e| FocusError::Ipc(e.to_string()))?;
    if !md.file_type().is_dir() || md.uid() != uid() || md.mode() & 0o022 != 0 {
        return Err(FocusError::Ipc(format!(
            "{} is not a private directory of ours",
            p.display()
        )));
    }
    Ok(())
}

/// Sends one `focuswindow` to Hyprland at `socket` (checked like the fill checks it: private
/// `hypr/` dirs, a socket owned by us).
pub fn focus_at(socket: &Path, target: FocusTarget) -> Result<(), FocusError> {
    let dir = socket
        .parent()
        .ok_or(FocusError::NoCompositor("bad socket path"))?;
    check_dir(dir)?;
    if let Some(hypr) = dir
        .parent()
        .filter(|d| d.file_name().is_some_and(|n| n == "hypr"))
    {
        check_dir(hypr)?;
    }
    let md = std::fs::symlink_metadata(socket).map_err(|e| FocusError::Ipc(e.to_string()))?;
    if !md.file_type().is_socket() || md.uid() != uid() {
        return Err(FocusError::Ipc("not a socket of ours".into()));
    }
    let mut s = UnixStream::connect(socket).map_err(|e| FocusError::Ipc(e.to_string()))?;
    let t = Some(Duration::from_secs(2));
    s.set_read_timeout(t).ok();
    s.set_write_timeout(t).ok();
    s.write_all(target.hyprland_command().as_bytes())
        .map_err(|e| FocusError::Ipc(e.to_string()))?;
    let mut reply = Vec::new();
    s.take(4096)
        .read_to_end(&mut reply)
        .map_err(|e| FocusError::Ipc(e.to_string()))?;
    if reply.trim_ascii() == b"ok" {
        Ok(())
    } else {
        Err(FocusError::Refused)
    }
}

/// [`focus_at`] on this session's Hyprland.
pub fn focus(target: FocusTarget) -> Result<(), FocusError> {
    focus_with(|k| std::env::var_os(k), target)
}

/// [`focus_at`] on the Hyprland that `get` names (`XDG_RUNTIME_DIR`,
/// `HYPRLAND_INSTANCE_SIGNATURE`): the daemon passes the session's current variables, not its own
/// environment.
pub fn focus_with(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
    target: FocusTarget,
) -> Result<(), FocusError> {
    focus_at(&hyprland_socket(get)?, target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn single_instance() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join(LOCK_NAME);
        assert_eq!(running_pid_at(&p), None, "no file: no window");
        let first = match InstanceLock::acquire_at(&p).unwrap() {
            Acquired::First(l) => l,
            Acquired::Running(_) => panic!("first acquire"),
        };
        let me = i32::try_from(std::process::id()).unwrap();
        assert_eq!(running_pid_at(&p), Some(Some(me)));
        match InstanceLock::acquire_at(&p).unwrap() {
            Acquired::Running(pid) => assert_eq!(pid, Some(me)),
            Acquired::First(_) => panic!("second acquire must see the first"),
        }
        drop(first);
        assert_eq!(running_pid_at(&p), None, "released with the window");
        assert!(matches!(
            InstanceLock::acquire_at(&p).unwrap(),
            Acquired::First(_)
        ));
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn symlinked_lock_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join(LOCK_NAME);
        std::os::unix::fs::symlink(tmp.path().join("elsewhere"), &p).unwrap();
        assert!(InstanceLock::acquire_at(&p).is_err());
        assert_eq!(running_pid_at(&p), None);
    }

    #[test]
    fn hyprland_commands() {
        assert_eq!(
            FocusTarget::from_pid(Some(42)).hyprland_command(),
            "dispatch focuswindow pid:42"
        );
        let app = pvault_core::deployment::APP_ID.replace('.', "\\.");
        assert_eq!(
            FocusTarget::from_pid(None).hyprland_command(),
            format!("dispatch focuswindow class:^({app})$")
        );
        assert_eq!(
            FocusTarget::PromptWindow.hyprland_command(),
            format!("dispatch focuswindow class:^({app}\\.prompt)$")
        );
    }

    /// The window ids follow the deployment profile's app id (`PVAULT_APP_ID`).
    #[test]
    fn app_ids_derive_from_the_profile() {
        let app = pvault_core::deployment::APP_ID;
        assert_eq!(APP_ID, app);
        assert_eq!(PROMPT_APP_ID, format!("{app}.prompt"));
        assert_eq!(pvault_core::app_id!(), app);
    }

    #[test]
    fn focus_talks_to_a_fake_hyprland() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("hypr").join("sig");
        std::fs::create_dir_all(&dir).unwrap();
        for d in [tmp.path().join("hypr"), dir.clone()] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sock = dir.join(".socket.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let mut got = Vec::new();
            for answer in [&b"ok"[..], b"No such window found"] {
                let (mut c, _) = listener.accept().unwrap();
                let mut buf = [0u8; 256];
                let n = c.read(&mut buf).unwrap();
                got.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                c.write_all(answer).unwrap();
            }
            got
        });
        focus_at(&sock, FocusTarget::Pid(7)).unwrap();
        assert!(matches!(
            focus_at(&sock, FocusTarget::AppId),
            Err(FocusError::Refused)
        ));
        let got = server.join().unwrap();
        assert_eq!(got[0], "dispatch focuswindow pid:7");
        assert!(got[1].starts_with("dispatch focuswindow class:"));

        // A group-writable hypr dir is refused before connecting.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            focus_at(&sock, FocusTarget::Pid(7)),
            Err(FocusError::Ipc(_))
        ));
    }

    #[test]
    fn socket_path_from_env() {
        let get = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
            "HYPRLAND_INSTANCE_SIGNATURE" => Some("abc".into()),
            _ => None,
        };
        assert_eq!(
            hyprland_socket(get).unwrap(),
            PathBuf::from("/run/user/1000/hypr/abc/.socket.sock")
        );
        assert!(hyprland_socket(|_| None).is_err());
        let bad = |k: &str| match k {
            "XDG_RUNTIME_DIR" => Some("/run/user/1000".into()),
            "HYPRLAND_INSTANCE_SIGNATURE" => Some("../x".into()),
            _ => None,
        };
        assert!(hyprland_socket(bad).is_err());
    }
}
