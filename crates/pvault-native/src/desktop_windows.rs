//! Windows: one `pvault-desktop` window per user session (Phase 9).
//!
//! The same API as the Linux module, so `pvault-desktop` builds unchanged. The instance lock is a
//! file in `%LOCALAPPDATA%\PasswordVault\run\` that the window holds open with **read-only
//! sharing** (`FILE_SHARE_READ`): while it does, another open for writing (a second window taking
//! the lock) or with no sharing (the "is it held?" probe) fails with a sharing violation, and
//! Windows closes the handle when the process dies. The holder writes its pid into the file, and a
//! second start reads it back (shared read) to find the window.
//!
//! [`focus`] brings that window to the front through `pvault_win::window` (`EnumWindows` by pid,
//! falling back to the window title + `pvault-desktop.exe`), then `SetForegroundWindow`. The pid
//! is trustworthy while the lock is held: the process that wrote it holds the lock, so it is alive.

use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::paths::Paths;

/// The desktop window's app id (also the Windows AppUserModelID once the installer sets one): the
/// deployment profile's app id (`PVAULT_APP_ID`, compiled in by `pvault-core`'s build script).
pub const APP_ID: &str = pvault_core::deployment::APP_ID;

/// The lock file's name in the runtime dir.
pub const LOCK_NAME: &str = "desktop.lock";

/// How long [`InstanceLock::acquire`] retries a held lock.
const ACQUIRE_FOR: Duration = Duration::from_millis(300);

/// `ERROR_SHARING_VIOLATION`: another handle holds the file without sharing.
const ERROR_SHARING_VIOLATION: i32 = 32;

/// `FILE_SHARE_READ`: the holder lets others read the pid, nothing more.
const FILE_SHARE_READ: u32 = 0x1;
/// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`: the pid reader's share mode (it must
/// tolerate the holder's write access).
const FILE_SHARE_ALL: u32 = 0x7;

/// The desktop window's title (`pvault-desktop`'s `main.rs`), for the fallback window search.
pub const WINDOW_TITLE: &str = "Password Vault";

/// The desktop's exe file name, for the fallback window search.
pub const EXE_NAME: &str = "pvault-desktop.exe";

/// The lock file path.
pub fn lock_path(paths: &Paths) -> PathBuf {
    paths.runtime_dir.join(LOCK_NAME)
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
    /// A window runs already (Windows: its pid is not known).
    Running(Option<i32>),
}

fn open_exclusive(path: &Path) -> io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// The pid the holder wrote (`None` if it can't be read yet or isn't a pid).
fn read_pid(path: &Path) -> Option<i32> {
    use std::io::Read;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_ALL)
        .open(path)
        .ok()?;
    let mut s = String::new();
    Read::take(&mut f, 32).read_to_string(&mut s).ok()?;
    s.trim().parse::<i32>().ok().filter(|p| *p > 0)
}

impl InstanceLock {
    /// Takes the lock (creating the runtime dir if needed), or reports the window that holds it.
    pub fn acquire(paths: &Paths) -> io::Result<Acquired> {
        paths
            .ensure_runtime_dir()
            .map_err(|e| io::Error::other(e.to_string()))?;
        Self::acquire_at(&lock_path(paths))
    }

    /// [`acquire`](Self::acquire) at a given path.
    pub fn acquire_at(path: &Path) -> io::Result<Acquired> {
        let start = std::time::Instant::now();
        let mut file = loop {
            match open_exclusive(path) {
                Ok(f) => break f,
                Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
                    if start.elapsed() >= ACQUIRE_FOR {
                        return Ok(Acquired::Running(read_pid(path)));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        };
        file.set_len(0)?;
        write!(file, "{}", std::process::id())?;
        file.flush()?;
        Ok(Acquired::First(InstanceLock { _file: file }))
    }
}

/// Whether a window runs: `None` when nobody holds the lock, `Some(pid)` when one does (the pid
/// `None` if it can't be read yet).
pub fn running_pid(paths: &Paths) -> Option<Option<i32>> {
    running_pid_at(&lock_path(paths))
}

/// [`running_pid`] at a given path.
pub fn running_pid_at(path: &Path) -> Option<Option<i32>> {
    if !path.exists() {
        return None;
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
    {
        Ok(_) => None,
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Some(read_pid(path)),
        Err(_) => None,
    }
}

/// Which window to focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusTarget {
    /// The window of this process.
    Pid(i32),
    /// Any window with [`APP_ID`].
    AppId,
}

impl FocusTarget {
    /// From the lock file's pid.
    pub fn from_pid(pid: Option<i32>) -> Self {
        pid.map_or(Self::AppId, Self::Pid)
    }
}

/// Why focusing failed.
#[derive(Debug, thiserror::Error)]
pub enum FocusError {
    /// Not used on Windows (kept for API parity with Linux).
    #[error("focusing the running window is not supported ({0})")]
    NoCompositor(&'static str),
    /// No Password Vault window was found, or the search failed.
    #[error("{0}")]
    NotFound(String),
}

/// Brings the running window to the front: by pid, else by title + exe name. If Windows refuses
/// the foreground change, the window's taskbar button flashes instead (still `Ok`).
pub fn focus(target: FocusTarget) -> Result<(), FocusError> {
    use pvault_win::window::{Find, bring_to_front};
    let by_name = Find::TitleAndExe {
        title: WINDOW_TITLE,
        exe: EXE_NAME,
    };
    let r = match target {
        FocusTarget::Pid(pid) => match u32::try_from(pid) {
            Ok(p) => bring_to_front(Find::Pid(p)).or_else(|_| bring_to_front(by_name)),
            Err(_) => bring_to_front(by_name),
        },
        FocusTarget::AppId => bring_to_front(by_name),
    };
    r.map(|_| ())
        .map_err(|e| FocusError::NotFound(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_acquire_sees_the_first_pid() {
        let dir = std::env::temp_dir().join(format!("pvault-dl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(LOCK_NAME);
        let first = InstanceLock::acquire_at(&p).unwrap();
        assert!(matches!(first, Acquired::First(_)));
        let me = std::process::id() as i32;
        assert!(
            matches!(InstanceLock::acquire_at(&p).unwrap(), Acquired::Running(Some(pid)) if pid == me)
        );
        assert_eq!(running_pid_at(&p), Some(Some(me)));
        drop(first);
        assert_eq!(running_pid_at(&p), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
