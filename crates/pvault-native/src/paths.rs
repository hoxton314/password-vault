//! Where the Linux client keeps things, and how the private directories are created.
//!
//! | What | Path | Mode |
//! |---|---|---|
//! | Runtime dir (daemon socket, instance lock) | `$XDG_RUNTIME_DIR/pvault/` | 0700 |
//! | Data dir (device state, later) | `$XDG_DATA_HOME/pvault/` (default `~/.local/share/pvault/`) | 0700 |
//! | Config | `$XDG_CONFIG_HOME/pvault/config.toml` (default `~/.config/pvault/config.toml`) | read only |
//!
//! A private directory is created with mode 0700. If it already exists it must be a real directory
//! (not a symlink) owned by this uid, or we refuse; group or other bits are removed. Relative XDG
//! variables are ignored, as the XDG spec says. `$XDG_RUNTIME_DIR` itself must exist, be ours and
//! have no group or other bits (systemd creates it that way).

use std::ffi::OsString;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Name of the daemon's socket inside the runtime dir.
pub const SOCKET_NAME: &str = "daemon.sock";
/// Name of the daemon's single-instance lock file inside the runtime dir.
pub const LOCK_NAME: &str = "daemon.lock";

/// Why the paths could not be worked out or made safe. Messages name paths, never contents.
#[derive(Debug, thiserror::Error)]
pub enum PathError {
    /// A required variable is missing or not absolute.
    #[error("{0} is not set to an absolute path")]
    MissingVar(&'static str),
    /// A directory exists but is unsafe to use.
    #[error("{path}: {why}")]
    Unsafe {
        /// The directory.
        path: PathBuf,
        /// What is wrong with it.
        why: &'static str,
    },
    /// An I/O error on a path.
    #[error("{path}: {source}")]
    Io {
        /// The path.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
}

/// The client's paths for this user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// `$XDG_RUNTIME_DIR` itself.
    pub xdg_runtime_dir: PathBuf,
    /// `$XDG_RUNTIME_DIR/pvault`.
    pub runtime_dir: PathBuf,
    /// `$XDG_DATA_HOME/pvault`.
    pub data_dir: PathBuf,
    /// `$XDG_CONFIG_HOME/pvault/config.toml`.
    pub config_file: PathBuf,
}

fn abs_var(get: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(get(name)?);
    p.is_absolute().then_some(p)
}

impl Paths {
    /// From the process environment.
    #[cfg(not(windows))]
    pub fn from_env() -> Result<Self, PathError> {
        Self::from_vars(|k| std::env::var_os(k))
    }

    /// From the process environment, Windows layout (`pvault_win::paths`): everything under
    /// `%LOCALAPPDATA%\PasswordVault\`; `xdg_runtime_dir` is that directory, `runtime_dir` its
    /// `run\` subdirectory. The daemon "socket" is a named pipe, so [`Paths::socket`] is unused.
    #[cfg(windows)]
    pub fn from_env() -> Result<Self, PathError> {
        let w =
            pvault_win::paths::WinPaths::from_env().ok_or(PathError::MissingVar("LOCALAPPDATA"))?;
        Ok(Self {
            xdg_runtime_dir: w.base_dir,
            runtime_dir: w.runtime_dir,
            data_dir: w.data_dir,
            config_file: w.config_file,
        })
    }

    /// From a variable lookup (tests pass their own).
    pub fn from_vars(get: impl Fn(&str) -> Option<OsString>) -> Result<Self, PathError> {
        let runtime =
            abs_var(&get, "XDG_RUNTIME_DIR").ok_or(PathError::MissingVar("XDG_RUNTIME_DIR"))?;
        let home = abs_var(&get, "HOME");
        let data = abs_var(&get, "XDG_DATA_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
            .ok_or(PathError::MissingVar("HOME"))?;
        let config = abs_var(&get, "XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|h| h.join(".config")))
            .ok_or(PathError::MissingVar("HOME"))?;
        Ok(Self {
            runtime_dir: runtime.join("pvault"),
            xdg_runtime_dir: runtime,
            data_dir: data.join("pvault"),
            config_file: config.join("pvault").join("config.toml"),
        })
    }

    /// The daemon socket, `$XDG_RUNTIME_DIR/pvault/daemon.sock`.
    pub fn socket(&self) -> PathBuf {
        self.runtime_dir.join(SOCKET_NAME)
    }

    /// The daemon's instance lock file.
    pub fn instance_lock(&self) -> PathBuf {
        self.runtime_dir.join(LOCK_NAME)
    }

    /// Checks `$XDG_RUNTIME_DIR` and creates (or checks) `pvault/` in it.
    pub fn ensure_runtime_dir(&self) -> Result<(), PathError> {
        check_private_dir(&self.xdg_runtime_dir, false)?;
        ensure_private_dir(&self.runtime_dir)
    }

    /// Checks the runtime dir without creating it (clients connecting to the daemon).
    pub fn check_runtime_dir(&self) -> Result<(), PathError> {
        check_private_dir(&self.runtime_dir, false)
    }

    /// Creates (or checks) the data dir; its parents are created with default modes.
    pub fn ensure_data_dir(&self) -> Result<(), PathError> {
        if let Some(parent) = self.data_dir.parent() {
            std::fs::create_dir_all(parent).map_err(|source| PathError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        ensure_private_dir(&self.data_dir)
    }
}

#[cfg(unix)]
fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Checks that `path` is a real directory owned by this uid. With `fix_mode`, group and other bits are
/// removed; without, any such bit is refused.
#[cfg(unix)]
fn check_private_dir(path: &Path, fix_mode: bool) -> Result<(), PathError> {
    let io_err = |source| PathError::Io {
        path: path.to_path_buf(),
        source,
    };
    let md = std::fs::symlink_metadata(path).map_err(io_err)?;
    let unsafe_ = |why| PathError::Unsafe {
        path: path.to_path_buf(),
        why,
    };
    if md.file_type().is_symlink() {
        return Err(unsafe_("is a symlink"));
    }
    if !md.file_type().is_dir() {
        return Err(unsafe_("is not a directory"));
    }
    if md.uid() != euid() {
        return Err(unsafe_("is owned by another user"));
    }
    if md.mode() & 0o077 != 0 {
        if !fix_mode {
            return Err(unsafe_("is readable or writable by group or others"));
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(io_err)?;
    }
    Ok(())
}

/// Creates `path` with mode 0700 (its parent must exist), or checks an existing one (see the module
/// docs).
#[cfg(unix)]
pub fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(PathError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    // Checked after creation too: mkdir doesn't follow a symlink at the final component, so a planted
    // symlink shows up here as "already exists" and is refused.
    check_private_dir(path, true)
}

/// Windows: the directory must be a real directory, not a symlink or junction (reparse point).
/// Access is left to the inherited `%LOCALAPPDATA%` ACL (the user, SYSTEM, Administrators).
// TODO(phase9 feature): a protected owner-only DACL through `pvault-win`.
#[cfg(not(unix))]
fn check_private_dir(path: &Path, _fix_mode: bool) -> Result<(), PathError> {
    let md = std::fs::symlink_metadata(path).map_err(|source| PathError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let unsafe_ = |why| PathError::Unsafe {
        path: path.to_path_buf(),
        why,
    };
    if md.file_type().is_symlink() {
        return Err(unsafe_("is a symlink"));
    }
    if !md.file_type().is_dir() {
        return Err(unsafe_("is not a directory"));
    }
    Ok(())
}

/// Windows: creates `path` (its parent must exist) or checks an existing one.
#[cfg(not(unix))]
pub fn ensure_private_dir(path: &Path) -> Result<(), PathError> {
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(source) => {
            return Err(PathError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    }
    check_private_dir(path, true)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<OsString> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(v))
        }
    }

    #[test]
    fn defaults_and_overrides() {
        let p = Paths::from_vars(vars(&[
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("HOME", "/h"),
        ]))
        .unwrap();
        assert_eq!(
            p.socket(),
            PathBuf::from("/run/user/1000/pvault/daemon.sock")
        );
        assert_eq!(p.data_dir, PathBuf::from("/h/.local/share/pvault"));
        assert_eq!(
            p.config_file,
            PathBuf::from("/h/.config/pvault/config.toml")
        );

        let p = Paths::from_vars(vars(&[
            ("XDG_RUNTIME_DIR", "/r"),
            ("HOME", "/h"),
            ("XDG_DATA_HOME", "/d"),
            ("XDG_CONFIG_HOME", "relative/ignored"),
        ]))
        .unwrap();
        assert_eq!(p.data_dir, PathBuf::from("/d/pvault"));
        assert_eq!(
            p.config_file,
            PathBuf::from("/h/.config/pvault/config.toml")
        );
    }

    #[test]
    fn runtime_dir_required_and_absolute() {
        assert!(Paths::from_vars(vars(&[("HOME", "/h")])).is_err());
        assert!(Paths::from_vars(vars(&[("XDG_RUNTIME_DIR", "rel"), ("HOME", "/h")])).is_err());
    }

    #[test]
    fn private_dir_created_0700_and_tightened() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("pvault");
        ensure_private_dir(&d).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&d).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn symlink_and_file_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("elsewhere");
        std::fs::create_dir(&target).unwrap();
        let link = tmp.path().join("pvault");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = ensure_private_dir(&link).unwrap_err();
        assert!(
            matches!(
                e,
                PathError::Unsafe {
                    why: "is a symlink",
                    ..
                }
            ),
            "{e}"
        );

        let file = tmp.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(matches!(
            ensure_private_dir(&file),
            Err(PathError::Unsafe {
                why: "is not a directory",
                ..
            })
        ));
    }

    #[test]
    fn foreign_owner_refused() {
        // `/` is root's; as root this test proves nothing, so skip it there.
        if euid() == 0 {
            return;
        }
        assert!(matches!(
            check_private_dir(Path::new("/"), true),
            Err(PathError::Unsafe {
                why: "is owned by another user",
                ..
            })
        ));
    }

    #[test]
    fn runtime_dir_with_wide_xdg_dir_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let xdg = tmp.path().join("xdg");
        std::fs::create_dir(&xdg).unwrap();
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = Paths::from_vars(|k| match k {
            "XDG_RUNTIME_DIR" => Some(xdg.clone().into_os_string()),
            "HOME" => Some("/h".into()),
            _ => None,
        })
        .unwrap();
        assert!(p.ensure_runtime_dir().is_err());
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
        p.ensure_runtime_dir().unwrap();
        p.check_runtime_dir().unwrap();
    }
}
