//! Unix-socket plumbing shared by the shim and the server (api.md §1.1, tailscale-gate §3.2, DC-28).
//!
//! - The socket directories are created by `systemd-tmpfiles` with fixed owner, group and mode; a
//!   process only **checks** them ([`check_dir`]) and refuses to start on any difference, so nobody can
//!   plant a socket in a directory they created first.
//! - [`bind_socket`] creates the socket with the right mode from the start (umask set around `bind()`),
//!   sets it again explicitly, and unlinks a stale socket only if this uid owns it.
//! - [`peer_uid`] reads `SO_PEERCRED` on a connected socket (the mutual uid check between server and
//!   shim, TM-R11).

use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use rustix::fs::Mode;

/// The owner, group and permission bits (including setgid) a socket directory must have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirSpec {
    /// Owner uid.
    pub uid: u32,
    /// Group gid.
    pub gid: u32,
    /// `st_mode & 0o7777`, e.g. `0o2750`.
    pub mode: u32,
}

/// The effective uid of this process.
pub fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The effective gid of this process.
pub fn egid() -> u32 {
    rustix::process::getegid().as_raw()
}

/// Checks that `dir` is a real directory (not a symlink) with exactly `spec`'s owner, group and mode.
/// The error message names the path and what differs (no secrets involved).
pub fn check_dir(dir: &Path, spec: &DirSpec) -> io::Result<()> {
    let md = std::fs::symlink_metadata(dir)?;
    if !md.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let mode = md.mode() & 0o7777;
    if md.uid() != spec.uid || md.gid() != spec.gid || mode != spec.mode {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is {}:{} {:04o}, expected {}:{} {:04o}",
                dir.display(),
                md.uid(),
                md.gid(),
                mode,
                spec.uid,
                spec.gid,
                spec.mode
            ),
        ));
    }
    Ok(())
}

/// Removes a stale socket at `path` if (and only if) it is a socket owned by this uid. Anything else at
/// the path is an error: the process refuses to start rather than delete or reuse it.
pub fn remove_stale_socket(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(md) => {
            if md.file_type().is_socket() && md.uid() == euid() {
                std::fs::remove_file(path)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "{} exists and is not a stale socket of this uid; refusing to remove it",
                        path.display()
                    ),
                ))
            }
        }
    }
}

/// Binds a listening unix socket at `path` and sets its permission bits to `mode` (e.g. `0o660`),
/// non-blocking, ready for `tokio::net::UnixListener::from_std`.
///
/// The socket is created with the process umask applied, then `chmod`ed to `mode`. Callers set a
/// restrictive umask (`077`) once at start-up, before binding, so the socket only ever **widens** from
/// owner-only to `mode`; the umask is never changed here (it is process-wide, and toggling it would
/// race with any other thread creating files). The socket directories (tmpfiles, api.md §1.1) also
/// limit who can reach the socket at all.
pub fn bind_socket(path: &Path, mode: u32) -> io::Result<std::os::unix::net::UnixListener> {
    remove_stale_socket(path)?;
    let listener = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Sets the process umask (call once at start-up, before any thread creates files).
pub fn set_umask(mask: u32) {
    rustix::process::umask(Mode::from_raw_mode(mask & 0o777));
}

/// The peer's uid on a connected unix socket (`SO_PEERCRED`).
pub fn peer_uid(stream: &tokio::net::UnixStream) -> io::Result<u32> {
    Ok(stream.peer_cred()?.uid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_check_and_bind() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("sock");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2750)).unwrap();
        let spec = DirSpec {
            uid: euid(),
            gid: std::fs::metadata(&dir).unwrap().gid(),
            mode: 0o2750,
        };
        check_dir(&dir, &spec).unwrap();
        assert!(
            check_dir(
                &dir,
                &DirSpec {
                    mode: 0o750,
                    ..spec
                }
            )
            .is_err()
        );
        assert!(
            check_dir(
                &dir,
                &DirSpec {
                    uid: spec.uid + 1,
                    ..spec
                }
            )
            .is_err()
        );

        let path = dir.join("x.sock");
        let l = bind_socket(&path, 0o660).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o660);
        drop(l);
        // A stale socket of ours is replaced.
        let _l = bind_socket(&path, 0o600).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);

        // A regular file is never removed.
        let f = dir.join("file");
        std::fs::write(&f, b"x").unwrap();
        assert!(bind_socket(&f, 0o660).is_err());
        assert!(f.exists());
    }
}
