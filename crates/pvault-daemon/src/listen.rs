//! The daemon socket: single instance, safe bind, accept loop.
//!
//! - `$XDG_RUNTIME_DIR/pvault/` is created 0700 (or checked: ours, no symlink).
//! - Single instance: an exclusive `flock` on `daemon.lock` for the process lifetime. A second
//!   daemon fails at once. A socket that still answers is also refused (belt and braces).
//! - A stale socket is removed only if it is a socket owned by us; anything else at the path is an
//!   error. The new socket is 0600 (umask 077 is set at start).

use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pvault_native::ipc::Event;
use pvault_native::ipc::server::{ConnConfig, Handler, serve_connection};
use pvault_native::paths::{PathError, Paths};
use tokio::sync::{Semaphore, broadcast};

/// Most connections served at once. A same-uid process can hold them all (a local DoS, P3B-16);
/// the per-connection idle timeout (`ConnConfig::idle_timeout`, 5 min) frees silent ones.
const MAX_CONNECTIONS: usize = 64;

/// Why the daemon can't listen.
#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    /// Paths.
    #[error("{0}")]
    Paths(#[from] PathError),
    /// Another daemon runs.
    #[error("pvault-daemon is already running ({0})")]
    AlreadyRunning(PathBuf),
    /// Something else sits at the socket path.
    #[error("{0} exists and is not our stale socket; refusing to remove it")]
    NotOurSocket(PathBuf),
    /// I/O.
    #[error("{path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Error.
        source: io::Error,
    },
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> ListenError + '_ {
    move |source| ListenError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// The bound socket and the instance lock (released when dropped).
#[derive(Debug)]
pub struct Instance {
    _lock: std::fs::File,
    /// Socket path.
    pub socket: PathBuf,
    listener: Option<std::os::unix::net::UnixListener>,
}

impl Drop for Instance {
    fn drop(&mut self) {
        // Only our own socket: we hold the lock, nobody else bound it.
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// Takes the instance lock and binds the socket.
pub fn bind(paths: &Paths) -> Result<Instance, ListenError> {
    paths.ensure_runtime_dir()?;
    let lock_path = paths.instance_lock();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&lock_path)
        .map_err(io_err(&lock_path))?;
    match rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK) => {
            return Err(ListenError::AlreadyRunning(lock_path));
        }
        Err(e) => return Err(io_err(&lock_path)(e.into())),
    }
    let socket = paths.socket();
    match std::fs::symlink_metadata(&socket) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&socket)(e)),
        Ok(md) => {
            if !md.file_type().is_socket() || md.uid() != rustix::process::geteuid().as_raw() {
                return Err(ListenError::NotOurSocket(socket));
            }
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return Err(ListenError::AlreadyRunning(socket));
            }
            std::fs::remove_file(&socket).map_err(io_err(&socket))?;
        }
    }
    let listener = std::os::unix::net::UnixListener::bind(&socket).map_err(io_err(&socket))?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(io_err(&socket))?;
    listener.set_nonblocking(true).map_err(io_err(&socket))?;
    Ok(Instance {
        _lock: lock,
        socket,
        listener: Some(listener),
    })
}

/// Accepts connections until `shutdown` resolves.
pub async fn serve<H: Handler>(
    instance: &mut Instance,
    handler: Arc<H>,
    events: broadcast::Sender<Event>,
    shutdown: impl std::future::Future<Output = ()>,
) -> io::Result<()> {
    let std_listener = instance
        .listener
        .take()
        .ok_or_else(|| io::Error::other("listener already taken"))?;
    let listener = tokio::net::UnixListener::from_std(std_listener)?;
    let cfg = ConnConfig::for_current_user();
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        let (stream, _) = tokio::select! {
            _ = &mut shutdown => return Ok(()),
            r = listener.accept() => match r {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            tracing::warn!("too many ipc connections; dropping one");
            continue;
        };
        let handler = handler.clone();
        let events = events.subscribe();
        tokio::spawn(async move {
            if let Err(e) = serve_connection(stream, handler, events, cfg).await {
                tracing::info!(error = %e, "ipc connection ended");
            }
            drop(permit);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(dir: &Path) -> Paths {
        let xdg = dir.join("xdg");
        std::fs::create_dir(&xdg).unwrap();
        std::fs::set_permissions(&xdg, std::fs::Permissions::from_mode(0o700)).unwrap();
        Paths::from_vars(|k| match k {
            "XDG_RUNTIME_DIR" => Some(xdg.clone().into_os_string()),
            "HOME" => Some(dir.as_os_str().to_owned()),
            _ => None,
        })
        .unwrap()
    }

    #[test]
    fn single_instance_and_stale_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let p = paths(tmp.path());
        let first = bind(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&first.socket)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(matches!(bind(&p), Err(ListenError::AlreadyRunning(_))));
        drop(first);
        assert!(!p.socket().exists(), "socket removed on drop");

        // A live socket without the lock (an older daemon): refused.
        let live = std::os::unix::net::UnixListener::bind(p.socket()).unwrap();
        assert!(matches!(bind(&p), Err(ListenError::AlreadyRunning(_))));
        drop(live);

        // A stale socket (crash): nobody listens, so it is replaced.
        assert!(p.socket().exists());
        let again = bind(&p).unwrap();
        drop(again);
    }

    #[test]
    fn foreign_file_at_socket_path_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let p = paths(tmp.path());
        p.ensure_runtime_dir().unwrap();
        std::fs::write(p.socket(), b"not a socket").unwrap();
        assert!(matches!(bind(&p), Err(ListenError::NotOurSocket(_))));
    }
}
