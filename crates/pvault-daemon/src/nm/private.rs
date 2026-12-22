//! Files only the owner can open (D65, D103): the daemon's native-messaging key
//! ([`super::crypto::DaemonKey`]) and the paired browsers ([`super::store`]). Linux: mode 0600.
//! Windows: a protected DACL with the user's SID only (`pvault_win::private_file`).

use std::io::Write as _;
use std::path::Path;

/// Creates `path` (which must not exist) for the owner only and writes `bytes`, fsynced. On an
/// error after the creation the file is removed again. The caller then renames or links it into
/// place: the permissions go with the file.
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = create_new(path)?;
    let r = f.write_all(bytes).and_then(|()| f.sync_all());
    if r.is_err() {
        // Windows: an open file (share mode 0) can't be deleted.
        drop(f);
        let _ = std::fs::remove_file(path);
    }
    r
}

#[cfg(unix)]
fn create_new(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn create_new(path: &Path) -> std::io::Result<std::fs::File> {
    pvault_win::private_file::create_new(path)
}

/// Logs a file that others than the owner may open (put there by hand, or changed since).
pub(super) fn warn_if_shared(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(m) = std::fs::metadata(path)
            && m.permissions().mode() & 0o077 != 0
        {
            tracing::warn!(
                "nm: {} is readable by others than its owner (mode {:o}); chmod 600 it",
                path.display(),
                m.permissions().mode() & 0o777
            );
        }
    }
    #[cfg(windows)]
    if let Ok(false) = pvault_win::private_file::is_user_only(path) {
        tracing::warn!(
            "nm: the permissions of {} allow more than its owner",
            path.display()
        );
    }
}

/// Fsyncs a directory after a rename or link in it. Best effort; nothing on Windows, where a
/// directory can't be opened as a file (NTFS journals the rename).
pub(super) fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Asserts that only the owner may open `path`.
    pub(in crate::nm) fn assert_owner_only(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        #[cfg(windows)]
        assert!(
            pvault_win::private_file::is_user_only(path).unwrap(),
            "{} is not user-only",
            path.display()
        );
    }

    #[test]
    fn new_files_are_owner_only_and_never_replace() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x");
        write_new(&p, b"synthetic").unwrap();
        assert_owner_only(&p);
        assert_eq!(std::fs::read(&p).unwrap(), b"synthetic");
        assert!(write_new(&p, b"other").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"synthetic");
        sync_dir(dir.path());
    }
}
