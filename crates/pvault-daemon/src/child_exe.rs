//! A check on the programs the daemon starts with a privileged connection (audit run 1, "Major
//! threats" 2; owner decision 2026-11-22): the vault window gets the owner connection (D67), the
//! tray panel acts on the user's clicks, the prompt overlay answers prompts. Before the daemon hands
//! one of them its socket, the program must be one the user can't have replaced.
//!
//! **Release builds** ([`Policy::RootOwned`]): the file (after symlinks) is a regular file owned by
//! root, and it and **every directory above it** is owned by root and has no group or other write
//! bit. So the binaries must be installed to a root-owned prefix (`/opt/pvault/…`, installed by
//! `scripts/install-desktop-root.sh` with sudo): code running as the user can no longer swap the
//! window, panel or overlay to get the owner connection (the residual C-1 narrows to what the user
//! starts by hand, e.g. through `~/.local/bin` symlinks or an edited user unit).
//!
//! **Debug builds** ([`Policy::OwnedBySelf`], tests and development from a target dir): the file and
//! its directory may also be owned by the daemon's own uid, still with no group or other write bit.
//!
//! The check returns the canonical path, and the caller starts exactly that file: a symlink on the
//! way can't be swapped between the check and the exec. The file itself could only be swapped
//! through a directory the check found root-owned and closed.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Who may own a privileged child program and the directories above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Root only, every directory up to `/` (release builds).
    RootOwned,
    /// Root or `uid`, the file and its own directory (debug builds).
    OwnedBySelf(u32),
}

impl Policy {
    /// The policy of this build.
    pub fn of_this_build() -> Self {
        if cfg!(debug_assertions) {
            Self::OwnedBySelf(rustix::process::geteuid().as_raw())
        } else {
            Self::RootOwned
        }
    }
}

fn closed(p: &Path, want_file: bool, owner_ok: impl Fn(u32) -> bool) -> Result<(), String> {
    let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if want_file && !md.is_file() {
        return Err(format!("{} is not a regular file", p.display()));
    }
    if !owner_ok(md.uid()) {
        return Err(format!(
            "{} is owned by uid {}, not by root (install with scripts/install-desktop-root.sh)",
            p.display(),
            md.uid()
        ));
    }
    if md.permissions().mode() & 0o022 != 0 {
        return Err(format!(
            "{} is writable by its group or by others (mode {:o})",
            p.display(),
            md.permissions().mode() & 0o7777
        ));
    }
    Ok(())
}

/// The canonical path of `program` if it may receive a privileged connection under `policy`;
/// otherwise why not, for the log. Start the returned path, not `program`.
pub fn check_with(program: &Path, policy: Policy) -> Result<PathBuf, String> {
    let real = std::fs::canonicalize(program).map_err(|e| format!("{}: {e}", program.display()))?;
    match policy {
        Policy::RootOwned => {
            let root = |uid: u32| uid == 0;
            closed(&real, true, root)?;
            for dir in real.ancestors().skip(1) {
                closed(dir, false, root)?;
            }
        }
        Policy::OwnedBySelf(me) => {
            let ok = |uid: u32| uid == 0 || uid == me;
            closed(&real, true, ok)?;
            if let Some(dir) = real.parent() {
                closed(dir, false, ok)?;
            }
        }
    }
    Ok(real)
}

/// [`check_with`] under this build's [`Policy`], logged when refused (`what`: which program).
pub fn check(program: &Path, what: &str) -> Result<PathBuf, String> {
    check_with(program, Policy::of_this_build()).map_err(|why| {
        tracing::warn!(what, %why, "refusing to start it with a privileged connection");
        format!("{what} not started: {why}")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    #[test]
    fn debug_policy_accepts_own_files_and_refuses_writable_ones() {
        let own = Policy::OwnedBySelf(me());
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = dir.path().join("pvault-desktop");
        std::fs::write(&bin, b"#!/bin/true\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        check_with(&bin, own).unwrap();
        // Through a symlink: the target is what counts.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&bin, &link).unwrap();
        check_with(&link, own).unwrap();

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(check_with(&bin, own).unwrap_err().contains("writable"));
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(check_with(&bin, own).unwrap_err().contains("writable"));
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A directory others can write: the file could be swapped.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_with(&bin, own).unwrap_err().contains("writable"));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        // Owned by someone else (as seen from another uid).
        if me() != 0 {
            assert!(
                check_with(&bin, Policy::OwnedBySelf(me() + 1))
                    .unwrap_err()
                    .contains("owned by")
            );
        }
        // Not a file, or missing.
        assert!(
            check_with(dir.path(), own)
                .unwrap_err()
                .contains("regular file")
        );
        assert!(check_with(&dir.path().join("none"), own).is_err());
    }

    /// The release policy: a user-owned install (`~/.local/bin`) is refused; a root-owned file in
    /// root-owned directories (a system binary here) passes.
    #[test]
    fn release_policy_needs_root_all_the_way_up() {
        if me() == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = dir.path().join("pvault-desktop");
        std::fs::write(&bin, b"#!/bin/true\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            check_with(&bin, Policy::RootOwned)
                .unwrap_err()
                .contains("not by root")
        );
        // A system binary: root-owned, in root-owned, closed directories.
        let sys = ["/usr/bin/env", "/bin/sh"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.exists())
            .unwrap();
        check_with(sys, Policy::RootOwned).unwrap();
    }
}
