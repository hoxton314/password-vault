//! Names for a host key from `known_hosts` files (TM-R22: the prompt shows the bound host key's
//! known_hosts name). Hashed entries can't be reversed; they show as "hashed known_hosts entry".
//!
//! These names are **advisory** (P3B-10): `~/.ssh/known_hosts` is writable by any same-uid process,
//! which can give GitHub's host key the name of a harmless host. The prompt therefore says "known_hosts
//! says …", names from files under `/etc` (root-owned) apart from the user's, and leads with the host
//! key fingerprint, the one part the requester can't choose.

use std::path::{Path, PathBuf};

use ssh_key::PublicKey;

use super::text::clean;

const MAX_NAMES: usize = 6;
const MAX_FILE: u64 = 4 * 1024 * 1024;

/// `~/.ssh/known_hosts` and `/etc/ssh/ssh_known_hosts`.
pub fn default_files() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        v.push(Path::new(&home).join(".ssh/known_hosts"));
    }
    v.push(PathBuf::from("/etc/ssh/ssh_known_hosts"));
    v
}

/// Names for a host key, by where they came from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownNames {
    /// From files the user can write (`~/.ssh/known_hosts`).
    pub user: Vec<String>,
    /// From system files (under `/etc`, root-owned).
    pub system: Vec<String>,
}

/// Whether `f` is a system file (under `/etc`).
fn is_system(f: &Path) -> bool {
    f.starts_with("/etc")
}

/// Host names listed for `key` (plain, not `@revoked`/`@cert-authority` lines), at most a few per
/// kind of file.
pub fn names_for(key: &PublicKey, files: &[PathBuf]) -> KnownNames {
    let mut out = KnownNames::default();
    for f in files {
        let names = names_in(key, f);
        let list = if is_system(f) {
            &mut out.system
        } else {
            &mut out.user
        };
        for n in names {
            if list.len() < MAX_NAMES && !list.contains(&n) {
                list.push(n);
            }
        }
    }
    out
}

fn names_in(key: &PublicKey, f: &Path) -> Vec<String> {
    let Ok(want) = PublicKey::new(key.key_data().clone(), "").to_openssh() else {
        return Vec::new();
    };
    let mut want = want.split_whitespace();
    let (Some(want_alg), Some(want_b64)) = (want.next(), want.next()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    let Ok(md) = std::fs::metadata(f) else {
        return names;
    };
    if !md.is_file() || md.len() > MAX_FILE {
        return names;
    }
    let Ok(text) = std::fs::read_to_string(f) else {
        return names;
    };
    for line in text.lines() {
        let mut t = line.split_whitespace();
        let Some(first) = t.next() else { continue };
        if first.starts_with('#') {
            continue;
        }
        if first.starts_with('@') {
            // @revoked / @cert-authority: not a plain "this host has this key".
            continue;
        }
        let (Some(alg), Some(b64)) = (t.next(), t.next()) else {
            continue;
        };
        if alg != want_alg || b64 != want_b64 {
            continue;
        }
        for host in first.split(',') {
            let name = if host.starts_with("|1|") {
                "hashed known_hosts entry".to_string()
            } else {
                clean(host, 80)
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if names.len() >= MAX_NAMES {
            names.truncate(MAX_NAMES);
            return names;
        }
    }
    names
}
