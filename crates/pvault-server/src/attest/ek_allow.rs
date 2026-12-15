//! `/etc/password-vault/tpm-ek-allow.conf` (crypto §26.11 GAP-ATT-3 (a), D84): TPMs without an EK
//! certificate accepted only if the admin listed their EK public key before the enrolment. Same
//! pattern as `clients.conf`: root:pvault 0640, bind-mounted read-only, read at start and on SIGHUP,
//! missing = empty. Each line is `<SHA-256 of the EK's TPMT_PUBLIC, 64 hex> <name>`; blank lines and
//! `#` comments are allowed; anything else rejects the whole file (logged, list empty: fail closed).
//! An allowlisted EK skips only the certificate-chain check.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

/// Largest accepted file.
pub const MAX_FILE_LEN: u64 = 64 * 1024;

/// The list, reloadable.
#[derive(Debug, Default)]
pub struct EkAllowList {
    path: Option<PathBuf>,
    entries: RwLock<BTreeMap<[u8; 32], String>>,
}

/// A malformed file (line number, never its content).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EkAllowError {
    /// Unreadable or too large.
    #[error("tpm-ek-allow.conf unreadable or too large")]
    Read,
    /// A line isn't `<64 hex> <name>`.
    #[error("tpm-ek-allow.conf line {0} is malformed")]
    Line(usize),
}

/// Parses the file's text.
pub fn parse(text: &str) -> Result<BTreeMap<[u8; 32], String>, EkAllowError> {
    let mut m = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (h, name) = line
            .split_once(char::is_whitespace)
            .ok_or(EkAllowError::Line(i + 1))?;
        let name = name.trim();
        if h.len() != 64
            || name.is_empty()
            || name.len() > 128
            || name.chars().any(char::is_control)
        {
            return Err(EkAllowError::Line(i + 1));
        }
        let mut hash = [0u8; 32];
        for (j, b) in hash.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * j..2 * j + 2], 16)
                .map_err(|_| EkAllowError::Line(i + 1))?;
        }
        m.insert(hash, name.to_owned());
    }
    Ok(m)
}

impl EkAllowList {
    /// A list read from `path` now (and on [`reload`](Self::reload)); `None` = always empty.
    pub fn new(path: Option<PathBuf>) -> Self {
        let l = Self {
            path,
            entries: RwLock::default(),
        };
        if let Err(e) = l.reload() {
            tracing::error!(error = %e, "tpm-ek-allow.conf rejected; no EK is allowlisted");
        }
        l
    }

    /// A fixed list (tests).
    pub fn fixed(entries: BTreeMap<[u8; 32], String>) -> Self {
        Self {
            path: None,
            entries: RwLock::new(entries),
        }
    }

    /// Re-reads the file; on error the list becomes empty.
    pub fn reload(&self) -> Result<usize, EkAllowError> {
        let Some(p) = &self.path else {
            return Ok(self.entries.read().unwrap_or_else(|e| e.into_inner()).len());
        };
        let loaded = load(p);
        let mut slot = self.entries.write().unwrap_or_else(|e| e.into_inner());
        match loaded {
            Ok(m) => {
                let n = m.len();
                *slot = m;
                Ok(n)
            }
            Err(e) => {
                slot.clear();
                Err(e)
            }
        }
    }

    /// Whether `hash` (SHA-256 of an EK `TPMT_PUBLIC`) is listed.
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(hash)
    }

    /// The admin's name for a listed EK.
    pub fn name(&self, hash: &[u8; 32]) -> Option<String> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .cloned()
    }
}

fn load(p: &Path) -> Result<BTreeMap<[u8; 32], String>, EkAllowError> {
    match std::fs::metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(_) => return Err(EkAllowError::Read),
        Ok(m) if m.len() > MAX_FILE_LEN => return Err(EkAllowError::Read),
        Ok(_) => {}
    }
    let text = std::fs::read_to_string(p).map_err(|_| EkAllowError::Read)?;
    parse(&text)
}

/// The fingerprint shown to the admin and on the client (D85): the first 16 hex digits of the hash
/// in 4 groups.
pub fn fingerprint(hash: &[u8; 32]) -> String {
    let h: String = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("{} {} {} {}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_refuse() {
        let h = "ab".repeat(32);
        let m = parse(&format!("# comment\n\n{h} deskPC (AMD fTPM)\n")).unwrap();
        assert_eq!(m.values().next().unwrap(), "deskPC (AMD fTPM)");
        assert_eq!(parse("zz host").unwrap_err(), EkAllowError::Line(1));
        assert_eq!(parse(&format!("{h}\n")).unwrap_err(), EkAllowError::Line(1));
        assert_eq!(fingerprint(&[0xab; 32]), "abab abab abab abab");
    }
}
