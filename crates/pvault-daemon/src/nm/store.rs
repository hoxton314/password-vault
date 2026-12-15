//! The paired browsers (D65): `$XDG_DATA_HOME/pvault/paired-browsers.json`, 0600, written
//! atomically (temporary file, fsync, rename). Same-uid writable: the accepted X9 residual (a
//! same-uid process can add its own key, as it can read the extension's key from the browser
//! profile).
//!
//! The file is read again for every lookup, so a removal (here or by editing the file) takes
//! effect at the next request.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use pvault_core::encoding::{decode_b64url, encode_b64url};
use serde::{Deserialize, Serialize};

/// The file name in the data directory.
pub const FILE: &str = "paired-browsers.json";
/// Most pairings kept (the oldest unused one goes first).
pub const MAX_PAIRINGS: usize = 32;

/// One pairing as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    /// 16 bytes, base64url.
    pub pairing_id: String,
    /// Cleaned label.
    pub label: String,
    /// 65-byte SEC1 public key, base64url.
    pub ext_key: String,
    /// ms since the epoch.
    pub created_at: i64,
    /// ms since the epoch, if used since pairing.
    #[serde(default)]
    pub last_used_at: Option<i64>,
}

impl Pairing {
    /// The extension key's bytes.
    pub fn ext_key_bytes(&self) -> Option<Vec<u8>> {
        decode_b64url(&self.ext_key).ok()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    version: u32,
    #[serde(default)]
    browsers: Vec<Pairing>,
}

/// The store.
#[derive(Debug)]
pub struct PairingStore {
    path: PathBuf,
    write: Mutex<()>,
}

/// A store error (logged; the protocol says `internal`).
#[derive(Debug, thiserror::Error)]
#[error("{path}: {msg}")]
pub struct StoreError {
    path: PathBuf,
    msg: String,
}

impl PairingStore {
    /// The store in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
            write: Mutex::new(()),
        }
    }

    fn err(&self, msg: impl ToString) -> StoreError {
        StoreError {
            path: self.path.clone(),
            msg: msg.to_string(),
        }
    }

    fn read(&self) -> Result<File, StoreError> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| self.err(e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(File {
                version: 1,
                browsers: Vec::new(),
            }),
            Err(e) => Err(self.err(e)),
        }
    }

    fn write(&self, f: &File) -> Result<(), StoreError> {
        let dir = self.path.parent().ok_or_else(|| self.err("no directory"))?;
        std::fs::create_dir_all(dir).map_err(|e| self.err(e))?;
        let bytes = serde_json::to_vec_pretty(f).map_err(|e| self.err(e))?;
        let tmp = dir.join(format!(
            ".{FILE}.{}.tmp",
            hex::encode(super::crypto::random::<8>().ok_or_else(|| self.err("rng"))?)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let r = opts.open(&tmp).and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        });
        if let Err(e) = r.and_then(|()| std::fs::rename(&tmp, &self.path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(self.err(e));
        }
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.write.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every pairing, most recently used first.
    pub fn list(&self) -> Result<Vec<Pairing>, StoreError> {
        let mut v = self.read()?.browsers;
        v.sort_by_key(|p| std::cmp::Reverse(p.last_used_at.unwrap_or(p.created_at)));
        Ok(v)
    }

    /// One pairing by its raw id.
    pub fn get(&self, pairing_id: &[u8]) -> Result<Option<Pairing>, StoreError> {
        let id = encode_b64url(pairing_id);
        Ok(self
            .read()?
            .browsers
            .into_iter()
            .find(|p| p.pairing_id == id))
    }

    /// Adds a pairing (dropping the least recently used one past [`MAX_PAIRINGS`]).
    pub fn add(&self, p: Pairing) -> Result<(), StoreError> {
        let _w = self.lock();
        let mut f = self.read()?;
        f.version = 1;
        f.browsers.retain(|b| b.pairing_id != p.pairing_id);
        f.browsers.push(p);
        while f.browsers.len() > MAX_PAIRINGS {
            if let Some(i) = f
                .browsers
                .iter()
                .enumerate()
                .min_by_key(|(_, b)| b.last_used_at.unwrap_or(b.created_at))
                .map(|(i, _)| i)
            {
                f.browsers.remove(i);
            }
        }
        self.write(&f)
    }

    /// Records a use. A pairing removed meanwhile stays removed.
    pub fn touch(&self, pairing_id: &[u8], now_ms: i64) -> Result<(), StoreError> {
        let _w = self.lock();
        let id = encode_b64url(pairing_id);
        let mut f = self.read()?;
        let Some(p) = f.browsers.iter_mut().find(|p| p.pairing_id == id) else {
            return Ok(());
        };
        p.last_used_at = Some(now_ms);
        self.write(&f)
    }

    /// Removes a pairing by its base64url id. `false`: there was none.
    pub fn remove(&self, id: &str) -> Result<bool, StoreError> {
        let _w = self.lock();
        let mut f = self.read()?;
        let before = f.browsers.len();
        f.browsers.retain(|p| p.pairing_id != id);
        if f.browsers.len() == before {
            return Ok(false);
        }
        self.write(&f)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(id: u8, used: Option<i64>) -> Pairing {
        Pairing {
            pairing_id: encode_b64url(&[id; 16]),
            label: format!("b{id}"),
            ext_key: encode_b64url(&[4; 65]),
            created_at: i64::from(id),
            last_used_at: used,
        }
    }

    #[test]
    fn add_get_touch_remove() {
        let dir = tempfile::tempdir().unwrap();
        let s = PairingStore::new(dir.path());
        assert!(s.list().unwrap().is_empty());
        s.add(p(1, None)).unwrap();
        s.add(p(2, Some(50))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(s.get(&[1; 16]).unwrap().unwrap().label, "b1");
        assert_eq!(s.list().unwrap()[0].label, "b2");
        s.touch(&[1; 16], 99).unwrap();
        assert_eq!(s.list().unwrap()[0].label, "b1");
        assert!(s.remove(&encode_b64url(&[1; 16])).unwrap());
        assert!(!s.remove(&encode_b64url(&[1; 16])).unwrap());
        assert!(s.get(&[1; 16]).unwrap().is_none());
        // No temporary files are left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn capped() {
        let dir = tempfile::tempdir().unwrap();
        let s = PairingStore::new(dir.path());
        for i in 0..(MAX_PAIRINGS as u8 + 2) {
            s.add(p(i + 1, None)).unwrap();
        }
        assert_eq!(s.list().unwrap().len(), MAX_PAIRINGS);
        assert!(s.get(&[1; 16]).unwrap().is_none());
    }
}
