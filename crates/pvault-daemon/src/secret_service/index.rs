//! The locked index: which item ids exist and hashes of their attributes, kept on disk so that a
//! caller searching while the vault is locked gets "found, locked" and waits for the unlock.
//!
//! Why: with D3 nothing is cached across restarts, so right after boot the daemon knows no items.
//! If `SearchItems` answered "nothing", libsecret reports "not found", and Chromium/Edge then make a
//! **new** "Safe Storage" key and can no longer read their saved cookies and passwords. gnome-keyring
//! avoids this the same way: it keeps attribute hashes of locked keyrings readable.
//!
//! What is stored (D20: non-secret metadata a platform needs): public item ids and keyed hashes of
//! each `(name, value)` attribute pair; no labels, no values in clear, no secrets, no vault item
//! ids (P3B-13).
//!
//! - The key is 32 random bytes made once per install, in `keyring-index.key` next to the index
//!   (0600). A table of precomputed hashes for common pairs (`xdg:schema`, `application: chrome`,
//!   user names) therefore works on one install only, and only with that key file.
//! - The public id an item has on D-Bus (and in the index) is `HMAC(key, "id" ‖ vault item id)`,
//!   cut to 16 bytes: stable across restarts, but it doesn't reveal the server-side item id.
//! - With the key file at hand, low-entropy values can still be guessed one install at a time:
//!   the index is metadata, not a secret.
//!
//! The file is rewritten from the vault at every unlock and on every change the service sees. An
//! index in the old v1 format (unkeyed hashes, real ids) is ignored and replaced at the next
//! unlock.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use pvault_core::rng::{OsRng, SecureRng};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::store::{Attributes, ItemId, ItemMeta};

const HEADER: &str = "pvault-keyring-index v2";
const KEY_LEN: usize = 32;

type Hash = [u8; 32];

/// The per-install key of the index (see the module docs).
pub(crate) struct IndexKey(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for IndexKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IndexKey(..)")
    }
}

impl IndexKey {
    /// A fresh random key (an index kept in memory only).
    pub(crate) fn random() -> io::Result<Self> {
        let a: [u8; KEY_LEN] = OsRng.array().map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self(Zeroizing::new(a)))
    }

    /// The key file for an index at `index`.
    pub(crate) fn path_for(index: &Path) -> PathBuf {
        let mut name = index.file_name().unwrap_or_default().to_os_string();
        name.push(".key");
        index.with_file_name(name)
    }

    /// Reads the key file, or makes one (0600, `O_EXCL`). A key file of the wrong size, mode or
    /// owner is an error: the caller then runs with a random in-memory key.
    pub(crate) fn load_or_create(path: &Path) -> io::Result<Self> {
        match std::fs::OpenOptions::new().read(true).open(path) {
            Ok(mut f) => {
                let md = f.metadata()?;
                let ours = md.uid() == rustix::process::geteuid().as_raw();
                if !md.is_file() || !ours || md.permissions().mode() & 0o077 != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "keyring index key: not a private file of ours",
                    ));
                }
                let mut k = Zeroizing::new([0u8; KEY_LEN]);
                f.read_exact(&mut k[..])?;
                let mut rest = [0u8; 1];
                if f.read(&mut rest)? != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "keyring index key: wrong size",
                    ));
                }
                Ok(Self(k))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let key = Self::random()?;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                f.write_all(&key.0[..])?;
                f.sync_all()?;
                Ok(key)
            }
            Err(e) => Err(e),
        }
    }

    fn mac(&self, label: &[u8], parts: &[&[u8]]) -> Hash {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0[..])
            .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
        m.update(label);
        for p in parts {
            m.update(&(p.len() as u64).to_be_bytes());
            m.update(p);
        }
        m.finalize().into_bytes().into()
    }

    /// The public id of a store item id.
    pub(crate) fn public_id(&self, store_id: &ItemId) -> ItemId {
        let h = self.mac(
            b"pvault keyring public id v1\0",
            &[store_id.as_str().as_bytes()],
        );
        ItemId::new(hex::encode(&h[..16])).unwrap_or_else(|_| unreachable!("hex is a valid id"))
    }

    fn pair_hash(&self, name: &str, value: &str) -> Hash {
        self.mac(
            b"pvault keyring attribute v1\0",
            &[name.as_bytes(), value.as_bytes()],
        )
    }
}

/// Item ids and attribute hashes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LockedIndex {
    /// Whether this index was built or loaded at all. Without one, a search while locked can't say
    /// "not found" safely.
    pub(crate) known: bool,
    items: BTreeMap<ItemId, BTreeSet<Hash>>,
}

impl LockedIndex {
    /// Built from the vault's items, whose ids are already public ids.
    pub(crate) fn from_items(key: &IndexKey, items: &[ItemMeta]) -> Self {
        Self {
            known: true,
            items: items
                .iter()
                .map(|m| {
                    let hashes = m
                        .attributes
                        .iter()
                        .map(|(k, v)| key.pair_hash(k, v))
                        .collect();
                    (m.id.clone(), hashes)
                })
                .collect(),
        }
    }

    /// Item ids.
    pub(crate) fn ids(&self) -> impl Iterator<Item = &ItemId> {
        self.items.keys()
    }

    /// Ids of items whose attributes include every pair of `query`.
    pub(crate) fn search(&self, key: &IndexKey, query: &Attributes) -> Vec<ItemId> {
        let want: Vec<Hash> = query.iter().map(|(k, v)| key.pair_hash(k, v)).collect();
        self.items
            .iter()
            .filter(|(_, have)| want.iter().all(|h| have.contains(h)))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Reads the file; a missing file gives an unknown (empty) index.
    pub(crate) fn load(path: &Path) -> io::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad keyring index");
        let mut lines = text.lines();
        match lines.next() {
            Some(HEADER) => {}
            // v1 (unkeyed hashes, real item ids): unusable with the keyed ids; rebuilt at unlock.
            Some(h) if h.starts_with("pvault-keyring-index ") => return Ok(Self::default()),
            _ => return Err(bad()),
        }
        let mut items = BTreeMap::new();
        for line in lines.filter(|l| !l.is_empty()) {
            let mut parts = line.split(' ');
            let id = ItemId::new(parts.next().ok_or_else(bad)?).map_err(|_| bad())?;
            let mut hashes = BTreeSet::new();
            for p in parts {
                let v = hex::decode(p).map_err(|_| bad())?;
                hashes.insert(Hash::try_from(v.as_slice()).map_err(|_| bad())?);
            }
            items.insert(id, hashes);
        }
        Ok(Self { known: true, items })
    }

    /// Writes the file atomically, mode 0600.
    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        let mut out = String::from(HEADER);
        out.push('\n');
        for (id, hashes) in &self.items {
            out.push_str(id.as_str());
            for h in hashes {
                out.push(' ');
                out.push_str(&hex::encode(h));
            }
            out.push('\n');
        }
        let tmp = path.with_extension("tmp");
        {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(out.as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(id: &str, attrs: &[(&str, &str)]) -> ItemMeta {
        ItemMeta {
            id: ItemId::new(id).unwrap(),
            label: "label".into(),
            attributes: attrs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            created: 0,
            modified: 0,
        }
    }

    #[test]
    fn search_round_trip_and_no_clear_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring-index");
        let key = IndexKey::load_or_create(&IndexKey::path_for(&path)).unwrap();
        let a1 = key.public_id(&ItemId::new("a1").unwrap());
        let idx = LockedIndex::from_items(
            &key,
            &[
                meta(
                    a1.as_str(),
                    &[
                        ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
                        ("application", "chromium"),
                    ],
                ),
                meta("b2", &[("service", "synthetic"), ("user", "alice")]),
            ],
        );
        let q: Attributes = [("application".to_owned(), "chromium".to_owned())].into();
        assert_eq!(idx.search(&key, &q), vec![a1.clone()]);
        assert_eq!(idx.search(&key, &Attributes::new()).len(), 2);

        idx.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("alice") && !text.contains("chromium"));
        // The store id "a1" is not an id in the file (ids are keyed public ids).
        assert!(!text.lines().any(|l| l.split(' ').next() == Some("a1")));
        assert_eq!(LockedIndex::load(&path).unwrap(), idx);
        assert!(!LockedIndex::load(&dir.path().join("none")).unwrap().known);
    }

    /// P3B-13: the hashes and ids depend on a per-install key kept 0600 next to the index.
    #[test]
    fn keyed_per_install() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = dir.path().join("k1");
        let k1 = IndexKey::load_or_create(&p1).unwrap();
        let mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let again = IndexKey::load_or_create(&p1).unwrap();
        let k2 = IndexKey::load_or_create(&dir.path().join("k2")).unwrap();
        let id = ItemId::new("0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(k1.public_id(&id), again.public_id(&id));
        assert_ne!(k1.public_id(&id), k2.public_id(&id));
        assert_ne!(k1.public_id(&id), id);
        assert_ne!(k1.pair_hash("a", "b"), k2.pair_hash("a", "b"));
        std::fs::set_permissions(&p1, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            IndexKey::load_or_create(&p1).is_err(),
            "a readable key file is refused"
        );
    }

    #[test]
    fn a_v1_index_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring-index");
        std::fs::write(&path, "pvault-keyring-index v1\nabc 00\n").unwrap();
        assert!(!LockedIndex::load(&path).unwrap().known);
    }
}
