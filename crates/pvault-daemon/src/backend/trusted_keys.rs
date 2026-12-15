//! The device-local trusted key set (D88 chain of trust; crypto §8.2, orchestrator decision
//! 2026-11-26, owner to confirm). The rules live in pvault-core (`client::trusted_keys`, moved there
//! by D92 Q-B so Android runs the same ones); this keeps the set in [`TRUSTED_KEYS`] in the data dir
//! and logs what the core leaves to the caller.

use std::collections::BTreeMap;

use pvault_core::client::{Transport, TrustedKeyStore};
use pvault_core::policy::KeyEntry;

use super::local_tags::Tagged;
use super::store::Store;
use super::vault::DaemonClient;

pub(crate) use pvault_core::client::TRUSTED_KEYS;
pub(crate) use pvault_core::client::same_key;
#[cfg(test)]
pub(crate) use pvault_core::client::vetting_list;
#[cfg(test)]
pub(crate) use pvault_core::client::{action_vouches, own_entries};
#[cfg(test)]
use pvault_core::encoding::encode_b64url;

/// IP-9 review M3: the set is a `KEK`-tagged file (`super::local_tags`), so same-uid code can't
/// plant keys in it. A file that fails the check is refused (core then seeds again from this
/// device's own entries of the signed record and writes a tagged file); while the vault is locked
/// nothing is read or written.
impl TrustedKeyStore for Store {
    fn read(&self) -> Result<Option<Vec<u8>>, String> {
        match self.load_tagged(TRUSTED_KEYS).map_err(|e| e.to_string())? {
            Tagged::Valid(body) => Ok(Some(body)),
            Tagged::Absent => Ok(None),
            Tagged::Refused(why) => {
                tracing::warn!(
                    reason = why,
                    "the trusted key file is refused; seeding again"
                );
                Ok(None)
            }
            Tagged::Locked => Err("the vault is locked".into()),
        }
    }

    fn write(&self, bytes: &[u8]) -> Result<(), String> {
        match self.save_tagged(TRUSTED_KEYS, bytes) {
            Ok(true) => Ok(()),
            Ok(false) => Err("the vault is locked".into()),
            Err(e) => {
                tracing::warn!(error = %e, "the trusted key file wasn't written");
                Err(e.to_string())
            }
        }
    }
}

/// The keys this device trusts: credential id → COSE public key.
pub(crate) fn load(store: &Store) -> BTreeMap<Vec<u8>, Vec<u8>> {
    if let Ok(Tagged::Valid(raw)) = store.load_tagged(TRUSTED_KEYS)
        && serde_json::from_slice::<BTreeMap<String, String>>(&raw).is_err()
    {
        tracing::warn!("the trusted key file doesn't parse; starting from none");
    }
    pvault_core::client::load_trusted(store)
}

/// Adds keys to the set of a device whose set is seeded first (core `add_trusted_seeded`), so a
/// key added before the first vetting doesn't stand in for the seed.
pub(crate) fn add_seeded<T: Transport>(
    store: &Store,
    c: &DaemonClient<T>,
    keys: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) {
    c.add_trusted_seeded(store, keys);
}

/// Adds keys to the trusted set (an id already there keeps its first public key).
#[cfg(test)]
pub(crate) fn add(store: &Store, keys: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>) {
    pvault_core::client::add_trusted(store, keys);
}

/// The active entries of `list` this device trusts (core `trusted_entries`).
pub(crate) async fn trusted_entries<T: Transport>(
    store: &Store,
    c: &mut DaemonClient<T>,
    list: &BTreeMap<Vec<u8>, KeyEntry>,
) -> BTreeMap<Vec<u8>, KeyEntry> {
    let _ = load(store); // logs a broken file once, as before
    Box::pin(c.trusted_entries(store, list)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_public_key_of_an_id_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let s = tagged_store(tmp.path());
        assert!(load(&s).is_empty());
        add(&s, [(vec![1], vec![0xA1]), (vec![2], vec![0xA2])]);
        // A later claim of another key under id 1 doesn't replace it.
        add(&s, [(vec![1], vec![0xFF]), (vec![3], vec![0xA3])]);
        let got = load(&s);
        assert_eq!(got.len(), 3);
        assert_eq!(got[&vec![1u8]], vec![0xA1]);
        assert_eq!(got[&vec![3u8]], vec![0xA3]);
        // Wiped with the other local files at sign-out.
        assert!(super::super::store::LOCAL_EXTRAS.contains(&TRUSTED_KEYS));
    }

    fn entry(pk: u8, removed: Option<u64>) -> KeyEntry {
        KeyEntry {
            public_key: vec![pk],
            aaguid: [0; 16],
            added_at_ms: 1,
            added_by: [0; 16],
            removed_at_ms: removed,
            evidence: None,
            removed_evidence: None,
        }
    }

    #[test]
    fn vetting_keeps_the_remembered_state_of_known_keys() {
        let remembered: BTreeMap<_, _> = [
            (vec![1], entry(0xA1, None)),
            (vec![2], entry(0xA2, Some(5))),
        ]
        .into();
        let incoming: BTreeMap<_, _> = [
            // The downgrade marks its own signer removed: still checked as active.
            (vec![1], entry(0xA1, Some(9))),
            // A removed key brought back, under another key too: stays removed, keeps its key.
            (vec![2], entry(0xFF, None)),
            (vec![3], entry(0xA3, None)),
        ]
        .into();
        let l = vetting_list(&remembered, &incoming);
        assert_eq!(l[&vec![1u8]].removed_at_ms, None);
        assert_eq!(l[&vec![2u8]].removed_at_ms, Some(5));
        assert_eq!(l[&vec![2u8]].public_key, vec![0xA2]);
        assert_eq!(l[&vec![3u8]].public_key, vec![0xA3]);
    }

    #[test]
    fn the_seed_is_only_this_devices_own_entries() {
        let mut mine = entry(0xA1, None);
        mine.added_by = [7; 16];
        let mut mine_removed = entry(0xA4, Some(3));
        mine_removed.added_by = [7; 16];
        let list: BTreeMap<_, _> = [
            (vec![1], mine),
            (vec![2], entry(0xA2, None)), // another device's
            (vec![4], mine_removed),
        ]
        .into();
        let seed = own_entries(&list, &[7; 16]);
        assert_eq!(seed.len(), 2);
        assert_eq!(seed[&vec![1u8]], vec![0xA1]);
        assert!(!seed.contains_key(&vec![2u8]));
    }

    fn cose(seed: u8) -> Vec<u8> {
        let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
        pvault_core::passkey::cose_key_es256(&sk)
    }

    fn applied_key_add(id: &[u8], pk: &[u8], state: &str) -> pvault_core::client::Action {
        let h = pvault_core::policy::keys::public_key_sha256(pk).unwrap();
        serde_json::from_value(serde_json::json!({
            "action_id": encode_b64url(&[9; 16]),
            "kind": "key_add",
            "target": encode_b64url(id),
            "state": state,
            "started_at": 1,
            "not_before": 2,
            "claim_until": null,
            "started_by": {"device_id": encode_b64url(&[1; 16]), "name": "d", "platform": "linux"},
            "summary": {"public_key_sha256": encode_b64url(&h)},
            "ended_at": 3,
            "ended_by_device": null,
        }))
        .unwrap()
    }

    #[test]
    fn an_applied_key_add_vouches_only_for_its_own_public_key() {
        let (real, other) = (cose(0x21), cose(0x22));
        let mut e = entry(0, None);
        e.public_key = real.clone();
        let a = applied_key_add(&[5], &real, "applied");
        assert!(action_vouches(&a, &[9; 16], &[5], &e));
        // The applied credential id listed under a substituted COSE key.
        let mut swapped = e.clone();
        swapped.public_key = other;
        assert!(!action_vouches(&a, &[9; 16], &[5], &swapped));
        // Another id, another action, or not applied.
        assert!(!action_vouches(&a, &[9; 16], &[6], &e));
        assert!(!action_vouches(&a, &[8; 16], &[5], &e));
        let open = applied_key_add(&[5], &real, "pending");
        assert!(!action_vouches(&open, &[9; 16], &[5], &e));
        // An action without the hash (an older server) vouches for nothing.
        let mut bare = a.clone();
        bare.summary = serde_json::json!({});
        assert!(!action_vouches(&bare, &[9; 16], &[5], &e));
    }

    #[test]
    fn keys_compare_by_curve_point() {
        let k = cose(0x31);
        let v: ciborium::value::Value = ciborium::from_reader(k.as_slice()).unwrap();
        let ciborium::value::Value::Map(mut m) = v else {
            panic!()
        };
        m.reverse();
        let mut reordered = Vec::new();
        ciborium::into_writer(&ciborium::value::Value::Map(m), &mut reordered).unwrap();
        assert_ne!(k, reordered);
        assert!(same_key(&k, &reordered));
        assert!(!same_key(&k, &cose(0x32)));
    }

    #[test]
    fn a_broken_file_trusts_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let s = tagged_store(tmp.path());
        s.save_tagged(TRUSTED_KEYS, b"not json").unwrap();
        assert!(load(&s).is_empty());
    }

    #[test]
    fn a_planted_or_locked_file_trusts_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let s = tagged_store(tmp.path());
        let id = encode_b64url(&[1]);
        let pk = encode_b64url(&[0xA1]);
        let planted = format!("{{\"{id}\":\"{pk}\"}}");
        // Untagged (same-uid code, or a file from before IP-9): refused.
        s.save_data_file(TRUSTED_KEYS, planted.as_bytes()).unwrap();
        assert!(load(&s).is_empty());
        // Genuine, but read without the key (vault locked): nothing.
        s.save_tagged(TRUSTED_KEYS, planted.as_bytes()).unwrap();
        assert_eq!(load(&s).len(), 1);
        let plain = Store::new(tmp.path().join("data"), tmp.path().join("run"));
        assert!(load(&plain).is_empty());
        add(&plain, [(vec![2], vec![0xA2])]);
        assert_eq!(load(&s).len(), 1);
    }

    fn tagged_store(dir: &std::path::Path) -> Store {
        Store::new(dir.join("data"), dir.join("run")).with_tag_key(
            super::super::local_tags::TagKey::derive_raw(&[9; 32], &[1; 16], &[2; 16]),
        )
    }
}
