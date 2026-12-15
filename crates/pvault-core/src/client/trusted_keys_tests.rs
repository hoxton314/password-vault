use std::sync::Mutex;

use super::*;

#[derive(Default)]
struct Raw(Mutex<Option<Vec<u8>>>);

impl TrustedSetBytes for Raw {
    fn load(&self) -> core::result::Result<Option<Vec<u8>>, String> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, bytes: &[u8]) -> core::result::Result<(), String> {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }
}

fn tag_key(kek: u8) -> TagKey {
    TagKey::derive_raw(&[kek; 32], &[1; 16], &[2; 16])
}

/// D95 (the FFI hook): the platform keeps only tagged bytes; a planted, edited or old-`KEK` set is
/// refused (absent, so it is seeded again), never trusted.
#[test]
fn a_tagged_set_trusts_only_what_this_kek_wrote() {
    let raw = Raw::default();
    let s = TaggedTrustedKeyStore::new(&raw, tag_key(7));
    assert!(matches!(s.read(), Ok(None)));
    add_trusted(&s, [(vec![1], vec![0xA1])]);
    let stored = raw.0.lock().unwrap().clone().unwrap();
    assert!(stored.starts_with(b"pvault-tag v1 "));
    assert_eq!(load_trusted(&s).len(), 1);
    assert_eq!(s.refused(), None);

    // Planted without a tag (the JSON the set holds): refused.
    *raw.0.lock().unwrap() = Some(br#"{"AQ":"oQ","Ag":"og"}"#.to_vec());
    assert!(matches!(s.read(), Ok(None)));
    assert_eq!(s.refused(), Some("not_tagged"));
    assert!(load_trusted(&s).is_empty());

    // Edited under the tag: refused.
    let mut edited = stored.clone();
    *edited.last_mut().unwrap() ^= 1;
    *raw.0.lock().unwrap() = Some(edited);
    assert!(matches!(s.read(), Ok(None)));
    assert_eq!(s.refused(), Some("bad_tag"));

    // Tagged under another `KEK` (an MP change on another device): refused.
    *raw.0.lock().unwrap() = Some(stored);
    let after_change = TaggedTrustedKeyStore::new(&raw, tag_key(8));
    assert!(matches!(after_change.read(), Ok(None)));
    assert_eq!(after_change.refused(), Some("bad_tag"));
    assert!(load_trusted(&after_change).is_empty());
}

/// An MP change on this device moves a genuine set to the new `KEK`; a refused one stays refused.
#[test]
fn retag_moves_only_a_genuine_set() {
    let raw = Raw::default();
    assert!(!retag_trusted(&raw, &tag_key(1), &tag_key(2)).unwrap());
    add_trusted(
        &TaggedTrustedKeyStore::new(&raw, tag_key(1)),
        [(vec![1], vec![0xA1])],
    );
    assert!(retag_trusted(&raw, &tag_key(1), &tag_key(2)).unwrap());
    assert_eq!(
        load_trusted(&TaggedTrustedKeyStore::new(&raw, tag_key(2))).len(),
        1
    );
    assert!(load_trusted(&TaggedTrustedKeyStore::new(&raw, tag_key(1))).is_empty());
    // A set the old key doesn't verify isn't carried over.
    *raw.0.lock().unwrap() = Some(b"{}".to_vec());
    assert!(!retag_trusted(&raw, &tag_key(2), &tag_key(3)).unwrap());
    assert_eq!(raw.0.lock().unwrap().as_deref(), Some(&b"{}"[..]));
}

#[derive(Default)]
struct Mem(Mutex<Option<Vec<u8>>>);

impl TrustedKeyStore for Mem {
    fn read(&self) -> core::result::Result<Option<Vec<u8>>, String> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn write(&self, bytes: &[u8]) -> core::result::Result<(), String> {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }
}

#[test]
fn the_first_public_key_of_an_id_stays() {
    let s = Mem::default();
    assert!(load_trusted(&s).is_empty());
    add_trusted(&s, [(vec![1], vec![0xA1]), (vec![2], vec![0xA2])]);
    // A later claim of another key under id 1 doesn't replace it.
    add_trusted(&s, [(vec![1], vec![0xFF]), (vec![3], vec![0xA3])]);
    let got = load_trusted(&s);
    assert_eq!(got.len(), 3);
    assert_eq!(got[&vec![1u8]], vec![0xA1]);
    assert_eq!(got[&vec![3u8]], vec![0xA3]);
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
        (vec![1], entry(0xA1, Some(9))),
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
    let list: BTreeMap<_, _> = [(vec![1], mine), (vec![2], entry(0xA2, None))].into();
    let seed = own_entries(&list, &[7; 16]);
    assert_eq!(seed.len(), 1);
    assert_eq!(seed[&vec![1u8]], vec![0xA1]);
}

fn cose(seed: u8) -> Vec<u8> {
    let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    crate::passkey::cose_key_es256(&sk)
}

#[test]
fn an_applied_key_add_vouches_only_for_its_own_public_key() {
    let (real, other) = (cose(0x21), cose(0x22));
    let h = crate::policy::keys::public_key_sha256(&real).unwrap();
    let a: Action = serde_json::from_value(serde_json::json!({
        "action_id": encode_b64url(&[9; 16]),
        "kind": "key_add",
        "target": encode_b64url(&[5]),
        "state": "applied",
        "started_at": 1,
        "not_before": 2,
        "claim_until": null,
        "started_by": {"device_id": encode_b64url(&[1; 16]), "name": "d", "platform": "linux"},
        "summary": {"public_key_sha256": encode_b64url(&h)},
        "ended_at": 3,
        "ended_by_device": null,
    }))
    .unwrap();
    let mut e = entry(0, None);
    e.public_key = real;
    assert!(action_vouches(&a, &[9; 16], &[5], &e));
    let mut swapped = e.clone();
    swapped.public_key = other;
    assert!(!action_vouches(&a, &[9; 16], &[5], &swapped));
    assert!(!action_vouches(&a, &[9; 16], &[6], &e));
}

#[test]
fn keys_compare_by_curve_point() {
    let k = cose(0x31);
    assert!(same_key(&k, &k.clone()));
    assert!(!same_key(&k, &cose(0x32)));
}

#[test]
fn a_broken_store_trusts_nothing() {
    let s = Mem(Mutex::new(Some(b"not json".to_vec())));
    assert!(load_trusted(&s).is_empty());
}

#[test]
fn registered_keys_go_into_the_list_as_this_devices() {
    let mut keys = BTreeMap::new();
    insert_registered(
        &mut keys,
        vec![(vec![4], [3; 16], vec![0xB4])],
        [7; 16],
        42,
        Some([1; 16]),
    );
    let e = &keys[&vec![4u8]];
    assert_eq!(
        (e.added_by, e.added_at_ms, e.evidence),
        ([7; 16], 42, Some([1; 16]))
    );
    assert_eq!(e.aaguid, [3; 16]);
}

/// D97 review F5: an id the list already holds keeps its entry (a removed one stays removed, an
/// active one keeps its key, provenance and evidence); only new ids are added.
#[test]
fn registered_keys_never_overwrite_an_existing_entry() {
    let mut keys = BTreeMap::new();
    keys.insert(vec![4u8], entry(0xA4, Some(9)));
    keys.insert(vec![5u8], entry(0xA5, None));
    let before = keys.clone();
    insert_registered(
        &mut keys,
        vec![
            (vec![4], [3; 16], vec![0xB4]),
            (vec![5], [3; 16], vec![0xB5]),
            (vec![6], [3; 16], vec![0xB6]),
        ],
        [7; 16],
        42,
        Some([1; 16]),
    );
    assert_eq!(keys[&vec![4u8]], before[&vec![4u8]]);
    assert_eq!(keys[&vec![5u8]], before[&vec![5u8]]);
    assert_eq!(keys[&vec![6u8]].public_key, vec![0xB6]);
    assert_eq!(keys.len(), 3);
}
