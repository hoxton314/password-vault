//! Untrusted bytes never panic the model decoder (data-model.md §1.1). A hand-written, deterministic
//! fuzz loop (no `proptest` dev-dependency yet): truncations, bit flips, byte insertions and deletions
//! of every golden file, splices of two files (each decoded as its own type and part and as an unknown type), and random
//! garbage (decoded as every type and both parts). When a mutant decodes, re-encoding must not panic either, and encode∘decode must be
//! idempotent (a second pass gives the same bytes).

use std::path::PathBuf;

use pvault_core::model::*;

/// xorshift64*: a tiny deterministic PRNG for the fuzz loop (not for anything secret).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

const TYPES: [u16; 9] = [1, 2, 3, 4, 5, 0x100, 0x101, 0x102, 0x8001];

/// A golden file with the item type and part it was written for (from `manifest.json`).
struct Golden {
    bytes: Vec<u8>,
    item_type: u16,
    details: bool,
}

fn goldens() -> Vec<Golden> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/model");
    let m: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    m["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Golden {
            bytes: std::fs::read(dir.join(c["file"].as_str().unwrap())).unwrap(),
            item_type: c["item_type"].as_u64().unwrap() as u16,
            details: c["part"] == "details",
        })
        .collect()
}

/// Decodes a mutant of `g` as its own type and part, and as an unknown type.
fn exercise_as(bytes: &[u8], g: &Golden) -> usize {
    exercise_types(bytes, &[g.item_type, 0x8001], !g.details, g.details)
}

/// Decodes `bytes` as every type and both parts.
fn exercise(bytes: &[u8]) -> usize {
    exercise_types(bytes, &TYPES, true, true)
}

/// Returns how many decodes succeeded.
fn exercise_types(bytes: &[u8], types: &[u16], overview: bool, details: bool) -> usize {
    let mut ok = 0;
    for &t in types {
        let t = ItemType::from_u16(t);
        if !overview {
        } else if let Ok(o) = decode_overview(t, bytes) {
            ok += 1;
            if let Ok(enc) = encode_overview(&o) {
                let again = decode_overview(t, &enc).expect("re-encoded overview decodes");
                assert_eq!(
                    encode_overview(&again).unwrap(),
                    enc,
                    "encode∘decode idempotent"
                );
            }
        }
        if !details {
        } else if let Ok(d) = decode_details(t, bytes) {
            ok += 1;
            if let Ok(enc) = encode_details(&d) {
                let again =
                    decode_details(t, enc.expose_secret()).expect("re-encoded details decode");
                assert_eq!(
                    encode_details(&again).unwrap().expose_secret(),
                    enc.expose_secret(),
                    "encode∘decode idempotent"
                );
            }
        }
    }
    ok
}

#[test]
fn truncations_never_panic() {
    for g in goldens() {
        // Every prefix of the small files; a sample of the two 64 KiB boundary files.
        let step = if g.bytes.len() > 4096 { 997 } else { 1 };
        for len in (0..g.bytes.len()).step_by(step) {
            exercise_as(&g.bytes[..len], &g);
        }
    }
}

#[test]
fn bit_flips_never_panic() {
    let mut decoded = 0;
    for g in goldens().iter().filter(|g| g.bytes.len() <= 4096) {
        for i in 0..g.bytes.len() {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut m = g.bytes.clone();
                m[i] ^= mask;
                decoded += exercise_as(&m, g);
            }
        }
    }
    assert!(
        decoded > 0,
        "some mutants still decode, so re-encoding is exercised too"
    );
}

#[test]
fn random_mutations_never_panic() {
    let gs: Vec<Golden> = goldens()
        .into_iter()
        .filter(|g| g.bytes.len() <= 4096)
        .collect();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..10_000 {
        let g = &gs[rng.below(gs.len())];
        let mut m = g.bytes.clone();
        for _ in 0..1 + rng.below(4) {
            match rng.below(5) {
                0 if !m.is_empty() => {
                    let i = rng.below(m.len());
                    m[i] = rng.next() as u8;
                }
                1 => {
                    let i = rng.below(m.len() + 1);
                    m.insert(i, rng.next() as u8);
                }
                2 if !m.is_empty() => {
                    let i = rng.below(m.len());
                    m.remove(i);
                }
                3 => {
                    // Splice a slice of another golden file in.
                    let other = &gs[rng.below(gs.len())].bytes;
                    let a = rng.below(other.len());
                    let b = a + rng.below(other.len() - a + 1);
                    let i = rng.below(m.len() + 1);
                    m.splice(i..i, other[a..b].iter().copied());
                }
                _ => {
                    // Interesting heads: indefinite markers, break, tags, huge lengths.
                    let heads = [
                        0x5f, 0x7f, 0x9f, 0xbf, 0xff, 0xc0, 0xd8, 0xf7, 0x1b, 0x5b, 0x9b,
                    ];
                    let i = rng.below(m.len() + 1);
                    m.insert(i, heads[rng.below(heads.len())]);
                }
            }
        }
        exercise_as(&m, g);
    }
}

#[test]
fn random_garbage_never_panics() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..20_000 {
        let len = rng.below(64);
        let mut m: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Bias towards maps so the typed layer is reached.
        if !m.is_empty() && rng.below(2) == 0 {
            m[0] = 0xa0 | (m[0] & 0x1f);
        }
        exercise(&m);
    }
}

#[test]
fn hostile_shapes_fail_cleanly() {
    // Deep nesting far past the limit, in definite and indefinite form.
    for head in [0x81u8, 0x9f, 0xa1] {
        let mut m = vec![0xa1, 0x61, b'z'];
        m.extend(std::iter::repeat_n(head, 100_000));
        assert!(decode_overview(ItemType::Login, &m).is_err());
    }
    // A declared count of 2^64-1 elements with nothing behind it.
    let m = [
        0xa1, 0x61, b'z', 0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(
        decode_overview(ItemType::Login, &m),
        Err(ModelError::Malformed)
    );
    // Over the details limit.
    let big = vec![0u8; MAX_DETAILS_PAYLOAD + 1];
    assert_eq!(
        decode_details(ItemType::Login, &big)
            .err()
            .map(|e| e.code()),
        Some("too_large")
    );
    // 100k-entry map of unknown keys: duplicate detection stays fast (sorted set, not quadratic).
    let n = 60_000u32;
    let mut m = vec![0xba];
    m.extend(n.to_be_bytes());
    for i in 0..n {
        m.push(0x66);
        m.extend(format!("k{i:05}").as_bytes());
        m.push(0x00);
    }
    assert!(decode_details(ItemType::Login, &m).is_err(), "no `v`");
}
