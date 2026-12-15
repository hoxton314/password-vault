//! `mp-strength.json`: the master-password rule of D33 as refined by D56 (crypto.md §2.5, §13: 6-word
//! diceware and common patterns refused, 7 words accepted; branch (b) for passwords without list
//! words).

mod common;

use common::VectorFile;
use pvault_core::secret::SecretString;
use pvault_core::strength::{check_master_password, estimate_master_password};

#[test]
fn mp_strength_vectors() {
    let file = VectorFile::load("mp-strength");
    file.check_header("mp-strength", "crypto.md §2.5");
    let (mut accepted, mut refused) = (0, 0);
    for v in &file.vectors {
        assert!(v.rng.is_empty(), "{}", v.name);
        let mp = SecretString::from_str_copy(v.input_str("mp"));
        let s = estimate_master_password(&mp, &[]);
        let gate = check_master_password(&mp, &[]);
        match v.error.as_deref() {
            None => {
                accepted += 1;
                assert!(s.is_accepted(), "{}: {s:?}", v.name);
                assert!(gate.is_ok(), "{}", v.name);
                assert!(s.bits >= 80.0, "{}", v.name);
                assert_eq!(
                    s.diceware_words as u64,
                    v.expected_u64("diceware_words"),
                    "{}",
                    v.name
                );
                assert_eq!(s.method.as_str(), v.expected_str("method"), "{}", v.name);
            }
            Some(code) => {
                refused += 1;
                assert_eq!(s.refused.map(|r| r.code()), Some(code), "{}: {s:?}", v.name);
                assert_eq!(gate.unwrap_err().code(), code, "{}", v.name);
            }
        }
    }
    assert!(accepted >= 10 && refused >= 20, "{accepted} / {refused}");
}
