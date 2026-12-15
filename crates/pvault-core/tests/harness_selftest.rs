//! Self-test of the vector harness in `tests/common`.

mod common;

use common::VectorFile;
use pvault_core::rng::SecureRng;

#[test]
fn loads_the_dummy_file() {
    let file = VectorFile::load("_harness");
    file.check_header("_harness", "crypto.md §13");
    assert_eq!(file.version, 1);
    assert_eq!(file.positive().count(), 1);
    assert_eq!(file.negative().count(), 1);

    let v = &file.vectors[0];
    assert_eq!(v.input_hex("bytes"), [0x00, 0xff, 0x10]);
    assert_eq!(v.input_array::<3>("bytes"), [0x00, 0xff, 0x10]);
    assert_eq!(v.input_str("text"), "zażółć");
    assert_eq!(v.input_u64("count"), 3);
    assert!(v.input_bool("flag"));
    assert!(!v.has_input("missing"));

    // Stream mode crosses entry boundaries; strict mode needs one draw per entry.
    let mut rng = v.fixed_rng();
    assert_eq!(rng.array::<5>().unwrap(), [1, 2, 3, 4, 5]);
    assert!(rng.is_exhausted());
    let mut rng = v.strict_rng();
    assert!(rng.array::<5>().is_err());
    assert_eq!(rng.array::<2>().unwrap(), [1, 2]);

    // The expected digest is FIPS 180-2 SHA-256("abc"), checked here through the core's encoder.
    let mut e = pvault_core::encoding::Encoder::sha256();
    e.fixed(b"abc");
    common::assert_hex_eq(&e.finish().unwrap(), v.expected_str("digest"), &v.name);
    assert_eq!(v.expected_array::<32>("digest")[0], 0xba);

    let n = &file.vectors[1];
    assert_eq!(n.error.as_deref(), Some("some_error_code"));
    assert!(n.input_hex("bytes").is_empty());
}

#[test]
#[should_panic(expected = "exactly one of `expected` and `error`")]
fn rejects_both_expected_and_error() {
    VectorFile::parse(
        r#"{"construction":"x","spec":"s","version":1,
            "vectors":[{"name":"a","expected":{},"error":"e"}]}"#,
        "inline",
    );
}

#[test]
#[should_panic(expected = "duplicate vector name")]
fn rejects_duplicate_names() {
    VectorFile::parse(
        r#"{"construction":"x","spec":"s","version":1,
            "vectors":[{"name":"a","expected":{},"error":null},
                       {"name":"a","expected":{},"error":null}]}"#,
        "inline",
    );
}

#[test]
#[should_panic(expected = "unknown field")]
fn rejects_unknown_fields() {
    VectorFile::parse(
        r#"{"construction":"x","spec":"s","version":1,
            "vectors":[{"name":"a","expectd":{},"error":null}]}"#,
        "inline",
    );
}

#[test]
#[should_panic(expected = "hex must be lowercase")]
fn rejects_uppercase_hex() {
    VectorFile::parse(
        r#"{"construction":"x","spec":"s","version":1,
            "vectors":[{"name":"a","rng":["AB"],"expected":{},"error":null}]}"#,
        "inline",
    );
}
