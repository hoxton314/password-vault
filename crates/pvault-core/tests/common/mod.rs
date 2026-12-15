//! Test-vector harness (crypto.md §13). Each `tests/<module>_vectors.rs` does:
//!
//! ```ignore
//! mod common;
//! use common::VectorFile;
//!
//! #[test]
//! fn item_envelope_vectors() {
//!     let file = VectorFile::load("item-envelope");
//!     file.check_header("item-envelope", "crypto.md §4");
//!     for v in &file.vectors {
//!         let mut rng = v.strict_rng(); // or v.fixed_rng() for library-internal draws
//!         let result = my_construction(&v.input_hex("plaintext"), &mut rng);
//!         match v.error.as_deref() {
//!             None => { common::assert_hex_eq(&result.unwrap(), v.expected_str("blob"), &v.name);
//!                       assert!(rng.is_exhausted(), "{}: unused rng bytes", v.name); }
//!             Some(code) => assert_eq!(result.unwrap_err().code(), code, "{}", v.name),
//!         }
//!     }
//! }
//! ```
//!
//! File format (one file per construction, `tests/vectors/<construction>.json`):
//!
//! ```json
//! { "construction": "item-envelope", "spec": "crypto.md §4", "version": 1,
//!   "source": "optional: RFC / generator script under tests/vectors/gen/",
//!   "vectors": [ { "name": "...", "comment": "optional",
//!                  "inputs": { "key": "hex", ... }, "rng": ["hex", ...],
//!                  "expected": { "key": "hex", ... } | null, "error": null | "error_code" } ] }
//! ```
//!
//! Binary values are lowercase hex. A value that isn't bytes (a Unicode password, a count, a flag) may
//! be a JSON string, number or bool; read it with `input_str` / `input_u64` / `input_bool`. Exactly one
//! of `expected` and `error` is non-null. Unknown fields are rejected so typos fail loudly.
//! `expected` values must never come from the code under test (brief: no circular vectors).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use pvault_core::rng::FixedRng;
use serde::Deserialize;
use serde_json::Value;

/// One `tests/vectors/<name>.json` file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorFile {
    /// Construction name, same as the file stem.
    pub construction: String,
    /// The spec section, e.g. "crypto.md §4".
    pub spec: String,
    /// Format version of this file's vectors.
    pub version: u32,
    /// Where `expected` values come from (RFC, draft, generator script).
    #[serde(default)]
    pub source: Option<String>,
    /// The vectors.
    pub vectors: Vec<Vector>,
}

/// One vector.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vector {
    /// Unique within the file.
    pub name: String,
    /// Free text.
    #[serde(default)]
    pub comment: Option<String>,
    /// Inputs: lowercase hex for bytes; strings, numbers or bools otherwise.
    #[serde(default)]
    pub inputs: BTreeMap<String, Value>,
    /// Random draws, in order, lowercase hex.
    #[serde(default)]
    pub rng: Vec<String>,
    /// Expected outputs, or null for a negative case.
    pub expected: Option<BTreeMap<String, Value>>,
    /// Expected error code for a negative case, or null.
    pub error: Option<String>,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
}

impl VectorFile {
    /// Loads and validates `tests/vectors/<name>.json`. Panics with a clear message on any problem.
    pub fn load(name: &str) -> Self {
        let path = vectors_dir().join(format!("{name}.json"));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        Self::parse(&text, name)
    }

    /// Parses and validates a vector file from text (`origin` names it in panic messages).
    pub fn parse(text: &str, origin: &str) -> Self {
        let file: VectorFile =
            serde_json::from_str(text).unwrap_or_else(|e| panic!("parsing {origin}: {e}"));
        file.validate(origin);
        file
    }

    fn validate(&self, origin: &str) {
        assert!(!self.vectors.is_empty(), "{origin}: no vectors");
        let mut names = BTreeSet::new();
        for v in &self.vectors {
            assert!(
                names.insert(&v.name),
                "{origin}: duplicate vector name {:?}",
                v.name
            );
            match (&v.expected, &v.error) {
                (Some(_), None) | (None, Some(_)) => {}
                _ => panic!(
                    "{origin}/{}: exactly one of `expected` and `error` must be non-null",
                    v.name
                ),
            }
            for (i, r) in v.rng.iter().enumerate() {
                decode_hex(r, &format!("{origin}/{}/rng[{i}]", v.name));
            }
        }
    }

    /// Asserts the header names the expected construction and spec section.
    pub fn check_header(&self, construction: &str, spec: &str) {
        assert_eq!(self.construction, construction, "construction");
        assert_eq!(self.spec, spec, "spec");
    }

    /// The positive vectors.
    pub fn positive(&self) -> impl Iterator<Item = &Vector> {
        self.vectors.iter().filter(|v| v.error.is_none())
    }

    /// The negative vectors.
    pub fn negative(&self) -> impl Iterator<Item = &Vector> {
        self.vectors.iter().filter(|v| v.error.is_some())
    }
}

impl Vector {
    fn get<'a>(map: &'a BTreeMap<String, Value>, key: &str, ctx: &str) -> &'a Value {
        map.get(key)
            .unwrap_or_else(|| panic!("{ctx}: missing field {key:?}"))
    }

    fn input(&self, key: &str) -> &Value {
        Self::get(&self.inputs, key, &format!("{}/inputs", self.name))
    }

    fn expected_map(&self) -> &BTreeMap<String, Value> {
        self.expected
            .as_ref()
            .unwrap_or_else(|| panic!("{}: negative vector has no `expected`", self.name))
    }

    fn output(&self, key: &str) -> &Value {
        Self::get(self.expected_map(), key, &format!("{}/expected", self.name))
    }

    /// Whether an input is present.
    pub fn has_input(&self, key: &str) -> bool {
        self.inputs.contains_key(key)
    }

    /// An input as bytes (lowercase hex).
    pub fn input_hex(&self, key: &str) -> Vec<u8> {
        decode_hex(
            as_str(self.input(key), key),
            &format!("{}/inputs/{key}", self.name),
        )
    }

    /// An input as exactly `N` bytes.
    pub fn input_array<const N: usize>(&self, key: &str) -> [u8; N] {
        to_array(self.input_hex(key), &format!("{}/inputs/{key}", self.name))
    }

    /// An input as a JSON string (not hex-decoded).
    pub fn input_str(&self, key: &str) -> &str {
        as_str(self.input(key), key)
    }

    /// An input as an unsigned integer.
    pub fn input_u64(&self, key: &str) -> u64 {
        self.input(key)
            .as_u64()
            .unwrap_or_else(|| panic!("{}/inputs/{key}: not an unsigned integer", self.name))
    }

    /// An input as a bool.
    pub fn input_bool(&self, key: &str) -> bool {
        self.input(key)
            .as_bool()
            .unwrap_or_else(|| panic!("{}/inputs/{key}: not a bool", self.name))
    }

    /// The raw JSON of an input, for structured inputs.
    pub fn input_json(&self, key: &str) -> &Value {
        self.input(key)
    }

    /// Whether an expected output is present.
    pub fn has_expected(&self, key: &str) -> bool {
        self.expected.as_ref().is_some_and(|m| m.contains_key(key))
    }

    /// An expected output as bytes (lowercase hex).
    pub fn expected_hex(&self, key: &str) -> Vec<u8> {
        decode_hex(
            as_str(self.output(key), key),
            &format!("{}/expected/{key}", self.name),
        )
    }

    /// An expected output as exactly `N` bytes.
    pub fn expected_array<const N: usize>(&self, key: &str) -> [u8; N] {
        to_array(
            self.expected_hex(key),
            &format!("{}/expected/{key}", self.name),
        )
    }

    /// An expected output as a JSON string (not hex-decoded).
    pub fn expected_str(&self, key: &str) -> &str {
        as_str(self.output(key), key)
    }

    /// An expected output as an unsigned integer.
    pub fn expected_u64(&self, key: &str) -> u64 {
        self.output(key)
            .as_u64()
            .unwrap_or_else(|| panic!("{}/expected/{key}: not an unsigned integer", self.name))
    }

    /// An expected output as a bool.
    pub fn expected_bool(&self, key: &str) -> bool {
        self.output(key)
            .as_bool()
            .unwrap_or_else(|| panic!("{}/expected/{key}: not a bool", self.name))
    }

    /// The raw JSON of an expected output.
    pub fn expected_json(&self, key: &str) -> &Value {
        self.output(key)
    }

    /// The `rng` entries as bytes.
    pub fn rng_entries(&self) -> Vec<Vec<u8>> {
        self.rng
            .iter()
            .enumerate()
            .map(|(i, r)| decode_hex(r, &format!("{}/rng[{i}]", self.name)))
            .collect()
    }

    /// A stream-mode [`FixedRng`] over this vector's draws (library-internal draw sizes).
    pub fn fixed_rng(&self) -> FixedRng {
        FixedRng::new(self.rng_entries())
    }

    /// A strict-mode [`FixedRng`]: each draw must take exactly the next entry.
    pub fn strict_rng(&self) -> FixedRng {
        FixedRng::strict(self.rng_entries())
    }
}

fn as_str<'a>(v: &'a Value, key: &str) -> &'a str {
    v.as_str()
        .unwrap_or_else(|| panic!("field {key:?} is not a string: {v}"))
}

fn to_array<const N: usize>(v: Vec<u8>, ctx: &str) -> [u8; N] {
    let len = v.len();
    v.try_into()
        .unwrap_or_else(|_| panic!("{ctx}: expected {N} bytes, got {len}"))
}

/// Decodes lowercase hex; panics (naming `ctx`) on uppercase, odd length or a bad digit, so vector
/// files stay canonical.
pub fn decode_hex(s: &str, ctx: &str) -> Vec<u8> {
    assert!(
        !s.bytes().any(|b| b.is_ascii_uppercase()),
        "{ctx}: hex must be lowercase"
    );
    hex::decode(s).unwrap_or_else(|e| panic!("{ctx}: bad hex: {e}"))
}

/// Lowercase hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Asserts `actual` equals the hex string `expected`, printing both as hex on failure.
pub fn assert_hex_eq(actual: &[u8], expected_hex: &str, ctx: &str) {
    let expected = decode_hex(expected_hex, ctx);
    assert!(
        actual == expected.as_slice(),
        "{ctx}: mismatch\n  actual:   {}\n  expected: {}",
        to_hex(actual),
        expected_hex
    );
}
