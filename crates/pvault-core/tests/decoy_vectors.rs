//! Vectors for the pre-login decoy (crypto.md §2.4, TM-R1): `prelogin-decoy.json`. Expected values come
//! from `vectors/gen/prelogin_decoy.py` (Python `hmac`, `hashlib`, `unicodedata`), never from this
//! crate.

mod common;

use common::{VectorFile, assert_hex_eq};
use pvault_core::kdf::{normalize_username, prelogin_decoy};
use pvault_core::secret::SecretArray;

#[test]
fn prelogin_decoy_vectors() {
    let file = VectorFile::load("prelogin-decoy");
    file.check_header("prelogin-decoy", "crypto.md §2.4");
    let mut ran = 0;
    for v in file.positive() {
        let secret = SecretArray::from_array(v.input_array::<32>("decoy_secret"));
        let username = v.input_str("username");
        assert_hex_eq(
            normalize_username(username).as_bytes(),
            v.expected_str("normalized"),
            &v.name,
        );
        let d = prelogin_decoy(&secret, username);
        assert_hex_eq(
            d.account_id.as_bytes(),
            v.expected_str("account_id"),
            &v.name,
        );
        assert_hex_eq(d.kdf_params.salt(), v.expected_str("salt"), &v.name);
        assert_hex_eq(
            &d.kdf_params.to_bytes(),
            v.expected_str("kdf_params"),
            &v.name,
        );
        // h = account_id ‖ salt
        let mut h = d.account_id.as_bytes().to_vec();
        h.extend_from_slice(d.kdf_params.salt());
        assert_hex_eq(&h, v.expected_str("hmac"), &v.name);
        ran += 1;
    }
    assert_eq!(ran, 8);
    assert_eq!(file.negative().count(), 0);
}
