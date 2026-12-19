//! `otpauth-migration://` protobuf vectors (crypto.md §27 (3), `tests/vectors/qr/migration.json`):
//! known decodings, `MD5`, unknown enum values, a truncated payload and an over-long varint.

use pvault_core::otp::OtpKind;
use pvault_core::otp::migration::{parse_migration_payload, parse_migration_uri};

#[test]
fn migration_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/qr/migration.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 11);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let bytes = hex::decode(c["payload_hex"].as_str().unwrap()).unwrap();
        let got = parse_migration_payload(&bytes);
        if let Some(code) = c["error"].as_str() {
            assert_eq!(got.unwrap_err().code(), code, "{name}");
            continue;
        }
        let p = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let batch = c["batch"].as_array().unwrap();
        assert_eq!(
            (
                i64::from(p.batch_size),
                i64::from(p.batch_index),
                i64::from(p.batch_id)
            ),
            (
                batch[0].as_i64().unwrap(),
                batch[1].as_i64().unwrap(),
                batch[2].as_i64().unwrap()
            ),
            "{name}"
        );
        let want = c["entries"].as_array().unwrap();
        assert_eq!(p.entries.len(), want.len(), "{name}");
        for (e, w) in p.entries.iter().zip(want) {
            if let Some(code) = w["refused"].as_str() {
                assert_eq!(e.otp.as_ref().unwrap_err().code(), code, "{name}");
                continue;
            }
            let o = e.otp.as_ref().unwrap();
            assert_eq!(e.issuer.as_deref(), w["issuer"].as_str(), "{name}");
            assert_eq!(e.account.as_deref(), w["account"].as_str(), "{name}");
            assert_eq!(o.algorithm.as_str(), w["alg"].as_str().unwrap(), "{name}");
            assert_eq!(
                u64::from(o.digits.get()),
                w["digits"].as_u64().unwrap(),
                "{name}"
            );
            match o.kind {
                OtpKind::Totp { period } => {
                    assert_eq!(w["kind"], "totp", "{name}");
                    assert_eq!(period.get(), 30, "{name}: period assumed 30 s");
                    assert_eq!(
                        o.code(59).expose_secret(),
                        w["code_t59"].as_str().unwrap(),
                        "{name}"
                    );
                }
                OtpKind::Hotp { counter } => {
                    assert_eq!(w["kind"], "hotp", "{name}");
                    assert_eq!(counter, w["counter"].as_u64().unwrap(), "{name}");
                }
            }
        }
        // The same payload as a URI.
        let uri = format!(
            "otpauth-migration://offline?data={}",
            data_encoding::BASE64
                .encode(&bytes)
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D")
        );
        assert_eq!(
            parse_migration_uri(&uri).unwrap().entries.len(),
            want.len(),
            "{name}"
        );
    }
}
