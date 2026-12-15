//! `totp.json`: HOTP (RFC 4226 Appendix D), TOTP (RFC 6238 Appendix B) and `otpauth://` parsing.

mod common;

use common::{VectorFile, assert_hex_eq};
use pvault_core::otp::{
    Digits, OtpAlgorithm, OtpKind, OtpSecret, Period, hotp, parse_otpauth_uri, totp,
};
use pvault_core::secret::SecretBytes;

fn alg(name: &str) -> OtpAlgorithm {
    OtpAlgorithm::from_name(name).unwrap_or_else(|| panic!("bad algorithm {name}"))
}

fn small(v: u64) -> u8 {
    u8::try_from(v).unwrap()
}

#[test]
fn totp_vectors() {
    let file = VectorFile::load("totp");
    file.check_header("totp", "data-model.md §2");
    let mut counts = [0usize; 3];
    for v in &file.vectors {
        assert!(v.rng.is_empty(), "{}: OTP draws no randomness", v.name);
        match v.input_str("op") {
            "hotp" | "totp" => {
                let secret =
                    OtpSecret::from_bytes(SecretBytes::from_slice(&v.input_hex("secret"))).unwrap();
                let a = alg(v.input_str("algorithm"));
                let d = Digits::new(small(v.input_u64("digits"))).unwrap();
                let code = if v.input_str("op") == "hotp" {
                    counts[0] += 1;
                    hotp(&secret, a, d, v.input_u64("counter"))
                } else {
                    counts[1] += 1;
                    let p = Period::new(u32::try_from(v.input_u64("period")).unwrap()).unwrap();
                    totp(&secret, a, d, p, v.input_u64("time"))
                };
                assert_eq!(code.expose_secret(), v.expected_str("code"), "{}", v.name);
            }
            "uri" => {
                counts[2] += 1;
                let res = parse_otpauth_uri(v.input_str("uri"));
                match v.error.as_deref() {
                    Some(code) => {
                        assert_eq!(res.unwrap_err().code(), code, "{}", v.name);
                    }
                    None => {
                        let c = res.unwrap_or_else(|e| panic!("{}: {e}", v.name));
                        assert_eq!(c.kind.as_str(), v.expected_str("kind"), "{}", v.name);
                        assert_hex_eq(c.secret.expose_secret(), v.expected_str("secret"), &v.name);
                        assert_eq!(
                            c.algorithm.as_str(),
                            v.expected_str("algorithm"),
                            "{}",
                            v.name
                        );
                        assert_eq!(
                            u64::from(c.digits.get()),
                            v.expected_u64("digits"),
                            "{}",
                            v.name
                        );
                        match c.kind {
                            OtpKind::Totp { period } => assert_eq!(
                                u64::from(period.get()),
                                v.expected_u64("period"),
                                "{}",
                                v.name
                            ),
                            OtpKind::Hotp { counter } => {
                                assert_eq!(counter, v.expected_u64("counter"), "{}", v.name)
                            }
                        }
                        assert_eq!(
                            c.issuer.as_deref(),
                            v.expected_json("issuer").as_str(),
                            "{}",
                            v.name
                        );
                        assert_eq!(
                            c.label.as_deref(),
                            v.expected_json("label").as_str(),
                            "{}",
                            v.name
                        );
                        assert_eq!(
                            c.code(v.input_u64("time")).expose_secret(),
                            v.expected_str("code"),
                            "{}",
                            v.name
                        );
                    }
                }
            }
            other => panic!("{}: unknown op {other}", v.name),
        }
    }
    assert_eq!(counts[0], 10, "all of RFC 4226 Appendix D");
    assert!(counts[1] >= 18, "all of RFC 6238 Appendix B");
    assert!(counts[2] > 0);
}
