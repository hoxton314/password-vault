//! Pins the refusal codes of `totp_from_uri` that the iOS QR scanner relies on
//! (`apps/ios/PasswordVault/OtpScan.swift`, `CoreOtpUriChecker`): the scanner accepts exactly what
//! the editor's save accepts, and treats code `unsupported` as "a valid HOTP URI" because
//! `totp_from_uri` returns it only after a successful parse. A change here that breaks that
//! assumption must fail CI. Synthetic seed (RFC 6238).
//!
//! `cargo test -p pvault-ffi --test otp_scan_codes`

use pvault_ffi::{PvaultError, totp_from_uri};

const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn refusal(uri: &str) -> String {
    match totp_from_uri(uri.to_owned(), 59) {
        Ok(_) => panic!("accepted a URI the test expects refused"),
        Err(e @ PvaultError::InvalidInput { .. }) => e.code().to_owned(),
        Err(e) => panic!("not an InvalidInput refusal: {}", e.code()),
    }
}

#[test]
fn valid_totp_is_accepted() {
    let uri = format!("otpauth://totp/Example:alice?secret={SEED}&issuer=Example");
    assert!(totp_from_uri(uri, 59).is_ok());
}

#[test]
fn valid_hotp_is_refused_with_unsupported_only() {
    let uri = format!("otpauth://hotp/Example:alice?secret={SEED}&counter=3");
    assert_eq!(refusal(&uri), "unsupported");
}

#[test]
fn everything_else_is_refused_with_another_code() {
    let cases = [
        "otpauth://totp/x?issuer=Example".to_owned(),
        "otpauth://totp/x?secret=not*base32".to_owned(),
        format!("otpauth://yotp/x?secret={SEED}"),
        format!("otpauth://hotp/Example:alice?secret={SEED}"),
        "otpauth-migration://offline?data=CjEKCkhlbGxvIQ%3D%3D".to_owned(),
        format!("otpauth://totp/Steam:alice?secret={SEED}&encoder=steam"),
        format!("https://example.com/2fa?secret={SEED}"),
        String::new(),
    ];
    for (i, uri) in cases.iter().enumerate() {
        assert_ne!(refusal(uri), "unsupported", "case {i}");
    }
    assert_eq!(refusal(&cases[5]), "unsupported_encoder");
}
