//! Untrusted `otpauth-migration://` data (crypto.md §27): the protobuf payload directly, and the same
//! bytes as URI text.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pvault_core::otp::migration::{parse_migration_payload, parse_migration_uri};

fuzz_target!(|data: &[u8]| {
    let _ = parse_migration_payload(data);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = parse_migration_uri(s);
    }
});
