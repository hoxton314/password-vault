//! Untrusted image bytes into the QR decoder (crypto.md §27): never panics, never over the limits.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = pvault_core::qr::decode_otp_qr(data);
});
