//! UniFFI's bindings generator, pinned to this crate's UniFFI version (feature `bindgen`). Library
//! mode: `cargo run -p pvault-ffi --features bindgen --bin uniffi-bindgen -- generate --library
//! <libpvault_ffi.so|.dylib> --language kotlin|swift --out-dir <dir>`; see `scripts/gen-*.sh`.

fn main() {
    uniffi::uniffi_bindgen_main();
}
