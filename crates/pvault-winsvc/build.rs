//! Windows exe metadata (manifest + version resource); a no-op for other targets.

include!("../pvault-win/build-support/winres.rs");

fn main() {
    println!("cargo:rerun-if-changed=../pvault-win/build-support/winres.rs");
    embed_windows_resources("pvault-winsvc", "Password Vault background process");
}
