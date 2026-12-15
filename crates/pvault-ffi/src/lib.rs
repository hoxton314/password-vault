//! UniFFI bindings over `pvault-core` for the iOS (Swift) and Android (Kotlin) apps (Phases 7–8).
//!
//! Everything with crypto, matching or vault logic stays in `pvault-core`; this crate is the glue the
//! apps see (`README.md` has the API overview and the rules for secrets):
//!
//! - [`Endpoint`]: the pinned HTTPS transport (TM-R34) or, with the `dev-server` feature, a local dev
//!   server's unix socket.
//! - [`DeviceKey`] (implemented by the app): the Secure Enclave / Android Keystore P-256
//!   `DeviceSignKP` (crypto §8.1). [`LocalKeyWrapper`]: the platform wrap of the quick-unlock
//!   `LocalWrapKey` (crypto §8.3).
//! - [`SetupSession`]: sign-up, enrolment and recovery; each ends in a [`VaultClient`].
//! - [`VaultClient`]: an enrolled device (unlock, sync, items, devices, keys, account operations).
//!   Secrets of a D24-sensitive item need a single-use re-auth proof first ([`SensitivePurpose`]).
//! - Passkeys ([`VaultClient::passkey_create`] or its prepare / commit pair,
//!   [`VaultClient::passkey_assert`], the identity lists): UV = 1 only with a consumed single-use
//!   [`SensitivePurpose::Passkey`] proof bound to the request ([`VaultClient::passkey_challenge`]);
//!   RP IDs and user text checked here ([`passkey_check_rp_id`], [`passkey_display_text`]).
//! - Pure functions: generator, master-password strength, TOTP, URL / app matching, local-unlock
//!   checks, boot ids.
//!
//! Every network call is an `async` export (Swift `async`, Kotlin `suspend`) that runs on this
//! crate's own tokio runtime (`runtime` module); a foreign cancellation does not stop a request already
//! sent, [`VaultClient::lock`] does.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

uniffi::setup_scaffolding!();

mod client;
mod client_account;
mod client_items;
mod error;
mod icon;
mod items;
mod keyless;
mod local_unlock;
mod passkeys;
mod quicktype;
mod runtime;
mod sensitive;
mod setup;
mod signer;
mod theme;
mod tools;
mod transport;
mod types;

pub use client::*;
pub use client_account::*;
pub use client_items::*;
pub use error::PvaultError;
pub use icon::{IconImage, icon_decode};
pub use local_unlock::{LocalUnlockCheck, android_boot_id, check_local_unlock, ios_boot_id};
pub use passkeys::*;
pub use quicktype::{QuickTypeIdentity, ios_quicktype_identities};
pub use sensitive::SensitivePurpose;
pub use setup::*;
pub use signer::{DeviceKey, KeyError, LocalKeyWrapper};
pub use theme::{ThemeId, theme_cache_value, theme_from_cache};
pub use tools::*;
pub use transport::{AppPlatform, ClientInfo, Endpoint, RouteCheck, TAILSCALE_NOT_CONNECTED};
pub use types::*;

/// This library's version (the workspace version) and the persisted `DeviceState` version it
/// reads and writes.
#[uniffi::export]
pub fn library_version() -> String {
    format!(
        "pvault-ffi {} (device state v{})",
        env!("CARGO_PKG_VERSION"),
        pvault_core::client::DEVICE_STATE_VERSION
    )
}
