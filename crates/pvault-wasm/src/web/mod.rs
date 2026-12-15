//! The web viewer's client (Phase 5, D38: quick lookup, read and copy; D43: `MP` + YubiKey at every
//! sign-in). JS names: `WebEnrolment`, `WebLogin`, `WebSession` (see [`js`]).
//!
//! - **First sign-in on a browser profile = enrolment** as platform `web` (api.md §4.4): pre-login,
//!   Argon2id, `enrol/begin` with a fresh non-extractable WebCrypto key, the YubiKey assertion on the
//!   same page, `enrol/finish`, first sync. **Later sign-ins** (§4.3): pre-login, Argon2id,
//!   `auth/challenge {purpose: login}`, whose answer carries the `login` ceremony for a `web` device;
//!   the page runs it, then the credential goes to `/v1/ceremonies/{id}` and `auth/login` names the
//!   ceremony. Both are two calls (`begin` → ceremony JSON for `navigator.credentials.get`, `finish`).
//!   When the device is unknown or revoked, or the key in IndexedDB isn't the registered one, the
//!   answer is `reenrol_required` and the page enrols again (§4.3: same `MP` + one touch).
//! - **Session = the `__Host-pvault` cookie** (api.md §1.5, §4.16): no token in WASM or JS, no
//!   `Authorization` header (the core sends none for a `web` session). The page's `send` uses
//!   `credentials: "same-origin"`. Refresh (§4.8) with the cookie before the 5-minute expiry.
//! - **Read only** (D38, §4.16): no method here writes to the vault or the account. The only server
//!   calls are pre-login, enrolment of itself, challenge, ceremony answer, login, sync and the vault
//!   reads, session refresh and `session/end`. A vault that would need a manual re-anchor fails closed
//!   (`native_reanchor_required`: "Open Password Vault on your computer", §4.16, crypto §5.6).
//! - **Keys stay in WASM** (crypto §11). JS gets JSON views without `details` values, and a value only
//!   from `copyValue` / `totp`, on demand. A sensitive item's values need `reauthenticate` first (D24,
//!   as in the extension). The `MP` comes in as a `Uint8Array` and is zeroed before the call returns.
//! - **Device state** (data-model §7, web viewer row): account record + verifier state, as bytes the
//!   page keeps in IndexedDB next to the `CryptoKey`. No key material, no token.

#[cfg(target_arch = "wasm32")]
mod js;
// Natively only the tests use these (the classes that call them are wasm32-only).
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod session;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod views;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod e2e;

#[cfg(target_arch = "wasm32")]
pub use js::{WebEnrolment, WebLogin, WebSession};

use pvault_core::matcher::view::to_json;
