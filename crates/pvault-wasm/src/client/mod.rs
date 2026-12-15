//! The extension's client (Phase 4, PLAN §4 "Edge extension"): enrolment as an `extension` device
//! (api.md §4.4), `MP` unlock (§4.3), sync and verification (§5.2), URL matching over the decrypted
//! vault (url-matching.md §7.1, §8), fill values, TOTP, saving and updating logins, the D49 frame
//! allowance, lock and sign-out (§4.10). JS names: `Enrolment`, `VaultSession` (see [`js`]).
//!
//! - **Transport:** a JS function `send(req) => Promise<res>` (the extension's `fetch` wrapper), so the
//!   server-identity check (api.md §2) stays in the extension, next to `webRequest`.
//! - **Keys stay in WASM.** JS gets JSON views without secrets, and a secret only from `fillValues`,
//!   `manualFillValues`, `copyValue` and `totp`, on demand. Secrets handed in (`MP`, passwords) come
//!   as `Uint8Array` and are zeroed before the call returns.
//! - **Matching runs here**, over the overviews in RAM; JS passes only the page URL and the top URL.
//!   `fillValues` runs the matcher again for the one item and refuses anything that isn't a match it
//!   may fill (D39, D49, TM-R25).
//! - **Device key** (crypto §8.1): a non-extractable WebCrypto key in the extension's IndexedDB
//!   (Ed25519, else P-256), signing through a JS callback ([`signer`]); the stored device state holds
//!   no key material, so nothing in the browser can check an `MP` offline (threat-model OPEN-11).

// `pub(crate)`: the web viewer's client (`crate::web`, Phase 5) reuses the transport, the promise
// glue, the WebCrypto signer and a few session helpers, unchanged.
#[cfg(target_arch = "wasm32")]
pub(crate) mod js;
// Natively only the tests use these (the classes that call them are wasm32-only); a web-only build
// uses a few session helpers and none of the extension's flows.
#[cfg_attr(
    not(all(target_arch = "wasm32", feature = "extension")),
    allow(dead_code)
)]
pub(crate) mod session;
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod signer;
// Pastes (D72, paste.md §8.6, §8.7) for both classes, `VaultSession` and `WebSession`.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod pastes;
// The view glue (match/search JSON) is the core's, shared with the Linux daemon (D65).
use pvault_core::matcher::view;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod e2e;

#[cfg(all(feature = "extension", target_arch = "wasm32"))]
pub use js::{Enrolment, VaultSession};
