//! WebAssembly bindings of `pvault-core` for the extension and the web viewer (D38, PLAN §2).
//!
//! A thin `wasm-bindgen` layer: every function here converts JS values, calls the core and converts
//! back. No crypto, matching or vault logic lives in this crate.
//!
//! **Phase 1 surface.** Only what the `/bench` page and the tests need, plus a sketch of the calls the
//! extension and the viewer will make: [`unlock`] (MP → keys), [`UrlMatcher`], [`otp_code`],
//! [`generate_password`] / [`generate_passphrase`], [`mp_strength`].
//!
//! **F1** adds `classify_form`, the form-field classifier (docs/spec/form-fill.md), with feature
//! `extension` (the viewer's build has no use for it).
//!
//! **Phase 4** adds the extension's client (`client` module; classes behind feature `extension`, in
//! the defaults): `Enrolment` and `VaultSession` (wasm32 only), which wrap `pvault_core::client` with
//! a JS transport function.
//!
//! **Phase 5** adds the web viewer's client (`web` module, feature `web`, not in the defaults):
//! `WebEnrolment`, `WebLogin` and `WebSession` (wasm32 only), read-only, with the session in the
//! `__Host-pvault` cookie. The viewer builds `--no-default-features --features web`, so its WASM has
//! no `Enrolment` / `VaultSession`, and the extension's (the defaults) has no web class (D38).
//!
//! **Secrets and the JS boundary** (crypto.md §11):
//!
//! - The master password comes in as a `Uint8Array` (from `TextEncoder`), never as a JS string. The
//!   binding copies it into a zeroizing buffer and **wipes the caller's array** before returning (the
//!   parameter is `&mut [u8]`, which `wasm-bindgen` copies back to JS after the call).
//! - Keys stay inside WASM: [`UnlockedKeys`] is an opaque handle with no getter for key bytes. Call
//!   `free()` (or [`UnlockedKeys::lock`]) to wipe them; lock in a browser still means discarding the
//!   realm (§11).
//! - A value JS needs to show or copy (an OTP code, a generated password) is returned as a string, on
//!   demand, and documented as such on each function.
//! - Errors are `Error` objects whose `message` is a stable code (`kdf_below_floor`, `otp_bad_uri`, …),
//!   never a secret.
//!
//! Randomness comes from `crypto.getRandomValues` through getrandom's `wasm_js` feature, which only
//! this crate enables (crypto.md §12).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use pvault_core::secret::SecretString;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

#[cfg(feature = "client")]
mod client;
// The server's own test harness, for the client's end-to-end test (src/client/e2e.rs). Its
// `signup_webauthn_support` refers to `crate::common`, so both sit at the crate root.
#[cfg(all(test, feature = "client", not(target_arch = "wasm32")))]
#[path = "../../pvault-server/tests/common/mod.rs"]
mod common;
#[cfg(feature = "extension")]
mod formfill;
mod generate;
#[cfg(feature = "matcher")]
mod matching;
mod otp;
mod policy;
#[cfg(all(test, feature = "client", not(target_arch = "wasm32")))]
#[path = "../../pvault-server/tests/signup_webauthn_support/mod.rs"]
mod signup_webauthn_support;
#[cfg(feature = "strength")]
mod strength;
mod unlock;
// The web client's logic also compiles in every native test build with the client, so its e2e
// tests run with the defaults (`cargo test -p pvault-wasm`); its classes are wasm32 + `web` only.
#[cfg(any(
    feature = "web",
    all(test, feature = "client", not(target_arch = "wasm32"))
))]
mod web;

#[cfg(all(feature = "extension", target_arch = "wasm32"))]
pub use client::{Enrolment, VaultSession};
#[cfg(feature = "extension")]
pub use formfill::{classify_form, field_anchor};
pub use generate::{GeneratedSecret, generate_passphrase, generate_password};
#[cfg(feature = "matcher")]
pub use matching::UrlMatcher;
pub use otp::{OtpCode, otp_code};
pub use policy::{
    approval_code_normalise, compiled_policy_json, route_check, server_addresses, server_pinned,
};
#[cfg(feature = "strength")]
pub use strength::{MpStrengthReport, mp_strength};
pub use unlock::{UnlockedKeys, unlock};
#[cfg(all(feature = "web", target_arch = "wasm32"))]
pub use web::{WebEnrolment, WebLogin, WebSession};

/// Paste socket helper (api.md §18.5, D72): one server text frame of `/v1/ws` as JSON
/// `{"t":"ready","seq","token_expires_at"}`, `{"t":"paste","seq"}`, `{"t":"vault"}`, or
/// `{"t":"ignored"}` for anything this version doesn't know (never throws).
#[cfg(feature = "client")]
#[wasm_bindgen(js_name = parseWsMessage)]
pub fn parse_ws_message(frame: &str) -> String {
    client::pastes::ws_event_json(frame)
}

/// Paste liveness (paste.md §5.3, crypto §23.5 check 4, TM-R55; D105 (b)): whether a paste may be
/// **notified or auto-copied**; otherwise it is listed only. `viaNudge`: the list that showed it
/// was started for a server `paste` nudge; `seenBefore`: it was in an earlier list of this unlock;
/// `clientCreatedAt`: the summary's `client_created_at` (the sender's clock, bound in the record);
/// `unlockStartedAt`, `now`: this device's clock, Unix ms. The same rule as the Linux daemon's
/// (30 s tolerance around the unlock start, 120 s window). Never throws; values that aren't times
/// give `false`.
#[cfg(feature = "client")]
#[wasm_bindgen(js_name = pasteIsLive)]
pub fn paste_is_live(
    #[wasm_bindgen(js_name = viaNudge)] via_nudge: bool,
    #[wasm_bindgen(js_name = seenBefore)] seen_before: bool,
    #[wasm_bindgen(js_name = clientCreatedAt)] client_created_at: f64,
    #[wasm_bindgen(js_name = unlockStartedAt)] unlock_started_at: f64,
    now: f64,
) -> bool {
    client::pastes::is_live(
        via_nudge,
        seen_before,
        client_created_at,
        unlock_started_at,
        now,
    )
}

/// A server-supplied string cleaned for display (client review L6, IP-9): C0/C1 controls, bidi
/// controls (U+061C, U+200E/F, U+202A–E, U+2066–9) and zero-width characters (U+200B–D, U+2060,
/// U+FEFF) removed; a tab or line break becomes a space. Use it on every device name, platform,
/// nickname, key model or notice the server sends before it reaches the page.
#[wasm_bindgen(js_name = cleanDisplayText)]
pub fn clean_display_text(text: &str) -> String {
    pvault_core::text::clean_display_text(text)
}

/// The version of this binding, for the client's about page and bug reports.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Parses a cached or stored theme value (data-model §2.9 `vault_settings.theme`): `"graphite"`,
/// `"signal"` or `"kreatura"`; anything else, including `undefined`, is the default `"graphite"`. Use it on every value
/// read from local storage: a cached theme is untrusted input.
#[wasm_bindgen(js_name = themeFromCache)]
pub fn theme_from_cache(value: Option<String>) -> String {
    pvault_core::theme::Theme::parse(value.as_deref())
        .as_str()
        .to_owned()
}

/// Decodes stored icon bytes (data-model §17) for `ImageData`: square 8-bit RGBA at the stored size,
/// straight alpha, 64×64 (16384 bytes) or 32×32 (4096 bytes) for a legacy icon written before
/// 2026-11-19; the side is `sqrt(length / 4)`. The strict stored-format check runs first: anything
/// but a ≤ 12 KiB 64×64 (or legacy ≤ 4 KiB 32×32) RGBA PNG throws `icon_bad_stored` (show the
/// letter tile). JS never
/// parses PNG itself.
#[wasm_bindgen(js_name = iconDecode)]
pub fn icon_decode(png: &[u8]) -> Result<Vec<u8>, JsError> {
    icon_decode_native(png).map_err(js_err)
}

/// [`icon_decode`] with a plain code (native tests can't build a `JsError`).
pub(crate) fn icon_decode_native(png: &[u8]) -> Result<Vec<u8>, Code> {
    pvault_core::icon::decode_stored(png)
        .map(pvault_core::icon::IconPixels::into_rgba)
        .map_err(|e| e.code())
}

/// A stable error code, turned into a JS `Error` at the boundary. The inner functions return this so
/// they also run (and are tested) on native targets, where `JsError` can't be built.
pub(crate) type Code = &'static str;

pub(crate) fn js_err(code: Code) -> JsError {
    JsError::new(code)
}

/// Copies UTF-8 secret bytes handed over by JS into a [`SecretString`] and zeroizes `buf`, on success
/// and on error alike.
pub(crate) fn take_secret_utf8(buf: &mut [u8]) -> Result<SecretString, Code> {
    let out = core::str::from_utf8(buf)
        .map(SecretString::from_str_copy)
        .map_err(|_| "not_utf8");
    buf.zeroize();
    out
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn version_is_the_crate_version() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn secret_input_is_wiped_on_success_and_on_error() {
        let mut ok = *b"correct horse";
        assert_eq!(
            super::take_secret_utf8(&mut ok).unwrap().expose_secret(),
            "correct horse"
        );
        assert_eq!(ok, [0; 13]);
        let mut bad = [b'a', 0xff, b'b'];
        assert_eq!(super::take_secret_utf8(&mut bad).unwrap_err(), "not_utf8");
        assert_eq!(bad, [0; 3]);
    }
}
