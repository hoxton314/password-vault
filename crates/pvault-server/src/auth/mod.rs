//! Shared authentication helpers every feature uses (api.md §1.5, §4.2, §4.7–§4.9):
//!
//! - [`challenge`]: issue / consume `DeviceSignKP` challenges (single use, TTL per purpose).
//! - [`session`]: tokens, the [`Authed`](session::Authed) / [`RefreshableSession`](session::RefreshableSession)
//!   extractors, session creation, refresh, end.
//! - [`device_sig`]: device-login verification and the [`DeviceOp`](device_sig::DeviceOp) extractor.
//! - [`authkey`]: `AuthKey` / `RecoveryAuthKey` against their hashes, with rate limits and the
//!   unknown-account timing equaliser.
//! - [`stepup`]: step-up record, check and consume.
//!
//! The WebAuthn ceremony itself belongs to the sign-up/WebAuthn feature; the `ceremonies` table is in
//! [`crate::db::ceremonies`].

pub mod authkey;
pub mod challenge;
pub mod device_sig;
pub mod session;
pub mod stepup;
