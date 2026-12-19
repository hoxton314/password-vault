//! Shared core of password-vault: crypto, vault model, URL matching, TOTP, generator, MP strength and
//! importers. Every client calls this crate; none reimplements it (docs/PLAN.md, docs/spec/).
//!
//! Each module lives in its own directory and implements the spec sections named in its `mod.rs`.
//! `encoding`, `secret`, `rng`, `sig` (the one strict Ed25519 verifier) and `persist` (the version
//! policy of persisted device state) are the shared foundation the others build on. Every module has
//! its own error enum with a stable `code()`; [`Error`] wraps them all for the bindings.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod error;

pub mod encoding;
pub mod rng;
pub mod secret;
pub mod sig;

pub mod attachment;
pub mod client;
pub mod deployment;
pub mod device;
pub mod envelope;
pub mod formfill;
pub mod generator;
pub mod health;
pub mod icon;
pub mod import;
pub mod kdf;
pub mod keys;
pub mod manifest;
pub mod matcher;
pub mod model;
pub mod otp;
pub mod passkey;
pub mod paste;
pub mod persist;
pub mod policy;
#[cfg(feature = "qr")]
pub mod qr;
pub mod rotation;
pub mod strength;
pub mod text;
pub mod theme;

pub use error::{Error, Result};
