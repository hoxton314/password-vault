//! `pvault-admin`: the host-side helper of `deploy/` (D59: Rust, not Python, for anything beyond
//! shell orchestration). Every operation is a fixed, named subcommand; it never takes SQL or a query
//! from its arguments. Database work reuses the server's own code (`pvault_server::db`), so the
//! helper and the server agree on the schema by construction.
//!
//! - [`clients`]: `clients.conf` against the live netmap (`tailscale status --json` on stdin).
//! - [`db`]: the two read-only queries setup needs, the nightly backup copy and its recorded times,
//!   `integrity_check`.
//! - [`audit`]: the audit hash chain and its anchor outside the database (review finding 9).
//! - [`restore`]: `restore_pending` and the post-restore review list (review findings 2, 8); what a
//!   rollback of an upgrade would lose (D123).
//! - [`token`]: the one-time sign-up token and its hash (D41).
//! - [`mds`]: the FIDO metadata BLOB (fetch, import, status; api.md §20.2).
//! - [`policy`]: `policy.toml`, checked by the server's own parser (install-policy.md §8).
//!
//! Errors are plain strings for the operator; no secret ever reaches one.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod audit;
pub mod clients;
pub mod db;
pub mod mds;
pub mod policy;
pub mod restore;
pub mod token;

/// An error message for the operator (the binary prints it after `pvault-admin: `).
pub type AdminResult<T> = Result<T, String>;

/// `YYYY-MM-DD HH:MM UTC`, or `-` for none.
pub fn when(ms: Option<i64>) -> String {
    ms.map_or_else(
        || "-".to_owned(),
        pvault_server::routes::misc::push::format_utc,
    )
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// Parses 64 hex characters.
pub fn unhex32(s: &str) -> AdminResult<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return Err("expected 64 hex characters".into());
    }
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        let txt = std::str::from_utf8(pair).map_err(|_| "not hex")?;
        out[i] = u8::from_str_radix(txt, 16).map_err(|_| "not hex")?;
    }
    Ok(out)
}
