//! The rescue reader (D119): shows an account from a copy while the server is away.
//!
//! - [`Backup`] reads the copy: the encrypted archive `pvault-<stamp>.tar.zst.age` that
//!   `deploy/backup.sh` writes, the same archive already decrypted, a snapshot directory, or the bare
//!   `pvault.db`; or the encrypted copy that a PC keeps by itself (`rescue-copy.age`).
//! - [`RescueSnapshot`](pvault_core::client::RescueSnapshot) (core) opens and verifies it with the
//!   master password or the recovery kit.
//! - [`Rescue`] is the read-only view the clients show: the same summaries, fields, reveals and
//!   refusals as the daemon's ([`pvault_native::ipc::item_view`]).
//!
//! **Nothing is written to disk** (D3): the archive is decrypted into memory and the database is opened
//! from there. **Nothing in a copy is trusted:** age says only that somebody knew the public recipient,
//! so sizes are capped, SQLite runs without a trusted schema, and the core verifies every signature and
//! record before anything is shown. What can't be verified is whether a newer copy exists.

#![forbid(unsafe_code)]

mod archive;
mod database;
mod view;

use pvault_native::ipc::text::clean;

pub use archive::{Backup, MAX_DB_BYTES};
pub use view::Rescue;

/// Why a copy can't be read. Messages never hold a secret.
#[derive(Debug, thiserror::Error)]
pub enum RescueError {
    /// Reading a file or a pipe.
    #[error("{0}")]
    Io(String),
    /// The archive is encrypted and no identity was given.
    #[error(
        "the copy is encrypted: pass --identity with the age identity file (the offline key, or a \
         YubiKey's identity file)"
    )]
    IdentityNeeded,
    /// The `age` program isn't installed.
    #[error("the age program is needed to decrypt the copy and wasn't found (install `age`)")]
    AgeMissing,
    /// `age` refused; its own message went to the terminal.
    #[error("age could not decrypt the copy: another key, or a damaged file")]
    AgeFailed,
    /// A device's copy in a later format.
    #[error("the copy was written by a newer version of the app; update this one to read it")]
    NewerVersion,
    /// Not a backup.
    #[error("not a copy of the vault: {0}")]
    NotABackup(&'static str),
    /// The database is larger than [`MAX_DB_BYTES`].
    #[error("the database in the copy is too large")]
    TooLarge,
    /// SQLite refused the database.
    #[error("the database in the copy can't be read: {0}")]
    Database(String),
    /// No such account.
    #[error("the copy has no account named {0:?}")]
    NoAccount(String),
}

/// A result with a [`RescueError`].
pub type Result<T> = std::result::Result<T, RescueError>;

// The messages of `tar` and SQLite can quote names from the copy, which may hold escape sequences: they
// are cleaned here, before anything can print them.
impl From<std::io::Error> for RescueError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(clean(&e.to_string()))
    }
}

impl From<rusqlite::Error> for RescueError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(clean(&e.to_string()))
    }
}
