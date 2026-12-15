//! SQLite storage (data-model.md §5).
//!
//! **Crate choice:** `rusqlite` with the `bundled` feature. Synchronous, mature, maintained, exposes
//! every SQLite feature the spec relies on (STRICT tables, `secure_delete`, partial indexes,
//! `BEGIN IMMEDIATE`), and bundling pins one SQLite version whatever the container image ships. The
//! async wrappers (`sqlx`, `tokio-rusqlite`) add a macro/runtime layer without adding anything a
//! single-user vault needs.
//!
//! **Concurrency:** one connection behind a mutex, used from `spawn_blocking` ([`Db::read`],
//! [`Db::write`]). WAL mode; every write is one `BEGIN IMMEDIATE` transaction, so a commit's checks
//! and writes are atomic (api.md §5.3). The vault has one user and a handful of devices; one
//! connection is plenty, and it makes every transaction serialisable for free. Never run Argon2 or
//! network calls inside a closure: they would hold the lock.
//!
//! **Feature modules** add their own queries (plain functions over `&Connection`) in their own route
//! module; the typed access here covers the shared tables.

pub mod accounts;
pub mod actions;
pub mod approvals;
pub mod audit;
pub mod ceremonies;
pub mod challenges;
pub mod devices;
pub mod events;
pub mod evidence;
pub mod idempotency;
pub mod manifests;
pub mod mds;
pub mod meta;
mod migrations;
pub mod push;
pub mod rate_limits;
pub mod sessions;

use std::path::Path;
use std::sync::{Arc, Mutex};

pub use migrations::LATEST_SCHEMA_VERSION;
pub use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::error::{ApiError, ApiResult};

/// The database handle. Cheap to clone.
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

/// Opening the database failed (start-up only).
#[derive(Debug, thiserror::Error)]
pub enum DbOpenError {
    /// SQLite error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The file has a schema newer than this binary (migrations are one-way).
    #[error("database schema version {found} is newer than this server ({supported})")]
    TooNew {
        /// In the file.
        found: u32,
        /// Known here.
        supported: u32,
    },
    /// A pragma didn't take effect.
    #[error("pragma {0} not applied")]
    Pragma(&'static str),
}

impl Db {
    /// Opens (creating if needed) the database at `path`, applies the pragmas of data-model §5.1 and
    /// runs pending migrations.
    pub fn open(path: &Path) -> Result<Self, DbOpenError> {
        let mut conn = Connection::open(path)?;
        apply_pragmas(&conn)?;
        migrations::migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs `f` with the connection, outside any explicit transaction (each statement autocommits).
    /// For reads.
    pub async fn read<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&Connection) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            f(&guard)
        })
        .await
        .map_err(join_error)?
    }

    /// Runs `f` in one `BEGIN IMMEDIATE` transaction: commit if it returns `Ok`, roll back on `Err`.
    pub async fn write<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&Connection) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.tx(f, false).await
    }

    /// As [`write`](Self::write), but commits even when `f` returns `Err` (the error is still
    /// returned). For failures that must leave a trace: a burnt challenge, a counted rate-limit failure,
    /// an audit row.
    pub async fn write_always<T, F>(&self, f: F) -> ApiResult<T>
    where
        F: FnOnce(&Connection) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        self.tx(f, true).await
    }

    async fn tx<T, F>(&self, f: F, commit_on_err: bool) -> ApiResult<T>
    where
        F: FnOnce(&Connection) -> ApiResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            run_tx(&mut guard, f, commit_on_err)
        })
        .await
        .map_err(join_error)?
    }

    /// Synchronous access for start-up code and tests (never from an async handler).
    pub fn blocking<T>(&self, f: impl FnOnce(&mut Connection) -> T) -> T {
        let mut guard = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

/// Runs `f` in a `BEGIN IMMEDIATE` transaction on `conn` (synchronous form of [`Db::write`]).
pub fn run_tx<T>(
    conn: &mut Connection,
    f: impl FnOnce(&Connection) -> ApiResult<T>,
    commit_on_err: bool,
) -> ApiResult<T> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let out = f(&tx);
    if out.is_ok() || commit_on_err {
        tx.commit()?;
    } else {
        tx.rollback()?;
    }
    out
}

fn join_error(e: tokio::task::JoinError) -> ApiError {
    if e.is_panic() {
        tracing::error!("database task panicked");
    }
    ApiError::internal()
}

fn apply_pragmas(conn: &Connection) -> Result<(), DbOpenError> {
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(DbOpenError::Pragma("journal_mode"));
    }
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA secure_delete = ON;
         PRAGMA synchronous = FULL;
         PRAGMA trusted_schema = OFF;
         PRAGMA busy_timeout = 5000;",
    )?;
    let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
    if fk != 1 {
        return Err(DbOpenError::Pragma("foreign_keys"));
    }
    let sd: i64 = conn.query_row("PRAGMA secure_delete", [], |r| r.get(0))?;
    if sd != 1 {
        return Err(DbOpenError::Pragma("secure_delete"));
    }
    Ok(())
}

/// Maps a SQLite error to the API: busy/locked/read-only/I/O/full → 503 `unavailable`, anything else
/// → 500 `internal`. Logs the SQLite error (statement text and constraint names, never bound values).
pub fn map_sqlite_error(e: &rusqlite::Error) -> ApiError {
    use rusqlite::ErrorCode as C;
    if let rusqlite::Error::SqliteFailure(f, _) = e
        && matches!(
            f.code,
            C::DatabaseBusy
                | C::DatabaseLocked
                | C::ReadOnly
                | C::SystemIoFailure
                | C::DiskFull
                | C::CannotOpen
                | C::OutOfMemory
        )
    {
        tracing::error!(code = ?f.code, "database unavailable");
        return ApiError::unavailable();
    }
    tracing::error!(error = %e, "database error");
    ApiError::internal()
}

// --- column helpers ----------------------------------------------------------------------------------

/// Reads a 16-byte id column into any core id type (`AccountId`, `DeviceId`, `SessionId`, …).
pub fn get_id<T: From<[u8; 16]>>(row: &Row<'_>, col: &str) -> rusqlite::Result<T> {
    get_array::<16>(row, col).map(T::from)
}

/// Reads a nullable 16-byte id column.
pub fn get_opt_id<T: From<[u8; 16]>>(row: &Row<'_>, col: &str) -> rusqlite::Result<Option<T>> {
    Ok(get_opt_array::<16>(row, col)?.map(T::from))
}

/// Reads a fixed-length BLOB column.
pub fn get_array<const N: usize>(row: &Row<'_>, col: &str) -> rusqlite::Result<[u8; N]> {
    let v: Vec<u8> = row.get(col)?;
    <[u8; N]>::try_from(v.as_slice()).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Blob,
            format!("column {col}: expected {N} bytes").into(),
        )
    })
}

/// Reads a nullable fixed-length BLOB column.
pub fn get_opt_array<const N: usize>(
    row: &Row<'_>,
    col: &str,
) -> rusqlite::Result<Option<[u8; N]>> {
    let v: Option<Vec<u8>> = row.get(col)?;
    v.map(|v| {
        <[u8; N]>::try_from(v.as_slice()).map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                format!("column {col}: expected {N} bytes").into(),
            )
        })
    })
    .transpose()
}
