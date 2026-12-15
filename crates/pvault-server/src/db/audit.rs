//! `audit_log` (data-model §5.2, api.md §7.2, TM-R13).
//!
//! Every row carries `prev_hash` = SHA-256 over the previous row's fields (length-prefixed), so an
//! edited, inserted or deleted row **in the middle** is detectable ([`verify_chain`], run daily by
//! `routes::misc::audit::maintain`, which alerts). From the database alone, these are **not**:
//! removing rows at the tail, removing a prefix (retention itself prunes the oldest rows, and the first
//! remaining row's `prev_hash` is taken as given), or rewriting the whole chain (anyone who can write
//! the file can recompute every hash; api.md concern 6). The nightly backup records the chain head
//! (`id`, row hash) in each snapshot's `backup.json` outside the database (`pvault-admin db backup`), and
//! the next backup checks that the row is still there with the same hash (`pvault-admin audit check
//! --anchor`), which catches tail truncation and rewrites older than one night. `detail` is JSON with non-secret fields only: never `AuthKey`, tokens, bodies,
//! HIBP prefixes, ciphertext, challenges or ceremony ids.

use pvault_core::device::SessionId;
use pvault_core::encoding::{AccountId, DeviceId};
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{get_array, get_opt_id};
use crate::error::ApiResult;

/// `audit_log.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Succeeded.
    Ok,
    /// Failed (wrong key, bad signature, …).
    Fail,
    /// Refused by policy (gate, role, rate limit).
    Denied,
}

impl Outcome {
    /// Stored string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Fail => "fail",
            Self::Denied => "denied",
        }
    }
}

/// A row to append. Build with [`AuditEntry::new`] and the setters.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// Event name (api.md §7.2 list).
    pub event: String,
    /// Outcome.
    pub outcome: Outcome,
    /// Account.
    pub account_id: Option<AccountId>,
    /// Device.
    pub device_id: Option<DeviceId>,
    /// Session.
    pub session_id: Option<SessionId>,
    /// Whois node.
    pub node_stable_id: Option<String>,
    /// Whois node name.
    pub node_name: Option<String>,
    /// WebAuthn origin (raw-CTAP origins are labelled "(client-asserted)" by the caller).
    pub webauthn_origin: Option<String>,
    /// WebAuthn credential.
    pub credential_id: Option<Vec<u8>>,
    /// Non-secret JSON detail.
    pub detail: Value,
}

impl AuditEntry {
    /// A row for `event` with `outcome` and an empty detail.
    pub fn new(event: &str, outcome: Outcome) -> Self {
        Self {
            event: event.to_owned(),
            outcome,
            account_id: None,
            device_id: None,
            session_id: None,
            node_stable_id: None,
            node_name: None,
            webauthn_origin: None,
            credential_id: None,
            detail: Value::Object(Default::default()),
        }
    }

    /// Sets the account.
    pub fn account(mut self, id: AccountId) -> Self {
        self.account_id = Some(id);
        self
    }

    /// Sets the device.
    pub fn device(mut self, id: DeviceId) -> Self {
        self.device_id = Some(id);
        self
    }

    /// Sets the session.
    pub fn session(mut self, id: SessionId) -> Self {
        self.session_id = Some(id);
        self
    }

    /// Sets the whois node.
    pub fn node(mut self, node: &crate::gate::NodeIdentity) -> Self {
        self.node_stable_id = Some(node.node_stable_id.clone());
        self.node_name = Some(node.node_name.clone());
        self
    }

    /// Sets the WebAuthn origin.
    pub fn origin(mut self, origin: &str) -> Self {
        self.webauthn_origin = Some(origin.to_owned());
        self
    }

    /// Sets the WebAuthn credential id.
    pub fn credential(mut self, credential_id: &[u8]) -> Self {
        self.credential_id = Some(credential_id.to_vec());
        self
    }

    /// Sets the JSON detail (non-secret fields only).
    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = detail;
        self
    }
}

/// A stored row.
#[derive(Debug, Clone)]
pub struct AuditRow {
    /// Row id (cursor).
    pub id: i64,
    /// Time, ms.
    pub ts: i64,
    /// Account.
    pub account_id: Option<AccountId>,
    /// Device.
    pub device_id: Option<DeviceId>,
    /// Session.
    pub session_id: Option<SessionId>,
    /// Event.
    pub event: String,
    /// Outcome string.
    pub outcome: String,
    /// Node.
    pub node_stable_id: Option<String>,
    /// Node name.
    pub node_name: Option<String>,
    /// WebAuthn origin.
    pub webauthn_origin: Option<String>,
    /// Credential.
    pub credential_id: Option<Vec<u8>>,
    /// Detail JSON text.
    pub detail: String,
    /// Hash of the previous row.
    pub prev_hash: [u8; 32],
}

const COLS: &str = "id, ts, account_id, device_id, session_id, event, outcome, node_stable_id, node_name, \
     webauthn_origin, credential_id, detail, prev_hash";

fn from_row(r: &Row<'_>) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        id: r.get("id")?,
        ts: r.get("ts")?,
        account_id: get_opt_id(r, "account_id")?,
        device_id: get_opt_id(r, "device_id")?,
        session_id: get_opt_id(r, "session_id")?,
        event: r.get("event")?,
        outcome: r.get("outcome")?,
        node_stable_id: r.get("node_stable_id")?,
        node_name: r.get("node_name")?,
        webauthn_origin: r.get("webauthn_origin")?,
        credential_id: r.get("credential_id")?,
        detail: r.get("detail")?,
        prev_hash: get_array(r, "prev_hash")?,
    })
}

fn field(h: &mut Sha256, v: Option<&[u8]>) {
    match v {
        None => h.update(u32::MAX.to_be_bytes()),
        Some(b) => {
            h.update(u32::try_from(b.len()).unwrap_or(u32::MAX - 1).to_be_bytes());
            h.update(b);
        }
    }
}

/// SHA-256 of a row's fields (what the next row's `prev_hash` holds).
pub fn row_hash(r: &AuditRow) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"pvault-server/audit-row/v1\0");
    h.update(r.id.to_be_bytes());
    h.update(r.ts.to_be_bytes());
    field(&mut h, r.account_id.as_ref().map(|a| &a.as_bytes()[..]));
    field(&mut h, r.device_id.as_ref().map(|a| &a.as_bytes()[..]));
    field(&mut h, r.session_id.as_ref().map(|a| &a.as_bytes()[..]));
    field(&mut h, Some(r.event.as_bytes()));
    field(&mut h, Some(r.outcome.as_bytes()));
    field(&mut h, r.node_stable_id.as_deref().map(str::as_bytes));
    field(&mut h, r.node_name.as_deref().map(str::as_bytes));
    field(&mut h, r.webauthn_origin.as_deref().map(str::as_bytes));
    field(&mut h, r.credential_id.as_deref());
    field(&mut h, Some(r.detail.as_bytes()));
    h.update(r.prev_hash);
    h.finalize().into()
}

/// Appends a row at `now`; returns its id.
pub fn record(conn: &Connection, now: i64, e: &AuditEntry) -> ApiResult<i64> {
    let last: Option<AuditRow> = conn
        .query_row(
            &format!("SELECT {COLS} FROM audit_log ORDER BY id DESC LIMIT 1"),
            [],
            from_row,
        )
        .optional()?;
    let prev_hash = last.as_ref().map(row_hash).unwrap_or([0u8; 32]);
    conn.execute(
        "INSERT INTO audit_log (ts, account_id, device_id, session_id, event, outcome, node_stable_id,
             node_name, webauthn_origin, credential_id, detail, prev_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            now,
            e.account_id.as_ref().map(|a| &a.as_bytes()[..]),
            e.device_id.as_ref().map(|a| &a.as_bytes()[..]),
            e.session_id.as_ref().map(|a| &a.as_bytes()[..]),
            e.event,
            e.outcome.as_str(),
            e.node_stable_id,
            e.node_name,
            e.webauthn_origin,
            e.credential_id,
            e.detail.to_string(),
            &prev_hash[..],
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Rows of an account, newest first, with `id < before` (if given), at most `limit`.
pub fn list(
    conn: &Connection,
    account_id: &AccountId,
    before: Option<i64>,
    limit: u32,
) -> ApiResult<Vec<AuditRow>> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM audit_log WHERE account_id = ?1 AND (?2 IS NULL OR id < ?2)
         ORDER BY id DESC LIMIT ?3"
    ))?;
    let rows = st
        .query_map(params![&account_id.as_bytes()[..], before, limit], from_row)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Checks the chain from the oldest remaining row (rows older than the 2-year retention are deleted,
/// so the first row's `prev_hash` is taken as given); returns the id of the first row whose
/// `prev_hash` doesn't match its predecessor, if any.
pub fn verify_chain(conn: &Connection) -> ApiResult<Option<i64>> {
    let mut from = None;
    loop {
        let page = verify_chain_page(conn, from, 10_000)?;
        if page.broken_at.is_some() || page.done {
            return Ok(page.broken_at);
        }
        from = page.last;
    }
}

/// One page of [`verify_chain`]: up to `limit` rows after `after` (the id and [`row_hash`] of the
/// last row already checked; `None` = from the oldest row). Lets a caller check a long chain in short
/// reads that don't hold the database between pages (audit run 1, hardening).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainPage {
    /// The first row whose `prev_hash` doesn't match its predecessor.
    pub broken_at: Option<i64>,
    /// The last row checked (id, [`row_hash`]); the `after` of the next page.
    pub last: Option<(i64, [u8; 32])>,
    /// No rows after this page.
    pub done: bool,
}

/// See [`ChainPage`].
pub fn verify_chain_page(
    conn: &Connection,
    after: Option<(i64, [u8; 32])>,
    limit: u32,
) -> ApiResult<ChainPage> {
    let mut st = conn.prepare(&format!(
        "SELECT {COLS} FROM audit_log WHERE id > ?1 ORDER BY id LIMIT ?2"
    ))?;
    let mut prev = after.map(|(_, h)| h);
    let mut last = after;
    let mut n = 0u32;
    let mut rows = st.query(rusqlite::params![
        after.map_or(i64::MIN, |(id, _)| id),
        limit
    ])?;
    while let Some(r) = rows.next()? {
        let row = from_row(r)?;
        n += 1;
        if let Some(expected) = prev
            && row.prev_hash != expected
        {
            return Ok(ChainPage {
                broken_at: Some(row.id),
                last,
                done: false,
            });
        }
        let h = row_hash(&row);
        prev = Some(h);
        last = Some((row.id, h));
    }
    Ok(ChainPage {
        broken_at: None,
        last,
        done: n < limit,
    })
}

/// The row with this id, if it exists.
pub fn get(conn: &Connection, id: i64) -> ApiResult<Option<AuditRow>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM audit_log WHERE id = ?1"),
            [id],
            from_row,
        )
        .optional()?)
}

/// The chain head: the newest row's id and [`row_hash`] (what a backup records as its anchor).
pub fn head(conn: &Connection) -> ApiResult<Option<(i64, [u8; 32])>> {
    Ok(conn
        .query_row(
            &format!("SELECT {COLS} FROM audit_log ORDER BY id DESC LIMIT 1"),
            [],
            from_row,
        )
        .optional()?
        .map(|r| (r.id, row_hash(&r))))
}

/// An anchor recorded outside the database (`id`, row hash) checked against it: `Ok(())` if the row
/// is still there with that hash. A missing row (tail truncated, or pruned by retention, which only
/// happens to rows two years old) or another hash (rewritten) is reported.
pub fn check_anchor(conn: &Connection, id: i64, hash: &[u8; 32]) -> ApiResult<AnchorCheck> {
    Ok(match get(conn, id)? {
        None => AnchorCheck::Missing,
        Some(r) if row_hash(&r) == *hash => AnchorCheck::Ok,
        Some(_) => AnchorCheck::Mismatch,
    })
}

/// Result of [`check_anchor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorCheck {
    /// The anchored row is there, unchanged.
    Ok,
    /// No row with that id.
    Missing,
    /// The row's hash differs.
    Mismatch,
}
