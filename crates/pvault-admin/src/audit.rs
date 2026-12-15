//! The audit hash chain (review finding 9): verified from the oldest remaining row, and checked
//! against the anchor the previous backup recorded outside the database (`backup.json`
//! `audit_head`), which catches what the chain alone can't (tail truncation, a whole rewrite).

use std::path::Path;

use pvault_server::db::audit::{self, AnchorCheck};
use serde_json::{Value, json};

use crate::{AdminResult, db, hex};

/// `{"chain": "ok" | "broken", "broken_at"?, "anchor": "ok" | "missing" | "mismatch" | "none",
/// "head": {"id", "hash"} | null}`; `ok` is whether both checks passed.
pub fn check(path: &Path, anchor: Option<(i64, [u8; 32])>) -> AdminResult<(bool, Value)> {
    let conn = db::open_existing(path)?;
    let broken = audit::verify_chain(&conn).map_err(|e| format!("audit chain: {}", e.code))?;
    let anchor_state = match anchor {
        None => "none",
        Some((id, h)) => match audit::check_anchor(&conn, id, &h)
            .map_err(|e| format!("audit anchor: {}", e.code))?
        {
            AnchorCheck::Ok => "ok",
            AnchorCheck::Missing => "missing",
            AnchorCheck::Mismatch => "mismatch",
        },
    };
    let head = audit::head(&conn).map_err(|e| format!("audit head: {}", e.code))?;
    let ok = broken.is_none() && matches!(anchor_state, "ok" | "none");
    let mut out = json!({
        "chain": if broken.is_none() { "ok" } else { "broken" },
        "anchor": anchor_state,
        "head": head.map(|(id, h)| json!({ "id": id, "hash": hex(&h) })),
    });
    if let Some(b) = broken {
        out["broken_at"] = json!(b);
    }
    Ok((ok, out))
}
