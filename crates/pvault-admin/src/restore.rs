//! After a restore (api.md §5.2a; review findings 2 and 8).
//!
//! - [`mark_pending`] sets `server_meta.restore_pending = {restored_at, backup_ts}` on the installed
//!   database (the server is stopped). Everything the server does about it (end every session, quick
//!   unlock off, supersede an open recovery, audit + account event + Pushover) happens in the server
//!   when it first sees the flag (`pvault_server::routes::sync::restore`).
//! - [`review`] is the list the owner works through afterwards: the restored database can't know the
//!   revocations, key removals and MP changes made after the backup. With the replaced database (the
//!   data dir `restore.sh` moved aside) it names exactly those; without it (the array was lost) it
//!   lists every device and key with times, so the owner can repeat them from memory.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use pvault_server::db::meta;
use rusqlite::Connection;

use crate::{AdminResult, db, when};

/// `restore mark-pending <db> --restored-at MS --backup-ts MS`.
pub fn mark_pending(path: &Path, restored_at: i64, backup_ts: i64) -> AdminResult<()> {
    let c = db::open_existing(path)?;
    if db::schema_version(&c)? == 0 {
        return Err("the restored database has no schema".into());
    }
    let v = serde_json::json!({ "restored_at": restored_at, "backup_ts": backup_ts }).to_string();
    let tx = c
        .unchecked_transaction()
        .map_err(|e| format!("transaction: {e}"))?;
    meta::set(&tx, meta::RESTORE_PENDING, v.as_bytes())
        .and_then(|()| meta::delete(&tx, meta::RESTORE_HANDLED))
        .map_err(|e| format!("server_meta: {}", e.code))?;
    tx.commit().map_err(|e| format!("commit: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone)]
struct Device {
    name: String,
    platform: String,
    enrolled_at: i64,
    last_seen_at: Option<i64>,
    revoked_at: Option<i64>,
    revoke_reason: Option<String>,
}

#[derive(Debug, Clone)]
struct Key {
    nickname: String,
    model: String,
    created_at: i64,
    last_used_at: Option<i64>,
}

#[derive(Debug, Clone)]
struct Account {
    username: String,
    mp_changed_at: i64,
    kit_generated_at: i64,
    recovery_gen: i64,
}

/// Everything the review compares, keyed by id (hex).
#[derive(Debug, Default)]
struct Snapshot {
    accounts: BTreeMap<String, Account>,
    devices: BTreeMap<String, Device>,
    keys: BTreeMap<String, Key>,
}

fn load(c: &Connection) -> AdminResult<Snapshot> {
    let e = |e: rusqlite::Error| format!("reading the database: {e}");
    let mut s = Snapshot::default();
    let mut st = c
        .prepare(
            "SELECT account_id, username, mp_changed_at, kit_generated_at, recovery_gen FROM accounts",
        )
        .map_err(e)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                crate::hex(&r.get::<_, Vec<u8>>(0)?),
                Account {
                    username: r.get(1)?,
                    mp_changed_at: r.get(2)?,
                    kit_generated_at: r.get(3)?,
                    recovery_gen: r.get(4)?,
                },
            ))
        })
        .map_err(e)?;
    for r in rows {
        let (k, v) = r.map_err(e)?;
        s.accounts.insert(k, v);
    }
    let mut st = c
        .prepare(
            "SELECT device_id, name, platform, enrolled_at, last_seen_at, revoked_at, revoke_reason
             FROM devices ORDER BY enrolled_at",
        )
        .map_err(e)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                crate::hex(&r.get::<_, Vec<u8>>(0)?),
                Device {
                    name: r.get(1)?,
                    platform: r.get(2)?,
                    enrolled_at: r.get(3)?,
                    last_seen_at: r.get(4)?,
                    revoked_at: r.get(5)?,
                    revoke_reason: r.get(6)?,
                },
            ))
        })
        .map_err(e)?;
    for r in rows {
        let (k, v) = r.map_err(e)?;
        s.devices.insert(k, v);
    }
    let mut st = c
        .prepare(
            "SELECT credential_id, nickname, model, created_at, last_used_at
             FROM webauthn_credentials ORDER BY created_at",
        )
        .map_err(e)?;
    let rows = st
        .query_map([], |r| {
            Ok((
                crate::hex(&r.get::<_, Vec<u8>>(0)?),
                Key {
                    nickname: r.get(1)?,
                    model: r.get(2)?,
                    created_at: r.get(3)?,
                    last_used_at: r.get(4)?,
                },
            ))
        })
        .map_err(e)?;
    for r in rows {
        let (k, v) = r.map_err(e)?;
        s.keys.insert(k, v);
    }
    Ok(s)
}

/// Names are client-chosen: no control characters, at most 64 characters.
fn clean(s: &str) -> String {
    pvault_server::routes::misc::push::clean_name(s)
}

fn device_line(d: &Device) -> String {
    let revoked = match (&d.revoked_at, &d.revoke_reason) {
        (Some(t), r) => format!(
            "REVOKED {} ({})",
            when(Some(*t)),
            r.as_deref().unwrap_or("?")
        ),
        (None, _) => "active".into(),
    };
    format!(
        "{} [{}]  enrolled {}  last seen {}  {}",
        clean(&d.name),
        clean(&d.platform),
        when(Some(d.enrolled_at)),
        when(d.last_seen_at),
        revoked
    )
}

fn key_line(k: &Key) -> String {
    format!(
        "{} ({})  added {}  last used {}",
        clean(&k.nickname),
        clean(&k.model),
        when(Some(k.created_at)),
        when(k.last_used_at)
    )
}

/// `restore review <restored.db> [--replaced <db>] [--backup-ts MS]`: the text `restore.sh` prints.
/// Returns `(text, actions)`: the number of things the owner must redo (0 also when unknown).
pub fn review(
    restored: &Path,
    replaced: Option<&Path>,
    backup_ts: Option<i64>,
) -> AdminResult<(String, usize)> {
    let now = load(&db::open_existing(restored)?)?;
    let mut out = String::new();
    let mut actions = 0;
    let _ = writeln!(
        out,
        "== Review after the restore (backup taken {})",
        when(backup_ts)
    );
    let _ = writeln!(
        out,
        "The server has ended every session and turned quick unlock off; it cannot know what changed\n\
         after the backup. Repeat from a native app, after acknowledging the restore:"
    );
    match replaced {
        Some(p) => {
            let old = load(&db::open_existing(p)?)?;
            let _ = writeln!(
                out,
                "\nCompared with the replaced database ({}):",
                p.display()
            );
            for (id, d) in &old.devices {
                let restored = now.devices.get(id);
                match (d.revoked_at, restored.and_then(|r| r.revoked_at)) {
                    (Some(_), None) if restored.is_some() => {
                        actions += 1;
                        let _ = writeln!(out, "  REVOKE AGAIN  device {}", device_line(d));
                    }
                    _ => {}
                }
                if restored.is_none() && d.revoked_at.is_none() {
                    let _ = writeln!(
                        out,
                        "  ENROL AGAIN   device {} (enrolled after the backup)",
                        device_line(d)
                    );
                    actions += 1;
                }
            }
            for (id, k) in &now.keys {
                if !old.keys.contains_key(id) {
                    actions += 1;
                    let _ = writeln!(
                        out,
                        "  REMOVE AGAIN  security key {} (removed after the backup)",
                        key_line(k)
                    );
                }
            }
            for (id, k) in &old.keys {
                if !now.keys.contains_key(id) {
                    actions += 1;
                    let _ = writeln!(
                        out,
                        "  ADD AGAIN     security key {} (added after the backup)",
                        key_line(k)
                    );
                }
            }
            for (id, a) in &old.accounts {
                let Some(r) = now.accounts.get(id) else {
                    continue;
                };
                if a.mp_changed_at > r.mp_changed_at {
                    actions += 1;
                    let _ = writeln!(
                        out,
                        "  MP AGAIN      account {}: master password changed {} (the restored one is from {})",
                        clean(&a.username),
                        when(Some(a.mp_changed_at)),
                        when(Some(r.mp_changed_at))
                    );
                }
                if a.recovery_gen > r.recovery_gen || a.kit_generated_at > r.kit_generated_at {
                    actions += 1;
                    let _ = writeln!(
                        out,
                        "  KIT AGAIN     account {}: recovery kit regenerated {} (the restored kit is the older one)",
                        clean(&a.username),
                        when(Some(a.kit_generated_at))
                    );
                }
            }
            if actions == 0 {
                let _ = writeln!(out, "  nothing: no revocation, key or MP change was undone");
            }
        }
        None => {
            let _ = writeln!(
                out,
                "\nNo replaced database to compare with: check every entry below against what you\n\
                 did after the backup (revocations, removed keys, MP changes)."
            );
        }
    }
    let _ = writeln!(out, "\nDevices in the restored database:");
    for d in now.devices.values() {
        let _ = writeln!(out, "  {}", device_line(d));
    }
    let _ = writeln!(out, "Security keys in the restored database:");
    for k in now.keys.values() {
        let _ = writeln!(out, "  {}", key_line(k));
    }
    for a in now.accounts.values() {
        let _ = writeln!(
            out,
            "Account {}: master password last changed {}, recovery kit generated {}",
            clean(&a.username),
            when(Some(a.mp_changed_at)),
            when(Some(a.kit_generated_at))
        );
    }
    Ok((out, actions))
}
