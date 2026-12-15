//! D64 rollback (review 5): the "survives restarts" setting's **generation**, anchored in the
//! vault.
//!
//! The setting file `quick-unlock.persistent` is `v2 <g> <tag>`, the tag an HMAC under the `KEK`
//! over the account, the device and `g`. The tag alone can't stop a same-uid process from saving a
//! copy while the setting is off and writing it back after the owner turned it on again (the copy
//! is still a valid tag under the same `KEK`). So every change of the setting (off or on) bumps
//! `g`, and the highest `g` is recorded where same-uid code can't roll it back: a per-device secure
//! note in this device's own Keyring vault (D73; read from any Keyring vault) ([`anchor_title`]), signed with the user's key and versioned by the
//! server (TM-R4), the same pattern as D63's record (`keyring_keep`, "Rollback"). The daemon also
//! keeps the highest `g` it saw in RAM. A setting file whose `g` is below the record (or the RAM
//! floor) fails closed: it is deleted, and records are sealed boot-bound.
//!
//! Written file first, then the record, so a crash in between leaves file ≥ record (accepted). A
//! record that can't be written (server unreachable) stays due in RAM and is retried at every
//! unlock; until then only the RAM floor guards a replay (residual, crypto §20).
//!
//! Portable (no Linux-only module): it only uses the vault client.

use pvault_core::client::ItemEdit;
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, Overview, OverviewBody, SecureNoteDetails,
};
use pvault_core::secret::SecretString;
use pvault_native::ipc::IpcError;

use super::errors::{ce, internal};
use super::vault::now_ms;
use super::{DaemonClient, DaemonTransport, Vault};

use super::keyring_vaults;

/// Which generation a record holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Record {
    /// D64's "survives restarts" setting.
    QuickUnlock,
    /// The lock policy saved in Settings (`lock-policy`).
    LockPolicy,
    /// D72: the paste settings (`paste-settings`, review M1). Linux only: the paste service is
    /// unix-only, so the Windows build never anchors it.
    #[cfg_attr(not(unix), expect(dead_code))]
    PasteSettings,
}

impl Record {
    fn title_parts(self) -> (&'static str, &'static str) {
        match self {
            Self::QuickUnlock => (
                "pvault: quick-unlock setting, device ",
                " (kept by the daemon, D64; don't edit)",
            ),
            Self::LockPolicy => (
                "pvault: lock settings, device ",
                " (kept by the daemon; don't edit)",
            ),
            Self::PasteSettings => (
                "pvault: paste settings, device ",
                " (kept by the daemon; don't edit)",
            ),
        }
    }

    fn body_prefix(self) -> &'static str {
        match self {
            Self::QuickUnlock => "quick-unlock generation ",
            Self::LockPolicy => "lock-settings generation ",
            Self::PasteSettings => "paste-settings generation ",
        }
    }
}

/// The title of this device's record of `rec` (a secure note). `device_id` = this device's id.
pub fn anchor_title(rec: Record, device_id: &[u8]) -> String {
    let short = &device_id[..device_id.len().min(8)];
    let (head, tail) = rec.title_parts();
    format!("{head}{}{tail}", hex::encode(short))
}

/// The record's body for generation `g`.
pub fn anchor_body(rec: Record, g: u64) -> String {
    format!("{}{g}\n", rec.body_prefix())
}

/// Parses a record's body (`None`: not a record of ours).
pub fn parse_anchor(rec: Record, body: &str) -> Option<u64> {
    body.lines()
        .next()?
        .strip_prefix(rec.body_prefix())?
        .trim()
        .parse()
        .ok()
}

/// Whether `title` is one of the daemon's own generation records: D63's ("pvault: remembered
/// keyring apps, device <16 hex> (kept by the daemon, D63; don't edit)") or D64's
/// ([`anchor_title`]), for any device.
pub(crate) fn is_record_title(title: &str) -> bool {
    const RECORDS: [(&str, &str); 4] = [
        (
            "pvault: remembered keyring apps, device ",
            " (kept by the daemon, D63; don't edit)",
        ),
        (
            "pvault: quick-unlock setting, device ",
            " (kept by the daemon, D64; don't edit)",
        ),
        (
            "pvault: lock settings, device ",
            " (kept by the daemon; don't edit)",
        ),
        (
            "pvault: paste settings, device ",
            " (kept by the daemon; don't edit)",
        ),
    ];
    RECORDS.iter().any(|(head, tail)| {
        title
            .strip_prefix(head)
            .and_then(|rest| rest.strip_suffix(tail))
            .is_some_and(|id| {
                id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
    })
}

/// Whether item `ov` in vault `v` is a daemon generation record (D63/D64; review 6): a secure
/// note with a record title in a Keyring vault (D73: any of them, data-model §19.6). No IPC client
/// sees or changes one; only the daemon's own record writers do (they don't go through the item
/// requests).
pub(crate) fn is_daemon_record<T: pvault_core::client::Transport>(
    c: &DaemonClient<T>,
    v: &VaultId,
    ov: &Overview,
) -> bool {
    matches!(ov.body, OverviewBody::SecureNote)
        && is_record_title(&ov.common.title)
        && c.is_keyring_vault(v).unwrap_or(false)
}

/// This device's records in `v`: the highest one's id and generation; `Err(())` for a record that
/// doesn't parse (and no good one). `None` when the vault can't be read.
#[allow(clippy::type_complexity)]
fn anchor_items<T: DaemonTransport>(
    c: &DaemonClient<T>,
    v: &VaultId,
    rec: Record,
) -> Option<(Option<ItemId>, Result<Option<u64>, ()>)> {
    let title = anchor_title(rec, c.device_state().device_id.as_bytes());
    let ovs = c.overviews(v).ok()?;
    let mut best: Option<(ItemId, u64)> = None;
    let mut bad: Option<ItemId> = None;
    for (id, ov) in ovs {
        if !matches!(ov.body, OverviewBody::SecureNote)
            || ov.common.trashed_at.is_some()
            || ov.common.title != title
        {
            continue;
        }
        let g = match c.item(v, &id).map(|(_, d)| d.body) {
            Ok(DetailsBody::SecureNote(n)) => parse_anchor(rec, n.body.expose_secret()),
            _ => None,
        };
        match g {
            Some(g) if best.is_none_or(|(_, b)| g > b) => best = Some((id, g)),
            Some(_) => {}
            None => bad = Some(id),
        }
    }
    Some(match (best, bad) {
        (Some((id, g)), _) => (Some(id), Ok(Some(g))),
        (None, Some(id)) => (Some(id), Err(())),
        (None, None) => (None, Ok(None)),
    })
}

/// The recorded generation: `Ok(None)` = no record yet, `Err(())` = one that doesn't parse (treated
/// as "unknown, fail closed" by the caller). `None` when the vault can't be read now.
///
/// D73 (data-model §19.6): this device's highest record in **any** Keyring vault (own, legacy,
/// shared, other devices'), so a record written before the own vault existed still counts.
pub(crate) async fn read<T: DaemonTransport>(
    vault: &Vault<T>,
    rec: Record,
) -> Option<Result<Option<u64>, ()>> {
    let c = vault.client().await;
    let l = keyring_vaults::layout(&c)?;
    combine(
        keyring_vaults::record_vaults(&c, &l)
            .into_iter()
            .filter_map(|(v, required)| match anchor_items(&c, &v, rec) {
                Some(x) => Some(Some(x.1)),
                None if required => Some(None),
                None => None,
            }),
    )
}

/// This device's recorded generation of the paste settings (`read`), for integration tests only
/// (Linux, like the paste service).
#[doc(hidden)]
#[cfg(unix)]
pub async fn paste_record_generation_for_tests<T: DaemonTransport>(
    vault: &Vault<T>,
) -> Option<Result<Option<u64>, ()>> {
    read(vault, Record::PasteSettings).await
}

/// One result over several vaults: the highest good generation; `Err(())` if none is good but one
/// doesn't parse; `None` if a vault couldn't be read.
pub(crate) fn combine(
    per_vault: impl IntoIterator<Item = Option<Result<Option<u64>, ()>>>,
) -> Option<Result<Option<u64>, ()>> {
    let mut best: Option<u64> = None;
    let mut bad = false;
    for r in per_vault {
        match r? {
            Ok(Some(g)) => best = Some(best.map_or(g, |b| b.max(g))),
            Ok(None) => {}
            Err(()) => bad = true,
        }
    }
    Some(match (best, bad) {
        (Some(g), _) => Ok(Some(g)),
        (None, true) => Err(()),
        (None, false) => Ok(None),
    })
}

/// Records generation `g` in this device's record in its own Keyring vault, or (D73, §19.6) in the
/// unclaimed legacy vault while this device has no own vault (created with the vault otherwise).
pub(crate) async fn write<T: DaemonTransport>(
    vault: &Vault<T>,
    rec: Record,
    g: u64,
) -> Result<(), IpcError> {
    let now = now_ms();
    let v = keyring_vaults::record_vault(vault).await.map_err(own_err)?;
    let (item, edit) = {
        let c = vault.client().await;
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::SecureNote(SecureNoteDetails {
                body: SecretString::from_string(anchor_body(rec, g)),
            }),
        );
        let existing = anchor_items(&c, &v, rec)
            .ok_or_else(|| internal("the keyring vault can't be read"))?
            .0;
        match existing {
            Some(id) => {
                let base = c.edit_base(&v, &id).map_err(ce)?;
                let (mut ov, _) = base.parts().map_err(ce)?;
                ov.common.updated_at = now;
                (id, ItemEdit::update(base, &ov, &det).map_err(ce)?)
            }
            None => {
                let title = anchor_title(rec, c.device_state().device_id.as_bytes());
                let ov = Overview::new(CommonOverview::new(title, now), OverviewBody::SecureNote);
                let edit = ItemEdit::new_item(v, &ov, &det).map_err(ce)?;
                (edit.item_id, edit)
            }
        }
    };
    vault.commit(v, item, vec![edit]).await.map(|_| ())
}

/// The own vault's error as the daemon reports it.
pub(crate) fn own_err(e: keyring_vaults::OwnError) -> IpcError {
    match e {
        keyring_vaults::OwnError::Unclaimed => IpcError::new(
            pvault_native::ipc::ErrorCode::BadRequest,
            "the old Keyring vault isn't claimed yet; run `pvault keyring claim` on the device it \
             belongs to",
        ),
        keyring_vaults::OwnError::Core(e) => ce(e),
        keyring_vaults::OwnError::Save(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_titles() {
        assert!(is_record_title(&anchor_title(
            Record::QuickUnlock,
            &[0xab; 16]
        )));
        assert!(is_record_title(&anchor_title(
            Record::LockPolicy,
            &[0xab; 16]
        )));
        assert!(is_record_title(&anchor_title(
            Record::PasteSettings,
            &[0xab; 16]
        )));
        assert!(is_record_title(
            "pvault: remembered keyring apps, device 0123456789abcdef (kept by the daemon, D63; \
             don't edit)"
        ));
        assert!(!is_record_title(
            "pvault: quick-unlock setting, device 01 (kept by the daemon, D64; don't edit)"
        ));
        assert!(!is_record_title("My note"));
    }

    #[test]
    fn record_roundtrip() {
        for r in [
            Record::QuickUnlock,
            Record::LockPolicy,
            Record::PasteSettings,
        ] {
            assert_eq!(parse_anchor(r, &anchor_body(r, 42)), Some(42));
            assert_eq!(parse_anchor(r, "generation 3\n"), None, "not D63's record");
            assert!(anchor_title(r, &[0xab; 16]).contains("abababababababab"));
        }
        assert_eq!(
            parse_anchor(Record::LockPolicy, &anchor_body(Record::QuickUnlock, 4)),
            None,
            "one record isn't the other"
        );
    }
}
