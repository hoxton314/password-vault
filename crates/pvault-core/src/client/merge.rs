//! The three-way item merge of api.md §5.5 ("Conflict handling (in `pvault-core`)").
//!
//! Pure: no I/O, no clock (`now` is a parameter). It works on the decrypted CBOR payloads of the two
//! parts, so every key merges the same way whether this reader knows it or not (§5.5 merge input 1):
//!
//! - one side changed a value, the other didn't → that side's value;
//! - both changed it to the same value → that value;
//! - both changed a map → merge the map per key, at every level;
//! - both changed a list with an element identity (input 2) → merge per element;
//! - `updated_at` → the newer one; HOTP `counter` → max (for the same seed: an `otp` whose
//!   `secret` differs between the sides merges as one field, final review L6); a passkey's
//!   `last_used_at` → max (api §22);
//!   `attempt_count` → base + both increments (input 3); the mirror fields are recomputed from the
//!   merged details;
//! - a passkey (`passkeys` / `passkey_secrets` element) deleted on one side and changed on the other
//!   (label, `last_used_at`): **the delete wins** on both lists (api §22, data-model §21.3). This
//!   needs the common base: without one (`base = None`) a side that still has the passkey can't be
//!   told from one that added it, so a deleted passkey can come back (review F7a);
//! - a passkey `label` changed differently on both sides: the newer side's label, no conflict copy
//!   (D111 follow-up, owner 2026-12-19). "Newer" is the §5.5 `updated_at` order: the side whose
//!   overview `updated_at` is larger, the remote side on a tie;
//! - `rotation_secret.candidate` changed on both sides → remote wins, the local candidate goes to
//!   `history` as `unused_candidate` and the local rotation attempt aborts;
//! - a login's `icon` is one field that never conflicts: changed on both sides → the remote one;
//!   removed on one side and changed on the other → the changed one;
//! - `vault_settings` `hibp_decoy_key` is set once (data-model §2.9): the remote key if it has one,
//!   else the local one, else the base one. A local change of an existing key is dropped, the field
//!   never causes a conflict, and a conflict copy of the item carries the same key;
//! - anything else changed differently on both sides → **remote wins**; the local version becomes a
//!   conflict copy (new item id, `conflict_of`), and a conflicting local `password` also goes to the
//!   item's `history` with reason `sync_conflict`.
//!
//! A conflict copy never carries passkeys (`passkeys` / `passkey_secrets`) or an HOTP `otp`: they stay
//! only in the merged item (D112, owner 2026-12-19).
//!
//! Then the invariants run on the result (input 5), including `has_candidate ⇒ in_progress`
//! (data-model §3.2): one side abandoning or confirming while the other saves a candidate would keep
//! the remote state and the local candidate. A result that breaks one, or an item this reader can't
//! write, is not merged: the remote record stays as it is and the local version becomes the conflict
//! copy.

use std::collections::BTreeMap;

use ciborium::Value;
use zeroize::Zeroize;

use crate::encoding::ItemId;
use crate::model::{
    Details, DetailsBody, HistoryEntry, HistoryReason, ItemType, MAX_HISTORY, Ms, Overview,
    OverviewBody, attachments_consistent, casefold_tag, check_login_invariants, decode_details,
    decode_overview, encode_details, encode_overview,
};
use crate::secret::{SecretBytes, SecretKey, SecretString};

/// An item's two decrypted payloads (the CBOR inside crypto §4.2's framing). The details payload is
/// secret.
pub struct ItemPlain {
    /// Item type (data-model §2.1).
    pub item_type: ItemType,
    /// Overview payload.
    pub overview: Vec<u8>,
    /// Details payload.
    pub details: SecretBytes,
}

impl ItemPlain {
    /// Encodes typed parts.
    pub fn from_parts(ov: &Overview, det: &Details) -> Result<Self, crate::model::ModelError> {
        Ok(Self {
            item_type: ov.item_type(),
            overview: encode_overview(ov)?,
            details: encode_details(det)?,
        })
    }

    /// Decodes the typed parts.
    pub fn decode(&self) -> Result<(Overview, Details), crate::model::ModelError> {
        Ok((
            decode_overview(self.item_type, &self.overview)?,
            decode_details(self.item_type, self.details.expose_secret())?,
        ))
    }

    /// A copy (the details stay in a zeroizing buffer).
    pub fn clone_plain(&self) -> Self {
        Self {
            item_type: self.item_type,
            overview: self.overview.clone(),
            details: self.details.clone_secret(),
        }
    }
}

impl core::fmt::Debug for ItemPlain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ItemPlain")
            .field("item_type", &self.item_type)
            .field("overview_len", &self.overview.len())
            .field("details_len", &self.details.expose_secret().len())
            .finish()
    }
}

/// What the user should be told about a merge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeNotes {
    /// The remote side trashed the item while this side edited it: the edit is kept, the item stays
    /// in the trash (§5.5).
    pub kept_trashed: bool,
    /// Both sides saved a rotation candidate: the remote one won and the local rotation attempt must
    /// abort (§5.5, rotation-agent §2.6).
    pub rotation_aborted: bool,
    /// Fields changed differently on both sides (paths like `details.password`); the remote values
    /// were kept.
    pub conflicting_fields: Vec<String>,
}

/// The result of [`merge_item`].
#[derive(Debug)]
pub enum MergeOutcome {
    /// Merged cleanly: commit `item` as the next revision.
    Merged {
        /// The merged item.
        item: ItemPlain,
        /// What to tell the user.
        notes: MergeNotes,
    },
    /// A conflict: commit `item` (if any) as the next revision and `copy` as a **new** item (its
    /// overview carries `conflict_of`). `item = None` means the remote record is kept byte for byte
    /// (the merge result broke an invariant, or this reader can't write the item).
    Conflict {
        /// The merged item with the remote values on conflicting fields, or `None`.
        item: Option<ItemPlain>,
        /// The local version, as a conflict copy.
        copy: ItemPlain,
        /// What to tell the user.
        notes: MergeNotes,
    },
}

/// The merge of api.md §5.5. `base` is the revision the local edit started from (`None` if this
/// device has nothing; then every differing field conflicts). `item_id` is the merged item's id
/// (written into the copy's `conflict_of`); `now` the device clock.
pub fn merge_item(
    base: Option<&ItemPlain>,
    local: &ItemPlain,
    remote: &ItemPlain,
    item_id: ItemId,
    now: Ms,
) -> Result<MergeOutcome, crate::model::ModelError> {
    let item_type = remote.item_type;
    let (local_ov, local_det) = local.decode()?;
    // A part this reader can't write is never merged or re-encoded (§5.5 input 1).
    let remote_typed = remote.decode();
    let decoy_key = set_once_decoy_key(base, &local_det, remote_typed.as_ref().ok());
    let keyring = set_once_keyring(base, &local_ov, remote_typed.as_ref().ok());
    // D112 (owner, 2026-12-19): a conflict copy never carries a passkey's private key or an HOTP
    // seed; they stay only in the merged item (a second copy of a key, or a second counter for the
    // same seed, is the worse failure). The copy keeps every other local value.
    let hotp = |ld: &crate::model::LoginDetails| {
        ld.otp
            .as_ref()
            .is_some_and(|o| o.kind == crate::model::OtpKind::Hotp)
    };
    let strip = match (&local_ov.body, &local_det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => {
            !lo.passkeys.is_empty() || !ld.passkey_secrets.is_empty() || hotp(ld)
        }
        _ => false,
    };
    let copy = || -> Result<ItemPlain, crate::model::ModelError> {
        let mut ov = local_ov.clone();
        ov.common.conflict_of = Some(item_id);
        if strip {
            let mut d = local.decode()?.1;
            if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut ov.body, &mut d.body) {
                lo.passkeys.clear();
                ld.passkey_secrets.clear();
                if hotp(ld) {
                    ld.otp = None;
                    lo.otp_kind = None;
                }
            }
            ov.common.updated_at = ov.common.updated_at.max(now);
            return Ok(ItemPlain {
                item_type: local.item_type,
                overview: encode_overview(&ov)?,
                details: encode_details(&d)?,
            });
        }
        // A settings copy carries the item's D73 binding (data-model §19.1).
        if let OverviewBody::VaultSettings(s) = &mut ov.body {
            s.keyring = keyring.clone();
        }
        ov.common.updated_at = ov.common.updated_at.max(now);
        let details = match (&decoy_key, &local_det.body) {
            // A settings copy never carries a key other than the item's (data-model §2.9).
            (Some(k), DetailsBody::VaultSettings(s))
                if s.hibp_decoy_key
                    .as_ref()
                    .is_none_or(|l| l.expose_secret() != k.expose_secret()) =>
            {
                let mut d = local.decode()?.1;
                if let DetailsBody::VaultSettings(s) = &mut d.body {
                    s.hibp_decoy_key = Some(k.clone_secret());
                }
                encode_details(&d)?
            }
            _ => local.details.clone_secret(),
        };
        Ok(ItemPlain {
            item_type: local.item_type,
            overview: encode_overview(&ov)?,
            details,
        })
    };
    let writable = local.item_type == item_type
        && item_type.is_known()
        && remote_typed
            .as_ref()
            .is_ok_and(|(o, d)| o.editable() && !d.version.needs_newer_reader());
    if !writable {
        return Ok(MergeOutcome::Conflict {
            item: None,
            copy: copy()?,
            notes: MergeNotes::default(),
        });
    }
    let mut cx = Cx::default();
    let trees = Trees::read(base, local, remote)?;
    cx.local_newer =
        as_u64(get(&trees.local_ov, "updated_at")) > as_u64(get(&trees.remote_ov, "updated_at"));
    let ov = merge_value(
        "overview",
        trees.base_ov.as_ref(),
        Some(&trees.local_ov),
        Some(&trees.remote_ov),
        &mut cx,
    );
    let det = merge_value(
        "details",
        trees.base_det.as_ref(),
        Some(&trees.local_det),
        Some(&trees.remote_det),
        &mut cx,
    );
    let mut notes = MergeNotes {
        kept_trashed: false,
        rotation_aborted: cx.rotation_aborted,
        conflicting_fields: cx.conflicts.clone(),
    };
    notes.kept_trashed = trashed(&trees.remote_ov) && !trashed_opt(trees.base_ov.as_ref());
    let merged = finish(
        item_type,
        ov,
        det,
        &local_det,
        decoy_key.as_ref(),
        keyring.as_ref(),
        &cx,
        now,
    );
    let merged = match merged {
        Ok(m) => m,
        Err(_) => {
            // The result breaks a rule (§5.5 input 5): keep the remote record, local → copy.
            return Ok(MergeOutcome::Conflict {
                item: None,
                copy: copy()?,
                notes,
            });
        }
    };
    if cx.conflicts.is_empty() {
        Ok(MergeOutcome::Merged {
            item: merged,
            notes,
        })
    } else {
        // SPEC-DEVIATION: api.md §5.5 says "remote wins" for a same-field conflict. Only the
        // conflicting fields take the remote value; the other side's other changes stay merged, and
        // the whole local version is kept as the conflict copy, so nothing is lost either way.
        notes.conflicting_fields.sort();
        Ok(MergeOutcome::Conflict {
            item: Some(merged),
            copy: copy()?,
            notes,
        })
    }
}

/// The CBOR trees of the three sides, wiped on drop.
struct Trees {
    base_ov: Option<Value>,
    base_det: Option<Value>,
    local_ov: Value,
    local_det: Value,
    remote_ov: Value,
    remote_det: Value,
}

impl Trees {
    fn read(
        base: Option<&ItemPlain>,
        local: &ItemPlain,
        remote: &ItemPlain,
    ) -> Result<Self, crate::model::ModelError> {
        let parse = |b: &[u8]| -> Result<Value, crate::model::ModelError> {
            ciborium::from_reader(b).map_err(|_| crate::model::ModelError::Malformed)
        };
        Ok(Self {
            base_ov: base.map(|b| parse(&b.overview)).transpose()?,
            base_det: base.map(|b| parse(b.details.expose_secret())).transpose()?,
            local_ov: parse(&local.overview)?,
            local_det: parse(local.details.expose_secret())?,
            remote_ov: parse(&remote.overview)?,
            remote_det: parse(remote.details.expose_secret())?,
        })
    }
}

impl Drop for Trees {
    fn drop(&mut self) {
        for v in [
            self.base_ov.as_mut(),
            self.base_det.as_mut(),
            Some(&mut self.local_ov),
            Some(&mut self.local_det),
            Some(&mut self.remote_ov),
            Some(&mut self.remote_det),
        ]
        .into_iter()
        .flatten()
        {
            wipe(v);
        }
    }
}

/// Zeroes every text and byte string of a CBOR tree (best effort, crypto §11).
fn wipe(v: &mut Value) {
    match v {
        Value::Text(s) => s.zeroize(),
        Value::Bytes(b) => b.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Map(m) => m.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v);
        }),
        _ => {}
    }
}

fn trashed(ov: &Value) -> bool {
    get(ov, "trashed_at").is_some()
}

fn trashed_opt(ov: Option<&Value>) -> bool {
    ov.is_some_and(trashed)
}

fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

#[derive(Default)]
struct Cx {
    /// The local overview's `updated_at` is later than the remote one's (last-writer-wins fields).
    local_newer: bool,
    conflicts: Vec<String>,
    rotation_aborted: bool,
}

/// List element identities (§5.5 input 2), by the list's key and its parent.
/// The identity of one list element (`None` = it has none: no per-element merge).
type IdentityFn = fn(&Value) -> Option<Vec<u8>>;

fn identity(path: &str) -> Option<IdentityFn> {
    let last = path.rsplit('.').next().unwrap_or(path);
    let by = |key: &'static str| -> IdentityFn {
        match key {
            "id" => |e| ident_of(e, &["id"]),
            "attachment_id" => |e| ident_of(e, &["attachment_id"]),
            "credential_id" => |e| ident_of(e, &["credential_id"]),
            "attempt_id" => |e| ident_of(e, &["attempt_id"]),
            "history" => |e| ident_of(e, &["password", "retired_at"]),
            "frame" => |e| ident_of(e, &["origin", "top"]),
            _ => |e| e.as_text().map(|t| casefold_tag(t).into_bytes()),
        }
    };
    Some(match last {
        "custom_fields" => by("id"),
        "attachments" => by("attachment_id"),
        "passkeys" | "passkey_secrets" => by("credential_id"),
        "history" => by("history"),
        "attempts" if path.ends_with("rotation_secret.attempts") => by("attempt_id"),
        "allowed_frame_origins" => by("frame"),
        "field_corrections" => by("id"),
        // F5 (data-model §22.2).
        "fields" if path == "details.fields" => by("id"),
        "tags" => by("tags"),
        // D115: hosts, by element (data-model §22.1).
        "never_save" if path == "overview.never_save" => by("tags"),
        _ => return None,
    })
}

/// The identity bytes of a map element: the CBOR encoding of the named fields.
fn ident_of(e: &Value, keys: &[&str]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for k in keys {
        let v = get(e, k)?;
        ciborium::into_writer(v, &mut out).ok()?;
    }
    Some(out)
}

fn as_u64(v: Option<&Value>) -> Option<u64> {
    v.and_then(Value::as_integer)
        .and_then(|i| u64::try_from(i).ok())
}

/// The `secret` of an `otp` map (`None` without one).
fn otp_secret(v: Option<&Value>) -> Option<&Value> {
    v.and_then(|v| get(v, "secret"))
}

fn merge_value(
    path: &str,
    b: Option<&Value>,
    l: Option<&Value>,
    r: Option<&Value>,
    cx: &mut Cx,
) -> Option<Value> {
    if l == r {
        return l.cloned();
    }
    if l == b {
        return r.cloned();
    }
    if r == b {
        return l.cloned();
    }
    // Both sides changed it, differently.
    let last = path.rsplit('.').next().unwrap_or(path);
    match last {
        "updated_at" => {
            return as_u64(l)
                .max(as_u64(r))
                .map(|n| Value::Integer(n.into()))
                .or_else(|| r.cloned());
        }
        // Who wrote `updated_at` (informational, data-model §2.3): it goes with the newer one. Two
        // devices always differ here, so as an ordinary field it would turn every merge of two
        // devices' edits into a conflict copy.
        "updated_by" if path == "overview.updated_by" => {
            return if cx.local_newer { l } else { r }.cloned();
        }
        "last_used_at" if path.ends_with("passkey_secrets[].last_used_at") => {
            return as_u64(l)
                .max(as_u64(r))
                .map(|n| Value::Integer(n.into()))
                .or_else(|| r.cloned());
        }
        // A label holds no secret: the newer side wins, never a conflict copy (owner 2026-12-19).
        "label" if path == "overview.passkeys[].label" => {
            return if cx.local_newer { l } else { r }.cloned();
        }
        // A seed and its counter belong together (final review L6): when the two sides hold
        // different secrets (one replaced the `otp`, the other stepped the old one), the `otp`
        // merges as one field by the "same field" row; `counter` is `max` only for the same seed.
        "otp" if path == "details.otp" && otp_secret(l) != otp_secret(r) => {
            cx.conflicts.push(path.to_owned());
            return r.cloned();
        }
        "counter" if path.ends_with("otp.counter") => {
            return as_u64(l)
                .max(as_u64(r))
                .map(|n| Value::Integer(n.into()))
                .or_else(|| r.cloned());
        }
        "attempt_count" => {
            let (b0, l0, r0) = (
                as_u64(b).unwrap_or(0),
                as_u64(l).unwrap_or(0),
                as_u64(r).unwrap_or(0),
            );
            let n = b0
                .saturating_add(l0.saturating_sub(b0))
                .saturating_add(r0.saturating_sub(b0));
            return Some(Value::Integer(n.into()));
        }
        // Mirrors are recomputed from the merged details.
        "has_password" | "otp_kind" | "has_candidate" | "attachment_count" | "field_count" => {
            return r.cloned();
        }
        // Set once: `finish` writes the value of `set_once_decoy_key`; never a conflict.
        "hibp_decoy_key" if path == "details.hibp_decoy_key" => return r.cloned(),
        // Set once (D73): `finish` writes the value of `set_once_keyring`; never a conflict.
        "keyring" if path == "overview.keyring" => return r.cloned(),
        "candidate" if path.ends_with("rotation_secret.candidate") => {
            cx.rotation_aborted = true;
            return r.cloned();
        }
        // A login's icon (data-model §2.4) is one field and cosmetic: changed on both sides, the
        // remote wins; removed on one side and changed on the other, the change wins. Never a
        // conflict copy.
        "icon" if path == "overview.icon" => return r.or(l).cloned(),
        _ => {}
    }
    match (l, r) {
        (Some(Value::Map(_)), Some(Value::Map(_))) => {
            let b = b.filter(|v| v.is_map());
            Some(merge_map(path, b, l?, r?, cx))
        }
        (Some(Value::Array(la)), Some(Value::Array(ra))) => {
            if let Some(id) = identity(path) {
                let ba = b.and_then(Value::as_array);
                if let Some(v) = merge_list(path, ba, la, ra, id, cx) {
                    return Some(v);
                }
            }
            cx.conflicts.push(path.to_owned());
            r.cloned()
        }
        _ => {
            cx.conflicts.push(path.to_owned());
            r.cloned()
        }
    }
}

fn merge_map(path: &str, b: Option<&Value>, l: &Value, r: &Value, cx: &mut Cx) -> Value {
    let empty = Vec::new();
    let bm = b.and_then(Value::as_map).unwrap_or(&empty);
    let lm = l.as_map().unwrap_or(&empty);
    let rm = r.as_map().unwrap_or(&empty);
    let find = |m: &'_ [(Value, Value)], k: &Value| -> Option<Value> {
        m.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.clone())
    };
    let mut keys: Vec<Value> = rm.iter().map(|(k, _)| k.clone()).collect();
    for (k, _) in lm.iter().chain(bm.iter()) {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let child = match k.as_text() {
            Some(t) => format!("{path}.{t}"),
            None => format!("{path}.?"),
        };
        let (bv, lv, rv) = (find(bm, &k), find(lm, &k), find(rm, &k));
        if let Some(v) = merge_value(&child, bv.as_ref(), lv.as_ref(), rv.as_ref(), cx) {
            out.push((k, v));
        }
    }
    Value::Map(out)
}

fn merge_list(
    path: &str,
    b: Option<&Vec<Value>>,
    l: &[Value],
    r: &[Value],
    id: IdentityFn,
    cx: &mut Cx,
) -> Option<Value> {
    let index = |list: &[Value]| -> Option<BTreeMap<Vec<u8>, Value>> {
        let mut m = BTreeMap::new();
        for e in list {
            if m.insert(id(e)?, e.clone()).is_some() {
                return None; // duplicate identity: no per-element merge
            }
        }
        Some(m)
    };
    let bi = match b {
        Some(b) => index(b)?,
        None => BTreeMap::new(),
    };
    let li = index(l)?;
    let ri = index(r)?;
    let mut order: Vec<Vec<u8>> = r.iter().filter_map(id).collect();
    for e in l {
        if let Some(k) = id(e)
            && !order.contains(&k)
        {
            order.push(k);
        }
    }
    let child = format!("{path}[]");
    // A passkey deleted on one side stays deleted, whatever the other side changed (api §22).
    let delete_wins = matches!(path, "overview.passkeys" | "details.passkey_secrets");
    let mut out = Vec::new();
    for k in order {
        if delete_wins && bi.contains_key(&k) && !(li.contains_key(&k) && ri.contains_key(&k)) {
            continue;
        }
        if let Some(v) = merge_value(&child, bi.get(&k), li.get(&k), ri.get(&k), cx) {
            out.push(v);
        }
    }
    if path.ends_with("history") {
        // Newest first, cap 100 (data-model §2.4).
        out.sort_by_key(|e| core::cmp::Reverse(as_u64(get(e, "retired_at"))));
        out.truncate(MAX_HISTORY);
    }
    Some(Value::Array(out))
}

/// Re-encodes the merged trees, recomputes the mirrors, adds the `sync_conflict` and
/// `unused_candidate` history entries and runs the invariants (§5.5 inputs 3 and 5).
// The two set-once values (decoy key, D73 binding) ride along separately.
#[allow(clippy::too_many_arguments)]
fn finish(
    item_type: ItemType,
    ov: Option<Value>,
    det: Option<Value>,
    local_det: &Details,
    decoy_key: Option<&SecretKey>,
    keyring: Option<&Value>,
    cx: &Cx,
    now: Ms,
) -> Result<ItemPlain, ()> {
    let (Some(mut ov), Some(mut det)) = (ov, det) else {
        return Err(());
    };
    let mut ob = Vec::new();
    let mut db = zeroize::Zeroizing::new(Vec::new());
    let enc = ciborium::into_writer(&ov, &mut ob).and(ciborium::into_writer(&det, &mut *db));
    wipe(&mut ov);
    wipe(&mut det);
    enc.map_err(|_| ())?;
    let mut o = decode_overview(item_type, &ob).map_err(|_| ())?;
    let mut d = decode_details(item_type, &db).map_err(|_| ())?;
    if let (Some(k), DetailsBody::VaultSettings(s)) = (decoy_key, &mut d.body) {
        s.hibp_decoy_key = Some(k.clone_secret());
    }
    if let OverviewBody::VaultSettings(s) = &mut o.body {
        s.keyring = keyring.cloned();
    }
    o.common.attachment_count = match d.common.attachments.len() {
        0 => None,
        n => Some(n as u64),
    };
    if let (OverviewBody::FormRecipe(ro), DetailsBody::FormRecipe(rd)) = (&mut o.body, &d.body) {
        ro.field_count = rd.fields.len() as u64;
    }
    if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut o.body, &mut d.body) {
        if let DetailsBody::Login(local) = &local_det.body {
            if cx.conflicts.iter().any(|p| p == "details.password")
                && let Some(pw) = &local.password
                && ld
                    .password
                    .as_ref()
                    .is_none_or(|m| m.expose_secret() != pw.expose_secret())
            {
                push_history(&mut ld.history, pw, HistoryReason::SyncConflict, now);
            }
            if cx.rotation_aborted
                && let Some(c) = local
                    .rotation_secret
                    .as_ref()
                    .and_then(|r| r.candidate.as_ref())
                && ld
                    .rotation_secret
                    .as_ref()
                    .and_then(|r| r.candidate.as_ref())
                    .is_none_or(|m| m.password.expose_secret() != c.password.expose_secret())
            {
                push_history(
                    &mut ld.history,
                    &c.password,
                    HistoryReason::UnusedCandidate,
                    now,
                );
            }
        }
        lo.has_password = ld.password.is_some();
        lo.otp_kind = ld.otp.as_ref().map(|o| o.kind.clone());
        if let Some(rot) = &mut lo.rotation {
            rot.has_candidate = ld
                .rotation_secret
                .as_ref()
                .is_some_and(|r| r.candidate.is_some());
        }
        check_login_invariants(lo, ld).map_err(|_| ())?;
    }
    if !attachments_consistent(&o.common, &d.common) {
        return Err(());
    }
    Ok(ItemPlain {
        item_type,
        overview: encode_overview(&o).map_err(|_| ())?,
        details: encode_details(&d).map_err(|_| ())?,
    })
}

/// The D73 `keyring` value a merged `vault_settings` item keeps (data-model §19.1, set once): the
/// remote value if the remote has one, else the local one, else the base one.
fn set_once_keyring(
    base: Option<&ItemPlain>,
    local: &Overview,
    remote: Option<&(Overview, Details)>,
) -> Option<Value> {
    let of = |o: &Overview| match &o.body {
        OverviewBody::VaultSettings(s) => s.keyring.clone(),
        _ => None,
    };
    remote
        .and_then(|(o, _)| of(o))
        .or_else(|| of(local))
        .or_else(|| base.and_then(|b| b.decode().ok()).and_then(|(o, _)| of(&o)))
}

/// The `hibp_decoy_key` a merged `vault_settings` item keeps (data-model §2.9, set once): the remote
/// key if the remote has one, else the local one, else the base one. `None` for other item types or
/// when no side has a key. A base that doesn't decode counts as having no key.
fn set_once_decoy_key(
    base: Option<&ItemPlain>,
    local: &Details,
    remote: Option<&(Overview, Details)>,
) -> Option<SecretKey> {
    let key_of = |d: &Details| match &d.body {
        DetailsBody::VaultSettings(s) => s.hibp_decoy_key.as_ref().map(SecretKey::clone_secret),
        _ => None,
    };
    remote
        .and_then(|(_, d)| key_of(d))
        .or_else(|| key_of(local))
        .or_else(|| {
            base.and_then(|b| b.decode().ok())
                .and_then(|(_, d)| key_of(&d))
        })
}

fn push_history(h: &mut Vec<HistoryEntry>, pw: &SecretString, reason: HistoryReason, now: Ms) {
    if h.iter()
        .any(|e| e.password.expose_secret() == pw.expose_secret())
    {
        return;
    }
    h.insert(
        0,
        HistoryEntry {
            password: pw.clone_secret(),
            retired_at: now,
            reason,
            via: None,
            extra: Default::default(),
        },
    );
    h.truncate(MAX_HISTORY);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AttemptId, Candidate, CommonDetails, CommonOverview, ItemIcon, LoginDetails, LoginOverview,
        Otp, OtpAlg, OtpKind, RotationDetails, RotationOverview, RotationReason, RotationState,
        StoredIcon, SubStep, UrlEntry, VaultSettingsDetails, VaultSettingsOverview,
    };

    fn login(title: &str, user: &str, pw: Option<&str>, tags: &[&str], updated: Ms) -> ItemPlain {
        let mut common = CommonOverview::new(title, 1_000);
        common.updated_at = updated;
        common.tags = tags.iter().map(|t| (*t).to_owned()).collect();
        let ov = Overview::new(
            common,
            OverviewBody::Login(LoginOverview {
                urls: vec![UrlEntry::web("https://example.test")],
                username: Some(user.into()),
                has_password: pw.is_some(),
                ..LoginOverview::default()
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::Login(LoginDetails {
                password: pw.map(SecretString::from_str_copy),
                ..LoginDetails::default()
            }),
        );
        ItemPlain::from_parts(&ov, &det).unwrap()
    }

    fn id() -> ItemId {
        ItemId::from_bytes([7; 16])
    }

    fn parts(p: &ItemPlain) -> (Overview, LoginOverview, LoginDetails) {
        let (o, d) = p.decode().unwrap();
        let OverviewBody::Login(lo) = o.body.clone() else {
            panic!("login")
        };
        let DetailsBody::Login(ld) = d.body else {
            panic!("login")
        };
        (o, lo, ld)
    }

    #[test]
    fn different_fields_merge_both() {
        let base = login("Mail", "alex", Some("pw1"), &[], 1_000);
        let local = login("Mail (work)", "alex", Some("pw1"), &[], 2_000);
        let remote = login("Mail", "alex", Some("pw2"), &[], 3_000);
        let MergeOutcome::Merged { item, notes } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        assert!(notes.conflicting_fields.is_empty());
        let (o, _, d) = parts(&item);
        assert_eq!(o.common.title, "Mail (work)");
        assert_eq!(d.password.unwrap().expose_secret(), "pw2");
        assert_eq!(o.common.updated_at, 3_000, "the newer updated_at");
    }

    #[test]
    fn two_devices_never_conflict_on_who_wrote_last() {
        use crate::encoding::DeviceId;
        let by = |title: &str, pw: &str, at: u64, dev: u8| {
            let (mut o, d) = login(title, "alex", Some(pw), &[], at).decode().unwrap();
            o.common.updated_by = Some(DeviceId::from_bytes([dev; 16]));
            ItemPlain::from_parts(&o, &d).unwrap()
        };
        let base = by("Mail", "pw1", 1_000, 1);
        for (l_at, r_at, want) in [(2_000, 3_000, 3), (3_000, 2_000, 2)] {
            let MergeOutcome::Merged { item, notes } = merge_item(
                Some(&base),
                &by("Mail (work)", "pw1", l_at, 2),
                &by("Mail", "pw2", r_at, 3),
                id(),
                5_000,
            )
            .unwrap() else {
                panic!("clean merge")
            };
            assert!(notes.conflicting_fields.is_empty());
            let (o, _, d) = parts(&item);
            assert_eq!(o.common.title, "Mail (work)");
            assert_eq!(d.password.unwrap().expose_secret(), "pw2");
            assert_eq!(o.common.updated_at, 3_000);
            assert_eq!(o.common.updated_by, Some(DeviceId::from_bytes([want; 16])));
        }
    }

    #[test]
    fn same_field_conflict_keeps_remote_and_makes_a_copy() {
        let base = login("Mail", "alex", Some("pw1"), &[], 1_000);
        let local = login("Mail", "alex", Some("pw-local"), &[], 2_000);
        let remote = login("Mail", "alex", Some("pw-remote"), &[], 3_000);
        let MergeOutcome::Conflict { item, copy, notes } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        assert_eq!(
            notes.conflicting_fields,
            vec!["details.password".to_owned()]
        );
        let (_, _, d) = parts(&item.unwrap());
        assert_eq!(d.password.unwrap().expose_secret(), "pw-remote");
        assert_eq!(d.history[0].password.expose_secret(), "pw-local");
        assert_eq!(d.history[0].reason, HistoryReason::SyncConflict);
        let (o, _, cd) = parts(&copy);
        assert_eq!(o.common.conflict_of, Some(id()));
        assert_eq!(cd.password.unwrap().expose_secret(), "pw-local");
    }

    #[test]
    fn tags_union_and_hotp_counter_max() {
        let mk = |tags: &[&str], counter: u64| {
            let mut p = login("T", "u", Some("pw"), tags, 1_000);
            let (mut o, mut d) = p.decode().unwrap();
            if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut o.body, &mut d.body) {
                ld.otp = Some(Otp {
                    kind: OtpKind::Hotp,
                    secret: SecretBytes::from_slice(&[1; 20]),
                    alg: OtpAlg::Sha1,
                    digits: 6,
                    period: None,
                    counter: Some(counter),
                    issuer: None,
                    label: None,
                    extra: Default::default(),
                });
                lo.otp_kind = Some(OtpKind::Hotp);
            }
            p = ItemPlain::from_parts(&o, &d).unwrap();
            p
        };
        let base = mk(&["a"], 5);
        let local = mk(&["a", "b"], 9);
        let remote = mk(&["a", "c"], 7);
        let MergeOutcome::Merged { item, .. } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        let (o, lo, d) = parts(&item);
        assert_eq!(o.common.tags, vec!["a", "c", "b"]);
        assert_eq!(d.otp.unwrap().counter, Some(9));
        assert_eq!(lo.otp_kind, Some(OtpKind::Hotp));
    }

    fn with_otp(secret: u8, kind: OtpKind, counter: Option<u64>) -> ItemPlain {
        let p = login("T", "u", Some("pw"), &[], 1_000);
        let (mut o, mut d) = p.decode().unwrap();
        if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut o.body, &mut d.body) {
            ld.otp = Some(Otp {
                kind: kind.clone(),
                secret: SecretBytes::from_slice(&[secret; 20]),
                alg: OtpAlg::Sha1,
                digits: 6,
                period: (kind == OtpKind::Totp).then_some(30),
                counter,
                issuer: None,
                label: None,
                extra: Default::default(),
            });
            lo.otp_kind = Some(kind);
        }
        ItemPlain::from_parts(&o, &d).unwrap()
    }

    /// Final review L6: a replaced `otp` (new seed) against an HOTP step of the old one never mixes
    /// the new seed with the old counter; the `otp` is one field then (remote wins, conflict copy).
    #[test]
    fn an_otp_replace_against_an_hotp_step_merges_the_otp_as_one_unit() {
        let base = with_otp(1, OtpKind::Hotp, Some(5));
        let stepped = with_otp(1, OtpKind::Hotp, Some(6));
        let replaced = with_otp(2, OtpKind::Hotp, Some(0));
        // Local replace, remote step: the remote otp whole (old seed, counter 6).
        let MergeOutcome::Conflict { item, copy, notes } =
            merge_item(Some(&base), &replaced, &stepped, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        assert_eq!(notes.conflicting_fields, vec!["details.otp".to_owned()]);
        let (_, _, d) = parts(&item.unwrap());
        let otp = d.otp.unwrap();
        assert_eq!(otp.secret.expose_secret(), &[1; 20]);
        assert_eq!(otp.counter, Some(6));
        let (_, clo, cd) = parts(&copy);
        assert!(cd.otp.is_none(), "D112: no HOTP seed in a conflict copy");
        assert_eq!(clo.otp_kind, None);
        // Local step, remote replace: the replacement whole, not max(6, 0) on the new seed.
        let MergeOutcome::Conflict { item, .. } =
            merge_item(Some(&base), &stepped, &replaced, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        let (_, lo, d) = parts(&item.unwrap());
        let otp = d.otp.unwrap();
        assert_eq!(otp.secret.expose_secret(), &[2; 20]);
        assert_eq!(otp.counter, Some(0), "no counter from the other seed");
        assert_eq!(lo.otp_kind, Some(OtpKind::Hotp));
        // A replace by a TOTP against a step: the TOTP whole, no stray counter.
        let totp = with_otp(3, OtpKind::Totp, None);
        let MergeOutcome::Conflict { item, .. } =
            merge_item(Some(&base), &stepped, &totp, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        let (_, lo, d) = parts(&item.unwrap());
        let otp = d.otp.unwrap();
        assert_eq!((otp.kind, otp.counter), (OtpKind::Totp, None));
        assert_eq!(lo.otp_kind, Some(OtpKind::Totp));
        // Both stepped the same seed: max, no conflict.
        let seven = with_otp(1, OtpKind::Hotp, Some(7));
        let MergeOutcome::Merged { item, notes } =
            merge_item(Some(&base), &seven, &stepped, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        assert!(notes.conflicting_fields.is_empty());
        assert_eq!(parts(&item).2.otp.unwrap().counter, Some(7));
        // Only one side changed the otp (a replace): taken as it is.
        let MergeOutcome::Merged { item, .. } =
            merge_item(Some(&base), &base, &replaced, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        assert_eq!(parts(&item).2.otp.unwrap().secret.expose_secret(), &[2; 20]);
    }

    #[test]
    fn remote_trash_is_kept_with_the_edit() {
        let base = login("Mail", "alex", Some("pw1"), &[], 1_000);
        let local = login("Mail (edited)", "alex", Some("pw1"), &[], 2_000);
        let mut remote = login("Mail", "alex", Some("pw1"), &[], 3_000);
        let (mut o, d) = remote.decode().unwrap();
        o.common.trashed_at = Some(3_000);
        remote = ItemPlain::from_parts(&o, &d).unwrap();
        let MergeOutcome::Merged { item, notes } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        assert!(notes.kept_trashed);
        let (o, _, _) = parts(&item);
        assert_eq!(o.common.title, "Mail (edited)");
        assert_eq!(o.common.trashed_at, Some(3_000));
    }

    #[test]
    fn unknown_keys_merge_per_key() {
        let base = login("T", "u", Some("pw"), &[], 1_000);
        let with_extra = |p: &ItemPlain, k: &str, v: u64| {
            let mut tree: Value = ciborium::from_reader(&p.overview[..]).unwrap();
            if let Value::Map(m) = &mut tree {
                m.push((Value::Text(k.into()), Value::Integer(v.into())));
            }
            let mut out = Vec::new();
            ciborium::into_writer(&tree, &mut out).unwrap();
            ItemPlain {
                item_type: p.item_type,
                overview: out,
                details: p.details.clone_secret(),
            }
        };
        let local = with_extra(&base, "future_a", 1);
        let remote = with_extra(&base, "future_b", 2);
        let MergeOutcome::Merged { item, .. } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        let tree: Value = ciborium::from_reader(&item.overview[..]).unwrap();
        assert!(get(&tree, "future_a").is_some() && get(&tree, "future_b").is_some());
    }

    /// A login in the queue: `state` / `sub_step`, with or without a saved candidate.
    fn queued(state: RotationState, sub_step: Option<SubStep>, candidate: bool) -> ItemPlain {
        let p = login("Bank", "alex", Some("synthetic-old"), &[], 1_000);
        let (mut o, mut d) = p.decode().unwrap();
        if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut o.body, &mut d.body) {
            let mut r = RotationOverview::queued(vec![RotationReason::Manual]);
            r.state = state;
            r.sub_step = sub_step;
            r.has_candidate = candidate;
            lo.rotation = Some(r);
            ld.rotation_secret = Some(RotationDetails {
                candidate: candidate.then(|| Candidate {
                    password: SecretString::from_str_copy("synthetic-candidate"),
                    generated_at: 2_000,
                    attempt_id: AttemptId::from_bytes([1; 16]),
                    origin: "https://example.test".into(),
                    extra: Default::default(),
                }),
                ..RotationDetails::default()
            });
        }
        ItemPlain::from_parts(&o, &d).unwrap()
    }

    #[test]
    fn stray_candidate_is_not_merged() {
        // Base: in_progress, no candidate. The phone saves a candidate; the laptop meanwhile
        // abandons (→ pending) or confirms another way (→ rotated). Merging per field would keep the
        // remote state and the local candidate; that breaks `has_candidate ⇒ in_progress`, so the
        // remote record stays and the phone's version becomes the conflict copy.
        let base = queued(RotationState::InProgress, Some(SubStep::SigningIn), false);
        let local = queued(
            RotationState::InProgress,
            Some(SubStep::CandidateSaved),
            true,
        );
        for remote_state in [RotationState::Pending, RotationState::Rotated] {
            let remote = queued(remote_state.clone(), None, false);
            let MergeOutcome::Conflict { item, copy, .. } =
                merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
            else {
                panic!("{remote_state:?}: not merged")
            };
            assert!(item.is_none(), "remote kept byte for byte");
            let (o, lo, ld) = parts(&copy);
            assert_eq!(o.common.conflict_of, Some(id()));
            check_login_invariants(&lo, &ld).unwrap();
            let r = lo.rotation.unwrap();
            assert_eq!(r.state, RotationState::InProgress);
            assert!(r.has_candidate);
        }
    }

    fn settings(title: &str, key: Option<u8>) -> ItemPlain {
        let ov = Overview::new(
            CommonOverview::new(title, 1_000),
            OverviewBody::VaultSettings(VaultSettingsOverview::default()),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::VaultSettings(VaultSettingsDetails {
                hibp_decoy_key: key.map(|b| SecretKey::from_array([b; 32])),
            }),
        );
        ItemPlain::from_parts(&ov, &det).unwrap()
    }

    fn key_of(p: &ItemPlain) -> Option<u8> {
        match p.decode().unwrap().1.body {
            DetailsBody::VaultSettings(s) => s.hibp_decoy_key.map(|k| k.expose_secret()[0]),
            _ => panic!("vault_settings"),
        }
    }

    fn ring(title: &str, b: Option<crate::model::KeyringBinding>) -> ItemPlain {
        let ov = Overview::new(
            CommonOverview::new(title, 1_000),
            OverviewBody::VaultSettings(VaultSettingsOverview {
                keyring: b.and_then(crate::model::KeyringBinding::to_value),
                ..VaultSettingsOverview::default()
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::VaultSettings(VaultSettingsDetails::default()),
        );
        ItemPlain::from_parts(&ov, &det).unwrap()
    }

    fn ring_of(p: &ItemPlain) -> Option<crate::model::KeyringBinding> {
        match p.decode().unwrap().0.body {
            OverviewBody::VaultSettings(s) => s.keyring_binding(),
            _ => panic!("vault_settings"),
        }
    }

    #[test]
    fn keyring_binding_is_set_once() {
        use crate::encoding::DeviceId;
        use crate::model::KeyringBinding as B;
        let a = B::Device(DeviceId::from_bytes([1; 16]));
        let b = B::Device(DeviceId::from_bytes([2; 16]));
        // Two devices claim a legacy vault at once: the remote (first-written) claim wins, clean.
        let base = ring("Keyring", None);
        let MergeOutcome::Merged { item, notes } = merge_item(
            Some(&base),
            &ring("Keyring", Some(b)),
            &ring("Keyring", Some(a)),
            id(),
            5_000,
        )
        .unwrap() else {
            panic!("clean merge")
        };
        assert!(notes.conflicting_fields.is_empty(), "{notes:?}");
        assert_eq!(ring_of(&item), Some(a));
        // A local change or removal of an existing binding is dropped.
        let base = ring("Keyring – A", Some(a));
        for local in [
            ring("Keyring – A", Some(B::Shared)),
            ring("Keyring – A", None),
        ] {
            let MergeOutcome::Merged { item, .. } = merge_item(
                Some(&base),
                &local,
                &ring("Keyring – A2", Some(a)),
                id(),
                5_000,
            )
            .unwrap() else {
                panic!("clean merge")
            };
            assert_eq!(ring_of(&item), Some(a));
        }
        // Another field conflicts: the copy carries the item's binding.
        let MergeOutcome::Conflict { item, copy, .. } = merge_item(
            Some(&ring("Keyring", None)),
            &ring("Mine", Some(b)),
            &ring("Theirs", Some(a)),
            id(),
            5_000,
        )
        .unwrap() else {
            panic!("title conflict")
        };
        assert_eq!(item.as_ref().map(ring_of), Some(Some(a)));
        assert_eq!(ring_of(&copy), Some(a));
    }

    fn never(title: &str, hosts: Option<&[&str]>) -> ItemPlain {
        let ov = Overview::new(
            CommonOverview::new(title, 1_000),
            OverviewBody::VaultSettings(VaultSettingsOverview {
                never_save: hosts
                    .map(|h| Value::Array(h.iter().map(|x| Value::Text((*x).into())).collect())),
                ..VaultSettingsOverview::default()
            }),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::VaultSettings(VaultSettingsDetails::default()),
        );
        ItemPlain::from_parts(&ov, &det).unwrap()
    }

    #[test]
    fn never_save_hosts_merge_one_by_one() {
        // D115: two devices change the list from the same base; both changes stay, no copy.
        for (base, local, remote, want) in [
            (
                Some(&["a.test"][..]),
                &["a.test", "b.test"][..],
                &["a.test", "c.test"][..],
                &["a.test", "b.test", "c.test"][..],
            ),
            (
                Some(&["a.test"][..]),
                &[][..],
                &["a.test", "c.test"][..],
                &["c.test"][..],
            ),
            (
                None,
                &["a.test"][..],
                &["b.test"][..],
                &["a.test", "b.test"][..],
            ),
        ] {
            let MergeOutcome::Merged { item, notes } = merge_item(
                Some(&never("Personal", base)),
                &never("Personal", Some(local)),
                &never("Personal", Some(remote)),
                id(),
                5_000,
            )
            .unwrap() else {
                panic!("clean merge of {base:?} {local:?} {remote:?}")
            };
            assert!(notes.conflicting_fields.is_empty(), "{notes:?}");
            let OverviewBody::VaultSettings(s) = item.decode().unwrap().0.body else {
                panic!("vault_settings")
            };
            let mut got = s.never_save_hosts();
            got.sort_unstable();
            assert_eq!(got, want);
        }
    }

    fn recipe(rows: &[(u8, &str)]) -> ItemPlain {
        use crate::formfill::FieldAnchor;
        use crate::model::{
            FormRecipeDetails, FormRecipeOverview, RecipeField, RecipeFieldEntry, RecipeFieldId,
            RecipeValue,
        };
        let ov = Overview::new(
            CommonOverview::new("Form", 1_000),
            OverviewBody::FormRecipe(FormRecipeOverview {
                site: Some("shop.test".into()),
                field_count: rows.len() as u64,
            }),
        );
        let fields = rows
            .iter()
            .map(|(id, v)| {
                RecipeFieldEntry::Valid(RecipeField {
                    id: RecipeFieldId::from_bytes([*id; 16]),
                    field: FieldAnchor {
                        label: format!("field {id}"),
                        count: 9,
                        ..FieldAnchor::default()
                    },
                    field_extra: Default::default(),
                    value: RecipeValue::Text(SecretString::from_str_copy(v)),
                    extra: Default::default(),
                })
            })
            .collect();
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::FormRecipe(FormRecipeDetails { fields }),
        );
        ItemPlain::from_parts(&ov, &det).unwrap()
    }

    /// F5: two devices change different rows of a recipe; both changes stay and the count follows.
    #[test]
    fn recipe_rows_merge_one_by_one() {
        use crate::model::RecipeValue;
        let base = recipe(&[(1, "a"), (2, "b"), (3, "c")]);
        let local = recipe(&[(1, "a2"), (2, "b"), (3, "c")]);
        let remote = recipe(&[(1, "a"), (3, "c")]);
        let MergeOutcome::Merged { item, notes } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("clean merge")
        };
        assert!(notes.conflicting_fields.is_empty(), "{notes:?}");
        let (o, d) = item.decode().unwrap();
        let (OverviewBody::FormRecipe(o), DetailsBody::FormRecipe(d)) = (o.body, d.body) else {
            panic!("form_recipe")
        };
        let got: Vec<(u8, String)> = d
            .valid()
            .map(|f| {
                let RecipeValue::Text(t) = &f.value else {
                    panic!("text")
                };
                (f.id.as_bytes()[0], t.expose_secret().to_owned())
            })
            .collect();
        assert_eq!(got, [(1, "a2".to_owned()), (3, "c".to_owned())]);
        assert_eq!(o.field_count, 2);
    }

    #[test]
    fn keyring_binding_values() {
        use crate::encoding::DeviceId;
        use crate::model::KeyringBinding as B;
        let d = B::Device(DeviceId::from_bytes([7; 16]));
        for b in [d, B::Shared] {
            assert_eq!(B::from_value(&b.to_value().unwrap()), b);
        }
        assert_eq!(B::from_value(&Value::Text("other".into())), B::Other);
        assert_eq!(B::from_value(&Value::Integer(1.into())), B::Other);
        assert_eq!(
            B::from_value(&Value::Map(vec![(
                Value::Text("device".into()),
                Value::Bytes(vec![1; 15])
            )])),
            B::Other
        );
        // Round trip through the item encoding, verbatim.
        let p = ring("Keyring – X", Some(d));
        assert_eq!(ring_of(&p), Some(d));
    }

    #[test]
    fn decoy_key_is_set_once() {
        // Two devices add a key to a vault that had none: the remote key wins, no conflict.
        let base = settings("Personal", None);
        let MergeOutcome::Merged { item, notes } = merge_item(
            Some(&base),
            &settings("Personal", Some(0xbb)),
            &settings("Personal", Some(0xaa)),
            id(),
            5_000,
        )
        .unwrap() else {
            panic!("clean merge")
        };
        assert!(notes.conflicting_fields.is_empty());
        assert_eq!(key_of(&item), Some(0xaa));

        // A local change of an existing key is dropped, even when it is the only change.
        let base = settings("Personal", Some(0xaa));
        let MergeOutcome::Merged { item, .. } = merge_item(
            Some(&base),
            &settings("Personal", Some(0xbb)),
            &settings("Personal (renamed)", Some(0xaa)),
            id(),
            5_000,
        )
        .unwrap() else {
            panic!("clean merge")
        };
        assert_eq!(key_of(&item), Some(0xaa));
        // A key removed on one side comes back.
        let MergeOutcome::Merged { item, .. } = merge_item(
            Some(&base),
            &settings("Personal (renamed)", Some(0xaa)),
            &settings("Personal", None),
            id(),
            5_000,
        )
        .unwrap() else {
            panic!("clean merge")
        };
        assert_eq!(key_of(&item), Some(0xaa));

        // Another field conflicts: the copy carries the item's key, never the losing one.
        let MergeOutcome::Conflict { item, copy, notes } = merge_item(
            Some(&settings("Personal", None)),
            &settings("Mine", Some(0xbb)),
            &settings("Theirs", Some(0xaa)),
            id(),
            5_000,
        )
        .unwrap() else {
            panic!("conflict")
        };
        assert_eq!(notes.conflicting_fields, vec!["overview.title".to_owned()]);
        assert_eq!(key_of(&item.unwrap()), Some(0xaa));
        assert_eq!(key_of(&copy), Some(0xaa));
        assert_eq!(copy.decode().unwrap().0.common.title, "Mine");
    }

    fn with_icon(p: &ItemPlain, seed: Option<u8>) -> ItemPlain {
        let (mut o, d) = p.decode().unwrap();
        if let OverviewBody::Login(lo) = &mut o.body {
            lo.icon = seed.map(|b| {
                let px: Vec<u8> = (0..16 * 16).flat_map(|_| [b, 0, 0, 255]).collect();
                let mut raw = Vec::new();
                let mut enc = png::Encoder::new(&mut raw, 16, 16);
                enc.set_color(png::ColorType::Rgba);
                enc.set_depth(png::BitDepth::Eight);
                let mut w = enc.write_header().unwrap();
                w.write_image_data(&px).unwrap();
                w.finish().unwrap();
                StoredIcon::Valid(ItemIcon {
                    png: crate::icon::normalize_png(&raw).unwrap(),
                    host: "example.test".into(),
                    captured_at: u64::from(b),
                    extra: Default::default(),
                })
            });
        }
        ItemPlain::from_parts(&o, &d).unwrap()
    }

    fn icon_seed(p: &ItemPlain) -> Option<u64> {
        let (_, lo, _) = parts(p);
        lo.valid_icon().map(|i| i.captured_at)
    }

    #[test]
    fn icon_never_conflicts() {
        let plain = login("Mail", "alex", Some("pw1"), &[], 1_000);
        let merged = |b: Option<u8>, l: Option<u8>, r: Option<u8>| {
            let (base, local, remote) = (
                with_icon(&plain, b),
                with_icon(&plain, l),
                with_icon(&plain, r),
            );
            match merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap() {
                MergeOutcome::Merged { item, notes } => {
                    assert!(notes.conflicting_fields.is_empty());
                    icon_seed(&item)
                }
                MergeOutcome::Conflict { .. } => panic!("icon made a conflict"),
            }
        };
        // Both changed, differently: the remote wins, no copy.
        assert_eq!(merged(Some(1), Some(2), Some(3)), Some(3));
        assert_eq!(merged(None, Some(2), Some(3)), Some(3));
        // Removed on one side, changed on the other: the change wins.
        assert_eq!(merged(Some(1), None, Some(3)), Some(3));
        assert_eq!(merged(Some(1), Some(2), None), Some(2));
        // One side only.
        assert_eq!(merged(Some(1), Some(2), Some(1)), Some(2));
        assert_eq!(merged(Some(1), Some(1), None), None);
        assert_eq!(merged(None, None, Some(3)), Some(3));

        // With a real conflict elsewhere, the icon still follows its own rule and the copy keeps
        // the local icon.
        let base = with_icon(&plain, Some(1));
        let local = with_icon(&login("Mail", "alex", Some("pw-l"), &[], 2_000), Some(2));
        let remote = with_icon(&login("Mail", "alex", Some("pw-r"), &[], 3_000), Some(3));
        let MergeOutcome::Conflict { item, copy, notes } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("password conflict")
        };
        assert_eq!(
            notes.conflicting_fields,
            vec!["details.password".to_owned()]
        );
        assert_eq!(icon_seed(&item.unwrap()), Some(3));
        assert_eq!(icon_seed(&copy), Some(2));
    }

    /// A login with passkeys `(credential id byte, label, last_used_at)`.
    fn with_passkeys(keys: &[(u8, Option<&str>, Option<Ms>)]) -> ItemPlain {
        let p = login("P", "u", Some("pw"), &[], 1_000);
        let (mut o, mut d) = p.decode().unwrap();
        if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut o.body, &mut d.body) {
            for &(c, label, used) in keys {
                lo.passkeys.push(crate::model::PasskeyRef {
                    credential_id: vec![c; 16],
                    rp_id: "example.test".into(),
                    user_handle: vec![c; 8],
                    user_name: "u".into(),
                    user_display_name: None,
                    created_at: 1_000,
                    label: label.map(str::to_owned),
                    extra: Default::default(),
                });
                ld.passkey_secrets.push(crate::model::PasskeySecret {
                    credential_id: vec![c; 16],
                    alg: -7,
                    private_key: SecretBytes::from_slice(&[c; 32]),
                    sign_count: 0,
                    backup_eligible: true,
                    backup_state: true,
                    last_used_at: used,
                    extra: Default::default(),
                });
            }
        }
        ItemPlain::from_parts(&o, &d).unwrap()
    }

    fn passkey_state(p: &ItemPlain) -> Vec<(u8, Option<String>, Option<Ms>)> {
        let (_, lo, ld) = parts(p);
        assert!(crate::model::passkeys_consistent(&lo, &ld), "set rule");
        lo.passkeys
            .iter()
            .map(|r| {
                let s = ld
                    .passkey_secrets
                    .iter()
                    .find(|s| s.credential_id == r.credential_id)
                    .unwrap();
                (r.credential_id[0], r.label.clone(), s.last_used_at)
            })
            .collect()
    }

    fn merged(base: &ItemPlain, local: &ItemPlain, remote: &ItemPlain) -> ItemPlain {
        match merge_item(Some(base), local, remote, id(), 5_000).unwrap() {
            MergeOutcome::Merged { item, .. } => item,
            other => panic!("clean merge expected: {other:?}"),
        }
    }

    #[test]
    fn passkey_delete_wins_over_rename_and_use() {
        let base = with_passkeys(&[(1, None, None), (2, None, None)]);
        let deleted = with_passkeys(&[(2, None, None)]);
        let renamed = with_passkeys(&[(1, Some("work"), None), (2, None, None)]);
        let used = with_passkeys(&[(1, None, Some(86_400_000)), (2, None, None)]);
        let both = with_passkeys(&[(1, Some("work"), Some(86_400_000)), (2, None, None)]);
        for other in [&renamed, &used, &both] {
            // Either side may be the one that deleted.
            assert_eq!(
                passkey_state(&merged(&base, &deleted, other)),
                vec![(2, None, None)]
            );
            assert_eq!(
                passkey_state(&merged(&base, other, &deleted)),
                vec![(2, None, None)]
            );
        }
        // A delete and no change on the other side: removed (plain three-way rule).
        assert_eq!(
            passkey_state(&merged(&base, &deleted, &base)),
            vec![(2, None, None)]
        );
        // An add on one side next to a delete on the other: both apply.
        let added = with_passkeys(&[(1, None, None), (2, None, None), (3, None, None)]);
        assert_eq!(
            passkey_state(&merged(&base, &deleted, &added)),
            vec![(2, None, None), (3, None, None)]
        );
    }

    /// Sets the password of `p` (a conflicting field next to the passkey or code change).
    fn with_password(p: ItemPlain, pw: &str) -> ItemPlain {
        let (o, mut d) = p.decode().unwrap();
        if let DetailsBody::Login(ld) = &mut d.body {
            ld.password = Some(SecretString::from_str_copy(pw));
        }
        ItemPlain::from_parts(&o, &d).unwrap()
    }

    /// D112: a passkey deleted on one side and a conflicting field on the other: the merged item
    /// has the delete, and the conflict copy (the local version) holds no passkey key at all.
    #[test]
    fn a_conflict_copy_holds_no_passkey_key() {
        let base = with_passkeys(&[(1, None, None), (2, None, None)]);
        let remote = with_password(with_passkeys(&[(2, None, None)]), "pw-remote");
        let local = with_password(
            with_passkeys(&[(1, Some("work"), None), (2, None, None), (3, None, None)]),
            "pw-local",
        );
        let MergeOutcome::Conflict { item, copy, notes } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        assert_eq!(
            notes.conflicting_fields,
            vec!["details.password".to_owned()]
        );
        // The merged item: the delete wins, the local add stays, each key once.
        assert_eq!(
            passkey_state(&item.unwrap()),
            vec![(2, None, None), (3, None, None)]
        );
        let (_, lo, ld) = parts(&copy);
        assert!(lo.passkeys.is_empty() && ld.passkey_secrets.is_empty());
        assert_eq!(
            ld.password.unwrap().expose_secret(),
            "pw-local",
            "the rest is kept"
        );
        // No private key's bytes anywhere in the copy's payload.
        for c in [1u8, 2, 3] {
            assert!(
                !copy
                    .details
                    .expose_secret()
                    .windows(32)
                    .any(|w| w == [c; 32])
            );
        }
    }

    /// D112: an HOTP login in a conflict: the copy has no `otp` (seed and counter stay only in the
    /// merged item); a TOTP `otp` is kept in the copy.
    #[test]
    fn a_conflict_copy_holds_no_hotp_seed() {
        let base = with_password(with_otp(1, OtpKind::Hotp, Some(5)), "pw1");
        let local = with_password(with_otp(1, OtpKind::Hotp, Some(6)), "pw-local");
        let remote = with_password(with_otp(1, OtpKind::Hotp, Some(5)), "pw-remote");
        let MergeOutcome::Conflict { item, copy, .. } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        assert_eq!(parts(&item.unwrap()).2.otp.unwrap().counter, Some(6));
        let (_, lo, ld) = parts(&copy);
        assert!(ld.otp.is_none() && lo.otp_kind.is_none());
        assert!(
            !copy
                .details
                .expose_secret()
                .windows(20)
                .any(|w| w == [1; 20])
        );
        let base = with_password(with_otp(1, OtpKind::Totp, None), "pw1");
        let local = with_password(with_otp(1, OtpKind::Totp, None), "pw-local");
        let remote = with_password(with_otp(1, OtpKind::Totp, None), "pw-remote");
        let MergeOutcome::Conflict { copy, .. } =
            merge_item(Some(&base), &local, &remote, id(), 5_000).unwrap()
        else {
            panic!("conflict")
        };
        assert!(parts(&copy).2.otp.is_some(), "TOTP stays");
    }

    #[test]
    fn passkey_last_used_is_max_and_label_follows_same_field() {
        let base = with_passkeys(&[(1, None, Some(86_400_000))]);
        let l = with_passkeys(&[(1, Some("a"), Some(3 * 86_400_000))]);
        let r = with_passkeys(&[(1, None, Some(2 * 86_400_000))]);
        assert_eq!(
            passkey_state(&merged(&base, &l, &r)),
            vec![(1, Some("a".into()), Some(3 * 86_400_000))]
        );
        assert_eq!(
            passkey_state(&merged(&base, &r, &l)),
            vec![(1, Some("a".into()), Some(3 * 86_400_000))]
        );
        // A rename on both sides: the newer label, no conflict copy, the private key once.
        let at = |p: ItemPlain, t: Ms| {
            let (mut o, d) = p.decode().unwrap();
            o.common.updated_at = t;
            ItemPlain::from_parts(&o, &d).unwrap()
        };
        let la = at(with_passkeys(&[(1, Some("mine"), Some(86_400_000))]), 4_000);
        let ra = at(
            with_passkeys(&[(1, Some("theirs"), Some(86_400_000))]),
            3_000,
        );
        for (l, r, want) in [(&la, &ra, "mine"), (&ra, &la, "mine")] {
            let item = merged(&base, l, r);
            assert_eq!(
                passkey_state(&item),
                vec![(1, Some(want.into()), Some(86_400_000))]
            );
            let (_, _, ld) = parts(&item);
            assert_eq!(ld.passkey_secrets.len(), 1);
        }
        // Same time: the remote side.
        let lb = at(with_passkeys(&[(1, Some("mine"), None)]), 3_000);
        assert_eq!(
            passkey_state(&merged(&base, &lb, &ra))[0].1.as_deref(),
            Some("theirs")
        );
    }
}
