//! The signed account policy (install-policy.md §5, data-model.md §20.1): the `account_policy` map in
//! the overview part of the personal vault's `vault_settings` item.
//!
//! ```cddl
//! ? account_policy: {
//!     v: 1,
//!     ? security_mode: "keyed" / "keyless",
//!     ? mode_since_ms: uint,
//!     ? mp_min_bits: uint .ge 80,
//!     ? mp_max_age_s: uint, ? idle_lock_s: uint, ? clipboard_clear_s: uint, ? mobile_bg_lock_s: uint,
//!     ? pin_min: uint, ? pin_tries: uint,
//!     ? approval: "touch" / "touch_or_biometric",
//!     ? quick_unlock: "all" / "mobile_only" / "none",
//!     ? keyring_until_reboot: "forbid", ? persistent_quick_unlock: "forbid", ? ssh_session_confirm: "forbid",
//!     ? features_off: [* ("ssh_agent" / "passkeys" / "fill_cards_ids" / "paste")],
//!     ? loosened_by_action: bstr .size 16,
//!     ? revision: uint,                 ; +1 per write (orchestrator 2026-11-25, IP-1 Q3)
//!     ? prev_hash: bstr .size 32,       ; record_hash of the predecessor
//!   }
//! ```
//!
//! **Revision chain** (orchestrator decision 2026-11-25, IP-1 Q3, owner to confirm): the device
//! remembers the last record it accepted ([`RememberedPolicy`]: revision, [`record_hash`], values)
//! next to its HWMs. A new record must have a higher revision (rollback refused); at exactly +1 its
//! `prev_hash` must be the remembered hash; every field looser than the remembered **values** needs
//! `loosened_by_action` evidence ([`AccountPolicy::check_update`]).
//!
//! [`record_hash`]: AccountPolicy::record_hash
//!
//! Parsing is tolerant per field: a malformed field is dropped (and named in
//! [`AccountPolicy::malformed_fields`]), unknown keys are kept and written back unchanged
//! (data-model.md §1.2 rule 7). Every field can only tighten the compiled anchors
//! ([`super::effective`]), except `security_mode = keyless`, which is why its changes, like every
//! loosening of an earlier record, are checked with [`AccountPolicy::check_loosening`].

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use sha2::{Digest, Sha256};

use super::{Approval, QuickUnlock};

/// The account's security mode as the owner's device recorded it (crypto §26.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityMode {
    /// At least one security key.
    Keyed,
    /// No security key (crypto §26).
    Keyless,
}

impl SecurityMode {
    /// The record word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keyed => "keyed",
            Self::Keyless => "keyless",
        }
    }
}

/// A C feature the record can switch off (never on).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Feature {
    /// 37.
    SshAgent,
    /// 38.
    Passkeys,
    /// 39.
    FillCardsIds,
    /// 36.
    Paste,
}

impl Feature {
    /// The record word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SshAgent => "ssh_agent",
            Self::Passkeys => "passkeys",
            Self::FillCardsIds => "fill_cards_ids",
            Self::Paste => "paste",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Self::SshAgent,
            Self::Passkeys,
            Self::FillCardsIds,
            Self::Paste,
        ]
        .into_iter()
        .find(|f| f.as_str() == s)
    }
}

/// Why a value isn't a usable `account_policy` record at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyRecordError {
    /// Not a map with text keys.
    #[error("account policy: not a map")]
    NotAMap,
    /// `v` missing or not 1: a record this core can't read; the client keeps the compiled anchors
    /// (it can only lose tightenings, never gain loosenings).
    #[error("account policy: unsupported version")]
    UnsupportedVersion,
    /// The same key twice.
    #[error("account policy: duplicate key")]
    DuplicateKey,
}

impl PolicyRecordError {
    /// Stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotAMap => "policy_not_a_map",
            Self::UnsupportedVersion => "policy_unsupported_version",
            Self::DuplicateKey => "policy_duplicate_key",
        }
    }
}

/// The signed account policy, as parsed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AccountPolicy {
    /// Written only by crypto §26.6's transitions.
    pub security_mode: Option<SecurityMode>,
    /// When that transition was applied on the server (ms).
    pub mode_since_ms: Option<u64>,
    /// Option 7 (≥ 80; a lower value is malformed).
    pub mp_min_bits: Option<u32>,
    /// Option 8a.
    pub mp_max_age_s: Option<u64>,
    /// Option 19.
    pub idle_lock_s: Option<u32>,
    /// Option 20.
    pub clipboard_clear_s: Option<u32>,
    /// Option 21.
    pub mobile_bg_lock_s: Option<u32>,
    /// Option 17.
    pub pin_min: Option<u32>,
    /// Option 18.
    pub pin_tries: Option<u32>,
    /// Option 11.
    pub approval: Option<Approval>,
    /// Option 16.
    pub quick_unlock: Option<QuickUnlock>,
    /// Option 12 = `forbid`.
    pub keyring_until_reboot_forbid: bool,
    /// Option 9 = `forbid`.
    pub persistent_quick_unlock_forbid: bool,
    /// Option 13 = `forbid`.
    pub ssh_session_confirm_forbid: bool,
    /// Options 36–39 switched off.
    pub features_off: BTreeSet<Feature>,
    /// The evidence for a loosening (data-model.md §20.1): an action id or an account event id.
    pub loosened_by_action: Option<[u8; 16]>,
    /// The record's revision (data-model §20.1, IP-1 Q3).
    pub revision: Option<u64>,
    /// [`record_hash`](Self::record_hash) of the predecessor.
    pub prev_hash: Option<[u8; 32]>,
    /// The account's security keys as the owner's native devices registered them (D88, IP-4):
    /// credential id → public key and provenance. Removed keys stay, marked, so old events can still
    /// be verified. A device trusts a key's public key only from a vetted record.
    pub security_keys: BTreeMap<Vec<u8>, KeyEntry>,
    malformed: Vec<&'static str>,
    extra: Vec<(String, Value)>,
}

/// One entry of [`AccountPolicy::security_keys`] (D88).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The credential's COSE public key (as registered; ES256 for every accepted model).
    pub public_key: Vec<u8>,
    /// The AAGUID.
    pub aaguid: [u8; 16],
    /// When the entry was written (ms).
    pub added_at_ms: u64,
    /// The device that wrote it.
    pub added_by: [u8; 16],
    /// When the key was removed (ms), if it was.
    pub removed_at_ms: Option<u64>,
    /// What proves the entry to a device that didn't register the key itself (D88, chain of
    /// trust): the `key_add` evidence event (keyed) or the applied `key_add` action (keyless).
    pub evidence: Option<[u8; 16]>,
    /// What proves the removal (data-model §20.1, IP-9 weakness 3, D97): the `key_remove` evidence
    /// event of a keyed removal, or the `keyless_downgrade` event of the last key. A removal
    /// without it is kept (the key stops proving anything here) but alerts
    /// ([`LoosenedField::KeyRemoved`]).
    pub removed_evidence: Option<[u8; 16]>,
}

const KNOWN: [&str; 20] = [
    "v",
    "security_mode",
    "mode_since_ms",
    "mp_min_bits",
    "mp_max_age_s",
    "idle_lock_s",
    "clipboard_clear_s",
    "mobile_bg_lock_s",
    "pin_min",
    "pin_tries",
    "approval",
    "quick_unlock",
    "keyring_until_reboot",
    "persistent_quick_unlock",
    "ssh_session_confirm",
    "features_off",
    "loosened_by_action",
    "revision",
    "prev_hash",
    "security_keys",
];

fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

fn as_u32(v: &Value) -> Option<u32> {
    as_u64(v).and_then(|n| u32::try_from(n).ok())
}

fn as_text(v: &Value) -> Option<&str> {
    match v {
        Value::Text(t) => Some(t),
        _ => None,
    }
}

/// `security_keys`: an array of maps `{id, pk, aaguid, added_at, added_by, removed_at?, evidence?,
/// removed_evidence?}`, sorted by credential id (canonical CBOR sorts the map keys).
fn keys_value(keys: &BTreeMap<Vec<u8>, KeyEntry>) -> Value {
    let t = |s: &str| Value::Text(s.to_owned());
    Value::Array(
        keys.iter()
            .map(|(id, e)| {
                let mut m = vec![
                    (t("id"), Value::Bytes(id.clone())),
                    (t("pk"), Value::Bytes(e.public_key.clone())),
                    (t("aaguid"), Value::Bytes(e.aaguid.to_vec())),
                    (t("added_at"), Value::Integer(e.added_at_ms.into())),
                    (t("added_by"), Value::Bytes(e.added_by.to_vec())),
                ];
                if let Some(r) = e.removed_at_ms {
                    m.push((t("removed_at"), Value::Integer(r.into())));
                }
                if let Some(ev) = e.evidence {
                    m.push((t("evidence"), Value::Bytes(ev.to_vec())));
                }
                if let Some(ev) = e.removed_evidence {
                    m.push((t("removed_evidence"), Value::Bytes(ev.to_vec())));
                }
                Value::Map(m)
            })
            .collect(),
    )
}

fn parse_keys(v: &Value) -> Option<BTreeMap<Vec<u8>, KeyEntry>> {
    let Value::Array(a) = v else { return None };
    let mut out = BTreeMap::new();
    for item in a {
        let Value::Map(m) = item else { return None };
        let get = |k: &str| {
            m.iter()
                .find(|(x, _)| as_text(x) == Some(k))
                .map(|(_, v)| v)
        };
        let bytes = |k: &str| match get(k) {
            Some(Value::Bytes(b)) => Some(b.clone()),
            _ => None,
        };
        let id = bytes("id").filter(|b| !b.is_empty() && b.len() <= 1023)?;
        let entry = KeyEntry {
            public_key: bytes("pk").filter(|b| !b.is_empty() && b.len() <= 1024)?,
            aaguid: <[u8; 16]>::try_from(bytes("aaguid")?.as_slice()).ok()?,
            added_at_ms: get("added_at").and_then(as_u64)?,
            added_by: <[u8; 16]>::try_from(bytes("added_by")?.as_slice()).ok()?,
            removed_at_ms: match get("removed_at") {
                None => None,
                Some(v) => Some(as_u64(v)?),
            },
            evidence: match bytes("evidence") {
                None => None,
                Some(b) => Some(<[u8; 16]>::try_from(b.as_slice()).ok()?),
            },
            removed_evidence: match bytes("removed_evidence") {
                None => None,
                Some(b) => Some(<[u8; 16]>::try_from(b.as_slice()).ok()?),
            },
        };
        if out.insert(id, entry).is_some() {
            return None;
        }
    }
    Some(out)
}

impl AccountPolicy {
    /// A trusted key's public key (D88): from this (vetted) record, removed keys included.
    pub fn key_entry(&self, credential_id: &[u8]) -> Option<&KeyEntry> {
        self.security_keys.get(credential_id)
    }

    /// A record with only `security_mode` (and when it took effect): what crypto §26.6's transitions
    /// and a keyless sign-up (§26.8) write into an empty record.
    pub fn with_mode(mode: SecurityMode, since_ms: u64) -> Self {
        Self {
            security_mode: Some(mode),
            mode_since_ms: Some(since_ms),
            revision: Some(1),
            ..Self::default()
        }
    }

    /// Parses the `account_policy` value of a `vault_settings` overview.
    pub fn from_value(v: &Value) -> Result<Self, PolicyRecordError> {
        let Value::Map(entries) = v else {
            return Err(PolicyRecordError::NotAMap);
        };
        let mut seen = BTreeSet::new();
        for (k, _) in entries {
            let k = as_text(k).ok_or(PolicyRecordError::NotAMap)?;
            if !seen.insert(k) {
                return Err(PolicyRecordError::DuplicateKey);
            }
        }
        let get = |key: &str| {
            entries
                .iter()
                .find(|(k, _)| as_text(k) == Some(key))
                .map(|(_, v)| v)
        };
        if get("v").and_then(as_u64) != Some(1) {
            return Err(PolicyRecordError::UnsupportedVersion);
        }
        let mut p = Self::default();
        let mut bad = Vec::new();
        macro_rules! field {
            ($name:literal, $parse:expr) => {
                match get($name) {
                    None => None,
                    Some(v) => {
                        let r = $parse(v);
                        if r.is_none() {
                            bad.push($name);
                        }
                        r
                    }
                }
            };
        }
        p.security_mode = field!("security_mode", |v: &Value| match as_text(v) {
            Some("keyed") => Some(SecurityMode::Keyed),
            Some("keyless") => Some(SecurityMode::Keyless),
            _ => None,
        });
        p.mode_since_ms = field!("mode_since_ms", as_u64);
        p.mp_min_bits = field!("mp_min_bits", |v: &Value| as_u32(v).filter(|n| *n >= 80));
        p.mp_max_age_s = field!("mp_max_age_s", as_u64);
        p.idle_lock_s = field!("idle_lock_s", as_u32);
        p.clipboard_clear_s = field!("clipboard_clear_s", as_u32);
        p.mobile_bg_lock_s = field!("mobile_bg_lock_s", as_u32);
        p.pin_min = field!("pin_min", as_u32);
        p.pin_tries = field!("pin_tries", as_u32);
        p.approval = field!("approval", |v: &Value| as_text(v).and_then(Approval::parse));
        p.quick_unlock = field!("quick_unlock", |v: &Value| as_text(v)
            .and_then(QuickUnlock::parse));
        let forbid = |v: &Value| (as_text(v) == Some("forbid")).then_some(true);
        p.keyring_until_reboot_forbid = field!("keyring_until_reboot", forbid).unwrap_or(false);
        p.persistent_quick_unlock_forbid =
            field!("persistent_quick_unlock", forbid).unwrap_or(false);
        p.ssh_session_confirm_forbid = field!("ssh_session_confirm", forbid).unwrap_or(false);
        p.features_off = field!("features_off", |v: &Value| match v {
            Value::Array(a) => a
                .iter()
                .map(|x| as_text(x).and_then(Feature::parse))
                .collect::<Option<BTreeSet<_>>>(),
            _ => None,
        })
        .unwrap_or_default();
        p.loosened_by_action = field!("loosened_by_action", |v: &Value| match v {
            Value::Bytes(b) => <[u8; 16]>::try_from(b.as_slice()).ok(),
            _ => None,
        });
        p.revision = field!("revision", as_u64);
        p.prev_hash = field!("prev_hash", |v: &Value| match v {
            Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).ok(),
            _ => None,
        });
        p.security_keys = field!("security_keys", parse_keys).unwrap_or_default();
        p.malformed = bad;
        p.extra = entries
            .iter()
            .filter_map(|(k, v)| {
                let k = as_text(k)?;
                (!KNOWN.contains(&k)).then(|| (k.to_owned(), v.clone()))
            })
            .collect();
        Ok(p)
    }

    /// Fields that were present but malformed (dropped; names only).
    pub fn malformed_fields(&self) -> &[&'static str] {
        &self.malformed
    }

    /// The record as a CBOR map (known keys, then the kept unknown keys). Malformed fields are not
    /// written back.
    pub fn to_value(&self) -> Value {
        let t = |s: &str| Value::Text(s.to_owned());
        let u = |n: u64| Value::Integer(n.into());
        let mut m: Vec<(Value, Value)> = vec![(t("v"), u(1))];
        let mut put = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                m.push((t(k), v));
            }
        };
        put("security_mode", self.security_mode.map(|s| t(s.as_str())));
        put("mode_since_ms", self.mode_since_ms.map(u));
        put("mp_min_bits", self.mp_min_bits.map(|n| u(n.into())));
        put("mp_max_age_s", self.mp_max_age_s.map(u));
        put("idle_lock_s", self.idle_lock_s.map(|n| u(n.into())));
        put(
            "clipboard_clear_s",
            self.clipboard_clear_s.map(|n| u(n.into())),
        );
        put(
            "mobile_bg_lock_s",
            self.mobile_bg_lock_s.map(|n| u(n.into())),
        );
        put("pin_min", self.pin_min.map(|n| u(n.into())));
        put("pin_tries", self.pin_tries.map(|n| u(n.into())));
        put("approval", self.approval.map(|a| t(a.as_str())));
        put("quick_unlock", self.quick_unlock.map(|q| t(q.as_str())));
        let forbid = |b: bool| b.then(|| t("forbid"));
        put(
            "keyring_until_reboot",
            forbid(self.keyring_until_reboot_forbid),
        );
        put(
            "persistent_quick_unlock",
            forbid(self.persistent_quick_unlock_forbid),
        );
        put(
            "ssh_session_confirm",
            forbid(self.ssh_session_confirm_forbid),
        );
        if !self.features_off.is_empty() {
            put(
                "features_off",
                Some(Value::Array(
                    self.features_off.iter().map(|f| t(f.as_str())).collect(),
                )),
            );
        }
        put(
            "loosened_by_action",
            self.loosened_by_action.map(|b| Value::Bytes(b.to_vec())),
        );
        if !self.security_keys.is_empty() {
            put("security_keys", Some(keys_value(&self.security_keys)));
        }
        put("revision", self.revision.map(u));
        put(
            "prev_hash",
            self.prev_hash.map(|b| Value::Bytes(b.to_vec())),
        );
        for (k, v) in &self.extra {
            m.push((t(k), v.clone()));
        }
        Value::Map(m)
    }

    /// The value the hashes are over: [`to_value`](Self::to_value), the record as this core writes
    /// it (known fields in canonical form, `features_off` sorted, unknown keys kept; a malformed
    /// field is not part of it). Every client writes records through this core, so a writer and a
    /// reader hash the same bytes.
    fn hashed_value(&self) -> Value {
        self.to_value()
    }

    /// SHA-256 of the record's canonical CBOR **without** `loosened_by_action` (the hash a keyless
    /// `policy` action fixes at start, data-model §20.1; orchestrator decision 2026-11-25, IP-1 Q2:
    /// the record can't contain its own action id before the action exists).
    pub fn params_hash(&self) -> [u8; 32] {
        let mut v = self.hashed_value();
        if let Value::Map(m) = &mut v {
            m.retain(|(k, _)| as_text(k) != Some("loosened_by_action"));
        }
        Sha256::digest(canonical_cbor(&v)).into()
    }

    /// SHA-256 of the whole record's canonical CBOR: what the successor's `prev_hash` names and the
    /// device remembers (IP-1 Q3).
    pub fn record_hash(&self) -> [u8; 32] {
        Sha256::digest(canonical_cbor(&self.hashed_value())).into()
    }

    /// The next record to write after `self` (`None`: the first one): `revision` + 1 (1 for the
    /// first), `prev_hash` = `self`'s [`record_hash`](Self::record_hash). The fields come from
    /// `fields` (its `revision`, `prev_hash` and stored form are replaced).
    pub fn successor(prev: Option<&AccountPolicy>, fields: &AccountPolicy) -> AccountPolicy {
        let mut next = fields.clone();
        next.malformed.clear();
        next.revision = Some(prev.and_then(|p| p.revision).unwrap_or(0) + 1);
        next.prev_hash = prev.map(AccountPolicy::record_hash);
        next
    }

    /// The fields of `self` that are looser than the same field of `prev` (a field present in `prev`
    /// and missing here counts as loosened; `security_mode` keyed → keyless counts).
    pub fn loosened_from(&self, prev: &AccountPolicy) -> Vec<LoosenedField> {
        let mut out = Vec::new();
        fn up<T: PartialOrd>(
            out: &mut Vec<LoosenedField>,
            f: LoosenedField,
            p: Option<T>,
            n: Option<T>,
        ) {
            // Minimums: lower (or absent) is looser.
            if let Some(p) = p
                && n.is_none_or(|n| n < p)
            {
                out.push(f);
            }
        }
        fn down<T: PartialOrd>(
            out: &mut Vec<LoosenedField>,
            f: LoosenedField,
            p: Option<T>,
            n: Option<T>,
        ) {
            // Maximums: higher (or absent) is looser.
            if let Some(p) = p
                && n.is_none_or(|n| n > p)
            {
                out.push(f);
            }
        }
        up(
            &mut out,
            LoosenedField::MpMinBits,
            prev.mp_min_bits,
            self.mp_min_bits,
        );
        up(&mut out, LoosenedField::PinMin, prev.pin_min, self.pin_min);
        down(
            &mut out,
            LoosenedField::MpMaxAge,
            prev.mp_max_age_s,
            self.mp_max_age_s,
        );
        down(
            &mut out,
            LoosenedField::IdleLock,
            prev.idle_lock_s,
            self.idle_lock_s,
        );
        down(
            &mut out,
            LoosenedField::ClipboardClear,
            prev.clipboard_clear_s,
            self.clipboard_clear_s,
        );
        down(
            &mut out,
            LoosenedField::MobileBgLock,
            prev.mobile_bg_lock_s,
            self.mobile_bg_lock_s,
        );
        down(
            &mut out,
            LoosenedField::PinTries,
            prev.pin_tries,
            self.pin_tries,
        );
        if prev.approval == Some(Approval::Touch) && self.approval != Some(Approval::Touch) {
            out.push(LoosenedField::Approval);
        }
        if let Some(p) = prev.quick_unlock
            && self.quick_unlock.is_none_or(|n| n.rank() < p.rank())
        {
            out.push(LoosenedField::QuickUnlock);
        }
        let flag = |out: &mut Vec<_>, f, p: bool, n: bool| {
            if p && !n {
                out.push(f);
            }
        };
        flag(
            &mut out,
            LoosenedField::KeyringUntilReboot,
            prev.keyring_until_reboot_forbid,
            self.keyring_until_reboot_forbid,
        );
        flag(
            &mut out,
            LoosenedField::PersistentQuickUnlock,
            prev.persistent_quick_unlock_forbid,
            self.persistent_quick_unlock_forbid,
        );
        flag(
            &mut out,
            LoosenedField::SshSessionConfirm,
            prev.ssh_session_confirm_forbid,
            self.ssh_session_confirm_forbid,
        );
        if !prev.features_off.is_subset(&self.features_off) {
            out.push(LoosenedField::FeaturesOff);
        }
        if self.security_mode == Some(SecurityMode::Keyless)
            && prev.security_mode != Some(SecurityMode::Keyless)
        {
            out.push(LoosenedField::SecurityMode);
        }
        let keys = key_list_changes(&prev.security_keys, &self.security_keys);
        if !keys.removed.is_empty() {
            out.push(LoosenedField::KeyRemoved);
        }
        if keys.rewritten {
            out.push(LoosenedField::KeyListRewritten);
        }
        out
    }

    /// The credential ids whose keys are active in `prev` and marked removed here (IP-9 weakness
    /// 3, D97): what [`LoosenedField::KeyRemoved`] needs evidence for.
    pub fn keys_removed_from(&self, prev: &AccountPolicy) -> BTreeSet<Vec<u8>> {
        key_list_changes(&prev.security_keys, &self.security_keys).removed
    }

    /// The credential ids `self` marks removed that weren't already marked removed in `prev`:
    /// active there, or not listed there at all (an entry added and removed in revisions a device
    /// skipped). The removals a downgrade record needs proven besides its own key (D97 review F1).
    pub fn keys_newly_removed_from(&self, prev: &AccountPolicy) -> BTreeSet<Vec<u8>> {
        self.security_keys
            .iter()
            .filter(|(id, e)| {
                e.removed_at_ms.is_some()
                    && prev
                        .security_keys
                        .get(*id)
                        .is_none_or(|p| p.removed_at_ms.is_none())
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Checks a new record against the previous one the client accepted (install-policy.md §5):
    /// every loosened field needs `loosened_by_action` naming matching `evidence`. Without it the
    /// loosened fields keep `prev`'s value and [`LooseningCheck::alert`] is set (the client alerts;
    /// it logs field names, never values).
    ///
    /// Evidence that matches (data-model.md §20.1):
    /// - a finished `policy` delayed action whose fixed parameter is [`params_hash`](Self::params_hash)
    ///   of `next` (keyless accounts);
    /// - a `policy_step_up` account event by a native device of the account (keyed accounts);
    /// - for `security_mode = keyless`: the downgrade event (a native device's
    ///   [`KEYLESS_DOWNGRADE_EVENT`]).
    ///
    /// Each event is bound to the change it justifies (IP-9 weakness 2, D97): a `policy_step_up`
    /// event's `target` must be `next`'s [`params_hash`](Self::params_hash), a downgrade event's
    /// `target` a key that is active in `prev` and marked removed in `next`, where `next` has no
    /// active key and every other key it newly marks removed
    /// ([`keys_newly_removed_from`](Self::keys_newly_removed_from)) is in `proven_removals` (D97
    /// review F1). Key removals
    /// ([`LoosenedField::KeyRemoved`], weakness 3) are proven per key: by the downgrade event's own
    /// key, or by `proven_removals` (the ids whose entry's `removed_evidence` the caller verified,
    /// [`crate::policy::keys::removal_evidence`]). A rewritten key list
    /// ([`LoosenedField::KeyListRewritten`]) is never proven.
    pub fn check_loosening(
        prev: &AccountPolicy,
        next: &AccountPolicy,
        evidence: Option<&LooseningEvidence>,
    ) -> LooseningCheck {
        Self::check_loosening_with(prev, next, evidence, &BTreeSet::new())
    }

    /// Whether `self` switches the account to keyless against `remembered` (which isn't keyless)
    /// across a gap: its revision is more than one above the remembered one, so the device skipped
    /// at least the record before it, and may have skipped the downgrade's predecessor. Such a
    /// switch is accepted only while `GET /v1/security-keys` lists no key (D101, review M2;
    /// data-model §20.1).
    pub fn switches_keyless_over_a_gap(&self, remembered: &RememberedPolicy) -> bool {
        self.security_mode == Some(SecurityMode::Keyless)
            && remembered.values.security_mode != Some(SecurityMode::Keyless)
            && self
                .revision
                .is_some_and(|r| r > remembered.revision.saturating_add(1))
    }

    /// [`check_loosening`](Self::check_loosening) with the key removals the caller proved.
    pub fn check_loosening_with(
        prev: &AccountPolicy,
        next: &AccountPolicy,
        evidence: Option<&LooseningEvidence>,
        proven_removals: &BTreeSet<Vec<u8>>,
    ) -> LooseningCheck {
        Self::check_loosening_full(prev, next, evidence, proven_removals, None)
    }

    /// [`check_loosening_with`](Self::check_loosening_with), where `downgraded_by_entry` is a key
    /// whose own entry's `removed_evidence` the caller verified as the downgrade event (made by
    /// that key for itself, [`crate::policy::keys::removal_evidence`]; D97 review F4). It proves
    /// `security_mode` → keyless as a cited downgrade event would, under the same binding (that
    /// key active in `prev` and removed in `next`, no key active in `next`, every other newly
    /// removed key proven), so a device that skipped the downgrade record still vets a later one
    /// that cites something else in `loosened_by_action`.
    pub fn check_loosening_full(
        prev: &AccountPolicy,
        next: &AccountPolicy,
        evidence: Option<&LooseningEvidence>,
        proven_removals: &BTreeSet<Vec<u8>>,
        downgraded_by_entry: Option<&[u8]>,
    ) -> LooseningCheck {
        let loosened = next.loosened_from(prev);
        if loosened.is_empty() {
            return LooseningCheck {
                accepted: next.clone(),
                rejected: Vec::new(),
                alert: false,
            };
        }
        let id_matches = |id: &[u8; 16]| next.loosened_by_action.as_ref() == Some(id);
        // A downgrade event is bound to the record that removes its key: active before, marked
        // removed now (IP-9 weakness 2, D97), so an old downgrade proves no later record. And the
        // record must be the keyless state the downgrade leaves (D97 review F1): no key active in
        // `next`, and every other key that `next` newly marks removed (active in `prev`, or not in
        // it) proven on its own. Otherwise a stale downgrade could be replayed to a device that
        // skipped revisions over a later re-keying (K removed by the downgrade, K2 added after).
        let newly_removed = next.keys_newly_removed_from(prev);
        let downgrade_bound = |target: &Option<Vec<u8>>| {
            target.as_deref().is_some_and(|t| {
                prev.security_keys
                    .get(t)
                    .is_some_and(|e| e.removed_at_ms.is_none())
                    && next
                        .security_keys
                        .get(t)
                        .is_some_and(|e| e.removed_at_ms.is_some())
                    && next
                        .security_keys
                        .values()
                        .all(|e| e.removed_at_ms.is_some())
                    && newly_removed
                        .iter()
                        .all(|id| id.as_slice() == t || proven_removals.contains(id))
            })
        };
        let ok_for = |f: LoosenedField| -> bool {
            match evidence {
                None => false,
                Some(LooseningEvidence::Action {
                    action_id,
                    kind,
                    state,
                    params_hash,
                }) => {
                    f != LoosenedField::SecurityMode
                        && id_matches(action_id)
                        && kind == "policy"
                        && state == "finished"
                        && params_hash.as_ref() == Some(&next.params_hash())
                }
                Some(LooseningEvidence::Event {
                    event_id,
                    kind,
                    by_native_device,
                    target,
                }) => {
                    let bound = if f == LoosenedField::SecurityMode {
                        kind == KEYLESS_DOWNGRADE_EVENT && downgrade_bound(target)
                    } else {
                        kind == POLICY_STEP_UP_EVENT
                            && target.as_deref() == Some(next.params_hash().as_slice())
                    };
                    id_matches(event_id) && *by_native_device && bound
                }
            }
        };
        let removed = next.keys_removed_from(prev);
        let removal_proven = |id: &Vec<u8>| -> bool {
            if proven_removals.contains(id) {
                return true;
            }
            matches!(evidence, Some(LooseningEvidence::Event {
                event_id, kind, by_native_device, target,
            }) if id_matches(event_id)
                && *by_native_device
                && kind == KEYLESS_DOWNGRADE_EVENT
                && target.as_deref() == Some(id.as_slice())
                && downgrade_bound(target))
        };
        let by_entry = downgraded_by_entry
            .is_some_and(|t| proven_removals.contains(t) && downgrade_bound(&Some(t.to_vec())));
        let ok_for = |f: LoosenedField| -> bool {
            match f {
                LoosenedField::SecurityMode if by_entry => true,
                LoosenedField::KeyRemoved => removed.iter().all(removal_proven),
                LoosenedField::KeyListRewritten => false,
                f => ok_for(f),
            }
        };
        let rejected: Vec<LoosenedField> = loosened.into_iter().filter(|f| !ok_for(*f)).collect();
        let mut accepted = next.clone();
        for f in &rejected {
            f.restore(&mut accepted, prev);
        }
        LooseningCheck {
            alert: !rejected.is_empty(),
            accepted,
            rejected,
        }
    }
}

/// What the device remembers of the last record it accepted (IP-1 Q3): non-secret, persisted next
/// to the HWMs (`DeviceState::remembered_policy`).
#[derive(Debug, Clone, PartialEq)]
pub struct RememberedPolicy {
    /// Its revision.
    pub revision: u64,
    /// Its [`AccountPolicy::record_hash`].
    pub hash: [u8; 32],
    /// The values accepted from it (unproven loosenings already reverted).
    pub values: AccountPolicy,
}

/// Version of [`RememberedPolicy::to_bytes`].
pub const REMEMBERED_POLICY_VERSION: u32 = 1;

impl RememberedPolicy {
    /// `version u32 ‖ revision u64 ‖ hash (32) ‖ canonical CBOR of the values` (big-endian).
    pub fn to_bytes(&self) -> Vec<u8> {
        let cbor = canonical_cbor(&self.values.to_value());
        let mut out = Vec::with_capacity(4 + 8 + 32 + cbor.len());
        out.extend_from_slice(&REMEMBERED_POLICY_VERSION.to_be_bytes());
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&cbor);
        out
    }

    /// Parses [`to_bytes`](Self::to_bytes) under the [`crate::persist`] policy.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::persist::PersistError> {
        use crate::persist::PersistError;
        let bad = PersistError::Malformed("remembered account policy");
        if bytes.len() < 44 {
            return Err(bad);
        }
        let version = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| bad)?);
        crate::persist::check_version(version, REMEMBERED_POLICY_VERSION)?;
        let revision = u64::from_be_bytes(bytes[4..12].try_into().map_err(|_| bad)?);
        let hash: [u8; 32] = bytes[12..44].try_into().map_err(|_| bad)?;
        let v: Value = ciborium::from_reader(&bytes[44..]).map_err(|_| bad)?;
        let values = AccountPolicy::from_value(&v).map_err(|_| bad)?;
        Ok(Self {
            revision,
            hash,
            values,
        })
    }
}

/// Why a new record was refused as a whole (IP-1 Q3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyChainError {
    /// The record has no `revision`.
    NoRevision,
    /// A lower revision than the remembered one (rollback).
    Rollback,
    /// The remembered revision with another hash (a fork).
    Fork,
    /// Revision = remembered + 1 but `prev_hash` isn't the remembered hash.
    PrevHashMismatch,
}

impl PolicyChainError {
    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::NoRevision => "policy_no_revision",
            Self::Rollback => "policy_rollback",
            Self::Fork => "policy_fork",
            Self::PrevHashMismatch => "policy_prev_hash_mismatch",
        }
    }
}

/// The result of [`AccountPolicy::check_update`].
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyUpdate {
    /// The values to apply now (the remembered ones when the record was refused as a whole).
    pub accepted: Option<AccountPolicy>,
    /// What to persist as the new remembered record (`None`: keep what is remembered).
    pub remember: Option<RememberedPolicy>,
    /// The loosenings that weren't proven (reverted).
    pub rejected: Vec<LoosenedField>,
    /// The record was refused as a whole.
    pub chain_error: Option<PolicyChainError>,
    /// The client must alert.
    pub alert: bool,
}

impl PolicyUpdate {
    /// Keeps `f` at `prev`'s value as an unproven loosening (reverted, alert), when this update
    /// took it.
    pub fn refuse_field(&mut self, f: LoosenedField, prev: &AccountPolicy) {
        let Some(accepted) = &mut self.accepted else {
            return;
        };
        if !accepted.loosened_from(prev).contains(&f) {
            return;
        }
        f.restore(accepted, prev);
        if let Some(r) = &mut self.remember {
            f.restore(&mut r.values, prev);
        }
        if !self.rejected.contains(&f) {
            self.rejected.push(f);
        }
        self.alert = true;
    }
}

impl AccountPolicy {
    /// Checks a new record against what the device remembers (IP-1 Q3, install-policy §5):
    /// - no remembered record (a fresh device): accepted as is (every field can only tighten the
    ///   compiled anchors, [`super::effective`]; `security_mode` also needs the server);
    /// - revision below the remembered one: refused (rollback); equal with another hash: refused
    ///   (fork); equal with the same hash: unchanged; remembered + 1: `prev_hash` must be the
    ///   remembered hash; a larger gap is allowed (the value check covers it);
    /// - every field looser than the remembered **values** needs `evidence` matching
    ///   `loosened_by_action` ([`check_loosening`](Self::check_loosening)); unproven ones keep the
    ///   remembered value.
    ///
    /// A refusal keeps the remembered values and sets `alert`.
    pub fn check_update(
        remembered: Option<&RememberedPolicy>,
        next: &AccountPolicy,
        evidence: Option<&LooseningEvidence>,
    ) -> PolicyUpdate {
        Self::check_update_with(remembered, next, evidence, &BTreeSet::new())
    }

    /// [`check_update`](Self::check_update) with the key removals the caller proved
    /// ([`check_loosening_with`](Self::check_loosening_with)).
    pub fn check_update_with(
        remembered: Option<&RememberedPolicy>,
        next: &AccountPolicy,
        evidence: Option<&LooseningEvidence>,
        proven_removals: &BTreeSet<Vec<u8>>,
    ) -> PolicyUpdate {
        Self::check_update_full(remembered, next, evidence, proven_removals, None)
    }

    /// [`check_update_with`](Self::check_update_with) with the downgrade proven by a key entry
    /// ([`check_loosening_full`](Self::check_loosening_full)).
    pub fn check_update_full(
        remembered: Option<&RememberedPolicy>,
        next: &AccountPolicy,
        evidence: Option<&LooseningEvidence>,
        proven_removals: &BTreeSet<Vec<u8>>,
        downgraded_by_entry: Option<&[u8]>,
    ) -> PolicyUpdate {
        let refuse = |e: PolicyChainError| PolicyUpdate {
            accepted: remembered.map(|r| r.values.clone()),
            remember: None,
            rejected: Vec::new(),
            chain_error: Some(e),
            alert: true,
        };
        let Some(rev) = next.revision else {
            return refuse(PolicyChainError::NoRevision);
        };
        let hash = next.record_hash();
        let Some(r) = remembered else {
            let values = next.clone();
            return PolicyUpdate {
                accepted: Some(next.clone()),
                remember: Some(RememberedPolicy {
                    revision: rev,
                    hash,
                    values,
                }),
                rejected: Vec::new(),
                chain_error: None,
                alert: false,
            };
        };
        if rev < r.revision {
            return refuse(PolicyChainError::Rollback);
        }
        if rev == r.revision {
            if hash != r.hash {
                return refuse(PolicyChainError::Fork);
            }
            return PolicyUpdate {
                accepted: Some(r.values.clone()),
                remember: None,
                rejected: Vec::new(),
                chain_error: None,
                alert: false,
            };
        }
        if rev == r.revision + 1 && next.prev_hash != Some(r.hash) {
            return refuse(PolicyChainError::PrevHashMismatch);
        }
        let c = Self::check_loosening_full(
            &r.values,
            next,
            evidence,
            proven_removals,
            downgraded_by_entry,
        );
        let values = c.accepted.clone();
        PolicyUpdate {
            accepted: Some(c.accepted),
            remember: Some(RememberedPolicy {
                revision: rev,
                hash,
                values,
            }),
            rejected: c.rejected,
            chain_error: None,
            alert: c.alert,
        }
    }
}

/// The account event kind a keyed account's loosening names: the `policy` step-up (data-model.md
/// §20.1).
pub const POLICY_STEP_UP_EVENT: &str = "policy_step_up";
/// The account event kind of a keyed key removal (api.md §4.11, §19.4; IP-9 weakness 3, D97): the
/// `key_remove` step-up, made with **another** key, for the removed key's credential id. A key
/// entry's `removed_evidence` names it.
pub const KEY_REMOVE_EVENT: &str = "key_remove";
/// The account event kind of the keyed → keyless downgrade (crypto §26.6). The spec calls it "the
/// downgrade event" without a name; this name is a choice for IP-2c to confirm.
pub const KEYLESS_DOWNGRADE_EVENT: &str = "keyless_downgrade";

/// A field of the record, as named in logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoosenedField {
    /// `security_mode` → keyless.
    SecurityMode,
    /// `mp_min_bits`.
    MpMinBits,
    /// `mp_max_age_s`.
    MpMaxAge,
    /// `idle_lock_s`.
    IdleLock,
    /// `clipboard_clear_s`.
    ClipboardClear,
    /// `mobile_bg_lock_s`.
    MobileBgLock,
    /// `pin_min`.
    PinMin,
    /// `pin_tries`.
    PinTries,
    /// `approval`.
    Approval,
    /// `quick_unlock`.
    QuickUnlock,
    /// `keyring_until_reboot`.
    KeyringUntilReboot,
    /// `persistent_quick_unlock`.
    PersistentQuickUnlock,
    /// `ssh_session_confirm`.
    SshSessionConfirm,
    /// `features_off`.
    FeaturesOff,
    /// `security_keys`: a key active in the previous record is marked removed (IP-9 weakness 3,
    /// D97). Proven per key by its entry's `removed_evidence` (or the downgrade event). Unproven,
    /// the removal is **kept**, since a key marked removed stops proving events, which is the
    /// stricter side for this device's trust; the client alerts and the record counts as not
    /// confirmed. A device's own write may carry one (a recovery, a key the server no longer lists).
    KeyRemoved,
    /// `security_keys`: an entry was dropped, a removed key made active again, or an entry's key,
    /// AAGUID, provenance or evidence rewritten (IP-9 weakness 3, D97). Never proven: the previous
    /// entries are restored (a dropped active entry comes back marked removed).
    KeyListRewritten,
}

impl LoosenedField {
    /// The record key.
    pub const fn key(self) -> &'static str {
        match self {
            Self::SecurityMode => "security_mode",
            Self::MpMinBits => "mp_min_bits",
            Self::MpMaxAge => "mp_max_age_s",
            Self::IdleLock => "idle_lock_s",
            Self::ClipboardClear => "clipboard_clear_s",
            Self::MobileBgLock => "mobile_bg_lock_s",
            Self::PinMin => "pin_min",
            Self::PinTries => "pin_tries",
            Self::Approval => "approval",
            Self::QuickUnlock => "quick_unlock",
            Self::KeyringUntilReboot => "keyring_until_reboot",
            Self::PersistentQuickUnlock => "persistent_quick_unlock",
            Self::SshSessionConfirm => "ssh_session_confirm",
            Self::FeaturesOff => "features_off",
            Self::KeyRemoved | Self::KeyListRewritten => "security_keys",
        }
    }

    /// Whether a device's own write may carry this loosening unproven (only
    /// [`KeyRemoved`](Self::KeyRemoved): it takes trust away).
    pub const fn own_write_may_leave_unproven(self) -> bool {
        matches!(self, Self::KeyRemoved)
    }

    fn restore(self, r: &mut AccountPolicy, prev: &AccountPolicy) {
        match self {
            Self::SecurityMode => {
                r.security_mode = prev.security_mode;
                r.mode_since_ms = prev.mode_since_ms;
            }
            Self::MpMinBits => r.mp_min_bits = prev.mp_min_bits,
            Self::MpMaxAge => r.mp_max_age_s = prev.mp_max_age_s,
            Self::IdleLock => r.idle_lock_s = prev.idle_lock_s,
            Self::ClipboardClear => r.clipboard_clear_s = prev.clipboard_clear_s,
            Self::MobileBgLock => r.mobile_bg_lock_s = prev.mobile_bg_lock_s,
            Self::PinMin => r.pin_min = prev.pin_min,
            Self::PinTries => r.pin_tries = prev.pin_tries,
            Self::Approval => r.approval = prev.approval,
            Self::QuickUnlock => r.quick_unlock = prev.quick_unlock,
            Self::KeyringUntilReboot => r.keyring_until_reboot_forbid = true,
            Self::PersistentQuickUnlock => r.persistent_quick_unlock_forbid = true,
            Self::SshSessionConfirm => r.ssh_session_confirm_forbid = true,
            Self::FeaturesOff => r.features_off.extend(prev.features_off.iter().copied()),
            // Kept: the stricter side for trust (see the variant).
            Self::KeyRemoved => {}
            Self::KeyListRewritten => {
                r.security_keys = restore_keys(&prev.security_keys, &r.security_keys);
            }
        }
    }
}

/// How a key list changed against the previous one.
struct KeyListChanges {
    /// Active before, marked removed now.
    removed: BTreeSet<Vec<u8>>,
    /// Dropped entries, removed keys made active, rewritten entries.
    rewritten: bool,
}

/// Whether two entries are the same key with the same provenance (the removal fields aside).
fn same_identity(a: &KeyEntry, b: &KeyEntry) -> bool {
    a.public_key == b.public_key
        && a.aaguid == b.aaguid
        && a.added_at_ms == b.added_at_ms
        && a.added_by == b.added_by
        && a.evidence == b.evidence
}

fn key_list_changes(
    prev: &BTreeMap<Vec<u8>, KeyEntry>,
    next: &BTreeMap<Vec<u8>, KeyEntry>,
) -> KeyListChanges {
    let mut out = KeyListChanges {
        removed: BTreeSet::new(),
        rewritten: false,
    };
    for (id, p) in prev {
        let Some(n) = next.get(id) else {
            out.rewritten = true;
            continue;
        };
        if !same_identity(p, n) {
            out.rewritten = true;
        }
        match (p.removed_at_ms, n.removed_at_ms) {
            (None, Some(_)) => {
                out.removed.insert(id.clone());
            }
            (Some(_), None) => out.rewritten = true,
            (Some(a), Some(b)) if a != b || p.removed_evidence != n.removed_evidence => {
                out.rewritten = true;
            }
            _ => {}
        }
    }
    out
}

/// `next`'s key list with every entry of `prev` restored ([`LoosenedField::KeyListRewritten`]):
/// new entries stay (an add is no loosening: trust comes from the chain), a dropped entry comes
/// back (marked removed if it was active: its writer meant it gone), a rewritten entry gets its
/// previous identity, and a removal stays (on either side).
fn restore_keys(
    prev: &BTreeMap<Vec<u8>, KeyEntry>,
    next: &BTreeMap<Vec<u8>, KeyEntry>,
) -> BTreeMap<Vec<u8>, KeyEntry> {
    let mut out = next.clone();
    for (id, p) in prev {
        let restored = match next.get(id) {
            None => KeyEntry {
                removed_at_ms: Some(p.removed_at_ms.unwrap_or(p.added_at_ms)),
                ..p.clone()
            },
            Some(n) => match p.removed_at_ms {
                Some(_) => p.clone(),
                None => KeyEntry {
                    removed_at_ms: n.removed_at_ms,
                    removed_evidence: n.removed_evidence,
                    ..p.clone()
                },
            },
        };
        out.insert(id.clone(), restored);
    }
    out
}

/// What the client looked up for `loosened_by_action` (from `GET /v1/actions` or the account
/// events). Server data: it guards against a stale or buggy client writing a looser record, not
/// against the server (install-policy.md §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LooseningEvidence {
    /// A delayed action (api.md §19.2).
    Action {
        /// Its id.
        action_id: [u8; 16],
        /// Its kind (`policy`).
        kind: String,
        /// Its state (`finished`).
        state: String,
        /// The record hash fixed at start (`summary`/params of a `policy` action).
        params_hash: Option<[u8; 32]>,
    },
    /// An account event.
    Event {
        /// Its id.
        event_id: [u8; 16],
        /// Its kind.
        kind: String,
        /// Whether the device that caused it is a native device of the account.
        by_native_device: bool,
        /// Its step-up's target (api.md §19.4: the record's `params_hash` for `policy_step_up`,
        /// the removed key's credential id for `keyless_downgrade`), which binds it to the change
        /// it justifies (IP-9 weakness 2, D97).
        target: Option<Vec<u8>>,
    },
}

/// The result of [`AccountPolicy::check_loosening`].
#[derive(Debug, Clone, PartialEq)]
pub struct LooseningCheck {
    /// The record to apply: `next`, with every unproven loosening reverted to `prev`'s value.
    pub accepted: AccountPolicy,
    /// The loosenings that weren't proven.
    pub rejected: Vec<LoosenedField>,
    /// Whether the client must alert.
    pub alert: bool,
}

/// Canonical CBOR (RFC 8949 §4.2.1, core deterministic encoding) of a value: definite lengths,
/// shortest integer and length heads (as ciborium writes them), and every map's entries sorted by the
/// bytewise order of their encoded keys, recursively. Floats and tags are not used by the record.
pub fn canonical_cbor(v: &Value) -> Vec<u8> {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Map(m) => {
                let mut es: Vec<(Vec<u8>, Value, Value)> = m
                    .iter()
                    .map(|(k, v)| {
                        let k = sort(k);
                        (encode(&k), k, sort(v))
                    })
                    .collect();
                es.sort_by(|a, b| a.0.cmp(&b.0));
                Value::Map(es.into_iter().map(|(_, k, v)| (k, v)).collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    fn encode(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out)
            .unwrap_or_else(|_| unreachable!("writing to a Vec never fails"));
        out
    }
    encode(&sort(v))
}
