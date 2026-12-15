//! Install-time policy on the client side (install-policy.md, D75–D79; owner 2026-11-25).
//!
//! Three sources decide how a client behaves (install-policy.md §1):
//!
//! - **C, the client trust anchors** ([`COMPILED`], a [`CompiledPolicy`]): the profile's
//!   `PVAULT_POLICY_*` keys, compiled in by `build.rs` from [`profile`]. Nothing at run time can make
//!   a client looser than this.
//! - **A, the signed account policy** ([`AccountPolicy`], data-model.md §20.1): the `account_policy`
//!   map of the personal vault's `vault_settings` item, authenticated by the vault manifest. It may
//!   only tighten the anchors; a looser field is ignored and reported.
//! - **S, the server's values** ([`ServerPolicy`] from `GET /v1/meta`, [`ServerAccount`] from
//!   `GET /v1/session`): unsigned, used for display, or applied only where they are stricter.
//!
//! [`effective`] combines them into the one [`EffectivePolicy`] every client reads: for every option,
//! `strictest(compiled, signed, server)`, in the option's own direction (§3: lower for time limits,
//! higher for minimums, `off` before `on`, `forbid` before `allow`, `touch` before biometrics). The
//! account is in keyless mode only when the build allows it **and** the signed record **and** the
//! server say so (§1, crypto §26.6).
//!
//! The network part of the profile (the optional pin and `PVAULT_ROUTE_CHECK`, api.md §21.3) is in
//! [`network`] and surfaces as [`crate::deployment`].

pub mod keys;
pub mod network;
pub mod profile;
mod record;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use profile::{Approval, CompiledPolicy, KdfMin, Permit, ProfileError, QuickUnlock};
pub use record::{
    AccountPolicy, Feature, KEY_REMOVE_EVENT, KEYLESS_DOWNGRADE_EVENT, KeyEntry, LoosenedField,
    LooseningCheck, LooseningEvidence, POLICY_STEP_UP_EVENT, PolicyChainError, PolicyRecordError,
    PolicyUpdate, REMEMBERED_POLICY_VERSION, RememberedPolicy, SecurityMode, canonical_cbor,
};

include!(concat!(env!("OUT_DIR"), "/policy.rs"));

/// install-policy.md §8's name for [`COMPILED`].
pub const POLICY: CompiledPolicy = COMPILED;

/// The header a client built without keyless support sends with every request (api.md §19.1,
/// "`client_policy` header"): the server then refuses to make the account keyless
/// (`409 client_policy`).
pub const CLIENT_POLICY_HEADER: &str = "Pvault-Client-Policy";

impl CompiledPolicy {
    /// The `Pvault-Client-Policy` header this build sends, if any: `keyless=0` when
    /// `PVAULT_POLICY_ALLOW_KEYLESS = no`, nothing otherwise (api.md §19.1).
    pub fn client_policy_header(&self) -> Option<(&'static str, &'static str)> {
        (!self.allow_keyless).then_some((CLIENT_POLICY_HEADER, "keyless=0"))
    }

    /// SHA-256 of the client-anchor section (install-policy.md §4: the installer writes it as
    /// `[policy] client_anchor_sha256`; `/v1/meta` returns it, and a client whose own value differs
    /// shows a one-time notice). Defined as SHA-256 over [`CompiledPolicy::canonical_lines`], each
    /// followed by `\n`: every `PVAULT_POLICY_*` key, sorted, with its resolved value (durations in
    /// seconds, `30s`), so the same policy written two ways hashes the same.
    pub fn anchor_sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        for l in self.canonical_lines() {
            h.update(l.as_bytes());
            h.update(b"\n");
        }
        h.finalize().into()
    }

    /// [`anchor_sha256`](Self::anchor_sha256) as lower-case hex (the form `server.toml` and
    /// `/v1/meta` carry).
    pub fn anchor_sha256_hex(&self) -> String {
        self.anchor_sha256()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Whether a server's `client_anchor_sha256` (hex, any case) names a different anchor set: the
    /// one-time "this app was built with a different policy" notice (install-policy.md §4). A server
    /// that sends none compares as equal (nothing to show).
    pub fn anchor_differs(&self, server_hex: Option<&str>) -> bool {
        server_hex.is_some_and(|h| !h.eq_ignore_ascii_case(&self.anchor_sha256_hex()))
    }
}

// ---------------------------------------------------------------------------------------------------
// Server values (install-policy.md §4, api.md §19–§20)

/// The server's feature switches (install-policy.md §3.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerFeatures {
    /// 34: web viewer.
    pub web_viewer: Option<bool>,
    /// 35: HIBP through the server.
    pub hibp: Option<bool>,
    /// 36: paste / clipboard sync (S + C).
    pub paste: Option<bool>,
}

/// The FIDO metadata status (api.md §20.4: `GET /v1/meta` `mds`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MdsStatus {
    /// The BLOB serial in use.
    pub no: Option<u64>,
    /// Its `nextUpdate` (as the BLOB states it).
    pub next_update: Option<String>,
    /// Past `nextUpdate` + 30 days.
    pub stale: bool,
}

/// `GET /v1/meta` → `policy` (install-policy.md §4). Unsigned: display only, or applied where
/// stricter than the anchors. Every field is optional, so an older server (no `policy` at all) and a
/// newer one (more fields) both parse.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerPolicy {
    /// Informational preset name.
    pub preset: Option<String>,
    /// Option 1.
    pub min_security_keys: Option<u32>,
    /// Option 2: `mds_l1`, `mds_l2` or `yubikey`.
    pub authenticators: Option<String>,
    /// `min_security_keys == 0`.
    pub keyless_allowed: Option<bool>,
    /// Option 15b.
    pub keyless_delay_min_s: Option<u64>,
    /// Option 15a.
    pub keyless_delay_default_s: Option<u64>,
    /// Option 8: the server's MP re-entry ceiling.
    pub mp_max_age_s_max: Option<u64>,
    /// Option 15.
    pub stepup_validity_s: Option<u64>,
    /// Option 24.
    pub recovery_cooldown_s: Option<u64>,
    /// Option 25.
    pub recovery_claim_window_s: Option<u64>,
    /// Option 22.
    pub web_session_s: Option<u64>,
    /// Options 34–36.
    pub features: ServerFeatures,
    /// Option 40: `tailscale` or `none`.
    pub gate: Option<String>,
    /// install-policy.md §4: the hash of the client-anchor section the installer wrote (hex).
    pub client_anchor_sha256: Option<String>,
}

/// The account's mode as the server states it (data-model.md §20.1 `accounts.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerMode {
    /// ≥ 1 active security key.
    Keyed,
    /// No security key.
    Keyless,
}

/// The per-account server values of `GET /v1/session` (install-policy.md §3.1, api.md §4.15,
/// crypto §26.3.1). Unsigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerAccount {
    /// `keyed` / `keyless` (`None` from a server before IP-2: keyed).
    pub account_mode: Option<ServerMode>,
    /// The account's own MP re-entry interval (api.md §4.15).
    pub mp_max_age_s: Option<u64>,
    /// The keyless delay (crypto §26.3.1).
    pub action_delay_s: Option<u64>,
    /// Fewer keys than `min_security_keys` (install-policy.md §3.1): a banner asks for keys.
    pub below_key_count: bool,
    /// A registered key no longer meets a tightened `authenticators` (api.md §20.3): a banner.
    pub keys_below_authenticator_policy: bool,
}

// ---------------------------------------------------------------------------------------------------
// The effective policy

/// The account mode a client acts on (install-policy.md §1, crypto §26.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountMode {
    /// Keyed behaviour (D43, D46, §8.2 step-ups). Also every case that isn't confirmed keyless.
    Keyed,
    /// Keyless behaviour (crypto §26): the build allows it, and the signed record and the server both
    /// say keyless.
    Keyless,
}

/// What the client shows about the mode (crypto §26.6: "a mismatch keeps the keyed behaviour and
/// shows 'account mode not confirmed'").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ModeNotice {
    /// Nothing to show.
    None,
    /// The server says keyless, the signed record doesn't (yet): "account mode not confirmed".
    NotConfirmed,
    /// The server (and maybe the record) says keyless, but this build doesn't allow keyless mode: the
    /// client refuses to act on it (install-policy.md §3.1) and says the app must be rebuilt.
    RefusedByBuild,
}

/// A record field the client didn't apply because it was looser than the compiled anchor (or
/// malformed). For the log: names only, never values (install-policy.md §5).
pub type IgnoredField = &'static str;

/// The policy a client applies: one value per option, already the strictest of its sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectivePolicy {
    /// The mode the client acts on.
    pub mode: AccountMode,
    /// What to show about the mode.
    pub mode_notice: ModeNotice,
    /// 1a: keyless mode allowed by this build (sign-up / recovery / downgrade into keyless are
    /// refused when `false`).
    pub allow_keyless: bool,
    /// 7: minimum MP strength, bits (≥ 80).
    pub mp_min_bits: u32,
    /// 8 / 8a: MP re-entry interval, seconds: the compiled ceiling, the signed record, the server's
    /// ceiling and the account's own value, whichever is lowest.
    pub mp_max_age_s: u64,
    /// 9.
    pub persistent_quick_unlock: Permit,
    /// 10: the compiled KDF floor (the server's announced floor is applied by [`crate::kdf`]).
    pub kdf_min: KdfMin,
    /// 11: the D46 approval factor on keyed accounts. On keyless accounts crypto §26.7 fixes the
    /// factor (the approval key's per-use check) and this value doesn't apply.
    pub approval: Approval,
    /// 12.
    pub keyring_until_reboot: Permit,
    /// 13.
    pub ssh_session_confirm: Permit,
    /// 16.
    pub quick_unlock: QuickUnlock,
    /// 17, before the platform floor: see [`EffectivePolicy::pin_min_for`].
    pub pin_min: u32,
    /// 18.
    pub pin_tries: u32,
    /// 19, seconds.
    pub idle_lock_s: u32,
    /// 20, seconds.
    pub clipboard_clear_s: u32,
    /// 21, seconds.
    pub mobile_bg_lock_s: u32,
    /// 23.
    pub lock_on_screen_lock: bool,
    /// 36 (S + C).
    pub paste: bool,
    /// 37.
    pub ssh_agent: bool,
    /// 38.
    pub passkeys: bool,
    /// 39.
    pub fill_cards_ids: bool,
    /// 34, server only (display: the viewer link). `None`: the server didn't say (on).
    pub web_viewer: Option<bool>,
    /// 35, server only.
    pub hibp: Option<bool>,
    /// 22, server only: the web viewer's session length, seconds.
    pub web_session_s: Option<u64>,
    /// Record fields the client didn't apply (looser than the anchor, or malformed); the client logs
    /// their names.
    pub ignored: Vec<IgnoredField>,
}

/// The platform floors of option 17 (D60, OC-2): 4 on Linux, 6 on Windows. Invariants.
pub fn pin_floor(platform: crate::client::Platform) -> u32 {
    match platform {
        crate::client::Platform::Windows => 6,
        _ => 4,
    }
}

impl EffectivePolicy {
    /// The minimum quick-unlock PIN length on `platform`: the option, but never below the
    /// platform's floor (install-policy.md §3.5).
    pub fn pin_min_for(&self, platform: crate::client::Platform) -> u32 {
        self.pin_min.max(pin_floor(platform))
    }

    /// Whether the account is in keyless mode.
    pub fn is_keyless(&self) -> bool {
        self.mode == AccountMode::Keyless
    }
}

fn min_opt<T: Ord + Copy>(a: T, b: Option<T>) -> T {
    b.map_or(a, |b| a.min(b))
}

/// The one function every client calls (install-policy.md §8): the effective policy from the
/// compiled anchors, the signed account policy (already vetted with
/// [`AccountPolicy::check_loosening`], or `None` when the personal vault has none) and the server's
/// values (`None` fields: the server didn't say).
pub fn effective(
    compiled: &CompiledPolicy,
    signed: Option<&AccountPolicy>,
    server: Option<&ServerPolicy>,
    account: Option<&ServerAccount>,
) -> EffectivePolicy {
    let c = compiled;
    let mut ignored: Vec<IgnoredField> = Vec::new();
    let mut e = EffectivePolicy {
        mode: AccountMode::Keyed,
        mode_notice: ModeNotice::None,
        allow_keyless: c.allow_keyless,
        mp_min_bits: c.mp_min_bits,
        mp_max_age_s: u64::from(c.mp_max_age_s),
        persistent_quick_unlock: c.persistent_quick_unlock,
        kdf_min: c.kdf_min,
        approval: c.approval,
        keyring_until_reboot: c.keyring_until_reboot,
        ssh_session_confirm: c.ssh_session_confirm,
        quick_unlock: c.quick_unlock,
        pin_min: c.pin_min,
        pin_tries: c.pin_tries,
        idle_lock_s: c.idle_lock_s,
        clipboard_clear_s: c.clipboard_clear_s,
        mobile_bg_lock_s: c.mobile_bg_lock_s,
        lock_on_screen_lock: c.lock_on_screen_lock,
        paste: c.paste,
        ssh_agent: c.ssh_agent,
        passkeys: c.passkeys,
        fill_cards_ids: c.fill_cards_ids,
        web_viewer: None,
        hibp: None,
        web_session_s: None,
        ignored: Vec::new(),
    };

    if let Some(r) = signed {
        ignored.extend(r.malformed_fields().iter().copied());
        // Every field may only tighten (install-policy.md §5); a looser one is ignored.
        let mut raise = |field: IgnoredField, cur: &mut u32, v: Option<u32>, hi: u32| {
            if let Some(v) = v {
                if v >= *cur && v <= hi {
                    *cur = v;
                } else if v < *cur {
                    ignored.push(field);
                } else {
                    ignored.push(field); // out of range
                }
            }
        };
        raise(
            "mp_min_bits",
            &mut e.mp_min_bits,
            r.mp_min_bits,
            profile::ranges::MP_MIN_BITS.1,
        );
        raise(
            "pin_min",
            &mut e.pin_min,
            r.pin_min,
            profile::ranges::PIN_MIN.1,
        );
        let mut lower = |field: IgnoredField, cur: &mut u32, v: Option<u32>, lo: u32| {
            if let Some(v) = v {
                if v <= *cur && v >= lo {
                    *cur = v;
                } else {
                    ignored.push(field);
                }
            }
        };
        lower(
            "pin_tries",
            &mut e.pin_tries,
            r.pin_tries,
            profile::ranges::PIN_TRIES.0,
        );
        lower(
            "idle_lock_s",
            &mut e.idle_lock_s,
            r.idle_lock_s,
            profile::ranges::IDLE_LOCK_S.0,
        );
        lower(
            "clipboard_clear_s",
            &mut e.clipboard_clear_s,
            r.clipboard_clear_s,
            profile::ranges::CLIPBOARD_CLEAR_S.0,
        );
        lower(
            "mobile_bg_lock_s",
            &mut e.mobile_bg_lock_s,
            r.mobile_bg_lock_s,
            profile::ranges::MOBILE_BG_LOCK_S.0,
        );
        if let Some(v) = r.mp_max_age_s {
            if v <= e.mp_max_age_s && v >= u64::from(profile::ranges::MP_MAX_AGE_S.0) {
                e.mp_max_age_s = v;
            } else {
                ignored.push("mp_max_age_s");
            }
        }
        match r.approval {
            Some(Approval::Touch) => e.approval = Approval::Touch,
            Some(Approval::TouchOrBiometric) if e.approval == Approval::Touch => {
                ignored.push("approval")
            }
            _ => {}
        }
        if let Some(q) = r.quick_unlock {
            if q.rank() >= e.quick_unlock.rank() {
                e.quick_unlock = q;
            } else {
                ignored.push("quick_unlock");
            }
        }
        if r.keyring_until_reboot_forbid {
            e.keyring_until_reboot = Permit::Forbid;
        }
        if r.persistent_quick_unlock_forbid {
            e.persistent_quick_unlock = Permit::Forbid;
        }
        if r.ssh_session_confirm_forbid {
            e.ssh_session_confirm = Permit::Forbid;
        }
        for f in &r.features_off {
            match f {
                Feature::SshAgent => e.ssh_agent = false,
                Feature::Passkeys => e.passkeys = false,
                Feature::FillCardsIds => e.fill_cards_ids = false,
                Feature::Paste => e.paste = false,
            }
        }
    }

    if let Some(s) = server {
        // Server values count only where they are stricter (install-policy.md §4).
        e.mp_max_age_s = min_opt(e.mp_max_age_s, s.mp_max_age_s_max);
        if s.features.paste == Some(false) {
            e.paste = false;
        }
        e.web_viewer = s.features.web_viewer;
        e.hibp = s.features.hibp;
        e.web_session_s = s.web_session_s;
    }

    // Mode: keyless only when the build, the signed record and the server all say so.
    let server_keyless = account.and_then(|a| a.account_mode) == Some(ServerMode::Keyless);
    let signed_keyless = signed.and_then(|r| r.security_mode) == Some(SecurityMode::Keyless);
    if let Some(a) = account {
        // The account's own MP age (api.md §4.15) must be ≤ the ceilings; the client applies the min.
        e.mp_max_age_s = min_opt(e.mp_max_age_s, a.mp_max_age_s);
    }
    (e.mode, e.mode_notice) = match (c.allow_keyless, server_keyless, signed_keyless) {
        (true, true, true) => (AccountMode::Keyless, ModeNotice::None),
        (false, true, _) => (AccountMode::Keyed, ModeNotice::RefusedByBuild),
        (true, true, false) => (AccountMode::Keyed, ModeNotice::NotConfirmed),
        // The record says keyless but the server says keyed: the server's keyed mode is the stricter.
        _ => (AccountMode::Keyed, ModeNotice::None),
    };

    ignored.sort_unstable();
    ignored.dedup();
    e.ignored = ignored;
    e
}
