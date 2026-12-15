//! The client trust anchors of the deployment profile (install-policy.md §1 kind C, §3, §8): the
//! `PVAULT_POLICY_*` keys, their ranges, their Strict defaults and their parser.
//!
//! This file is plain `std` Rust with no crate imports, because `build.rs` compiles it too
//! (`#[path]`): the build parses the profile with exactly the code the crate tests, and emits
//! [`CompiledPolicy::rust_literal`] as the constant `pvault_core::policy::COMPILED`.
//!
//! Value syntax (one `KEY=value` per line, as the rest of the profile):
//! - durations: an unsigned integer and a unit, `s`, `m`, `h` or `d` (`14d`, `15m`, `30s`);
//! - `PVAULT_POLICY_KDF_MIN`: `<MiB>,<t>` (`64,3`);
//! - switches and choices: the spec's own words (`yes`/`no`, `allow`/`forbid`, `on`/`off`,
//!   `touch`/`touch_or_biometric`, `all`/`mobile_only`/`none`);
//! - numbers: an unsigned integer.
//!
//! A missing key is its Strict value; a value outside its range, a malformed value or an unknown
//! `PVAULT_POLICY_*` key fails the build (install-policy §8: "a key outside its range fails the build.
//! A missing key = Strict").

#![allow(dead_code)]

use std::fmt;

/// Every profile key of a client anchor, in the order of install-policy.md §3.
pub const POLICY_KEYS: [&str; 19] = [
    "PVAULT_POLICY_ALLOW_KEYLESS",
    "PVAULT_POLICY_MP_MIN_BITS",
    "PVAULT_POLICY_MP_MAX_AGE",
    "PVAULT_POLICY_PERSISTENT_QUICK_UNLOCK",
    "PVAULT_POLICY_KDF_MIN",
    "PVAULT_POLICY_APPROVAL",
    "PVAULT_POLICY_KEYRING_UNTIL_REBOOT",
    "PVAULT_POLICY_SSH_SESSION_CONFIRM",
    "PVAULT_POLICY_QUICK_UNLOCK",
    "PVAULT_POLICY_PIN_MIN",
    "PVAULT_POLICY_PIN_TRIES",
    "PVAULT_POLICY_IDLE_LOCK",
    "PVAULT_POLICY_CLIPBOARD_CLEAR",
    "PVAULT_POLICY_MOBILE_BG_LOCK",
    "PVAULT_POLICY_LOCK_ON_SCREEN_LOCK",
    "PVAULT_POLICY_PASTE",
    "PVAULT_POLICY_SSH_AGENT",
    "PVAULT_POLICY_PASSKEYS",
    "PVAULT_POLICY_FILL_CARDS_IDS",
];

const POLICY_KEY_FILL_CARDS_IDS: &str = "PVAULT_POLICY_FILL_CARDS_IDS";

/// Prefix shared by every client-anchor key.
pub const POLICY_PREFIX: &str = "PVAULT_POLICY_";

const MIN: u32 = 60;
const HOUR: u32 = 3600;
const DAY: u32 = 86_400;

/// Range and Strict value of each numeric option (install-policy.md §3). Durations are in seconds.
pub mod ranges {
    use super::{DAY, HOUR, MIN};

    /// Option 7: minimum MP strength, bits (raise-only, D79).
    pub const MP_MIN_BITS: (u32, u32, u32) = (80, 128, 80);
    /// Option 8a: MP re-entry interval, client ceiling.
    pub const MP_MAX_AGE_S: (u32, u32, u32) = (HOUR, 30 * DAY, 14 * DAY);
    /// Option 10: Argon2id memory floor, MiB (one of 64, 128, 256).
    pub const KDF_MIN_MIB: [u32; 3] = [64, 128, 256];
    /// Option 10: Argon2id iteration floor.
    pub const KDF_MIN_T: (u32, u32, u32) = (3, 10, 3);
    /// Option 17: minimum quick-unlock PIN length (the platform floors 4 Linux / 6 Windows still
    /// apply on top, [`crate::policy::EffectivePolicy::pin_min_for`]).
    pub const PIN_MIN: (u32, u32, u32) = (4, 12, 4);
    /// Option 18: wrong PINs before the quick-unlock record is wiped.
    pub const PIN_TRIES: (u32, u32, u32) = (3, 10, 5);
    /// Option 19: idle lock ceiling.
    pub const IDLE_LOCK_S: (u32, u32, u32) = (MIN, 24 * HOUR, 15 * MIN);
    /// Option 20: clipboard clear.
    pub const CLIPBOARD_CLEAR_S: (u32, u32, u32) = (5, 600, 30);
    /// Option 21: mobile background lock.
    pub const MOBILE_BG_LOCK_S: (u32, u32, u32) = (0, 15 * MIN, 60);
}

/// Option 11, the D46 approval factor. Stricter: [`Approval::Touch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Approval {
    /// A security-key touch (keyed accounts; keyless accounts use the approval key, crypto §26.7).
    Touch,
    /// A touch, or fingerprint (fprintd) on keyed accounts.
    TouchOrBiometric,
}

/// Option 16, where quick unlock may be offered. Stricter: [`QuickUnlock::None`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuickUnlock {
    /// Mobile, and desktops with a hardware key (today's behaviour).
    All,
    /// Mobile apps only.
    MobileOnly,
    /// Nowhere: every unlock asks for the `MP`.
    None,
}

/// Options 9, 12, 13: a local feature the build may forbid. Stricter: [`Permit::Forbid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permit {
    /// The user may turn it on per device (off by default).
    Allow,
    /// Never offered.
    Forbid,
}

/// Option 10, the KDF floor this build applies to new records and to the remembered record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KdfMin {
    /// Memory, MiB (64, 128 or 256).
    pub m_mib: u32,
    /// Iterations (3–10).
    pub t: u32,
}

/// The client anchors compiled into this build (install-policy.md §1 kind C). Every field is the
/// resolved value: a key missing from the profile holds its Strict value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompiledPolicy {
    /// 1a: keyless mode allowed in this build.
    pub allow_keyless: bool,
    /// 7: minimum MP strength, bits.
    pub mp_min_bits: u32,
    /// 8a: MP re-entry interval ceiling, seconds.
    pub mp_max_age_s: u32,
    /// 9: per-device "MP after reboot" opt-out (D64).
    pub persistent_quick_unlock: Permit,
    /// 10: KDF floor.
    pub kdf_min: KdfMin,
    /// 11: D46 approval factor.
    pub approval: Approval,
    /// 12: keyring open until reboot (D63).
    pub keyring_until_reboot: Permit,
    /// 13: ssh-agent "per session" confirm mode.
    pub ssh_session_confirm: Permit,
    /// 16: quick unlock.
    pub quick_unlock: QuickUnlock,
    /// 17: minimum quick-unlock PIN length (raised further by the platform floor).
    pub pin_min: u32,
    /// 18: wrong PINs before the record is wiped.
    pub pin_tries: u32,
    /// 19: idle lock ceiling, seconds.
    pub idle_lock_s: u32,
    /// 20: clipboard clear, seconds.
    pub clipboard_clear_s: u32,
    /// 21: mobile background lock, seconds.
    pub mobile_bg_lock_s: u32,
    /// 23: lock on screen lock / suspend.
    pub lock_on_screen_lock: bool,
    /// 36: paste / clipboard sync.
    pub paste: bool,
    /// 37: ssh-agent.
    pub ssh_agent: bool,
    /// 38: passkey provider.
    pub passkeys: bool,
    /// 39: autofill of cards and identities.
    pub fill_cards_ids: bool,
}

impl CompiledPolicy {
    /// The Strict preset, value for value today's behaviour (install-policy.md §2).
    pub const STRICT: CompiledPolicy = CompiledPolicy {
        allow_keyless: false,
        mp_min_bits: ranges::MP_MIN_BITS.2,
        mp_max_age_s: ranges::MP_MAX_AGE_S.2,
        persistent_quick_unlock: Permit::Allow,
        kdf_min: KdfMin {
            m_mib: 64,
            t: ranges::KDF_MIN_T.2,
        },
        approval: Approval::Touch,
        keyring_until_reboot: Permit::Allow,
        ssh_session_confirm: Permit::Allow,
        quick_unlock: QuickUnlock::All,
        pin_min: ranges::PIN_MIN.2,
        pin_tries: ranges::PIN_TRIES.2,
        idle_lock_s: ranges::IDLE_LOCK_S.2,
        clipboard_clear_s: ranges::CLIPBOARD_CLEAR_S.2,
        mobile_bg_lock_s: ranges::MOBILE_BG_LOCK_S.2,
        lock_on_screen_lock: true,
        paste: true,
        ssh_agent: true,
        passkeys: true,
        fill_cards_ids: true,
    };

    /// Parses the profile: `get(key)` returns the key's value (environment first, then the file:
    /// the caller decides), `present` lists every `PVAULT_POLICY_*` key the sources mention, so a
    /// misspelt key fails instead of silently keeping a default.
    pub fn from_profile<'a>(
        get: impl Fn(&str) -> Option<String>,
        present: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, ProfileError> {
        for k in present {
            if k.starts_with(POLICY_PREFIX) && !POLICY_KEYS.contains(&k) {
                return Err(ProfileError::UnknownKey(k.to_owned()));
            }
        }
        let mut p = Self::STRICT;
        let each = |key: &'static str, f: &mut dyn FnMut(&str) -> Result<(), String>| match get(key)
        {
            Some(v) => f(v.trim()).map_err(|why| ProfileError::Invalid {
                key,
                value: v.clone(),
                why,
            }),
            None => Ok(()),
        };
        each("PVAULT_POLICY_ALLOW_KEYLESS", &mut |v| {
            p.allow_keyless = yes_no(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_MP_MIN_BITS", &mut |v| {
            p.mp_min_bits = number(v, ranges::MP_MIN_BITS)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_MP_MAX_AGE", &mut |v| {
            p.mp_max_age_s = duration(v, ranges::MP_MAX_AGE_S)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_PERSISTENT_QUICK_UNLOCK", &mut |v| {
            p.persistent_quick_unlock = permit(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_KDF_MIN", &mut |v| {
            p.kdf_min = kdf_min(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_APPROVAL", &mut |v| {
            p.approval = Approval::parse(v).ok_or("expected touch or touch_or_biometric")?;
            Ok(())
        })?;
        each("PVAULT_POLICY_KEYRING_UNTIL_REBOOT", &mut |v| {
            p.keyring_until_reboot = permit(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_SSH_SESSION_CONFIRM", &mut |v| {
            p.ssh_session_confirm = permit(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_QUICK_UNLOCK", &mut |v| {
            p.quick_unlock = QuickUnlock::parse(v).ok_or("expected all, mobile_only or none")?;
            Ok(())
        })?;
        each("PVAULT_POLICY_PIN_MIN", &mut |v| {
            p.pin_min = number(v, ranges::PIN_MIN)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_PIN_TRIES", &mut |v| {
            p.pin_tries = number(v, ranges::PIN_TRIES)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_IDLE_LOCK", &mut |v| {
            p.idle_lock_s = duration(v, ranges::IDLE_LOCK_S)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_CLIPBOARD_CLEAR", &mut |v| {
            p.clipboard_clear_s = duration(v, ranges::CLIPBOARD_CLEAR_S)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_MOBILE_BG_LOCK", &mut |v| {
            p.mobile_bg_lock_s = duration(v, ranges::MOBILE_BG_LOCK_S)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_LOCK_ON_SCREEN_LOCK", &mut |v| {
            p.lock_on_screen_lock = on_off(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_PASTE", &mut |v| {
            p.paste = on_off(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_SSH_AGENT", &mut |v| {
            p.ssh_agent = on_off(v)?;
            Ok(())
        })?;
        each("PVAULT_POLICY_PASSKEYS", &mut |v| {
            p.passkeys = on_off(v)?;
            Ok(())
        })?;
        each(POLICY_KEY_FILL_CARDS_IDS, &mut |v| {
            p.fill_cards_ids = on_off(v)?;
            Ok(())
        })?;
        Ok(p)
    }

    /// The profile lines that reproduce this policy, every key, sorted by key, in the canonical value
    /// form (durations in seconds with `s`). [`crate::policy::CompiledPolicy::anchor_sha256`] hashes
    /// exactly these lines.
    pub fn canonical_lines(&self) -> Vec<String> {
        let mut v = vec![
            line(
                "PVAULT_POLICY_ALLOW_KEYLESS",
                yes_no_str(self.allow_keyless),
            ),
            line("PVAULT_POLICY_MP_MIN_BITS", self.mp_min_bits.to_string()),
            line(
                "PVAULT_POLICY_MP_MAX_AGE",
                format!("{}s", self.mp_max_age_s),
            ),
            line(
                "PVAULT_POLICY_PERSISTENT_QUICK_UNLOCK",
                self.persistent_quick_unlock.as_str(),
            ),
            line(
                "PVAULT_POLICY_KDF_MIN",
                format!("{},{}", self.kdf_min.m_mib, self.kdf_min.t),
            ),
            line("PVAULT_POLICY_APPROVAL", self.approval.as_str()),
            line(
                "PVAULT_POLICY_KEYRING_UNTIL_REBOOT",
                self.keyring_until_reboot.as_str(),
            ),
            line(
                "PVAULT_POLICY_SSH_SESSION_CONFIRM",
                self.ssh_session_confirm.as_str(),
            ),
            line("PVAULT_POLICY_QUICK_UNLOCK", self.quick_unlock.as_str()),
            line("PVAULT_POLICY_PIN_MIN", self.pin_min.to_string()),
            line("PVAULT_POLICY_PIN_TRIES", self.pin_tries.to_string()),
            line("PVAULT_POLICY_IDLE_LOCK", format!("{}s", self.idle_lock_s)),
            line(
                "PVAULT_POLICY_CLIPBOARD_CLEAR",
                format!("{}s", self.clipboard_clear_s),
            ),
            line(
                "PVAULT_POLICY_MOBILE_BG_LOCK",
                format!("{}s", self.mobile_bg_lock_s),
            ),
            line(
                "PVAULT_POLICY_LOCK_ON_SCREEN_LOCK",
                on_off_str(self.lock_on_screen_lock),
            ),
            line("PVAULT_POLICY_PASTE", on_off_str(self.paste)),
            line("PVAULT_POLICY_SSH_AGENT", on_off_str(self.ssh_agent)),
            line("PVAULT_POLICY_PASSKEYS", on_off_str(self.passkeys)),
            line(POLICY_KEY_FILL_CARDS_IDS, on_off_str(self.fill_cards_ids)),
        ];
        v.sort();
        v
    }

    /// Rust source of a `CompiledPolicy` literal (for `build.rs`; paths relative to `policy`).
    pub fn rust_literal(&self) -> String {
        format!(
            "CompiledPolicy {{ allow_keyless: {}, mp_min_bits: {}, mp_max_age_s: {}, \
             persistent_quick_unlock: Permit::{:?}, kdf_min: KdfMin {{ m_mib: {}, t: {} }}, \
             approval: Approval::{:?}, keyring_until_reboot: Permit::{:?}, \
             ssh_session_confirm: Permit::{:?}, quick_unlock: QuickUnlock::{:?}, pin_min: {}, \
             pin_tries: {}, idle_lock_s: {}, clipboard_clear_s: {}, mobile_bg_lock_s: {}, \
             lock_on_screen_lock: {}, paste: {}, ssh_agent: {}, passkeys: {}, fill_cards_ids: {} }}",
            self.allow_keyless,
            self.mp_min_bits,
            self.mp_max_age_s,
            self.persistent_quick_unlock,
            self.kdf_min.m_mib,
            self.kdf_min.t,
            self.approval,
            self.keyring_until_reboot,
            self.ssh_session_confirm,
            self.quick_unlock,
            self.pin_min,
            self.pin_tries,
            self.idle_lock_s,
            self.clipboard_clear_s,
            self.mobile_bg_lock_s,
            self.lock_on_screen_lock,
            self.paste,
            self.ssh_agent,
            self.passkeys,
            self.fill_cards_ids,
        )
    }
}

fn line(key: &str, v: impl AsRef<str>) -> String {
    format!("{key}={}", v.as_ref())
}

impl Approval {
    /// The profile / record word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::TouchOrBiometric => "touch_or_biometric",
        }
    }

    /// Parses the profile / record word.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "touch" => Some(Self::Touch),
            "touch_or_biometric" => Some(Self::TouchOrBiometric),
            _ => None,
        }
    }
}

impl QuickUnlock {
    /// The profile / record word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::MobileOnly => "mobile_only",
            Self::None => "none",
        }
    }

    /// Parses the profile / record word.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "all" => Some(Self::All),
            "mobile_only" => Some(Self::MobileOnly),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    /// Strictness rank: higher is stricter.
    pub const fn rank(self) -> u8 {
        match self {
            Self::All => 0,
            Self::MobileOnly => 1,
            Self::None => 2,
        }
    }
}

impl Permit {
    /// The profile / record word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Forbid => "forbid",
        }
    }
}

/// Why the profile's policy part is unusable. The build prints it and stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// A `PVAULT_POLICY_*` key this build doesn't know (a typo would otherwise keep a default).
    UnknownKey(String),
    /// A value outside its range or malformed.
    Invalid {
        /// The key.
        key: &'static str,
        /// The value as written (policy values are never secret).
        value: String,
        /// What was expected.
        why: String,
    },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey(k) => write!(f, "{k}: unknown client policy key"),
            Self::Invalid { key, value, why } => write!(f, "{key}={value:?}: {why}"),
        }
    }
}

impl std::error::Error for ProfileError {}

fn yes_no(v: &str) -> Result<bool, String> {
    match v {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err("expected yes or no".into()),
    }
}

fn yes_no_str(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn on_off(v: &str) -> Result<bool, String> {
    match v {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("expected on or off".into()),
    }
}

fn on_off_str(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn permit(v: &str) -> Result<Permit, String> {
    match v {
        "allow" => Ok(Permit::Allow),
        "forbid" => Ok(Permit::Forbid),
        _ => Err("expected allow or forbid".into()),
    }
}

fn uint(v: &str) -> Result<u32, String> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected an unsigned integer".into());
    }
    v.parse().map_err(|_| "number too large".into())
}

fn number(v: &str, (lo, hi, _): (u32, u32, u32)) -> Result<u32, String> {
    let n = uint(v)?;
    if (lo..=hi).contains(&n) {
        Ok(n)
    } else {
        Err(format!("out of range {lo}..={hi}"))
    }
}

/// Parses `<n><unit>` with unit `s`, `m`, `h` or `d` into seconds.
pub fn parse_duration(v: &str) -> Result<u32, String> {
    let unit = v
        .chars()
        .last()
        .ok_or_else(|| "expected a duration such as 30s, 15m, 1h or 14d".to_owned())?;
    let mult = match unit {
        's' => 1,
        'm' => MIN,
        'h' => HOUR,
        'd' => DAY,
        _ => return Err("expected a duration such as 30s, 15m, 1h or 14d".into()),
    };
    uint(&v[..v.len() - 1])?
        .checked_mul(mult)
        .ok_or_else(|| "duration too large".into())
}

fn duration(v: &str, (lo, hi, _): (u32, u32, u32)) -> Result<u32, String> {
    let s = parse_duration(v)?;
    if (lo..=hi).contains(&s) {
        Ok(s)
    } else {
        Err(format!("out of range {lo}s..={hi}s"))
    }
}

fn kdf_min(v: &str) -> Result<KdfMin, String> {
    let (m, t) = v
        .split_once(',')
        .ok_or_else(|| "expected <MiB>,<t> such as 64,3".to_owned())?;
    let m_mib = uint(m.trim())?;
    if !ranges::KDF_MIN_MIB.contains(&m_mib) {
        return Err("memory must be 64, 128 or 256 (MiB)".into());
    }
    let t = number(t.trim(), ranges::KDF_MIN_T)?;
    Ok(KdfMin { m_mib, t })
}
