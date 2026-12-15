//! Domain tags (crypto.md §1.2).
//!
//! Every HKDF `info`, AEAD AD, HPKE `info`, HMAC input, hash input and signed message starts with a
//! distinct tag: an ASCII string followed by one `0x00` byte. Because no tag contains `0x00` before its
//! terminator, no tag is a prefix of another, so two constructions can never produce the same input.
//!
//! Write a tag with [`Encoder::tag`](super::Encoder::tag) and check one with
//! [`Decoder::tag`](super::Decoder::tag). Never spell a tag as a string literal elsewhere.

use core::fmt;

/// A domain tag: `"pvault/v1/..."` followed by one `0x00` byte.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DomainTag {
    /// The tag bytes including the trailing `0x00`.
    with_nul: &'static str,
}

impl DomainTag {
    /// The bytes that go on the wire, including the trailing `0x00`.
    pub const fn as_bytes(&self) -> &'static [u8] {
        self.with_nul.as_bytes()
    }

    /// The tag's name without the trailing `0x00`, e.g. `"pvault/v1/kek"`.
    pub fn name(&self) -> &'static str {
        // Every tag is built by `tag!`, which appends exactly one NUL.
        self.with_nul.strip_suffix('\0').unwrap_or(self.with_nul)
    }

    /// Length on the wire, including the trailing `0x00`.
    pub const fn len(&self) -> usize {
        self.with_nul.len()
    }

    /// Always `false`; present because `len` is.
    pub const fn is_empty(&self) -> bool {
        self.with_nul.is_empty()
    }
}

impl fmt::Debug for DomainTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DomainTag({:?})", self.name())
    }
}

macro_rules! tag {
    ($name:literal) => {
        DomainTag {
            with_nul: concat!($name, "\0"),
        }
    };
}

/// HKDF info: `MK` → `AuthKey` (§2.4).
pub const AUTH_KEY: DomainTag = tag!("pvault/v1/auth-key");
/// HKDF info: `MK` → `KEK` (§2.4).
pub const KEK: DomainTag = tag!("pvault/v1/kek");
/// HKDF info: `RecoveryKey` → `RecoveryWrapKey` (§7.1).
pub const RECOVERY_WRAP: DomainTag = tag!("pvault/v1/recovery-wrap");
/// HKDF info: `RecoveryKey` → `RecoveryAuthKey` (§7.1).
pub const RECOVERY_AUTH: DomainTag = tag!("pvault/v1/recovery-auth");
/// SHA-256 prefix for the printed recovery-kit checksum (§7.2).
pub const RECOVERY_CHECKSUM: DomainTag = tag!("pvault/v1/recovery-checksum");
/// AD: user key bundle wrapped by `KEK` (§3.2).
pub const BUNDLE_KEK: DomainTag = tag!("pvault/v1/bundle/kek");
/// AD: user key bundle wrapped by `RecoveryWrapKey` (§3.2).
pub const BUNDLE_RECOVERY: DomainTag = tag!("pvault/v1/bundle/recovery");
/// HPKE info: `VaultKey` grant (§3.3).
pub const VAULT_KEY: DomainTag = tag!("pvault/v1/vault-key");
/// AD: `ItemKey` wrapped by `VaultKey` (§4.1).
pub const ITEM_KEY: DomainTag = tag!("pvault/v1/item-key");
/// AD: item overview part (§4.1).
pub const ITEM_OVERVIEW: DomainTag = tag!("pvault/v1/item/overview");
/// AD: item details part (§4.1).
pub const ITEM_DETAILS: DomainTag = tag!("pvault/v1/item/details");
/// AD: every attachment STREAM chunk (§6).
pub const ATTACHMENT: DomainTag = tag!("pvault/v1/attachment");
/// Ed25519 message prefix: every `AccountManifest` kind (§5.1).
pub const ACCOUNT_MANIFEST: DomainTag = tag!("pvault/v1/account-manifest");
/// Ed25519 message prefix: `VaultManifest` (§5.1).
pub const VAULT_MANIFEST: DomainTag = tag!("pvault/v1/vault-manifest");
/// SHA-256 prefix for the item record hash (§5.1).
pub const ITEM_RECORD: DomainTag = tag!("pvault/v1/item-record");
/// Device signature message prefix: device-login (§8.1).
pub const DEVICE_LOGIN: DomainTag = tag!("pvault/v1/device-login");
/// Device signature message prefix: device-op (§8.1).
pub const DEVICE_OP: DomainTag = tag!("pvault/v1/device-op");
/// AD: `DeviceSignKP` seed wrapped by `KEK` (Linux without TPM, §8.1).
pub const DEVICE_KEY: DomainTag = tag!("pvault/v1/device-key");
/// AD: device-local `KEK` blob (§8.3).
pub const LOCAL_UNLOCK: DomainTag = tag!("pvault/v1/local-unlock");
/// HMAC input prefix: pre-login decoy `account_id` and salt for unknown usernames (§2.4).
pub const PRELOGIN_DECOY: DomainTag = tag!("pvault/v1/prelogin-decoy");
/// HMAC input prefix: HIBP decoy prefixes and padding pool (api.md §7.1, CR-9).
pub const HIBP_DECOY: DomainTag = tag!("pvault/v1/hibp-decoy");
/// Ed25519 message prefix: web-bundle manifest signed by `ReleaseSignKP` (§16).
pub const WEB_BUNDLE: DomainTag = tag!("pvault/v1/web-bundle");
/// Device signature message prefix: the device's local approval keys (§8.4).
pub const APPROVAL_KEYS: DomainTag = tag!("pvault/v1/approval-keys");
/// Device signature message prefix: the **new** `DeviceSignKP` proves possession at an in-place
/// key upgrade (§25, D74).
pub const DEVICE_KEY_CHANGE: DomainTag = tag!("pvault/v1/device-key-change");
/// SHA-256 prefix: the `clientDataHash` of a local approval touch (§8.4).
pub const APPROVAL_TOUCH: DomainTag = tag!("pvault/v1/approval-touch");
/// The derived step-up challenge (crypto §8.2, IP-4).
pub const STEPUP_CHALLENGE: DomainTag = tag!("pvault/v1/stepup-challenge");
/// `ApprovalSignKP` message prefix: approvals, cancels and keyless confirmations (§26.5, D76).
pub const DEVICE_APPROVAL: DomainTag = tag!("pvault/v1/device-approval");
/// The new `ApprovalSignKP` proves possession at registration (§26.5).
pub const APPROVAL_KEY: DomainTag = tag!("pvault/v1/approval-key");
/// SHA-256 prefix: the App Attest `clientDataHash` binding the device keys (§26.11).
pub const APP_ATTEST: DomainTag = tag!("pvault/v1/app-attest");
/// HPKE info: the `PasteRootKey` grant to the user's own `UserKP.pk` (§23.2, D72).
pub const PASTE_ROOT: DomainTag = tag!("pvault/v1/paste-root");
/// Ed25519 message prefix: the `UserSignKP` signature over a paste-root grant (§23.2).
pub const PASTE_ROOT_SIG: DomainTag = tag!("pvault/v1/paste-root-sig");
/// AD: a `PasteKey` wrapped by the `PasteRootKey` (§23.3).
pub const PASTE_KEY: DomainTag = tag!("pvault/v1/paste-key");
/// AD: a paste body (§23.3).
pub const PASTE_BODY: DomainTag = tag!("pvault/v1/paste/body");
/// AD: every STREAM chunk of a paste file (§23.4).
pub const PASTE_FILE: DomainTag = tag!("pvault/v1/paste/file");
/// HMAC input prefix: the vault-secret match set (§23.7).
pub const PASTE_MATCH: DomainTag = tag!("pvault/v1/paste-match");

/// Tags reserved for later use (§1.2). They exist so nothing else takes the name; v1 code must not use
/// them until the spec defines their construction.
pub mod reserved {
    use super::DomainTag;

    /// Reserved: app-level server identity key (OPEN-12). Not used in v1.
    pub const SERVER_IDENTITY: DomainTag = tag!("pvault/v1/server-identity");
    /// Reserved for D15: `VaultKey` commitment in a signed member list (§3.3, §5.3, CR-24).
    pub const VAULT_KEY_COMMIT: DomainTag = tag!("pvault/v1/vault-key-commit");

    /// Every reserved tag.
    pub const ALL: &[DomainTag] = &[SERVER_IDENTITY, VAULT_KEY_COMMIT];
}

/// Every tag in use in v1.
pub const ACTIVE: &[DomainTag] = &[
    AUTH_KEY,
    KEK,
    RECOVERY_WRAP,
    RECOVERY_AUTH,
    RECOVERY_CHECKSUM,
    BUNDLE_KEK,
    BUNDLE_RECOVERY,
    VAULT_KEY,
    ITEM_KEY,
    ITEM_OVERVIEW,
    ITEM_DETAILS,
    ATTACHMENT,
    ACCOUNT_MANIFEST,
    VAULT_MANIFEST,
    ITEM_RECORD,
    DEVICE_LOGIN,
    DEVICE_OP,
    DEVICE_KEY,
    LOCAL_UNLOCK,
    PRELOGIN_DECOY,
    HIBP_DECOY,
    WEB_BUNDLE,
    APPROVAL_KEYS,
    DEVICE_KEY_CHANGE,
    APPROVAL_TOUCH,
    STEPUP_CHALLENGE,
    DEVICE_APPROVAL,
    APPROVAL_KEY,
    APP_ATTEST,
    PASTE_ROOT,
    PASTE_ROOT_SIG,
    PASTE_KEY,
    PASTE_BODY,
    PASTE_FILE,
    PASTE_MATCH,
];

/// Retired tag names (§1.2). Deliberately not constants: they must never be used again.
pub const RETIRED_NAMES: &[&str] = &[
    "pvault/v1/self-grant",
    "pvault/v1/server-wrap",
    "pvault/v1/auth-pepper",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> impl Iterator<Item = DomainTag> {
        ACTIVE.iter().chain(reserved::ALL).copied()
    }

    #[test]
    fn every_tag_is_ascii_prefixed_and_nul_terminated_once() {
        for t in all() {
            let b = t.as_bytes();
            assert!(b.starts_with(b"pvault/v1/"), "{t:?}");
            assert_eq!(b.last(), Some(&0), "{t:?}");
            assert_eq!(b.iter().filter(|&&c| c == 0).count(), 1, "{t:?}");
            assert!(b.is_ascii(), "{t:?}");
            assert_eq!(t.len(), t.name().len() + 1);
            assert!(!t.is_empty());
        }
    }

    #[test]
    fn tags_are_distinct_and_none_is_a_prefix_of_another() {
        let tags: Vec<_> = all().collect();
        for (i, a) in tags.iter().enumerate() {
            for (j, b) in tags.iter().enumerate() {
                if i != j {
                    assert_ne!(a.name(), b.name());
                    assert!(
                        !b.as_bytes().starts_with(a.as_bytes()),
                        "{a:?} prefixes {b:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn retired_names_are_not_in_use() {
        for name in RETIRED_NAMES {
            assert!(all().all(|t| t.name() != *name), "{name} is retired");
        }
    }

    #[test]
    fn spec_spelling() {
        // Spot checks against crypto.md §1.2, byte for byte.
        assert_eq!(KEK.as_bytes(), b"pvault/v1/kek\0");
        assert_eq!(ITEM_OVERVIEW.as_bytes(), b"pvault/v1/item/overview\0");
        assert_eq!(BUNDLE_RECOVERY.as_bytes(), b"pvault/v1/bundle/recovery\0");
        assert_eq!(WEB_BUNDLE.name(), "pvault/v1/web-bundle");
        assert_eq!(PASTE_BODY.as_bytes(), b"pvault/v1/paste/body\0");
        assert_eq!(PASTE_MATCH.name(), "pvault/v1/paste-match");
        assert_eq!(
            DEVICE_KEY_CHANGE.as_bytes(),
            b"pvault/v1/device-key-change\0"
        );
        assert_eq!(DEVICE_APPROVAL.as_bytes(), b"pvault/v1/device-approval\0");
        assert_eq!(APPROVAL_KEY.as_bytes(), b"pvault/v1/approval-key\0");
        assert_eq!(APP_ATTEST.as_bytes(), b"pvault/v1/app-attest\0");
        assert_eq!(STEPUP_CHALLENGE.as_bytes(), b"pvault/v1/stepup-challenge\0");
        assert_eq!(ACTIVE.len(), 35);
    }
}
