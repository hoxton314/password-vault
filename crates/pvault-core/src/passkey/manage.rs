//! Managing stored passkeys (data-model.md §21.1–21.3, D111 AP-D2/D3/D8): rename (`label`), delete,
//! and the daily `last_used_at`. Pure edits of a login's two parts; the client levels
//! ([`crate::client::Client::passkey_rename`] and siblings) commit them as ordinary item writes.
//!
//! None of these exposes key material: the listing ([`passkey_infos`]) returns metadata only.

use super::PasskeyError;
use crate::model::{LoginDetails, LoginOverview, MAX_PASSKEY_LABEL_CHARS, Ms};

/// One UTC day in milliseconds.
pub const DAY_MS: Ms = 86_400_000;

/// What a passkey list shows (api.md §22 `PasskeyList`): metadata only, no key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyInfo {
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// The relying party id (the site).
    pub rp_id: String,
    /// The RP's user name.
    pub user_name: String,
    /// The RP's display name.
    pub user_display_name: Option<String>,
    /// The owner's own name for it (§21.1).
    pub label: Option<String>,
    /// When created.
    pub created_at: Ms,
    /// The UTC day of the last sign-in (§21.2), if known.
    pub last_used_at: Option<Ms>,
}

/// The passkeys of a login, in the overview's order, with `last_used_at` from the details.
pub fn passkey_infos(lo: &LoginOverview, ld: &LoginDetails) -> Vec<PasskeyInfo> {
    lo.passkeys
        .iter()
        .map(|r| PasskeyInfo {
            credential_id: r.credential_id.clone(),
            rp_id: r.rp_id.clone(),
            user_name: r.user_name.clone(),
            user_display_name: r.user_display_name.clone(),
            label: r.label.clone(),
            created_at: r.created_at,
            last_used_at: ld
                .passkey_secrets
                .iter()
                .find(|s| s.credential_id == r.credential_id)
                .and_then(|s| s.last_used_at),
        })
        .collect()
}

/// Sets a passkey's `label` (§21.1): trimmed; empty removes it; more than
/// [`MAX_PASSKEY_LABEL_CHARS`] characters is refused (`passkey_label_too_long`). Never touches the
/// RP's `user_name` / `user_display_name` (AP-D8). Returns whether anything changed;
/// `passkey_no_credential` if the login has no such passkey.
pub fn set_label(
    lo: &mut LoginOverview,
    credential_id: &[u8],
    label: &str,
) -> Result<bool, PasskeyError> {
    // Control characters and line breaks are dropped (review F9): a label is one line of text.
    let cleaned: String = label.chars().filter(|c| !c.is_control()).collect();
    let label = cleaned.trim();
    if label.chars().count() > MAX_PASSKEY_LABEL_CHARS {
        return Err(PasskeyError::LabelTooLong);
    }
    let r = lo
        .passkeys
        .iter_mut()
        .find(|r| r.credential_id == credential_id)
        .ok_or(PasskeyError::NoCredential)?;
    let new = (!label.is_empty()).then(|| label.to_owned());
    if r.label == new {
        return Ok(false);
    }
    r.label = new;
    Ok(true)
}

/// Deletes a passkey (§21.3): its `PasskeyRef` **and** its `PasskeySecret`, in one edit, so the §2.4
/// set rule holds afterwards. The private key is dropped (wiped), not kept anywhere. Returns whether
/// anything was removed.
pub fn remove(lo: &mut LoginOverview, ld: &mut LoginDetails, credential_id: &[u8]) -> bool {
    let (refs, secrets) = (lo.passkeys.len(), ld.passkey_secrets.len());
    lo.passkeys.retain(|r| r.credential_id != credential_id);
    ld.passkey_secrets
        .retain(|s| s.credential_id != credential_id);
    lo.passkeys.len() != refs || ld.passkey_secrets.len() != secrets
}

/// `now` rounded down to its UTC day (§21.2).
pub fn utc_day(now: Ms) -> Ms {
    now - now % DAY_MS
}

/// Records a successful assertion (§21.2, AP-D3): sets `last_used_at` to today's UTC day, **at most
/// once per passkey per day** (nothing if the stored day is today or later). Returns whether the item
/// changed, i.e. whether the caller commits a write.
pub fn mark_used(ld: &mut LoginDetails, credential_id: &[u8], now: Ms) -> bool {
    let today = utc_day(now);
    let Some(s) = ld
        .passkey_secrets
        .iter_mut()
        .find(|s| s.credential_id == credential_id)
    else {
        return false;
    };
    if s.last_used_at.is_some_and(|d| d >= today) {
        return false;
    }
    s.last_used_at = Some(today);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Extra, PasskeyRef, PasskeySecret};
    use crate::secret::SecretBytes;

    fn login(ids: &[u8]) -> (LoginOverview, LoginDetails) {
        let lo = LoginOverview {
            passkeys: ids
                .iter()
                .map(|&c| PasskeyRef {
                    credential_id: vec![c],
                    rp_id: "example.test".into(),
                    user_handle: vec![c],
                    user_name: "alice@example.com".into(),
                    user_display_name: Some("Alice".into()),
                    created_at: 5,
                    label: None,
                    extra: Extra::default(),
                })
                .collect(),
            ..LoginOverview::default()
        };
        let ld = LoginDetails {
            passkey_secrets: ids
                .iter()
                .map(|&c| PasskeySecret {
                    credential_id: vec![c],
                    alg: -7,
                    private_key: SecretBytes::from_slice(&[c; 32]),
                    sign_count: 0,
                    backup_eligible: true,
                    backup_state: true,
                    last_used_at: None,
                    extra: Extra::default(),
                })
                .collect(),
            ..LoginDetails::default()
        };
        (lo, ld)
    }

    #[test]
    fn rename_sets_label_only() {
        let (mut lo, _) = login(&[1, 2]);
        assert_eq!(set_label(&mut lo, &[1], "  Work key "), Ok(true));
        assert_eq!(set_label(&mut lo, &[1], "Work key"), Ok(false));
        assert_eq!(lo.passkeys[0].label.as_deref(), Some("Work key"));
        assert_eq!(lo.passkeys[0].user_name, "alice@example.com");
        assert_eq!(lo.passkeys[0].user_display_name.as_deref(), Some("Alice"));
        assert_eq!(set_label(&mut lo, &[1], "Home\n key\u{7}"), Ok(true));
        assert_eq!(lo.passkeys[0].label.as_deref(), Some("Home key"));
        assert_eq!(set_label(&mut lo, &[1], ""), Ok(true));
        assert_eq!(lo.passkeys[0].label, None);
        assert_eq!(
            set_label(&mut lo, &[9], "x"),
            Err(PasskeyError::NoCredential)
        );
        let long: String = "é".repeat(MAX_PASSKEY_LABEL_CHARS + 1);
        assert_eq!(
            set_label(&mut lo, &[1], &long),
            Err(PasskeyError::LabelTooLong)
        );
        assert_eq!(set_label(&mut lo, &[1], &long[..long.len() - 2]), Ok(true));
    }

    #[test]
    fn delete_removes_both_parts() {
        let (mut lo, mut ld) = login(&[1, 2]);
        assert!(remove(&mut lo, &mut ld, &[1]));
        assert!(!remove(&mut lo, &mut ld, &[1]));
        assert!(crate::model::passkeys_consistent(&lo, &ld));
        assert_eq!(lo.passkeys.len(), 1);
        assert_eq!(ld.passkey_secrets[0].credential_id, vec![2]);
    }

    #[test]
    fn last_used_once_per_utc_day() {
        let (lo, mut ld) = login(&[1]);
        let day3 = 3 * DAY_MS;
        assert!(mark_used(&mut ld, &[1], day3 + 5_000));
        assert_eq!(ld.passkey_secrets[0].last_used_at, Some(day3));
        assert!(!mark_used(&mut ld, &[1], day3 + DAY_MS - 1));
        assert!(mark_used(&mut ld, &[1], day3 + DAY_MS));
        assert_eq!(ld.passkey_secrets[0].last_used_at, Some(day3 + DAY_MS));
        // A stored day later than today (another device's clock) is kept.
        assert!(!mark_used(&mut ld, &[1], day3));
        assert!(!mark_used(&mut ld, &[9], day3 + 9 * DAY_MS));
        let info = passkey_infos(&lo, &ld);
        assert_eq!(info[0].last_used_at, Some(day3 + DAY_MS));
        assert_eq!(info[0].rp_id, "example.test");
    }
}

#[cfg(test)]
mod model_tests {
    use crate::model::{
        CommonOverview, Extra, LoginOverview, Overview, OverviewBody, PasskeyRef, decode_overview,
        encode_overview,
    };

    #[test]
    fn label_round_trips_and_is_optional() {
        let mk = |label: Option<&str>| {
            Overview::new(
                CommonOverview::new("P", 1),
                OverviewBody::Login(LoginOverview {
                    passkeys: vec![PasskeyRef {
                        credential_id: vec![1],
                        rp_id: "example.test".into(),
                        user_handle: vec![2],
                        user_name: "alice@example.com".into(),
                        user_display_name: None,
                        created_at: 3,
                        label: label.map(str::to_owned),
                        extra: Extra::default(),
                    }],
                    ..LoginOverview::default()
                }),
            )
        };
        for label in [Some("Work key"), None] {
            let ov = mk(label);
            let bytes = encode_overview(&ov).unwrap();
            assert_eq!(bytes.windows(5).any(|w| w == b"label"), label.is_some());
            let back = decode_overview(ov.item_type(), &bytes).unwrap();
            assert_eq!(back, ov);
        }
    }
}
