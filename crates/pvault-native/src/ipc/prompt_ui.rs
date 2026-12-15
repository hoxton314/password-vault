//! The rules every UI applies to a daemon [`Prompt`](super::Prompt), toolkit-free so that
//! `pvault-desktop` (the in-window modal) and `pvault-picker --prompt-overlay` (the approval
//! overlay) can't drift apart:
//!
//! - which prompts take a typed secret ([`takes_secret`]),
//! - which prompts **a click can't approve** ([`touch_only`]: only a YubiKey touch does, D46 /
//!   TM-R40; the UI may only deny or cancel them, and the daemon ignores an `Approve` anyway),
//! - which answer a button or key sends ([`answer_for`]),
//! - the countdown footer with the "N more waiting" queue note ([`footer`]).

use super::PromptKind;

/// Prompts answered with a typed secret (PIN, master password, the word `RESTORE`). The D61
/// unlock prompt ([`PromptKind::UnlockVault`]) is one too: Enter sends the PIN or master password
/// (as [`super::PromptAnswer::Unlock`]), which unlocks and approves nothing by itself.
pub fn takes_secret(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::SecurityKeyPin { .. }
            | PromptKind::Reauthenticate { .. }
            | PromptKind::ConfirmMasterPassword { .. }
            | PromptKind::ConfirmRestore { .. }
            | PromptKind::UnlockVault { .. }
            | PromptKind::VerifyUser { .. }
            | PromptKind::PairBrowser {
                stage: super::PairStage::EnterCode,
                ..
            }
    )
}

/// Prompts a click can't approve: only a key touch does (D46, TM-R40). The UI may only cancel or
/// deny them.
pub fn touch_only(kind: &PromptKind) -> bool {
    matches!(
        kind,
        PromptKind::TouchSecurityKey { .. }
            | PromptKind::ApproveSshUse { .. }
            | PromptKind::ApproveSecretAccess { .. }
            | PromptKind::ApproveRelease { .. }
            // D65: the pairing's touch, the code-2 stage (v2.2: nothing to approve, only a way
            // out), and a stage this UI doesn't know: can only be cancelled.
            | PromptKind::PairBrowser {
                stage: super::PairStage::Touch | super::PairStage::ShowCode | super::PairStage::Unknown,
                ..
            }
    )
}

/// What the user did on a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAction {
    /// Enter / OK / Continue / "I understand" / "It matches".
    Primary,
    /// Deny / Abort.
    Deny,
    /// Esc / Cancel.
    Cancel,
}

/// The answer a UI sends for an action ([`super::PromptAnswer`] without the secret itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiAnswer {
    /// Send the typed secret ([`super::PromptAnswer::Secret`]); nothing if the field is empty.
    Secret,
    /// [`super::PromptAnswer::Approve`].
    Approve,
    /// [`super::PromptAnswer::Deny`].
    Deny,
    /// [`super::PromptAnswer::Cancel`].
    Cancel,
    /// Send nothing (Enter on a touch prompt: there is nothing to confirm).
    Nothing,
}

/// The answer `action` sends on a prompt of `kind`.
pub fn answer_for(kind: &PromptKind, action: UiAction) -> UiAnswer {
    match (kind, action) {
        (k, UiAction::Primary) if takes_secret(k) => UiAnswer::Secret,
        // Nothing to confirm on a touch prompt: a click never approves (TM-R40).
        (k, UiAction::Primary) if touch_only(k) => UiAnswer::Nothing,
        (_, UiAction::Primary) => UiAnswer::Approve,
        (k, UiAction::Deny | UiAction::Cancel)
            if takes_secret(k)
                || matches!(
                    k,
                    PromptKind::TouchSecurityKey { .. } | PromptKind::PinRetriesLow { .. }
                ) =>
        {
            UiAnswer::Cancel
        }
        (PromptKind::ConfirmFingerprint { .. }, _) => UiAnswer::Deny,
        (_, UiAction::Deny) => UiAnswer::Deny,
        (_, UiAction::Cancel) => UiAnswer::Cancel,
    }
}

/// Seconds left of a prompt that arrived `elapsed_ms` ago.
pub fn seconds_left(timeout_seconds: u32, elapsed_ms: i64) -> i64 {
    (i64::from(timeout_seconds) * 1000 - elapsed_ms).max(0) / 1000
}

/// Whether a prompt that arrived `elapsed_ms` ago is past its timeout (with 2 s of slack: the
/// daemon closes it itself).
pub fn expired(timeout_seconds: u32, elapsed_ms: i64) -> bool {
    elapsed_ms >= i64::from(timeout_seconds) * 1000 + 2000
}

/// The footer under a prompt: the countdown and how many more prompts wait behind it.
pub fn footer(seconds_left: i64, queued: usize) -> String {
    if queued > 1 {
        format!(
            "Times out in {seconds_left} s · {} more waiting",
            queued - 1
        )
    } else {
        format!("Times out in {seconds_left} s")
    }
}

/// What a UI shows while [`super::Prompt::key_missing`] is set.
pub const KEY_MISSING_NOTE: &str =
    "No security key found. Insert one of your security keys; this prompt waits for it.";

/// Whether `new` (the same prompt id, re-sent) only changes the note flags of `old`
/// ([`super::Prompt::key_missing`]), not what is asked: a UI then updates the note and keeps its
/// state (no new content to confirm, D62).
pub fn only_notes_changed(old: &super::Prompt, new: &super::Prompt) -> bool {
    old.kind == new.kind
}

/// The note shown with an approval that is in the vault window only because the overlay couldn't
/// be used.
pub fn fallback_note(reason: &str) -> String {
    format!(
        "Shown here because the prompt overlay couldn't open: {}",
        super::text::clean(reason)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approve_ss() -> PromptKind {
        PromptKind::ApproveSecretAccess {
            app: "a".into(),
            item_title: "b".into(),
        }
    }

    #[test]
    fn a_click_never_approves_a_touch_prompt() {
        for k in [
            approve_ss(),
            PromptKind::TouchSecurityKey {
                purpose: "x".into(),
                several_keys: false,
            },
            PromptKind::ApproveRelease {
                what: "w".into(),
                item_title: "t".into(),
                requester: "r".into(),
            },
        ] {
            assert!(touch_only(&k));
            assert_eq!(answer_for(&k, UiAction::Primary), UiAnswer::Nothing);
            assert_ne!(answer_for(&k, UiAction::Deny), UiAnswer::Approve);
            assert_ne!(answer_for(&k, UiAction::Cancel), UiAnswer::Approve);
        }
        assert_eq!(answer_for(&approve_ss(), UiAction::Deny), UiAnswer::Deny);
    }

    #[test]
    fn pin_and_low_retries() {
        let pin = PromptKind::SecurityKeyPin {
            attempts_left: Some(5),
            purpose: None,
        };
        assert_eq!(answer_for(&pin, UiAction::Primary), UiAnswer::Secret);
        assert_eq!(answer_for(&pin, UiAction::Deny), UiAnswer::Cancel);
        let low = PromptKind::PinRetriesLow { attempts_left: 2 };
        assert_eq!(answer_for(&low, UiAction::Primary), UiAnswer::Approve);
        assert_eq!(answer_for(&low, UiAction::Cancel), UiAnswer::Cancel);
        let fp = PromptKind::ConfirmFingerprint {
            fingerprint: "f".into(),
            model: None,
        };
        assert_eq!(answer_for(&fp, UiAction::Cancel), UiAnswer::Deny);
    }

    /// D66: the verify prompt takes a typed secret; Enter sends it, Esc / Deny cancel.
    #[test]
    fn verify_user_takes_a_secret() {
        let k = PromptKind::VerifyUser {
            purpose: "p".into(),
            method: super::super::PromptUnlockMethod::QuickUnlockPin,
            attempts_left: Some(5),
            error: None,
        };
        assert!(takes_secret(&k) && !touch_only(&k));
        assert_eq!(answer_for(&k, UiAction::Primary), UiAnswer::Secret);
        assert_eq!(answer_for(&k, UiAction::Deny), UiAnswer::Cancel);
    }

    /// Pairing v2.2: the code-2 stage has nothing a click could approve; only a way out.
    #[test]
    fn pairing_show_code_only_cancels() {
        let k = PromptKind::PairBrowser {
            label: "l".into(),
            pairing_short: "1a2b3c4d".into(),
            stage: super::super::PairStage::ShowCode,
            error: None,
            attempts_left: 0,
            code: Some("VGQH3F".into()),
        };
        assert!(touch_only(&k) && !takes_secret(&k));
        assert_eq!(answer_for(&k, UiAction::Primary), UiAnswer::Nothing);
        assert_eq!(answer_for(&k, UiAction::Cancel), UiAnswer::Cancel);
    }

    #[test]
    fn footer_and_timeouts() {
        assert_eq!(footer(12, 1), "Times out in 12 s");
        assert_eq!(footer(12, 3), "Times out in 12 s · 2 more waiting");
        assert_eq!(seconds_left(60, 1_500), 58);
        assert_eq!(seconds_left(60, 70_000), 0);
        assert!(!expired(60, 61_000));
        assert!(expired(60, 62_000));
        assert!(fallback_note("no\u{202e}way").ends_with("noway"));
    }
}
