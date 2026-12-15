//! D66: user verification for one use while unlocked ([`PromptKind::VerifyUser`]): the
//! quick-unlock PIN, checked by unsealing this device's quick-unlock record through the platform
//! ([`QuickUnlock`](super::QuickUnlock): the TPM's `PolicyAuthValue` on Linux, crypto §8.3), or the
//! master password as the fallback.
//!
//! - **The PIN** goes through [`Backend::verify_quick_unlock`] (D61's owner confirmation): the same
//!   record, the same wrong-PIN count charged before the TPM call (D60, `MAX_WRONG_PINS`, P3A-10;
//!   the persistent record's own count with D64, which survives reboots), the same TPM lockout and
//!   the same D64 setting check. The unsealed `KEK` is dropped (wiped) at once. A wrong PIN counts;
//!   at the limit the record is deleted and the next prompt asks for the master password.
//! - **No usable record** (quick unlock off, none sealed this boot, the limit reached, expired, no
//!   TPM): the master password ([`Vault::verify_mp`], the existing re-auth check). Three wrong
//!   master passwords refuse.
//! - **Nothing else changes**: the session stays unlocked, the owner connection stays as it is, the
//!   record is not resealed.
//!
//! Platform-neutral: it uses only the backend's seams. Callers wire it per platform (passkeys:
//! Linux only for now, D66).

use std::time::Duration;

use pvault_core::device::StoredLocalUnlock;
use pvault_native::ipc::{ErrorCode, IpcError, PromptAnswer, PromptKind, PromptUnlockMethod};

use super::errors::bad;
use super::vault::Vault;
use super::{DaemonBackend, DaemonTransport, MAX_WRONG_PINS, wall_clock_ms};
use crate::daemon::{Backend as _, Prompter};

/// How long one verify prompt stays up.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);
/// Wrong master passwords before the verification is refused (as the re-auth prompt).
const MP_TRIES: u32 = 3;
/// Prompts per verification at most (PIN tries, then master-password tries, and a few answers
/// that named a credential not accepted any more).
const MAX_ROUNDS: u32 = MAX_WRONG_PINS + MP_TRIES + 2;

impl<T: DaemonTransport> DaemonBackend<T> {
    /// Wrong PINs left on the record a PIN check would use now, or `None` when the PIN isn't
    /// accepted (no quick unlock here, no record, the record isn't valid any more, the limit
    /// reached). Reads only; the check itself deletes what isn't valid.
    pub(crate) fn verify_pin_left(&self) -> Option<u32> {
        if !self.quick_ok() {
            return None;
        }
        let kind = self.quick_kind()?;
        let stored = self.store.load_quick(kind).ok().flatten()?;
        StoredLocalUnlock::parse(&stored, &self.bound_to(kind), wall_clock_ms()).ok()?;
        let wrong = self.store.load_wrong_pins(kind)?;
        let max = self.max_wrong_pins();
        (wrong < max).then(|| max - wrong)
    }

    /// D66: confirms the user for one use (see the [module docs](self)). `purpose` is a phrase
    /// after "to". `Ok` = verified; a refused prompt fails with its error (`Cancelled`,
    /// `Timeout`), too many wrong master passwords with `WrongCredentials`.
    pub(crate) async fn verify_user(
        &self,
        vault: &Vault<T>,
        prompts: &Prompter,
        purpose: &str,
    ) -> Result<(), IpcError> {
        let mut mp_wrong = 0u32;
        let mut error: Option<String> = None;
        for _ in 0..MAX_ROUNDS {
            vault.ensure_live()?;
            let pin_left = self.verify_pin_left();
            let method = if pin_left.is_some() {
                PromptUnlockMethod::QuickUnlockPin
            } else {
                PromptUnlockMethod::MasterPassword
            };
            let kind = PromptKind::VerifyUser {
                purpose: crate::daemon::purpose_for(purpose),
                method,
                attempts_left: pin_left,
                error: error.take(),
            };
            let (used, secret) = match prompts.ask(kind, PROMPT_TIMEOUT).await? {
                PromptAnswer::Unlock { method, secret, .. } => (method, secret),
                PromptAnswer::Secret(secret) => (method, secret),
                _ => return Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
            };
            let secret = secret
                .into_secret_string()
                .ok_or_else(|| bad("not UTF-8"))?;
            match used {
                PromptUnlockMethod::QuickUnlockPin if pin_left.is_none() => {
                    // The PIN isn't accepted now (the record went meanwhile): nothing is checked
                    // or counted; ask for the master password.
                    error = Some("The PIN isn't accepted now; use the master password.".into());
                }
                PromptUnlockMethod::QuickUnlockPin => {
                    match self.verify_quick_unlock(vault, secret).await {
                        Ok(()) => return vault.ensure_live(),
                        Err(e) if e.code == ErrorCode::WrongCredentials => {
                            error = Some("Wrong PIN.".into());
                        }
                        // The record is gone or unusable (the limit reached, expired, the TPM
                        // locked out, the D64 setting failed): the master password from now on.
                        Err(e) if e.code == ErrorCode::MasterPasswordRequired => {
                            error = Some(e.message);
                        }
                        Err(e) => return Err(e),
                    }
                }
                PromptUnlockMethod::MasterPassword => match vault.verify_mp(secret).await {
                    Ok(()) => return Ok(()),
                    Err(e) if e.code == ErrorCode::WrongCredentials => {
                        mp_wrong += 1;
                        if mp_wrong >= MP_TRIES {
                            return Err(e);
                        }
                        error = Some("Wrong master password.".into());
                    }
                    Err(e) => return Err(e),
                },
            }
        }
        Err(IpcError::new(
            ErrorCode::WrongCredentials,
            "not verified: too many attempts",
        ))
    }
}
