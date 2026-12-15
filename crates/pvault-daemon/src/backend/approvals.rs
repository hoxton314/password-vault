//! Local approval keys (crypto.md §8.4): the device's touch-only credentials for D46 approvals.
//!
//! Stored in `approval-keys.bin` in the data dir, signed by this device's `DeviceSignKP` and bound
//! to the account and device (core [`ApprovalKeySet`]), inside a `KEK`-tagged file
//! ([`super::local_tags`], IP-9 review follow-up: a TPM `DeviceSignKP` has no auth value, so
//! same-uid code could sign a forged set; the tag needs the unlocked vault's `KEK`). A file whose
//! tag or signature doesn't verify (planted, edited, from before the tag) is ignored: the next
//! approval is PIN + touch on one of the account's server credentials, in the prompt overlay,
//! which writes a fresh file. So an edited file can only cost convenience, never let a touch on a
//! foreign or removed key approve. An approval key counts only while the server credential it was
//! proven against is still one of the account's keys.

use pvault_core::client::{DeviceSigner, Transport};
use pvault_core::device::DevicePublicKey;
use pvault_core::device::P256PublicKey;
use pvault_core::device::approval::{ApprovalKey, ApprovalKeySet, verify_approval_assertion};
use pvault_core::device::{SignAlg, approval::MAX_APPROVAL_KEYS};
use pvault_native::ipc::{ErrorCode, IpcError};

use super::local_tags::Tagged;
use super::seams::TouchOutcome;
use super::store::APPROVAL_KEYS;
use super::vault::Vault;

/// D74 (crypto §25 step 4): re-signs the approval-keys file with the device's **new** key, if it
/// verifies under the **old** one. Every path that swaps the device key calls it before the new
/// key becomes the device's (the success path and both recoveries in `unlock_mp`), so approvals
/// stay one touch. Best effort: a file that can't be re-signed only costs a PIN later. `store` must
/// hold the tag key ([`super::Store::with_tag_key`]); without it nothing is re-signed.
pub(crate) fn resign_approval_file(
    store: &super::Store,
    account_id: &pvault_core::encoding::AccountId,
    device_id: &pvault_core::encoding::DeviceId,
    old: &DevicePublicKey,
    new: &dyn DeviceSigner,
) {
    let Ok(Tagged::Valid(stored)) = store.load_tagged(APPROVAL_KEYS) else {
        return;
    };
    let Ok(set) = ApprovalKeySet::decode_verified(&stored, account_id, device_id, old) else {
        // Already re-signed (a retried recovery), or not valid anyway.
        return;
    };
    let alg = new.sign_alg();
    let signed = set
        .message(alg)
        .ok()
        .and_then(|m| new.sign(&m).ok())
        .and_then(|sig| set.encode_signed(alg, &sig).ok());
    match signed {
        Some(b) => match store.save_tagged(APPROVAL_KEYS, &b) {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    "approval keys not re-signed (locked); PIN approvals until rewritten"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "approval keys not re-signed; PIN approvals until rewritten");
            }
        },
        None => tracing::warn!("approval keys not re-signed; PIN approvals until rewritten"),
    }
}

impl<T: Transport> Vault<T> {
    /// This device's approval keys whose server credential is in `account_keys` (the account's
    /// current security keys). Empty when there are none, the file doesn't verify, or it belongs
    /// to another account or device.
    pub(crate) async fn approval_keys(&self, account_keys: &[Vec<u8>]) -> ApprovalKeySet {
        let c = self.client().await;
        let st = c.device_state();
        let mut set = ApprovalKeySet::new(st.account_id, st.device_id);
        let stored = match self.store().load_tagged(APPROVAL_KEYS) {
            Ok(Tagged::Valid(b)) => b,
            Ok(Tagged::Absent | Tagged::Locked) => return set,
            Ok(Tagged::Refused(why)) => {
                tracing::warn!(
                    reason = why,
                    "approval keys refused; PIN approvals until rewritten"
                );
                return set;
            }
            Err(e) => {
                tracing::warn!(error = %e, "approval keys unreadable; PIN approvals until rewritten");
                return set;
            }
        };
        let pk = SignAlg::from_code(st.sign_alg)
            .and_then(|alg| DevicePublicKey::from_bytes(alg, &st.sign_pk));
        match pk.and_then(|pk| {
            ApprovalKeySet::decode_verified(&stored, &st.account_id, &st.device_id, &pk)
        }) {
            Ok(mut s) => {
                s.keys
                    .retain(|k| account_keys.contains(&k.server_credential_id));
                set = s;
            }
            Err(e) => {
                tracing::warn!(error = e.code(), "approval keys do not verify; ignored");
            }
        }
        set
    }

    /// The rest of an approval after the touch: an approval-key answer is checked against the
    /// stored public key and counter (only then is it approved); a PIN answer may bring a new
    /// approval key to store. The file is rewritten, signed by the device key and `KEK`-tagged.
    pub(crate) async fn finish_approval(
        &self,
        mut set: ApprovalKeySet,
        outcome: TouchOutcome,
        challenge: &[u8; 32],
    ) -> Result<(), IpcError> {
        match outcome {
            TouchOutcome::ApprovalKey {
                credential_id,
                authenticator_data,
                signature,
            } => {
                let refused =
                    || IpcError::new(ErrorCode::Unauthorized, "the approval did not verify");
                let key = set
                    .keys
                    .iter_mut()
                    .find(|k| k.credential_id == credential_id)
                    .ok_or_else(refused)?;
                let count =
                    verify_approval_assertion(key, challenge, &authenticator_data, &signature)
                        .map_err(|e| {
                            tracing::warn!(error = e.code(), "approval touch refused");
                            refused()
                        })?;
                key.sign_count = count;
            }
            TouchOutcome::Verified {
                server_credential_id,
                created: Some(new),
                ..
            } => {
                let public_key = match P256PublicKey::from_sec1_uncompressed(&new.public_key) {
                    Ok(pk) => pk,
                    Err(_) => {
                        tracing::warn!("new approval key has a bad public key; not stored");
                        return Ok(());
                    }
                };
                // One approval key per security key: a new one replaces the old.
                set.keys
                    .retain(|k| k.server_credential_id != server_credential_id);
                set.keys.truncate(MAX_APPROVAL_KEYS - 1);
                set.keys.push(ApprovalKey {
                    server_credential_id,
                    credential_id: new.credential_id,
                    public_key,
                    sign_count: new.sign_count,
                });
            }
            TouchOutcome::Verified { created: None, .. } => return Ok(()),
        }
        // Approved. Saving is best effort: a lost counter update or key only costs a PIN later.
        if let Err(e) = self.save_approval_keys(&set).await {
            tracing::warn!(error = %e.message, "approval keys not saved");
        }
        Ok(())
    }

    async fn save_approval_keys(&self, set: &ApprovalKeySet) -> Result<(), IpcError> {
        let internal = |m: &str| IpcError::new(ErrorCode::Internal, m.to_owned());
        let c = self.client().await;
        let signer = c.signer();
        let alg = signer.sign_alg();
        let msg = set.message(alg).map_err(|e| internal(e.code()))?;
        let sig = signer.sign(&msg).map_err(|_| internal("device key"))?;
        let stored = set
            .encode_signed(alg, &sig)
            .map_err(|e| internal(e.code()))?;
        match self.store().save_tagged(APPROVAL_KEYS, &stored) {
            Ok(true) => Ok(()),
            Ok(false) => Err(internal("the vault is locked")),
            Err(e) => Err(internal(&e.to_string())),
        }
    }
}
