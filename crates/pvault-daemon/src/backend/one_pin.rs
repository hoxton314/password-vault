//! One PIN for quick unlock and the approval key on Linux (crypto §26.5.1, D90 (1)).
//!
//! The quick-unlock record (§8.3) and the TPM approval key (§26.5) stay two TPM objects; this module
//! keeps their PINs equal: every seal on a device with an approval key checks the PIN with that key
//! first, a new approval key turns quick unlock on (keyless setups) or moves the record to its PIN,
//! and "Change PIN" changes both or neither.

use pvault_core::secret::SecretString;
use pvault_native::ipc::{ErrorCode, IpcError};

use super::errors::{bad, internal};
use super::keyless::{approval_ipc, wrong_pin_text};
use super::seams::ApprovalKeyError;
use super::store::QuickKind;
use super::vault::Vault;
use super::{DaemonBackend, DaemonTransport, Dropped, MIN_QUICK_PIN, lock, wall_clock_ms};

/// The data-dir marker that this device's quick-unlock PIN and approval-key PIN are one (written
/// whenever that is known: a key made since D90, a checked seal, a PIN change). Not a secret and
/// not a security control: without it, seals at an `MP` entry aren't checked against the approval
/// key (a device from before D90 keeps its two PINs until the next PIN change).
pub(crate) const ONE_PIN: &str = "one-pin";

/// The data-dir marker of a "Change PIN" in progress (crypto §26.5.1): written before the approval
/// key's PIN changes (step 2), removed once the quick-unlock record follows (step 3) or the key is
/// put back. Left by a crash between the two, it makes the device count as [`pins_separate`]
/// (`DaemonBackend::pins_separate`), so the next "Change PIN" takes the old quick-unlock PIN too.
pub(crate) const PIN_CHANGE: &str = "pin-change";

/// The longest PIN in bytes (a TPM auth value, crypto §8.3).
const MAX_PIN_BYTES: usize = 32;

/// When a quick-unlock seal checks the PIN with the approval key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinCheck {
    /// Always (turning quick unlock on): a match also writes [`ONE_PIN`].
    Always,
    /// Only once the device is known to have one PIN (the reseal at an `MP` entry).
    IfMarked,
}

impl<T: DaemonTransport> DaemonBackend<T> {
    fn one_pin_marked(&self) -> bool {
        matches!(self.store.load_data_file(ONE_PIN), Ok(Some(_)))
    }

    fn mark_one_pin(&self) {
        if let Err(e) = self.store.save_data_file(ONE_PIN, b"1\n") {
            tracing::warn!(error = %e, "could not record that this device has one PIN");
        }
    }

    fn pin_change_marked(&self) -> bool {
        matches!(self.store.load_data_file(PIN_CHANGE), Ok(Some(_)))
    }

    fn begin_pin_change(&self) -> Result<(), IpcError> {
        self.store
            .save_data_file(PIN_CHANGE, b"1\n")
            .map_err(|e| internal(format!("could not start the PIN change: {e}")))
    }

    /// The PIN change ended with both PINs equal (or nothing changed): its marker goes.
    pub(crate) fn end_pin_change(&self) {
        if let Err(e) = self.store.remove_data_file(PIN_CHANGE) {
            tracing::warn!(error = %e, "could not remove the PIN-change marker");
        }
    }

    /// A device that may have two PINs: an approval key and a quick-unlock record, and either no
    /// [`ONE_PIN`] marker (from before D90) or a [`PIN_CHANGE`] marker (a "Change PIN" stopped
    /// between its steps). "Change PIN" then asks for the old quick-unlock PIN too.
    pub(crate) fn pins_separate(&self) -> bool {
        (!self.one_pin_marked() || self.pin_change_marked())
            && self.quick_kind().is_some()
            && self.approval_keys().public_key().is_some()
    }

    /// The shortest PIN this device takes now: install-policy option 17 (live) and, on a TPM whose
    /// lockout can be reset without a password, §8.3's longer floor (audit run 1, N3).
    pub(crate) async fn device_pin_floor(&self) -> usize {
        let policy = MIN_QUICK_PIN.max(lock(&self.live).pin_min as usize);
        if !self.parts.quick.available() {
            return policy;
        }
        let quick = self.parts.quick.clone();
        let tpm = tokio::task::spawn_blocking(move || quick.min_pin_chars())
            .await
            .unwrap_or(MIN_QUICK_PIN);
        policy.max(tpm)
    }

    /// The length rules for a new PIN ([`Self::device_pin_floor`], at most 32 bytes).
    pub(crate) async fn check_new_device_pin(&self, pin: &SecretString) -> Result<(), IpcError> {
        let min = self.device_pin_floor().await;
        let p = pin.expose_secret();
        if p.chars().count() < min || p.len() > MAX_PIN_BYTES || p.contains('\0') {
            return Err(bad(format!("the PIN must be {min} to 32 characters")));
        }
        Ok(())
    }

    /// Crypto §26.5.1: before a quick-unlock seal, `pin` must be the approval key's PIN (one local
    /// signature, never sent; the TPM counts a wrong PIN). Nothing to check without an approval
    /// key, or (`IfMarked`) on a device from before D90. `Ok(true)`: checked and right.
    pub(crate) async fn pin_is_the_devices(
        &self,
        pin: &SecretString,
        check: PinCheck,
    ) -> Result<bool, IpcError> {
        let keys = self.approval_keys();
        if !keys.available() || (check == PinCheck::IfMarked && !self.one_pin_marked()) {
            return Ok(false);
        }
        let p = SecretString::from_str_copy(pin.expose_secret());
        let r = tokio::task::spawn_blocking(move || {
            if keys.public_key().is_none() {
                return Ok(false);
            }
            keys.check_pin(&p).map(|()| true)
        })
        .await
        .map_err(|_| internal("approval key task failed"))?;
        match r {
            Ok(true) => {
                if check == PinCheck::Always {
                    self.mark_one_pin();
                }
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(ApprovalKeyError::WrongPin { tries_left }) => Err(IpcError::new(
                ErrorCode::WrongCredentials,
                format!(
                    "{} Quick unlock uses this device's PIN, the one approvals use.",
                    wrong_pin_text(tries_left)
                ),
            )),
            // A key the TPM can't load any more (a TPM clear) checks nothing: the next key made
            // here moves the record to its PIN.
            Err(ApprovalKeyError::Unusable | ApprovalKeyError::Missing) => Ok(false),
            Err(e) => Err(approval_ipc(e)),
        }
    }

    /// A new approval key was made with `pin` (crypto §26.5.1): the device has one PIN from now
    /// on. In a keyless setup quick unlock is turned on with it; on any account a record that
    /// exists follows the new PIN. Best effort: the key is already registered, so a failure here
    /// is logged and quick unlock falls back to the master password.
    ///
    /// `public` is the key the server just registered: it is pinned (IP-9 review H1, crypto
    /// §26.7).
    pub(crate) async fn after_new_approval_key(
        &self,
        vault: &Vault<T>,
        pin: &SecretString,
        public: &[u8; 65],
        keyless: bool,
    ) {
        self.pin_approval_key(vault, public);
        self.mark_one_pin();
        self.end_pin_change();
        if !self.quick_ok() {
            // A record sealed under another PIN may not stay (never one each).
            self.drop_quick(Dropped::PinChanged);
            return;
        }
        let on = self.quick_flag_verifies(vault).await;
        let record = self.quick_kind().is_some();
        if !(keyless || on || record) {
            return;
        }
        let pin = SecretString::from_str_copy(pin.expose_secret());
        match self.seal_quick_under(vault, pin).await {
            Ok(()) => tracing::info!("quick unlock sealed under the device's PIN"),
            Err(e) => {
                tracing::info!(code = ?e.code, "quick unlock not sealed with the new PIN now");
                // No record under another PIN may stay (never one each).
                if record {
                    self.drop_quick(Dropped::PinChanged);
                }
                // Turned on all the same: the next master-password unlock seals it (with the PIN).
                if keyless && e.code == ErrorCode::MasterPasswordRequired {
                    self.write_quick_flag(vault).await;
                }
            }
        }
    }

    /// A pending approval key became this device's when its `approval_key` action was applied
    /// (crypto §26.3; review L4: not before). Its PIN isn't at hand, so a quick-unlock record
    /// under another PIN goes (never one each); in a keyless setup quick unlock stays turned on
    /// and the next master-password unlock seals it with the device's PIN.
    pub(crate) async fn after_promoted_approval_key(&self, vault: &Vault<T>, keyless: bool) {
        self.mark_one_pin();
        self.end_pin_change();
        if self.quick_kind().is_some() {
            self.drop_quick(Dropped::PinChanged);
        }
        if keyless && self.quick_ok() {
            self.write_quick_flag(vault).await;
        }
    }

    /// "Change PIN" (crypto §26.5.1): the quick-unlock record (if any) and the approval key move
    /// from the old PIN to `new` together, or neither does. `current_quick` is the old
    /// quick-unlock PIN of a device from before D90 whose two PINs differ (`None` = `current`).
    pub(crate) async fn change_device_pin(
        &self,
        vault: &Vault<T>,
        current: SecretString,
        current_quick: Option<SecretString>,
        new: SecretString,
    ) -> Result<(), IpcError> {
        let keys = self.approval_keys();
        if !keys.available() {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "no TPM here: approvals use the master password",
            ));
        }
        self.check_new_device_pin(&new).await?;
        let has_key = {
            let k = keys.clone();
            tokio::task::spawn_blocking(move || k.public_key().is_some())
                .await
                .map_err(|_| internal("approval key task failed"))?
        };
        // One turn across steps 1–3: a "turn off quick unlock" (or an unlock) waits, so the rewrap
        // can't bring back a record deleted meanwhile.
        let turn = self.quick_turn.lock().await;
        // 1. The record, opened with the old PIN (the unlock's wrong-PIN accounting).
        let opened = if self.quick_ok() && self.quick_kind().is_some() {
            let old = current_quick
                .unwrap_or_else(|| SecretString::from_str_copy(current.expose_secret()));
            let o = self.open_quick_record_in_turn(old, &turn).await?;
            // It must seal this session's KEK (audit run 1, C1): a planted record goes.
            if vault.current_kek().is_some_and(|k| k == o.kek) {
                Some(o)
            } else {
                tracing::warn!(kind = ?o.kind, "quick-unlock record releases another KEK; deleted");
                self.delete_record(o.kind, Dropped::NotThisSession);
                None
            }
        } else {
            None
        };
        if !has_key && opened.is_none() {
            return Err(IpcError::new(
                ErrorCode::NotFound,
                "this device has no PIN to change: turn on quick unlock in Settings",
            ));
        }
        // 2. The approval key (`TPM2_ObjectChangeAuth`, same public key). The marker first: a crash
        // before step 3 leaves the device counted as having two PINs (repairable, §26.5.1).
        let undo = if has_key {
            self.begin_pin_change()?;
            let k = keys.clone();
            let (old, n) = (
                SecretString::from_str_copy(current.expose_secret()),
                SecretString::from_str_copy(new.expose_secret()),
            );
            match tokio::task::spawn_blocking(move || k.change_pin(&old, &n)).await {
                Ok(Ok(u)) => Some(u),
                Ok(Err(e)) => {
                    // Refused by the TPM: nothing changed.
                    self.end_pin_change();
                    return Err(approval_ipc(e));
                }
                // The task died part-way: the key may have the new PIN already, so the marker
                // stays (the next "Change PIN" asks the old quick-unlock PIN too).
                Err(_) => return Err(internal("approval key task failed")),
            }
        } else {
            None
        };
        // 3. The record's `LocalWrapKey`, wrapped again under the new PIN.
        if let Some(o) = opened
            && let Err(e) = self.rewrap_quick(o, new).await
        {
            tracing::warn!(error = %e.message, "the quick-unlock record couldn't follow the new PIN");
            match undo.map(|u| keys.restore(u)) {
                Some(Ok(())) | None => self.end_pin_change(),
                Some(Err(err)) => {
                    // Not both on the old PIN: the record goes (the MP at the next unlock).
                    tracing::warn!(error = %err, "the approval key's old PIN couldn't be put back");
                    self.drop_quick(Dropped::PinChanged);
                    self.mark_one_pin();
                    self.end_pin_change();
                    return Err(IpcError::new(
                        ErrorCode::Internal,
                        "the PIN changed, but quick unlock had to be reset: unlock with the \
                         master password next time",
                    ));
                }
            }
            return Err(e);
        }
        drop(turn);
        self.mark_one_pin();
        self.end_pin_change();
        Ok(())
    }

    /// Wraps an opened record's `LocalWrapKey` under `pin` and saves it (blob, boot id and
    /// `not_after_ms` unchanged).
    async fn rewrap_quick(&self, o: super::OpenedQuick, pin: SecretString) -> Result<(), IpcError> {
        let quick = self.parts.quick.clone();
        let lwk = o.lwk;
        let wrap = tokio::task::spawn_blocking(move || quick.wrap(&lwk, &pin))
            .await
            .map_err(|_| internal("quick unlock failed"))?
            .map_err(|e| internal(e.to_string()))?;
        let parsed = pvault_core::device::StoredLocalUnlock::parse(
            &o.stored,
            &self.bound_to(o.kind),
            wall_clock_ms(),
        )
        .map_err(|e| internal(e.code()))?;
        let blob: &[u8; pvault_core::device::LOCAL_BLOB_LEN] = o
            .stored
            .get(..pvault_core::device::LOCAL_BLOB_LEN)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| internal("quick-unlock record"))?;
        let stored = pvault_core::device::encode_stored_local_unlock(
            blob,
            &wrap,
            parsed.boot_id(),
            parsed.not_after_ms(),
        )
        .map_err(|e| internal(e.code()))?;
        let marker = match o.kind {
            QuickKind::Boot => self.marker(&o.state),
            QuickKind::Persistent => self
                .store
                .load_quick_marker()
                .ok_or_else(|| internal("the restart record has no marker"))?,
        };
        self.store
            .save_quick(o.kind, &stored, &marker)
            .map_err(|e| internal(e.to_string()))
    }
}
