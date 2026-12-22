//! What a client shows of an opened copy: the daemon's item views, read-only.

use pvault_core::client::{RescueFactor, RescueSnapshot, RescuedAccount};
use pvault_core::encoding::{ItemId, VaultId};
use pvault_core::secret::SecretString;
use pvault_native::ipc::item_view;
use pvault_native::ipc::{ErrorCode, IpcError, ItemFilter, ItemSummary, ItemView};

/// An opened copy.
pub struct Rescue {
    account: RescuedAccount,
    /// The account's key material without its data, to check the `MP` again (D24).
    probe: RescueSnapshot,
}

fn core(e: &pvault_core::client::Error) -> IpcError {
    IpcError::new(ErrorCode::Internal, e.to_string())
}

fn not_found() -> IpcError {
    IpcError::new(ErrorCode::NotFound, "no such item")
}

impl Rescue {
    /// Opens and verifies `snapshot` ([`RescueSnapshot::unlock`], [`RescueSnapshot::open`]). Runs
    /// Argon2id for the `MP`.
    pub fn open(
        snapshot: RescueSnapshot,
        factor: &RescueFactor<'_>,
        now_ms: u64,
    ) -> Result<Self, pvault_core::client::Error> {
        let key = snapshot.unlock(factor)?;
        let probe = RescueSnapshot {
            manifests: Vec::new(),
            vaults: Vec::new(),
            username: snapshot.username.clone(),
            kdf_params: snapshot.kdf_params.clone(),
            bundle_kek: snapshot.bundle_kek.clone(),
            bundle_recovery: snapshot.bundle_recovery.clone(),
            ..snapshot
        };
        let account = RescueSnapshot {
            manifests: snapshot.manifests,
            vaults: snapshot.vaults,
            ..probe.clone()
        }
        .open(key, now_ms)?;
        Ok(Self { account, probe })
    }

    /// The account.
    pub fn account(&self) -> &RescuedAccount {
        &self.account
    }

    /// Whether `mp` is the copy's master password (a sensitive item asks again, D24). Runs Argon2id.
    pub fn check_master_password(&self, mp: &SecretString) -> bool {
        self.probe.unlock(&RescueFactor::MasterPassword(mp)).is_ok()
    }

    /// The items `filter` lets through, by title.
    pub fn list(&self, filter: &ItemFilter) -> Result<Vec<ItemSummary>, IpcError> {
        let mut out = Vec::new();
        for v in self.account.vault_ids() {
            for (id, rev, ov) in self.account.overviews(&v).map_err(|e| core(&e))? {
                out.extend(
                    item_view::summary(v, id, rev, &ov, None)
                        .filter(|s| item_view::matches(s, filter)),
                );
            }
        }
        out.sort_by_cached_key(|s| (s.title.to_lowercase(), s.id.clone()));
        Ok(out)
    }

    /// One item with its fields; concealed ones without their values.
    pub fn view(&self, s: &ItemSummary) -> Result<ItemView, IpcError> {
        let (ov, det) = self.item(s)?;
        Ok(ItemView {
            summary: s.clone(),
            fields: item_view::field_views(&ov, &det),
            attachments: item_view::attachment_views(&det),
            field_corrections: Vec::new(),
        })
    }

    /// A field's value. The seed of a one-time code is refused, as everywhere (D112).
    pub fn reveal(&self, s: &ItemSummary, field: &str) -> Result<SecretString, IpcError> {
        let (ov, det) = self.item(s)?;
        item_view::reveal_field(&ov, &det, field)
    }

    /// The current time-based code and the seconds it is valid for. A counter-based code is refused:
    /// its counter must be saved before a code is shown, and a copy can't be written.
    pub fn code(&self, s: &ItemSummary, unix_s: u64) -> Result<(SecretString, u32), IpcError> {
        let (_, det) = self.item(s)?;
        match item_view::otp_code(&det, unix_s) {
            Ok((code, _, left)) => Ok((code, left)),
            Err(e) if e.message == "hotp_needs_step" => Err(IpcError::new(
                ErrorCode::Unsupported,
                "counter-based codes don't work from a copy",
            )),
            Err(e) => Err(e),
        }
    }

    fn item(
        &self,
        s: &ItemSummary,
    ) -> Result<(pvault_core::model::Overview, pvault_core::model::Details), IpcError> {
        let v = VaultId::from_b64url(&s.vault).map_err(|_| not_found())?;
        let i = ItemId::from_b64url(&s.id).map_err(|_| not_found())?;
        self.account.item(&v, &i).map_err(|e| core(&e))
    }
}

impl std::fmt::Debug for Rescue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rescue(..)")
    }
}
