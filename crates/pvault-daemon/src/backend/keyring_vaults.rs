//! D73 (data-model §19): which Keyring vaults this device uses, the Secret Service's merged view of
//! its own vault plus the shared one, and creating the own vault.
//!
//! Portable (no Linux-only module): the generation records (`quick_anchor`, D63's record in
//! `bridge`) use it too.

use pvault_core::client::{KeyringItem, KeyringLayout, Transport};
use pvault_core::encoding::{ItemId, VaultId};

use super::{DaemonClient, DaemonTransport, Vault};

/// Why the own vault can't be had.
#[derive(Debug)]
pub(crate) enum OwnError {
    /// An unclaimed pre-D73 vault exists, so none is created (§19.4).
    Unclaimed,
    /// The vaults couldn't be read, or creating one failed.
    Core(pvault_core::client::Error),
    /// Saving the device state failed.
    Save(pvault_native::ipc::IpcError),
}

/// The layout; `None` when a vault can't be read now.
pub(crate) fn layout<T: Transport>(c: &DaemonClient<T>) -> Option<KeyringLayout> {
    c.keyring_layout().ok()
}

/// This device's own Keyring vault, created when it has none and no legacy vault exists (§19.4).
pub(crate) async fn ensure_own<T: DaemonTransport>(vault: &Vault<T>) -> Result<VaultId, OwnError> {
    let mut c = vault.client().await;
    let l = c.keyring_layout().map_err(OwnError::Core)?;
    if let Some(v) = l.own {
        return Ok(v);
    }
    if !l.legacy.is_empty() {
        return Err(OwnError::Unclaimed);
    }
    let v = c.create_own_keyring_vault().await.map_err(OwnError::Core)?;
    vault.save(&c).map_err(OwnError::Save)?;
    tracing::info!("keyring: created this device's own Keyring vault (D73)");
    Ok(v)
}

/// Where this device's generation records are written (§19.6, orchestrator 2026-11-24): the own
/// vault; while there is none and an unclaimed legacy vault exists, that legacy vault (records are
/// read from there too, so settings keep working before the claim); otherwise a new own vault.
pub(crate) async fn record_vault<T: DaemonTransport>(
    vault: &Vault<T>,
) -> Result<VaultId, OwnError> {
    {
        let c = vault.client().await;
        let l = c.keyring_layout().map_err(OwnError::Core)?;
        if let Some(v) = l.own {
            return Ok(v);
        }
        if let Some(v) = l.legacy.first() {
            return Ok(*v);
        }
    }
    ensure_own(vault).await
}

/// The shared Keyring vault, created if there is none: the check and the create under one client
/// guard, so two moves at once make one vault (review 2026-11-24).
#[cfg_attr(not(unix), expect(dead_code))]
pub(crate) async fn ensure_shared<T: DaemonTransport>(
    vault: &Vault<T>,
) -> Result<VaultId, OwnError> {
    let mut c = vault.client().await;
    let had = c.keyring_layout().map_err(OwnError::Core)?.shared;
    let v = match had {
        Some(v) => return Ok(v),
        None => c
            .ensure_shared_keyring_vault()
            .await
            .map_err(OwnError::Core)?,
    };
    vault.save(&c).map_err(OwnError::Save)?;
    tracing::info!("keyring: created the shared Keyring vault (D73)");
    Ok(v)
}

/// One turn for the keyring's vault writes (D73 review 2026-11-24): a copy-on-write, a move or a
/// claim looks the item up and writes in one turn, so two at once can't both copy the same item.
#[cfg_attr(not(unix), expect(dead_code))]
pub(crate) async fn write_turn() -> tokio::sync::MutexGuard<'static, ()> {
    static TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    TURN.lock().await
}

/// The vaults this device's generation records are read from (§19.6): every readable Keyring
/// vault. `true` = a vault the records must be readable from (own, legacy): unreadable there, the
/// answer is "can't tell now" (`None`); elsewhere an unreadable vault is skipped.
pub(crate) fn record_vaults<T: Transport>(
    c: &DaemonClient<T>,
    l: &KeyringLayout,
) -> Vec<(VaultId, bool)> {
    let me = c.device_state().device_id;
    l.all
        .iter()
        .map(|(v, r)| {
            let required = matches!(r, pvault_core::client::KeyringRole::Legacy)
                || *r == pvault_core::client::KeyringRole::Device(me);
            (*v, required)
        })
        .collect()
}

/// One item the Secret Service exposes (core's [`KeyringItem`]). The Secret Service is Linux only.
#[cfg_attr(not(unix), expect(dead_code))]
pub(crate) type Exposed = KeyringItem;

/// The own items, then the shared items no own item hides (core `keyring_exposed`, §19.3).
#[cfg_attr(not(unix), expect(dead_code))]
pub(crate) fn exposed<T: Transport>(
    c: &DaemonClient<T>,
    l: &KeyringLayout,
) -> Result<Vec<Exposed>, pvault_core::client::Error> {
    c.keyring_exposed(l)
}

/// The exposed item `id` (`None`: not exposed, hidden by an own item, or a vault can't be read).
#[cfg_attr(not(unix), expect(dead_code))]
pub(crate) fn find_exposed<T: Transport>(
    c: &DaemonClient<T>,
    l: &KeyringLayout,
    id: &ItemId,
) -> Option<Exposed> {
    exposed(c, l).ok()?.into_iter().find(|e| &e.id == id)
}
