//! The daemon's request handling: the session, the prompts, and the hooks where core's client flows
//! plug in ([`Backend`]; the real one is [`crate::backend::DaemonBackend`]).
//!
//! # Internal API for other daemon modules (Secret Service, ssh-agent, native messaging)
//!
//! Those modules hold an `Arc<Daemon<B>>` and read or write items through the unlocked vault:
//!
//! - [`Daemon::vault`]: the vault if it is unlocked now, else `None` (never waits).
//! - [`Daemon::wait_unlocked`]`(reason, timeout)`: returns the vault at once if unlocked; otherwise
//!   sends [`Event::UnlockRequested`] so every connected UI shows its unlock screen, and waits until a
//!   UI unlocks (or `timeout` passes → [`ErrorCode::Timeout`]). Callers wait while locked (PLAN §4
//!   Linux, D8); they never see the master password.
//! - [`Daemon::with_vault`]`(reason, timeout, |vault| async { … })`: the same, then runs the closure on
//!   the vault. A lock meanwhile cancels the closure (it is dropped) and wipes the vault even while
//!   the closure's `Arc` lives (P3A-3); never store the `Arc`.
//! - [`Daemon::prompter`]: to ask the user (D46 approvals: [`PromptKind::ApproveSecretAccess`],
//!   [`PromptKind::ApproveSshUse`], run inside [`as_approval`] with the requester's pid).
//! - [`Daemon::backend`]: the backend itself.
//!
//! # Who may do what over IPC (TM-R40, Phase 3 review fixes P3A-2, P3B-1..3)
//!
//! The uid check lets in any same-uid process, and [`ClientKind`] is self-declared, so the daemon
//! trusts a factor instead. The **owner connection** ([`Owner`]) is the one that unlocked with the
//! master password or the PIN, or created the account (sign-up, enrolment, recovery); a second
//! connection becomes the owner by sending `UnlockWithPassword` with the right master password while
//! unlocked. It stays the owner until the vault locks or the connection closes. **D67:** while the
//! vault is unlocked and no connection is the owner, the vault window the daemon started itself
//! (on a socket pair it serves, [`crate::window`]) is, with no factor of its own; a typed factor
//! still makes its connection the owner over it.
//!
//! | Request | Owner connection | Any other connection |
//! |---|---|---|
//! | `RevealField` (incl. `history:N`, `attachment:<id>`), `CopyField`, `Otp`, `RevealHistoryPassword`, `SaveAttachment`, `RegenerateRecoveryKit` | allowed (D24 re-auth for sensitive items) | **YubiKey touch** per request ([`PromptKind::ApproveRelease`]; fails closed without a CTAP backend), then the same D24 re-auth |
//! | `DeleteItem` (a purge from the trash) | allowed | **YubiKey touch** (audit run 1) |
//! | `AcknowledgeRename` (C3: forget a rename warning) | allowed | refused |
//! | `ImportPlan` | allowed | **YubiKey touch** per plan (a password-equality oracle otherwise); its `ImportResolve` / `ImportApply` need none, but only from the connection that made it, in that lock period (orchestrator 2026-11-23, audit run 1) |
//! | `UpdateItem` that shows a concealed field or weakens an ssh-agent policy (`agent_confirm`, `agent_allow_forwarded`, `agent_expose`) | allowed | **YubiKey touch** first, then committed only if it exposes exactly what was approved (audit run 1, C2) |
//! | Phase 6 rotation and health requests ([`Request::is_rotation`]), passkeys ([`Request::is_passkey`]) | allowed | refused (the paired extension has its own kinds through `crate::nm`) |
//! | `KeyringImport` (not dry run) | touch (bridge.rs, P3B-18) | touch |
//! | `KeyringClaim` (not dry run), `KeyringMove` (D73) | touch (bridge.rs) | refused |
//! | `FillCommit` | the fill's own D46 touch | the same |
//! | `SetSettings` that loosens D22/TM-R47 (incl. turning D63's `keyring_until_reboot` on), `EnableQuickUnlock`, `DisableQuickUnlock` | master password again ([`PromptKind::ConfirmMasterPassword`]) | the same (the prompt goes to the requester, who must know the MP) |
//! | `RescueCopyOn` (D119: who may open this computer's copy) | master password again ([`PromptKind::ConfirmMasterPassword`]) | the same |
//! | `RescueCopyStatus`, `RescueCopyNow`, `RescueCopyOff` (D119) | allowed | allowed (they give out public keys and a path, or write or delete the owner's own file) |
//! | `ListRememberedApps`, `ForgetRememberedApp` (D63) | allowed | refused |
//! | `ListPairedBrowsers`, `RemovePairedBrowser`, `PairingCooldown` (D65) | allowed | refused |
//! | `NmMessage` (D65, protocol v2 from `pvault-nm-host`) | — | `NativeMessaging` connections only; the paired extension authenticates end to end with its own key (`crate::nm`); values without a touch, D24 re-auth in the prompt overlay / owner window |
//! | `SetSettings` that tightens, list/get/create/update/trash, `ItemIcons` / `RemoveItemIcon` (item icons), `RemoveFieldCorrection` (F2), devices, keys, sync | allowed | allowed (step-ups still need their touch) |
//! | `RevokeDevice` of **another** device and `AddSecurityKey` on a **keyless** account (they start a delayed action with the session's `AuthKey` and no touch; D105 (d), audit run 2) | allowed | refused. `SignOutThisDevice` and a `RevokeDevice` naming this device (D54) stay allowed |
//! | `ApproveSignIn`, `DenySignIn`, `CancelAction`, `ClaimAction`, `SetApprovalPin`, `SetAccountPolicy`, `MakeAccountKeyless`, `ConfirmApprovalPin`, `ConfirmSecurityKeys` (IP-9 review M1) | allowed (PIN or MP in the prompt overlay where the request asks one) | refused |
//! | `UpdateItem` clearing `sensitive` | D24 re-auth | D24 re-auth |
//! | `RestoreAcknowledge` | owner types `RESTORE` in [`PromptKind::ConfirmRestore`], then a step-up | refused (no owner prompt) unless an owner exists to type it |
//! | Sign-up / enrolment steps, recovery steps after the claim | only the connection that started (claimed) the flow | refused |
//! | `ReportActivity` and every other request as activity | resets the idle timer | ignored |
//! | Anything except `Status` and `AnswerPrompt`, from a `PromptOverlay` connection | — | refused |
//! | `QuickUnlock` / `UnlockWithPassword` while unlocked ("Confirm it's you", D61) | — | the PIN (when the session takes it, same wrong-PIN count) or the MP makes it the owner |
//! | Anything outside [`tray_panel_may`], from the tray panel | — | refused |
//! | `CopyToClipboard`, `ClearClipboard`, `OpenApp`, `ShowPrompt` from anything but the tray panel | — | refused |
//! | `OpenWindow` (D67) | allowed | allowed, rate-limited: the daemon starts or focuses its own window; the sender gains nothing |
//! | Any request from a connection that says it is a `TrayPanel` but isn't the daemon's own | — | refused |
//! | D72 `PasteGet { reveal }` / `PasteCopy` / `PasteSaveFile` of a **Secret** paste | allowed | **YubiKey touch** per request (the paired extension: none, D65) |
//! | D72 `PasteCopy` from the tray panel | — | the panel's gate (factor typed, else the touch), every paste |
//! | D72 `SetPasteSettings` turning clipboard sync or auto-copy **on** | allowed | master password again ([`PromptKind::ConfirmMasterPassword`]) |
//! | D72 `PasteReset` | allowed | refused |
//! | `RotateVaultKeys`, `PrepareKeyRotation`, `ConfirmKeyRotation` (crypto §9) | master password again, then the `rotate_keys` step-up (touch); needs a master-password unlock | refused |
//! | `RetryRotationAttachments` (crypto §24 G11) | allowed (an ordinary item write after the rotation) | refused |
//! | `UpgradeDeviceKey` (D74, crypto §25) | the `device_key` step-up (PIN + touch); needs a master-password session | refused |
//! | D72 `PasteSend` | allowed; a text is compared with the vault's secrets (auto-Secret, paste.md §4) | allowed, **without** the vault match: the reply and the paste's flags don't depend on vault contents (a password-equality oracle otherwise; D105 (c), audit run 2). The trusted tray panel and the paired extension get the match |
//! | D72 every other paste request (list, take, pin, lifetime, delete, save to vault, settings that tighten, pause) | allowed | allowed |
//!
//! **The tray panel** ([`crate::panel`], threat-model §13 "tray panel", TM-R54): the daemon starts
//! `pvault-picker --tray-panel` on a left click on the tray icon, on a socket pair it serves (like
//! the prompt overlay), and only that connection is the panel. It never becomes the owner. It gets
//! item summaries and their icons' pixels (`ItemIcons`), TOTP codes (to show) and its own generator output, never a password: a copy is
//! done by the daemon (`CopyToClipboard`, `wl-copy --sensitive`, cleared after the lock policy's
//! time). **Gate:** its copies and codes need no touch while someone typed the PIN or master
//! password since the vault last locked ([`Daemon::factor_typed`]: an unlock or "Confirm it's
//! you" in the vault window or the CLI, or the PIN / MP typed in the panel itself); otherwise each
//! needs the YubiKey touch of any non-owner connection. Sensitive items keep their D24 re-auth.
//!
//! **D61, unlock from the prompt** ([`Daemon::unlock_needed`], [`crate::unlock_prompt`]): an app
//! waiting for the locked vault gets [`PromptKind::UnlockVault`] in the prompt overlay only; its
//! answer goes through `Daemon::unlock_session`, the same path like the window's unlock, but with **no
//! owner**: the overlay never becomes one, and after such an unlock no connection is the owner
//! until one types the PIN or MP itself.
//!
//! Prompts go to the requesting connection, or (fill) to it and the owner connection. **Approvals**
//! (Secret Service, ssh-agent, releases to non-owner connections, and the PIN prompts of those
//! approvals) go to the **prompt overlay** ([`OverlayLauncher`], `crate::overlay`), a floating
//! dialog window the daemon starts on demand, connected over a socket pair the daemon serves
//! itself (plus the requesting connection for a release). The overlay is not an owner: it can only
//! deny, cancel or type the security key's PIN, and only a touch approves. Without an overlay they
//! go to the owner connection when it is a desktop UI (saying why), else the approval fails at
//! once. So approvals work with the vault window closed. A lock wipes the vault
//! ([`Backend::wipe_vault`]), drops the owner, closes every prompt and the overlay, and cancels
//! in-flight requests and module work ([`Daemon::with_vault`], background sync).
//!
//! **D63 (keyring until reboot):** with the switch on, a lock for the idle timer, the screen lock,
//! suspend or the MP age keeps the Keyring vault open for the Secret Service
//! ([`crate::keyring_keep`], [`Daemon::keyring_keep`]); everything else locks as described above,
//! and [`SessionStatus::keyring_open`] says so. An explicit `Lock` closes it too.
//!
//! With the real backend the vault is a [`crate::backend::Vault`], whose item API (`list_items`,
//! `get_item`, `reveal`, `create_item`, `update_item`, `trash_item`, and `client()` for anything
//! else) is what Secret Service and ssh-agent use. Every write there emits [`Event::ItemsChanged`].

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pvault_core::secret::SecretString;
use pvault_core::theme::Theme;
use pvault_native::config::LockPolicy;
use pvault_native::ipc::server::{Handler, PeerInfo};
use pvault_native::ipc::{
    ClientKind, CopyWhat, ErrorCode, Event, FieldDraft, FingerprintState, IpcError, ItemDraft,
    LockReason, ModuleStatus, PanelStatus, Prompt, PromptAnswer, PromptAudience, PromptKind,
    PromptUnlockMethod, RecoveryView, Reply, Request, SecretField, SessionState, SessionStatus,
    SettingChange, Settings, SyncProblem, SyncStatus,
};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::backend::boxed;
use crate::keyring_keep::{Forgot, KeepKey, KeyringKeep};
use crate::session::{Session, UnlockMethod, UnlockTicket};
use crate::unlock_prompt::{self, Arrival, End, UnlockAsk};

/// Milliseconds of `CLOCK_BOOTTIME` (counts through suspend, unlike `Instant`).
pub trait Clock: Send + Sync + 'static {
    /// Now.
    fn now_ms(&self) -> u64;
}

/// The real clock.
#[derive(Debug, Clone, Copy)]
pub struct BootClock;

#[cfg(unix)]
impl Clock for BootClock {
    fn now_ms(&self) -> u64 {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        u64::try_from(t.tv_sec).unwrap_or(0) * 1000
            + u64::try_from(t.tv_nsec).unwrap_or(0) / 1_000_000
    }
}

/// Windows: `QueryInterruptTime`, which also counts suspend and hibernation.
#[cfg(windows)]
impl Clock for BootClock {
    fn now_ms(&self) -> u64 {
        pvault_win::boot_clock_ms()
    }
}

/// What a locked-state flow (sign-up, enrolment, recovery) produced.
pub enum Outcome<V> {
    /// A plain reply.
    Reply(Reply),
    /// The flow ended with an unlocked account (sign-up finished, device enrolled, recovery done).
    /// With [`Reply::Ok`] the caller gets the session status; with a [`Reply::Status`] too, plus
    /// that one's [`SessionStatus::first_head`](pvault_native::ipc::SessionStatus::first_head)
    /// (an enrolment, crypto §5.3).
    AccountReady(V, Reply),
}

/// Where core's client flows plug in. **Every method is a TODO hook today**; [`NotWired`] answers
/// `NotImplemented`. Implementations run Argon2 on a blocking thread (`spawn_blocking`) and ask the
/// user through [`Prompter`] (PIN, key touch, approvals).
pub trait Backend: Send + Sync + 'static {
    /// Unlocked vault material: core's client session (keys, decrypted state). Must wipe itself on
    /// drop (TM-R19); the daemon drops it on lock.
    type Vault: Send + Sync + 'static;

    /// Whether this device has an account (device state in `~/.local/share/pvault/`).
    fn has_account(&self) -> bool;

    /// The live install policy (IP-4): the compiled anchors tightened by the vetted signed account
    /// policy and stricter server values. `vault`: the unlocked vault, if any.
    fn live_policy(&self, _vault: Option<&Self::Vault>) -> crate::live_policy::LivePolicy {
        crate::live_policy::LivePolicy::compiled()
    }

    /// Whether TPM + PIN quick unlock is set up on this device.
    fn quick_unlock_enrolled(&self) -> bool;

    /// Why quick unlock can't be used on this device, if it can't
    /// ([`SessionStatus::quick_unlock_unsupported`]).
    fn quick_unlock_unsupported(&self) -> Option<pvault_native::ipc::QuickUnlockUnsupported> {
        None
    }

    /// Whether quick unlock is turned on on this device (persisted; it outlives the boot-bound
    /// record). Grants nothing: it makes a master-password unlock offer the PIN field.
    fn quick_unlock_flag(&self) -> bool {
        false
    }

    /// Seals a quick-unlock record for this boot under `pin` from the master password entered
    /// for this unlock (crypto §8.3), with no prompt. `MasterPasswordRequired` when the vault was
    /// unlocked with the PIN (no `KEK` from a master password to seal).
    fn seal_quick_unlock(
        &self,
        _vault: &Self::Vault,
        _pin: SecretString,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async { Err(not_wired("seal_quick_unlock")) }
    }

    /// The lock policy saved in Settings: `Ok(Some)` if its tag verifies under `vault`'s `KEK`,
    /// `Ok(None)` if there is none or it doesn't verify (logged and deleted: the start-up policy
    /// stays), `Err(())` if the tag can't be computed now (the vault went: nothing deleted, try
    /// again at the next unlock).
    #[allow(clippy::result_unit_err)]
    fn saved_lock_policy(
        &self,
        _vault: &Self::Vault,
    ) -> impl Future<Output = Result<Option<LockPolicy>, ()>> + Send {
        async { Ok(None) }
    }

    /// Saves `policy`, tagged under `vault`'s `KEK` (also to re-tag after an MP change).
    fn save_lock_policy(
        &self,
        _vault: &Self::Vault,
        _policy: &LockPolicy,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Whether the "quick unlock is on" flag and D64's "survives restarts" setting verify under
    /// `vault`'s `KEK` (before an MP change, so the change can re-tag them).
    fn quick_flags_valid(&self, _vault: &Self::Vault) -> impl Future<Output = (bool, bool)> + Send {
        async { (false, false) }
    }

    /// After an MP change on this device: drops the quick-unlock records (they seal the old
    /// `KEK`) and re-tags the settings that verified before (`valid`) under the new one.
    fn after_mp_change(
        &self,
        _vault: &Self::Vault,
        _valid: (bool, bool),
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// D64: whether quick unlock survives restarts on this device ("Require the master password
    /// after a restart" off). `None`: no quick unlock here.
    fn quick_survives_restart(&self) -> Option<bool> {
        None
    }

    /// D64: whether the PIN record that survives restarts is sealed now (the one a PIN unlock
    /// after a restart would use).
    fn quick_restart_record(&self) -> bool {
        false
    }

    /// Whether a master-password login now leaves this device's PIN record usable: this boot's
    /// record, or a D64 one sealed after a login in this boot. A D64 record of an earlier boot
    /// carries that boot's `boot_marker`, which the login replaces at the server (api.md §4.6), so
    /// an MP unlock then also asks for the PIN to seal a new one
    /// ([`SessionStatus::quick_unlock_pin_wanted`](pvault_native::ipc::SessionStatus)).
    fn quick_record_outlives_mp_login(&self) -> bool {
        self.quick_unlock_enrolled()
    }

    /// D64: turns "survives restarts" on (the setting tagged under `vault`'s `KEK`; the record
    /// becomes persistent when sealed next: at once with the PIN, else at the next master-password
    /// entry) or off (the persistent record and
    /// the setting are deleted at once). The caller checks the master password for `on`.
    fn set_quick_survives_restart(
        &self,
        _vault: &Self::Vault,
        _on: bool,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async { Err(not_wired("set_quick_survives_restart")) }
    }

    /// At daemon start: if this device holds a quick-unlock record valid for this boot (crypto §8.3:
    /// same `boot_id`, before `not_after`, wrong-PIN count under the limit; or D64's record that
    /// survives restarts, [`Backend::quick_restart_record`]), how long ago (ms) the MP entry it was
    /// sealed after was. `Some` lets the session start `Locked` (PIN allowed) with that MP age
    /// instead of `LockedPendingMp`: D22's "restart" is a device reboot (OPEN-9), not a daemon
    /// restart. A record that isn't valid is deleted.
    fn quick_unlock_mp_age_ms(&self) -> Option<u64> {
        None
    }

    /// The account's username, if known without unlocking.
    fn username(&self) -> Option<String>;

    /// Unlock with the master password (core: prelogin → Argon2 → login → sync).
    fn unlock_with_password(
        &self,
        master_password: SecretString,
        prompts: &Prompter,
    ) -> impl Future<Output = Result<Self::Vault, IpcError>> + Send;

    /// Unlock with TPM + PIN (crypto §8.3).
    fn quick_unlock(
        &self,
        pin: SecretString,
        prompts: &Prompter,
    ) -> impl Future<Output = Result<Self::Vault, IpcError>> + Send;

    /// A request that needs the unlocked vault.
    fn handle_unlocked(
        &self,
        vault: &Self::Vault,
        request: Request,
        prompts: &Prompter,
    ) -> impl Future<Output = Result<Reply, IpcError>> + Send;

    /// A request that works without an unlocked vault (sign-up, enrolment, recovery, generator).
    fn handle_locked(
        &self,
        request: Request,
        prompts: &Prompter,
    ) -> impl Future<Output = Result<Outcome<Self::Vault>, IpcError>> + Send;

    /// Whether the server reported a restore from backup that this user hasn't acknowledged yet
    /// (api.md §4.16); shown in the status.
    fn restore_pending(&self) -> bool {
        false
    }

    /// The vault was dropped (lock, sign-out): forget anything tied to the unlock (fill targets).
    fn on_lock(&self) {}

    /// Whether the vault's server session still lives. `false` (device revoked, session ended by the
    /// server) makes the daemon lock with [`LockReason::SessionEnded`].
    fn vault_alive(&self, _vault: &Self::Vault) -> bool {
        true
    }

    /// The account's open recovery (`vault`: unlocked) and the one this device started
    /// ([`Request::RecoveryStatus`]; answered locked or unlocked).
    fn recovery_status(
        &self,
        _vault: Option<&Self::Vault>,
    ) -> impl Future<Output = Result<RecoveryView, IpcError>> + Send {
        async { Err(not_wired("recovery_status")) }
    }

    /// The background sync (timer, D22 token refresh): sync and announce changes. Errors are logged
    /// and reflected through [`Backend::vault_alive`] / events, never returned.
    fn background_sync(
        &self,
        _vault: &Self::Vault,
        _prompts: &Prompter,
    ) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// How the vault's sync is doing ([`SessionStatus::sync`], D123).
    fn sync_status(&self, _vault: &Self::Vault) -> Option<SyncStatus> {
        None
    }

    /// The server answers again: the next [`background_sync`](Self::background_sync) runs, even in
    /// a pause after failures.
    fn sync_soon(&self, _vault: &Self::Vault) {}

    /// The shortest PIN a new quick-unlock record may be sealed under (D60: 4; more on a TPM
    /// without a lockout password, audit run 1 N3), so a PIN sent with the master password is
    /// refused before the unlock rather than failing the seal after it.
    fn min_quick_pin_chars(&self) -> impl Future<Output = usize> + Send {
        async { crate::backend::MIN_QUICK_PIN }
    }

    /// An `UpdateItem` from a connection that is neither the owner nor the trusted panel (audit
    /// run 1, C2): committed only if it doesn't newly show a concealed field or weaken an ssh-agent
    /// policy, unless `approved` names exactly that exposure (after the TM-R40 touch). Otherwise
    /// nothing changes and [`UntrustedUpdate::NeedsApproval`] says what the edit would expose. The
    /// default refuses (fail closed).
    fn update_item_untrusted(
        &self,
        _vault: &Self::Vault,
        _update: ItemUpdate,
        _approved: Option<crate::backend::Exposure>,
        _prompts: &Prompter,
    ) -> impl Future<Output = Result<UntrustedUpdate, IpcError>> + Send {
        async { Err(not_wired("update_item_untrusted")) }
    }

    /// The TM-R40 approval of a secret release to a connection that is not the owner connection
    /// (P3B-1): a YubiKey touch. `Ok` = approved. The default refuses (fail closed).
    fn approve_release(
        &self,
        _vault: &Self::Vault,
        _prompts: &Prompter,
        _release: Release,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async {
            Err(IpcError::new(
                ErrorCode::Unauthorized,
                "this needs a security key approval, which this daemon can't do",
            ))
        }
    }

    /// The master password typed again for `purpose` ([`PromptKind::ConfirmMasterPassword`] to the
    /// requesting connection; P3B-2), showing `changes` (the settings a `SetSettings` loosens,
    /// from → to; empty for every other use). The default refuses.
    fn confirm_master_password(
        &self,
        _vault: &Self::Vault,
        _prompts: &Prompter,
        _purpose: &str,
        _changes: Vec<SettingChange>,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async {
            Err(IpcError::new(
                ErrorCode::Unauthorized,
                "the master password can't be checked here",
            ))
        }
    }

    /// [`Backend::confirm_master_password`], giving back the master password that matched (for
    /// [`Backend::mp_login_while_unlocked`]). The default refuses.
    fn confirm_master_password_typed(
        &self,
        _vault: &Self::Vault,
        _prompts: &Prompter,
        _purpose: &str,
        _changes: Vec<SettingChange>,
    ) -> impl Future<Output = Result<SecretString, IpcError>> + Send {
        async { Err(not_wired("confirm_master_password_typed")) }
    }

    /// Whether this unlock was a master-password entry (a seal needs one, crypto §8.3). The
    /// default: yes (nothing to log in for).
    fn unlock_was_mp(&self, _vault: &Self::Vault) -> bool {
        true
    }

    /// A PIN-unlocked session made a genuine master-password entry (orchestrator 2026-11-18):
    /// `master_password` (already checked locally) logs in to the server for real, which
    /// refreshes its MP clock and boot marker; then the vault counts as an MP entry. An error
    /// (server unreachable, ...) changes nothing. The default refuses.
    fn mp_login_while_unlocked(
        &self,
        _vault: &Self::Vault,
        _master_password: SecretString,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async { Err(not_wired("mp_login_while_unlocked")) }
    }

    /// Checks `master_password` against the unlocked vault (another connection becomes the owner
    /// by typing it). The default refuses.
    fn verify_master_password(
        &self,
        _vault: &Self::Vault,
        _master_password: SecretString,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async { Err(IpcError::new(ErrorCode::BadRequest, "already unlocked")) }
    }

    /// Checks the quick-unlock `pin` while unlocked, through the same TPM record and wrong-PIN
    /// count as [`Backend::quick_unlock`] (D61: a vault window confirms it is the owner after an
    /// unlock from the prompt). The default refuses.
    fn verify_quick_unlock(
        &self,
        _vault: &Self::Vault,
        _pin: SecretString,
    ) -> impl Future<Output = Result<(), IpcError>> + Send {
        async {
            Err(IpcError::new(
                ErrorCode::MasterPasswordRequired,
                "the master password is required",
            ))
        }
    }

    /// The session locks: wipe `vault` now, even while requests or modules still hold it (TM-R19,
    /// P3A-3). Called before the session drops its `Arc`.
    fn wipe_vault(&self, _vault: &Self::Vault) {}

    /// IPC connection `conn_id` closed (P3A-4: drop flows it started).
    fn on_disconnect(&self, _conn_id: u64) {}

    /// IPC connection `conn_id` closed while `vault` is unlocked: drop what this unlock keeps for
    /// it (Phase 6: its rotation attempts are no longer "started here", PHASE6-IPC §4).
    fn on_disconnect_unlocked(&self, _vault: &Self::Vault, _conn_id: u64) {}

    /// D63: the key the keyring-apps file is sealed with, made from this unlock (`KEK`, account
    /// and device ids). `None` (the default) turns D63 off: the switch can't be set.
    fn keyring_keep_key(
        &self,
        _vault: &Self::Vault,
    ) -> impl Future<Output = Option<KeepKey>> + Send {
        async { None }
    }

    /// D63: the keyring-apps file's bytes, if there is one.
    fn load_keyring_apps(&self) -> Option<Vec<u8>> {
        None
    }

    /// D63: writes the keyring-apps file (errors are logged by the implementation).
    fn save_keyring_apps(&self, _bytes: &[u8]) {}

    /// Phase 6 (PHASE6-IPC §2): the next step of the HIBP check of `vault`, if one is due now
    /// (pacing and back-off are the backend's). [`Daemon::tick`] runs it in the background and
    /// drops it if the vault locks. The default never checks.
    fn hibp_tick(&self, _vault: &Arc<Self::Vault>) -> Option<BoxedStep> {
        None
    }

    /// Work a request left for after its answer (a passkey's `last_used_at` write, AP-D3, final
    /// review M1), if any is waiting. The daemon runs it in the background after each unlocked
    /// request and on its timer, and drops it if the vault locks. The default has none.
    fn deferred_step(&self, _vault: &Arc<Self::Vault>) -> Option<BoxedStep> {
        None
    }

    /// The account's UI theme in `vault` (data-model §2.9 `vault_settings.theme`, parsed: missing
    /// or unknown = graphite). `None` (the default): can't be read now; the daemon keeps the theme
    /// it has.
    fn vault_theme(&self, _vault: &Self::Vault) -> impl Future<Output = Option<Theme>> + Send {
        async { None }
    }
}

/// A background step the backend hands to [`Daemon::tick`] (owns what it needs).
pub type BoxedStep = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// The backend until core's client is wired in.
#[derive(Debug, Default)]
pub struct NotWired;

fn not_wired(what: &str) -> IpcError {
    IpcError::new(
        ErrorCode::NotImplemented,
        format!("{what}: core client flows are not wired into the daemon yet"),
    )
}

impl Backend for NotWired {
    type Vault = ();

    fn has_account(&self) -> bool {
        false
    }

    fn quick_unlock_enrolled(&self) -> bool {
        false
    }

    fn username(&self) -> Option<String> {
        None
    }

    async fn unlock_with_password(
        &self,
        _master_password: SecretString,
        _prompts: &Prompter,
    ) -> Result<(), IpcError> {
        Err(not_wired("unlock"))
    }

    async fn quick_unlock(&self, _pin: SecretString, _prompts: &Prompter) -> Result<(), IpcError> {
        Err(not_wired("quick unlock"))
    }

    async fn handle_unlocked(
        &self,
        _vault: &(),
        request: Request,
        _prompts: &Prompter,
    ) -> Result<Reply, IpcError> {
        Err(not_wired(request.name()))
    }

    async fn handle_locked(
        &self,
        request: Request,
        _prompts: &Prompter,
    ) -> Result<Outcome<()>, IpcError> {
        Err(not_wired(request.name()))
    }
}

// --- prompts ------------------------------------------------------------------------------------

tokio::task_local! {
    /// The connection whose request is being handled (set by [`Daemon`] around each IPC request).
    static REQUEST_CONN: u64;
    /// An audience for every prompt raised inside [`with_audience`] (except the D46 approvals of
    /// the Secret Service and ssh-agent, which always go to the approval UI).
    static AUDIENCE: PromptAudience;
    /// A D46 / TM-R40 approval in progress ([`as_approval`]): its prompts go to the prompt overlay.
    /// Holds the requester's pid (shown in the prompt only).
    static APPROVAL: Option<i32>;
    /// IP-9 review H1/M1: a prompt raised inside [`Prompter::ask_overlay`] goes to the daemon's
    /// own prompt overlay only (never the requesting connection, a vault window, or anyone else).
    static OVERLAY_ONLY: ();
    /// Who asks, for the purpose text of the master-password and user-verification prompts raised
    /// inside [`with_requester`] (D65: a paired browser and its page origin).
    static REQUESTER: String;
}

/// Runs `f` with `who` (`the browser "Edge" on https://example.com`) named in the purpose of
/// every [`PromptKind::ConfirmMasterPassword`] and [`PromptKind::VerifyUser`] it raises, and with
/// the D24 re-auth asked as a `ConfirmMasterPassword` that names the item and `who` (the lead's
/// D65 decision: a prompt raised for a paired request says who asks; text only).
pub async fn with_requester<F: Future>(who: String, f: F) -> F::Output {
    REQUESTER.scope(who, f).await
}

/// Who asks, inside [`with_requester`].
pub(crate) fn requester() -> Option<String> {
    REQUESTER.try_with(Clone::clone).ok()
}

/// Runs `f` with every prompt it raises in the daemon's own prompt overlay only
/// ([`Prompter::ask_overlay`]; IP-9 review H1/M1).
pub async fn in_overlay<F: Future>(f: F) -> F::Output {
    OVERLAY_ONLY.scope((), f).await
}

/// The account-security requests only the owner connection may make (IP-9 review M1).
pub(crate) fn is_owner_only_keyless(request: &Request) -> bool {
    matches!(
        request,
        Request::ApproveSignIn { .. }
            | Request::DenySignIn { .. }
            | Request::CancelAction { .. }
            | Request::ClaimAction { .. }
            | Request::SetApprovalPin { .. }
            | Request::SetAccountPolicy { .. }
            | Request::MakeAccountKeyless { .. }
            | Request::ConfirmApprovalPin
            | Request::ConfirmSecurityKeys
    )
}

/// D105 (d), audit run 2: refuses the start of a keyless delayed action from a connection that
/// isn't the owner. On a keyless account a `RevokeDevice` of another device and an `AddSecurityKey`
/// send the session's `AuthKey` and start an auto-applied action with no touch, so they are
/// account-security requests like `is_owner_only_keyless`'s.
///
/// The backend's handler calls this with the **same** `keyless` value it then acts on (review of
/// the audit run 2 fixes: a gate that read the mode on its own could disagree with the handler
/// when the mode changed between the two reads). A request that names this device is the sign-out
/// (D54) and never comes here.
pub fn refuse_keyless_start(keyless: bool, prompts: &Prompter) -> Result<(), IpcError> {
    if keyless && !prompts.request_from_owner() {
        return Err(not_owner());
    }
    Ok(())
}

/// `purpose` with the requester named, inside [`with_requester`].
pub(crate) fn purpose_for(purpose: &str) -> String {
    match requester() {
        Some(who) => format!("{purpose}, for {who}"),
        None => purpose.to_owned(),
    }
}

/// Runs `f` with its prompts shown to `audience` instead of the requesting connection.
/// [`PromptAudience::All`] (or `Pair`) means "the requesting connection and the owner connection":
/// the hotkey fill uses it, since the picker can't type a PIN. Inside [`as_approval`] it means "the
/// requesting connection and the approval UI" instead (the approvals of secret releases to other
/// connections). No prompt goes to any other connection (P3A-11, P3B-3).
pub async fn with_audience<F: Future>(audience: PromptAudience, f: F) -> F::Output {
    AUDIENCE.scope(audience, f).await
}

/// Runs `f` as a D46 / TM-R40 approval asked by the process `requester_pid`: its prompts (the
/// approval, the security key's PIN, the low-retries warning) go to the **prompt overlay** (a
/// floating dialog window the daemon starts), and to the owner's vault window only if the
/// overlay can't be shown. The pid is only shown in the prompt; it proves nothing.
pub async fn as_approval<F: Future>(requester_pid: Option<i32>, f: F) -> F::Output {
    APPROVAL.scope(requester_pid, f).await
}

/// The connection whose IPC request is being handled, if any (for events meant only for it, like
/// [`Event::AttachmentProgress`]).
pub fn request_connection() -> Option<u64> {
    REQUEST_CONN.try_with(|c| *c).ok()
}

/// Sets the clipboard time of a reply that carries a value the client may copy (the lock policy's
/// `clipboard_clear_seconds`).
fn with_clipboard_time(reply: Reply, seconds: u32) -> Reply {
    match reply {
        Reply::Copy { value, .. } => Reply::Copy {
            value,
            clear_after_seconds: seconds,
        },
        Reply::Secret { value, .. } => Reply::Secret {
            value,
            clear_after_seconds: seconds,
        },
        Reply::Generated { value, .. } => Reply::Generated {
            value,
            clear_after_seconds: seconds,
        },
        Reply::Otp {
            code,
            period_seconds,
            remaining_seconds,
            ..
        } => Reply::Otp {
            code,
            period_seconds,
            remaining_seconds,
            clear_after_seconds: seconds,
        },
        Reply::OtpList { entries, .. } => Reply::OtpList {
            entries,
            clear_after_seconds: seconds,
        },
        r => r,
    }
}

/// The tray panel's `OtpList`: TOTP rows only (api §22 "never the tray panel except `OtpList`
/// without HOTP", audit C9).
fn totp_only(reply: Reply) -> Reply {
    match reply {
        Reply::OtpList {
            entries,
            clear_after_seconds,
        } => Reply::OtpList {
            entries: entries
                .into_iter()
                .filter(|e| e.kind == pvault_native::ipc::OtpKindView::Totp)
                .collect(),
            clear_after_seconds,
        },
        r => r,
    }
}

/// The owner connection: the one that unlocked with the master password or the PIN (or created the
/// account), until the vault locks or the connection closes. It proved a factor; every other
/// connection needs a YubiKey touch per secret (TM-R40, P3B-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// Its connection id.
    pub conn_id: u64,
    /// What it said it is (trusted for prompt routing only: it typed the factor).
    pub client: ClientKind,
}

/// Starts the prompt overlay: a separate process (`pvault-picker --prompt-overlay`) connected to
/// the daemon over a socket pair the daemon serves itself, so the connection is the overlay by
/// construction, not because it says so ([`crate::overlay`]).
pub trait OverlayLauncher: Send + Sync + 'static {
    /// Starts an overlay whose connection gets the id `conn_id`
    /// ([`pvault_native::ipc::server::new_conn_id`]) and **subscribes to the events before
    /// returning** (the prompt is sent right after). The connection must
    /// close when `stop` turns `true`, and the launcher calls [`Prompter::overlay_ended`] when it
    /// ends. `Err` = it can't (the reason is shown with the prompt in the vault window).
    fn launch(&self, conn_id: u64, stop: watch::Receiver<bool>) -> Result<(), String>;
}

/// How long the overlay stays (hidden) after its last prompt closed: an approval that needs the
/// PIN closes its prompt, asks the PIN, then shows the approval again.
pub const OVERLAY_GRACE: Duration = Duration::from_millis(1500);

/// How long a master-password login while unlocked may take before the request goes on without
/// it (no seal now).
const MP_LOGIN_TIMEOUT: Duration = Duration::from_secs(20);
/// After the overlay ended with prompts still open (it crashed or couldn't show itself), approvals
/// go to the vault window for this long before another start is tried.
pub const OVERLAY_BACKOFF: Duration = Duration::from_secs(60);

/// What the tray panel's requests do outside the vault ([`crate::panel::SystemPanelHooks`]; a fake
/// in tests). Every method may block (the daemon calls them on a blocking thread).
pub trait PanelHooks: Send + Sync + 'static {
    /// Puts `value` on the clipboard (marked sensitive) and arranges the clear after
    /// `clear_after_seconds` (0 = the default) if it still holds it. Returns the delay used.
    fn copy(&self, value: SecretField, clear_after_seconds: u32) -> Result<u32, String>;
    /// Clears the clipboard if it still holds the last copy.
    fn clear_clipboard(&self) -> Result<(), String>;
    /// Opens or focuses the vault window.
    fn open_app(&self);
    /// Brings the prompt window to the front.
    fn show_prompt(&self) -> Result<(), String>;
    /// The vault locked: clear the clipboard if it still holds the last copy (never blocks).
    fn on_lock(&self) {}
    /// Whether `value` is the last copy these hooks made and haven't cleared yet (clipboard sync's
    /// Secret rule 1, paste.md §7.3).
    fn is_own_copy(&self, _value: &[u8]) -> bool {
        false
    }
}

/// D67: starts the vault window the daemon's way (its own `pvault-desktop`, on a socket pair it
/// serves as the owner connection) or brings the open one to the front, for
/// [`Request::OpenWindow`]. Blocking.
pub trait WindowOpener: Send + Sync + 'static {
    /// Opens or focuses the window, on `screen` (a name from [`window_screen`]) if given.
    fn open_window_on(&self, screen: Option<&'static str>);
}

/// D67: the screens [`Request::OpenWindow`] may name (the window's own `--open` names); anything
/// else is dropped (only these fixed strings ever reach a command line).
pub fn window_screen(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "items" | "vault" => Some("items"),
        "settings" => Some("settings"),
        "devices" => Some("devices"),
        "keys" | "security-keys" => Some("keys"),
        // D72: the Paste view (the paste notifications' "Open").
        "pastes" | "paste" => Some("pastes"),
        _ => None,
    }
}

/// D67: the shortest gap between two [`Request::OpenWindow`]s (any connection may send it).
pub const OPEN_WINDOW_GAP: Duration = Duration::from_millis(1000);

/// Start at logon, for [`Request::GetAutostart`] / [`Request::SetAutostart`] (design board 18,
/// "Start with Windows"). Windows: the HKCU `Run` value (`pvault-winsvc`); none on Linux, where
/// the daemon answers `supported: false` / [`ErrorCode::Unsupported`]. Calls may block (the
/// daemon makes them on a blocking thread).
pub trait AutostartPort: Send + Sync + 'static {
    /// Whether it is on.
    fn get(&self) -> std::io::Result<bool>;
    /// Turns it on or off.
    fn set(&self, on: bool) -> std::io::Result<()>;
}

/// The requests the tray panel may send (TM-R54); everything else from it is refused.
pub fn tray_panel_may(request: &Request) -> bool {
    matches!(
        request,
        Request::Status
            | Request::ListItems { .. }
            | Request::ItemIcons { .. }
            | Request::CopyToClipboard { .. }
            | Request::ClearClipboard
            | Request::Otp { .. }
            // Phase AP: the all-codes list (TOTP codes only, audit C9).
            | Request::OtpList
            | Request::Generate { .. }
            | Request::Lock
            | Request::OpenApp
            | Request::ShowPrompt
            | Request::QuickUnlock { .. }
            | Request::UnlockWithPassword { .. }
            | Request::UnlockWithPasswordAndPin { .. }
            | Request::SetQuickUnlockPin { .. }
            | Request::AnswerPrompt { .. }
            // D72 (paste.md §8.3, TM-R54): the newest pastes, Copy (the panel's touch gate),
            // Take, and "Send clipboard"; nothing else of Paste.
            | Request::PasteList
            | Request::PasteCopy { .. }
            | Request::PasteTake { .. }
    ) || matches!(
        request,
        Request::PasteSend { draft }
            if matches!(draft.content, pvault_native::ipc::PasteSendContent::FromClipboard)
    )
}

/// Requests only the tray panel may send.
fn panel_only(request: &Request) -> bool {
    matches!(
        request,
        Request::CopyToClipboard { .. }
            | Request::ClearClipboard
            | Request::OpenApp
            | Request::ShowPrompt
    )
}

struct OverlayConn {
    conn_id: u64,
    stop: watch::Sender<bool>,
}

#[derive(Default)]
struct OverlayState {
    current: Option<OverlayConn>,
    /// Open prompts routed to `current`.
    open: HashSet<u64>,
    /// Bumped whenever the overlay gets work or goes: an idle-close timer of an older generation
    /// does nothing.
    generation: u64,
    /// Until when no overlay is started, and why.
    backoff: Option<(std::time::Instant, String)>,
}

impl OverlayState {
    /// Closes the overlay's connection (the overlay exits on EOF).
    fn retire(&mut self) {
        if let Some(c) = self.current.take() {
            let _ = c.stop.send(true);
            tracing::debug!(conn = c.conn_id, "prompt overlay closed");
        }
        self.open.clear();
        self.generation += 1;
    }
}

struct PendingPrompt {
    prompt: Prompt,
    tx: Responder,
    /// Where a UI's [`Request::PromptShown`] goes (D62), if the asker follows them.
    shown: Option<tokio::sync::mpsc::UnboundedSender<PromptKind>>,
}

/// Where a prompt's answers go.
enum Responder {
    /// The first answer ends the prompt ([`Prompter::ask`], [`Prompter::notice`]).
    Once(oneshot::Sender<PromptAnswer>),
    /// Every answer goes to the asker and the prompt stays open until the asker closes it
    /// ([`Prompter::open_stream`]: the D61 unlock prompt).
    Stream(mpsc::UnboundedSender<StreamSignal>),
}

/// What a prompt opened with [`Prompter::open_stream`] receives.
#[derive(Debug)]
pub enum StreamSignal {
    /// An answer from its audience.
    Answer(PromptAnswer),
    /// The prompt overlay that showed it ended before the prompt was closed (it crashed or
    /// couldn't show itself); the prompt is gone.
    OverlayGone,
}

/// An approval prompt whose content can grow while it is open (D62, a Secret Service batch).
pub struct LivePrompt {
    /// Changes whenever the content does.
    pub changes: watch::Receiver<u32>,
    /// The current revision and the prompt for it.
    pub render: Box<dyn Fn() -> (u32, PromptKind) + Send + Sync>,
    /// A UI confirmed showing that revision, or a new prompt just showed it.
    pub shown: Box<dyn Fn(u32) + Send + Sync>,
    /// The touch approved: when its approving assertion completed (before any approval-key
    /// creation). Confirmations after this instant must not count.
    pub touched: Box<dyn Fn(tokio::time::Instant) + Send + Sync>,
}

/// Asks the user and waits for the first answer.
///
/// Routing (P3A-11, P3B-3): a prompt raised while handling an IPC request (PIN, touch, fingerprint,
/// re-auth) goes to that request's connection only, and only that connection may answer it.
/// [`with_audience`] widens that to the requester plus the owner connection (the hotkey fill).
///
/// **Approvals** (D46 / TM-R40: the Secret Service's [`PromptKind::ApproveSecretAccess`], the
/// ssh-agent's [`PromptKind::ApproveSshUse`], and everything raised inside [`as_approval`]: the
/// [`PromptKind::ApproveRelease`] of a secret to a non-owner connection, the security key's PIN and
/// [`PromptKind::PinRetriesLow`] of those approvals) go to the **prompt overlay**, started on
/// demand by the [`OverlayLauncher`] (plus the requesting connection for a release). Without an
/// overlay (no launcher, it failed to start, it crashed) they go to the owner connection if it is
/// a desktop UI, with [`Prompt::fallback_reason`] saying why, and to nobody otherwise: the prompt
/// fails at once with [`ErrorCode::Unsupported`]. A restore confirmation goes to the owner
/// connection only. A self-declared `Desktop` or `PromptOverlay` gets nothing.
pub struct Prompter {
    next: AtomicU64,
    pending: Mutex<HashMap<u64, PendingPrompt>>,
    events: broadcast::Sender<Event>,
    owner: Mutex<Option<Owner>>,
    launcher: std::sync::OnceLock<Arc<dyn OverlayLauncher>>,
    /// Lock order: `overlay`, then `pending`.
    overlay: Arc<Mutex<OverlayState>>,
    // Added for Phase 9 (Windows, additive): see [`Prompter::set_no_ui_hook`].
    no_ui_hook: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

/// Closes its prompt when dropped (answered, timed out, or the asking request was cancelled).
pub struct PromptHandle<'a> {
    prompter: &'a Prompter,
    id: u64,
}

impl PromptHandle<'_> {
    /// The prompt id.
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for PromptHandle<'_> {
    fn drop(&mut self) {
        self.prompter.close(self.id);
    }
}

fn no_owner_ui(overlay_failed: Option<&str>) -> IpcError {
    let mut m = String::from(
        "this approval needs the prompt overlay or the desktop app that unlocked the vault",
    );
    if let Some(why) = overlay_failed {
        m.push_str(&format!(
            " (the overlay couldn't open: {})",
            pvault_native::ipc::text::clean(why)
        ));
    }
    m.push_str("; open pvault-desktop");
    IpcError::new(ErrorCode::Unsupported, m)
}

/// Where a prompt goes, and why it isn't in the overlay if it should have been.
struct Route {
    audience: PromptAudience,
    fallback_reason: Option<String>,
}

impl Route {
    fn to(audience: PromptAudience) -> Self {
        Self {
            audience,
            fallback_reason: None,
        }
    }
}

fn includes(audience: PromptAudience, conn_id: u64) -> bool {
    match audience {
        PromptAudience::Connection(c) => c == conn_id,
        PromptAudience::Pair(a, b) => a == conn_id || b == conn_id,
        PromptAudience::All | PromptAudience::Desktop => false,
    }
}

impl Prompter {
    pub(crate) fn new(events: broadcast::Sender<Event>) -> Self {
        Self {
            next: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            events,
            owner: Mutex::new(None),
            launcher: std::sync::OnceLock::new(),
            overlay: Arc::new(Mutex::new(OverlayState::default())),
            no_ui_hook: std::sync::OnceLock::new(),
        }
    }

    /// Installs a hook called whenever an approval fails because no UI can show it (no overlay,
    /// no owner desktop): Windows opens the vault window then (once). Called under the prompt
    /// lock: it must only queue work, never block or call back into the prompter.
    pub fn set_no_ui_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        let _ = self.no_ui_hook.set(hook);
    }

    fn no_ui(&self, overlay_failed: Option<&str>) -> IpcError {
        if let Some(hook) = self.no_ui_hook.get() {
            hook();
        }
        no_owner_ui(overlay_failed)
    }

    /// The owner connection, if any.
    pub fn owner(&self) -> Option<Owner> {
        *lock(&self.owner)
    }

    /// Whether the IPC request being handled in this task came from the owner connection. `false`
    /// outside a request (nothing to vouch for the caller).
    pub fn request_from_owner(&self) -> bool {
        request_connection().is_some_and(|c| self.owner().is_some_and(|o| o.conn_id == c))
    }

    pub(crate) fn set_owner(&self, owner: Option<Owner>) {
        *lock(&self.owner) = owner;
    }

    /// D67: `owner` only if there is none now (one step under the lock, so a connection that
    /// typed a factor meanwhile isn't overwritten). Whether it was set.
    fn set_owner_if_none(&self, owner: Owner) -> bool {
        let mut o = lock(&self.owner);
        if o.is_some() {
            return false;
        }
        *o = Some(owner);
        true
    }

    /// D67: clears the owner if it is `conn_id`. Whether it was.
    fn clear_owner_if(&self, conn_id: u64) -> bool {
        let mut o = lock(&self.owner);
        if o.is_some_and(|w| w.conn_id == conn_id) {
            *o = None;
            return true;
        }
        false
    }

    /// Installs the prompt overlay's launcher (once; `main.rs`).
    pub fn set_overlay_launcher(&self, launcher: Arc<dyn OverlayLauncher>) {
        let _ = self.launcher.set(launcher);
    }

    /// The connection id of the running prompt overlay, if one runs.
    pub fn overlay_connection(&self) -> Option<u64> {
        lock(&self.overlay).current.as_ref().map(|c| c.conn_id)
    }

    fn owner_desktop(&self) -> Option<u64> {
        self.owner()
            .filter(|o| o.client == ClientKind::Desktop)
            .map(|o| o.conn_id)
    }

    /// The overlay's connection, started if needed. `None` = no launcher (approvals go to the
    /// owner's desktop as before); `Some(Err)` = it can't run now (why).
    fn overlay_conn(&self, st: &mut OverlayState) -> Option<Result<u64, String>> {
        let launcher = self.launcher.get()?;
        st.generation += 1;
        if let Some(c) = &st.current {
            return Some(Ok(c.conn_id));
        }
        if let Some((until, why)) = &st.backoff {
            if std::time::Instant::now() < *until {
                return Some(Err(why.clone()));
            }
            st.backoff = None;
        }
        let conn_id = pvault_native::ipc::server::new_conn_id();
        let (stop, stop_rx) = watch::channel(false);
        match launcher.launch(conn_id, stop_rx) {
            Ok(()) => {
                tracing::debug!(conn = conn_id, "prompt overlay started");
                st.current = Some(OverlayConn { conn_id, stop });
                st.open.clear();
                Some(Ok(conn_id))
            }
            Err(e) => {
                tracing::warn!(error = %e, "prompt overlay not started; approvals go to the vault window");
                Some(Err(e))
            }
        }
    }

    /// An approval prompt: the overlay, else the owner's desktop (with the reason), else nobody.
    fn approver(&self, st: &mut OverlayState) -> Result<Route, IpcError> {
        let why = match self.overlay_conn(st) {
            Some(Ok(c)) => return Ok(Route::to(PromptAudience::Connection(c))),
            Some(Err(why)) => Some(why),
            None => None,
        };
        match self.owner_desktop() {
            Some(o) => Ok(Route {
                audience: PromptAudience::Connection(o),
                fallback_reason: why,
            }),
            None => Err(self.no_ui(why.as_deref())),
        }
    }

    /// The requesting connection and the owner connection (the hotkey fill; a release approval
    /// without an overlay).
    fn requester_and_owner(&self) -> Result<PromptAudience, IpcError> {
        match (request_connection(), self.owner()) {
            (Some(r), Some(o)) if r != o.conn_id => Ok(PromptAudience::Pair(r, o.conn_id)),
            (Some(r), _) => Ok(PromptAudience::Connection(r)),
            (None, Some(o)) => Ok(PromptAudience::Connection(o.conn_id)),
            (None, None) => Err(self.no_ui(None)),
        }
    }

    /// The requesting connection and the overlay (a release approval), else the requesting
    /// connection and the owner connection.
    fn requester_and_approver(&self, st: &mut OverlayState) -> Result<Route, IpcError> {
        let why = match self.overlay_conn(st) {
            Some(Ok(c)) => {
                return Ok(Route::to(match request_connection() {
                    Some(r) => PromptAudience::Pair(r, c),
                    None => PromptAudience::Connection(c),
                }));
            }
            Some(Err(why)) => Some(why),
            None => None,
        };
        Ok(Route {
            audience: self.requester_and_owner()?,
            fallback_reason: why,
        })
    }

    /// The daemon's own prompt overlay, and nobody else (started if needed).
    fn overlay_only(&self, st: &mut OverlayState) -> Result<Route, IpcError> {
        match self.overlay_conn(st) {
            Some(Ok(c)) => Ok(Route::to(PromptAudience::Connection(c))),
            Some(Err(why)) => Err(IpcError::new(
                ErrorCode::Unsupported,
                format!(
                    "the prompt window couldn't open: {}",
                    pvault_native::ipc::text::clean(&why)
                ),
            )),
            None => Err(IpcError::new(
                ErrorCode::Unsupported,
                "this daemon has no prompt window",
            )),
        }
    }

    /// Who sees `kind` if it is raised now (starts the overlay if an approval needs it).
    fn route(&self, st: &mut OverlayState, kind: &PromptKind) -> Result<Route, IpcError> {
        if OVERLAY_ONLY.try_with(|()| ()).is_ok() {
            return self.overlay_only(st);
        }
        let approval = APPROVAL.try_with(|p| *p).ok();
        let request = request_connection();
        match kind {
            PromptKind::ApproveSshUse { .. } | PromptKind::ApproveSecretAccess { .. } => {
                self.approver(st)
            }
            // D61: only the daemon's own prompt window takes a credential for an app's request;
            // never a vault window or any other connection. Without it the caller falls back to
            // the unlock nudge.
            PromptKind::UnlockVault { .. } => self.overlay_only(st),
            PromptKind::ConfirmRestore { .. } => self
                .owner()
                .map(|o| Route::to(PromptAudience::Connection(o.conn_id)))
                .ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::Unauthorized,
                        "unlock in this app first: the owner confirms a restore",
                    )
                }),
            _ => match (AUDIENCE.try_with(|a| *a).ok(), approval.is_some(), request) {
                (Some(PromptAudience::All | PromptAudience::Pair(..)), true, _)
                | (None, true, Some(_)) => self.requester_and_approver(st),
                (Some(PromptAudience::All | PromptAudience::Pair(..)), false, _) => {
                    self.requester_and_owner().map(Route::to)
                }
                (Some(PromptAudience::Connection(c)), _, _) => {
                    Ok(Route::to(PromptAudience::Connection(c)))
                }
                (None, false, Some(r)) => Ok(Route::to(PromptAudience::Connection(r))),
                // Raised outside any request (a module approval's PIN), or `Desktop`.
                (Some(PromptAudience::Desktop), _, _) | (None, _, None) => self.approver(st),
            },
        }
    }

    fn open(
        &self,
        kind: PromptKind,
        timeout: Duration,
        shown: Option<tokio::sync::mpsc::UnboundedSender<PromptKind>>,
    ) -> Result<(PromptHandle<'_>, oneshot::Receiver<PromptAnswer>), IpcError> {
        let (tx, rx) = oneshot::channel();
        let id = self.register(kind, timeout, Responder::Once(tx), shown)?;
        Ok((PromptHandle { prompter: self, id }, rx))
    }

    /// Shows `kind` and keeps it open until [`Prompter::close`]: every answer from its audience
    /// arrives on the receiver ([`StreamSignal::Answer`]) instead of closing it, and
    /// [`Prompter::update`] changes it in place. The D61 unlock prompt uses it: a wrong PIN shows
    /// its error in the same prompt. The receiver ends when the prompt is closed (by the asker, a
    /// lock, or the overlay going away, which sends [`StreamSignal::OverlayGone`] first).
    pub fn open_stream(
        &self,
        kind: PromptKind,
        timeout: Duration,
    ) -> Result<(u64, mpsc::UnboundedReceiver<StreamSignal>), IpcError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let id = self.register(kind, timeout, Responder::Stream(tx), None)?;
        Ok((id, rx))
    }

    /// Whether the prompt `prompt_id` is still open.
    pub fn is_open(&self, prompt_id: u64) -> bool {
        lock(&self.pending).contains_key(&prompt_id)
    }

    /// The app behind the oldest open approval (or D61 unlock prompt) that `exclude` doesn't see
    /// itself: what the tray panel's "*app* is waiting for a touch" strip names. A hint only.
    pub fn waiting_app(&self, exclude: u64) -> Option<String> {
        let pending = lock(&self.pending);
        let mut open: Vec<&PendingPrompt> = pending
            .values()
            .filter(|p| !includes(p.prompt.audience, exclude))
            .collect();
        open.sort_by_key(|p| p.prompt.prompt_id);
        open.into_iter()
            .find_map(|p| match &p.prompt.kind {
                PromptKind::ApproveSecretAccess { app, .. } => Some(app.clone()),
                PromptKind::ApproveSshUse { client, .. } => Some(client.clone()),
                PromptKind::UnlockVault { requester, .. } => Some(requester.clone()),
                PromptKind::ApproveRelease { .. } => Some("Another app".to_owned()),
                _ => None,
            })
            .map(|s| pvault_native::ipc::text::clean(&s))
            .filter(|s| !s.is_empty())
    }

    fn register(
        &self,
        kind: PromptKind,
        timeout: Duration,
        tx: Responder,
        shown: Option<tokio::sync::mpsc::UnboundedSender<PromptKind>>,
    ) -> Result<u64, IpcError> {
        let requester_pid = APPROVAL.try_with(|p| *p).ok().flatten();
        let prompt = {
            // Routing, registering and the overlay's bookkeeping happen under one lock, so an
            // overlay that ends meanwhile can't miss a prompt meant for it.
            let mut st = lock(&self.overlay);
            let route = self.route(&mut st, &kind)?;
            let id = self.next.fetch_add(1, Ordering::Relaxed);
            let prompt = Prompt {
                prompt_id: id,
                kind,
                timeout_seconds: u32::try_from(timeout.as_secs()).unwrap_or(u32::MAX),
                audience: route.audience,
                requester_pid,
                fallback_reason: route.fallback_reason,
                key_missing: false,
                fingerprint: None,
            };
            if let Some(c) = st.current.as_ref().map(|c| c.conn_id)
                && includes(route.audience, c)
            {
                st.open.insert(id);
                st.generation += 1;
            }
            lock(&self.pending).insert(
                id,
                PendingPrompt {
                    prompt: prompt.clone(),
                    tx,
                    shown,
                },
            );
            prompt
        };
        let id = prompt.prompt_id;
        let _ = self.events.send(Event::Prompt(prompt));
        Ok(id)
    }

    /// Shows `kind` to its audience and waits up to `timeout` for an answer.
    pub async fn ask(&self, kind: PromptKind, timeout: Duration) -> Result<PromptAnswer, IpcError> {
        let (handle, rx) = self.open(kind, timeout, None)?;
        let r = tokio::time::timeout(timeout, rx).await;
        drop(handle);
        match r {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(_)) => Err(IpcError::new(ErrorCode::Cancelled, "prompt closed")),
            Err(_) => Err(IpcError::new(
                ErrorCode::Timeout,
                "nobody answered the prompt",
            )),
        }
    }

    /// [`ask`](Self::ask) in the daemon's own prompt overlay only (IP-9 review H1/M1: the device's
    /// PIN and what it authorises are never shown to, or answered by, the requesting connection
    /// or any other client). Fails with [`ErrorCode::Unsupported`] without an overlay.
    pub async fn ask_overlay(
        &self,
        kind: PromptKind,
        timeout: Duration,
    ) -> Result<PromptAnswer, IpcError> {
        OVERLAY_ONLY.scope((), self.ask(kind, timeout)).await
    }

    /// Shows `kind` without waiting (a key touch): returns a handle that closes the prompt when
    /// dropped, and a receiver that fires if the audience answers (e.g. [`PromptAnswer::Cancel`]).
    pub fn notice(
        &self,
        kind: PromptKind,
        timeout: Duration,
    ) -> Result<(PromptHandle<'_>, oneshot::Receiver<PromptAnswer>), IpcError> {
        self.open(kind, timeout, None)
    }

    /// [`notice`](Self::notice), plus what the UIs confirm showing ([`Request::PromptShown`],
    /// D62) for a prompt changed in place with [`update`](Self::update).
    #[allow(clippy::type_complexity)]
    pub fn notice_shown(
        &self,
        kind: PromptKind,
        timeout: Duration,
    ) -> Result<
        (
            PromptHandle<'_>,
            oneshot::Receiver<PromptAnswer>,
            tokio::sync::mpsc::UnboundedReceiver<PromptKind>,
        ),
        IpcError,
    > {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (handle, answered) = self.open(kind, timeout, Some(tx))?;
        Ok((handle, answered, rx))
    }

    /// Replaces the kind of the open prompt `prompt_id` and shows it again to the same audience
    /// (same id: a UI updates it in place, D62). Does nothing if it is closed.
    pub fn update(&self, prompt_id: u64, kind: PromptKind) {
        let prompt = {
            let mut pending = lock(&self.pending);
            let Some(p) = pending.get_mut(&prompt_id) else {
                return;
            };
            p.prompt.kind = kind;
            p.prompt.clone()
        };
        let _ = self.events.send(Event::Prompt(prompt));
    }

    /// Marks the open prompt `prompt_id` as waiting for a security key to be plugged in (or no
    /// longer), and shows it again to the same audience if that changed ([`Prompt::key_missing`]).
    /// Does nothing if it is closed.
    pub fn set_key_missing(&self, prompt_id: u64, missing: bool) {
        let prompt = {
            let mut pending = lock(&self.pending);
            let Some(p) = pending.get_mut(&prompt_id) else {
                return;
            };
            if p.prompt.key_missing == missing {
                return;
            }
            p.prompt.key_missing = missing;
            p.prompt.clone()
        };
        let _ = self.events.send(Event::Prompt(prompt));
    }

    /// Changes what the open prompt `prompt_id` says about the fingerprint reader (D114), and
    /// shows it again to the same audience if that changed ([`Prompt::fingerprint`]). Does
    /// nothing if it is closed.
    pub fn set_fingerprint(&self, prompt_id: u64, state: Option<FingerprintState>) {
        let prompt = {
            let mut pending = lock(&self.pending);
            let Some(p) = pending.get_mut(&prompt_id) else {
                return;
            };
            if p.prompt.fingerprint == state {
                return;
            }
            p.prompt.fingerprint = state;
            p.prompt.clone()
        };
        let _ = self.events.send(Event::Prompt(prompt));
    }

    /// A UI on the connection `peer` says it shows `kind` for `prompt_id` (D62). Like an answer,
    /// only the prompt's audience may say so; the rest get "not found". It counts only from the
    /// overlay and the owner connection: a release prompt also goes to the connection that asked
    /// for the secret, which must not say what is on screen (a fingerprint starts on that, D114).
    pub fn shown(&self, peer: &PeerInfo, prompt_id: u64, kind: PromptKind) -> Result<(), IpcError> {
        let trusted = lock(&self.overlay)
            .current
            .as_ref()
            .is_some_and(|c| c.conn_id == peer.conn_id)
            || self.owner().is_some_and(|o| o.conn_id == peer.conn_id);
        let pending = lock(&self.pending);
        let p = pending
            .get(&prompt_id)
            .filter(|p| self.may_answer(p, peer))
            .ok_or_else(|| IpcError::new(ErrorCode::NotFound, "no such prompt"))?;
        if let Some(tx) = p.shown.as_ref().filter(|_| trusted) {
            let _ = tx.send(kind);
        }
        Ok(())
    }

    /// Whether `peer` is in the audience of `p`.
    fn may_answer(&self, p: &PendingPrompt, peer: &PeerInfo) -> bool {
        match p.prompt.audience {
            PromptAudience::Connection(c) => c == peer.conn_id,
            PromptAudience::Pair(a, b) => a == peer.conn_id || b == peer.conn_id,
            // Not raised any more; kept for completeness: the owner only.
            PromptAudience::All | PromptAudience::Desktop => {
                self.owner().is_some_and(|o| o.conn_id == peer.conn_id)
            }
        }
    }

    /// Closes a prompt.
    pub fn close(&self, prompt_id: u64) {
        if lock(&self.pending).remove(&prompt_id).is_some() {
            let _ = self.events.send(Event::PromptClosed { prompt_id });
        }
        self.overlay_done_with(prompt_id);
    }

    /// `prompt_id` left the overlay's queue: once the queue is empty for [`OVERLAY_GRACE`], the
    /// overlay is closed (it exits).
    fn overlay_done_with(&self, prompt_id: u64) {
        let generation = {
            let mut st = lock(&self.overlay);
            if !st.open.remove(&prompt_id) || !st.open.is_empty() || st.current.is_none() {
                return;
            }
            st.generation
        };
        let state = self.overlay.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    tokio::time::sleep(OVERLAY_GRACE).await;
                    let mut st = lock(&state);
                    if st.generation == generation && st.open.is_empty() {
                        st.retire();
                    }
                });
            }
            Err(_) => lock(&state).retire(),
        }
    }

    /// The overlay's connection `conn_id` ended (the launcher calls this). If it still had prompts
    /// (it crashed, or couldn't show itself), they move to the owner's vault window with the
    /// reason, or are cancelled when there is none, and no overlay is started for
    /// [`OVERLAY_BACKOFF`].
    pub fn overlay_ended(&self, conn_id: u64) {
        let mut st = lock(&self.overlay);
        if st.current.as_ref().is_none_or(|c| c.conn_id != conn_id) {
            return;
        }
        st.current = None;
        st.generation += 1;
        let had_open = !std::mem::take(&mut st.open).is_empty();
        if !had_open {
            return;
        }
        let why = "the prompt overlay closed before the prompt was answered".to_owned();
        tracing::warn!(
            conn = conn_id,
            "{why}; approvals go to the vault window for a while"
        );
        st.backoff = Some((std::time::Instant::now() + OVERLAY_BACKOFF, why.clone()));
        let owner = self.owner();
        let desktop = self.owner_desktop();
        let mut moved = Vec::new();
        let mut cancelled = Vec::new();
        {
            let mut pending = lock(&self.pending);
            for (id, p) in pending.iter_mut() {
                // The unlock prompt belongs in the overlay only (D61): its asker falls back to
                // the unlock nudge.
                if let Responder::Stream(tx) = &p.tx
                    && includes(p.prompt.audience, conn_id)
                {
                    let _ = tx.send(StreamSignal::OverlayGone);
                    cancelled.push(*id);
                    continue;
                }
                let audience = match p.prompt.audience {
                    PromptAudience::Connection(c) if c == conn_id => {
                        desktop.map(PromptAudience::Connection)
                    }
                    PromptAudience::Pair(r, c) if c == conn_id => Some(match owner {
                        Some(o) if o.conn_id != r => PromptAudience::Pair(r, o.conn_id),
                        _ => PromptAudience::Connection(r),
                    }),
                    _ => continue,
                };
                match audience {
                    Some(a) => {
                        p.prompt.audience = a;
                        p.prompt.fallback_reason = Some(why.clone());
                        moved.push(p.prompt.clone());
                    }
                    None => cancelled.push(*id),
                }
            }
            // Dropping the sender cancels the waiting approval.
            for id in &cancelled {
                pending.remove(id);
            }
        }
        drop(st);
        for prompt_id in cancelled {
            let _ = self.events.send(Event::PromptClosed { prompt_id });
        }
        for p in moved {
            let _ = self.events.send(Event::Prompt(p));
        }
    }

    /// Closes every open prompt and the overlay (lock: a lock cancels what waits on the user).
    fn close_all(&self) {
        let ids: Vec<u64> = {
            let mut st = lock(&self.overlay);
            st.retire();
            lock(&self.pending).drain().map(|(id, _)| id).collect()
        };
        for prompt_id in ids {
            let _ = self.events.send(Event::PromptClosed { prompt_id });
        }
    }

    /// Sends an event to every connected client.
    pub fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    /// The event sender (for state that outlives one request, like the vault).
    pub fn events(&self) -> broadcast::Sender<Event> {
        self.events.clone()
    }

    /// Delivers an answer from the connection `peer`. A prompt outside the peer's audience is
    /// "not found", the same as an unknown one.
    pub fn answer(
        &self,
        peer: &PeerInfo,
        prompt_id: u64,
        answer: PromptAnswer,
    ) -> Result<(), IpcError> {
        let not_found = || IpcError::new(ErrorCode::NotFound, "no such prompt");
        let mut pending = lock(&self.pending);
        let allowed = self.may_answer(pending.get(&prompt_id).ok_or_else(not_found)?, peer);
        if !allowed {
            return Err(not_found());
        }
        if let Some(PendingPrompt {
            tx: Responder::Stream(tx),
            ..
        }) = pending.get(&prompt_id)
        {
            // Stays open: the asker updates or closes it.
            return tx
                .send(StreamSignal::Answer(answer))
                .map_err(|_| not_found());
        }
        let p = pending.remove(&prompt_id).ok_or_else(not_found)?;
        drop(pending);
        // The first answer wins: close the prompt on every UI. The handle's own `close` finds it
        // gone from `pending` and sends nothing, so without this the answered prompt stayed on
        // screen and hid the next one (a fingerprint confirmation after the PIN) until it timed out.
        let _ = self.events.send(Event::PromptClosed { prompt_id });
        self.overlay_done_with(prompt_id);
        match p.tx {
            Responder::Once(tx) => tx.send(answer).map_err(|_| not_found()),
            Responder::Stream(_) => Err(not_found()),
        }
    }
}

/// An `UpdateItem` request's parts ([`Backend::update_item_untrusted`]).
#[derive(Debug)]
pub struct ItemUpdate {
    /// The item id.
    pub item: String,
    /// The revision the edit started from.
    pub base_revision: u64,
    /// The edit.
    pub draft: ItemDraft,
}

/// What [`Backend::update_item_untrusted`] did.
#[derive(Debug)]
pub enum UntrustedUpdate {
    /// Committed (the reply to send; boxed, it is large).
    Saved(Box<Reply>),
    /// Not committed: it would expose this, which needs the TM-R40 approval first.
    NeedsApproval(crate::backend::Exposure),
}

/// A field-by-field copy of `d` (the retry after an approval needs the draft again; secrets are
/// copied into new wiped-on-drop buffers).
pub(crate) fn copy_draft(d: &ItemDraft) -> ItemDraft {
    ItemDraft {
        kind: d.kind.clone(),
        title: d.title.clone(),
        fields: d
            .fields
            .iter()
            .map(|f| FieldDraft {
                id: f.id.clone(),
                label: f.label.clone(),
                kind: f.kind.clone(),
                value: SecretField::from_slice(f.value.expose()),
                keep: f.keep,
            })
            .collect(),
        urls: d.urls.clone(),
        notes: d
            .notes
            .as_ref()
            .map(|n| SecretField::from_slice(n.expose())),
        favorite: d.favorite,
        keep_notes: d.keep_notes,
        url_entries: d.url_entries.clone(),
        tags: d.tags.clone(),
        sensitive: d.sensitive,
        allowed_frame_origins: d.allowed_frame_origins.clone(),
    }
}

/// A secret release asked by a connection that is not the owner connection (TM-R40): what the
/// approval prompt shows.
#[derive(Debug, Clone)]
pub struct Release {
    /// What is released ("the password", "the TOTP code", …).
    pub what: String,
    /// The item id, if the release is about one item.
    pub item: Option<String>,
    /// Who asks (advisory).
    pub requester: String,
}

/// A connection, for prompts and logs: kind, pid and the program behind the pid (advisory: a
/// same-uid process can exec anything; cleaned of control, bidi and format characters).
pub fn describe_peer(peer: &PeerInfo) -> String {
    let kind = match peer.client {
        ClientKind::Cli => "command line",
        ClientKind::Desktop => "desktop app",
        ClientKind::NativeMessaging => "browser extension host",
        ClientKind::Picker => "fill picker",
        ClientKind::PromptOverlay => "prompt overlay",
        ClientKind::TrayPanel => "tray panel",
        ClientKind::Other => "unknown client",
    };
    let exe = peer
        .pid
        .and_then(|pid| std::fs::read_link(format!("/proc/{pid}/exe")).ok())
        .map(|p| pvault_native::ipc::text::clean(&p.to_string_lossy()));
    match (peer.pid, exe) {
        (Some(pid), Some(exe)) => format!("a {kind} (pid {pid}, {exe})"),
        (Some(pid), None) => format!("a {kind} (pid {pid})"),
        _ => format!("a {kind}"),
    }
}

/// What a request releases, if it is a secret release (the rule table in the module docs).
fn release_of(request: &Request) -> Option<(String, Option<String>)> {
    let field_name = |f: &str| match f {
        "password" => "the password".to_owned(),
        "notes" => "the notes".to_owned(),
        f if f.starts_with("history:") => "an old password".to_owned(),
        f if f.starts_with("attachment:") => "an attachment".to_owned(),
        f => format!("the field {}", pvault_native::ipc::text::clean(f)),
    };
    match request {
        // The built-in `otp` releases nothing: the backend refuses its seed (codes only, D112),
        // so no touch is asked for it.
        Request::RevealField { field, .. } | Request::CopyField { field, .. }
            if field == pvault_native::ipc::kinds::OTP =>
        {
            None
        }
        Request::RevealField { item, field } | Request::CopyField { item, field } => {
            Some((field_name(field), Some(item.clone())))
        }
        Request::Otp { item } => Some(("a TOTP code".into(), Some(item.clone()))),
        Request::CopyToClipboard { item, what } => Some((
            match what {
                CopyWhat::Username => "the username (to the clipboard)",
                CopyWhat::Password => "the password (to the clipboard)",
                CopyWhat::Otp | CopyWhat::Unknown => "a TOTP code (to the clipboard)",
            }
            .into(),
            Some(item.clone()),
        )),
        Request::RevealHistoryPassword { item, .. } => {
            Some(("an old password".into(), Some(item.clone())))
        }
        Request::SaveAttachment { item, .. } => {
            Some(("an attachment (saved to a file)".into(), Some(item.clone())))
        }
        Request::RegenerateRecoveryKit => Some(("a new recovery kit".into(), None)),
        // A non-owner import plan compares a CSV file's passwords with the vault's ("duplicate"
        // vs "conflict"), a password-equality oracle: one touch per plan (orchestrator
        // 2026-11-23, audit run 1). Its Resolve / Apply are bound to the plan below.
        Request::ImportPlan { .. } => Some((
            "to compare a CSV file's passwords with the vault (import)".into(),
            None,
        )),
        // A purge can't be undone (the server drops the item and its attachments): from another
        // connection it needs the touch (audit run 1, major threat 2). Trash stays free.
        Request::DeleteItem { item } => Some((
            "to delete it for good (from the trash)".into(),
            Some(item.clone()),
        )),
        // `KeyringImport` (not a dry run) takes a touch from every connection already (bridge.rs).
        _ => None,
    }
}

fn not_owner() -> IpcError {
    IpcError::new(
        ErrorCode::Unauthorized,
        "only the connection that unlocked the vault may do this",
    )
}

/// What `new` loosens in `old` (D22, TM-R47): those changes need the master password (P3B-2),
/// and the confirmation shows them as rows (design v3 `L-Prompts2` 14): one per lock-policy
/// field `new` loosens, from → to, in Settings' order. Tightened or unchanged fields get no row,
/// and no rows means no loosening.
fn loosened_rows(old: &LockPolicy, new: &LockPolicy) -> Vec<SettingChange> {
    let row = |label: &str, from: String, to: String| SettingChange {
        label: label.to_owned(),
        from,
        to,
    };
    let mut rows = Vec::new();
    if new.idle_minutes > old.idle_minutes {
        rows.push(row(
            "Lock after idle",
            fmt_minutes(old.idle_minutes),
            fmt_minutes(new.idle_minutes),
        ));
    }
    if new.mp_max_age_days > old.mp_max_age_days {
        rows.push(row(
            "Master password again after",
            fmt_days(old.mp_max_age_days),
            fmt_days(new.mp_max_age_days),
        ));
    }
    if old.on_screen_lock && !new.on_screen_lock {
        rows.push(row(
            "Lock when the screen locks",
            on_off(true),
            on_off(false),
        ));
    }
    if old.on_suspend && !new.on_suspend {
        rows.push(row("Lock before suspend", on_off(true), on_off(false)));
    }
    if new.clipboard_clear_seconds > old.clipboard_clear_seconds {
        rows.push(row(
            "Clear the clipboard after",
            fmt_seconds(old.clipboard_clear_seconds),
            fmt_seconds(new.clipboard_clear_seconds),
        ));
    }
    rows
}

/// D63's row: "Keep the keyring open until reboot", off → on.
fn keep_on_row() -> SettingChange {
    SettingChange {
        label: "Keep the keyring open until reboot".into(),
        from: on_off(false),
        to: on_off(true),
    }
}

/// D64's row: "Require the master password after a restart", on → off.
fn persist_on_row() -> SettingChange {
    SettingChange {
        label: "Require the master password after a restart".into(),
        from: on_off(true),
        to: on_off(false),
    }
}

fn on_off(on: bool) -> String {
    if on { "on" } else { "off" }.to_owned()
}

/// "15 min", "1 h", "1 h 30 min".
fn fmt_minutes(m: u32) -> String {
    match (m / 60, m % 60) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// "1 day", "14 days".
fn fmt_days(d: u32) -> String {
    format!("{d} day{}", if d == 1 { "" } else { "s" })
}

/// "30 s", "2 min", "1 min 30 s".
fn fmt_seconds(s: u32) -> String {
    match (s / 60, s % 60) {
        (0, s) => format!("{s} s"),
        (m, 0) => format!("{m} min"),
        (m, s) => format!("{m} min {s} s"),
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// --- the daemon ---------------------------------------------------------------------------------

/// The handler of [`Request::KeyringImport`] (set by `main.rs` once the session bus is up: the
/// import reads gnome-keyring over D-Bus). Gets `dry_run`.
pub type KeyringImportHook = Arc<
    dyn Fn(bool) -> std::pin::Pin<Box<dyn Future<Output = Result<Reply, IpcError>> + Send>>
        + Send
        + Sync,
>;

/// D73: the handler of [`Request::KeyringClaim`] and [`Request::KeyringMove`] (set with the Secret
/// Service; it asks for the touch itself). Gets the request.
pub type KeyringAdminHook = Arc<
    dyn Fn(Request) -> std::pin::Pin<Box<dyn Future<Output = Result<Reply, IpcError>> + Send>>
        + Send
        + Sync,
>;

/// The daemon state: one per process.
pub struct Daemon<B: Backend> {
    backend: B,
    session: Mutex<Session<Arc<B::Vault>>>,
    clock: Arc<dyn Clock>,
    events: broadcast::Sender<Event>,
    prompts: Prompter,
    /// Secret Service and ssh-agent, for [`SessionStatus`].
    modules: Mutex<(ModuleStatus, ModuleStatus)>,
    /// D73: [`SessionStatus::keyring_claim_pending`], as the keyring bridge last saw it.
    keyring_claim_pending: std::sync::atomic::AtomicBool,
    keyring_import: std::sync::OnceLock<KeyringImportHook>,
    /// D73: the handler of [`Request::KeyringClaim`] and [`Request::KeyringMove`].
    keyring_admin: std::sync::OnceLock<KeyringAdminHook>,
    /// logind (TM-R47), for [`SessionStatus::logind`].
    logind: Mutex<ModuleStatus>,
    /// Bumped by every lock: requests and module work started before it are cancelled (P3A-3).
    lock_epoch: watch::Sender<u64>,
    /// D61: the unlock prompt (one at a time, re-pop limit).
    unlock_gate: Mutex<unlock_prompt::Gate>,
    /// The tray panel's connection id while it runs (the socket pair the daemon serves).
    panel_conn: Mutex<Option<u64>>,
    /// D67: the connections of vault windows the daemon started (socket pairs it serves), oldest
    /// first. While the vault is unlocked and no other connection is the owner, the oldest is.
    window_conns: Mutex<Vec<u64>>,
    /// D67: what [`Request::OpenWindow`] does (none: `Unsupported`).
    window_opener: std::sync::OnceLock<Arc<dyn WindowOpener>>,
    /// D67: when the last [`Request::OpenWindow`] was let through (rate limit).
    open_window_at: Mutex<Option<std::time::Instant>>,
    /// The lock epoch in which the PIN or master password was last typed (see
    /// [`Daemon::factor_typed`]).
    typed_epoch: Mutex<Option<u64>>,
    /// What the tray panel's requests do outside the vault.
    panel_hooks: std::sync::OnceLock<Arc<dyn PanelHooks>>,
    /// The server's reachability (the tray's), for [`SessionStatus::server_reachable`].
    reach: std::sync::OnceLock<crate::tray::reach::Reachability>,
    /// The sync problem the connections were last told of ([`Daemon::announce_sync`]).
    sync_said: Mutex<Option<(Option<u64>, SyncProblem)>>,
    /// Start at logon (Windows only).
    autostart: std::sync::OnceLock<Arc<dyn AutostartPort>>,
    /// Why the vault locked last.
    last_lock: Mutex<Option<LockReason>>,
    /// The saved lock policy was read (it is applied once per daemon run, with the first unlock
    /// that could check it; after that the in-memory policy is the truth and `SetSettings` saves
    /// it).
    policy_loaded: std::sync::atomic::AtomicBool,
    /// The connection that last typed the master password, and the lock epoch it did it in
    /// ([`Request::SetQuickUnlockPin`] needs exactly that: a PIN-only owner can't rekey).
    mp_typed_by: Mutex<Option<(u64, u64)>>,
    /// D63: the Keyring kept open until reboot, the switch and the remembered apps.
    keep: Arc<KeyringKeep>,
    /// D63: rebuilds the keep's Keyring snapshot from the unlocked vault (set by the bridge).
    keyring_refresh: std::sync::OnceLock<KeyringRefreshHook>,
    /// D65: the paired browser extension's requests (`crate::nm`, set by `main.rs`).
    nm: std::sync::OnceLock<Arc<dyn crate::nm_hook::NmHook>>,
    /// D72: the paste service (`crate::paste`, set by `main.rs`; none: paste requests are
    /// `Unsupported`).
    paste: std::sync::OnceLock<Arc<dyn crate::paste_hook::PasteHook>>,
    /// The account's UI theme for [`SessionStatus::theme`]: the cache at start, then the vault's
    /// after every unlock, sync and [`Request::SetTheme`].
    theme: Mutex<Theme>,
    /// Where the theme is cached on this device (set once by `main.rs`; none: not cached).
    theme_cache: std::sync::OnceLock<crate::theme_cache::ThemeCache>,
    /// One theme read-and-replace at a time, so an older read never overwrites a newer one.
    theme_refresh: tokio::sync::Mutex<()>,
    /// Bumped by a sign-out: a theme read that started before it is dropped (it would put the
    /// signed-out account's theme back, and its cache file).
    theme_epoch: std::sync::atomic::AtomicU64,
    /// Import plans made by connections that aren't trusted, after their TM-R40 touch: plan id →
    /// (lock epoch, connection). Their `ImportResolve` / `ImportApply` need no second touch, but
    /// only from that connection, in that lock period (orchestrator 2026-11-23, audit run 1).
    untrusted_plans: Mutex<HashMap<u64, (u64, u64)>>,
}

/// D63: rebuilds the Keyring snapshot (spawns its own work; never blocks).
pub type KeyringRefreshHook = Arc<dyn Fn() + Send + Sync>;

/// The lock policy the daemon starts with, from `config.toml`: only tighter than D22's defaults
/// (TM-R47). A looser value is logged and ignored (its default is used); loosening is only
/// possible in Settings, with the master password (P3B-2). Used by both daemons (Linux and
/// Windows).
pub fn startup_lock_policy(config: LockPolicy) -> LockPolicy {
    let (p, ignored) = config.tightened_only();
    for key in ignored {
        tracing::warn!(
            key,
            "config.toml: a lock setting looser than the default is ignored (loosen it in \
             Settings, which asks for the master password)"
        );
    }
    p
}

/// A quick-unlock PIN as sent with the master password: at least `min` characters (D60: 4 on
/// Linux; 6 on a TPM without a lockout password, audit run 1 N3).
fn quick_pin_checked(pin: SecretField, min: usize) -> Result<SecretString, IpcError> {
    let pin = pin
        .into_secret_string()
        .ok_or_else(|| IpcError::new(ErrorCode::BadRequest, "not UTF-8"))?;
    if pin.expose_secret().chars().count() < min {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            format!("the quick-unlock PIN needs at least {min} characters"),
        ));
    }
    Ok(pin)
}

/// D63: the lock reasons that leave the Keyring open when the switch is on (only a reboot, an
/// explicit Lock, a sign-out (also of the desktop, [`LockReason::LoggedOut`]) or a revoked session
/// close it).
fn keeps_keyring(reason: LockReason) -> bool {
    matches!(
        reason,
        LockReason::Idle | LockReason::ScreenLocked | LockReason::Suspend | LockReason::MpExpired
    )
}

/// Waits until the server answers after it couldn't be reached (never, without a reachability).
async fn answers_again(reach: &mut Option<watch::Receiver<crate::tray::reach::Reach>>) {
    use crate::tray::reach::Reach;
    let Some(rx) = reach else {
        return std::future::pending().await;
    };
    loop {
        if rx.changed().await.is_err() {
            return std::future::pending().await;
        }
        if *rx.borrow_and_update() == Reach::Reachable {
            return;
        }
    }
}

impl<B: Backend> Daemon<B> {
    /// A daemon after (re)start: locked, MP required (D22), or PIN allowed when quick unlock was set
    /// up earlier in this boot ([`Backend::quick_unlock_mp_age_ms`]).
    pub fn new(backend: B, policy: LockPolicy, clock: Arc<dyn Clock>) -> Self {
        let (events, _) = broadcast::channel(256);
        let has_account = backend.has_account();
        // First: it deletes a record that isn't valid for this boot.
        let resume = has_account
            .then(|| backend.quick_unlock_mp_age_ms())
            .flatten();
        let mut session = Session::new(policy, has_account, backend.quick_unlock_enrolled());
        if let Some(mp_age_ms) = resume {
            // D64: a record that survives restarts was sealed in an earlier boot, so its MP age may
            // be longer than this boot has lasted (owner bug 2026-11-18).
            let survives_restart = backend.quick_restart_record();
            session.resume_quick_unlock(mp_age_ms, clock.now_ms(), survives_restart);
        }
        session.set_quick_record_outlives_mp(backend.quick_record_outlives_mp_login());
        session.set_username(backend.username());
        session.set_quick_unlock_flag(has_account && backend.quick_unlock_flag());
        session.set_quick_survives_restart(backend.quick_survives_restart() == Some(true));
        session.set_quick_restart_record(
            backend.quick_survives_restart() == Some(true) && backend.quick_restart_record(),
        );
        Self {
            backend,
            session: Mutex::new(session),
            clock,
            prompts: Prompter::new(events.clone()),
            events,
            modules: Mutex::new((ModuleStatus::Off, ModuleStatus::Off)),
            keyring_claim_pending: std::sync::atomic::AtomicBool::new(false),
            keyring_import: std::sync::OnceLock::new(),
            keyring_admin: std::sync::OnceLock::new(),
            logind: Mutex::new(ModuleStatus::Off),
            lock_epoch: watch::channel(0).0,
            unlock_gate: Mutex::new(unlock_prompt::Gate::default()),
            panel_conn: Mutex::new(None),
            window_conns: Mutex::new(Vec::new()),
            window_opener: std::sync::OnceLock::new(),
            open_window_at: Mutex::new(None),
            typed_epoch: Mutex::new(None),
            panel_hooks: std::sync::OnceLock::new(),
            reach: std::sync::OnceLock::new(),
            sync_said: Mutex::new(None),
            autostart: std::sync::OnceLock::new(),
            last_lock: Mutex::new(None),
            policy_loaded: std::sync::atomic::AtomicBool::new(false),
            mp_typed_by: Mutex::new(None),
            keep: Arc::new(KeyringKeep::new()),
            keyring_refresh: std::sync::OnceLock::new(),
            nm: std::sync::OnceLock::new(),
            paste: std::sync::OnceLock::new(),
            theme: Mutex::new(Theme::default()),
            theme_cache: std::sync::OnceLock::new(),
            theme_refresh: tokio::sync::Mutex::new(()),
            theme_epoch: std::sync::atomic::AtomicU64::new(0),
            untrusted_plans: Mutex::new(HashMap::new()),
        }
    }

    /// Installs the theme cache (once, at start) and takes the theme from it: the status shows it
    /// until an unlock reads the vault's. The cache is untrusted (see [`crate::theme_cache`]).
    pub fn set_theme_cache(&self, cache: crate::theme_cache::ThemeCache) {
        let t = cache.read();
        if self.theme_cache.set(cache).is_ok() {
            *lock(&self.theme) = t;
        }
    }

    /// D65: installs the native-messaging service (once).
    pub fn set_nm_hook(&self, hook: Arc<dyn crate::nm_hook::NmHook>) {
        let _ = self.nm.set(hook);
    }

    /// D72: installs the paste service (once, at start).
    pub fn set_paste_hook(&self, hook: Arc<dyn crate::paste_hook::PasteHook>) {
        let _ = self.paste.set(hook);
    }

    /// The paste service, if installed.
    pub fn paste_hook(&self) -> Option<Arc<dyn crate::paste_hook::PasteHook>> {
        self.paste.get().cloned()
    }

    /// D67's window opener, if the tray installed one (the paste notifications' "Open").
    pub fn window_opener(&self) -> Option<Arc<dyn WindowOpener>> {
        self.window_opener.get().cloned()
    }

    /// The lock epoch, watched: it moves at every lock (module work started before it stops).
    pub fn lock_epoch_watch(&self) -> watch::Receiver<u64> {
        self.lock_epoch.subscribe()
    }

    /// D63: the Keyring kept open until reboot (the Secret Service bridge reads it).
    pub fn keyring_keep(&self) -> &Arc<KeyringKeep> {
        &self.keep
    }

    /// D63: installs the snapshot rebuild (once; the bridge does it).
    pub fn set_keyring_refresh(&self, hook: KeyringRefreshHook) {
        let _ = self.keyring_refresh.set(hook);
    }

    /// D63: asks for a snapshot rebuild (after an unlock, a change, turning the switch on).
    pub fn refresh_keyring(&self) {
        if let Some(h) = self.keyring_refresh.get() {
            h();
        }
    }

    /// D63: the vault locked (`vault_was_open`) or a lock was asked while it was locked: keep the
    /// Keyring open or close it. Runs inside the session lock, before any event goes out, so the
    /// bridge sees the Keyring's state with the lock.
    fn keep_on_lock(&self, reason: LockReason, vault_was_open: bool) {
        if vault_was_open {
            let (_, save) = self.keep.vault_locked(reason);
            if let Some(b) = save {
                self.backend.save_keyring_apps(&b);
            }
        } else if !keeps_keyring(reason) {
            self.keep.close();
        }
    }

    /// D63: the vault just unlocked (or an account was created): open the keyring-apps file with
    /// this unlock's key, and rebuild the snapshot.
    async fn keep_unlocked(&self) {
        // The keep's epoch first: a lock from here on makes `unlocked` a no-op, so a late unlock
        // never puts the file key back after the keep closed.
        let epoch = self.keep.open_epoch();
        let Some(vault) = self.vault() else { return };
        let key = self.backend.keyring_keep_key(&vault).await;
        let file = self.backend.load_keyring_apps();
        if let Some(b) = self.keep.unlocked(epoch, key, file.as_deref()) {
            self.backend.save_keyring_apps(&b);
        }
        self.refresh_keyring();
    }

    /// Installs what the tray panel's clipboard, open-app and show-prompt requests do (once).
    pub fn set_panel_hooks(&self, hooks: Arc<dyn PanelHooks>) {
        let _ = self.panel_hooks.set(hooks);
    }

    /// Shares the tray's server reachability (once), shown in the status.
    pub fn set_reachability(&self, reach: crate::tray::reach::Reachability) {
        let _ = self.reach.set(reach);
    }

    /// The tray panel `conn_id` started (the panel launcher; its connection is the socket pair).
    pub fn panel_started(&self, conn_id: u64) {
        *lock(&self.panel_conn) = Some(conn_id);
    }

    /// The tray panel `conn_id` is gone.
    pub fn panel_ended(&self, conn_id: u64) {
        let mut p = lock(&self.panel_conn);
        if *p == Some(conn_id) {
            *p = None;
        }
    }

    /// The running tray panel's connection id.
    pub fn panel_connection(&self) -> Option<u64> {
        *lock(&self.panel_conn)
    }

    /// D67: installs what [`Request::OpenWindow`] does (once).
    pub fn set_window_opener(&self, opener: Arc<dyn WindowOpener>) {
        let _ = self.window_opener.set(opener);
    }

    /// D67: a vault window the daemon started serves on `conn_id` (its socket pair). It becomes the
    /// owner now if the vault is open and no connection is.
    pub fn window_started(&self, conn_id: u64) {
        lock(&self.window_conns).push(conn_id);
        self.adopt_window_owner();
    }

    /// D67: the window on `conn_id` is gone (also when its connection ended before the handshake,
    /// where no disconnect is reported): if it was the owner, it no longer is, and another daemon
    /// window takes over (review: a stale owner nobody holds would block that).
    pub fn window_ended(&self, conn_id: u64) {
        lock(&self.window_conns).retain(|c| *c != conn_id);
        if self.prompts.clear_owner_if(conn_id) {
            tracing::debug!(conn = conn_id, "owner connection (daemon window) ended");
            self.adopt_window_owner();
        }
    }

    /// D67: whether `conn_id` is a vault window the daemon started.
    pub fn is_daemon_window(&self, conn_id: u64) -> bool {
        lock(&self.window_conns).contains(&conn_id)
    }

    /// D67: while the vault is unlocked and no connection is the owner, the oldest daemon-started
    /// window becomes it, with no factor of its own: it exists only in the child the daemon
    /// started (the vault's lock state alone decides what it shows). It doesn't count as a typed
    /// factor ([`Daemon::factor_typed`] is unchanged). A connection that unlocks or confirms with
    /// a factor still becomes the owner over it, as before.
    fn adopt_window_owner(&self) {
        let epoch = self.epoch();
        if self.vault().is_none() || self.owner().is_some() {
            return;
        }
        let Some(conn_id) = lock(&self.window_conns).first().copied() else {
            return;
        };
        let owner = Owner {
            conn_id,
            client: ClientKind::Desktop,
        };
        if !self.prompts.set_owner_if_none(owner) {
            return;
        }
        // A lock in between: withdrawn (only if it is still this one), as in `set_owner`.
        if self.epoch() != epoch || self.vault().is_none() {
            if self.prompts.owner() == Some(owner) {
                self.prompts.set_owner(None);
            }
            return;
        }
        tracing::debug!(
            conn = conn_id,
            "owner connection: the daemon's vault window (D67)"
        );
    }

    fn is_panel(&self, peer: &PeerInfo) -> bool {
        peer.client == ClientKind::TrayPanel && self.panel_connection() == Some(peer.conn_id)
    }

    /// Whether someone typed the PIN or the master password since the vault last locked: an
    /// unlock or "Confirm it's you" by any connection that typed it (the vault window, the CLI, the
    /// tray panel), or an account flow. Not set by the D61 prompt's unlock. The tray panel's copies
    /// and codes need no touch while this holds.
    pub fn factor_typed(&self) -> bool {
        let epoch = *self.lock_epoch.borrow();
        *lock(&self.typed_epoch) == Some(epoch) && self.vault().is_some()
    }

    /// The lock epoch now: capture it **before** checking a factor, and pass it to
    /// [`Daemon::mark_typed`] / `set_owner`.
    fn epoch(&self) -> u64 {
        *self.lock_epoch.borrow()
    }

    #[cfg(test)]
    pub(crate) fn epoch_for_test(&self) -> u64 {
        self.epoch()
    }

    /// Records that the factor was typed in lock period `epoch` (captured before the check). A
    /// lock after the capture leaves an old epoch here, which [`Daemon::factor_typed`] ignores.
    pub(crate) fn mark_typed(&self, epoch: u64) {
        *lock(&self.typed_epoch) = Some(epoch);
    }

    /// Records whether logind is watched (shown in [`SessionStatus::logind`]; P3A-7).
    pub fn set_logind_status(&self, status: ModuleStatus) {
        let changed = {
            let mut l = lock(&self.logind);
            let changed = *l != status;
            *l = status;
            changed
        };
        if changed {
            let _ = self.events.send(Event::StateChanged(self.status()));
        }
    }

    /// The owner connection, if any (see [`Owner`]).
    pub fn owner(&self) -> Option<Owner> {
        self.prompts.owner()
    }

    /// Wipes the vault, drops the owner, cancels in-flight work and prompts. Called with the vault
    /// the session held (taken before the session dropped it).
    fn after_lock(&self, vault: Option<Arc<B::Vault>>) {
        if let Some(v) = vault {
            self.backend.wipe_vault(&v);
        }
        // The epoch moves first: an owner set concurrently for the old epoch either sees the new
        // one and withdraws itself (`set_owner`), or is cleared right here.
        self.lock_epoch.send_modify(|e| *e += 1);
        self.prompts.set_owner(None);
        self.prompts.close_all();
        self.backend.on_lock();
        // A copy made for the tray panel doesn't outlive the lock.
        if let Some(h) = self.panel_hooks.get() {
            h.on_lock();
        }
    }

    /// Runs `f`, cancelled (dropped) if the vault locks meanwhile (P3A-3).
    pub(crate) async fn until_lock<R>(
        &self,
        f: impl Future<Output = Result<R, IpcError>>,
    ) -> Result<R, IpcError> {
        let mut epoch = self.lock_epoch.subscribe();
        epoch.borrow_and_update();
        // The lock first (review): a future polled after the lock must not act on a dead vault.
        tokio::select! {
            biased;
            _ = epoch.changed() => Err(IpcError::new(
                ErrorCode::Locked,
                "the vault locked; the request was cancelled",
            )),
            r = f => r,
        }
    }

    /// Records whether the Secret Service serves (shown in [`SessionStatus::secret_service`]).
    pub fn set_secret_service_status(&self, status: ModuleStatus) {
        lock(&self.modules).0 = status;
        let _ = self.events.send(Event::StateChanged(self.status()));
    }

    /// D73: records whether the old Keyring vault still waits for its claim (shown in
    /// [`SessionStatus::keyring_claim_pending`]); announces a change.
    pub fn set_keyring_claim_pending(&self, pending: bool) {
        let was = self
            .keyring_claim_pending
            .swap(pending, std::sync::atomic::Ordering::Relaxed);
        if was != pending {
            let _ = self.events.send(Event::StateChanged(self.status()));
        }
    }

    /// Records whether the ssh-agent serves (shown in [`SessionStatus::ssh_agent`]).
    pub fn set_ssh_agent_status(&self, status: ModuleStatus) {
        lock(&self.modules).1 = status;
        let _ = self.events.send(Event::StateChanged(self.status()));
    }

    /// Installs the prompt overlay's launcher (once): approvals go to the overlay from then on.
    pub fn set_overlay_launcher(&self, launcher: Arc<dyn OverlayLauncher>) {
        self.prompts.set_overlay_launcher(launcher);
    }

    /// See [`Prompter::set_no_ui_hook`] (Phase 9, Windows: opens the vault window).
    pub fn set_no_ui_hook(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        self.prompts.set_no_ui_hook(hook);
    }

    /// Installs the start-at-logon port (once; Windows).
    pub fn set_autostart(&self, port: Arc<dyn AutostartPort>) {
        let _ = self.autostart.set(port);
    }

    /// [`Request::GetAutostart`] / [`Request::SetAutostart`].
    async fn autostart(&self, owner: bool, set: Option<bool>) -> Result<Reply, IpcError> {
        let Some(port) = self.autostart.get().cloned() else {
            return match set {
                None => Ok(Reply::Autostart {
                    supported: false,
                    on: false,
                }),
                Some(_) => Err(IpcError::new(
                    ErrorCode::Unsupported,
                    "this daemon doesn't manage starting at logon",
                )),
            };
        };
        if set.is_some() && !owner {
            return Err(not_owner());
        }
        let on = tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
            if let Some(on) = set {
                port.set(on)?;
            }
            port.get()
        })
        .await
        .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
        .map_err(|e| IpcError::new(ErrorCode::Internal, format!("start at logon: {e}")))?;
        if let Some(want) = set {
            tracing::info!(on = want, now = on, "start at logon changed by the owner");
        }
        Ok(Reply::Autostart {
            supported: true,
            on,
        })
    }

    /// Installs the [`Request::KeyringImport`] handler (once).
    pub fn set_keyring_import(&self, hook: KeyringImportHook) {
        let _ = self.keyring_import.set(hook);
    }

    /// Installs the D73 [`Request::KeyringClaim`] / [`Request::KeyringMove`] handler (once).
    pub fn set_keyring_admin(&self, hook: KeyringAdminHook) {
        let _ = self.keyring_admin.set(hook);
    }

    /// This device's account is gone (signed out, wiped): `NoAccount`, vault dropped.
    fn account_removed(&self) {
        let vault = self.vault();
        self.keep.reset();
        let was_open = self.with_session(|s, _| s.account_removed());
        self.after_lock(vault);
        // The account's theme goes with it: the next account starts with the default.
        self.theme_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(c) = self.theme_cache.get() {
            c.remove();
        }
        *lock(&self.theme) = Theme::default();
        tracing::info!("this device signed out");
        if was_open {
            let _ = self.events.send(Event::Locked {
                reason: LockReason::SessionEnded,
            });
        }
        let _ = self.events.send(Event::StateChanged(self.status()));
    }

    /// A new subscription to the events.
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// The event sender (the listener subscribes each connection).
    pub fn events_sender(&self) -> broadcast::Sender<Event> {
        self.events.clone()
    }

    fn now(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Runs `f` on the session and announces a state change. Never held across an `await`.
    fn with_session<R>(&self, f: impl FnOnce(&mut Session<Arc<B::Vault>>, u64) -> R) -> R {
        let now = self.now();
        let (r, before, after) = {
            let mut s = lock(&self.session);
            let before = s.status(now);
            let r = f(&mut s, now);
            let mut after = s.status(now);
            after.keyring_open = self.keep.is_held() && after.state != SessionState::Unlocked;
            (r, before, after)
        };
        let opened =
            before.state != SessionState::Unlocked && after.state == SessionState::Unlocked;
        if (before.state, before.quick_unlock_available)
            != (after.state, after.quick_unlock_available)
        {
            // The theme the windows draw with (the cache until the unlocked vault's is read): a
            // `StateChanged` without one would make them fall back to graphite for a moment
            // (owner report 2026-11-19, Signal flashed graphite while unlocking).
            let mut after = after;
            after.theme = Some(self.theme().as_str().to_owned());
            let _ = self.events.send(Event::StateChanged(after));
        }
        // D67: an unlock by any path (the window, the tray panel, the D61 prompt, the CLI) makes
        // the daemon's window the owner unless the unlocking connection becomes it right after.
        if opened {
            self.adopt_window_owner();
        }
        r
    }

    /// Locks now (wipes the vault) and tells every client. D63: an idle, screen-lock, suspend or
    /// MP-age lock leaves the Keyring open when the switch is on; any other lock closes it, also
    /// while the vault is already locked.
    pub fn lock(&self, reason: LockReason) {
        let vault = self.vault();
        let was_held = self.keep.is_held();
        let was_open = self.with_session(|s, now| {
            self.keep_on_lock(reason, s.is_unlocked());
            s.lock(now)
        });
        self.after_lock(vault);
        if was_open {
            *lock(&self.last_lock) = Some(reason);
            tracing::info!(?reason, "locked");
            let _ = self.events.send(Event::Locked { reason });
        } else if was_held && !self.keep.is_held() {
            tracing::info!(?reason, "keyring closed");
            let _ = self.events.send(Event::StateChanged(self.status()));
        }
        if self.keep.is_held() && (was_open || !was_held) {
            tracing::info!(?reason, "the keyring stays open until reboot (D63)");
        }
    }

    /// Applies the timers (idle, MP age).
    pub fn tick(&self) {
        // Subscribed before the vault is read (review 2, L-3): a lock between here and the spawn
        // below changes the epoch, so the HIBP step is cancelled at once.
        let mut epoch = self.lock_epoch.subscribe();
        let vault = self.vault();
        let live = self.backend.live_policy(vault.as_deref());
        if let Some(reason) = self.with_session(|s, now| {
            s.set_live(live);
            let r = s.tick(now);
            if let Some(reason) = r {
                self.keep_on_lock(reason, true);
            }
            r
        }) {
            *lock(&self.last_lock) = Some(reason);
            self.after_lock(vault);
            tracing::info!(?reason, "locked");
            let _ = self.events.send(Event::Locked { reason });
            return;
        }
        // Phase 6: the HIBP driver (PHASE6-IPC §2), on the same tick on every platform. One step
        // at a time; the step is dropped if the vault locks.
        if let Some(v) = &vault {
            self.spawn_deferred(v);
        }
        if let Some(v) = vault
            && let Some(step) = self.backend.hibp_tick(&v)
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                tokio::select! {
                    () = step => {}
                    _ = epoch.changed() => {}
                }
            });
        }
    }

    /// The current lock policy.
    pub fn policy(&self) -> LockPolicy {
        lock(&self.session).policy()
    }

    /// The settings as `GetSettings` answers them.
    fn settings(&self) -> Settings {
        Settings {
            lock: Some(self.policy()),
            keyring_until_reboot: self.keep.enabled(),
            quick_unlock_survives_restart: self.backend.quick_survives_restart(),
            quick_unlock_restart_record: self
                .backend
                .quick_survives_restart()
                .map(|on| on && self.backend.quick_restart_record()),
        }
    }

    /// The backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The prompter (approvals, PIN, touch).
    pub fn prompter(&self) -> &Prompter {
        &self.prompts
    }

    /// The vault if unlocked now. See the [module docs](self).
    pub fn vault(&self) -> Option<Arc<B::Vault>> {
        lock(&self.session).vault().cloned()
    }

    /// The vault, waiting (up to `timeout`) for a UI to unlock it. `reason` is shown to the user
    /// ("Secret Service: Firefox", "ssh: git"). See the [module docs](self).
    pub async fn wait_unlocked(
        &self,
        reason: &str,
        timeout: Duration,
    ) -> Result<Arc<B::Vault>, IpcError> {
        // Subscribe before checking, so an unlock in between isn't missed.
        let mut events = self.events.subscribe();
        if let Some(v) = self.vault() {
            return Ok(v);
        }
        if self.status().state == pvault_native::ipc::SessionState::NoAccount {
            return Err(IpcError::new(
                ErrorCode::Locked,
                "no account on this device",
            ));
        }
        let _ = self.events.send(Event::UnlockRequested {
            reason: reason.to_owned(),
        });
        let wait = async {
            loop {
                match events.recv().await {
                    Ok(Event::Unlocked) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        if let Some(v) = self.vault() {
                            return Ok(v);
                        }
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Closed) => {
                        return Err(IpcError::new(ErrorCode::Cancelled, "daemon stopping"));
                    }
                }
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .unwrap_or_else(|_| Err(IpcError::new(ErrorCode::Timeout, "the vault stayed locked")))
    }

    /// [`Daemon::wait_unlocked`], then `f` on the vault.
    pub async fn with_vault<R, F, Fut>(
        &self,
        reason: &str,
        timeout: Duration,
        f: F,
    ) -> Result<R, IpcError>
    where
        F: FnOnce(Arc<B::Vault>) -> Fut,
        Fut: Future<Output = Result<R, IpcError>>,
    {
        let vault = self.wait_unlocked(reason, timeout).await?;
        let r = self.until_lock(f(vault.clone())).await;
        self.check_alive(&vault);
        self.spawn_deferred(&vault);
        r
    }

    /// Runs the backend's deferred work ([`Backend::deferred_step`]) in the background, dropped if
    /// the vault locks first.
    pub(crate) fn spawn_deferred(&self, vault: &Arc<B::Vault>) {
        // Subscribed before the step is taken: a lock in between cancels it at once.
        let mut epoch = self.lock_epoch.subscribe();
        epoch.borrow_and_update();
        if let Some(step) = self.backend.deferred_step(vault)
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                tokio::select! {
                    biased;
                    _ = epoch.changed() => {}
                    () = step => {}
                }
            });
        }
    }

    /// One background sync of the unlocked vault (the timer in `main.rs` calls this).
    pub async fn sync_now(&self) {
        if let Some(v) = self.vault() {
            let _ = self
                .until_lock(async {
                    self.backend.background_sync(&v, &self.prompts).await;
                    Ok(())
                })
                .await;
            // A theme changed on another device shows after the sync.
            self.refresh_theme(&v).await;
            self.check_alive(&v);
        }
    }

    /// The background syncs, until the daemon ends: every `every`, and as soon as the server answers
    /// again after it couldn't be reached.
    pub async fn sync_loop(&self, every: Duration) {
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut reach = self.reach.get().map(|r| r.subscribe());
        loop {
            tokio::select! {
                _ = t.tick() => {}
                () = answers_again(&mut reach) => {
                    let Some(v) = self.vault() else { continue };
                    let away = self.backend.sync_status(&v).and_then(|s| s.reason);
                    if away != Some(SyncProblem::Unreachable) {
                        continue;
                    }
                    self.backend.sync_soon(&v);
                }
            }
            self.sync_now().await;
        }
    }

    /// Tells every connection (and the tray) when the sync starts or stops failing, or fails for
    /// another reason.
    fn announce_sync(&self, vault: &B::Vault) {
        let problem = (self.backend.sync_status(vault))
            .and_then(|s| s.reason.map(|why| (s.failing_since_ms, why)));
        if let Some((_, SyncProblem::Unreachable)) = problem
            && let Some(r) = self.reach.get()
        {
            // A request that was dropped because no answer came recorded nothing itself.
            r.record(crate::tray::reach::Reach::Unreachable);
        }
        if std::mem::replace(&mut *lock(&self.sync_said), problem) != problem {
            let _ = self.events.send(Event::StateChanged(self.status()));
        }
    }

    /// The theme every window draws with now ([`SessionStatus::theme`]).
    pub fn theme(&self) -> Theme {
        *lock(&self.theme)
    }

    /// Reads the theme from the unlocked `vault`; if it changed, caches it on this device and
    /// tells every connection ([`Event::StateChanged`]). Not cancelled by a lock: it only reads.
    pub async fn refresh_theme(&self, vault: &B::Vault) {
        // The read and the replace together: a read that started before a commit can't land
        // after the read that followed it.
        let _one = self.theme_refresh.lock().await;
        let epoch = self.theme_epoch.load(std::sync::atomic::Ordering::SeqCst);
        let Some(t) = self.backend.vault_theme(vault).await else {
            return;
        };
        let changed = {
            let mut cur = lock(&self.theme);
            // Signed out meanwhile: this read belongs to the account that's gone.
            if self.theme_epoch.load(std::sync::atomic::Ordering::SeqCst) != epoch {
                return;
            }
            std::mem::replace(&mut *cur, t) != t
        };
        if changed {
            tracing::info!(theme = t.as_str(), "theme");
            if let Some(c) = self.theme_cache.get() {
                c.write(t);
            }
            let _ = self.events.send(Event::StateChanged(self.status()));
        }
    }

    /// [`Request::SetTheme`] (the window's owner connection and the paired extension): commits
    /// `theme` to the vault (online, D3), then refreshes, caches and announces it.
    pub async fn set_theme(&self, vault: &B::Vault, theme: Theme) -> Result<(), IpcError> {
        let r = self
            .until_lock(self.backend.handle_unlocked(
                vault,
                Request::SetTheme {
                    theme: theme.as_str().to_owned(),
                },
                &self.prompts,
            ))
            .await;
        self.check_alive(vault);
        if let Err(e) = &r {
            // The backend logs the core's code; this also covers a lock mid-request.
            tracing::info!(code = ?e.code, "set theme: request failed");
        }
        r?;
        self.refresh_theme(vault).await;
        Ok(())
    }

    pub(crate) fn check_alive(&self, vault: &B::Vault) {
        if self.backend.vault_alive(vault) {
            self.announce_sync(vault);
        } else {
            self.lock(LockReason::SessionEnded);
        }
    }

    /// A master password typed in a PIN-unlocked session to seal (D64 with the PIN, "Confirm it's
    /// you", which "Set PIN for this boot" builds on): a real server login makes it a genuine MP
    /// entry (crypto §8.3; orchestrator 2026-11-18), so the seal's `not_after` matches the server's
    /// MP clock and boot marker. Nothing to do when this unlock was one already. `false`: the login
    /// failed (server unreachable, ...): no seal now, the record follows at the next MP unlock.
    async fn mp_entry_for_seal(&self, vault: &B::Vault, mp: SecretString) -> bool {
        if self.backend.unlock_was_mp(vault) {
            return true;
        }
        // Bounded: an unreachable server must not hold the request (review of 8a3d7cc).
        let login = self.until_lock(self.backend.mp_login_while_unlocked(vault, mp));
        let r = match tokio::time::timeout(MP_LOGIN_TIMEOUT, login).await {
            Ok(r) => r,
            Err(_) => Err(IpcError::new(
                ErrorCode::Timeout,
                "the server didn't answer",
            )),
        };
        // The daemon's MP-due clock stays the unlock's: the vault keeps that unlock's server
        // session (review of 8a3d7cc); only a seal counts from the login.
        match r {
            Ok(()) => {
                tracing::info!(
                    "master-password login while unlocked: this unlock now counts as a \
                     master-password entry"
                );
                let _ = self.events.send(Event::StateChanged(self.status()));
                true
            }
            Err(e) => {
                tracing::warn!(
                    code = ?e.code,
                    server = ?e.server_code,
                    "master-password login while unlocked failed: no seal now (at the next \
                     master-password unlock instead)"
                );
                false
            }
        }
    }

    /// What a fresh seal made, for the log: D64's record or this boot's.
    fn sealed_text(&self) -> &'static str {
        if self.backend.quick_restart_record() {
            "quick unlock sealed (survives restarts)"
        } else {
            "quick unlock sealed for this boot"
        }
    }

    fn refresh_flags(&self) {
        let enrolled = self.backend.quick_unlock_enrolled();
        let flag = self.backend.quick_unlock_flag();
        let persist = self.backend.quick_survives_restart() == Some(true);
        let record = persist && self.backend.quick_restart_record();
        let outlives = self.backend.quick_record_outlives_mp_login();
        self.with_session(|s, _| {
            s.set_quick_unlock_enrolled(enrolled);
            s.set_quick_record_outlives_mp(outlives);
            s.set_quick_unlock_flag(flag);
            s.set_quick_survives_restart(persist);
            s.set_quick_restart_record(record);
        });
    }

    /// Whether `peer` typed the master password in this lock period (and the vault is open).
    fn mp_typed_by(&self, peer: &PeerInfo) -> bool {
        *lock(&self.mp_typed_by) == Some((peer.conn_id, self.epoch())) && self.vault().is_some()
    }

    /// Seals a quick-unlock record for this boot under `pin` after a master-password entry, if
    /// quick unlock is on and has none (crypto §8.3). A failure is logged: the unlock stands and
    /// the status keeps asking for the PIN.
    async fn seal_after_mp(&self, pin: Option<SecretString>) {
        let Some(pin) = pin else { return };
        if !self.backend.quick_unlock_flag() || self.backend.quick_unlock_enrolled() {
            return;
        }
        let Some(vault) = self.vault() else { return };
        match self
            .until_lock(self.backend.seal_quick_unlock(&vault, pin))
            .await
        {
            Ok(()) => tracing::info!("{}", self.sealed_text()),
            Err(e) => tracing::warn!(error = %e.message, "quick unlock: no record for this boot"),
        }
        self.refresh_flags();
        let _ = self.events.send(Event::StateChanged(self.status()));
    }

    async fn unlock(
        &self,
        peer: &PeerInfo,
        method: UnlockMethod,
        secret: SecretField,
        quick_pin: Option<SecretField>,
    ) -> Result<Reply, IpcError> {
        let quick_pin = match quick_pin {
            Some(p) => Some(quick_pin_checked(
                p,
                self.backend.min_quick_pin_chars().await,
            )?),
            None => None,
        };
        let secret = secret
            .into_secret_string()
            .ok_or_else(|| IpcError::new(ErrorCode::BadRequest, "not UTF-8"))?;
        // Unlocked already: typing the master password makes this connection the owner (it proved
        // the factor). So does the PIN when it is accepted now (D61: the vault window confirms
        // "it's you" after an unlock from the prompt): it is checked against the TPM record, with
        // the same wrong-PIN count as an unlock.
        // The tray panel never becomes the owner: its PIN or MP only marks the factor as typed
        // this lock period (its own copies then need no touch), and an unlock from it leaves the
        // session with no owner, like the D61 prompt's.
        let panel = self.is_panel(peer);
        if let Some(vault) = self.vault() {
            // The owner is set only if no lock came in between (a stale owner would outlive it).
            let epoch = self.epoch();
            self.check_factor(&vault, method, secret).await?;
            drop(vault);
            if *self.lock_epoch.borrow() != epoch || self.vault().is_none() {
                return Err(IpcError::new(
                    ErrorCode::Locked,
                    "the vault locked while checking",
                ));
            }
            if panel {
                self.mark_typed(epoch);
            } else {
                self.set_owner(peer, epoch);
            }
            if method == UnlockMethod::MasterPassword {
                *lock(&self.mp_typed_by) = Some((peer.conn_id, epoch));
                self.seal_after_mp(quick_pin).await;
            }
            return Ok(Reply::Status(self.status_for(peer)));
        }
        let epoch = self.epoch();
        if panel {
            self.unlock_session(method, secret, None, quick_pin).await?;
            self.mark_typed(epoch);
        } else {
            self.unlock_session(method, secret, Some(peer), quick_pin)
                .await?;
        }
        if method == UnlockMethod::MasterPassword {
            *lock(&self.mp_typed_by) = Some((peer.conn_id, epoch));
        }
        Ok(Reply::Status(self.status_for(peer)))
    }

    /// The PIN or master password typed again while unlocked ("Confirm it's you"): the MP against
    /// the vault, the PIN against the TPM record with the same wrong-PIN count as an unlock.
    async fn check_factor(
        &self,
        vault: &Arc<B::Vault>,
        method: UnlockMethod,
        secret: SecretString,
    ) -> Result<(), IpcError> {
        match method {
            UnlockMethod::MasterPassword => {
                let typed = secret.clone_secret();
                self.until_lock(self.backend.verify_master_password(vault, secret))
                    .await?;
                // "Confirm it's you" in a PIN-unlocked session with no record for this boot: a
                // real MP login, so a seal from it ("Set PIN for this boot", the PIN sent with it)
                // is a genuine MP entry. Only then: with a record (a D64 persistent one carries an
                // older boot's marker) a login would move the server's marker and break it, and
                // no seal could follow anyway (review of 8a3d7cc, M1). A failed login leaves the
                // confirmation as it was (local) and nothing to seal from.
                if self.backend.quick_unlock_flag() && !self.backend.quick_unlock_enrolled() {
                    self.mp_entry_for_seal(vault, typed).await;
                }
                Ok(())
            }
            UnlockMethod::QuickUnlock => {
                if !self.pin_confirms_owner() {
                    return Err(IpcError::new(
                        ErrorCode::MasterPasswordRequired,
                        "the master password is required",
                    ));
                }
                // Not cancelled by a lock: the backend charges the attempt before the TPM call
                // and serializes PIN checks, and the attempt must finish counting.
                let r = self.backend.verify_quick_unlock(vault, secret).await;
                self.refresh_flags();
                r
            }
        }
    }

    /// Unlocks the session: the one path for the vault window's unlock requests and the D61
    /// unlock prompt (same session checks, rate limits, TPM and MP handling). `owner`: the
    /// connection that becomes the owner; `None` (the prompt) leaves the session without one.
    pub(crate) async fn unlock_session(
        &self,
        method: UnlockMethod,
        secret: SecretString,
        owner: Option<&PeerInfo>,
        quick_pin: Option<SecretString>,
    ) -> Result<(), IpcError> {
        let epoch = self.epoch();
        let ticket = self.with_session(|s, now| s.begin_unlock(method, now))?;
        let mut guard = UnlockGuard {
            daemon: self,
            ticket: Some(ticket),
        };
        let result = match method {
            UnlockMethod::MasterPassword => {
                self.backend
                    .unlock_with_password(secret, &self.prompts)
                    .await
            }
            UnlockMethod::QuickUnlock => self.backend.quick_unlock(secret, &self.prompts).await,
        };
        // The first unlock since the start: the lock policy saved in Settings is read with the new
        // vault **before** it becomes visible, and applied in the same step as the unlock, so no
        // request (a SetSettings, an MP change) sees the session with the start-up policy, and a
        // cancelled unlock leaves it to the next one.
        let saved = match &result {
            Ok(v) if !self.policy_loaded.load(std::sync::atomic::Ordering::SeqCst) => {
                Some(self.backend.saved_lock_policy(v).await)
            }
            _ => None,
        };
        let ticket = guard
            .ticket
            .take()
            .ok_or_else(|| IpcError::new(ErrorCode::Internal, "unlock ticket lost"))?;
        let r = self.with_session(|s, now| {
            let r = s.finish_unlock(ticket, result.map(Arc::new), now);
            if r.is_ok()
                && let Some(Ok(Some(p))) = saved
            {
                s.set_policy(p);
            }
            r
        });
        self.refresh_flags();
        r?;
        if let Some(Ok(p)) = saved {
            self.policy_loaded
                .store(true, std::sync::atomic::Ordering::SeqCst);
            if p.is_some() {
                tracing::info!("lock settings restored");
            }
        }
        match owner {
            Some(peer) => self.set_owner(peer, epoch),
            // The prompt's (or the panel's) unlock: no connection that was the owner before stays
            // it (D61); the daemon's own vault window becomes it (D67).
            None => {
                self.prompts.set_owner(None);
                self.adopt_window_owner();
            }
        }
        self.keep_unlocked().await;
        if let Some(v) = self.vault() {
            self.refresh_theme(&v).await;
        }
        tracing::info!(?method, owner = owner.is_some(), "unlocked");
        let _ = self.events.send(Event::Unlocked);
        if method == UnlockMethod::MasterPassword {
            self.seal_after_mp(quick_pin).await;
        }
        Ok(())
    }

    /// Whether the PIN confirms the owner now (unlocked, quick unlock set up, MP not due).
    fn pin_confirms_owner(&self) -> bool {
        let now = self.now();
        let s = lock(&self.session);
        s.is_unlocked() && s.pin_allowed(now)
    }

    /// The status as `peer` sees it: whether it is the owner connection (and, for the tray panel,
    /// what only it is told).
    pub(crate) fn status_for(&self, peer: &PeerInfo) -> SessionStatus {
        let mut s = self.status();
        s.connection_is_owner = Some(self.is_owner(peer));
        s.master_password_typed = Some(self.mp_typed_by(peer));
        if self.is_panel(peer) {
            s.panel = Some(PanelStatus {
                factor_typed: self.factor_typed(),
                waiting_app: self.prompts.waiting_app(peer.conn_id),
            });
        }
        s
    }

    /// The way the unlock prompt offers now: the PIN when the session takes it, else the MP.
    fn prompt_method(&self) -> PromptUnlockMethod {
        let s = self.status();
        if s.state == SessionState::Locked && s.quick_unlock_available {
            PromptUnlockMethod::QuickUnlockPin
        } else {
            PromptUnlockMethod::MasterPassword
        }
    }
}

// --- D61: unlock from the approval prompt -------------------------------------------------------

impl<B: Backend> Daemon<B> {
    /// An app's request waits because the vault is locked (a Secret Service `Prompt()`, an
    /// ssh-agent request): the daemon's prompt window asks for the PIN or the master password
    /// ([`crate::unlock_prompt`], D61). One unlock prompt at a time: a request that arrives while
    /// it is up only adds to its "N apps waiting"; an app whose prompt was cancelled moments ago
    /// doesn't raise it again ([`unlock_prompt::REPOP_AFTER`]). When the prompt window can't
    /// open (no Wayland session, no launcher, it failed to start), or it goes away before an
    /// answer, `fallback` runs instead (the unlock nudge). Never waits; needs a tokio runtime.
    pub fn unlock_needed(self: &Arc<Self>, ask: UnlockAsk, fallback: unlock_prompt::Fallback) {
        // Unlocking: the vault window (or the prompt) is mid-unlock; the request waits for it.
        if self.vault().is_some()
            || matches!(
                self.status().state,
                SessionState::NoAccount | SessionState::Unlocked | SessionState::Unlocking
            )
        {
            return;
        }
        let epoch = *self.lock_epoch.borrow();
        let now = tokio::time::Instant::now();
        let mut gate = lock(&self.unlock_gate);
        match gate.arrive(epoch, &ask.requester, now, |id| self.prompts.is_open(id)) {
            Arrival::Joined(Some((id, kind))) => self.prompts.update(id, kind),
            Arrival::Joined(None) => {}
            Arrival::Suppressed => {
                tracing::debug!("unlock prompt: cancelled moments ago; not shown again yet");
            }
            Arrival::Capped => {
                drop(gate);
                tracing::info!("unlock prompt: shown too often this lock period; nudging instead");
                fallback();
            }
            Arrival::Open => {
                let st = self.status();
                let kind = unlock_prompt::kind(
                    &ask,
                    self.prompt_method(),
                    st.quick_unlock_pin_wanted,
                    st.quick_unlock_survives_restart,
                );
                match self
                    .prompts
                    .open_stream(kind.clone(), unlock_prompt::PROMPT_TIMEOUT)
                {
                    Ok((id, rx)) => {
                        gate.opened(id, &ask.requester, kind, fallback);
                        drop(gate);
                        tracing::info!("unlock prompt: an app waits for the locked vault");
                        tokio::spawn(self.clone().run_unlock_prompt(id, rx));
                    }
                    Err(e) => {
                        drop(gate);
                        tracing::info!(error = %e.message, "unlock prompt not shown; nudging instead");
                        fallback();
                    }
                }
            }
        }
    }

    async fn run_unlock_prompt(
        self: Arc<Self>,
        id: u64,
        mut rx: mpsc::UnboundedReceiver<StreamSignal>,
    ) {
        let mut events = self.events.subscribe();
        let deadline = tokio::time::sleep(unlock_prompt::PROMPT_TIMEOUT);
        tokio::pin!(deadline);
        let end = loop {
            if self.vault().is_some() {
                break End::Unlocked;
            }
            tokio::select! {
                () = &mut deadline => break End::TimedOut,
                sig = rx.recv() => match sig {
                    None => break End::Closed,
                    Some(StreamSignal::OverlayGone) => break End::OverlayGone,
                    Some(StreamSignal::Answer(PromptAnswer::Unlock {
                        method,
                        secret,
                        quick_unlock_pin,
                    })) => {
                        match self.unlock_from_prompt(method, secret, quick_unlock_pin).await {
                            Ok(()) => break End::Unlocked,
                            Err(e) => {
                                if !self.unlock_prompt_failed(id, method, &e) {
                                    break End::Closed;
                                }
                            }
                        }
                    }
                    Some(StreamSignal::Answer(PromptAnswer::Cancel | PromptAnswer::Deny)) => {
                        break End::Cancelled;
                    }
                    // A click approves nothing; only a typed credential unlocks.
                    Some(StreamSignal::Answer(_)) => {}
                },
                ev = events.recv() => {
                    if matches!(ev, Err(broadcast::error::RecvError::Closed)) {
                        break End::Closed;
                    }
                }
            }
        };
        self.prompts.close(id);
        let fallback = lock(&self.unlock_gate).finish(id, end, tokio::time::Instant::now());
        tracing::debug!(?end, "unlock prompt ended");
        if let Some(f) = fallback {
            f();
        }
    }

    /// The prompt's credential into the window's unlock path, with no owner.
    async fn unlock_from_prompt(
        &self,
        method: PromptUnlockMethod,
        secret: SecretField,
        quick_pin: Option<SecretField>,
    ) -> Result<(), IpcError> {
        let quick_pin = match quick_pin {
            Some(p) => Some(quick_pin_checked(
                p,
                self.backend.min_quick_pin_chars().await,
            )?),
            None => None,
        };
        let secret = secret
            .into_secret_string()
            .ok_or_else(|| IpcError::new(ErrorCode::BadRequest, "not UTF-8"))?;
        let method = match method {
            PromptUnlockMethod::QuickUnlockPin => UnlockMethod::QuickUnlock,
            PromptUnlockMethod::MasterPassword => UnlockMethod::MasterPassword,
        };
        match self.unlock_session(method, secret, None, quick_pin).await {
            // Unlocked meanwhile (the vault window): done.
            Err(e) if e.code == ErrorCode::BadRequest && self.vault().is_some() => Ok(()),
            r => r,
        }
    }

    /// Shows a failed attempt in the prompt (the vault window's wording). `false`: the prompt is
    /// over (locked or cancelled meanwhile).
    fn unlock_prompt_failed(&self, id: u64, tried: PromptUnlockMethod, e: &IpcError) -> bool {
        let (is_wrong, text) = match e.code {
            ErrorCode::Locked | ErrorCode::Cancelled => return false,
            ErrorCode::WrongCredentials => (
                true,
                match tried {
                    PromptUnlockMethod::QuickUnlockPin => "Wrong PIN.".to_owned(),
                    PromptUnlockMethod::MasterPassword => "Wrong master password.".to_owned(),
                },
            ),
            ErrorCode::MasterPasswordRequired => (false, unlock_prompt::MP_NEEDED.to_owned()),
            ErrorCode::Network | ErrorCode::Timeout => (
                false,
                format!(
                    "Can't reach the server: {}",
                    pvault_native::ipc::text::clean(&e.message)
                ),
            ),
            _ => (false, pvault_native::ipc::text::clean(&e.message)),
        };
        tracing::info!(code = ?e.code, "unlock prompt: the unlock failed");
        let now_method = self.prompt_method();
        // The PIN field follows the status too: a PIN refused because the record went (owner bug
        // 2026-11-18) leaves an MP unlock that should seal a new one.
        let st = self.status();
        let kind = lock(&self.unlock_gate).change(id, |k| {
            if let PromptKind::UnlockVault {
                method,
                wrong,
                error,
                failed,
                offer_quick_pin,
                quick_pin_survives_restart,
                ..
            } = k
            {
                *method = now_method;
                *offer_quick_pin = st.quick_unlock_pin_wanted;
                *quick_pin_survives_restart = st.quick_unlock_survives_restart;
                *wrong = is_wrong;
                *error = Some(text);
                *failed = failed.saturating_add(1);
            }
        });
        match kind {
            Some(kind) => {
                self.prompts.update(id, kind);
                true
            }
            None => false,
        }
    }
}

impl<B: Backend> Daemon<B> {
    /// Makes `peer` the owner for lock period `epoch` (captured before its factor was checked):
    /// nothing if a lock came since, and withdrawn again if one comes while it is being set.
    pub(crate) fn set_owner(&self, peer: &PeerInfo, epoch: u64) {
        if self.epoch() != epoch {
            return;
        }
        let owner = Owner {
            conn_id: peer.conn_id,
            client: peer.client,
        };
        self.prompts.set_owner(Some(owner));
        if self.epoch() != epoch {
            // `after_lock` bumped the epoch before clearing the owner: if its clear ran before
            // ours, withdraw it here (only if it is still ours).
            if self.prompts.owner() == Some(owner) {
                self.prompts.set_owner(None);
            }
            return;
        }
        // The owner typed the factor (or created the account) this lock period.
        self.mark_typed(epoch);
        tracing::debug!(conn = peer.conn_id, client = ?peer.client, "owner connection");
    }

    fn is_owner(&self, peer: &PeerInfo) -> bool {
        self.owner().is_some_and(|o| o.conn_id == peer.conn_id)
    }
}

/// Ends a running unlock as cancelled if its future is dropped or panics, so the session never
/// stays in `Unlocking`.
struct UnlockGuard<'a, B: Backend> {
    daemon: &'a Daemon<B>,
    ticket: Option<UnlockTicket>,
}

impl<B: Backend> Drop for UnlockGuard<'_, B> {
    fn drop(&mut self) {
        if let Some(t) = self.ticket.take() {
            let _ = self.daemon.with_session(|s, now| {
                s.finish_unlock(
                    t,
                    Err(IpcError::new(ErrorCode::Cancelled, "cancelled")),
                    now,
                )
            });
        }
    }
}

impl<B: Backend> Handler for Daemon<B> {
    fn status(&self) -> SessionStatus {
        let now = self.now();
        let mut s = {
            let session = lock(&self.session);
            let mut s = session.status(now);
            s.pin_confirms_owner = session.is_unlocked() && session.pin_allowed(now);
            s
        };
        s.restore_pending |= self.backend.restore_pending();
        let (ss, agent) = lock(&self.modules).clone();
        s.secret_service = ss;
        s.ssh_agent = agent;
        s.logind = lock(&self.logind).clone();
        if s.state != SessionState::Unlocked {
            s.lock_reason = *lock(&self.last_lock);
        }
        s.server_reachable = self.reach.get().and_then(|r| match r.get() {
            crate::tray::reach::Reach::Unknown => None,
            crate::tray::reach::Reach::Reachable => Some(true),
            crate::tray::reach::Reach::Unreachable => Some(false),
        });
        s.sync = self.vault().and_then(|v| self.backend.sync_status(&v));
        s.keyring_open = self.keep.is_held() && s.state != SessionState::Unlocked;
        s.keyring_claim_pending = self
            .keyring_claim_pending
            .load(std::sync::atomic::Ordering::Relaxed);
        s.theme = Some(self.theme().as_str().to_owned());
        s.paste_state = self.paste.get().map(|p| p.state());
        s.paste_seq = self.paste.get().map(|p| p.change_seq());
        s.paste_sync = self.paste.get().and_then(|p| p.sync_status());
        s.quick_unlock_unsupported = self.backend.quick_unlock_unsupported();
        s
    }

    /// The welcome carries the status as this connection sees it, as a `Status` reply would:
    /// D67's daemon window started while the vault is open is the owner from its first frame
    /// (owner report 2026-11-18: it showed the unlock screen until its first status poll).
    fn welcome_status(&self, peer: &PeerInfo) -> SessionStatus {
        self.status_for(peer)
    }

    fn disconnected(&self, peer: &PeerInfo) {
        self.window_ended(peer.conn_id);
        if self.is_owner(peer) {
            self.prompts.set_owner(None);
            tracing::debug!(conn = peer.conn_id, "owner connection closed");
            // D67: a daemon window still open takes over.
            self.adopt_window_owner();
        }
        if self.is_panel(peer) {
            self.panel_ended(peer.conn_id);
        }
        self.backend.on_disconnect(peer.conn_id);
        if let Some(v) = self.vault() {
            self.backend.on_disconnect_unlocked(&v, peer.conn_id);
        }
        if let Some(nm) = self.nm.get() {
            nm.disconnected(peer.conn_id);
        }
    }

    fn connection_stop(&self, peer: &PeerInfo) -> Option<watch::Receiver<bool>> {
        self.nm.get().and_then(|nm| nm.connection_stop(peer))
    }

    async fn handle(&self, peer: &PeerInfo, request: Request) -> Result<Reply, IpcError> {
        // api §22 / audit C9: the tray panel's all-codes list has no HOTP rows.
        let panel_codes = matches!(request, Request::OtpList) && self.is_panel(peer);
        let reply = REQUEST_CONN
            .scope(peer.conn_id, boxed(|| self.handle_request(peer, request)))
            .await;
        reply.map(|r| {
            let r = if panel_codes { totp_only(r) } else { r };
            with_clipboard_time(r, self.policy().clipboard_clear_seconds)
        })
    }
}

impl<B: Backend> Daemon<B> {
    async fn handle_request(&self, peer: &PeerInfo, request: Request) -> Result<Reply, IpcError> {
        tracing::debug!(request = request.name(), client = ?peer.client, pid = ?peer.pid, "ipc request");
        // The prompt overlay (or a client that says it is one) answers the prompts routed to it
        // and keeps its connection alive; nothing else. It never unlocks, so it never becomes the
        // owner, and it can't ask for a secret.
        if peer.client == ClientKind::PromptOverlay
            && !matches!(
                request,
                Request::Status | Request::AnswerPrompt { .. } | Request::PromptShown { .. }
            )
        {
            return Err(IpcError::new(
                ErrorCode::Unauthorized,
                "the prompt overlay may only answer its prompts",
            ));
        }
        // The tray panel: only the daemon's own (its socket pair), and only its short list.
        let panel = self.is_panel(peer);
        if peer.client == ClientKind::TrayPanel && !panel {
            return Err(IpcError::new(
                ErrorCode::Unauthorized,
                "the tray panel is started by the daemon itself",
            ));
        }
        if panel && !tray_panel_may(&request) {
            return Err(IpcError::new(
                ErrorCode::Unauthorized,
                "the tray panel may not ask for this",
            ));
        }
        if !panel && panel_only(&request) {
            return Err(IpcError::new(
                ErrorCode::Unauthorized,
                "only the tray panel asks for this",
            ));
        }
        let owner = self.is_owner(peer);
        // D65: the paired browser extension (crate::nm). It never becomes the owner and its
        // requests are no user activity here; the list and removal are the owner's.
        if crate::nm_hook::is_nm_request(&request) {
            let from_host = matches!(request, Request::NmMessage { .. });
            if from_host && peer.client != ClientKind::NativeMessaging {
                return Err(IpcError::new(
                    ErrorCode::Unauthorized,
                    "only the native-messaging host relays the extension",
                ));
            }
            if !from_host && !owner {
                return Err(not_owner());
            }
            let nm = self.nm.get().cloned().ok_or_else(|| {
                IpcError::new(ErrorCode::Unsupported, "this daemon has no browser pairing")
            })?;
            return boxed(|| nm.handle(peer, request)).await;
        }
        // D65 passkeys: the owner connection only (the paired extension reaches them through
        // `crate::nm`, which verifies the user per use).
        if request.is_passkey() && !owner {
            return Err(not_owner());
        }
        // Install-policy option 38: a build or account policy without the passkey provider
        // refuses it.
        if request.is_passkey() && !self.backend.live_policy(self.vault().as_deref()).passkeys {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "this installation's policy turns the passkey provider off",
            ));
        }
        // Phase 6: the rotation queue and health are the owner connection's (like item edits;
        // the paired extension has its own kinds through `crate::nm`).
        if request.is_rotation() && !owner {
            return Err(not_owner());
        }
        // Phase AP (api.md §22): the owner connection's; the all-codes list also the tray panel's
        // while the factor was typed this lock period (TM-R54; it carries no HOTP code, audit C9).
        if request.is_authenticator()
            && !owner
            && !(panel && matches!(request, Request::OtpList) && self.factor_typed())
        {
            return Err(not_owner());
        }
        // Audit run 1, C3: only the owner may dismiss a rename warning.
        if matches!(request, Request::AcknowledgeRename { .. }) && !owner {
            return Err(not_owner());
        }
        // Key rotation (crypto §9): the owner connection only; the backend then asks for the master
        // password again and the `rotate_keys` step-up.
        if matches!(
            request,
            Request::RotateVaultKeys { .. }
                | Request::PrepareKeyRotation
                | Request::ConfirmKeyRotation { .. }
                | Request::RetryRotationAttachments { .. }
                // D74: the device key upgrade (then the `device_key` step-up).
                | Request::UpgradeDeviceKey
        ) && !owner
        {
            return Err(not_owner());
        }
        // IP-9 review M1: what changes who may act on the account (approving a sign-in, the
        // pending account changes, the PIN, the account policy, the keyless mode, the trusted
        // keys) is the owner connection's; the confirmation itself is in the prompt overlay.
        if is_owner_only_keyless(&request) && !owner {
            return Err(not_owner());
        }
        // D105 (d): so are the starts of a keyless delayed action (revoking another device,
        // adding a security key). Those are refused by the backend's handler, where the account's
        // mode is read once for the refusal and for the path taken ([`refuse_keyless_start`]).
        // The panel acts without touches only while the factor was typed this lock period.
        let trusted = owner || (panel && self.factor_typed());
        // Only the owner connection (and the trusted panel, the daemon's own process acting on the
        // user's clicks) keeps the vault open (P3B-2): anything else could hold off the idle lock
        // forever.
        if trusted && request.is_activity() {
            self.with_session(|s, now| s.activity(now));
        }
        // D72: the paste service (crate::paste). Locked: refused before it is asked.
        // Install-policy option 36: Paste switched off by the build or the account policy.
        if request.is_paste() && !self.backend.live_policy(self.vault().as_deref()).paste {
            return Err(IpcError::new(
                ErrorCode::NotImplemented,
                "Paste is turned off by this installation's or this account's policy",
            ));
        }
        if request.is_paste() {
            let hook =
                self.paste.get().cloned().ok_or_else(|| {
                    IpcError::new(ErrorCode::Unsupported, "this daemon has no Paste")
                })?;
            if self.vault().is_none() {
                return Err(IpcError::new(ErrorCode::Locked, "the vault is locked"));
            }
            let caller = crate::paste_hook::PasteCaller {
                conn_id: peer.conn_id,
                pid: peer.pid,
                client: peer.client,
                owner,
                panel,
                trusted,
                paired: false,
            };
            return boxed(|| self.until_lock(hook.handle(caller, request))).await;
        }
        match request {
            Request::Status => Ok(Reply::Status(self.status_for(peer))),
            // A no-op from other connections.
            Request::ReportActivity => Ok(Reply::Ok),
            Request::Lock => {
                self.lock(LockReason::User);
                Ok(Reply::Ok)
            }
            Request::UnlockWithPassword { master_password } => {
                boxed(|| self.unlock(peer, UnlockMethod::MasterPassword, master_password, None))
                    .await
            }
            Request::UnlockWithPasswordAndPin {
                master_password,
                quick_unlock_pin,
            } => {
                boxed(|| {
                    self.unlock(
                        peer,
                        UnlockMethod::MasterPassword,
                        master_password,
                        Some(quick_unlock_pin),
                    )
                })
                .await
            }
            Request::QuickUnlock { pin } => {
                boxed(|| self.unlock(peer, UnlockMethod::QuickUnlock, pin, None)).await
            }
            Request::SetQuickUnlockPin { pin } => {
                let vault = self
                    .vault()
                    .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))?;
                // Only the connection that typed the master password this lock period: the owner
                // after a PIN, or the panel after any factor, could otherwise set a PIN to unlock
                // with later (review 4).
                if !self.mp_typed_by(peer) {
                    return Err(IpcError::new(
                        ErrorCode::MasterPasswordRequired,
                        "type the master password here first (unlock or \u{201c}Confirm it\u{2019}s \
                         you\u{201d} with it)",
                    ));
                }
                let pin =
                    quick_pin_checked(pin, boxed(|| self.backend.min_quick_pin_chars()).await)?;
                // Only for a boot with no record: a valid one is changed in Settings, with the
                // master password again (it would also reset the wrong-PIN count).
                if self.backend.quick_unlock_enrolled() {
                    return Err(IpcError::new(
                        ErrorCode::BadRequest,
                        "this boot already has a quick-unlock PIN: change it in Settings",
                    ));
                }
                // The flag's tag is checked by the backend (a forged flag turns nothing on).
                if !self.backend.quick_unlock_flag() {
                    return Err(IpcError::new(
                        ErrorCode::BadRequest,
                        "quick unlock is off: turn it on in Settings",
                    ));
                }
                let r =
                    boxed(|| self.until_lock(self.backend.seal_quick_unlock(&vault, pin))).await;
                self.refresh_flags();
                r?;
                tracing::info!("{} (PIN set after the unlock)", self.sealed_text());
                let _ = self.events.send(Event::StateChanged(self.status()));
                Ok(Reply::Status(self.status_for(peer)))
            }
            Request::AnswerPrompt { prompt_id, answer } => {
                self.prompts.answer(peer, prompt_id, answer)?;
                Ok(Reply::Ok)
            }
            Request::PromptShown { prompt_id, kind } => {
                self.prompts.shown(peer, prompt_id, kind)?;
                Ok(Reply::Ok)
            }
            Request::GetSettings => Ok(Reply::Settings(self.settings())),
            Request::GetAutostart => boxed(|| self.autostart(owner, None)).await,
            Request::SetAutostart { on } => boxed(|| self.autostart(owner, Some(on))).await,
            Request::SetSettings {
                settings,
                quick_unlock_pin,
            } => {
                let vault = self
                    .vault()
                    .ok_or_else(|| IpcError::new(ErrorCode::Locked, "unlock to change settings"))?;
                if let Some(p) = settings.lock {
                    p.validate()
                        .map_err(|e| IpcError::new(ErrorCode::BadRequest, e.to_string()))?;
                }
                let keep_now = self.keep.enabled();
                // Install-policy option 12 = `forbid`: the switch can't be turned on.
                if settings.keyring_until_reboot == Some(true)
                    && self
                        .backend
                        .live_policy(self.vault().as_deref())
                        .keyring_until_reboot
                        == pvault_core::policy::Permit::Forbid
                {
                    return Err(IpcError::new(
                        ErrorCode::NotImplemented,
                        "this installation's policy doesn't allow keeping the keyring open until reboot",
                    ));
                }
                if settings.keyring_until_reboot.is_some() && keep_now.is_none() {
                    return Err(IpcError::new(
                        ErrorCode::NotImplemented,
                        "this daemon can't keep the keyring open until reboot",
                    ));
                }
                let loosened = settings
                    .lock
                    .map(|p| loosened_rows(&self.policy(), &p))
                    .unwrap_or_default();
                let lock_looser = !loosened.is_empty();
                // D63: turning the switch on loosens D22 / TM-R47 for the Keyring.
                let keep_on = settings.keyring_until_reboot == Some(true) && keep_now != Some(true);
                // D64: quick unlock surviving restarts loosens D22 for this device: the owner
                // connection, and the master password again.
                let persist_now = self.backend.quick_survives_restart();
                if settings.quick_unlock_survives_restart.is_some() && persist_now.is_none() {
                    return Err(IpcError::new(
                        ErrorCode::NotImplemented,
                        if cfg!(windows) {
                            // D64 is Linux only for now.
                            "not available on Windows yet"
                        } else {
                            "quick unlock needs a TPM, and this build has no TPM support"
                        },
                    ));
                }
                let persist_on = settings.quick_unlock_survives_restart == Some(true)
                    && persist_now != Some(true);
                if persist_on && !owner {
                    return Err(not_owner());
                }
                // D64: the PIN to seal the restart record with now (owner bug 2026-11-18: it was
                // only sealed at the next MP + PIN unlock, so a PIN-only day left the next
                // restart asking for the MP). With turning the setting on, or with it already on
                // and no restart record yet ("Seal now", review); only from the owner, while
                // quick unlock is on, and with a record for this boot to check the PIN against
                // (review: a PIN typed once is never sealed unchecked).
                let quick_pin = match quick_unlock_pin {
                    Some(p) => Some(quick_pin_checked(
                        p,
                        boxed(|| self.backend.min_quick_pin_chars()).await,
                    )?),
                    None => None,
                };
                let seal_now = quick_pin.is_some()
                    && settings.quick_unlock_survives_restart == Some(true)
                    && persist_now == Some(true)
                    && !self.backend.quick_restart_record();
                if quick_pin.is_some() {
                    if !(persist_on || seal_now) {
                        return Err(IpcError::new(
                            ErrorCode::BadRequest,
                            "the PIN only goes with turning \u{201c}Require the master password \
                             after a restart\u{201d} off, or with sealing it while it is off",
                        ));
                    }
                    if !owner {
                        return Err(not_owner());
                    }
                    // The flag's tag is checked by the backend at the seal.
                    if !self.backend.quick_unlock_flag() {
                        return Err(IpcError::new(
                            ErrorCode::BadRequest,
                            "quick unlock is off: turn it on in Settings",
                        ));
                    }
                    if !self.backend.quick_unlock_enrolled() {
                        return Err(IpcError::new(
                            ErrorCode::BadRequest,
                            "no PIN for this boot yet: set it first (\u{201c}Set PIN for this \
                             boot\u{201d}), or turn this off without the PIN",
                        ));
                    }
                }
                // With the PIN in a PIN-unlocked session, the typed master password is kept for a
                // real server login before the seal (crypto §8.3, orchestrator 2026-11-18).
                let mut login_mp = None;
                if persist_on || seal_now {
                    let purpose = "let the quick-unlock PIN work after a restart (no master \
                                   password after a reboot until it is due)";
                    if quick_pin.is_some() && !self.backend.unlock_was_mp(&vault) {
                        login_mp = Some(
                            boxed(|| {
                                self.until_lock(self.backend.confirm_master_password_typed(
                                    &vault,
                                    &self.prompts,
                                    purpose,
                                    vec![persist_on_row()],
                                ))
                            })
                            .await?,
                        );
                    } else {
                        boxed(|| {
                            self.until_lock(self.backend.confirm_master_password(
                                &vault,
                                &self.prompts,
                                purpose,
                                vec![persist_on_row()],
                            ))
                        })
                        .await?;
                    }
                    // The PIN must be the one this boot's record opens with (the TPM checks it; a
                    // wrong one counts towards the same 5 as an unlock), so a typo can't quietly
                    // replace the owner's PIN. Nothing has changed yet if it is wrong.
                    if let Some(pin) = &quick_pin {
                        // Not cancelled by a lock: the attempt must finish counting.
                        let r =
                            boxed(|| self.backend.verify_quick_unlock(&vault, pin.clone_secret()))
                                .await;
                        self.refresh_flags();
                        r?;
                    }
                }
                // Weakening D22 / TM-R47 needs the master password again (P3B-2), from any
                // connection: a same-uid process can't type it.
                if lock_looser || keep_on {
                    let purpose = match (lock_looser, keep_on) {
                        (true, true) => {
                            "change the lock settings (they get weaker) and keep the keyring \
                             open until reboot"
                        }
                        (true, false) => "change the lock settings (they get weaker)",
                        _ => {
                            "keep the keyring open until reboot (the screen lock, suspend and the \
                             idle lock no longer close it)"
                        }
                    };
                    // L-Prompts2 14: what gets looser, from → to (only the loosened settings).
                    let mut changes = loosened;
                    if keep_on {
                        changes.push(keep_on_row());
                    }
                    boxed(|| {
                        self.until_lock(self.backend.confirm_master_password(
                            &vault,
                            &self.prompts,
                            purpose,
                            changes,
                        ))
                    })
                    .await?;
                }
                if let Some(p) = settings.lock {
                    // Persisted (tagged under the KEK), so it survives a restart; a loosening was
                    // confirmed with the MP above.
                    self.with_session(|s, _| s.set_policy(p));
                    self.policy_loaded
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    boxed(|| self.backend.save_lock_policy(&vault, &p)).await;
                }
                if let Some(on) = settings.keyring_until_reboot
                    && keep_now != Some(on)
                {
                    let bytes = self.keep.set_enabled(on).map_err(|e| {
                        IpcError::new(ErrorCode::Internal, format!("keyring setting: {e}"))
                    })?;
                    self.backend.save_keyring_apps(&bytes);
                    tracing::info!(on, "keyring until reboot (D63)");
                    // Rebuilds the snapshot and records the new generation in the vault.
                    self.refresh_keyring();
                }
                if let Some(on) = settings.quick_unlock_survives_restart
                    && persist_now != Some(on)
                {
                    boxed(|| self.until_lock(self.backend.set_quick_survives_restart(&vault, on)))
                        .await?;
                    tracing::info!(on, "quick unlock survives restarts (D64)");
                    self.refresh_flags();
                    let _ = self.events.send(Event::StateChanged(self.status()));
                }
                // The restart record now (the setting is on: turned on above, or already), through
                // the same seal as after an MP unlock; the setting's generation is recorded, so the
                // seal makes it persistent. It needs an MP entry: after a PIN unlock, the real
                // login first. If that fails, the record follows at the next MP unlock with the
                // PIN, as before (the reply says which).
                if let Some(pin) = quick_pin {
                    if let Some(mp) = login_mp.take() {
                        boxed(|| self.mp_entry_for_seal(&vault, mp)).await;
                    }
                    let r = boxed(|| self.until_lock(self.backend.seal_quick_unlock(&vault, pin)))
                        .await;
                    self.refresh_flags();
                    let _ = self.events.send(Event::StateChanged(self.status()));
                    match r {
                        Ok(()) => tracing::info!("{}", self.sealed_text()),
                        Err(e) if e.code == ErrorCode::MasterPasswordRequired => tracing::info!(
                            "D64: not sealed now (no master-password entry: the login while \
                             unlocked failed); the restart record follows at the next \
                             master-password unlock with the PIN"
                        ),
                        // Anything else is said, not hidden behind a success (review).
                        Err(e) => {
                            tracing::warn!(error = %e.message, "D64: the restart record wasn't sealed");
                            return Err(IpcError::new(
                                e.code,
                                format!(
                                    "the setting is saved, but the PIN wasn't sealed: {}",
                                    e.message
                                ),
                            ));
                        }
                    }
                }
                Ok(Reply::Settings(self.settings()))
            }
            Request::ListRememberedApps => {
                if !owner {
                    return Err(not_owner());
                }
                self.keep
                    .list()
                    .map(Reply::RememberedApps)
                    .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))
            }
            Request::ForgetRememberedApp { id } => {
                if !owner {
                    return Err(not_owner());
                }
                // In RAM (and the app's live grants) at once; the file now if the key is here,
                // else at the next unlock; the vault's record at the next rebuild (D63).
                match self.keep.forget(&id) {
                    Forgot::Done(bytes) => {
                        if let Some(b) = bytes {
                            self.backend.save_keyring_apps(&b);
                        }
                        self.refresh_keyring();
                        Ok(Reply::Ok)
                    }
                    Forgot::Unknown => {
                        Err(IpcError::new(ErrorCode::NotFound, "no such remembered app"))
                    }
                }
            }
            Request::ClearClipboard => {
                let hooks = self.hooks()?;
                tokio::task::spawn_blocking(move || hooks.clear_clipboard())
                    .await
                    .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
                    .map_err(|e| IpcError::new(ErrorCode::Unsupported, e))?;
                Ok(Reply::Ok)
            }
            Request::OpenApp => {
                let hooks = self.hooks()?;
                tokio::task::spawn_blocking(move || hooks.open_app());
                Ok(Reply::Ok)
            }
            // D67: any connection; it only makes the daemon start (or focus) its own window.
            Request::OpenWindow { screen } => {
                let opener = self.window_opener.get().cloned().ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::Unsupported,
                        "this daemon doesn't start the vault window",
                    )
                })?;
                {
                    let mut at = lock(&self.open_window_at);
                    let now = std::time::Instant::now();
                    if at.is_some_and(|t| now.duration_since(t) < OPEN_WINDOW_GAP) {
                        return Err(IpcError::new(
                            ErrorCode::Busy,
                            "the window was just asked for; try again in a moment",
                        ));
                    }
                    *at = Some(now);
                }
                let screen = screen.as_deref().and_then(window_screen);
                tokio::task::spawn_blocking(move || opener.open_window_on(screen));
                Ok(Reply::Ok)
            }
            Request::ShowPrompt => {
                let hooks = self.hooks()?;
                tokio::task::spawn_blocking(move || hooks.show_prompt())
                    .await
                    .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
                    .map_err(|e| IpcError::new(ErrorCode::Unsupported, e))?;
                Ok(Reply::Ok)
            }
            Request::RecoveryStatus => {
                let vault = self.vault();
                boxed(|| self.backend.recovery_status(vault.as_deref()))
                    .await
                    .map(Reply::Recovery)
            }
            // D73: the owner connection (a dry-run claim only lists labels: any connection);
            // the hook asks for the touch.
            Request::KeyringClaim { .. } | Request::KeyringMove { .. } => {
                let listing = matches!(request, Request::KeyringClaim { dry_run: true });
                if !listing && !owner {
                    return Err(not_owner());
                }
                let hook = self.keyring_admin.get().cloned().ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::NotImplemented,
                        "the keyring needs the session bus, which this daemon has not",
                    )
                })?;
                if self.vault().is_none() {
                    return Err(IpcError::new(ErrorCode::Locked, "the vault is locked"));
                }
                boxed(|| self.until_lock(hook(request))).await
            }
            Request::KeyringImport { dry_run } => {
                let hook = self.keyring_import.get().cloned().ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::NotImplemented,
                        "the keyring import needs the session bus, which this daemon has not",
                    )
                })?;
                // A real import asks for a touch itself, from every connection (P3B-18, bridge.rs).
                if !dry_run && self.vault().is_none() {
                    return Err(IpcError::new(ErrorCode::Locked, "the vault is locked"));
                }
                boxed(|| self.until_lock(hook(dry_run))).await
            }
            // The account theme: the owner connection, unlocked; a display preference, so no
            // touch or approval.
            Request::SetTheme { theme } => {
                let vault = self
                    .vault()
                    .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))?;
                if !owner {
                    return Err(not_owner());
                }
                let theme = Theme::from_known(&theme).ok_or_else(|| {
                    IpcError::new(
                        ErrorCode::BadRequest,
                        "unknown theme (graphite, signal or kreatura)",
                    )
                })?;
                boxed(|| self.set_theme(&vault, theme)).await?;
                Ok(Reply::Ok)
            }
            r if r.needs_unlock() => {
                let vault = lock(&self.session)
                    .vault()
                    .cloned()
                    .ok_or_else(|| IpcError::new(ErrorCode::Locked, "the vault is locked"))?;
                if !trusted {
                    // A non-owner's Resolve / Apply only of a plan it made, this lock period.
                    if let Request::ImportResolve { plan_id, .. }
                    | Request::ImportApply { plan_id, .. } = &r
                        && lock(&self.untrusted_plans).get(plan_id)
                            != Some(&(self.epoch(), peer.conn_id))
                    {
                        return Err(IpcError::new(
                            ErrorCode::Unauthorized,
                            "this import plan belongs to another connection",
                        ));
                    }
                    boxed(|| self.approve(peer, &vault, &r)).await?;
                }
                let import_plan_epoch =
                    (!trusted && matches!(r, Request::ImportPlan { .. })).then(|| self.epoch());
                let sign_out = matches!(r, Request::SignOutThisDevice);
                let sync = matches!(r, Request::Sync);
                let mp_change = matches!(r, Request::ChangeMasterPassword { .. });
                // Checked under the old KEK, so the change can re-tag only genuine settings.
                let quick_flags = if mp_change {
                    boxed(|| self.backend.quick_flags_valid(&vault)).await
                } else {
                    (false, false)
                };
                // The saved lock policy too: re-tagged after the change only if it verified.
                let saved_policy = mp_change
                    && matches!(
                        boxed(|| self.backend.saved_lock_policy(&vault)).await,
                        Ok(Some(_))
                    );
                let reply = match r {
                    // The panel's copy: the daemon copies, the value never crosses IPC.
                    Request::CopyToClipboard { item, what } => {
                        boxed(|| self.until_lock(self.copy_to_clipboard(&vault, item, what))).await
                    }
                    // Phase 6 "Open": remembered by the backend, then pushed to the paired
                    // extension (`rotation_open`), which asks for it.
                    r @ Request::RotationOpen { .. } => {
                        let reply = boxed(|| {
                            self.until_lock(boxed(|| {
                                self.backend.handle_unlocked(&vault, r, &self.prompts)
                            }))
                        })
                        .await;
                        reply.and_then(|r| {
                            let pushed = self.nm.get().map_or(0, |h| h.rotation_open());
                            if pushed == 0 {
                                Err(IpcError::new(
                                    ErrorCode::ExtensionNotConnected,
                                    "no paired browser extension is connected",
                                ))
                            } else {
                                Ok(r)
                            }
                        })
                    }
                    // Audit run 1, C2: an edit from another connection that would show a
                    // concealed value or weaken an ssh-agent policy needs the touch first.
                    Request::UpdateItem {
                        item,
                        base_revision,
                        draft,
                    } if !trusted => {
                        // Boxed: the request future is already large (debug-build stack).
                        self.until_lock(boxed(|| {
                            self.update_untrusted(
                                peer,
                                &vault,
                                ItemUpdate {
                                    item,
                                    base_revision,
                                    draft,
                                },
                            )
                        }))
                        .await
                    }
                    r => {
                        // Boxed: the backend's request future is large, and inlined here it made
                        // the whole request future overflow a debug-build worker stack.
                        self.until_lock(boxed(|| {
                            self.backend.handle_unlocked(&vault, r, &self.prompts)
                        }))
                        .await
                    }
                };
                if let (Some(epoch), Ok(Reply::ImportPlan(p))) = (import_plan_epoch, &reply) {
                    let mut plans = lock(&self.untrusted_plans);
                    plans.retain(|_, (e, _)| *e == epoch);
                    plans.insert(p.plan_id, (epoch, peer.conn_id));
                }
                if mp_change && reply.is_ok() {
                    boxed(|| self.backend.after_mp_change(&vault, quick_flags)).await;
                    // D72: the paste settings file is tagged under the KEK too.
                    if let Some(p) = self.paste.get() {
                        p.after_mp_change();
                    }
                    self.refresh_flags();
                    if saved_policy {
                        // The policy in force (it matches the file, or a later SetSettings).
                        let p = self.policy();
                        boxed(|| self.backend.save_lock_policy(&vault, &p)).await;
                    }
                }
                // D63: the keyring-apps file follows the new `KEK`.
                if mp_change
                    && reply.is_ok()
                    && let Some(k) = boxed(|| self.backend.keyring_keep_key(&vault)).await
                    && let Some(b) = self.keep.rekey(k)
                {
                    self.backend.save_keyring_apps(&b);
                }
                if !self.backend.has_account() {
                    drop(vault);
                    self.account_removed();
                    return reply.map(|r| match r {
                        Reply::Ok if sign_out => Reply::Status(self.status()),
                        r => r,
                    });
                }
                self.refresh_flags();
                if sync && reply.is_ok() {
                    boxed(|| self.refresh_theme(&vault)).await;
                }
                // D74: quick unlock may be allowed now (the status says why it isn't, else).
                if matches!(reply, Ok(Reply::DeviceKeyUpgraded { .. })) {
                    let _ = self.events.send(Event::StateChanged(self.status()));
                }
                self.check_alive(&vault);
                self.spawn_deferred(&vault);
                reply
            }
            r => {
                let epoch = self.epoch();
                let outcome = boxed(|| self.backend.handle_locked(r, &self.prompts)).await?;
                boxed(|| self.locked_outcome(peer, epoch, outcome)).await
            }
        }
    }

    /// What a locked-state flow produced: an account flow that ended unlocked makes `peer` the
    /// owner for lock period `epoch` (captured before the flow).
    async fn locked_outcome(
        &self,
        peer: &PeerInfo,
        epoch: u64,
        outcome: Outcome<B::Vault>,
    ) -> Result<Reply, IpcError> {
        match outcome {
            Outcome::Reply(reply) => {
                self.refresh_flags();
                Ok(reply)
            }
            Outcome::AccountReady(vault, reply) => {
                self.with_session(|s, now| {
                    s.set_username(self.backend.username());
                    s.account_created(Arc::new(vault), now);
                });
                // The flow typed the master password on this connection.
                self.set_owner(peer, epoch);
                self.refresh_flags();
                self.keep_unlocked().await;
                if let Some(v) = self.vault() {
                    self.refresh_theme(&v).await;
                }
                let _ = self.events.send(Event::Unlocked);
                Ok(match reply {
                    Reply::Ok => Reply::Status(self.status_for(peer)),
                    // An enrolment's result: the status with the first verified head (§5.3).
                    Reply::Status(from_flow) => {
                        let mut s = self.status_for(peer);
                        s.first_head = from_flow.first_head;
                        Reply::Status(s)
                    }
                    r => r,
                })
            }
        }
    }

    /// The tray panel's hooks, if installed.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn panel_hooks(&self) -> Option<Arc<dyn PanelHooks>> {
        self.panel_hooks.get().cloned()
    }

    pub(crate) fn hooks(&self) -> Result<Arc<dyn PanelHooks>, IpcError> {
        self.panel_hooks
            .get()
            .cloned()
            .ok_or_else(|| IpcError::new(ErrorCode::Unsupported, "this daemon has no tray panel"))
    }

    /// [`Request::CopyToClipboard`]: the value through the backend's own reveal (D24 re-auth for
    /// sensitive items) or TOTP, then onto the clipboard by the daemon. Only "copied" goes back.
    async fn copy_to_clipboard(
        &self,
        vault: &Arc<B::Vault>,
        item: String,
        what: CopyWhat,
    ) -> Result<Reply, IpcError> {
        let hooks = self.hooks()?;
        let inner = match what {
            CopyWhat::Username => Request::CopyField {
                item,
                field: "username".into(),
            },
            CopyWhat::Password => Request::CopyField {
                item,
                field: "password".into(),
            },
            CopyWhat::Otp => Request::Otp { item },
            CopyWhat::Unknown => {
                return Err(IpcError::new(ErrorCode::BadRequest, "nothing to copy"));
            }
        };
        let value = match self
            .backend
            .handle_unlocked(vault, inner, &self.prompts)
            .await?
        {
            Reply::Copy { value, .. } => value,
            Reply::Otp { code, .. } => code,
            _ => return Err(IpcError::new(ErrorCode::Internal, "unexpected reply")),
        };
        let secs = self.policy().clipboard_clear_seconds;
        // The copy itself runs on a blocking thread that a lock can't stop: if the vault locked
        // meanwhile, the value is taken off the clipboard again.
        let epoch = self.epoch();
        let h = hooks.clone();
        let secs = tokio::task::spawn_blocking(move || h.copy(value, secs))
            .await
            .map_err(|e| IpcError::new(ErrorCode::Internal, e.to_string()))?
            .map_err(|e| IpcError::new(ErrorCode::Unsupported, e))?;
        if self.epoch() != epoch {
            let _ = tokio::task::spawn_blocking(move || hooks.clear_clipboard()).await;
            return Err(IpcError::new(
                ErrorCode::Locked,
                "the vault locked; the copy was cleared",
            ));
        }
        Ok(Reply::Copied {
            clear_after_seconds: secs,
        })
    }

    /// The YubiKey approval of a secret release to `peer`, which is not the owner connection
    /// (TM-R40). Requests that release nothing pass.
    async fn approve(
        &self,
        peer: &PeerInfo,
        vault: &Arc<B::Vault>,
        request: &Request,
    ) -> Result<(), IpcError> {
        let Some((what, item)) = release_of(request) else {
            return Ok(());
        };
        let release = Release {
            what,
            item,
            requester: describe_peer(peer),
        };
        tracing::info!(
            request = request.name(),
            conn = peer.conn_id,
            "release to a non-owner connection: approval"
        );
        self.approve_release_to(peer.pid, vault, release).await
    }

    /// A non-owner `UpdateItem` (audit run 1, C2): committed as it is when it shows no concealed
    /// field and weakens no ssh-agent policy; otherwise only after the same TM-R40 touch as a
    /// `RevealField`, and then only if the retry exposes exactly what was approved.
    async fn update_untrusted(
        &self,
        peer: &PeerInfo,
        vault: &Arc<B::Vault>,
        update: ItemUpdate,
    ) -> Result<Reply, IpcError> {
        let retry = ItemUpdate {
            item: update.item.clone(),
            base_revision: update.base_revision,
            draft: copy_draft(&update.draft),
        };
        let what = match self
            .backend
            .update_item_untrusted(vault, update, None, &self.prompts)
            .await?
        {
            UntrustedUpdate::Saved(r) => return Ok(*r),
            UntrustedUpdate::NeedsApproval(what) => what,
        };
        tracing::info!(
            conn = peer.conn_id,
            "an edit from a non-owner connection would expose a concealed value: approval"
        );
        let release = Release {
            what: what.describe(),
            item: Some(retry.item.clone()),
            requester: describe_peer(peer),
        };
        self.approve_release_to(peer.pid, vault, release).await?;
        match self
            .backend
            .update_item_untrusted(vault, retry, Some(what), &self.prompts)
            .await?
        {
            UntrustedUpdate::Saved(r) => Ok(*r),
            UntrustedUpdate::NeedsApproval(_) => Err(IpcError::new(
                ErrorCode::Unauthorized,
                "the edit changed after it was approved; try again",
            )),
        }
    }

    /// The TM-R40 approval (a YubiKey touch) of `release` to a connection that isn't trusted, on
    /// `vault` (the unlocked vault the request runs on). Used by IPC requests and by the paste
    /// service (a Secret paste's content, the tray panel's paste copies).
    pub(crate) async fn approve_release_to(
        &self,
        pid: Option<i32>,
        vault: &Arc<B::Vault>,
        release: Release,
    ) -> Result<(), IpcError> {
        self.until_lock(async {
            // One approval at a time daemon-wide (P3B-8), shared with the modules.
            let _turn = crate::bridge::approval_gate().enter().await;
            if !self.vault().is_some_and(|v| Arc::ptr_eq(&v, vault)) {
                return Err(IpcError::new(
                    ErrorCode::Locked,
                    "the vault locked before the approval",
                ));
            }
            as_approval(
                pid,
                with_audience(
                    PromptAudience::All,
                    self.backend.approve_release(vault, &self.prompts, release),
                ),
            )
            .await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_toml_only_tightens() {
        let p = startup_lock_policy(LockPolicy {
            idle_minutes: 600,
            mp_max_age_days: 3,
            on_screen_lock: false,
            on_suspend: true,
            clipboard_clear_seconds: 300,
        });
        assert_eq!(
            p,
            LockPolicy {
                idle_minutes: 15,
                mp_max_age_days: 3,
                on_screen_lock: true,
                on_suspend: true,
                clipboard_clear_seconds: 30,
            }
        );
    }
    use pvault_native::ipc::SessionState;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    struct FakeClock(AtomicU64);
    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// Accepts the MP "right" and PIN "1234"; counts vault drops.
    struct FakeBackend {
        drops: Arc<AtomicU64>,
        /// When set, the master-password confirmation succeeds and records its rows (else it is
        /// refused, as the trait's default).
        mp_rows: Option<Arc<Mutex<Vec<Vec<SettingChange>>>>>,
        /// D64 and the MP login while unlocked (else quick unlock is off and D64 unavailable).
        d64: Option<Arc<D64Fake>>,
        /// A keyless account whose device id is [`FAKE_DEVICE`] (D105 (d)).
        keyless: bool,
    }
    /// The device id of [`FakeBackend`]'s keyless account.
    const FAKE_DEVICE: &str = "BBBBBBBBBBBBBBBBBBBBBB";
    /// D64's state for [`FakeBackend`]: this unlock was with the PIN unless `mp_entered`.
    #[derive(Default)]
    struct D64Fake {
        persist: AtomicBool,
        sealed_persistent: AtomicBool,
        mp_entered: AtomicBool,
        login_ok: AtomicBool,
        logins: AtomicU64,
        seals: AtomicU64,
        /// No quick-unlock record for this boot ("Set PIN for this boot" is wanted).
        no_record: AtomicBool,
        /// The PIN is refused with `MasterPasswordRequired` and the record goes (as when the
        /// server answers `mp_required`).
        pin_refused: AtomicBool,
        /// At start: the MP age (ms) of the record (0 = none), as `quick_unlock_mp_age_ms`.
        resume_age: AtomicU64,
    }
    struct FakeVault(Arc<AtomicU64>);
    impl Drop for FakeVault {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Backend for FakeBackend {
        type Vault = FakeVault;
        fn has_account(&self) -> bool {
            true
        }
        fn quick_unlock_enrolled(&self) -> bool {
            !self
                .d64
                .as_ref()
                .is_some_and(|f| f.no_record.load(Ordering::SeqCst))
        }
        fn username(&self) -> Option<String> {
            Some("synthetic".into())
        }
        async fn unlock_with_password(
            &self,
            mp: SecretString,
            _p: &Prompter,
        ) -> Result<FakeVault, IpcError> {
            if mp.expose_secret() == "right" {
                Ok(FakeVault(self.drops.clone()))
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        fn quick_unlock_mp_age_ms(&self) -> Option<u64> {
            let age = self.d64.as_ref()?.resume_age.load(Ordering::SeqCst);
            (age > 0).then_some(age)
        }
        async fn quick_unlock(
            &self,
            pin: SecretString,
            p: &Prompter,
        ) -> Result<FakeVault, IpcError> {
            if let Some(f) = &self.d64
                && f.pin_refused.load(Ordering::SeqCst)
            {
                f.no_record.store(true, Ordering::SeqCst);
                f.sealed_persistent.store(false, Ordering::SeqCst);
                return Err(IpcError::new(
                    ErrorCode::MasterPasswordRequired,
                    "quick unlock refused",
                ));
            }
            // Exercise the prompt path: ask for a touch, accept any answer.
            let _ = p
                .ask(
                    PromptKind::TouchSecurityKey {
                        purpose: "test".into(),
                        several_keys: false,
                    },
                    Duration::from_secs(5),
                )
                .await?;
            if pin.expose_secret() == "1234" {
                Ok(FakeVault(self.drops.clone()))
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        async fn handle_unlocked(
            &self,
            _v: &FakeVault,
            r: Request,
            p: &Prompter,
        ) -> Result<Reply, IpcError> {
            // As the real handlers (backend/account.rs): the mode is read once, and that value
            // decides both the refusal and the path.
            let start = match &r {
                Request::RevokeDevice { device_id } => device_id != FAKE_DEVICE,
                Request::AddSecurityKey { .. } => true,
                _ => false,
            };
            if start {
                refuse_keyless_start(self.keyless, p)?;
            }
            Ok(Reply::Items(vec![]))
        }
        async fn handle_locked(
            &self,
            r: Request,
            _p: &Prompter,
        ) -> Result<Outcome<FakeVault>, IpcError> {
            Err(not_wired(r.name()))
        }
        fn quick_unlock_flag(&self) -> bool {
            self.d64.is_some()
        }
        fn quick_survives_restart(&self) -> Option<bool> {
            self.d64.as_ref().map(|f| f.persist.load(Ordering::SeqCst))
        }
        fn quick_restart_record(&self) -> bool {
            self.d64
                .as_ref()
                .is_some_and(|f| f.sealed_persistent.load(Ordering::SeqCst))
        }
        async fn set_quick_survives_restart(
            &self,
            _v: &FakeVault,
            on: bool,
        ) -> Result<(), IpcError> {
            let f = self.d64.as_ref().ok_or_else(|| not_wired("d64"))?;
            f.persist.store(on, Ordering::SeqCst);
            if !on {
                f.sealed_persistent.store(false, Ordering::SeqCst);
            }
            Ok(())
        }
        async fn seal_quick_unlock(
            &self,
            _v: &FakeVault,
            _pin: SecretString,
        ) -> Result<(), IpcError> {
            let f = self.d64.as_ref().ok_or_else(|| not_wired("d64"))?;
            if !f.mp_entered.load(Ordering::SeqCst) {
                return Err(IpcError::new(
                    ErrorCode::MasterPasswordRequired,
                    "pin unlock",
                ));
            }
            f.seals.fetch_add(1, Ordering::SeqCst);
            f.sealed_persistent
                .store(f.persist.load(Ordering::SeqCst), Ordering::SeqCst);
            Ok(())
        }
        fn unlock_was_mp(&self, _v: &FakeVault) -> bool {
            self.d64
                .as_ref()
                .is_none_or(|f| f.mp_entered.load(Ordering::SeqCst))
        }
        async fn mp_login_while_unlocked(
            &self,
            _v: &FakeVault,
            mp: SecretString,
        ) -> Result<(), IpcError> {
            let f = self.d64.as_ref().ok_or_else(|| not_wired("d64"))?;
            assert_eq!(mp.expose_secret(), "right", "the typed MP is passed on");
            f.logins.fetch_add(1, Ordering::SeqCst);
            if f.login_ok.load(Ordering::SeqCst) {
                f.mp_entered.store(true, Ordering::SeqCst);
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::Server, "server unreachable"))
            }
        }
        async fn verify_master_password(
            &self,
            _v: &FakeVault,
            mp: SecretString,
        ) -> Result<(), IpcError> {
            if self.d64.is_none() {
                // As the trait's default (other tests rely on it).
                Err(IpcError::new(ErrorCode::BadRequest, "already unlocked"))
            } else if mp.expose_secret() == "right" {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        async fn confirm_master_password_typed(
            &self,
            v: &FakeVault,
            p: &Prompter,
            purpose: &str,
            changes: Vec<SettingChange>,
        ) -> Result<SecretString, IpcError> {
            self.confirm_master_password(v, p, purpose, changes).await?;
            Ok(SecretString::from_string("right".into()))
        }
        async fn verify_quick_unlock(
            &self,
            _v: &FakeVault,
            pin: SecretString,
        ) -> Result<(), IpcError> {
            if pin.expose_secret() == "1234" {
                Ok(())
            } else {
                Err(IpcError::new(ErrorCode::WrongCredentials, "wrong"))
            }
        }
        async fn confirm_master_password(
            &self,
            _v: &FakeVault,
            _p: &Prompter,
            _purpose: &str,
            changes: Vec<SettingChange>,
        ) -> Result<(), IpcError> {
            match &self.mp_rows {
                Some(rows) => {
                    lock(rows).push(changes);
                    Ok(())
                }
                None => Err(IpcError::new(ErrorCode::Unauthorized, "no")),
            }
        }
    }

    fn peer() -> PeerInfo {
        PeerInfo {
            uid: 0,
            pid: None,
            client: ClientKind::Cli,
            conn_id: 1,
        }
    }

    fn rig() -> (Arc<Daemon<FakeBackend>>, Arc<FakeClock>, Arc<AtomicU64>) {
        let clock = Arc::new(FakeClock(AtomicU64::new(1_000)));
        let drops = Arc::new(AtomicU64::new(0));
        let d = Daemon::new(
            FakeBackend {
                drops: drops.clone(),
                mp_rows: None,
                d64: None,
                keyless: false,
            },
            LockPolicy::default(),
            clock.clone(),
        );
        (Arc::new(d), clock, drops)
    }

    /// L-Prompts2 14: the rows name only the loosened settings, from → to, in Settings' order.
    /// TM-R54 + D72 (paste.md §8.3): the panel gets the paste list, Copy, Take and "Send
    /// clipboard" only.
    #[test]
    fn tray_panel_paste_allow_list() {
        use pvault_native::ipc::{PasteDraftView, PasteLifetime, PasteSendContent};
        let send = |content| Request::PasteSend {
            draft: PasteDraftView {
                content,
                target: None,
                lifetime: None,
                secret: false,
                once: false,
                pinned: false,
                title: None,
                page_url: None,
                toast: false,
            },
        };
        let id = || "p".to_owned();
        assert!(tray_panel_may(&Request::PasteList));
        assert!(tray_panel_may(&Request::PasteCopy { paste_id: id() }));
        assert!(tray_panel_may(&Request::PasteTake { paste_id: id() }));
        assert!(tray_panel_may(&send(PasteSendContent::FromClipboard)));
        for r in [
            send(PasteSendContent::Text(SecretField::from_str_copy("x"))),
            send(PasteSendContent::File {
                path: "/tmp/x".into(),
            }),
            Request::PasteGet {
                paste_id: id(),
                reveal: true,
            },
            Request::PasteSaveFile {
                paste_id: id(),
                path: "/tmp/x".into(),
            },
            Request::PastePin {
                paste_id: id(),
                pinned: true,
            },
            Request::PasteSetExpiry {
                paste_id: id(),
                lifetime: PasteLifetime::Never,
            },
            Request::PasteDelete { paste_id: id() },
            Request::PasteSaveToVault {
                paste_id: id(),
                vault: None,
            },
            Request::GetPasteSettings,
            Request::SetPasteSettings {
                change: Default::default(),
            },
            Request::PasteSyncPause { seconds: 60 },
            Request::PasteReset,
            // The panel never gets pixels or text of a paste, nor types one (TM-R54).
            Request::PastePreview {
                paste_id: id(),
                reveal: false,
            },
            Request::PasteType {
                fill_id: 1,
                paste_id: id(),
            },
        ] {
            assert!(!tray_panel_may(&r), "{}", r.name());
            assert!(r.is_paste() && r.needs_unlock());
        }
    }

    #[test]
    fn loosened_rows_name_only_what_loosens() {
        let old = LockPolicy::default();
        let new = LockPolicy {
            idle_minutes: 60,
            mp_max_age_days: 7,
            on_screen_lock: false,
            on_suspend: true,
            clipboard_clear_seconds: 90,
        };
        let rows: Vec<_> = loosened_rows(&old, &new)
            .into_iter()
            .map(|r| (r.label, r.from, r.to))
            .collect();
        let row = |l: &str, f: &str, t: &str| (l.to_owned(), f.to_owned(), t.to_owned());
        assert_eq!(
            rows,
            [
                row("Lock after idle", "15 min", "1 h"),
                row("Lock when the screen locks", "on", "off"),
                row("Clear the clipboard after", "30 s", "1 min 30 s"),
            ]
        );
        // A pure tightening: no rows, and no confirmation.
        let tighter = LockPolicy {
            idle_minutes: 5,
            mp_max_age_days: 1,
            clipboard_clear_seconds: 10,
            ..old
        };
        assert!(loosened_rows(&old, &tighter).is_empty());
        let all = LockPolicy {
            idle_minutes: 90,
            mp_max_age_days: 14,
            on_screen_lock: false,
            on_suspend: false,
            clipboard_clear_seconds: 120,
        };
        let strict = LockPolicy {
            idle_minutes: 1,
            mp_max_age_days: 1,
            on_screen_lock: true,
            on_suspend: true,
            clipboard_clear_seconds: 5,
        };
        let labels: Vec<_> = loosened_rows(&strict, &all)
            .into_iter()
            .map(|r| format!("{}: {} → {}", r.label, r.from, r.to))
            .collect();
        assert_eq!(
            labels,
            [
                "Lock after idle: 1 min → 1 h 30 min",
                "Master password again after: 1 day → 14 days",
                "Lock when the screen locks: on → off",
                "Lock before suspend: on → off",
                "Clear the clipboard after: 5 s → 2 min",
            ]
        );
        assert_eq!(
            (keep_on_row().from, keep_on_row().to),
            ("off".into(), "on".into())
        );
        assert_eq!(keep_on_row().label, "Keep the keyring open until reboot");
        assert_eq!(
            (persist_on_row().from, persist_on_row().to),
            ("on".into(), "off".into())
        );
        assert_eq!(
            persist_on_row().label,
            "Require the master password after a restart"
        );
    }

    /// D64 with the PIN after a PIN unlock (orchestrator 2026-11-18): the typed master password
    /// logs in to the server for real before the seal, so the restart record is sealed now; with
    /// the server unreachable nothing is sealed and the reply says it follows at the next MP
    /// unlock. No login for a wrong PIN, a non-owner, no record for this boot, or without the
    /// PIN. "Confirm it's you" with the MP logs in only when a seal can follow (no record for
    /// this boot): with one (a D64 persistent record carries an older boot's marker) it doesn't.
    /// The fake stands in for the server: the real login (`mp_login_now`) needs a PIN unlock,
    /// i.e. the swtpm rig.
    #[tokio::test]
    async fn pin_session_logs_in_with_the_mp_before_sealing() {
        let start = |f: Arc<D64Fake>| {
            Daemon::new(
                FakeBackend {
                    drops: Arc::new(AtomicU64::new(0)),
                    mp_rows: Some(Arc::new(Mutex::new(Vec::new()))),
                    d64: Some(f),
                    keyless: false,
                },
                LockPolicy::default(),
                Arc::new(FakeClock(AtomicU64::new(1_000))),
            )
        };
        // The fake reports this unlock as a PIN unlock (`unlock_was_mp` = `mp_entered`, false)
        // whatever the daemon unlocked with.
        async fn pin_session(d: &Daemon<FakeBackend>) {
            d.handle(
                &peer(),
                Request::UnlockWithPassword {
                    master_password: SecretField::from_str_copy("right"),
                },
            )
            .await
            .unwrap();
        }
        let on_with_pin = || Request::SetSettings {
            quick_unlock_pin: Some(SecretField::from_str_copy("1234")),
            settings: Settings {
                quick_unlock_survives_restart: Some(true),
                ..Settings::default()
            },
        };
        let sealed = |r: Reply| match r {
            Reply::Settings(s) => s.quick_unlock_restart_record,
            other => panic!("{other:?}"),
        };

        // Refused before any login: a wrong PIN (the TPM check), a non-owner, no record.
        let f = Arc::new(D64Fake::default());
        let d = start(f.clone());
        pin_session(&d).await;
        assert!(!d.backend().unlock_was_mp(&d.vault().unwrap()));
        let wrong = Request::SetSettings {
            quick_unlock_pin: Some(SecretField::from_str_copy("9999")),
            settings: Settings {
                quick_unlock_survives_restart: Some(true),
                ..Settings::default()
            },
        };
        assert_eq!(
            d.handle(&peer(), wrong).await.unwrap_err().code,
            ErrorCode::WrongCredentials
        );
        assert!(!f.persist.load(Ordering::SeqCst), "nothing changed");
        assert_eq!(
            d.handle(&other_peer(), on_with_pin())
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        f.no_record.store(true, Ordering::SeqCst);
        assert_eq!(
            d.handle(&peer(), on_with_pin()).await.unwrap_err().code,
            ErrorCode::BadRequest
        );
        f.no_record.store(false, Ordering::SeqCst);
        assert_eq!(f.logins.load(Ordering::SeqCst), 0);

        // Server unreachable: the setting is on, nothing sealed, the reply says so.
        let r = d.handle(&peer(), on_with_pin()).await.unwrap();
        assert_eq!(sealed(r), Some(false));
        assert_eq!(f.logins.load(Ordering::SeqCst), 1);
        assert_eq!(f.seals.load(Ordering::SeqCst), 0);
        assert!(f.persist.load(Ordering::SeqCst));
        // "Seal now" (the setting already on, no restart record): the PIN alone, once the server
        // answers.
        f.login_ok.store(true, Ordering::SeqCst);
        let r = d.handle(&peer(), on_with_pin()).await.unwrap();
        assert_eq!(sealed(r), Some(true));
        assert_eq!(f.logins.load(Ordering::SeqCst), 2);
        // Sealed: a PIN with the setting is refused now.
        assert_eq!(
            d.handle(&peer(), on_with_pin()).await.unwrap_err().code,
            ErrorCode::BadRequest
        );

        // Reachable: logged in, then sealed persistent.
        let f = Arc::new(D64Fake::default());
        f.login_ok.store(true, Ordering::SeqCst);
        let d = start(f.clone());
        pin_session(&d).await;
        let r = d.handle(&peer(), on_with_pin()).await.unwrap();
        assert_eq!(sealed(r), Some(true));
        assert_eq!(f.logins.load(Ordering::SeqCst), 1);
        assert!(d.status().quick_unlock_restart_record);

        // No PIN with the switch: no login (a plain confirm stays local).
        let f = Arc::new(D64Fake::default());
        f.login_ok.store(true, Ordering::SeqCst);
        let d = start(f.clone());
        pin_session(&d).await;
        d.handle(
            &peer(),
            Request::SetSettings {
                quick_unlock_pin: None,
                settings: Settings {
                    quick_unlock_survives_restart: Some(true),
                    ..Settings::default()
                },
            },
        )
        .await
        .unwrap();
        assert_eq!(f.logins.load(Ordering::SeqCst), 0);

        // "Confirm it's you" with a record for this boot (e.g. a D64 persistent one): no login,
        // the server's marker stays the record's.
        let f = Arc::new(D64Fake::default());
        f.login_ok.store(true, Ordering::SeqCst);
        let d = start(f.clone());
        pin_session(&d).await;
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        assert_eq!(f.logins.load(Ordering::SeqCst), 0);

        // "Confirm it's you" with no record for this boot: the login ("Set PIN for this boot"
        // can then seal).
        let f = Arc::new(D64Fake::default());
        f.login_ok.store(true, Ordering::SeqCst);
        f.no_record.store(true, Ordering::SeqCst);
        let d = start(f.clone());
        pin_session(&d).await;
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        assert_eq!(f.logins.load(Ordering::SeqCst), 1);
        assert!(f.mp_entered.load(Ordering::SeqCst));
        // Once it is an MP entry, another confirm needs no login.
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        assert_eq!(f.logins.load(Ordering::SeqCst), 1);
    }

    /// L-Prompts2 14: a loosening `SetSettings` asks for the master password with one row per
    /// loosened field (not the tightened ones in the same request); a tightening asks nothing.
    #[tokio::test]
    async fn set_settings_sends_the_loosened_rows() {
        let clock = Arc::new(FakeClock(AtomicU64::new(1_000)));
        let rows = Arc::new(Mutex::new(Vec::new()));
        let d = Daemon::new(
            FakeBackend {
                drops: Arc::new(AtomicU64::new(0)),
                mp_rows: Some(rows.clone()),
                d64: None,
                keyless: false,
            },
            LockPolicy::default(),
            clock,
        );
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        let set = |p| Request::SetSettings {
            quick_unlock_pin: None,
            settings: Settings {
                lock: Some(p),
                ..Settings::default()
            },
        };
        // Idle 15 → 60 and suspend off loosen; MP age 14 → 7 and clipboard 30 → 20 tighten.
        let mixed = LockPolicy {
            idle_minutes: 60,
            mp_max_age_days: 7,
            on_screen_lock: true,
            on_suspend: false,
            clipboard_clear_seconds: 20,
        };
        d.handle(&peer(), set(mixed)).await.unwrap();
        let got: Vec<Vec<(String, String, String)>> = lock(&rows)
            .iter()
            .map(|v| {
                v.iter()
                    .map(|r| (r.label.clone(), r.from.clone(), r.to.clone()))
                    .collect()
            })
            .collect();
        let row = |l: &str, f: &str, t: &str| (l.to_owned(), f.to_owned(), t.to_owned());
        assert_eq!(
            got,
            [vec![
                row("Lock after idle", "15 min", "1 h"),
                row("Lock before suspend", "on", "off"),
            ]]
        );
        assert_eq!(d.policy(), mixed);
        // Tightening from there: no confirmation at all.
        let tighter = LockPolicy {
            idle_minutes: 10,
            on_suspend: true,
            ..mixed
        };
        d.handle(&peer(), set(tighter)).await.unwrap();
        assert_eq!(
            lock(&rows).len(),
            1,
            "a tightening asked for the master password"
        );
        assert_eq!(d.policy(), tighter);
    }

    #[tokio::test]
    async fn locked_requests_refused_then_unlock_lock_cycle() {
        let (d, clock, drops) = rig();
        let mut ev = d.subscribe();
        let e = d
            .handle(
                &peer(),
                Request::ListItems {
                    filter: Default::default(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Locked);
        let e = d
            .handle(
                &peer(),
                Request::QuickUnlock {
                    pin: SecretField::from_str_copy("1234"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::MasterPasswordRequired);
        let e = d
            .handle(
                &peer(),
                Request::UnlockWithPassword {
                    master_password: SecretField::from_str_copy("wrong"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::WrongCredentials);
        assert_eq!(d.status().state, SessionState::LockedPendingMp);

        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            d.handle(
                &peer(),
                Request::ListItems {
                    filter: Default::default()
                }
            )
            .await,
            Ok(Reply::Items(_))
        ));

        // Idle 15 min → lock, vault dropped.
        clock.0.fetch_add(15 * 60_000, Ordering::SeqCst);
        d.tick();
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert_eq!(d.status().state, SessionState::Locked);

        let mut saw_locked = false;
        while let Ok(e) = ev.try_recv() {
            saw_locked |= matches!(
                e,
                Event::Locked {
                    reason: LockReason::Idle
                }
            );
        }
        assert!(saw_locked);
    }

    /// Final review L3: the codes' own refreshes (`OtpList`, `Otp`) are no user activity, so an
    /// open Codes screen doesn't hold off the idle lock.
    #[tokio::test]
    async fn code_refreshes_do_not_hold_off_the_idle_lock() {
        let (d, clock, drops) = rig();
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        for _ in 0..3 {
            clock.0.fetch_add(4 * 60_000, Ordering::SeqCst);
            d.handle(&peer(), Request::OtpList).await.unwrap();
            d.handle(&peer(), Request::Otp { item: "x".into() })
                .await
                .unwrap();
            d.tick();
            assert_ne!(d.status().state, SessionState::Locked);
        }
        // 16 minutes since the unlock, the last real request: the 15-minute idle lock.
        clock.0.fetch_add(4 * 60_000, Ordering::SeqCst);
        d.tick();
        assert_eq!(d.status().state, SessionState::Locked);
        assert_eq!(drops.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn quick_unlock_with_prompt_answered_by_a_ui() {
        let (d, _clock, _drops) = rig();
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        d.lock(LockReason::ScreenLocked);
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let ui = tokio::spawn(async move {
            loop {
                if let Event::Prompt(p) = ev.recv().await.unwrap() {
                    d2.handle(
                        &peer(),
                        Request::AnswerPrompt {
                            prompt_id: p.prompt_id,
                            answer: PromptAnswer::Approve,
                        },
                    )
                    .await
                    .unwrap();
                    break;
                }
            }
            ev
        });
        d.handle(
            &peer(),
            Request::QuickUnlock {
                pin: SecretField::from_str_copy("1234"),
            },
        )
        .await
        .unwrap();
        let mut ev = ui.await.unwrap();
        assert_eq!(d.status().state, SessionState::Unlocked);
        // The answered prompt was closed on every UI.
        let mut closed = false;
        while let Ok(e) = ev.try_recv() {
            closed |= matches!(e, Event::PromptClosed { prompt_id: 1 });
        }
        assert!(closed, "answered prompt never closed");
        // A second answer to the same prompt finds nothing.
        let e = d
            .handle(
                &peer(),
                Request::AnswerPrompt {
                    prompt_id: 1,
                    answer: PromptAnswer::Deny,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn settings_need_unlock_and_validate() {
        let (d, _c, _dr) = rig();
        let bad = LockPolicy {
            mp_max_age_days: 30,
            ..LockPolicy::default()
        };
        let set = |p| Request::SetSettings {
            quick_unlock_pin: None,
            settings: Settings {
                lock: Some(p),
                ..Settings::default()
            },
        };
        assert_eq!(
            d.handle(&peer(), set(bad)).await.unwrap_err().code,
            ErrorCode::Locked
        );
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            d.handle(&peer(), set(bad)).await.unwrap_err().code,
            ErrorCode::BadRequest
        );
        let good = LockPolicy {
            idle_minutes: 5,
            ..LockPolicy::default()
        };
        d.handle(&peer(), set(good)).await.unwrap();
        assert_eq!(d.policy().idle_minutes, 5);
    }

    fn other_peer() -> PeerInfo {
        PeerInfo {
            uid: 0,
            pid: None,
            client: ClientKind::Desktop,
            conn_id: 2,
        }
    }

    /// Audit run 2, D105 (d): on a keyless account a connection that isn't the owner may not start
    /// a delayed action through the daemon (it would be sent with the session's `AuthKey`, with no
    /// touch and no prompt): `RevokeDevice` of another device and `AddSecurityKey` are refused.
    /// Signing out this device (D54) stays open, the owner connection keeps both, and a keyed
    /// account is unchanged (its step-up needs the touch).
    ///
    /// Review of the fixes: the refusal is the handler's own ([`refuse_keyless_start`] with the
    /// mode value the handler acts on, as `backend/account.rs` does), not a gate with a second
    /// read of the mode. The fake backend calls it the same way; who the owner is comes from the
    /// real [`Daemon`] and [`Prompter`].
    #[tokio::test]
    async fn audit2_keyless_starts_are_owner_only() {
        let other_device = || "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
        let requests = || {
            [
                Request::RevokeDevice {
                    device_id: other_device(),
                },
                Request::AddSecurityKey { label: "x".into() },
            ]
        };
        for keyless in [true, false] {
            let d = Daemon::new(
                FakeBackend {
                    drops: Arc::new(AtomicU64::new(0)),
                    mp_rows: None,
                    d64: None,
                    keyless,
                },
                LockPolicy::default(),
                Arc::new(FakeClock(AtomicU64::new(1_000))),
            );
            d.handle(
                &peer(),
                Request::UnlockWithPassword {
                    master_password: SecretField::from_str_copy("right"),
                },
            )
            .await
            .unwrap();
            assert_eq!(d.owner().map(|o| o.conn_id), Some(1));
            for r in requests() {
                let name = r.name();
                let res = d.handle(&other_peer(), r).await;
                if keyless {
                    assert_eq!(res.unwrap_err().code, ErrorCode::Unauthorized, "{name}");
                } else {
                    assert!(res.is_ok(), "{name} on a keyed account reaches the backend");
                }
            }
            // The owner connection reaches the backend either way.
            for r in requests() {
                d.handle(&peer(), r).await.unwrap();
            }
            // D54: any connection may sign this device out, by either request.
            d.handle(
                &other_peer(),
                Request::RevokeDevice {
                    device_id: FAKE_DEVICE.to_owned(),
                },
            )
            .await
            .unwrap();
            assert!(!is_owner_only_keyless(&Request::SignOutThisDevice));
            // Outside a request nothing vouches for the caller: a keyless start is refused.
            assert_eq!(
                refuse_keyless_start(true, d.prompter()).unwrap_err().code,
                ErrorCode::Unauthorized
            );
            refuse_keyless_start(false, d.prompter()).unwrap();
        }
    }

    /// Start at logon: without a port (Linux) Get says unsupported and Set is refused; with one,
    /// anyone may read it but only the owner connection may change it, and only while unlocked.
    #[tokio::test]
    async fn autostart_is_owner_only_and_absent_on_linux() {
        struct Port(std::sync::Mutex<bool>);
        impl AutostartPort for Port {
            fn get(&self) -> std::io::Result<bool> {
                Ok(*self.0.lock().unwrap())
            }
            fn set(&self, on: bool) -> std::io::Result<()> {
                *self.0.lock().unwrap() = on;
                Ok(())
            }
        }
        let autostart = |r: Reply| match r {
            Reply::Autostart { supported, on } => (supported, on),
            other => panic!("{other:?}"),
        };
        let (d, _clock, _drops) = rig();
        assert_eq!(
            autostart(d.handle(&peer(), Request::GetAutostart).await.unwrap()),
            (false, false)
        );
        assert_eq!(
            d.handle(&peer(), Request::SetAutostart { on: true })
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unsupported
        );

        let port = Arc::new(Port(std::sync::Mutex::new(false)));
        d.set_autostart(port.clone());
        // Locked: nobody is the owner, so nobody may change it; anyone may read it.
        assert_eq!(
            d.handle(&peer(), Request::SetAutostart { on: true })
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        assert_eq!(
            autostart(
                d.handle(&other_peer(), Request::GetAutostart)
                    .await
                    .unwrap()
            ),
            (true, false)
        );
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        // Another connection (a self-declared desktop) is refused.
        assert_eq!(
            d.handle(&other_peer(), Request::SetAutostart { on: true })
                .await
                .unwrap_err()
                .code,
            ErrorCode::Unauthorized
        );
        assert!(!*port.0.lock().unwrap());
        // The owner turns it on and off.
        assert_eq!(
            autostart(
                d.handle(&peer(), Request::SetAutostart { on: true })
                    .await
                    .unwrap()
            ),
            (true, true)
        );
        assert!(*port.0.lock().unwrap());
        assert_eq!(
            autostart(
                d.handle(&peer(), Request::SetAutostart { on: false })
                    .await
                    .unwrap()
            ),
            (true, false)
        );
    }

    /// DV3W review: SetAutostart across owner changes and from the non-owner client kinds.
    #[tokio::test]
    async fn dv3w_autostart_owner_changes_and_client_kinds() {
        struct Port(std::sync::Mutex<bool>);
        impl AutostartPort for Port {
            fn get(&self) -> std::io::Result<bool> {
                Ok(*self.0.lock().unwrap())
            }
            fn set(&self, on: bool) -> std::io::Result<()> {
                *self.0.lock().unwrap() = on;
                Ok(())
            }
        }
        let (d, _clock, _drops) = rig();
        let port = Arc::new(Port(std::sync::Mutex::new(false)));
        d.set_autostart(port.clone());
        let mp = || Request::UnlockWithPassword {
            master_password: SecretField::from_str_copy("right"),
        };
        let set = || Request::SetAutostart { on: true };
        let code = |r: Result<Reply, IpcError>| r.unwrap_err().code;
        let nm = PeerInfo {
            client: ClientKind::NativeMessaging,
            conn_id: new_conn_id(),
            ..peer()
        };
        let ov = overlay_peer(new_conn_id());
        let panel_claim = PeerInfo {
            client: ClientKind::TrayPanel,
            conn_id: new_conn_id(),
            ..peer()
        };
        // A unlocks, then a lock, then B unlocks: A is no longer the owner.
        d.handle(&peer(), mp()).await.unwrap();
        d.handle(&peer(), Request::Lock).await.unwrap();
        assert_eq!(
            code(d.handle(&peer(), set()).await),
            ErrorCode::Unauthorized,
            "locked"
        );
        d.handle(&other_peer(), mp()).await.unwrap();
        assert_eq!(
            code(d.handle(&peer(), set()).await),
            ErrorCode::Unauthorized,
            "old owner"
        );
        // Non-owner kinds, even if they try to unlock first.
        for p in [&nm, &ov, &panel_claim] {
            let _ = d.handle(p, mp()).await;
            assert_eq!(
                code(d.handle(p, set()).await),
                ErrorCode::Unauthorized,
                "{:?}",
                p.client
            );
        }
        assert!(!*port.0.lock().unwrap());
        // Owner disconnects: nobody may change it.
        d.disconnected(&other_peer());
        assert_eq!(
            code(d.handle(&other_peer(), set()).await),
            ErrorCode::Unauthorized
        );
        assert!(!*port.0.lock().unwrap());
    }

    #[tokio::test]
    async fn only_the_owner_connection_is_trusted() {
        let (d, clock, _drops) = rig();
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        assert_eq!(d.owner().map(|o| o.conn_id), Some(1));
        let reveal = || Request::RevealField {
            item: "x".into(),
            field: "password".into(),
        };
        // The owner reveals; another connection (even a self-declared desktop) is refused by a
        // backend that can't approve (fail closed).
        assert!(d.handle(&peer(), reveal()).await.is_ok());
        assert_eq!(
            d.handle(&other_peer(), reveal()).await.unwrap_err().code,
            ErrorCode::Unauthorized
        );
        // A purge from another connection needs the touch too (audit run 1): refused here.
        let delete = || Request::DeleteItem { item: "x".into() };
        assert_eq!(
            d.handle(&other_peer(), delete()).await.unwrap_err().code,
            ErrorCode::Unauthorized
        );
        assert!(d.handle(&peer(), delete()).await.is_ok());
        // Metadata is fine.
        assert!(
            d.handle(
                &other_peer(),
                Request::ListItems {
                    filter: Default::default()
                }
            )
            .await
            .is_ok()
        );
        // Weakening the lock needs the master password, which this backend can't check: refused.
        let looser = LockPolicy {
            idle_minutes: 60,
            ..LockPolicy::default()
        };
        let e = d
            .handle(
                &peer(),
                Request::SetSettings {
                    quick_unlock_pin: None,
                    settings: Settings {
                        lock: Some(looser),
                        ..Settings::default()
                    },
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthorized);
        assert_eq!(d.policy().idle_minutes, 15);
        // Only the owner's activity keeps the vault open.
        for _ in 0..14 {
            clock.0.fetch_add(60_000, Ordering::SeqCst);
            d.handle(&other_peer(), Request::ReportActivity)
                .await
                .unwrap();
            d.tick();
        }
        clock.0.fetch_add(60_000, Ordering::SeqCst);
        d.tick();
        assert_eq!(d.status().state, SessionState::Locked);
        assert!(d.owner().is_none(), "a lock drops the owner");
    }

    /// Phase 9: an approval with no UI calls the no-UI hook (Windows opens the vault window).
    #[tokio::test]
    async fn no_ui_hook_fires_when_an_approval_has_no_ui() {
        let (d, _clock, _drops) = rig();
        let calls = Arc::new(AtomicU64::new(0));
        let c = calls.clone();
        d.set_no_ui_hook(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        let e = d
            .prompter()
            .ask(
                PromptKind::ApproveSecretAccess {
                    app: "a".into(),
                    item_title: "b".into(),
                },
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unsupported);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn owner_disconnect_and_prompt_routing() {
        let (d, _clock, _drops) = rig();
        d.handle(
            &peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        // The owner is a CLI: module approvals (Desktop audience) have nobody to go to.
        let e = d
            .prompter()
            .ask(
                PromptKind::ApproveSecretAccess {
                    app: "a".into(),
                    item_title: "b".into(),
                },
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unsupported);
        d.disconnected(&peer());
        assert!(d.owner().is_none());
        // Typing the master password while unlocked makes a connection the owner, if the backend
        // can check it (this one can't).
        let e = d
            .handle(
                &other_peer(),
                Request::UnlockWithPassword {
                    master_password: SecretField::from_str_copy("right"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::BadRequest);
        assert!(d.owner().is_none());
    }

    // --- the prompt overlay ------------------------------------------------------------------

    /// One launch: connection id, stop signal.
    type Launch = (u64, watch::Receiver<bool>);

    /// Records launches; fails with `fail` when set.
    #[derive(Default)]
    struct FakeLauncher {
        launches: Mutex<Vec<Launch>>,
        fail: Mutex<Option<String>>,
    }
    impl OverlayLauncher for FakeLauncher {
        fn launch(&self, conn_id: u64, stop: watch::Receiver<bool>) -> Result<(), String> {
            if let Some(e) = lock(&self.fail).clone() {
                return Err(e);
            }
            lock(&self.launches).push((conn_id, stop));
            Ok(())
        }
    }
    impl FakeLauncher {
        fn count(&self) -> usize {
            lock(&self.launches).len()
        }
        fn last(&self) -> Launch {
            lock(&self.launches).last().cloned().unwrap()
        }
    }

    use pvault_native::ipc::server::new_conn_id;

    fn overlay_peer(conn_id: u64) -> PeerInfo {
        PeerInfo {
            uid: 0,
            pid: None,
            client: ClientKind::PromptOverlay,
            conn_id,
        }
    }

    fn desktop_owner(conn_id: u64) -> PeerInfo {
        PeerInfo {
            uid: 0,
            pid: None,
            client: ClientKind::Desktop,
            conn_id,
        }
    }

    /// A CLI peer with a real connection id (ids come from one process-wide counter, which the
    /// launcher uses too, so fixed ids could collide with an overlay's).
    fn cli_peer() -> PeerInfo {
        PeerInfo {
            conn_id: new_conn_id(),
            ..peer()
        }
    }

    fn approve_ss() -> PromptKind {
        PromptKind::ApproveSecretAccess {
            app: "synthetic app".into(),
            item_title: "Synthetic item".into(),
        }
    }

    async fn unlocked_with_launcher(
        owner: &PeerInfo,
    ) -> (Arc<Daemon<FakeBackend>>, Arc<FakeLauncher>) {
        let (d, _c, _dr) = rig();
        let l = Arc::new(FakeLauncher::default());
        d.set_overlay_launcher(l.clone());
        d.handle(
            owner,
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        (d, l)
    }

    /// The next prompt event.
    async fn next_prompt(ev: &mut broadcast::Receiver<Event>) -> Prompt {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), ev.recv())
                .await
                .expect("a prompt")
                .unwrap()
            {
                Event::Prompt(p) => return p,
                _ => continue,
            }
        }
    }

    #[tokio::test]
    async fn approvals_go_to_the_overlay_not_the_owner_window() {
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                Some(4242),
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let p = next_prompt(&mut ev).await;
        assert_eq!(l.count(), 1, "started on demand");
        let (conn, _stop) = l.last();
        assert_eq!(p.audience, PromptAudience::Connection(conn));
        assert_eq!(p.requester_pid, Some(4242));
        assert!(p.fallback_reason.is_none());
        assert_eq!(d.prompter().overlay_connection(), Some(conn));
        // The owner's window doesn't see it and can't answer it.
        assert!(!pvault_native::ipc::server::delivers_to(
            &Event::Prompt(p.clone()),
            owner.conn_id,
            ClientKind::Desktop
        ));
        let answer = |peer: PeerInfo, a| {
            let d = d.clone();
            async move {
                d.handle(
                    &peer,
                    Request::AnswerPrompt {
                        prompt_id: p.prompt_id,
                        answer: a,
                    },
                )
                .await
            }
        };
        assert_eq!(
            answer(owner.clone(), PromptAnswer::Approve)
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        // A client that only *says* it is the overlay (another connection) can't answer either.
        assert_eq!(
            answer(overlay_peer(conn + 1000), PromptAnswer::Deny)
                .await
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        answer(overlay_peer(conn), PromptAnswer::Deny)
            .await
            .unwrap();
        assert!(matches!(asked.await.unwrap(), Ok(PromptAnswer::Deny)));
        // The PIN of the same approval goes to the same overlay; no second start.
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                Some(4242),
                d2.prompter().ask(
                    PromptKind::SecurityKeyPin {
                        attempts_left: Some(8),
                        purpose: None,
                    },
                    Duration::from_secs(5),
                ),
            )
            .await
        });
        let p = next_prompt(&mut ev).await;
        assert_eq!(p.audience, PromptAudience::Connection(conn));
        assert_eq!(l.count(), 1);
        drop(asked);
    }

    #[tokio::test]
    async fn an_approval_is_updated_in_place_and_the_overlay_confirms_what_it_shows() {
        // D62: same prompt id, new content; only the audience may confirm, and the asker hears it.
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let (id_tx, id_rx) = oneshot::channel();
        let (shown_tx, mut shown_rx) = tokio::sync::mpsc::unbounded_channel();
        let held = tokio::spawn(async move {
            as_approval(Some(4242), async {
                let (handle, _answered, mut acks) = d2
                    .prompter()
                    .notice_shown(approve_ss(), Duration::from_secs(5))
                    .unwrap();
                id_tx.send(handle.id()).unwrap();
                while let Some(k) = acks.recv().await {
                    shown_tx.send(k).unwrap();
                }
            })
            .await
        });
        let first = next_prompt(&mut ev).await;
        assert_eq!(id_rx.await.unwrap(), first.prompt_id);
        let grown = PromptKind::ApproveSecretAccess {
            app: "synthetic app".into(),
            item_title: "read 2 items: Synthetic item, Other item".into(),
        };
        d.prompter().update(first.prompt_id, grown.clone());
        let again = next_prompt(&mut ev).await;
        assert_eq!(again.prompt_id, first.prompt_id, "same id: in place");
        assert_eq!(again.audience, first.audience);
        assert!(matches!(
            &again.kind,
            PromptKind::ApproveSecretAccess { item_title, .. } if item_title.starts_with("read 2")
        ));
        let (conn, _stop) = l.last();
        let shown = |peer: PeerInfo| {
            let d = d.clone();
            let kind = grown.clone();
            async move {
                d.handle(
                    &peer,
                    Request::PromptShown {
                        prompt_id: first.prompt_id,
                        kind,
                    },
                )
                .await
            }
        };
        // Outside the audience: not found, and nothing reaches the asker.
        assert_eq!(
            shown(owner.clone()).await.unwrap_err().code,
            ErrorCode::NotFound
        );
        shown(overlay_peer(conn)).await.unwrap();
        let k = shown_rx.recv().await.unwrap();
        assert!(matches!(
            k,
            PromptKind::ApproveSecretAccess { item_title, .. } if item_title.starts_with("read 2")
        ));
        assert!(shown_rx.try_recv().is_err());
        held.abort();
    }

    /// A key whose approval touch completes the assertion, says so, then waits for `go` before it
    /// returns (as if it were making an approval key with a second touch).
    struct SlowApprovalKeys {
        asserted: Mutex<Option<std::sync::mpsc::Sender<std::time::Instant>>>,
        go: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl crate::backend::SecurityKeys for SlowApprovalKeys {
        fn register(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, crate::backend::KeyError> {
            Err(crate::backend::KeyError::NoDevice)
        }
        fn assert(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, crate::backend::KeyError> {
            Err(crate::backend::KeyError::NoDevice)
        }
        fn approve_with_touch(
            &self,
            _: &crate::backend::TouchApproval,
            _: Option<&SecretString>,
        ) -> Result<crate::backend::TouchOutcome, crate::backend::KeyError> {
            let at = std::time::Instant::now();
            if let Some(tx) = lock(&self.asserted).take() {
                tx.send(at).unwrap();
            }
            lock(&self.go).recv().unwrap();
            Ok(crate::backend::TouchOutcome::Verified {
                server_credential_id: vec![1; 16],
                created: None,
                approved_at: Some(at),
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ack_after_the_approving_assertion_is_not_counted() {
        // D62 review: what a UI confirms after the touch (while the key still makes an approval
        // key) is timestamped after the touch the ceremony reports, so it never counts.
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let (asserted_tx, asserted_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let keys: Arc<dyn crate::backend::SecurityKeys> = Arc::new(SlowApprovalKeys {
            asserted: Mutex::new(Some(asserted_tx)),
            go: Mutex::new(go_rx),
        });
        let grown = PromptKind::ApproveSecretAccess {
            app: "synthetic app".into(),
            item_title: "read 2 items: Synthetic item, Other item".into(),
        };
        let (changes_tx, changes_rx) = watch::channel(0u32);
        let shown: Arc<Mutex<Vec<(u32, tokio::time::Instant)>>> = Arc::default();
        let touched: Arc<Mutex<Option<tokio::time::Instant>>> = Arc::default();
        let live = {
            let changes = changes_tx.subscribe();
            let grown = grown.clone();
            let shown = shown.clone();
            let touched = touched.clone();
            LivePrompt {
                changes: changes_rx,
                render: Box::new(move || match *changes.borrow() {
                    0 => (0, approve_ss()),
                    r => (r, grown.clone()),
                }),
                shown: Box::new(move |r| lock(&shown).push((r, tokio::time::Instant::now()))),
                touched: Box::new(move |at| *lock(&touched) = Some(at)),
            }
        };
        let d2 = d.clone();
        let run = tokio::spawn(async move {
            as_approval(
                Some(4242),
                crate::backend::ceremony::approve_with_touch(
                    &keys,
                    d2.prompter(),
                    &mut crate::backend::fingerprint::Finger::none(),
                    approve_ss(),
                    Some(live),
                    vec![vec![1; 16]],
                    Vec::new(),
                ),
            )
            .await
        });
        let first = next_prompt(&mut ev).await;
        // A request joins while the touch is pending: the prompt grows in place.
        changes_tx.send_replace(1);
        let again = next_prompt(&mut ev).await;
        assert_eq!(again.prompt_id, first.prompt_id);
        // The touch: the approving assertion completes; the key keeps working.
        let asserted = tokio::task::spawn_blocking(move || asserted_rx.recv().unwrap())
            .await
            .unwrap();
        let (conn, _stop) = l.last();
        d.handle(
            &overlay_peer(conn),
            Request::PromptShown {
                prompt_id: first.prompt_id,
                kind: grown,
            },
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        go_tx.send(()).unwrap();
        run.await.unwrap().unwrap();
        let touched = lock(&touched).expect("the touch is reported");
        assert_eq!(touched, tokio::time::Instant::from_std(asserted));
        // Handled (if at all) only after the assertion: never before the reported touch.
        for (rev, at) in lock(&shown).iter() {
            assert!(*at > touched, "revision {rev} confirmed before the touch");
        }
    }

    /// A platform that asks the PIN itself (Windows' webauthn.dll dialog): the seam must get an
    /// empty PIN, and only after `PinRequired` the UV path (`Some`).
    struct PlatformPinKeys;
    impl crate::backend::SecurityKeys for PlatformPinKeys {
        fn register(
            &self,
            _: &serde_json::Value,
            _: &str,
            pin: &SecretString,
        ) -> Result<serde_json::Value, crate::backend::KeyError> {
            assert!(pin.is_empty(), "the daemon must not collect a PIN here");
            Ok(serde_json::json!({"registered": true}))
        }
        fn assert(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, crate::backend::KeyError> {
            Err(crate::backend::KeyError::NoDevice)
        }
        fn approve_with_touch(
            &self,
            _: &crate::backend::TouchApproval,
            pin: Option<&SecretString>,
        ) -> Result<crate::backend::TouchOutcome, crate::backend::KeyError> {
            match pin {
                None => Err(crate::backend::KeyError::PinRequired),
                Some(p) => {
                    assert!(p.is_empty());
                    Ok(crate::backend::TouchOutcome::Verified {
                        server_credential_id: vec![1; 16],
                        created: None,
                        approved_at: None,
                    })
                }
            }
        }
        fn pin_retries(&self) -> Result<Option<u8>, crate::backend::KeyError> {
            panic!("no PIN retries are asked when the platform collects the PIN")
        }
        fn platform_collects_pin(&self) -> bool {
            true
        }
    }

    /// Every prompt event left in `ev`.
    fn drain_prompts(ev: &mut broadcast::Receiver<Event>) -> Vec<PromptKind> {
        let mut out = Vec::new();
        while let Ok(e) = ev.try_recv() {
            if let Event::Prompt(p) = e {
                out.push(p.kind);
            }
        }
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_platform_pin_dialog_means_no_daemon_pin_prompt() {
        let owner = desktop_owner(new_conn_id());
        let (d, _l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let keys: Arc<dyn crate::backend::SecurityKeys> = Arc::new(PlatformPinKeys);
        let approved = as_approval(
            Some(4242),
            crate::backend::ceremony::approve_with_touch(
                &keys,
                d.prompter(),
                &mut crate::backend::fingerprint::Finger::none(),
                approve_ss(),
                None,
                vec![vec![1; 16]],
                Vec::new(),
            ),
        )
        .await
        .unwrap();
        assert!(matches!(
            approved,
            crate::backend::ceremony::Approved::Touch(
                crate::backend::TouchOutcome::Verified { .. },
                _
            )
        ));
        let r =
            crate::backend::ceremony::register(&keys, d.prompter(), &serde_json::json!({}), "test")
                .await
                .unwrap();
        assert_eq!(r["registered"], true);
        let kinds = drain_prompts(&mut ev);
        assert!(!kinds.is_empty());
        assert!(
            !kinds.iter().any(|k| matches!(
                k,
                PromptKind::SecurityKeyPin { .. } | PromptKind::PinRetriesLow { .. }
            )),
            "{kinds:?}"
        );
    }

    /// No key plugged in until `plugged` is set; then a fresh device's first approval: the PIN,
    /// then a touch.
    #[derive(Default)]
    struct LateKeys {
        plugged: std::sync::atomic::AtomicBool,
    }
    impl LateKeys {
        fn in_(&self) -> bool {
            self.plugged.load(std::sync::atomic::Ordering::SeqCst)
        }
    }
    impl crate::backend::SecurityKeys for LateKeys {
        fn register(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, crate::backend::KeyError> {
            Err(crate::backend::KeyError::NoDevice)
        }
        fn assert(
            &self,
            _: &serde_json::Value,
            _: &str,
            _: &SecretString,
        ) -> Result<serde_json::Value, crate::backend::KeyError> {
            Err(crate::backend::KeyError::NoDevice)
        }
        fn approve_with_touch(
            &self,
            _: &crate::backend::TouchApproval,
            pin: Option<&SecretString>,
        ) -> Result<crate::backend::TouchOutcome, crate::backend::KeyError> {
            match (self.in_(), pin) {
                (false, _) => Err(crate::backend::KeyError::NoDevice),
                (true, None) => Err(crate::backend::KeyError::PinRequired),
                (true, Some(p)) => {
                    assert_eq!(p.expose_secret(), "123456");
                    Ok(crate::backend::TouchOutcome::Verified {
                        server_credential_id: vec![1; 16],
                        created: None,
                        approved_at: None,
                    })
                }
            }
        }
        fn pin_retries(&self) -> Result<Option<u8>, crate::backend::KeyError> {
            if self.in_() {
                Ok(Some(8))
            } else {
                Err(crate::backend::KeyError::NoDevice)
            }
        }
        fn key_present(&self) -> Option<bool> {
            Some(self.in_())
        }
    }

    /// Owner report 2026-11-24: an approval with no key plugged in failed at once ("no security
    /// key found") right after the D61 unlock. Now the prompt says "insert your key" and waits;
    /// plugging one in clears the note, then the PIN and the touch approve as usual.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_approval_waits_for_a_key_to_be_plugged_in() {
        let owner = desktop_owner(new_conn_id());
        let (d, _l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let late = Arc::new(LateKeys::default());
        let keys: Arc<dyn crate::backend::SecurityKeys> = late.clone();
        let d2 = d.clone();
        let task = tokio::spawn(async move {
            as_approval(
                Some(4242),
                crate::backend::ceremony::approve_with_touch(
                    &keys,
                    d2.prompter(),
                    &mut crate::backend::fingerprint::Finger::none(),
                    approve_ss(),
                    None,
                    vec![vec![1; 16]],
                    Vec::new(),
                ),
            )
            .await
        });
        let first = next_prompt(&mut ev).await;
        assert!(matches!(first.kind, PromptKind::ApproveSecretAccess { .. }));
        assert!(!first.key_missing);
        let missing = next_prompt(&mut ev).await;
        assert_eq!(
            missing.prompt_id, first.prompt_id,
            "the same prompt, updated"
        );
        assert!(missing.key_missing);
        assert_eq!(missing.kind, first.kind, "what is asked is unchanged");
        // Still waiting: several looks later, nothing failed.
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(!task.is_finished(), "the approval keeps waiting for a key");
        late.plugged
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let found = next_prompt(&mut ev).await;
        assert_eq!(found.prompt_id, first.prompt_id);
        assert!(!found.key_missing);
        // The key needs its PIN (no approval key yet): the PIN prompt, then the touch.
        let pin_prompt = loop {
            let p = next_prompt(&mut ev).await;
            if matches!(p.kind, PromptKind::SecurityKeyPin { .. }) {
                break p;
            }
        };
        let conn = match pin_prompt.audience {
            PromptAudience::Connection(c) | PromptAudience::Pair(_, c) => c,
            a => panic!("{a:?}"),
        };
        answer(
            &d,
            conn,
            pin_prompt.prompt_id,
            PromptAnswer::Secret(SecretField::from_str_copy("123456")),
        )
        .await;
        let approved = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            approved,
            crate::backend::ceremony::Approved::Touch(
                crate::backend::TouchOutcome::Verified { .. },
                _
            )
        ));
    }

    /// With no key at all, a round ends as one nobody touched in (`Timeout`), so the Secret
    /// Service asks again instead of refusing.
    #[tokio::test(start_paused = true)]
    async fn no_key_for_a_whole_round_is_a_timeout_not_a_refusal() {
        let owner = desktop_owner(new_conn_id());
        let (d, _l) = unlocked_with_launcher(&owner).await;
        let keys: Arc<dyn crate::backend::SecurityKeys> = Arc::new(LateKeys::default());
        let e = as_approval(
            Some(4242),
            crate::backend::ceremony::approve_with_touch(
                &keys,
                d.prompter(),
                &mut crate::backend::fingerprint::Finger::none(),
                approve_ss(),
                None,
                vec![vec![1; 16]],
                Vec::new(),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, ErrorCode::Timeout, "{e:?}");
    }

    #[tokio::test]
    async fn the_overlay_is_not_an_owner_and_asks_for_nothing() {
        let owner = cli_peer();
        let (d, l) = unlocked_with_launcher(&owner).await;
        let ov = overlay_peer(new_conn_id());
        for r in [
            Request::RevealField {
                item: "x".into(),
                field: "password".into(),
            },
            Request::ListItems {
                filter: Default::default(),
            },
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
            Request::Lock,
            Request::ReportActivity,
        ] {
            assert_eq!(
                d.handle(&ov, r).await.unwrap_err().code,
                ErrorCode::Unauthorized
            );
        }
        assert_eq!(d.owner().map(|o| o.conn_id), Some(owner.conn_id));
        assert!(matches!(
            d.handle(&ov, Request::Status).await,
            Ok(Reply::Status(_))
        ));
        assert_eq!(l.count(), 0);
    }

    #[tokio::test]
    async fn without_an_overlay_approvals_fall_back_to_the_window_and_say_why() {
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        *lock(&l.fail) = Some("no Wayland session (synthetic)".into());
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                None,
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let p = next_prompt(&mut ev).await;
        assert_eq!(p.audience, PromptAudience::Connection(owner.conn_id));
        assert_eq!(
            p.fallback_reason.as_deref(),
            Some("no Wayland session (synthetic)")
        );
        d.handle(
            &owner,
            Request::AnswerPrompt {
                prompt_id: p.prompt_id,
                answer: PromptAnswer::Deny,
            },
        )
        .await
        .unwrap();
        assert!(asked.await.unwrap().is_ok());
        // Neither an overlay nor a desktop owner: the approval fails at once, with the reason.
        d.disconnected(&owner);
        let e = d
            .prompter()
            .ask(approve_ss(), Duration::from_secs(5))
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unsupported);
        assert!(e.message.contains("synthetic"), "{}", e.message);
    }

    #[tokio::test]
    async fn approvals_work_with_the_window_closed() {
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        // The owner closes the vault window; the vault stays unlocked.
        d.disconnected(&owner);
        assert!(d.owner().is_none());
        assert_eq!(d.status().state, SessionState::Unlocked);
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                Some(9),
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let p = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        assert_eq!(p.audience, PromptAudience::Connection(conn));
        d.handle(
            &overlay_peer(conn),
            Request::AnswerPrompt {
                prompt_id: p.prompt_id,
                answer: PromptAnswer::Cancel,
            },
        )
        .await
        .unwrap();
        assert!(matches!(asked.await.unwrap(), Ok(PromptAnswer::Cancel)));
    }

    #[tokio::test]
    async fn release_approvals_go_to_the_requester_and_the_overlay() {
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        let (req, filler) = (new_conn_id(), new_conn_id());
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            REQUEST_CONN
                .scope(
                    req,
                    as_approval(
                        Some(31),
                        with_audience(
                            PromptAudience::All,
                            d2.prompter().ask(
                                PromptKind::ApproveRelease {
                                    what: "the password".into(),
                                    item_title: "Synthetic".into(),
                                    requester: "a command line".into(),
                                },
                                Duration::from_secs(5),
                            ),
                        ),
                    ),
                )
                .await
        });
        let p = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        assert_eq!(p.requester_pid, Some(31));
        assert_eq!(p.audience, PromptAudience::Pair(req, conn));
        drop(asked);
        // The fill (no approval scope) still goes to the requester and the owner.
        let d2 = d.clone();
        let fill = tokio::spawn(async move {
            REQUEST_CONN
                .scope(
                    filler,
                    with_audience(
                        PromptAudience::All,
                        d2.prompter().ask(
                            PromptKind::TouchSecurityKey {
                                purpose: "fill".into(),
                                several_keys: false,
                            },
                            Duration::from_secs(5),
                        ),
                    ),
                )
                .await
        });
        let p = next_prompt(&mut ev).await;
        assert_eq!(p.audience, PromptAudience::Pair(filler, owner.conn_id));
        drop(fill);
    }

    /// IP-9 review H1: the device's PIN is asked in the overlay alone, even inside a release
    /// approval for a requester (which would otherwise see it too); without an overlay, nowhere.
    #[tokio::test]
    async fn pin_prompts_go_to_the_overlay_alone() {
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        let req = new_conn_id();
        let verify = || PromptKind::VerifyUser {
            purpose: "approve a new sign-in (synthetic)".into(),
            method: PromptUnlockMethod::QuickUnlockPin,
            attempts_left: None,
            error: None,
        };
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            REQUEST_CONN
                .scope(
                    req,
                    as_approval(
                        Some(31),
                        with_audience(
                            PromptAudience::All,
                            d2.prompter().ask_overlay(verify(), Duration::from_secs(5)),
                        ),
                    ),
                )
                .await
        });
        let p = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        assert_eq!(p.audience, PromptAudience::Connection(conn));
        // Nobody else may answer it.
        let e = d
            .handle(
                &owner,
                Request::AnswerPrompt {
                    prompt_id: p.prompt_id,
                    answer: PromptAnswer::Cancel,
                },
            )
            .await;
        assert!(e.is_err(), "{e:?}");
        // The overlay ends and can't start again: refused, never the window.
        *lock(&l.fail) = Some("no Wayland session (synthetic)".into());
        d.prompter().overlay_ended(conn);
        assert!(asked.await.unwrap().is_err());
        let e = REQUEST_CONN
            .scope(
                req,
                d.prompter().ask_overlay(verify(), Duration::from_secs(5)),
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unsupported);
    }

    #[tokio::test]
    async fn a_crashed_overlay_hands_its_prompts_to_the_window_then_backs_off() {
        let owner = desktop_owner(new_conn_id());
        let (d, l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                None,
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let first = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        d.prompter().overlay_ended(conn);
        let moved = next_prompt(&mut ev).await;
        assert_eq!(moved.prompt_id, first.prompt_id);
        assert_eq!(moved.audience, PromptAudience::Connection(owner.conn_id));
        assert!(moved.fallback_reason.is_some());
        d.handle(
            &owner,
            Request::AnswerPrompt {
                prompt_id: moved.prompt_id,
                answer: PromptAnswer::Deny,
            },
        )
        .await
        .unwrap();
        assert!(asked.await.unwrap().is_ok());
        // No new start while backing off: straight to the window.
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                None,
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let p = next_prompt(&mut ev).await;
        assert_eq!(l.count(), 1);
        assert_eq!(p.audience, PromptAudience::Connection(owner.conn_id));
        drop(asked);
    }

    #[tokio::test]
    async fn a_crashed_overlay_without_a_window_cancels_the_approval() {
        let owner = cli_peer();
        let (d, l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                None,
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let _ = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        d.prompter().overlay_ended(conn);
        assert_eq!(asked.await.unwrap().unwrap_err().code, ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn the_overlay_closes_when_idle_and_on_lock() {
        let owner = cli_peer();
        let (d, l) = unlocked_with_launcher(&owner).await;
        let mut ev = d.subscribe();
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                None,
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let p = next_prompt(&mut ev).await;
        let (conn, mut stop) = l.last();
        d.handle(
            &overlay_peer(conn),
            Request::AnswerPrompt {
                prompt_id: p.prompt_id,
                answer: PromptAnswer::Deny,
            },
        )
        .await
        .unwrap();
        asked.await.unwrap().unwrap();
        assert!(!*stop.borrow());
        tokio::time::timeout(OVERLAY_GRACE * 3, stop.wait_for(|s| *s))
            .await
            .expect("closed after the grace time")
            .unwrap();
        assert_eq!(d.prompter().overlay_connection(), None);
        d.prompter().overlay_ended(conn);
        // A new approval starts a new overlay; a lock closes it at once (and the prompt).
        let d2 = d.clone();
        let asked = tokio::spawn(async move {
            as_approval(
                None,
                d2.prompter().ask(approve_ss(), Duration::from_secs(5)),
            )
            .await
        });
        let _ = next_prompt(&mut ev).await;
        assert_eq!(l.count(), 2);
        let (_, stop) = l.last();
        d.lock(LockReason::User);
        assert!(*stop.borrow());
        assert_eq!(asked.await.unwrap().unwrap_err().code, ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn not_wired_backend_says_so() {
        let d = Daemon::new(NotWired, LockPolicy::default(), Arc::new(BootClock));
        assert_eq!(d.status().state, SessionState::NoAccount);
        let e = d
            .handle(
                &peer(),
                Request::SignupStart {
                    software_key: false,
                    setup_token: SecretField::from_str_copy("t"),
                    username: "u".into(),
                    master_password: SecretField::from_str_copy("m"),
                    device_name: String::new(),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotImplemented);
    }

    // --- D61: unlock from the approval prompt ------------------------------------------------

    /// A daemon unlocked once with the MP by `owner`, then locked (PIN allowed), with a launcher.
    async fn locked_with_launcher() -> (Arc<Daemon<FakeBackend>>, Arc<FakeLauncher>) {
        let (d, l) = unlocked_with_launcher(&cli_peer()).await;
        d.lock(LockReason::User);
        assert_eq!(d.status().state, SessionState::Locked);
        (d, l)
    }

    fn ask(app: &str) -> UnlockAsk {
        UnlockAsk {
            requester: app.into(),
            wants: "to read keyring secrets".into(),
            unverified: None,
        }
    }

    /// Review I2: while an unlock runs (the vault window's, here waiting for its touch), a waiting
    /// app raises no unlock prompt; it waits for that unlock.
    #[tokio::test]
    async fn no_unlock_prompt_while_an_unlock_runs() {
        let (d, l) = locked_with_launcher().await;
        let mut ev = d.subscribe();
        let window = desktop_owner(new_conn_id());
        let d2 = d.clone();
        let w2 = window.clone();
        let unlocking = tokio::spawn(async move {
            d2.handle(
                &w2,
                Request::QuickUnlock {
                    pin: SecretField::from_str_copy("1234"),
                },
            )
            .await
        });
        let touch = next_prompt(&mut ev).await;
        assert_eq!(d.status().state, SessionState::Unlocking);
        let (fb, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        assert!(lock(&d.unlock_gate).active.is_none());
        assert_eq!(fb.load(Ordering::SeqCst), 0);
        let _ = l;
        d.handle(
            &window,
            Request::AnswerPrompt {
                prompt_id: touch.prompt_id,
                answer: PromptAnswer::Approve,
            },
        )
        .await
        .unwrap();
        unlocking.await.unwrap().unwrap();
        assert_eq!(d.owner().map(|o| o.conn_id), Some(window.conn_id));
    }

    fn counter() -> (Arc<AtomicU64>, unlock_prompt::Fallback) {
        let n = Arc::new(AtomicU64::new(0));
        let m = n.clone();
        (
            n,
            Box::new(move || {
                m.fetch_add(1, Ordering::SeqCst);
            }),
        )
    }

    fn unlock_fields(p: &Prompt) -> (PromptUnlockMethod, u32, bool, u32) {
        match &p.kind {
            PromptKind::UnlockVault {
                method,
                waiting,
                wrong,
                failed,
                ..
            } => (*method, *waiting, *wrong, *failed),
            k => panic!("not an unlock prompt: {k:?}"),
        }
    }

    async fn answer(d: &Daemon<FakeBackend>, conn: u64, id: u64, a: PromptAnswer) {
        d.handle(
            &overlay_peer(conn),
            Request::AnswerPrompt {
                prompt_id: id,
                answer: a,
            },
        )
        .await
        .unwrap();
    }

    fn pin(s: &str) -> PromptAnswer {
        PromptAnswer::Unlock {
            method: PromptUnlockMethod::QuickUnlockPin,
            secret: SecretField::from_str_copy(s),
            quick_unlock_pin: None,
        }
    }

    /// Locked + an app waits → one UnlockVault prompt in the overlay (PIN offered); more apps
    /// only bump its count; a wrong PIN shows in the same prompt; the right PIN unlocks with
    /// **no owner**, and the prompt closes.
    #[tokio::test]
    async fn the_prompt_unlocks_with_the_pin_and_leaves_no_owner() {
        let (d, l) = locked_with_launcher().await;
        let mut ev = d.subscribe();
        let (fb, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        let p = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        assert_eq!(
            p.audience,
            PromptAudience::Connection(conn),
            "the overlay only"
        );
        assert_eq!(
            unlock_fields(&p),
            (PromptUnlockMethod::QuickUnlockPin, 1, false, 0)
        );
        // Two more apps (one twice): one prompt, updated in place.
        let (_, f2) = counter();
        d.unlock_needed(ask("ssh (git)"), f2);
        let (_, f3) = counter();
        d.unlock_needed(ask("ssh (git)"), f3);
        let p2 = next_prompt(&mut ev).await;
        assert_eq!(p2.prompt_id, p.prompt_id);
        assert_eq!(unlock_fields(&p2).1, 2);
        // Only the overlay may answer it.
        let e = d
            .handle(
                &cli_peer(),
                Request::AnswerPrompt {
                    prompt_id: p.prompt_id,
                    answer: pin("1234"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::NotFound);
        // A click approves nothing.
        answer(&d, conn, p.prompt_id, PromptAnswer::Approve).await;
        // A wrong PIN (the fake asks a touch first; the overlay "touches").
        answer(&d, conn, p.prompt_id, pin("0000")).await;
        let touch = next_prompt(&mut ev).await;
        assert!(matches!(touch.kind, PromptKind::TouchSecurityKey { .. }));
        answer(&d, conn, touch.prompt_id, PromptAnswer::Approve).await;
        let p3 = loop {
            let q = next_prompt(&mut ev).await;
            if q.prompt_id == p.prompt_id && unlock_fields(&q).3 > 0 {
                break q;
            }
        };
        assert_eq!(p3.prompt_id, p.prompt_id);
        let (_, _, wrong, failed) = unlock_fields(&p3);
        assert!(wrong && failed == 1);
        assert!(d.vault().is_none());
        // The right PIN.
        answer(&d, conn, p.prompt_id, pin("1234")).await;
        let touch = next_prompt(&mut ev).await;
        answer(&d, conn, touch.prompt_id, PromptAnswer::Approve).await;
        for _ in 0..200 {
            if d.vault().is_some() && lock(&d.unlock_gate).active.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(d.vault().is_some(), "unlocked");
        assert!(d.owner().is_none(), "the prompt never makes an owner");
        assert!(lock(&d.unlock_gate).active.is_none(), "prompt closed");
        assert_eq!(fb.load(Ordering::SeqCst), 0, "no nudge");
        // Unlocked: further waits raise nothing.
        let (fb, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        assert!(lock(&d.unlock_gate).active.is_none());
        assert_eq!(fb.load(Ordering::SeqCst), 0);
    }

    /// Esc: no unlock, the apps keep waiting, the same app doesn't re-pop it for a while (no
    /// storm), another app may; a lock closes an open prompt cleanly.
    #[tokio::test(start_paused = true)]
    async fn a_cancel_doesnt_unlock_and_doesnt_re_pop_at_once() {
        let (d, l) = locked_with_launcher().await;
        let mut ev = d.subscribe();
        let (_, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        let p = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        answer(&d, conn, p.prompt_id, PromptAnswer::Cancel).await;
        for _ in 0..100 {
            if lock(&d.unlock_gate).active.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(lock(&d.unlock_gate).active.is_none());
        assert!(d.vault().is_none(), "no unlock");
        for _ in 0..20 {
            let (fb, f) = counter();
            d.unlock_needed(ask("msedge"), f);
            assert!(lock(&d.unlock_gate).active.is_none(), "no re-pop storm");
            assert_eq!(fb.load(Ordering::SeqCst), 0, "and no nudge either");
        }
        // Another app may ask.
        let (_, f) = counter();
        d.unlock_needed(ask("ssh"), f);
        let p = next_prompt(&mut ev).await;
        assert!(matches!(p.kind, PromptKind::UnlockVault { .. }));
        // A lock while it is up closes it; no fallback.
        d.lock(LockReason::ScreenLocked);
        for _ in 0..100 {
            if lock(&d.unlock_gate).active.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(lock(&d.unlock_gate).active.is_none());
        // After the hold-off the first app may raise it again.
        tokio::time::sleep(unlock_prompt::REPOP_AFTER).await;
        let (_, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        assert!(lock(&d.unlock_gate).active.is_some());
    }

    fn d64_daemon(f: Arc<D64Fake>) -> Arc<Daemon<FakeBackend>> {
        Arc::new(Daemon::new(
            FakeBackend {
                drops: Arc::new(AtomicU64::new(0)),
                mp_rows: None,
                d64: Some(f),
                keyless: false,
            },
            LockPolicy::default(),
            Arc::new(FakeClock(AtomicU64::new(1_000))),
        ))
    }

    /// Owner bug 2026-11-18: a D64 record sealed a day before a reboot, the daemon starting a
    /// second into the boot (boottime clock). The PIN is offered, not the master password.
    #[tokio::test]
    async fn a_d64_record_of_an_earlier_boot_offers_the_pin_at_start() {
        let f = Arc::new(D64Fake::default());
        f.persist.store(true, Ordering::SeqCst);
        f.sealed_persistent.store(true, Ordering::SeqCst);
        f.resume_age.store(24 * 3_600_000, Ordering::SeqCst);
        let d = d64_daemon(f);
        let s = d.status();
        assert_eq!(
            s.state,
            SessionState::Locked,
            "the PIN works after a restart"
        );
        assert!(s.quick_unlock_available && !s.quick_unlock_pin_wanted);
        assert_eq!(s.mp_required_in_seconds, Some(13 * 86_400));
        assert_eq!(d.prompt_method(), PromptUnlockMethod::QuickUnlockPin);
    }

    /// Owner bug 2026-11-18: the PIN refused because the record went (the server's
    /// `mp_required`) switches the prompt to the master password **with** the PIN field, so that
    /// unlock seals a new record.
    #[tokio::test]
    async fn a_refused_pin_switches_the_prompt_to_mp_and_pin() {
        let f = Arc::new(D64Fake::default());
        f.persist.store(true, Ordering::SeqCst);
        f.sealed_persistent.store(true, Ordering::SeqCst);
        f.mp_entered.store(true, Ordering::SeqCst);
        let d = d64_daemon(f.clone());
        let l = Arc::new(FakeLauncher::default());
        d.set_overlay_launcher(l.clone());
        d.handle(
            &cli_peer(),
            Request::UnlockWithPassword {
                master_password: SecretField::from_str_copy("right"),
            },
        )
        .await
        .unwrap();
        d.lock(LockReason::User);
        assert_eq!(d.status().state, SessionState::Locked);
        f.pin_refused.store(true, Ordering::SeqCst);
        let mut ev = d.subscribe();
        let (_, fb) = counter();
        d.unlock_needed(ask("twig"), fb);
        let p = next_prompt(&mut ev).await;
        let offer = |p: &Prompt| match &p.kind {
            PromptKind::UnlockVault {
                offer_quick_pin,
                quick_pin_survives_restart,
                ..
            } => (*offer_quick_pin, *quick_pin_survives_restart),
            k => panic!("{k:?}"),
        };
        assert_eq!(unlock_fields(&p).0, PromptUnlockMethod::QuickUnlockPin);
        assert_eq!(offer(&p), (false, true));
        let (conn, _) = l.last();
        answer(&d, conn, p.prompt_id, pin("1234")).await;
        let p2 = next_prompt(&mut ev).await;
        assert_eq!(unlock_fields(&p2).0, PromptUnlockMethod::MasterPassword);
        assert_eq!(offer(&p2), (true, true), "the PIN field comes with the MP");
        answer(
            &d,
            conn,
            p.prompt_id,
            PromptAnswer::Unlock {
                method: PromptUnlockMethod::MasterPassword,
                secret: SecretField::from_str_copy("right"),
                quick_unlock_pin: Some(SecretField::from_str_copy("1234")),
            },
        )
        .await;
        for _ in 0..200 {
            if f.seals.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(d.vault().is_some());
        assert_eq!(
            f.seals.load(Ordering::SeqCst),
            1,
            "a new record from that MP entry"
        );
    }

    /// The master password when the PIN isn't taken; MP-required updates switch the method.
    #[tokio::test]
    async fn the_prompt_offers_the_master_password_when_only_it_will_do() {
        let (d, _c, _dr) = rig();
        let l = Arc::new(FakeLauncher::default());
        d.set_overlay_launcher(l.clone());
        assert_eq!(d.status().state, SessionState::LockedPendingMp);
        let mut ev = d.subscribe();
        let (_, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        let p = next_prompt(&mut ev).await;
        assert_eq!(unlock_fields(&p).0, PromptUnlockMethod::MasterPassword);
        let (conn, _) = l.last();
        // A PIN anyway: MP required, shown in the prompt.
        answer(&d, conn, p.prompt_id, pin("1234")).await;
        let p2 = next_prompt(&mut ev).await;
        let PromptKind::UnlockVault {
            method,
            error,
            wrong,
            ..
        } = &p2.kind
        else {
            panic!()
        };
        assert_eq!(*method, PromptUnlockMethod::MasterPassword);
        assert!(!wrong);
        assert_eq!(error.as_deref(), Some(unlock_prompt::MP_NEEDED));
        answer(
            &d,
            conn,
            p.prompt_id,
            PromptAnswer::Unlock {
                method: PromptUnlockMethod::MasterPassword,
                secret: SecretField::from_str_copy("right"),
                quick_unlock_pin: None,
            },
        )
        .await;
        for _ in 0..200 {
            if d.vault().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(d.vault().is_some());
        assert!(d.owner().is_none());
    }

    /// No prompt window (no launcher, it can't start, or it goes away): the nudge instead.
    #[tokio::test]
    async fn without_the_prompt_window_the_nudge_runs() {
        // No launcher.
        let (d, _c, _dr) = rig();
        let (fb, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        assert_eq!(fb.load(Ordering::SeqCst), 1);
        // The launch fails.
        let (d, l) = locked_with_launcher().await;
        *lock(&l.fail) = Some("no Wayland session".into());
        let (fb, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        assert_eq!(fb.load(Ordering::SeqCst), 1);
        assert!(lock(&d.unlock_gate).active.is_none());
        // The window goes away with the prompt up.
        *lock(&l.fail) = None;
        let mut ev = d.subscribe();
        let (fb, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        let _ = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        d.prompter().overlay_ended(conn);
        for _ in 0..100 {
            if fb.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(fb.load(Ordering::SeqCst), 1, "fallback once");
    }

    /// After a prompt unlock nobody is the owner: a window must confirm the PIN or MP (a click
    /// can't), the overlay can't confirm, a non-owner gets the touch per secret, and the status
    /// says per connection who is the owner.
    #[tokio::test]
    async fn after_a_prompt_unlock_a_window_confirms_to_become_the_owner() {
        let (d, l) = locked_with_launcher().await;
        let mut ev = d.subscribe();
        let (_, f) = counter();
        d.unlock_needed(ask("msedge"), f);
        let p = next_prompt(&mut ev).await;
        let (conn, _) = l.last();
        answer(&d, conn, p.prompt_id, pin("1234")).await;
        let touch = next_prompt(&mut ev).await;
        answer(&d, conn, touch.prompt_id, PromptAnswer::Approve).await;
        for _ in 0..200 {
            if d.vault().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(d.owner().is_none());
        let window = desktop_owner(new_conn_id());
        let Reply::Status(s) = d.handle(&window, Request::Status).await.unwrap() else {
            panic!()
        };
        assert_eq!(s.connection_is_owner, Some(false));
        assert!(s.pin_confirms_owner);
        // The overlay can't confirm (it may only answer prompts).
        let e = d
            .handle(
                &overlay_peer(conn),
                Request::QuickUnlock {
                    pin: SecretField::from_str_copy("1234"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::Unauthorized);
        // A wrong PIN doesn't.
        let e = d
            .handle(
                &window,
                Request::QuickUnlock {
                    pin: SecretField::from_str_copy("0000"),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::WrongCredentials);
        assert!(d.owner().is_none());
        // The right PIN does.
        let Reply::Status(s) = d
            .handle(
                &window,
                Request::QuickUnlock {
                    pin: SecretField::from_str_copy("1234"),
                },
            )
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(s.connection_is_owner, Some(true));
        assert_eq!(d.owner().map(|o| o.conn_id), Some(window.conn_id));
        // Events don't say (they go to everyone).
        assert_eq!(d.status().connection_is_owner, None);
    }
}
