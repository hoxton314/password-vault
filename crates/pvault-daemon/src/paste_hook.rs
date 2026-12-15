//! Paste (D72): where the paste service plugs into [`Daemon`](crate::daemon::Daemon).
//!
//! The daemon is generic over its [`Backend`](crate::daemon::Backend); the paste service
//! ([`crate::paste`], Linux) works on the real backend, so it is installed as this type-erased hook
//! (like the native-messaging service, [`crate::nm_hook`]). Without one (Windows for now), every
//! paste request answers `Unsupported` and the status has no paste state.

use std::future::Future;
use std::pin::Pin;

use pvault_native::ipc::{
    ClientKind, IpcError, PasteServiceState, PasteSyncStatus, Reply, Request,
};

/// A boxed future of a reply.
pub type PasteFuture<'a> = Pin<Box<dyn Future<Output = Result<Reply, IpcError>> + Send + 'a>>;

/// Who sent a paste request, as the daemon decided it (never what the client says it is).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasteCaller {
    /// The connection.
    pub conn_id: u64,
    /// The client's pid (for the approval prompt).
    pub pid: Option<i32>,
    /// What the client said it is (the approval prompt's wording only).
    pub client: ClientKind,
    /// The owner connection (TM-R40).
    pub owner: bool,
    /// The daemon's own tray panel.
    pub panel: bool,
    /// Releases need no touch: the owner, or the panel after a typed factor
    /// ([`Daemon::factor_typed`](crate::daemon::Daemon::factor_typed)), or the paired extension
    /// (D65: no touch while unlocked).
    pub trusted: bool,
    /// The paired browser extension (D65), through `crate::nm`.
    pub paired: bool,
}

/// The paste service as the daemon sees it.
pub trait PasteHook: Send + Sync + 'static {
    /// A paste request ([`Request::is_paste`]); the daemon has applied the tray panel's allow-list.
    fn handle(&self, caller: PasteCaller, request: Request) -> PasteFuture<'_>;

    /// The service's state for [`SessionStatus::paste_state`](pvault_native::ipc::SessionStatus).
    fn state(&self) -> PasteServiceState;

    /// The change counter for [`SessionStatus::paste_seq`](pvault_native::ipc::SessionStatus).
    fn change_seq(&self) -> u64;

    /// The master password changed (the settings file is tagged under the `KEK`): write it again.
    fn after_mp_change(&self) {}

    /// Clipboard sync for [`SessionStatus::paste_sync`](pvault_native::ipc::SessionStatus)
    /// (`None` while locked).
    fn sync_status(&self) -> Option<PasteSyncStatus> {
        None
    }

    /// The tray menu's "Pause clipboard sync (1 h)" (0 = resume), like
    /// [`Request::PasteSyncPause`].
    fn pause_sync(&self, _seconds: u64) {}
}
