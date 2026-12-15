//! D65: where the paired browser extension's requests plug into [`Daemon`](crate::daemon::Daemon).
//!
//! The daemon is generic over its [`Backend`](crate::daemon::Backend); the native-messaging service
//! ([`crate::nm`], Linux) works on the real backend, so it is installed as this type-erased hook
//! (like the keyring import and the tray panel's hooks). Without one, the D65 requests answer
//! `Unsupported`.

use std::future::Future;
use std::pin::Pin;

use pvault_native::ipc::server::PeerInfo;
use pvault_native::ipc::{IpcError, Reply, Request};
use tokio::sync::watch;

/// A boxed future of a reply.
pub type NmFuture<'a> = Pin<Box<dyn Future<Output = Result<Reply, IpcError>> + Send + 'a>>;

/// The native-messaging service as the daemon sees it.
pub trait NmHook: Send + Sync + 'static {
    /// [`Request::NmMessage`], [`Request::ListPairedBrowsers`], [`Request::RemovePairedBrowser`],
    /// [`Request::PairingCooldown`] (the daemon has checked that the last three come from the
    /// owner connection).
    fn handle<'a>(&'a self, peer: &'a PeerInfo, request: Request) -> NmFuture<'a>;

    /// A connection ended: forget its paired state and pending pairings.
    fn disconnected(&self, conn_id: u64);

    /// A new connection: a signal that ends it (auth failure, pairing removed), for
    /// native-messaging connections only.
    fn connection_stop(&self, peer: &PeerInfo) -> Option<watch::Receiver<bool>>;

    /// Phase 6 `RotationOpen`: tells every authenticated paired connection (`rotation_open`, no
    /// payload). Returns how many were told; 0 = no extension to open it.
    fn rotation_open(&self) -> usize {
        0
    }
}

/// Whether `request` is one of the D65 requests the hook serves.
pub fn is_nm_request(request: &Request) -> bool {
    matches!(
        request,
        Request::NmMessage { .. }
            | Request::ListPairedBrowsers
            | Request::RemovePairedBrowser { .. }
            | Request::PairingCooldown
    )
}
