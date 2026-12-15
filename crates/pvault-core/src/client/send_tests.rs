//! Compile-time check: on native targets every flow future over a `Send` transport and signer is
//! `Send`, so the daemon can drive it on a multi-threaded runtime.

use std::sync::Arc;

use super::*;
use crate::device::SignAlg;
use crate::encoding::{AccountId, DeviceId, VaultId};

struct NoTransport;

impl Transport for NoTransport {
    #[allow(clippy::manual_async_fn)]
    fn send(
        &self,
        _req: Request,
    ) -> impl core::future::Future<Output = core::result::Result<Response, TransportError>> + MaybeSend
    {
        async { Err(TransportError::Timeout) }
    }
}

fn assert_send<F: core::future::Future + Send>(_: F) {}

#[test]
fn flow_futures_are_send() {
    let cfg = ClientConfig::new("linux/0.0.0", Arc::new(|| 0));
    let signer = SoftwareSigner::generate(&mut crate::rng::OsRng).unwrap();
    let state = DeviceState::new(
        "owner",
        AccountId::from_bytes([1; 16]),
        DeviceId::from_bytes([2; 16]),
        Platform::Linux,
        "Laptop",
        SignAlg::Ed25519,
        signer.public_key(),
    );
    let mut c = Client::new(NoTransport, signer, cfg.clone(), state);
    assert_send(c.sync());
    assert_send(c.prelogin());
    assert_send(c.refresh());
    assert_send(c.commit(VaultId::from_bytes([3; 16]), vec![], vec![]));
    assert_send(c.refresh_checkpoints());
    assert_send(c.prepare_restore());
    assert_send(c.lock());
    let id = crate::paste::PasteId::from_bytes([5; 16]);
    assert_send(c.paste_root_status());
    assert_send(c.ensure_paste_root());
    assert_send(c.reset_paste_root());
    assert_send(c.list_pastes());
    assert_send(c.open_paste(id));
    assert_send(c.take_paste(id));
    assert_send(c.download_paste_file(id));
    assert_send(c.set_paste_pinned(id, true));
    assert_send(c.set_paste_expiry(id, None));
    assert_send(c.delete_paste(id));
    let setup = Setup::new(
        NoTransport,
        SoftwareSigner::generate(&mut crate::rng::OsRng).unwrap(),
        cfg,
        DeviceId::from_bytes([4; 16]),
        Platform::Linux,
        "Laptop",
    );
    assert_send(setup.prelogin("owner"));
    assert_send(setup.meta());
}

/// Compile-time only: the upload future is `Send` too.
#[allow(dead_code)]
fn upload_paste_is_send(c: &mut Client<NoTransport, SoftwareSigner>, p: &PreparedPaste) {
    assert_send(c.upload_paste(p));
}
