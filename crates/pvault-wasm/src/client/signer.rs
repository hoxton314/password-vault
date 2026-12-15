//! The extension's `DeviceSignKP` (crypto §8.1, row "Extension / web viewer"): a non-extractable
//! WebCrypto key in the extension's IndexedDB, Ed25519 where the browser has it, else ECDSA P-256. The
//! private key never enters WASM: the extension hands the binding its public key, its algorithm and a
//! `sign(message) => Promise<Uint8Array>` function, and the core's flows sign through
//! [`DeviceSigner::sign_async`].
//!
//! Every signature is checked here before it is sent, like the mobile binding does
//! (`pvault-ffi/src/signer.rs`): 64 bytes, a P-256 one normalised to **low-S** (crypto §8.1: the client
//! normalises, the server refuses high-S; WebCrypto doesn't normalise), and it must verify with the
//! registered public key. A wrong key in IndexedDB fails here, not at the server.

use p256::ecdsa::Signature as P256Signature;
use pvault_core::client::{DeviceSigner, Error, Result as ClientResult, SignFuture};
use pvault_core::device::{DevicePublicKey, SignAlg};

use crate::Code;

/// The extension's sign function as the binding holds it. In the browser a JS `Function`; in the
/// native tests a closure that answers asynchronously, like the JS promise.
#[cfg(target_arch = "wasm32")]
pub(crate) type SignCallback = js_sys::Function;
/// The extension's sign function as the binding holds it. In the browser a JS `Function`; in the
/// native tests a closure that answers asynchronously, like the JS promise.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type SignCallback = std::sync::Arc<
    dyn Fn(
            Vec<u8>,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, ()>> + Send>>
        + Send
        + Sync,
>;

/// The extension's WebCrypto device key, signing through the extension's callback.
pub(crate) struct ExtSigner {
    key: DevicePublicKey,
    sign: SignCallback,
}

impl ExtSigner {
    /// `alg` is the `sign_alg` code (`0x01` Ed25519, `0x02` P-256), `public` the raw public key (32 B,
    /// or 65 B uncompressed SEC1). Anything else is `bad_device_key`.
    pub(crate) fn new(alg: u8, public: &[u8], sign: SignCallback) -> Result<Self, Code> {
        let alg = SignAlg::from_code(alg).map_err(|_| "bad_device_key")?;
        let key = DevicePublicKey::from_bytes(alg, public).map_err(|_| "bad_device_key")?;
        Ok(Self { key, sign })
    }

    /// The signature as sent: 64 B, low-S for P-256, verified with the public key.
    fn checked(&self, message: &[u8], raw: &[u8]) -> ClientResult<[u8; 64]> {
        let bad = || Error::Signer("the device key's signature does not verify".into());
        let raw: [u8; 64] = raw.try_into().map_err(|_| bad())?;
        let sig = match &self.key {
            DevicePublicKey::Ed25519(k) => {
                k.verify(message, &raw).map_err(|_| bad())?;
                raw
            }
            DevicePublicKey::P256(k) => {
                let s = P256Signature::from_slice(&raw).map_err(|_| bad())?;
                let mut out = [0u8; 64];
                out.copy_from_slice(&s.normalize_s().to_bytes());
                k.verify(message, &out).map_err(|_| bad())?;
                out
            }
        };
        Ok(sig)
    }
}

impl DeviceSigner for ExtSigner {
    fn sign_alg(&self) -> SignAlg {
        self.key.sign_alg()
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.to_bytes()
    }

    /// WebCrypto only signs asynchronously; every flow signs through `sign_async`.
    fn sign(&self, _message: &[u8]) -> ClientResult<[u8; 64]> {
        Err(Error::Signer(
            "the extension's device key signs asynchronously".into(),
        ))
    }

    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(async move {
            let raw = call(&self.sign, message)
                .await
                .map_err(|()| Error::Signer("the device key did not sign".into()))?;
            self.checked(message, &raw)
        })
    }
}

/// Calls the extension's `sign` with a copy of `message` and waits for the signature.
#[cfg(target_arch = "wasm32")]
async fn call(f: &SignCallback, message: &[u8]) -> Result<Vec<u8>, ()> {
    use wasm_bindgen::{JsCast, JsValue};
    let arg = js_sys::Uint8Array::from(message);
    let p = f.call1(&JsValue::NULL, &arg).map_err(|_| ())?;
    let v = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&p))
        .await
        .map_err(|_| ())?;
    let sig: js_sys::Uint8Array = v.dyn_into().map_err(|_| ())?;
    Ok(sig.to_vec())
}

/// Calls the test callback with a copy of `message` and waits for the signature.
#[cfg(not(target_arch = "wasm32"))]
async fn call(f: &SignCallback, message: &[u8]) -> Result<Vec<u8>, ()> {
    f(message.to_vec()).await
}

/// Test keys that answer like the extension's WebCrypto callback (native tests only).
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod test_keys {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use pvault_core::client::{DeviceSigner, SoftwareSigner};
    use pvault_core::rng::{OsRng, SecureRng as _};

    use super::{ExtSigner, SignCallback};

    /// Yields once before answering, like a promise that settles later.
    async fn later() {
        let mut first = true;
        std::future::poll_fn(|cx| {
            if first {
                first = false;
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(())
            }
        })
        .await;
    }

    /// A "WebCrypto" Ed25519 key: `(sign_alg, public key, callback)`.
    pub(crate) fn ed25519() -> (u8, Vec<u8>, SignCallback) {
        let k = Arc::new(SoftwareSigner::generate(&mut OsRng).unwrap());
        let public = k.public_key();
        let cb: SignCallback = Arc::new(move |m: Vec<u8>| {
            let k = k.clone();
            Box::pin(async move {
                later().await;
                k.sign(&m).map(|s| s.to_vec()).map_err(|_| ())
            })
        });
        (0x01, public, cb)
    }

    /// A "WebCrypto" P-256 key. With `high_s`, every signature comes back in its high-S form (as
    /// WebCrypto may return it), so the binding must normalise it.
    pub(crate) fn p256(high_s: bool) -> (u8, Vec<u8>, SignCallback) {
        let k = Arc::new(SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap());
        let public = k.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        let cb: SignCallback = Arc::new(move |m: Vec<u8>| {
            let k = k.clone();
            Box::pin(async move {
                later().await;
                let s: p256::ecdsa::Signature = k.sign(&m);
                let s = s.normalize_s();
                Ok(if high_s {
                    negate_s(&s)
                } else {
                    s.to_bytes().to_vec()
                })
            })
        });
        (0x02, public, cb)
    }

    /// `r ‖ (n − s)`: the same signature in its other (high-S when `s` is low) form.
    pub(crate) fn negate_s(s: &p256::ecdsa::Signature) -> Vec<u8> {
        let (r, s) = s.split_scalars();
        p256::ecdsa::Signature::from_scalars(r, -*s)
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    /// A key whose callback rejects (the IndexedDB key is gone or WebCrypto failed).
    pub(crate) fn refusing() -> (u8, Vec<u8>, SignCallback) {
        let (alg, public, _) = ed25519();
        let cb: SignCallback = Arc::new(|_| Box::pin(async { Err(()) }));
        (alg, public, cb)
    }

    /// Records whether it was asked to sign.
    pub(crate) fn watched() -> (u8, Vec<u8>, SignCallback, Arc<AtomicBool>) {
        let (alg, public, inner) = ed25519();
        let used = Arc::new(AtomicBool::new(false));
        let u = used.clone();
        let cb: SignCallback = Arc::new(move |m| {
            u.store(true, Ordering::SeqCst);
            inner(m)
        });
        (alg, public, cb, used)
    }

    /// An [`ExtSigner`] over a test key.
    pub(crate) fn signer((alg, public, cb): (u8, Vec<u8>, SignCallback)) -> ExtSigner {
        ExtSigner::new(alg, &public, cb).unwrap()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::task::{Context, Poll, Waker};

    use p256::elliptic_curve::scalar::IsHigh;
    use pvault_core::client::DeviceSigner;
    use pvault_core::device::{DevicePublicKey, SignAlg};

    use super::test_keys;
    use super::*;

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = Box::pin(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    #[test]
    fn ed25519_signs_asynchronously_only() {
        let s = test_keys::signer(test_keys::ed25519());
        assert_eq!(s.sign_alg(), SignAlg::Ed25519);
        assert_eq!(s.public_key().len(), 32);
        assert!(s.sign(b"m").is_err(), "no synchronous signing");
        let sig = block_on(s.sign_async(b"m")).unwrap();
        match DevicePublicKey::from_bytes(SignAlg::Ed25519, &s.public_key()).unwrap() {
            DevicePublicKey::Ed25519(k) => k.verify(b"m", &sig).unwrap(),
            DevicePublicKey::P256(_) => unreachable!(),
        }
    }

    /// crypto §8.1: P-256 signatures go out as P1363 low-S; a high-S one from WebCrypto is normalised.
    #[test]
    fn p256_high_s_is_normalised_to_low_s() {
        for high in [false, true] {
            let s = test_keys::signer(test_keys::p256(high));
            assert_eq!(s.sign_alg(), SignAlg::P256);
            assert_eq!(s.public_key().len(), 65);
            let sig = block_on(s.sign_async(b"message")).unwrap();
            let parsed = P256Signature::from_slice(&sig).unwrap();
            assert!(!bool::from(parsed.s().is_high()), "low-S out");
            match DevicePublicKey::from_bytes(SignAlg::P256, &s.public_key()).unwrap() {
                DevicePublicKey::P256(k) => k.verify(b"message", &sig).unwrap(),
                DevicePublicKey::Ed25519(_) => unreachable!(),
            }
        }
    }

    #[test]
    fn wrong_or_missing_signatures_are_refused() {
        // A signature by another key (the IndexedDB key doesn't match the registered one).
        let (alg, public, _) = test_keys::ed25519();
        let (_, _, other) = test_keys::ed25519();
        let s = ExtSigner::new(alg, &public, other).unwrap();
        assert_eq!(
            block_on(s.sign_async(b"m")).unwrap_err().code(),
            "signer_failed"
        );
        let s = test_keys::signer(test_keys::refusing());
        assert_eq!(
            block_on(s.sign_async(b"m")).unwrap_err().code(),
            "signer_failed"
        );
        let cb: SignCallback = std::sync::Arc::new(|_| Box::pin(async { Ok(vec![1; 63]) }));
        let s = ExtSigner::new(alg, &public, cb).unwrap();
        assert!(block_on(s.sign_async(b"m")).is_err(), "not 64 bytes");
    }

    #[test]
    fn bad_keys_are_refused() {
        let (_, public, cb) = test_keys::ed25519();
        assert_eq!(
            ExtSigner::new(0x03, &public, cb.clone()).err(),
            Some("bad_device_key")
        );
        assert_eq!(
            ExtSigner::new(0x02, &public, cb.clone()).err(),
            Some("bad_device_key")
        );
        assert_eq!(
            ExtSigner::new(0x01, &[0; 31], cb).err(),
            Some("bad_device_key")
        );
    }
}
