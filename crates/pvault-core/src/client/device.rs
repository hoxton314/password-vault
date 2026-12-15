//! The device's `DeviceSignKP` as the flows use it (crypto §8.1), and the platform names and
//! WebAuthn origins of api.md §2.
//!
//! [`DeviceSigner`] signs the bytes of a device-login or device-op message. On Linux with a TPM the
//! TPM signs (ECDSA P-256; that implementation lives in the platform crate), on iOS / Android the
//! Secure Enclave / Keystore. [`SoftwareSigner`] is the Ed25519 fallback: its seed is stored wrapped by
//! `KEK` ([`SoftwareSigner::wrap`], crypto §8.1 "Linux without TPM").

use core::future::Future;
use core::pin::Pin;

use super::error::Result;
use super::transport::{MaybeSend, MaybeSync};
use crate::device::{
    DEVICE_KEY_BLOB_LEN, DeviceLoginMessage, DeviceOpMessage, OpCode, OpTarget, Purpose, SignAlg,
    fingerprint, unwrap_device_key, wrap_device_key,
};
use crate::encoding::{AccountId, DeviceId};
use crate::kdf::{AuthKey, Kek};
use crate::rng::SecureRng;
use crate::sig::Ed25519Seed;

/// RP ID of every WebAuthn ceremony (api.md §2): the deployment profile's host name.
pub const RP_ID: &str = crate::deployment::SERVER_HOST;

/// The origin label of raw-CTAP ceremonies on Linux (api.md §2): a label, not a security check
/// (CR-21).
pub const LINUX_ORIGIN: &str = "https://linux.pvault.invalid";

/// The origin label of the Windows desktop app's ceremonies through `webauthn.dll` (api.md §2,
/// Phase 9): the app writes `clientDataJSON` itself, so this is a label like [`LINUX_ORIGIN`].
pub const WINDOWS_ORIGIN: &str = "https://windows.pvault.invalid";

/// The web origin (web viewer, iOS native prompt, `/ceremony` page): `https://` + [`RP_ID`].
pub const WEB_ORIGIN: &str = crate::deployment::SERVER_ORIGIN;

/// `devices.platform` (data-model §5.2): decides the client role (api.md §4.16) and the WebAuthn
/// origin its ceremonies must carry (§2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// Linux desktop app / daemon.
    Linux,
    /// The `pvault` CLI on its own.
    Cli,
    /// iOS / iPadOS.
    Ios,
    /// Android.
    Android,
    /// macOS (Phase 9).
    Macos,
    /// Windows (Phase 9).
    Windows,
    /// Browser extension.
    Extension,
    /// Web viewer.
    Web,
}

impl Platform {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Cli => "cli",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Extension => "extension",
            Self::Web => "web",
        }
    }

    /// The platform of a wire name (exact, lower case), `None` for a name this core doesn't know.
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::Linux,
            Self::Cli,
            Self::Ios,
            Self::Android,
            Self::Macos,
            Self::Windows,
            Self::Extension,
            Self::Web,
        ]
        .into_iter()
        .find(|p| p.as_str() == name)
    }

    /// Whether this is a native app (api.md §4.16 role `native`): every platform but the extension
    /// and the web viewer, as the server's `Platform::role` decides it.
    pub fn is_native(self) -> bool {
        !matches!(self, Self::Extension | Self::Web)
    }

    /// Whether the wire name `name` (a device list's `platform`) is a native app's: a known native
    /// platform ([`is_native`](Self::is_native)). An unknown name is **not** native (IP-9 review
    /// L10): the server stores only the names it knows, so an unknown one isn't a device it treats
    /// as native.
    pub fn is_native_name(name: &str) -> bool {
        Self::from_name(name).is_some_and(Self::is_native)
    }

    /// The `clientDataJSON.origin` the server allows for this platform's ceremonies (api.md §2,
    /// D38): the Linux label for `linux`/`cli`, the Windows label for `windows`, the web origin for
    /// `web`/`ios`/`android`. `None` for the extension (its pinned `chrome-extension://` id is
    /// deployment config) and for `macos` (no origin until its Phase 9 part). The CTAP layer writes it into `clientDataJSON`;
    /// the core never builds `clientDataJSON` itself.
    pub fn ceremony_origin(self) -> Option<&'static str> {
        match self {
            Self::Linux | Self::Cli => Some(LINUX_ORIGIN),
            Self::Ios | Self::Android | Self::Web => Some(WEB_ORIGIN),
            Self::Windows => Some(WINDOWS_ORIGIN),
            Self::Extension | Self::Macos => None,
        }
    }
}

/// The future of [`DeviceSigner::sign_async`]: `Send` on native targets, not on `wasm32` (browser
/// promises are not `Send`), like [`MaybeSend`].
#[cfg(not(target_arch = "wasm32"))]
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<[u8; 64]>> + Send + 'a>>;
/// The future of [`DeviceSigner::sign_async`]: `Send` on native targets, not on `wasm32` (browser
/// promises are not `Send`), like [`MaybeSend`].
#[cfg(target_arch = "wasm32")]
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<[u8; 64]>> + 'a>>;

/// A device's signing key, wherever it lives. Implementations sign the exact bytes they are given:
/// Ed25519 (RFC 8032 pure) or ECDSA P-256 with SHA-256 over the message, as 64 B IEEE P1363 `r ‖ s`
/// **normalised to low-S** (crypto §8.1; the server refuses high-S).
///
/// The flows sign through [`sign_async`](Self::sign_async), which defaults to [`sign`](Self::sign).
/// A key that can only sign asynchronously (the extension's non-extractable WebCrypto key, crypto
/// §8.1) overrides `sign_async` and refuses the synchronous `sign`. The future is boxed so the trait
/// stays usable as `dyn DeviceSigner`.
pub trait DeviceSigner: MaybeSend + MaybeSync {
    /// The key's algorithm.
    fn sign_alg(&self) -> SignAlg;
    /// The public key as registered (32 B Ed25519, 65 B uncompressed SEC1 P-256).
    fn public_key(&self) -> Vec<u8>;
    /// Signs `message` (the encoding of a [`DeviceLoginMessage`] or [`DeviceOpMessage`]).
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]>;
    /// Signs `message` like [`sign`](Self::sign), possibly asynchronously. Every client flow signs
    /// through this. The default runs `sign` at once.
    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        Box::pin(core::future::ready(self.sign(message)))
    }
    /// The blob to persist so the key survives a restart, given the session's `KEK`: the software
    /// key wraps its seed (crypto §8.1); hardware keys return `None` (their key blob is the platform's).
    fn wrapped_for_storage(
        &self,
        _kek: &Kek,
        _account_id: &AccountId,
        _device_id: &DeviceId,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

/// The enrolment fingerprint of a public key (api.md §4.4): first 8 bytes of `SHA-256(sign_pk)`,
/// written `"1a2b 3c4d 5e6f 7a8b"`. The app shows it before the ceremony; a mismatch means stop.
pub fn key_fingerprint_text(sign_pk: &[u8]) -> String {
    hex_groups(&fingerprint(sign_pk))
}

/// A TPM endorsement key as the server's EK allowlist names it (crypto §26.11 GAP-ATT-3 (a), D84):
/// `ek_pub` is the EK's marshalled `TPMT_PUBLIC` (row 68's `ek_pub`). `hash_hex` is `SHA-256` of it in
/// 64 lower-case hex digits (the first field of a `tpm-ek-allow.conf` line); `fingerprint` is its
/// first 16 hex digits in 4 groups (`"1a2b 3c4d 5e6f 7a8b"`), what the admin compares before adding
/// it (`pvault device ek-fingerprint`, D100 F3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EkFingerprint {
    /// `SHA-256(TPMT_PUBLIC)`, 64 lower-case hex digits.
    pub hash_hex: String,
    /// Its first 16 hex digits in 4 groups.
    pub fingerprint: String,
}

impl EkFingerprint {
    /// Of the EK's marshalled `TPMT_PUBLIC`.
    pub fn of(ek_pub: &[u8]) -> Self {
        use sha2::Digest as _;
        let h = sha2::Sha256::digest(ek_pub);
        Self {
            hash_hex: h.iter().map(|b| format!("{b:02x}")).collect(),
            fingerprint: hex_groups(&h[..8]),
        }
    }
}

/// Lower-case hex in groups of four digits, space-separated (`"1a2b 3c4d"`).
pub(crate) fn hex_groups(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| core::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Signs a device-login message (crypto §8.1). `auth_key` only for `login`, `signup`, `recover`.
pub(crate) async fn sign_login<S: DeviceSigner + ?Sized>(
    signer: &S,
    purpose: Purpose,
    challenge: [u8; 32],
    account_id: AccountId,
    device_id: DeviceId,
    auth_key: Option<&AuthKey>,
) -> Result<[u8; 64]> {
    let msg = DeviceLoginMessage::new(
        signer.sign_alg(),
        purpose,
        challenge,
        account_id,
        device_id,
        auth_key,
    )?;
    let bytes = msg.encode();
    signer.sign_async(&bytes).await
}

/// Signs a device-op message over the exact request body.
pub(crate) async fn sign_op<S: DeviceSigner + ?Sized>(
    signer: &S,
    op: OpCode,
    challenge: [u8; 32],
    account_id: AccountId,
    device_id: DeviceId,
    target: OpTarget,
    body: &[u8],
) -> Result<[u8; 64]> {
    let msg = DeviceOpMessage::new(
        signer.sign_alg(),
        op,
        challenge,
        account_id,
        device_id,
        target,
        body,
    )?;
    let bytes = msg.encode();
    signer.sign_async(&bytes).await
}

/// An Ed25519 `DeviceSignKP` held in memory (crypto §8.1, "Linux without TPM"; also the CLI). The
/// seed is persisted only wrapped by `KEK` ([`wrap`](Self::wrap)), so it opens only after `MP` entry,
/// and stops opening after an `MP` change elsewhere (the device then enrols again).
pub struct SoftwareSigner {
    seed: Ed25519Seed,
    public: [u8; 32],
}

impl SoftwareSigner {
    /// A fresh key.
    pub fn generate<R: SecureRng>(rng: &mut R) -> Result<Self> {
        Self::from_seed(Ed25519Seed::random(rng)?)
    }

    /// A key from its seed.
    pub fn from_seed(seed: Ed25519Seed) -> Result<Self> {
        let public = seed.public_key()?.to_bytes();
        Ok(Self { seed, public })
    }

    /// Wraps the seed with `KEK` (`XChaCha20-Poly1305`, AD = `"pvault/v1/device-key"` ‖ account ‖
    /// device): the bytes of `~/.local/share/pvault/device.key`.
    pub fn wrap<R: SecureRng>(
        &self,
        rng: &mut R,
        kek: &Kek,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> Result<[u8; DEVICE_KEY_BLOB_LEN]> {
        Ok(wrap_device_key(
            rng, kek, &self.seed, account_id, device_id,
        )?)
    }

    /// Opens a blob made by [`wrap`](Self::wrap). Fails with `decrypt_failed` after an `MP` change.
    pub fn unwrap(
        blob: &[u8],
        kek: &Kek,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> Result<Self> {
        Self::from_seed(unwrap_device_key(kek, blob, account_id, device_id)?)
    }
}

impl core::fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SoftwareSigner")
            .field("public", &key_fingerprint_text(&self.public))
            .finish_non_exhaustive()
    }
}

impl DeviceSigner for SoftwareSigner {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::Ed25519
    }

    fn public_key(&self) -> Vec<u8> {
        self.public.to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        Ok(self.seed.sign(message))
    }

    fn wrapped_for_storage(
        &self,
        kek: &Kek,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> Result<Option<Vec<u8>>> {
        let blob = self.wrap(&mut crate::rng::OsRng, kek, account_id, device_id)?;
        Ok(Some(blob.to_vec()))
    }
}

impl<S: DeviceSigner + ?Sized> DeviceSigner for &S {
    fn sign_alg(&self) -> SignAlg {
        (**self).sign_alg()
    }
    fn public_key(&self) -> Vec<u8> {
        (**self).public_key()
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        (**self).sign(message)
    }
    fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
        (**self).sign_async(message)
    }
    fn wrapped_for_storage(
        &self,
        kek: &Kek,
        account_id: &AccountId,
        device_id: &DeviceId,
    ) -> Result<Option<Vec<u8>>> {
        (**self).wrapped_for_storage(kek, account_id, device_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::DevicePublicKey;
    use crate::rng::OsRng;
    use core::task::{Context, Poll, Waker};

    #[test]
    fn ek_fingerprint_is_the_allowlist_hash() {
        // SHA-256("abc") (FIPS 180-2 vector).
        let f = EkFingerprint::of(b"abc");
        assert_eq!(
            f.hash_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(f.fingerprint, "ba78 16bf 8f01 cfea");
    }

    /// Polls `f` to completion with a no-op waker (the test futures wake themselves).
    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = Box::pin(f);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    /// Returns `Pending` once, like a promise that settles later.
    struct YieldOnce(bool);
    impl Future for YieldOnce {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// A key that signs only asynchronously (the extension's WebCrypto key): `sign` refuses.
    struct AsyncOnly(SoftwareSigner);
    impl DeviceSigner for AsyncOnly {
        fn sign_alg(&self) -> SignAlg {
            SignAlg::Ed25519
        }
        fn public_key(&self) -> Vec<u8> {
            self.0.public_key()
        }
        fn sign(&self, _: &[u8]) -> Result<[u8; 64]> {
            Err(super::super::Error::Signer("async only".into()))
        }
        fn sign_async<'a>(&'a self, message: &'a [u8]) -> SignFuture<'a> {
            Box::pin(async move {
                YieldOnce(false).await;
                self.0.sign(message)
            })
        }
    }

    fn check_login_sig<S: DeviceSigner + ?Sized>(s: &S) {
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let sig = block_on(sign_login(s, Purpose::Unlock, [3; 32], acct, dev, None)).unwrap();
        let pk = DevicePublicKey::from_bytes(SignAlg::Ed25519, &s.public_key()).unwrap();
        DeviceLoginMessage::new(SignAlg::Ed25519, Purpose::Unlock, [3; 32], acct, dev, None)
            .unwrap()
            .verify(&pk, &sig)
            .unwrap();
    }

    #[test]
    fn sync_signers_sign_through_the_default_async_path() {
        let s = SoftwareSigner::generate(&mut OsRng).unwrap();
        let sync = s.sign(b"m").unwrap();
        assert_eq!(block_on(s.sign_async(b"m")).unwrap(), sync);
        let by_ref = &s;
        assert_eq!(
            block_on(<&SoftwareSigner as DeviceSigner>::sign_async(&by_ref, b"m")).unwrap(),
            sync
        );
        let d: &dyn DeviceSigner = &s;
        assert_eq!(block_on(d.sign_async(b"m")).unwrap(), sync);
        check_login_sig(&s);
    }

    #[test]
    fn async_only_signers_sign_the_flows() {
        let s = AsyncOnly(SoftwareSigner::generate(&mut OsRng).unwrap());
        assert!(s.sign(b"m").is_err());
        check_login_sig(&s);
        check_login_sig(&&s);
        let d: &dyn DeviceSigner = &s;
        check_login_sig(d);
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let sig = block_on(sign_op(
            &s,
            OpCode::AccountCommit,
            [4; 32],
            acct,
            dev,
            OpTarget::None,
            b"{}",
        ))
        .unwrap();
        let pk = DevicePublicKey::from_bytes(SignAlg::Ed25519, &s.public_key()).unwrap();
        DeviceOpMessage::new(
            SignAlg::Ed25519,
            OpCode::AccountCommit,
            [4; 32],
            acct,
            dev,
            OpTarget::None,
            b"{}",
        )
        .unwrap()
        .verify(&pk, &sig)
        .unwrap();
    }

    #[test]
    fn software_signer_signs_device_login_messages() {
        let s = SoftwareSigner::generate(&mut OsRng).unwrap();
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let sig = block_on(sign_login(&s, Purpose::Unlock, [3; 32], acct, dev, None)).unwrap();
        let pk = DevicePublicKey::from_bytes(SignAlg::Ed25519, &s.public_key()).unwrap();
        DeviceLoginMessage::new(SignAlg::Ed25519, Purpose::Unlock, [3; 32], acct, dev, None)
            .unwrap()
            .verify(&pk, &sig)
            .unwrap();
    }

    #[test]
    fn software_key_blob_round_trip() {
        let s = SoftwareSigner::generate(&mut OsRng).unwrap();
        let kek = Kek::random(&mut OsRng).unwrap();
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let blob = s.wrap(&mut OsRng, &kek, &acct, &dev).unwrap();
        let back = SoftwareSigner::unwrap(&blob, &kek, &acct, &dev).unwrap();
        assert_eq!(back.public_key(), s.public_key());
        let other = Kek::random(&mut OsRng).unwrap();
        assert_eq!(
            SoftwareSigner::unwrap(&blob, &other, &acct, &dev)
                .unwrap_err()
                .code(),
            "decrypt_failed"
        );
    }

    #[test]
    fn origins_and_fingerprints() {
        assert_eq!(Platform::Linux.ceremony_origin(), Some(LINUX_ORIGIN));
        assert_eq!(Platform::Ios.ceremony_origin(), Some(WEB_ORIGIN));
        assert_eq!(Platform::Extension.ceremony_origin(), None);
        assert_eq!(hex_groups(&[0x1a, 0x2b, 0x3c, 0x4d]), "1a2b 3c4d");
        assert_eq!(key_fingerprint_text(&[0; 32]).len(), 19);
    }
}
