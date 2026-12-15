//! D65 keys and byte strings (TM-R42; protocol v2 in `pvault-nm-host`'s docs).
//!
//! - The daemon's native-messaging key `D`: ECDSA P-256, made on first use, PKCS#8 DER in
//!   `$XDG_DATA_HOME/pvault/nm-daemon.key` (0600). Same-uid readable: the accepted X9 residual.
//! - The extension's key `E`: a WebCrypto P-256 key; its 65-byte uncompressed SEC1 public key is
//!   pinned at pairing.
//! - Signatures: ECDSA P-256 / SHA-256, 64-byte P1363 `r ‖ s` (WebCrypto's format). High-S is
//!   accepted (WebCrypto doesn't normalise).
//! - Every signed or hashed string is `label ‖ 0x00 ‖ fields`, fixed-length fields in order.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use pvault_core::rng::{OsRng, SecureRng};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

/// The pairing code's hash label.
pub const PAIR_LABEL: &[u8] = b"pvault/v1/nm-pair";
/// The extension's commitment to its pairing nonce (pairing v2.1).
pub const PAIR_COMMIT_LABEL: &[u8] = b"pvault/v1/nm-pair-commit";
/// The daemon's signature on a successful pairing (pairing v2.1).
pub const PAIRED_LABEL: &[u8] = b"pvault/v1/nm-paired";
/// Code 2, daemon → owner → extension (pairing v2.2, review D65C-3).
pub const PAIR_D2E_LABEL: &[u8] = b"pvault/v1/nm-pair-d2e";
/// The daemon's authentication signature label.
pub const AUTH_DAEMON_LABEL: &[u8] = b"pvault/v1/nm-auth/daemon";
/// The extension's authentication signature label.
pub const AUTH_EXT_LABEL: &[u8] = b"pvault/v1/nm-auth/ext";
/// Uncompressed SEC1 public key length.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Pairing id length.
pub const PAIRING_ID_LEN: usize = 16;
/// Nonce length (both sides).
pub const NONCE_LEN: usize = 32;
/// P1363 signature length.
pub const SIG_LEN: usize = 64;
/// Characters in a pairing code.
pub const CODE_LEN: usize = 6;
/// The daemon key's file name in the data directory.
pub const KEY_FILE: &str = "nm-daemon.key";

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Why a key or signature is refused.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Not a 65-byte uncompressed point on P-256.
    #[error("not an uncompressed P-256 public key")]
    BadPublicKey,
    /// Not 64 bytes, or `r`/`s` out of range.
    #[error("malformed signature")]
    BadSignature,
    /// The key file.
    #[error("{path}: {msg}")]
    File {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        msg: String,
    },
}

/// `label ‖ 0x00 ‖ parts…`.
pub fn message(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Vec::with_capacity(label.len() + 1 + parts.iter().map(|p| p.len()).sum::<usize>());
    m.extend_from_slice(label);
    m.push(0);
    for p in parts {
        m.extend_from_slice(p);
    }
    m
}

/// Crockford base32 (no padding, upper case) of `bytes`, most significant bit first.
pub fn crockford(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(CROCKFORD[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(CROCKFORD[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The pairing code (pairing v2.1): the first [`CODE_LEN`] characters of the Crockford base32 of
/// `SHA-256("pvault/v1/nm-pair" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖
/// ext_nonce)`. `ext_nonce` is revealed only after the daemon sent `daemon_nonce`, and was
/// committed to before ([`pair_commit`]), so neither side picks its random value after seeing the
/// other's (review D65A-1).
pub fn pairing_code(
    ext_key: &[u8],
    daemon_key: &[u8],
    pairing_id: &[u8],
    daemon_nonce: &[u8],
    ext_nonce: &[u8],
) -> String {
    let h = Sha256::digest(message(
        PAIR_LABEL,
        &[ext_key, daemon_key, pairing_id, daemon_nonce, ext_nonce],
    ));
    crockford(&h)[..CODE_LEN].to_owned()
}

/// Code 2 (pairing v2.2): the first [`CODE_LEN`] characters of the Crockford base32 of
/// `SHA-256("pvault/v1/nm-pair-d2e" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖
/// ext_nonce)`. The daemon shows it after the owner's touch and the owner types it into the
/// extension, which pins the pairing only if it matches: a host that never raised the daemon's
/// prompt can't show it (review D65C-3).
pub fn pairing_code2(
    ext_key: &[u8],
    daemon_key: &[u8],
    pairing_id: &[u8],
    daemon_nonce: &[u8],
    ext_nonce: &[u8],
) -> String {
    let h = Sha256::digest(message(
        PAIR_D2E_LABEL,
        &[ext_key, daemon_key, pairing_id, daemon_nonce, ext_nonce],
    ));
    crockford(&h)[..CODE_LEN].to_owned()
}

/// The extension's commitment to its pairing nonce: `SHA-256("pvault/v1/nm-pair-commit" ‖ 0x00 ‖
/// ext_nonce)`.
pub fn pair_commit(ext_nonce: &[u8]) -> [u8; 32] {
    Sha256::digest(message(PAIR_COMMIT_LABEL, &[ext_nonce])).into()
}

/// Whether `ext_nonce` opens `commit` (no early exit).
pub fn commit_opens(commit: &[u8; 32], ext_nonce: &[u8]) -> bool {
    pair_commit(ext_nonce)
        .iter()
        .zip(commit)
        .fold(0u8, |d, (x, y)| d | (x ^ y))
        == 0
}

/// What the daemon signs when a pairing succeeds (`paired`'s `daemon_sig`):
/// `"pvault/v1/nm-paired" ‖ 0x00 ‖ ext_key ‖ daemon_key ‖ pairing_id ‖ daemon_nonce ‖ ext_nonce`.
pub fn paired_message(
    ext_key: &[u8],
    daemon_key: &[u8],
    pairing_id: &[u8],
    daemon_nonce: &[u8],
    ext_nonce: &[u8],
) -> Vec<u8> {
    message(
        PAIRED_LABEL,
        &[ext_key, daemon_key, pairing_id, daemon_nonce, ext_nonce],
    )
}

/// A typed code in canonical form (Crockford decoding: case-insensitive, `O`→`0`, `I`/`L`→`1`,
/// spaces and hyphens ignored). ASCII only (review D65D-3): any character other than an ASCII
/// letter, digit, space or hyphen gives `None` (no match), so the extension's `normaliseCode`
/// reads every input the same way (both test against the fixture's `code_normalise` cases).
pub fn normalise_code(typed: &str) -> Option<String> {
    let mut out = String::with_capacity(typed.len());
    for c in typed.chars() {
        match c {
            ' ' | '-' => {}
            c if c.is_ascii_alphanumeric() => out.push(match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            }),
            _ => return None,
        }
    }
    Some(out)
}

/// Whether two codes are equal, without an early exit.
pub fn code_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// A validated extension public key.
pub fn parse_public_key(bytes: &[u8]) -> Result<VerifyingKey, KeyError> {
    if bytes.len() != PUBLIC_KEY_LEN || bytes[0] != 0x04 {
        return Err(KeyError::BadPublicKey);
    }
    VerifyingKey::from_sec1_bytes(bytes).map_err(|_| KeyError::BadPublicKey)
}

/// Verifies a P1363 signature over `msg` (high-S accepted).
pub fn verify(key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), KeyError> {
    if sig.len() != SIG_LEN {
        return Err(KeyError::BadSignature);
    }
    let sig = Signature::from_slice(sig).map_err(|_| KeyError::BadSignature)?;
    // `verify` accepts both `s` and `n - s`; normalise first so the result doesn't depend on it.
    let sig = sig.normalize_s();
    key.verify(msg, &sig).map_err(|_| KeyError::BadSignature)
}

/// Fresh random bytes.
pub fn random<const N: usize>() -> Option<[u8; N]> {
    OsRng.array::<N>().ok()
}

/// SHA-256 of a public key, first 8 bytes as hex in groups of 4 ("1a2b 3c4d 5e6f 7a8b").
pub fn fingerprint(public_key: &[u8]) -> String {
    let h = Sha256::digest(public_key);
    let hex = hex::encode(&h[..8]);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Logs a key file that others than the owner may read.
#[cfg(unix)]
fn warn_if_shared(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    if let Ok(m) = std::fs::metadata(path)
        && m.permissions().mode() & 0o077 != 0
    {
        tracing::warn!(
            "nm: {} is readable by others than its owner (mode {:o}); chmod 600 it",
            path.display(),
            m.permissions().mode() & 0o777
        );
    }
}

/// The daemon's native-messaging key.
pub struct DaemonKey {
    key: SigningKey,
    public: [u8; PUBLIC_KEY_LEN],
}

impl DaemonKey {
    /// Loads the key from `dir/nm-daemon.key`, or makes one and writes it atomically (review
    /// D65A-4: a 0600 temporary file, fsynced, then hard-linked into place, which never overwrites a
    /// key that appeared meanwhile; then the directory is fsynced). A file that isn't a key (left
    /// empty or truncated by a crash before this was atomic, or damaged) is logged, moved aside as
    /// `nm-daemon.key.corrupt-<ms>` and replaced by a new key. Existing pairings then fail
    /// authentication (the extension sees a daemon key that isn't the one it pinned) and the owner
    /// pairs the browser again.
    pub fn load_or_create(dir: &Path) -> Result<Self, KeyError> {
        let path = dir.join(KEY_FILE);
        let err = |msg: String| KeyError::File {
            path: path.clone(),
            msg,
        };
        for _ in 0..3 {
            match std::fs::read(&path) {
                Ok(der) => {
                    let der = Zeroizing::new(der);
                    if let Ok(key) = SigningKey::from_pkcs8_der(&der) {
                        #[cfg(unix)]
                        warn_if_shared(&path);
                        return Ok(Self::from_key(key));
                    }
                    let aside = dir.join(format!(
                        "{KEY_FILE}.corrupt-{}",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| d.as_millis())
                    ));
                    tracing::error!(
                        "nm: {} is not a P-256 PKCS#8 key; moved aside to {} and making a new \
                         key (paired browsers must pair again)",
                        path.display(),
                        aside.display()
                    );
                    std::fs::rename(&path, &aside).map_err(|e| err(e.to_string()))?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(err(e.to_string())),
            }
            if let Some(k) = Self::create(dir, &path).map_err(|e| err(e.to_string()))? {
                return Ok(k);
            }
            // Another start won the race: load its key.
        }
        Err(err("the key file keeps changing".into()))
    }

    /// Writes a new key to `path` atomically. `None`: a key file appeared meanwhile.
    fn create(dir: &Path, path: &Path) -> std::io::Result<Option<Self>> {
        let other = |m: &str| std::io::Error::other(m.to_owned());
        let key = loop {
            let seed = Zeroizing::new(random::<32>().ok_or_else(|| other("rng"))?);
            if let Ok(k) = SigningKey::from_slice(seed.as_ref()) {
                break k;
            }
        };
        let der = key
            .to_pkcs8_der()
            .map_err(|_| other("can't encode the key"))?;
        std::fs::create_dir_all(dir)?;
        let suffix = hex::encode(random::<8>().ok_or_else(|| other("rng"))?);
        let tmp = dir.join(format!(".{KEY_FILE}.tmp-{suffix}"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let written = opts.open(&tmp).and_then(|mut f| {
            f.write_all(der.as_bytes())?;
            f.sync_all()
        });
        if let Err(e) = written {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        // `hard_link` fails if `path` exists: a key that appeared meanwhile is never replaced.
        let linked = std::fs::hard_link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                #[cfg(unix)]
                if let Ok(d) = std::fs::File::open(dir) {
                    let _ = d.sync_all();
                }
                Ok(Some(Self::from_key(key)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn from_key(key: SigningKey) -> Self {
        let point = key.verifying_key().to_sec1_point(false);
        let mut public = [0u8; PUBLIC_KEY_LEN];
        public.copy_from_slice(point.as_bytes());
        Self { key, public }
    }

    /// The 65-byte uncompressed SEC1 public key.
    pub fn public(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public
    }

    /// A 64-byte P1363 signature over `msg`.
    pub fn sign(&self, msg: &[u8]) -> [u8; SIG_LEN] {
        let sig: Signature = self.key.sign(msg);
        sig.to_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The extension agent's independent vectors, read from the repo fixture the extension's
    /// tests use (`extension/test/unit/fixtures/nm-vectors.json`, made by
    /// `extension/scripts/gen-nm-vectors.mjs`; review D65C-4: no copied constants that could go
    /// stale). Public parts only; the fixture's private keys aren't used here.
    fn fixture() -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../extension/test/unit/fixtures/nm-vectors.json");
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        serde_json::from_str(&text).unwrap()
    }

    fn s<'a>(v: &'a serde_json::Value, path: &[&str]) -> &'a str {
        path.iter()
            .fold(v, |v, k| &v[*k])
            .as_str()
            .unwrap_or_else(|| panic!("fixture: {path:?}"))
    }

    fn d(v: &serde_json::Value, path: &[&str]) -> Vec<u8> {
        pvault_core::encoding::decode_b64url(s(v, path)).unwrap()
    }

    #[test]
    fn extension_vectors_v21_v22() {
        let v = fixture();
        let p = &v["pairing_v21"];
        let (dk, ek, pid, dn, en) = (
            d(p, &["daemon_key"]),
            d(p, &["ext_key"]),
            d(p, &["pairing_id"]),
            d(p, &["daemon_nonce"]),
            d(p, &["ext_nonce"]),
        );
        assert_eq!(dk, d(&v, &["keys", "daemon", "public_key"]));
        assert_eq!(ek, d(&v, &["keys", "extension", "public_key"]));
        assert_eq!(
            hex::encode(message(PAIR_COMMIT_LABEL, &[&en])),
            s(p, &["commit_input_hex"])
        );
        let commit: [u8; 32] = d(p, &["commit"]).try_into().unwrap();
        assert_eq!(hex::encode(commit), s(p, &["commit_hex"]));
        assert_eq!(pair_commit(&en), commit);
        assert!(commit_opens(&commit, &en));
        assert!(!commit_opens(&commit, &dn));
        let input = message(PAIR_LABEL, &[&ek, &dk, &pid, &dn, &en]);
        assert_eq!(hex::encode(&input), s(p, &["code_input_hex"]));
        let h = Sha256::digest(&input);
        assert_eq!(hex::encode(h), s(p, &["code_sha256_hex"]));
        assert_eq!(crockford(&h), s(p, &["code_crockford_base32_full"]));
        assert_eq!(pairing_code(&ek, &dk, &pid, &dn, &en), s(p, &["code"]));
        let pm = paired_message(&ek, &dk, &pid, &dn, &en);
        assert_eq!(hex::encode(&pm), s(p, &["paired_message_hex"]));
        let dvk = parse_public_key(&dk).unwrap();
        verify(&dvk, &pm, &d(p, &["daemon_sig"])).unwrap();
        assert!(verify(&dvk, &pm, &d(p, &["daemon_sig_by_unrelated_key"])).is_err());
        // v2.2: code 2 over the same fields, its own label.
        let q = &v["pairing_v22"];
        let input2 = message(PAIR_D2E_LABEL, &[&ek, &dk, &pid, &dn, &en]);
        assert_eq!(hex::encode(&input2), s(q, &["code2_input_hex"]));
        let h2 = Sha256::digest(&input2);
        assert_eq!(hex::encode(h2), s(q, &["code2_sha256_hex"]));
        assert_eq!(crockford(&h2), s(q, &["code2_crockford_base32_full"]));
        assert_eq!(pairing_code2(&ek, &dk, &pid, &dn, &en), s(q, &["code2"]));
        assert_ne!(s(q, &["code2"]), s(p, &["code"]));
        // Review D65D-3: the typed-code normalisation cases both sides test against.
        let cases = v["code_normalise"]["cases"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for c in cases {
            let typed = c["typed"].as_str().unwrap();
            assert_eq!(
                normalise_code(typed).as_deref(),
                c["canonical"].as_str(),
                "{typed:?}"
            );
        }
        // Review D65D-1: the pairing labels the daemon accepts are exactly the extension's.
        let labels = &v["pair_labels"];
        for l in labels["valid"].as_array().unwrap() {
            let l = l.as_str().unwrap();
            assert_eq!(pvault_native::ipc::text::pair_label(l), Some(l));
        }
        for l in labels["invalid"].as_array().unwrap() {
            let l = l.as_str().unwrap();
            assert_eq!(pvault_native::ipc::text::pair_label(l), None, "{l:?}");
        }
        assert_eq!(
            labels["valid"].as_array().unwrap().len(),
            pvault_native::ipc::text::PAIR_LABEL_BROWSERS.len()
                * pvault_native::ipc::text::PAIR_LABEL_SYSTEMS.len()
        );
        // The messages the fixture shows carry the same values.
        let m = &v["messages"];
        assert_eq!(s(m, &["pair_confirm", "type"]), "pair_confirm");
        assert_eq!(d(m, &["pair_confirm", "pairing_id"]), pid);
        assert_eq!(s(m, &["pair_abort", "type"]), "pair_abort");
        assert_eq!(d(m, &["paired", "daemon_sig"]), d(p, &["daemon_sig"]));
    }

    #[test]
    fn extension_vectors() {
        let v = fixture();
        let p = &v["pairing"];
        let (dk, ek, pid, pn) = (
            d(p, &["daemon_key"]),
            d(p, &["ext_key"]),
            d(p, &["pairing_id"]),
            d(p, &["daemon_nonce"]),
        );
        // The v2 code (no ext nonce), kept as a check of the encoding: v2.1 adds the ext nonce.
        let input = message(PAIR_LABEL, &[&ek, &dk, &pid, &pn]);
        assert_eq!(hex::encode(&input), s(p, &["code_input_hex"]));
        let h = Sha256::digest(&input);
        assert_eq!(hex::encode(h), s(p, &["code_sha256_hex"]));
        assert_eq!(crockford(&h), s(p, &["code_crockford_base32_full"]));
        assert_eq!(&crockford(&h)[..CODE_LEN], s(p, &["code"]));
        let a = &v["auth"];
        assert_eq!(d(a, &["pairing_id"]), pid);
        let (en, an) = (d(a, &["ext_nonce"]), d(a, &["daemon_nonce"]));
        let dm = message(AUTH_DAEMON_LABEL, &[&pid, &en, &an]);
        let em = message(AUTH_EXT_LABEL, &[&pid, &en, &an]);
        assert_eq!(hex::encode(&dm), s(a, &["daemon_message_hex"]));
        assert_eq!(hex::encode(&em), s(a, &["ext_message_hex"]));
        let dvk = parse_public_key(&dk).unwrap();
        let evk = parse_public_key(&ek).unwrap();
        verify(&dvk, &dm, &d(a, &["daemon_sig"])).unwrap();
        verify(&evk, &em, &d(a, &["ext_sig"])).unwrap();
        assert!(verify(&dvk, &dm, &d(a, &["daemon_sig_by_unrelated_key"])).is_err());
        assert!(
            verify(&evk, &dm, &d(a, &["ext_sig"])).is_err(),
            "labels differ"
        );
        parse_public_key(&d(&v, &["keys", "unrelated", "public_key"])).unwrap();
    }

    #[test]
    fn crockford_known_values() {
        assert_eq!(crockford(&[]), "");
        assert_eq!(crockford(&[0]), "00");
        assert_eq!(crockford(&[0xff]), "ZW");
        // 0xf8 0x3e = 11111 00000 11111 0 → "Z0Z0"
        assert_eq!(crockford(&[0xf8, 0x3e]), "Z0Z0");
        assert_eq!(crockford(b"foobar"), "CSQPYRK1E8");
        assert_eq!(crockford(&[0u8; 32]).len(), 52);
    }

    #[test]
    fn code_normalising_and_compare() {
        assert_eq!(normalise_code(" ab-c o1 l").as_deref(), Some("ABC011"));
        assert!(code_eq("ABC011", "ABC011"));
        assert!(!code_eq("ABC011", "ABC012"));
        assert!(!code_eq("ABC01", "ABC011"));
    }

    #[test]
    fn pairing_code_is_six_crockford_chars() {
        let c = pairing_code(&[4; 65], &[4; 65], &[1; 16], &[2; 32], &[5; 32]);
        assert_eq!(c.len(), CODE_LEN);
        assert!(c.bytes().all(|b| CROCKFORD.contains(&b)));
        // Code 2 is another code over the same fields.
        let c2 = pairing_code2(&[4; 65], &[4; 65], &[1; 16], &[2; 32], &[5; 32]);
        assert_eq!(c2.len(), CODE_LEN);
        assert_ne!(c, c2);
        // Each nonce changes it.
        assert_ne!(
            c,
            pairing_code(&[4; 65], &[4; 65], &[1; 16], &[3; 32], &[5; 32])
        );
        assert_ne!(
            c,
            pairing_code(&[4; 65], &[4; 65], &[1; 16], &[2; 32], &[6; 32])
        );
    }

    #[test]
    fn key_file_round_trip_and_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let k = DaemonKey::load_or_create(dir.path()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let again = DaemonKey::load_or_create(dir.path()).unwrap();
        assert_eq!(k.public(), again.public());
        let msg = message(AUTH_DAEMON_LABEL, &[b"x"]);
        let sig = k.sign(&msg);
        let vk = parse_public_key(k.public()).unwrap();
        verify(&vk, &msg, &sig).unwrap();
        assert!(verify(&vk, b"other", &sig).is_err());
        // The high-S twin of a valid signature verifies too (WebCrypto doesn't normalise).
        let s = Signature::from_slice(&sig).unwrap();
        let (r, s_) = s.split_scalars();
        let high = Signature::from_scalars(r, -*s_).unwrap();
        verify(&vk, &msg, &high.to_bytes()).unwrap();
        assert!(parse_public_key(&[4; 65]).is_err());
        assert!(parse_public_key(&k.public()[..64]).is_err());
    }
}
