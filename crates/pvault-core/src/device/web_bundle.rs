//! The web-bundle manifest (crypto.md §16, CR-1): a **detector**, not a guarantee. It lets the extension
//! and the native apps notice a tampered or rolled-back web viewer bundle when they fetch it
//! themselves. Signed offline by the owner's `ReleaseSignKP` (Ed25519), never by the server; the core
//! only verifies it (signing exists here only as a test helper).
//!
//! ```text
//! body = "pvault/v1/web-bundle"\0
//!   ‖ fmt u8 (0x01) ‖ release_counter u64 ‖ created_at_ms u64
//!   ‖ version_string (u32 len ‖ UTF-8)
//!   ‖ header_count u32 ‖ header_count × ( name (u32 len ‖ lower-case ASCII) ‖ value (u32 len ‖ bytes) )
//!   ‖ file_count u32 ‖ file_count × ( path (u32 len ‖ UTF-8, absolute) ‖ content_type (u32 len ‖ ASCII)
//!                                     ‖ SHA-256(content) (32) )
//! manifest = body ‖ sig (64)
//! ```
//!
//! Headers are sorted by name and files by path, ascending by their raw bytes, keys unique
//! (crypto.md §1.1). Served as `/bundle-manifest.json` = `{"manifest": "<base64url>"}`.

use super::DeviceError;
use crate::encoding::{
    Decoder, Encoder, EncodingError, FMT_V1, HASH_LEN, SIG_LEN, decode_b64url, tags,
};
use crate::sig::Ed25519PublicKey;

/// The security headers every manifest must list, as served (crypto.md §16).
pub const REQUIRED_HEADERS: [&str; 5] = [
    "content-security-policy",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "referrer-policy",
    "x-content-type-options",
];

/// The header whose mismatch gets its own error ([`CspMismatch`](DeviceError::CspMismatch)).
pub const CSP_HEADER: &str = "content-security-policy";

/// Paths every manifest must list: the viewer itself and the WebAuthn ceremony page (crypto.md §16,
/// §8.1).
pub const REQUIRED_PATHS: [&str; 2] = ["/", "/ceremony"];

/// One security header as served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleHeader {
    /// Lower-case header name (an HTTP token, RFC 9110 §5.6.2, without upper-case letters).
    pub name: String,
    /// The exact value bytes as served.
    pub value: Vec<u8>,
}

/// One served file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFile {
    /// Absolute path, e.g. `"/assets/app-3f2a.js"`.
    pub path: String,
    /// The `content-type` it is served with (printable ASCII).
    pub content_type: String,
    /// `SHA-256(content)`.
    pub sha256: [u8; HASH_LEN],
}

/// A web-bundle manifest body (crypto.md §16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebBundleManifest {
    /// Anti-rollback counter; a verifier refuses one below the highest it has seen for the origin.
    pub release_counter: u64,
    /// Creation time, Unix milliseconds (informational).
    pub created_at_ms: u64,
    /// Human-readable version string.
    pub version: String,
    /// Security headers, sorted by name, unique.
    pub headers: Vec<BundleHeader>,
    /// Every served path, sorted by path, unique.
    pub files: Vec<BundleFile>,
}

fn is_token_char_lower(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

impl WebBundleManifest {
    /// Checks the field rules: header names lower-case tokens, paths absolute, content types printable
    /// ASCII, both lists sorted and unique, every [`REQUIRED_HEADERS`] and [`REQUIRED_PATHS`] entry
    /// present.
    pub fn validate(&self) -> Result<(), DeviceError> {
        for h in &self.headers {
            if h.name.is_empty() || !h.name.bytes().all(is_token_char_lower) {
                return Err(DeviceError::InvalidField("header name"));
            }
        }
        for f in &self.files {
            if !f.path.starts_with('/') {
                return Err(DeviceError::InvalidField("path"));
            }
            if f.content_type.is_empty()
                || !f.content_type.bytes().all(|b| (0x20..0x7f).contains(&b))
            {
                return Err(DeviceError::InvalidField("content type"));
            }
        }
        crate::encoding::check_sorted_unique(self.headers.iter().map(|h| h.name.as_bytes()))?;
        crate::encoding::check_sorted_unique(self.files.iter().map(|f| f.path.as_bytes()))?;
        for name in REQUIRED_HEADERS {
            if self.header(name).is_none() {
                return Err(DeviceError::MissingHeader);
            }
        }
        for path in REQUIRED_PATHS {
            if self.file(path).is_none() {
                return Err(DeviceError::MissingFile);
            }
        }
        Ok(())
    }

    /// The signed body (validates first).
    pub fn encode_body(&self) -> Result<Vec<u8>, DeviceError> {
        self.validate()?;
        let mut e = Encoder::new();
        e.tag(tags::WEB_BUNDLE)
            .u8(FMT_V1)
            .u64(self.release_counter)
            .u64(self.created_at_ms)
            .var(self.version.as_bytes())
            .list(
                &self.headers,
                |h| h.name.as_bytes().to_vec(),
                |e, h| {
                    e.var(h.name.as_bytes()).var(&h.value);
                },
            )
            .list(
                &self.files,
                |f| f.path.as_bytes().to_vec(),
                |e, f| {
                    e.var(f.path.as_bytes())
                        .var(f.content_type.as_bytes())
                        .fixed(&f.sha256);
                },
            );
        Ok(e.finish()?)
    }

    /// Parses a body (no signature) and validates it.
    pub fn decode_body(body: &[u8]) -> Result<Self, DeviceError> {
        let mut d = Decoder::new(body);
        d.tag(tags::WEB_BUNDLE)?;
        d.fmt_v1()?;
        let release_counter = d.u64()?;
        let created_at_ms = d.u64()?;
        let version = d.var_str()?.to_owned();
        let headers = d.list(
            8,
            |d| {
                let name = d.var_str()?.to_owned();
                let value = d.var()?.to_vec();
                Ok(BundleHeader { name, value })
            },
            |h| h.name.clone(),
        )?;
        let files = d.list(
            8 + HASH_LEN,
            |d| {
                let path = d.var_str()?.to_owned();
                let content_type = d.var_str()?.to_owned();
                let sha256 = d.array()?;
                Ok(BundleFile {
                    path,
                    content_type,
                    sha256,
                })
            },
            |f| f.path.clone(),
        )?;
        d.finish()?;
        let m = Self {
            release_counter,
            created_at_ms,
            version,
            headers,
            files,
        };
        m.validate()?;
        Ok(m)
    }

    /// Verifies `manifest = body ‖ sig` against the compiled-in `ReleaseSignKP` public key, parses the
    /// body, and refuses a `release_counter` below `highest_seen` (the highest this client has seen for
    /// the origin; `None` on first contact). An equal counter is accepted (the same release fetched
    /// again). The caller stores the returned counter as the new highest only after the file and
    /// header checks pass.
    pub fn verify(
        manifest: &[u8],
        release_key: &Ed25519PublicKey,
        highest_seen: Option<u64>,
    ) -> Result<Self, DeviceError> {
        if manifest.len() < SIG_LEN {
            return Err(DeviceError::Malformed(EncodingError::Truncated {
                needed: SIG_LEN - manifest.len(),
            }));
        }
        let (body, sig) = manifest.split_at(manifest.len() - SIG_LEN);
        release_key.verify_slice(body, sig)?;
        let m = Self::decode_body(body)?;
        if highest_seen.is_some_and(|h| m.release_counter < h) {
            return Err(DeviceError::ReleaseCounterRollback);
        }
        Ok(m)
    }

    /// [`verify`](Self::verify) for the wire form: the base64url `manifest` string from
    /// `/bundle-manifest.json`.
    pub fn verify_b64url(
        manifest_b64: &str,
        release_key: &Ed25519PublicKey,
        highest_seen: Option<u64>,
    ) -> Result<Self, DeviceError> {
        Self::verify(&decode_b64url(manifest_b64)?, release_key, highest_seen)
    }

    /// The manifest entry for `name` (compared ASCII case-insensitively, as HTTP header names are).
    pub fn header(&self, name: &str) -> Option<&BundleHeader> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
    }

    /// The manifest entry for `path` (exact match).
    pub fn file(&self, path: &str) -> Option<&BundleFile> {
        self.files.iter().find(|f| f.path == path)
    }

    /// Checks one fetched file: listed ([`UnknownFile`](DeviceError::UnknownFile)), same content type
    /// ([`ContentTypeMismatch`](DeviceError::ContentTypeMismatch)), same SHA-256
    /// ([`FileHashMismatch`](DeviceError::FileHashMismatch)).
    pub fn check_file(
        &self,
        path: &str,
        content_type: &str,
        content: &[u8],
    ) -> Result<(), DeviceError> {
        let entry = self.file(path).ok_or(DeviceError::UnknownFile)?;
        if entry.content_type != content_type {
            return Err(DeviceError::ContentTypeMismatch);
        }
        let mut e = Encoder::sha256();
        e.fixed(content);
        let digest = e.finish()?;
        if digest != entry.sha256 {
            return Err(DeviceError::FileHashMismatch);
        }
        Ok(())
    }

    /// Checks the security headers of one fetched response: every header the manifest lists must be
    /// served with exactly the listed value (names compared case-insensitively, values byte for byte).
    /// A missing or different `content-security-policy` is [`CspMismatch`](DeviceError::CspMismatch);
    /// any other is [`HeaderMismatch`](DeviceError::HeaderMismatch). Headers the manifest doesn't list
    /// are ignored.
    pub fn check_headers(&self, served: &[(&str, &[u8])]) -> Result<(), DeviceError> {
        for h in &self.headers {
            let mut values = served
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(&h.name))
                .map(|(_, v)| *v);
            // Exactly one served value, equal to the manifest's. A duplicated header is a mismatch.
            let ok = matches!((values.next(), values.next()), (Some(v), None) if v == h.value.as_slice());
            if !ok {
                return Err(if h.name == CSP_HEADER {
                    DeviceError::CspMismatch
                } else {
                    DeviceError::HeaderMismatch
                });
            }
        }
        Ok(())
    }

    /// Test helper: `body ‖ Ed25519(seed, body)`. Release signing happens offline with the owner's
    /// key, never in a shipped core.
    #[cfg(any(test, feature = "test-vectors"))]
    pub fn sign_for_tests(&self, seed: &crate::sig::Ed25519Seed) -> Result<Vec<u8>, DeviceError> {
        let mut out = self.encode_body()?;
        let sig = seed.sign(&out);
        out.extend_from_slice(&sig);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretArray;
    use crate::sig::Ed25519Seed;

    fn manifest() -> WebBundleManifest {
        let mut headers: Vec<BundleHeader> = REQUIRED_HEADERS
            .iter()
            .map(|n| BundleHeader {
                name: (*n).to_owned(),
                value: format!("v-{n}").into_bytes(),
            })
            .collect();
        headers.sort_by(|a, b| a.name.cmp(&b.name));
        WebBundleManifest {
            release_counter: 5,
            created_at_ms: 1,
            version: "0.1.0".into(),
            headers,
            files: vec![
                BundleFile {
                    path: "/".into(),
                    content_type: "text/html".into(),
                    sha256: [1; 32],
                },
                BundleFile {
                    path: "/ceremony".into(),
                    content_type: "text/html".into(),
                    sha256: [2; 32],
                },
            ],
        }
    }

    #[test]
    fn round_trip_and_counter() {
        let seed = Ed25519Seed::from_secret(SecretArray::from_array([3; 32]));
        let pk = seed.public_key().unwrap();
        let m = manifest();
        let signed = m.sign_for_tests(&seed).unwrap();
        assert_eq!(WebBundleManifest::verify(&signed, &pk, None).unwrap(), m);
        assert_eq!(WebBundleManifest::verify(&signed, &pk, Some(5)).unwrap(), m);
        assert_eq!(
            WebBundleManifest::verify(&signed, &pk, Some(6)),
            Err(DeviceError::ReleaseCounterRollback)
        );
        let b64 = crate::encoding::encode_b64url(&signed);
        assert_eq!(
            WebBundleManifest::verify_b64url(&b64, &pk, None).unwrap(),
            m
        );
        assert!(WebBundleManifest::verify(&signed[..10], &pk, None).is_err());
    }

    #[test]
    fn field_rules() {
        let mut m = manifest();
        m.headers.retain(|h| h.name != "referrer-policy");
        assert_eq!(m.encode_body(), Err(DeviceError::MissingHeader));

        let mut m = manifest();
        m.files.remove(1);
        assert_eq!(m.encode_body(), Err(DeviceError::MissingFile));

        let mut m = manifest();
        m.files.swap(0, 1);
        assert_eq!(
            m.encode_body(),
            Err(DeviceError::Malformed(EncodingError::Unsorted))
        );

        let mut m = manifest();
        m.headers[0].name = "Content-Security-Policy".into();
        assert!(matches!(m.encode_body(), Err(DeviceError::InvalidField(_))));

        let mut m = manifest();
        m.files[1].path = "ceremony".into();
        assert!(matches!(m.encode_body(), Err(DeviceError::InvalidField(_))));
    }

    #[test]
    fn served_header_checks() {
        let m = manifest();
        let mut served: Vec<(String, Vec<u8>)> = m
            .headers
            .iter()
            .map(|h| (h.name.to_ascii_uppercase(), h.value.clone()))
            .collect();
        served.push(("x-other".into(), b"ignored".to_vec()));
        let view = |s: &Vec<(String, Vec<u8>)>| -> Vec<(String, Vec<u8>)> { s.clone() };
        let check = |s: &[(String, Vec<u8>)]| {
            let refs: Vec<(&str, &[u8])> =
                s.iter().map(|(n, v)| (n.as_str(), v.as_slice())).collect();
            m.check_headers(&refs)
        };
        assert_eq!(check(&served), Ok(()));
        let mut dup = view(&served);
        dup.push(("referrer-policy".into(), b"v-referrer-policy".to_vec()));
        assert_eq!(check(&dup), Err(DeviceError::HeaderMismatch));
        let no_csp: Vec<_> = served
            .iter()
            .filter(|(n, _)| !n.eq_ignore_ascii_case(CSP_HEADER))
            .cloned()
            .collect();
        assert_eq!(check(&no_csp), Err(DeviceError::CspMismatch));
    }
}
