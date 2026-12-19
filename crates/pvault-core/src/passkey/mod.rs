//! The passkey authenticator of the browser extension (PLAN §4 "Passkeys (D5b)"; data-model.md §2.4
//! `PasskeyRef` / `PasskeySecret`; threat-model.md TM-R26).
//!
//! When the extension answers `navigator.credentials.create/get` itself, the browser's own origin and
//! RP ID checks no longer run, so this module does them (TM-R26):
//!
//! - [`Caller::from_urls`]: the calling frame and the tab's top page come from the browser (the
//!   extension passes `sender.url` / `sender.tab.url`, never page data). https only, IP hosts refused.
//!   `origin`, `crossOrigin` and `topOrigin` of `clientDataJSON` are built from these alone.
//! - [`check_rp_id`]: the RP ID equals the calling frame's host or is a registrable suffix of it (the
//!   core's PSL, url-matching.md §2), never a public suffix, never an IP.
//! - [`CreateOptions::parse`] / [`GetOptions::parse`]: the WebAuthn L3 JSON forms
//!   (`PublicKeyCredentialCreationOptionsJSON` / `…RequestOptionsJSON`), strict and bounded.
//!
//! The authenticator itself (WebAuthn L3 §6): ES256 keys from the OS RNG (`p256`), a random 32-byte
//! credential id, `authenticatorData` with the RP ID hash, flags UP, UV only when the user was
//! verified, BE = BS = 1 (a synced credential), AT on registration; AAGUID all zero; the public key as
//! a COSE_Key (EC2, P-256, ES256); attestation format `"none"`; sign count always 0 (data-model.md
//! §2.4: synced credentials are never written per assertion). Assertions sign
//! `authenticatorData ‖ SHA-256(clientDataJSON)` with ECDSA P-256 / SHA-256, DER-encoded.
//!
//! Responses are the L3 `toJSON()` forms (`RegistrationResponseJSON`, `AuthenticationResponseJSON`),
//! base64url binary members, so the extension turns them into a `PublicKeyCredential` for the page.

use ciborium::Value as Cbor;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::encoding::{decode_b64url, encode_b64url};
use crate::matcher::{Host, Scheme, normalise, normalise_top, registrable_domain};
use crate::model::{Extra, Ms, PasskeyRef, PasskeySecret};
use crate::rng::SecureRng;
use crate::secret::SecretBytes;

mod manage;
#[cfg(test)]
mod tests;

pub use manage::{DAY_MS, PasskeyInfo, mark_used, passkey_infos, remove, set_label, utc_day};

/// COSE algorithm ES256 (ECDSA P-256 with SHA-256), the only one this authenticator creates.
pub const COSE_ES256: i64 = -7;
/// Length of a new credential id.
pub const CREDENTIAL_ID_LEN: usize = 32;
/// The AAGUID of a credential made here: all zero (no attestation, WebAuthn L3 §6.5.1).
pub const AAGUID: [u8; 16] = [0; 16];

/// Longest options JSON accepted.
pub const MAX_OPTIONS_JSON: usize = 64 * 1024;
const MAX_CHALLENGE: usize = 1024;
const MAX_USER_ID: usize = 64;
const MAX_CRED_ID: usize = 1023;
const MAX_NAME: usize = 1024;
const MAX_CREDENTIAL_LIST: usize = 256;

// authenticatorData flags (WebAuthn L3 §6.1).
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// Why a passkey request was refused. The extension falls back to the browser's own implementation
/// for most of these (the browser then applies its own rules and errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyError {
    /// The options JSON is malformed, too large or misses a required member.
    #[error("malformed WebAuthn options")]
    BadOptions,
    /// The calling frame or the top page is not https.
    #[error("passkeys need an https page")]
    InsecureOrigin,
    /// The calling frame's host is an IP address (WebAuthn needs a domain).
    #[error("passkeys need a domain, not an IP address")]
    IpOrigin,
    /// The calling frame's or top page's URL doesn't parse.
    #[error("bad page URL")]
    BadUrl,
    /// The RP ID is not a valid domain, or is a public suffix / single label.
    #[error("invalid RP ID")]
    RpIdInvalid,
    /// The RP ID is neither the frame's host nor a registrable suffix of it.
    #[error("RP ID does not belong to the calling frame")]
    RpIdMismatch,
    /// `pubKeyCredParams` doesn't allow ES256.
    #[error("no supported algorithm")]
    UnsupportedAlgorithm,
    /// The RP asked for a roaming authenticator (`authenticatorAttachment: "cross-platform"`).
    #[error("the RP asked for a security key")]
    CrossPlatformRequired,
    /// A stored passkey this authenticator can't use (unknown algorithm, bad key).
    #[error("stored passkey unusable")]
    BadKey,
    /// The OS random number generator failed.
    #[error("rng failed")]
    Rng,
    /// `excludeCredentials` names a passkey the vault holds for this RP ID (WebAuthn
    /// `InvalidStateError`).
    #[error("the vault already holds an excluded credential")]
    Excluded,
    /// No passkey of the vault fits the request (RP ID, allow list, credential id).
    #[error("no matching passkey")]
    NoCredential,
    /// The login is sensitive (D24): the caller must pass a fresh re-auth.
    #[error("re-authentication required")]
    ReauthRequired,
    /// The login's `passkeys` and `passkey_secrets` sets differ (data-model §2.4): unusable.
    #[error("passkey parts inconsistent")]
    Inconsistent,
    /// The target item is not a login this client can write.
    #[error("not a writable login")]
    NotALogin,
    /// The account has no writable vault.
    #[error("no writable vault")]
    NoWritableVault,
    /// More than one writable vault and none was named (review P4B-5).
    #[error("pick a vault")]
    VaultChoiceRequired,
    /// The named vault is not writable.
    #[error("vault not writable")]
    NotWritable,
    /// The credential id is held by more than one login and none was named (review P4C-5).
    #[error("credential id held by several logins")]
    Ambiguous,
    /// A passkey label longer than 128 characters (data-model §21.1).
    #[error("passkey label too long")]
    LabelTooLong,
}

impl PasskeyError {
    /// Stable snake_case code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadOptions => "passkey_bad_options",
            Self::InsecureOrigin => "passkey_insecure_origin",
            Self::IpOrigin => "passkey_ip_origin",
            Self::BadUrl => "passkey_bad_url",
            Self::RpIdInvalid => "passkey_rp_id_invalid",
            Self::RpIdMismatch => "passkey_rp_id_mismatch",
            Self::UnsupportedAlgorithm => "passkey_unsupported_algorithm",
            Self::CrossPlatformRequired => "passkey_cross_platform",
            Self::BadKey => "passkey_bad_key",
            Self::Rng => "rng_failed",
            Self::Excluded => "passkey_excluded",
            Self::NoCredential => "passkey_no_credential",
            Self::ReauthRequired => "reauth_required",
            Self::Inconsistent => "passkey_inconsistent",
            Self::NotALogin => "not_a_login",
            Self::NoWritableVault => "no_writable_vault",
            Self::VaultChoiceRequired => "vault_choice_required",
            Self::NotWritable => "not_writable",
            Self::Ambiguous => "passkey_ambiguous",
            Self::LabelTooLong => "passkey_label_too_long",
        }
    }
}

type Result<T> = core::result::Result<T, PasskeyError>;

// ---------------------------------------------------------------------------------------------------
// The caller (TM-R26)

/// The calling frame as the browser reported it, reduced to what WebAuthn needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The frame's serialized origin (`clientDataJSON.origin`).
    pub origin: String,
    /// The frame's host (a domain, lower-case A-labels).
    pub host: String,
    /// The frame is not same-origin with the top page (`clientDataJSON.crossOrigin`).
    pub cross_origin: bool,
    /// The top page's origin, only when `cross_origin` (`clientDataJSON.topOrigin`).
    pub top_origin: Option<String>,
}

impl Caller {
    /// From the browser-reported URL of the calling frame and of the tab's top page (`None` when the
    /// frame is the top page). Both must be https; the frame's host must be a domain.
    pub fn from_urls(frame_url: &str, top_url: Option<&str>) -> Result<Self> {
        Self::from_frame_chain(frame_url, top_url, &[])
    }

    /// Like [`from_urls`](Self::from_urls), with the origins of every ancestor frame (nearest first,
    /// the top page's last; Chromium's `location.ancestorOrigins`; review P4C-6). `crossOrigin` is
    /// true when **any** ancestor is not same-origin with the frame (WebAuthn L3 §5.8.1: "not
    /// same-origin with its ancestors"), so an A → B → A frame is cross-origin. An ancestor that
    /// doesn't parse (an opaque `"null"`, a masked entry) counts as cross-origin. Ancestors for the top
    /// page itself (`top_url` = `None`) are refused (`BadUrl`).
    pub fn from_frame_chain(
        frame_url: &str,
        top_url: Option<&str>,
        ancestor_origins: &[&str],
    ) -> Result<Self> {
        if top_url.is_none() && !ancestor_origins.is_empty() {
            return Err(PasskeyError::BadUrl);
        }
        let frame = normalise(frame_url, false).map_err(|_| PasskeyError::BadUrl)?;
        if frame.scheme != Scheme::Https {
            return Err(PasskeyError::InsecureOrigin);
        }
        let Host::Domain(host) = &frame.host else {
            return Err(PasskeyError::IpOrigin);
        };
        let top = match top_url {
            None => None,
            Some(t) => {
                let t = normalise(t, false).map_err(|_| PasskeyError::BadUrl)?;
                // A frame in an http page is not a secure context: the browser wouldn't expose
                // WebAuthn there.
                if t.scheme != Scheme::Https {
                    return Err(PasskeyError::InsecureOrigin);
                }
                Some(t)
            }
        };
        let cross_origin = top.as_ref().is_some_and(|t| !t.same_origin(&frame))
            || ancestor_origins
                .iter()
                .any(|a| !normalise(a, false).is_ok_and(|a| a.same_origin(&frame)));
        Ok(Self {
            origin: frame.origin_string(),
            host: host.clone(),
            cross_origin,
            top_origin: top.filter(|_| cross_origin).map(|t| t.origin_string()),
        })
    }
}

/// The WebAuthn RP ID check (L3 §5.1.3 step 8 / §5.1.4 step 6, TM-R26): `rp_id` (normalised: lower
/// case, A-labels) must equal `caller.host` or be a registrable suffix of it, i.e. a parent domain
/// that is not a public suffix (the core's PSL). IPs, single labels and public suffixes are refused.
/// Returns the normalised RP ID.
pub fn check_rp_id(rp_id: &str, caller: &Caller) -> Result<String> {
    if rp_id.is_empty() || rp_id.len() > 253 || rp_id.ends_with('.') {
        return Err(PasskeyError::RpIdInvalid);
    }
    let norm = normalise_top(rp_id).map_err(|_| PasskeyError::RpIdInvalid)?;
    // normalise_top accepts bracketed IPv6 and IPv4 literals; an RP ID is a domain.
    let host = normalise(&format!("https://{norm}/"), false)
        .map_err(|_| PasskeyError::RpIdInvalid)?
        .host;
    let Host::Domain(rp) = &host else {
        return Err(PasskeyError::RpIdInvalid);
    };
    // A registrable domain or a name under one: never a public suffix or a single label.
    if registrable_domain(&host).is_none() {
        return Err(PasskeyError::RpIdInvalid);
    }
    let h = caller.host.as_str();
    let under = h == rp
        || (h.len() > rp.len()
            && h.ends_with(rp.as_str())
            && h.as_bytes()[h.len() - rp.len() - 1] == b'.');
    if !under {
        return Err(PasskeyError::RpIdMismatch);
    }
    Ok(rp.clone())
}

// ---------------------------------------------------------------------------------------------------
// clientDataJSON (WebAuthn L3 §5.8.1.1)

/// Which ceremony a `clientDataJSON` is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ceremony {
    /// `webauthn.create`
    Create,
    /// `webauthn.get`
    Get,
}

/// L3 §5.8.1.1 CCDToString: a JSON string with only `"`, `\` and controls escaped.
fn ccd_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `clientDataJSON` in the L3 serialisation order: `type`, `challenge`, `origin`, `crossOrigin`, then
/// `topOrigin` when cross-origin. Every value but the challenge comes from [`Caller`].
pub fn client_data_json(kind: Ceremony, challenge: &[u8], caller: &Caller) -> String {
    let mut s = String::from("{\"type\":");
    ccd_string(
        &mut s,
        match kind {
            Ceremony::Create => "webauthn.create",
            Ceremony::Get => "webauthn.get",
        },
    );
    s.push_str(",\"challenge\":");
    ccd_string(&mut s, &encode_b64url(challenge));
    s.push_str(",\"origin\":");
    ccd_string(&mut s, &caller.origin);
    s.push_str(",\"crossOrigin\":");
    s.push_str(if caller.cross_origin { "true" } else { "false" });
    if let Some(t) = caller.top_origin.as_deref().filter(|_| caller.cross_origin) {
        s.push_str(",\"topOrigin\":");
        ccd_string(&mut s, t);
    }
    s.push('}');
    s
}

// ---------------------------------------------------------------------------------------------------
// Options (WebAuthn L3 §5.1.8 JSON forms)

/// `userVerification`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    /// The RP needs UV: the extension asks for the `MP`.
    Required,
    /// Default; unknown values map here (L3: unknown enum values are ignored).
    Preferred,
    /// The RP doesn't want UV.
    Discouraged,
}

impl UserVerification {
    fn parse(v: Option<&Value>) -> Result<Self> {
        Ok(match v {
            None | Some(Value::Null) => Self::Preferred,
            Some(Value::String(s)) => match s.as_str() {
                "required" => Self::Required,
                "discouraged" => Self::Discouraged,
                _ => Self::Preferred,
            },
            Some(_) => return Err(PasskeyError::BadOptions),
        })
    }

    /// Whether the RP requires UV.
    pub fn required(self) -> bool {
        self == Self::Required
    }
}

fn obj(v: &Value) -> Result<&Map<String, Value>> {
    v.as_object().ok_or(PasskeyError::BadOptions)
}

fn text<'a>(m: &'a Map<String, Value>, k: &str) -> Result<Option<&'a str>> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= MAX_NAME => Ok(Some(s)),
        Some(_) => Err(PasskeyError::BadOptions),
    }
}

fn bin(m: &Map<String, Value>, k: &str, min: usize, max: usize) -> Result<Vec<u8>> {
    let s = match m.get(k) {
        Some(Value::String(s)) => s,
        _ => return Err(PasskeyError::BadOptions),
    };
    let b = decode_b64url(s).map_err(|_| PasskeyError::BadOptions)?;
    if b.len() < min || b.len() > max {
        return Err(PasskeyError::BadOptions);
    }
    Ok(b)
}

/// `allowCredentials` / `excludeCredentials`: the ids of `type: "public-key"` descriptors (others are
/// ignored, L3 §5.10.3).
fn credential_list(m: &Map<String, Value>, k: &str) -> Result<Vec<Vec<u8>>> {
    let list = match m.get(k) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(a)) if a.len() <= MAX_CREDENTIAL_LIST => a,
        Some(_) => return Err(PasskeyError::BadOptions),
    };
    let mut out = Vec::new();
    for d in list {
        let d = obj(d)?;
        if text(d, "type")? != Some("public-key") {
            continue;
        }
        out.push(bin(d, "id", 1, MAX_CRED_ID)?);
    }
    Ok(out)
}

fn parse_json(json: &str) -> Result<Value> {
    if json.len() > MAX_OPTIONS_JSON {
        return Err(PasskeyError::BadOptions);
    }
    serde_json::from_str(json).map_err(|_| PasskeyError::BadOptions)
}

fn wants_cred_props(m: &Map<String, Value>) -> Result<bool> {
    match m.get("extensions") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Object(e)) => Ok(e.get("credProps") == Some(&Value::Bool(true))),
        Some(_) => Err(PasskeyError::BadOptions),
    }
}

/// `PublicKeyCredentialCreationOptionsJSON`, checked against the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateOptions {
    /// The checked RP ID ([`check_rp_id`]; the frame's host when the options name none).
    pub rp_id: String,
    /// `rp.name` (display only).
    pub rp_name: String,
    /// `user.id`, 1–64 bytes.
    pub user_handle: Vec<u8>,
    /// `user.name`.
    pub user_name: String,
    /// `user.displayName`.
    pub user_display_name: String,
    /// `challenge`.
    pub challenge: Vec<u8>,
    /// `excludeCredentials` ids.
    pub exclude: Vec<Vec<u8>>,
    /// `authenticatorSelection.userVerification`.
    pub user_verification: UserVerification,
    /// `extensions.credProps` was asked for.
    pub cred_props: bool,
}

impl CreateOptions {
    /// Parses and checks the options for `caller` (RP ID, algorithm, attachment).
    pub fn parse(json: &str, caller: &Caller) -> Result<Self> {
        let v = parse_json(json)?;
        let m = obj(&v)?;
        let rp = obj(m.get("rp").ok_or(PasskeyError::BadOptions)?)?;
        let rp_id = check_rp_id(text(rp, "id")?.unwrap_or(&caller.host), caller)?;
        let user = obj(m.get("user").ok_or(PasskeyError::BadOptions)?)?;
        let user_handle = bin(user, "id", 1, MAX_USER_ID)?;
        let user_name = text(user, "name")?
            .ok_or(PasskeyError::BadOptions)?
            .to_owned();
        let user_display_name = text(user, "displayName")?.unwrap_or_default().to_owned();
        let challenge = bin(m, "challenge", 1, MAX_CHALLENGE)?;
        // L3 §5.1.3 step 10: an empty list means ES256 and RS256; else ES256 must be listed.
        let params = match m.get("pubKeyCredParams") {
            Some(Value::Array(a)) if a.len() <= MAX_CREDENTIAL_LIST => a,
            _ => return Err(PasskeyError::BadOptions),
        };
        let mut es256 = params.is_empty();
        for p in params {
            let p = obj(p)?;
            if text(p, "type")? == Some("public-key")
                && p.get("alg").and_then(Value::as_i64) == Some(COSE_ES256)
            {
                es256 = true;
            }
        }
        if !es256 {
            return Err(PasskeyError::UnsupportedAlgorithm);
        }
        let mut user_verification = UserVerification::Preferred;
        match m.get("authenticatorSelection") {
            None | Some(Value::Null) => {}
            Some(s) => {
                let s = obj(s)?;
                if text(s, "authenticatorAttachment")? == Some("cross-platform") {
                    return Err(PasskeyError::CrossPlatformRequired);
                }
                user_verification = UserVerification::parse(s.get("userVerification"))?;
            }
        }
        Ok(Self {
            rp_name: text(rp, "name")?.unwrap_or(&rp_id).to_owned(),
            rp_id,
            user_handle,
            user_name,
            user_display_name,
            challenge,
            exclude: credential_list(m, "excludeCredentials")?,
            user_verification,
            cred_props: wants_cred_props(m)?,
        })
    }
}

/// `PublicKeyCredentialRequestOptionsJSON`, checked against the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetOptions {
    /// The checked RP ID (`rpId`, or the frame's host).
    pub rp_id: String,
    /// `challenge`.
    pub challenge: Vec<u8>,
    /// `allowCredentials` ids; empty = any discoverable credential of the RP.
    pub allow: Vec<Vec<u8>>,
    /// `userVerification`.
    pub user_verification: UserVerification,
}

impl GetOptions {
    /// Parses and checks the options for `caller` (RP ID).
    pub fn parse(json: &str, caller: &Caller) -> Result<Self> {
        let v = parse_json(json)?;
        let m = obj(&v)?;
        Ok(Self {
            rp_id: check_rp_id(text(m, "rpId")?.unwrap_or(&caller.host), caller)?,
            challenge: bin(m, "challenge", 1, MAX_CHALLENGE)?,
            allow: credential_list(m, "allowCredentials")?,
            user_verification: UserVerification::parse(m.get("userVerification"))?,
        })
    }

    /// Whether the stored passkey `r` may answer these options: same RP ID, and listed in
    /// `allowCredentials` when that is not empty.
    pub fn accepts(&self, r: &PasskeyRef) -> bool {
        r.rp_id == self.rp_id && (self.allow.is_empty() || self.allow.contains(&r.credential_id))
    }
}

// ---------------------------------------------------------------------------------------------------
// The authenticator

/// `authenticatorData` (L3 §6.1): `SHA-256(rp_id) ‖ flags ‖ signCount (0)` and, for a registration,
/// the attested credential data `AAGUID ‖ len(credId) ‖ credId ‖ COSE_Key`. Flags: UP always, UV when
/// `uv`, BE and BS always (a synced credential), AT with attested data.
pub fn authenticator_data(rp_id: &str, uv: bool, attested: Option<(&[u8], &[u8])>) -> Vec<u8> {
    let mut d = Vec::with_capacity(37 + attested.map_or(0, |(c, k)| 18 + c.len() + k.len()));
    d.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    let mut flags = FLAG_UP | FLAG_BE | FLAG_BS;
    if uv {
        flags |= FLAG_UV;
    }
    if attested.is_some() {
        flags |= FLAG_AT;
    }
    d.push(flags);
    d.extend_from_slice(&0u32.to_be_bytes());
    if let Some((cred_id, cose)) = attested {
        d.extend_from_slice(&AAGUID);
        // Credential ids are at most 1023 bytes (checked by the callers).
        d.extend_from_slice(
            &u16::try_from(cred_id.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        d.extend_from_slice(cred_id);
        d.extend_from_slice(cose);
    }
    d
}

fn cbor_bytes(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap_or_else(|_| unreachable!("CBOR into a Vec"));
    out
}

/// The COSE_Key (RFC 9053 §7.1.1, EC2) of a P-256 public key, in CTAP2 canonical key order
/// (`1, 3, -1, -2, -3`).
pub fn cose_key_es256(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let b = point.as_bytes();
    // Uncompressed SEC1: 0x04 ‖ x (32) ‖ y (32).
    let (x, y) = (&b[1..33], &b[33..65]);
    cbor_bytes(&Cbor::Map(vec![
        (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
        (Cbor::Integer(3.into()), Cbor::Integer(COSE_ES256.into())),
        (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
        (Cbor::Integer((-2).into()), Cbor::Bytes(x.to_vec())),
        (Cbor::Integer((-3).into()), Cbor::Bytes(y.to_vec())),
    ]))
}

/// The `"none"` attestation object: `{fmt: "none", attStmt: {}, authData}` (canonical key order).
pub fn attestation_object_none(auth_data: &[u8]) -> Vec<u8> {
    cbor_bytes(&Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
        (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
        (
            Cbor::Text("authData".into()),
            Cbor::Bytes(auth_data.to_vec()),
        ),
    ]))
}

fn signing_key(secret: &PasskeySecret) -> Result<SigningKey> {
    if secret.alg != COSE_ES256 {
        return Err(PasskeyError::BadKey);
    }
    SigningKey::from_pkcs8_der(secret.private_key.expose_secret()).map_err(|_| PasskeyError::BadKey)
}

/// Whether a `pubKeyCredParams` algorithm list allows ES256: empty means "ES256 and RS256" (L3
/// §5.1.3 step 10).
pub fn algs_allow_es256(algs: &[i64]) -> bool {
    algs.is_empty() || algs.contains(&COSE_ES256)
}

/// The SHA-256 of a `clientDataJSON` (what every platform authenticator signs over).
pub fn client_data_hash(client_data_json: &str) -> [u8; 32] {
    Sha256::digest(client_data_json.as_bytes()).into()
}

/// A new credential (`authenticatorMakeCredential`, CTAP 2.2 §6.1, as a platform authenticator).
pub struct MadeCredential {
    /// The overview part to store.
    pub reference: PasskeyRef,
    /// The details part to store (private key, PKCS#8).
    pub secret: PasskeySecret,
    /// The `"none"` attestation object.
    pub attestation_object: Vec<u8>,
    /// The attested `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// The public key as SubjectPublicKeyInfo DER (`getPublicKey()`).
    pub public_key_spki: Vec<u8>,
}

/// Makes an ES256 credential for `rp_id` (already checked by the caller: [`check_rp_id`] in the
/// extension, the OS on mobile): a key and a 32-byte credential id from `rng` (draw order: key, id),
/// the attested `authenticatorData` (UP, UV when `uv`, BE, BS, AT, counter 0) and a `"none"`
/// attestation object. `client_data_hash` is taken for the CTAP shape; `"none"` signs nothing.
/// `algs` = the RP's `pubKeyCredParams` algorithms ([`algs_allow_es256`]).
#[allow(clippy::too_many_arguments)]
pub fn make_credential<R: SecureRng>(
    rng: &mut R,
    rp_id: &str,
    user_handle: &[u8],
    user_name: &str,
    user_display_name: Option<&str>,
    _client_data_hash: &[u8; 32],
    algs: &[i64],
    uv: bool,
    now: Ms,
) -> Result<MadeCredential> {
    if !algs_allow_es256(algs) {
        return Err(PasskeyError::UnsupportedAlgorithm);
    }
    if user_handle.is_empty() || user_handle.len() > MAX_USER_ID || rp_id.is_empty() {
        return Err(PasskeyError::BadOptions);
    }
    let key = rng
        .with_crypto_rng(|c| SigningKey::try_generate_from_rng(c))
        .map_err(|_| PasskeyError::Rng)?
        .map_err(|_| PasskeyError::Rng)?;
    let credential_id = rng
        .array::<CREDENTIAL_ID_LEN>()
        .map_err(|_| PasskeyError::Rng)?
        .to_vec();
    let pkcs8 = key.to_pkcs8_der().map_err(|_| PasskeyError::BadKey)?;
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| PasskeyError::BadKey)?;
    let cose = cose_key_es256(&key);
    let authenticator_data = authenticator_data(rp_id, uv, Some((&credential_id, &cose)));
    Ok(MadeCredential {
        reference: PasskeyRef {
            credential_id: credential_id.clone(),
            rp_id: rp_id.to_owned(),
            user_handle: user_handle.to_vec(),
            user_name: user_name.to_owned(),
            user_display_name: user_display_name
                .filter(|d| !d.is_empty())
                .map(str::to_owned),
            created_at: now,
            label: None,
            extra: Extra::default(),
        },
        secret: PasskeySecret {
            credential_id,
            alg: COSE_ES256,
            private_key: SecretBytes::from_slice(pkcs8.as_bytes()),
            sign_count: 0,
            backup_eligible: true,
            backup_state: true,
            last_used_at: None,
            extra: Extra::default(),
        },
        attestation_object: attestation_object_none(&authenticator_data),
        authenticator_data,
        public_key_spki: spki.as_bytes().to_vec(),
    })
}

/// An assertion (`authenticatorGetAssertion`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The credential used.
    pub credential_id: Vec<u8>,
    /// Its user handle.
    pub user_handle: Vec<u8>,
    /// `authenticatorData` (UP, UV when verified, BE, BS, counter 0).
    pub authenticator_data: Vec<u8>,
    /// ECDSA P-256 / SHA-256 over `authenticatorData ‖ client_data_hash`, DER.
    pub signature: Vec<u8>,
}

/// Signs an assertion with a stored passkey for `rp_id` (which must be the passkey's own).
pub fn get_assertion(
    rp_id: &str,
    reference: &PasskeyRef,
    secret: &PasskeySecret,
    client_data_hash: &[u8; 32],
    uv: bool,
) -> Result<Assertion> {
    if reference.rp_id != rp_id || reference.credential_id != secret.credential_id {
        return Err(PasskeyError::BadKey);
    }
    let key = signing_key(secret)?;
    let auth_data = authenticator_data(rp_id, uv, None);
    let mut signed = auth_data.clone();
    signed.extend_from_slice(client_data_hash);
    let sig: Signature = key.try_sign(&signed).map_err(|_| PasskeyError::BadKey)?;
    Ok(Assertion {
        credential_id: reference.credential_id.clone(),
        user_handle: reference.user_handle.clone(),
        authenticator_data: auth_data,
        signature: sig.to_der().as_bytes().to_vec(),
    })
}

/// `RegistrationResponseJSON` (L3 §5.1) of a credential made for `client_data_json`, from the parts
/// [`make_credential`] (or the client's `passkey_create`) returned.
pub fn registration_response_json(
    client_data_json: &str,
    credential_id: &[u8],
    attestation_object: &[u8],
    authenticator_data: &[u8],
    public_key_spki: &[u8],
    cred_props: bool,
) -> String {
    let mut ext = Map::new();
    if cred_props {
        ext.insert("credProps".into(), json!({"rk": true}));
    }
    let id = encode_b64url(credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": encode_b64url(client_data_json.as_bytes()),
            "attestationObject": encode_b64url(attestation_object),
            "authenticatorData": encode_b64url(authenticator_data),
            "transports": ["internal"],
            "publicKey": encode_b64url(public_key_spki),
            "publicKeyAlgorithm": COSE_ES256,
        },
        "clientExtensionResults": ext,
    })
    .to_string()
}

/// `AuthenticationResponseJSON` (L3 §5.1) of an assertion over `client_data_json`.
pub fn assertion_response_json(client_data_json: &str, a: &Assertion) -> String {
    let id = encode_b64url(&a.credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": encode_b64url(client_data_json.as_bytes()),
            "authenticatorData": encode_b64url(&a.authenticator_data),
            "signature": encode_b64url(&a.signature),
            "userHandle": encode_b64url(&a.user_handle),
        },
        "clientExtensionResults": {},
    })
    .to_string()
}

/// A new passkey made for the extension: both stored parts and the registration response JSON.
pub struct NewPasskey {
    /// The overview part.
    pub reference: PasskeyRef,
    /// The details part (private key, PKCS#8).
    pub secret: PasskeySecret,
    /// `RegistrationResponseJSON` (L3 §5.1), not a secret.
    pub response_json: String,
}

/// The extension's `navigator.credentials.create`: [`client_data_json`] from the caller,
/// [`make_credential`], [`registration_response_json`].
pub fn create<R: SecureRng>(
    rng: &mut R,
    options: &CreateOptions,
    caller: &Caller,
    uv: bool,
    now: Ms,
) -> Result<NewPasskey> {
    let cdj = client_data_json(Ceremony::Create, &options.challenge, caller);
    let made = make_credential(
        rng,
        &options.rp_id,
        &options.user_handle,
        &options.user_name,
        Some(&options.user_display_name),
        &client_data_hash(&cdj),
        &[COSE_ES256],
        uv,
        now,
    )?;
    let response_json = registration_response_json(
        &cdj,
        &made.reference.credential_id,
        &made.attestation_object,
        &made.authenticator_data,
        &made.public_key_spki,
        options.cred_props,
    );
    Ok(NewPasskey {
        reference: made.reference,
        secret: made.secret,
        response_json,
    })
}

/// The extension's `navigator.credentials.get` with a stored passkey: [`client_data_json`] from the
/// caller, [`get_assertion`] after [`GetOptions::accepts`], [`assertion_response_json`].
pub fn assert(
    options: &GetOptions,
    caller: &Caller,
    reference: &PasskeyRef,
    secret: &PasskeySecret,
    uv: bool,
) -> Result<String> {
    if !options.accepts(reference) {
        return Err(PasskeyError::BadKey);
    }
    let cdj = client_data_json(Ceremony::Get, &options.challenge, caller);
    let a = get_assertion(
        &options.rp_id,
        reference,
        secret,
        &client_data_hash(&cdj),
        uv,
    )?;
    Ok(assertion_response_json(&cdj, &a))
}
