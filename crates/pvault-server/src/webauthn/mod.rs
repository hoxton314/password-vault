//! The WebAuthn relying party (api.md §2; research/webauthn-spike.md; D52, D57, D58) on
//! `webauthn-rs` 0.6.2's **attested-passkey** API:
//!
//! - registration: `userVerification: "required"` (D52), `attestation: "direct"` with the pinned
//!   YubiKey 5 Series allowlist of [`yubikey`] (D58), `authenticatorAttachment: "cross-platform"`,
//!   `residentKey: "discouraged"`, `excludeCredentials`, credProtect "UV required"; credentials with
//!   the BE (backup-eligible) flag are refused by the crate;
//! - assertion: `userVerification: "required"`, `allowCredentials` = the given keys;
//! - `hints` overridden to `["security-key"]` on the options JSON (the crate sends
//!   `["client-device", "security-key"]`; `hints` isn't part of the stored state);
//! - one `Webauthn` instance accepts every configured origin (`https://vault.example.com`, the
//!   Linux label `https://linux.pvault.invalid`, the pinned `chrome-extension://<id>`); the D38
//!   platform ↔ origin binding is **ours**: after the crate's checks we read `clientDataJSON.origin`
//!   and compare it, as an exact string, with the one origin the ceremony's platform allows
//!   ([`Origins::for_platform`]).
//!
//! Every crate error maps to `422 webauthn_failed` with a `details.reason` ([`Reason`]).
//!
//! Ceremony state (`AttestedPasskeyRegistration` / `AttestedPasskeyAuthentication`) and stored
//! credentials (`AttestedPasskey`) are serde JSON, kept server-side only (`ceremonies.webauthn_state`,
//! `webauthn_credentials.credential`). They are opaque and versioned by the crate: test stored rows on
//! every `webauthn-rs` upgrade.
//!
//! The attestation chain is checked against the **system** clock by the crate (`crypto-glue`'s X.509
//! store), not the server's injectable clock; the pinned roots are valid to 2050 and later.

pub mod mds;
pub mod yubikey;

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use serde_json::{Value, json};
use webauthn_rs::prelude::{
    AttestationCaList, AttestationCaListBuilder, AttestationMetadata, AttestedPasskey,
    AttestedPasskeyAuthentication, AttestedPasskeyRegistration, AuthenticationResult,
    AuthenticatorAttachment, PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, Webauthn,
    WebauthnBuilder, WebauthnError,
};

use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::http::role::Platform;

/// Where a registration's trust comes from (api.md §20.2).
#[derive(Debug, Clone)]
pub enum Trust {
    /// A verified BLOB is in use: its accepted entries (§20.1).
    Mds(Arc<mds::MdsData>),
    /// No MDS data and `without_mds = yubikey` (or a legacy config without `[policy]`): D58's pinned
    /// Yubico roots and AAGUID list.
    Yubikey,
    /// No MDS data and `without_mds = refuse` (or not chosen): `503 mds_unavailable`.
    Refuse,
}

impl Trust {
    /// The trust in force now.
    pub fn current() -> Self {
        if let Some(d) = mds::current() {
            return Self::Mds(d);
        }
        match crate::policy::runtime::without_mds() {
            Some(crate::policy::WithoutMds::Yubikey) => Self::Yubikey,
            Some(crate::policy::WithoutMds::Refuse) => Self::Refuse,
            // Not chosen: a legacy `server.toml` without `[policy]` keeps today's YubiKey list;
            // with a `[policy]` table the admin must choose (api.md §20.2: nothing is assumed).
            None if !crate::policy::runtime::policy_present() => Self::Yubikey,
            None => Self::Refuse,
        }
    }
}

/// `rp.name` in registration options.
pub const RP_NAME: &str = "password-vault";

/// `details.reason` of `422 webauthn_failed` (api.md §1.7, §2; research/webauthn-spike.md §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// `clientDataJSON.origin` isn't an allowed origin, isn't the one the ceremony's platform allows
    /// (D38), or `crossOrigin` was set.
    WrongOrigin,
    /// `rpIdHash` isn't SHA-256 of the RP ID.
    WrongRpId,
    /// UV (or UP) flag missing (D52).
    UvMissing,
    /// BE flag set, or BE/BS inconsistent with the registration (api.md §2 rule 2).
    SyncedCredential,
    /// Attestation missing, self/none, not chaining to a pinned root, or an AAGUID not on the list
    /// (api.md §2 rule 3).
    NotAllowedAuthenticator,
    /// The credential is already registered or in `excludeCredentials` (api.md §2 rule 1).
    ExcludedCredential,
    /// The credential isn't one this ceremony allows (unknown, removed, or the excluded key of a
    /// `key_remove` step-up).
    UnknownCredential,
    /// The sign counter didn't increase (research/webauthn-spike.md §7).
    PossibleClone,
    /// api.md §20.1 rule 2: the model isn't FIDO certified at the required level.
    NotCertified,
    /// api.md §20.1 rule 3: the model has a compromise or `REVOKED` report.
    CompromisedModel,
    /// Anything else: wrong challenge or type, malformed response.
    InvalidResponse,
}

impl Reason {
    /// The wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WrongOrigin => "wrong_origin",
            Self::WrongRpId => "wrong_rp_id",
            Self::UvMissing => "uv_missing",
            Self::SyncedCredential => "synced_credential",
            Self::NotAllowedAuthenticator => "not_allowed_authenticator",
            Self::ExcludedCredential => "excluded_credential",
            Self::UnknownCredential => "unknown_credential",
            Self::PossibleClone => "possible_clone",
            Self::NotCertified => "not_certified",
            Self::CompromisedModel => "compromised_model",
            Self::InvalidResponse => "invalid_response",
        }
    }

    /// `422 webauthn_failed` with `details.reason`.
    pub fn to_error(self) -> ApiError {
        ApiError::webauthn_failed().with_details(json!({ "reason": self.as_str() }))
    }

    /// The wire reason of an api.md §20.1 refusal.
    pub const fn from_refusal(r: mds::Refusal) -> Self {
        match r {
            mds::Refusal::NotAllowed => Self::NotAllowedAuthenticator,
            mds::Refusal::NotCertified => Self::NotCertified,
            mds::Refusal::Compromised => Self::CompromisedModel,
            mds::Refusal::UvMissing => Self::UvMissing,
            mds::Refusal::Synced => Self::SyncedCredential,
        }
    }

    /// The mapping of research/webauthn-spike.md §3.3.
    pub fn from_webauthn(e: &WebauthnError) -> Self {
        use WebauthnError as E;
        match e {
            E::InvalidRPOrigin | E::CredentialCrossOrigin => Self::WrongOrigin,
            E::InvalidRPIDHash => Self::WrongRpId,
            E::UserNotVerified | E::UserNotPresent | E::InconsistentUserVerificationPolicy => {
                Self::UvMissing
            }
            E::CredentialMayNotBeHardwareBound | E::CredentialBackupEligibilityInconsistent => {
                Self::SyncedCredential
            }
            E::AttestationUntrustedAaguid
            | E::AttestationChainNotTrusted(_)
            | E::AttestationNotVerifiable
            | E::AttestationFormatMissingAaguid
            | E::AttestationTrustFailure
            | E::AttestationCertificateAAGUIDMismatch
            | E::AttestationCertificateRequirementsNotMet
            | E::AttestationCertificateTrustStoreEmpty
            | E::AttestationLeafCertMissing
            | E::AttestationNotSupported
            | E::AttestationStatementX5CMissing
            | E::AttestationStatementX5CInvalid
            | E::MissingAttestationCaList
            | E::CredentialInsecureCryptography => Self::NotAllowedAuthenticator,
            // The crate reports a credential id from `excludeCredentials` as
            // `CredentialAlteredAlgFromRequest` (sic, core.rs:745).
            E::CredentialAlteredAlgFromRequest
            | E::CredentialExcludedFromRequest
            | E::CredentialAlreadyExists => Self::ExcludedCredential,
            E::CredentialNotFound => Self::UnknownCredential,
            E::CredentialPossibleCompromise => Self::PossibleClone,
            _ => Self::InvalidResponse,
        }
    }
}

/// The configured `clientDataJSON.origin` values (api.md §2 origin table; config `[webauthn]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origins {
    /// `https://vault.example.com`: web viewer, iOS native prompt, the `/ceremony` page.
    pub web: String,
    /// `https://linux.pvault.invalid`: the raw-CTAP label of the Linux app, daemon and CLI.
    pub linux: String,
    /// `https://windows.pvault.invalid`: the label of the Windows app's `webauthn.dll` ceremonies.
    pub windows: String,
    /// `chrome-extension://<pinned id>` (Phase 4), if configured.
    pub extension: Option<String>,
}

impl Origins {
    /// The one origin a ceremony for `platform` may carry (D38): `linux`/`cli` → the Linux label;
    /// `extension` → the pinned extension origin (none until configured); `web`/`ios`/`android` →
    /// the web origin; `windows` → the Windows label; `macos` → none yet.
    pub fn for_platform(&self, platform: Platform) -> Option<&str> {
        match platform {
            Platform::Linux | Platform::Cli => Some(&self.linux),
            Platform::Extension => self.extension.as_deref(),
            Platform::Web | Platform::Ios | Platform::Android => Some(&self.web),
            Platform::Windows => Some(&self.windows),
            Platform::Macos => None,
        }
    }
}

/// A verified registration.
#[derive(Debug, Clone)]
pub struct NewCredential {
    /// The credential to store (`webauthn_credentials.credential`, JSON).
    pub passkey: AttestedPasskey,
    /// Its credential id.
    pub credential_id: Vec<u8>,
    /// The attested AAGUID (on the allowlist).
    pub aaguid: [u8; 16],
    /// Its model name (MDS description, or D58's table without MDS data).
    pub model: String,
    /// The highest FIDO certification level of its MDS entry (api.md §20.1), with MDS data.
    pub cert_level: Option<mds::Level>,
    /// The BLOB `no` it was checked against, with MDS data.
    pub mds_no: Option<u64>,
    /// The `clientDataJSON.origin` (the one the platform allows).
    pub origin: String,
}

/// A verified assertion.
#[derive(Debug, Clone)]
pub struct Assertion {
    /// The credential that signed.
    pub credential_id: Vec<u8>,
    /// Its sign counter.
    pub counter: u32,
    /// The crate's result (for `AttestedPasskey::update_credential`).
    pub result: AuthenticationResult,
    /// The `clientDataJSON.origin`.
    pub origin: String,
    /// `{credential_id, authenticator_data, client_data_json, signature}` (base64url), verbatim from
    /// the response, for the evidence events of api.md §19.4.
    pub raw: Value,
}

/// The step-up challenge (crypto §8.2, orchestrator decision 2026-11-25, owner to confirm):
///
/// ```text
/// SHA-256("pvault/v1/stepup-challenge"\0 ‖ nonce (32) ‖ purpose name (u32 len ‖ UTF-8)
///         ‖ target (u32 len ‖ bytes) ‖ account_id (16) ‖ device_id (16))
/// ```
///
/// Core's `device::stepup_challenge` (IP-4): the single builder for the server and the clients.
pub fn stepup_challenge(
    nonce: &[u8; 32],
    purpose: pvault_core::device::StepUpPurpose,
    target: &[u8],
    account_id: &pvault_core::encoding::AccountId,
    device_id: &pvault_core::encoding::DeviceId,
) -> [u8; 32] {
    pvault_core::device::stepup_challenge(nonce, purpose, target, account_id, device_id)
}

/// Replaces the crate's random challenge with `challenge` in the request options and in the
/// serialised state (every string equal to the old challenge's base64url form). The crate draws the
/// challenge itself and has no way to take one; its state stores it as base64url, so exactly the
/// options' value is rewritten. Anything other than exactly one occurrence in the state → `500`.
fn override_challenge(
    options: &mut Value,
    state: Vec<u8>,
    challenge: &[u8; 32],
) -> ApiResult<Vec<u8>> {
    let old = options
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(ApiError::internal)?
        .to_owned();
    let new = pvault_core::encoding::encode_b64url(challenge);
    options["challenge"] = json!(new);
    let mut st: Value = serde_json::from_slice(&state).map_err(|_| ApiError::internal())?;
    fn walk(v: &mut Value, old: &str, new: &str, n: &mut usize) {
        match v {
            Value::String(s) if s == old => {
                *s = new.to_owned();
                *n += 1;
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(x, old, new, n)),
            Value::Object(o) => o.values_mut().for_each(|x| walk(x, old, new, n)),
            _ => {}
        }
    }
    let mut n = 0;
    walk(&mut st, &old, &new, &mut n);
    if n != 1 {
        tracing::error!(n, "webauthn state: challenge not found exactly once");
        return Err(ApiError::internal());
    }
    serde_json::to_vec(&st).map_err(|_| ApiError::internal())
}

/// The relying party: one `Webauthn` instance for every configured origin plus the attestation CA
/// list. Cheap to clone.
#[derive(Clone)]
pub struct RelyingParty {
    inner: Arc<Inner>,
}

struct Inner {
    webauthn: Webauthn,
    origins: Origins,
}

impl std::fmt::Debug for RelyingParty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelyingParty")
            .field("origins", &self.inner.origins)
            .finish_non_exhaustive()
    }
}

fn config_error(what: &'static str) -> ApiError {
    tracing::error!(what, "WebAuthn configuration invalid");
    ApiError::internal()
}

impl RelyingParty {
    /// From the server config: RP ID `[server] rp_id`, origins `[webauthn]`.
    pub fn from_config(config: &Config) -> ApiResult<Self> {
        let origins = Origins {
            web: config.webauthn.web_origin.clone(),
            linux: config.webauthn.linux_origin.clone(),
            windows: config.webauthn.windows_origin.clone(),
            extension: config.webauthn.extension_origin.clone(),
        };
        let parse = |s: &str| Url::parse(s).map_err(|_| config_error("origin"));
        // The first origin must be one whose host is the RP ID (WebauthnBuilder::new); the others
        // are exact extra entries (research/webauthn-spike.md §2.1).
        let web = parse(&origins.web)?;
        let mut b = WebauthnBuilder::new(&config.server.rp_id, &web)
            .map_err(|_| config_error("rp_id / web_origin"))?
            .rp_name(RP_NAME)
            .append_allowed_origin(&parse(&origins.linux)?)
            .append_allowed_origin(&parse(&origins.windows)?);
        if let Some(ext) = &origins.extension {
            b = b.append_allowed_origin(&parse(ext)?);
        }
        let webauthn = b.build().map_err(|_| config_error("builder"))?;
        Ok(Self {
            inner: Arc::new(Inner { webauthn, origins }),
        })
    }

    /// The configured origins.
    pub fn origins(&self) -> &Origins {
        &self.inner.origins
    }

    /// Registration options and state for a new security key of `user_id` (= `account_id`, a UUIDv4,
    /// research/webauthn-spike.md §3.2), with `exclude` as `excludeCredentials`. Returns the
    /// `PublicKeyCredentialCreationOptions` JSON (the `publicKey` member, `hints` overridden) and the
    /// serialised state.
    pub fn start_registration(
        &self,
        user_id: [u8; 16],
        username: &str,
        exclude: &[Vec<u8>],
    ) -> ApiResult<(Value, Vec<u8>)> {
        let exclude = if exclude.is_empty() {
            None
        } else {
            Some(exclude.to_vec())
        };
        let ca_list = match Trust::current() {
            Trust::Mds(d) => d.ca_list.clone().ok_or_else(ApiError::mds_unavailable)?,
            Trust::Yubikey => ca_list()?,
            Trust::Refuse => return Err(ApiError::mds_unavailable()),
        };
        let (ccr, state) = self
            .inner
            .webauthn
            .start_attested_passkey_registration(
                Uuid::from_bytes(user_id),
                username,
                username,
                exclude,
                ca_list,
                Some(AuthenticatorAttachment::CrossPlatform),
            )
            .map_err(|_| {
                tracing::error!("start_attested_passkey_registration failed");
                ApiError::internal()
            })?;
        Ok((options_json(&ccr)?, state_json(&state)?))
    }

    /// Assertion options and state allowing exactly `creds`. Returns the
    /// `PublicKeyCredentialRequestOptions` JSON (`hints` overridden) and the serialised state.
    pub fn start_assertion(&self, creds: &[AttestedPasskey]) -> ApiResult<(Value, Vec<u8>)> {
        self.start_assertion_with(creds, None)
    }

    /// [`Self::start_assertion`] with the challenge given (the derived step-up challenge, crypto
    /// §8.2) instead of the crate's random one.
    pub fn start_assertion_with(
        &self,
        creds: &[AttestedPasskey],
        challenge: Option<&[u8; 32]>,
    ) -> ApiResult<(Value, Vec<u8>)> {
        if creds.is_empty() {
            return Err(ApiError::webauthn_required());
        }
        let (rcr, state) = self
            .inner
            .webauthn
            .start_attested_passkey_authentication(creds)
            .map_err(|_| {
                tracing::error!("start_attested_passkey_authentication failed");
                ApiError::internal()
            })?;
        let (mut options, state) = (options_json(&rcr)?, state_json(&state)?);
        let state = match challenge {
            Some(ch) => override_challenge(&mut options, state, ch)?,
            None => state,
        };
        Ok((options, state))
    }

    /// Verifies a registration response against `state` (crate checks: challenge, type, origin set,
    /// rpIdHash, UP+UV, BE, attestation chain + AAGUID, `excludeCredentials`), then our own: the
    /// origin fits `platform` exactly (D38) and the AAGUID is in the [`yubikey`] table. The outer
    /// error is internal (unreadable state); the inner one the [`Reason`].
    pub fn finish_registration(
        &self,
        response: &RegisterPublicKeyCredential,
        state: &[u8],
        platform: Platform,
    ) -> ApiResult<Result<NewCredential, Reason>> {
        let state: AttestedPasskeyRegistration = read_state(state)?;
        let passkey = match self
            .inner
            .webauthn
            .finish_attested_passkey_registration(response, &state)
        {
            Ok(p) => p,
            Err(e) => {
                let r = Reason::from_webauthn(&e);
                // With MDS data, a model outside the accepted entries fails the crate's AAGUID or
                // chain check; name the §20.1 rule it fails (from the response's claimed AAGUID:
                // the registration is refused either way).
                if r == Reason::NotAllowedAuthenticator
                    && let Trust::Mds(d) = Trust::current()
                    && let Some(a) = claimed_aaguid(response)
                    && let Err(refusal) = d.judge(&a)
                {
                    return Ok(Err(Reason::from_refusal(refusal)));
                }
                return Ok(Err(r));
            }
        };
        let origin = match self.check_origin(&response.response.client_data_json, platform) {
            Ok(o) => o,
            Err(r) => return Ok(Err(r)),
        };
        let aaguid = match &passkey.attestation().metadata {
            AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => {
                *aaguid
            }
            _ => return Ok(Err(Reason::NotAllowedAuthenticator)),
        };
        let a = *aaguid.as_bytes();
        let (model, cert_level, mds_no) = match Trust::current() {
            Trust::Mds(d) => match d.judge(&a) {
                Ok((level, e)) => (e.description.clone(), Some(level), Some(d.payload.no)),
                Err(r) => return Ok(Err(Reason::from_refusal(r))),
            },
            // The state was made with D58's list (no MDS data then or now).
            Trust::Yubikey | Trust::Refuse => {
                let Some(model) = yubikey::model(&aaguid.hyphenated().to_string()) else {
                    return Ok(Err(Reason::NotAllowedAuthenticator));
                };
                (model.description.to_owned(), None, None)
            }
        };
        Ok(Ok(NewCredential {
            credential_id: passkey.cred_id().clone(),
            passkey,
            aaguid: a,
            model,
            cert_level,
            mds_no,
            origin,
        }))
    }

    /// Verifies an assertion response against `state` (crate checks: challenge, type, origin set,
    /// rpIdHash, UP+UV, BE consistency, signature, the counter against the state's copy), then the
    /// origin fits `platform` exactly (D38). The caller still runs the sign-count compare-and-set on
    /// the stored row (research/webauthn-spike.md §7).
    pub fn finish_assertion(
        &self,
        response: &PublicKeyCredential,
        state: &[u8],
        platform: Platform,
    ) -> ApiResult<Result<Assertion, Reason>> {
        let state: AttestedPasskeyAuthentication = read_state(state)?;
        let result = match self
            .inner
            .webauthn
            .finish_attested_passkey_authentication(response, &state)
        {
            Ok(r) => r,
            Err(e) => return Ok(Err(Reason::from_webauthn(&e))),
        };
        let origin = match self.check_origin(&response.response.client_data_json, platform) {
            Ok(o) => o,
            Err(r) => return Ok(Err(r)),
        };
        let r = &response.response;
        let raw = json!({
            "credential_id": pvault_core::encoding::encode_b64url(result.cred_id().as_ref()),
            "authenticator_data": pvault_core::encoding::encode_b64url(r.authenticator_data.as_ref()),
            "client_data_json": pvault_core::encoding::encode_b64url(r.client_data_json.as_ref()),
            "signature": pvault_core::encoding::encode_b64url(r.signature.as_ref()),
        });
        Ok(Ok(Assertion {
            credential_id: result.cred_id().clone(),
            counter: result.counter(),
            result,
            origin,
            raw,
        }))
    }

    /// D38: `clientDataJSON.origin`, compared as an exact string with the origin `platform` allows.
    fn check_origin(&self, client_data_json: &[u8], platform: Platform) -> Result<String, Reason> {
        let origin = client_data_origin(client_data_json).ok_or(Reason::InvalidResponse)?;
        let allowed = self
            .inner
            .origins
            .for_platform(platform)
            .ok_or(Reason::WrongOrigin)?;
        if origin == allowed {
            Ok(origin)
        } else {
            Err(Reason::WrongOrigin)
        }
    }
}

/// The AAGUID a registration response claims (authData of the attestation object, CTAP2 §6.1):
/// used only to name the reason of a refusal, never to accept anything.
fn claimed_aaguid(response: &RegisterPublicKeyCredential) -> Option<[u8; 16]> {
    let v: ciborium::Value =
        ciborium::from_reader(&response.response.attestation_object[..]).ok()?;
    let auth_data = v
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("authData"))?
        .1
        .as_bytes()?;
    // rpIdHash 32 ‖ flags 1 ‖ signCount 4 ‖ (AT flag) aaguid 16 …
    if auth_data.len() < 53 || auth_data[32] & 0x40 == 0 {
        return None;
    }
    auth_data[37..53].try_into().ok()
}

/// `clientDataJSON.origin` as sent (the crate has already checked it is one of the allowed origins).
pub fn client_data_origin(client_data_json: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(client_data_json).ok()?;
    v.get("origin")?.as_str().map(str::to_owned)
}

fn options_json<T: serde::Serialize>(challenge_response: &T) -> ApiResult<Value> {
    let mut v = serde_json::to_value(challenge_response).map_err(|_| ApiError::internal())?;
    let mut options = v
        .get_mut("publicKey")
        .map(Value::take)
        .ok_or_else(ApiError::internal)?;
    // api.md §2: hints ["security-key"] (research/webauthn-spike.md §3.2, §5.4).
    options["hints"] = json!(["security-key"]);
    Ok(options)
}

fn state_json<T: serde::Serialize>(state: &T) -> ApiResult<Vec<u8>> {
    serde_json::to_vec(state).map_err(|_| ApiError::internal())
}

fn read_state<T: serde::de::DeserializeOwned>(state: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(state).map_err(|_| {
        tracing::error!("stored WebAuthn ceremony state does not parse");
        ApiError::internal()
    })
}

/// Parses a stored credential (`webauthn_credentials.credential`).
pub fn read_passkey(stored: &[u8]) -> ApiResult<AttestedPasskey> {
    serde_json::from_slice(stored).map_err(|_| {
        tracing::error!("stored WebAuthn credential does not parse");
        ApiError::internal()
    })
}

/// Serialises a credential for storage.
pub fn write_passkey(passkey: &AttestedPasskey) -> ApiResult<Vec<u8>> {
    serde_json::to_vec(passkey).map_err(|_| ApiError::internal())
}

// --- attestation trust --------------------------------------------------------------------------------

fn build_ca_list(extra_roots: &[Vec<u8>]) -> Option<AttestationCaList> {
    let mut b = AttestationCaListBuilder::new();
    for m in yubikey::MODELS {
        let aaguid = Uuid::parse_str(m.aaguid).ok()?;
        let roots = m
            .roots
            .iter()
            .map(|r| r.der)
            .chain(extra_roots.iter().map(Vec::as_slice));
        for der in roots {
            b.insert_device_der(der, aaguid, m.description.to_owned(), BTreeMap::new())
                .ok()?;
        }
    }
    Some(b.build())
}

/// Production trust: the Yubico roots of [`yubikey::ROOTS`] with the YubiKey 5 AAGUIDs, nothing else.
fn production_ca_list() -> ApiResult<AttestationCaList> {
    static LIST: OnceLock<Option<AttestationCaList>> = OnceLock::new();
    LIST.get_or_init(|| build_ca_list(&[]))
        .clone()
        .ok_or_else(|| config_error("pinned attestation roots"))
}

#[cfg(not(feature = "test-support"))]
fn ca_list() -> ApiResult<AttestationCaList> {
    production_ca_list()
}

#[cfg(feature = "test-support")]
static TEST_ROOTS: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "test-support")]
fn ca_list() -> ApiResult<AttestationCaList> {
    let extra = TEST_ROOTS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if extra.is_empty() {
        return production_ca_list();
    }
    build_ca_list(&extra).ok_or_else(|| config_error("test attestation root"))
}

/// **Test-only** (feature `test-support`, never in a release build): also trust `root_der` for every
/// YubiKey 5 AAGUID, so the integration tests' synthetic authenticator can register. Production trust
/// is the pinned Yubico roots only.
#[cfg(feature = "test-support")]
pub fn trust_test_ca(root_der: &[u8]) {
    let mut v = TEST_ROOTS.lock().unwrap_or_else(|e| e.into_inner());
    if !v.iter().any(|r| r == root_der) {
        v.push(root_der.to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_list_has_every_root_and_aaguid() {
        let l = production_ca_list().unwrap();
        assert_eq!(l.cas().len(), 8);
        let mut aaguids = std::collections::BTreeSet::new();
        for ca in l.cas().values() {
            aaguids.extend(ca.aaguids().keys().copied());
        }
        assert_eq!(aaguids.len(), yubikey::MODELS.len());
    }

    #[test]
    fn origin_per_platform() {
        let o = Origins {
            web: "https://vault.example.com".into(),
            linux: "https://linux.pvault.invalid".into(),
            windows: "https://windows.pvault.invalid".into(),
            extension: None,
        };
        assert_eq!(
            o.for_platform(Platform::Cli),
            Some("https://linux.pvault.invalid")
        );
        assert_eq!(
            o.for_platform(Platform::Ios),
            Some("https://vault.example.com")
        );
        assert_eq!(o.for_platform(Platform::Extension), None);
        assert_eq!(o.for_platform(Platform::Macos), None);
        assert_eq!(
            o.for_platform(Platform::Windows),
            Some("https://windows.pvault.invalid")
        );
    }

    #[test]
    fn reasons() {
        assert_eq!(
            Reason::from_webauthn(&WebauthnError::CredentialPossibleCompromise),
            Reason::PossibleClone
        );
        assert_eq!(
            Reason::from_webauthn(&WebauthnError::MismatchedChallenge),
            Reason::InvalidResponse
        );
        let e = Reason::SyncedCredential.to_error();
        assert_eq!(e.code, "webauthn_failed");
        assert_eq!(e.details.unwrap()["reason"], "synced_credential");
    }
}
