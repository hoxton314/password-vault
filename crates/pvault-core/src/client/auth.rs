//! Sign-in on an enrolled device: pre-login (§4.1), challenges (§4.2), `MP` login (§4.3), quick
//! unlock (§4.6), token refresh (§4.8), lock and logout (§4.10).

use serde::Serialize;

use super::ceremony;
use super::device::{DeviceSigner, sign_login};
use super::error::{Error, Result};
use super::http::{Call, send_json};
use super::state::{SessionToken, UnlockKeys};
use super::transport::{Method, Transport};
use super::wire::{
    Ceremony, ChallengeWire, Meta, PreloginWire, SecretB64, SessionInfo, SessionWire, WithSession,
};
use super::{Client, ClientConfig};
use crate::device::{OpCode, OpTarget, Purpose, SessionId};
use crate::encoding::{AccountId, DeviceId, encode_b64url};
use crate::kdf::{
    AuthKey, CheckedKdfParams, KdfError, Kek, PreloginCheck, RememberedKdf, check_prelogin,
};
use crate::secret::SecretString;

/// Refresh the token when it has less than this left (ms).
const REFRESH_MARGIN_MS: i64 = 60_000;

/// `GET /v1/meta` (api.md §7.3): versions, `signup_open`, `restore_pending`. It needs no session, so
/// a caller can ask over its own transport whether the server answers, without a [`Client`].
pub async fn meta<T: Transport>(t: &T, cfg: &ClientConfig) -> Result<Meta> {
    send_json(t, cfg, Call::get("/v1/meta"), None, "meta").await
}

/// `POST /v1/prelogin` and the client's checks before Argon2id (crypto §2.3): format, floor,
/// ceiling, the remembered `account_id` and "not below the remembered record". The caller then runs
/// `derive_auth_key_and_kek` on `params` (on a blocking thread).
pub(crate) async fn prelogin<T: Transport>(
    t: &T,
    cfg: &ClientConfig,
    username: &str,
    remembered: Option<&RememberedKdf>,
    expected_account: Option<&AccountId>,
) -> Result<PreloginCheck> {
    #[derive(Serialize)]
    struct B<'a> {
        username: &'a str,
    }
    let p: PreloginWire = send_json(
        t,
        cfg,
        Call::post("/v1/prelogin").json(&B { username })?,
        None,
        "prelogin",
    )
    .await?;
    if let Some(a) = expected_account
        && *a != p.account_id
    {
        return Err(KdfError::AccountIdChanged.into());
    }
    Ok(check_prelogin(&p.account_id, &p.kdf_params, remembered)?)
}

/// A session object turned into the RAM token.
pub(crate) fn session_from(w: SessionWire) -> Result<SessionToken> {
    Ok(SessionToken {
        session_id: SessionId::from_b64url(&w.session_id)
            .map_err(|_| Error::Protocol("session id"))?,
        token: w.token.as_deref().map(SecretString::from_str_copy),
        kind: w.kind,
        token_expires_at: w.token_expires_at,
        absolute_expires_at: w.absolute_expires_at,
        next_challenge: w.next_challenge,
        account_state: w.account_state,
    })
}

/// The `login` challenge of an `MP` sign-in; for a `web` device also its `login` ceremony (D43).
#[derive(Debug, Clone)]
pub struct LoginChallenge {
    challenge: [u8; 32],
    /// The web viewer's YubiKey ceremony (answer it before [`Client::login`]); `None` for native,
    /// and for a web device of a keyless account, which signs in with an approval instead
    /// ([`Client::login_approval_start`], crypto §26.4).
    pub ceremony: Option<Ceremony>,
}

impl LoginChallenge {
    /// The challenge bytes (an approval is bound to them).
    pub fn challenge_bytes(&self) -> [u8; 32] {
        self.challenge
    }
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// `GET /v1/meta`.
    pub async fn meta(&self) -> Result<Meta> {
        meta(&self.transport, &self.config).await
    }

    /// Pre-login for this device's username, checked against the remembered record (crypto §2.3)
    /// and this device's account. Run `derive_auth_key_and_kek` on the result's `params`, then
    /// [`login`](Self::login).
    pub async fn prelogin(&self) -> Result<PreloginCheck> {
        let remembered = self.device.remembered()?;
        prelogin(
            &self.transport,
            &self.config,
            &self.device.username,
            remembered.as_ref(),
            Some(&self.device.account_id),
        )
        .await
    }

    async fn challenge(&self, purpose: &'static str) -> Result<ChallengeWire> {
        #[derive(Serialize)]
        struct B {
            account_id: AccountId,
            device_id: DeviceId,
            purpose: &'static str,
        }
        send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/auth/challenge").json(&B {
                account_id: self.device.account_id,
                device_id: self.device.device_id,
                purpose,
            })?,
            None,
            "challenge",
        )
        .await
    }

    /// `POST /v1/auth/challenge {purpose: login}`.
    pub async fn login_challenge(&self) -> Result<LoginChallenge> {
        let c = self.challenge("login").await?;
        Ok(LoginChallenge {
            challenge: c.challenge,
            ceremony: c.ceremony,
        })
    }

    /// Answers a ceremony (the web login, a step-up) with the credential the CTAP layer or the
    /// browser produced (`toJSON()` form).
    pub async fn answer_ceremony(
        &self,
        ceremony: &Ceremony,
        credential: &serde_json::Value,
    ) -> Result<super::CeremonyAnswer> {
        ceremony::post(&self.transport, &self.config, ceremony, credential).await
    }

    /// The `MP` login (api.md §4.3) with the keys derived from [`prelogin`](Self::prelogin)'s record.
    /// `boot_marker` (api.md §4.6) for native devices that offer quick unlock. Keeps `KEK` and
    /// `AuthKey` in RAM until [`lock`](Self::lock). Follow with [`sync`](Self::sync).
    pub async fn login(
        &mut self,
        challenge: LoginChallenge,
        params: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
        boot_marker: Option<[u8; 16]>,
    ) -> Result<()> {
        let r = self
            .login_request(&challenge, params, &auth_key, boot_marker, None)
            .await?;
        self.finish_login(r, params, auth_key, kek)
    }

    /// `POST /v1/auth/login`: the body and device signature (api.md §4.3), optionally with the
    /// `approval_id` of a keyless web sign-in (crypto §26.4). Returns the raw 2xx answer.
    pub(crate) async fn login_request(
        &self,
        challenge: &LoginChallenge,
        params: &CheckedKdfParams,
        auth_key: &AuthKey,
        boot_marker: Option<[u8; 16]>,
        approval_id: Option<crate::encoding::ApprovalId>,
    ) -> Result<super::transport::Response> {
        #[derive(Serialize)]
        struct B<'a> {
            account_id: AccountId,
            device_id: DeviceId,
            #[serde(with = "super::wire::b64_arr")]
            challenge: [u8; 32],
            auth_key: SecretB64<'a>,
            #[serde(with = "super::wire::b64_arr")]
            device_sig: [u8; 64],
            #[serde(skip_serializing_if = "Option::is_none")]
            boot_marker: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            ceremony_id: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            approval_id: Option<crate::encoding::ApprovalId>,
        }
        if params.account_id() != &self.device.account_id {
            return Err(KdfError::AccountIdChanged.into());
        }
        let sig = sign_login(
            &self.signer,
            Purpose::Login,
            challenge.challenge,
            self.device.account_id,
            self.device.device_id,
            Some(auth_key),
        )
        .await?;
        super::http::send(
            &self.transport,
            &self.config,
            Call::post("/v1/auth/login").json(&B {
                account_id: self.device.account_id,
                device_id: self.device.device_id,
                challenge: challenge.challenge,
                auth_key: SecretB64(auth_key.expose_secret()),
                device_sig: sig,
                boot_marker: boot_marker.map(|m| encode_b64url(&m)),
                ceremony_id: challenge.ceremony.as_ref().map(|c| c.ceremony_id.as_str()),
                approval_id,
            })?,
            None,
            None,
        )
        .await
    }

    /// Takes the session of a login answer and keeps the keys.
    pub(crate) fn finish_login(
        &mut self,
        r: super::transport::Response,
        params: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
    ) -> Result<()> {
        if r.status == 202 {
            return Err(Error::Protocol("login answered with an approval"));
        }
        let r: WithSession = super::wire::parse(&r.body, "login")?;
        self.session = Some(super::auth::session_from(r.session)?);
        self.account = None;
        self.drop_paste_state();
        self.keys = Some(UnlockKeys {
            kdf: *params.params(),
            kek,
            auth_key: Some(auth_key),
        });
        self.store_key_blob()?;
        Ok(())
    }

    /// [`login_challenge`](Self::login_challenge) + [`login`](Self::login) for a native device (no
    /// ceremony).
    pub async fn login_native(
        &mut self,
        params: &CheckedKdfParams,
        auth_key: AuthKey,
        kek: Kek,
        boot_marker: Option<[u8; 16]>,
    ) -> Result<()> {
        let ch = self.login_challenge().await?;
        if ch.ceremony.is_some() {
            return Err(Error::Protocol("native login got a web ceremony"));
        }
        self.login(ch, params, auth_key, kek, boot_marker).await
    }

    /// Re-wraps the software device key under the current `KEK` (crypto §8.1) into the device state.
    pub(crate) fn store_key_blob(&mut self) -> Result<()> {
        if let Some(k) = &self.keys
            && let Some(blob) = self.signer.wrapped_for_storage(
                &k.kek,
                &self.device.account_id,
                &self.device.device_id,
            )?
        {
            self.device.device_key_blob = Some(blob);
        }
        Ok(())
    }

    /// Quick unlock (api.md §4.6): `kek` came out of the local blob (crypto §8.3, TPM + PIN on Linux),
    /// the server sees only the device signature and the boot marker. Needs the remembered `KdfParams`
    /// (the bundle's AD binds them). No `AuthKey`: operations that need it ask for the `MP`.
    /// A `401 mp_required` means a full `MP` login is due (`details.reason`).
    pub async fn quick_unlock(&mut self, kek: Kek, boot_marker: [u8; 16]) -> Result<()> {
        let remembered = self
            .device
            .remembered()?
            .ok_or(Error::MasterPasswordRequired)?;
        self.session = Some(self.unlock_session(boot_marker).await?);
        self.account = None;
        self.drop_paste_state();
        self.keys = Some(UnlockKeys {
            kdf: remembered.params,
            kek,
            auth_key: None,
        });
        Ok(())
    }

    /// Signs an unlocked client in again after the server stopped knowing its session (`401
    /// unauthenticated`: the answer to a token refresh got lost, or the server was restored): the
    /// quick unlock's request ([`quick_unlock`](Self::quick_unlock)), the device signature and the
    /// boot marker of the last `MP` login, nothing from the user. The opened vaults and the `KEK`
    /// stay. The `AuthKey` goes: the new session is a quick unlock's, so what needs an `MP` session
    /// asks for the master password. It is never an `MP` login with the `AuthKey` kept in RAM: that
    /// would restart the "master password again after" clock (D22) with nobody typing it.
    ///
    /// The server's rules are the quick unlock's too: `401 mp_required` where it isn't allowed. On
    /// any error the client is unchanged.
    pub async fn sign_in_again(&mut self, boot_marker: [u8; 16]) -> Result<()> {
        if self.keys.is_none() {
            return Err(Error::Locked);
        }
        self.session = Some(self.unlock_session(boot_marker).await?);
        if let Some(k) = &mut self.keys {
            k.auth_key = None;
        }
        Ok(())
    }

    /// `POST /v1/auth/unlock` (api.md §4.6): a new session for this device's signature.
    async fn unlock_session(&self, boot_marker: [u8; 16]) -> Result<SessionToken> {
        #[derive(Serialize)]
        struct B {
            account_id: AccountId,
            device_id: DeviceId,
            #[serde(with = "super::wire::b64_arr")]
            challenge: [u8; 32],
            #[serde(with = "super::wire::b64_arr")]
            device_sig: [u8; 64],
            #[serde(with = "super::wire::b64_arr")]
            boot_marker: [u8; 16],
        }
        let ch = self.challenge("unlock").await?;
        let sig = sign_login(
            &self.signer,
            Purpose::Unlock,
            ch.challenge,
            self.device.account_id,
            self.device.device_id,
            None,
        )
        .await?;
        let r: WithSession = send_json(
            &self.transport,
            &self.config,
            Call::post("/v1/auth/unlock").json(&B {
                account_id: self.device.account_id,
                device_id: self.device.device_id,
                challenge: ch.challenge,
                device_sig: sig,
                boot_marker,
            })?,
            None,
            "unlock",
        )
        .await?;
        session_from(r.session)
    }

    /// Token refresh (api.md §4.8) with the `next_challenge`; falls back to a fresh `refresh`
    /// challenge once if the stored one was already used or expired.
    pub async fn refresh(&mut self) -> Result<()> {
        let s = self.session.as_ref().ok_or(Error::NotSignedIn)?;
        let first = s.next_challenge;
        match self.refresh_with(first).await {
            Err(e) if e.is_api("already_processed") || e.is_api("signature_invalid") => {
                let c = self.challenge("refresh").await?;
                self.refresh_with(c.challenge).await
            }
            other => other,
        }
    }

    async fn refresh_with(&mut self, challenge: [u8; 32]) -> Result<()> {
        #[derive(Serialize)]
        struct B {
            #[serde(with = "super::wire::b64_arr")]
            challenge: [u8; 32],
            #[serde(with = "super::wire::b64_arr")]
            device_sig: [u8; 64],
        }
        let sig = sign_login(
            &self.signer,
            Purpose::Refresh,
            challenge,
            self.device.account_id,
            self.device.device_id,
            None,
        )
        .await?;
        let r: WithSession = self
            .call_json(
                Call::post("/v1/session/refresh").json(&B {
                    challenge,
                    device_sig: sig,
                })?,
                "refresh",
            )
            .await?;
        self.session = Some(session_from(r.session)?);
        Ok(())
    }

    /// Refreshes the token when it expires within a minute (an unlocked client refreshes in the
    /// background for as long as it is unlocked, §4.8).
    pub async fn ensure_fresh(&mut self) -> Result<()> {
        let s = self.session.as_ref().ok_or(Error::NotSignedIn)?;
        let now = i64::try_from(self.config.now()).unwrap_or(i64::MAX);
        if now.saturating_add(REFRESH_MARGIN_MS) >= s.token_expires_at {
            self.refresh().await?;
        }
        Ok(())
    }

    /// `GET /v1/session`.
    pub async fn session_info(&self) -> Result<SessionInfo> {
        self.call_json(Call::get("/v1/session"), "session").await
    }

    /// Lock (api.md §4.10): drops every key, then ends the session on the server. A failure to
    /// reach the server doesn't block locking (the token dies within 5 minutes anyway).
    pub async fn lock(&mut self) {
        self.end_with("lock").await;
    }

    /// Ends this session on the server with `reason: "logout"` (`POST /v1/session/end`, api.md
    /// §4.10) and drops every key, **without** revoking the device: the web viewer's sign-out (D54,
    /// TM-R7: it may end its own session). Like [`lock`](Self::lock), a failure to reach the server
    /// doesn't stop it, and the device state stays. [`logout`](Self::logout) is "forget this device".
    pub async fn end_session(&mut self) {
        self.end_with("logout").await;
    }

    async fn end_with(&mut self, reason: &'static str) {
        self.keys = None;
        self.account = None;
        self.drop_paste_state();
        if self.session.is_some() {
            let _ = self
                .call(
                    Call::post("/v1/session/end")
                        .json(&serde_json::json!({ "reason": reason }))
                        .unwrap_or_else(|_| Call::post("/v1/session/end")),
                )
                .await;
        }
        self.session = None;
    }

    /// Logout = "forget this device" (api.md §4.10): revokes this device (device-op `0x01`, no
    /// step-up) and drops every key. The platform then wipes the device state.
    pub async fn logout(&mut self) -> Result<()> {
        let id = self.device.device_id;
        self.op_call(
            Method::Post,
            &format!("/v1/devices/{id}/revoke"),
            br#"{"reason":"logout"}"#.to_vec(),
            OpCode::RevokeDevice,
            OpTarget::Device(id),
        )
        .await?;
        self.forget_secrets();
        Ok(())
    }
}
