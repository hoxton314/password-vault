//! WebAuthn ceremonies (api.md §4.5): the client posts the credential its CTAP layer (or the browser)
//! produced, and for registrations checks which key answered (TM-R53).

use serde::Serialize;

use super::ClientConfig;
use super::error::{Error, Result};
use super::http::{Call, send_json};
use super::transport::Transport;
use super::wire::{Ceremony, CeremonyAnswer, CeremonyStatus, RegisteredKey};
use crate::encoding::decode_b64url;

/// `POST /v1/ceremonies/{id} {credential}`: the credential in the WebAuthn `toJSON()` form.
pub(crate) async fn post<T: Transport>(
    t: &T,
    cfg: &ClientConfig,
    ceremony: &Ceremony,
    credential: &serde_json::Value,
) -> Result<CeremonyAnswer> {
    #[derive(Serialize)]
    struct B<'a> {
        credential: &'a serde_json::Value,
    }
    send_json(
        t,
        cfg,
        Call::post(format!("/v1/ceremonies/{}", ceremony.ceremony_id)).json(&B { credential })?,
        None,
        "ceremony answer",
    )
    .await
}

/// `GET /v1/ceremonies/{id}`.
pub(crate) async fn status<T: Transport>(
    t: &T,
    cfg: &ClientConfig,
    ceremony: &Ceremony,
) -> Result<CeremonyStatus> {
    send_json(
        t,
        cfg,
        Call::get(format!("/v1/ceremonies/{}", ceremony.ceremony_id)),
        None,
        "ceremony status",
    )
    .await
}

/// The credential id a `toJSON()` registration response carries (`rawId`, else `id`).
pub fn credential_id_of(credential: &serde_json::Value) -> Result<Vec<u8>> {
    let s = credential
        .get("rawId")
        .or_else(|| credential.get("id"))
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::Protocol("credential without id"))?;
    decode_b64url(s).map_err(|_| Error::Protocol("credential id"))
}

/// Posts a registration and checks that the key that answered is the one this client's own
/// `makeCredential` created (api.md §4.5 "Who answered a registration"): the `POST` answer and a fresh
/// `GET` must both name `credential`'s id. A mismatch → [`Error::RegistrationMismatch`]: don't finish.
pub(crate) async fn register<T: Transport>(
    t: &T,
    cfg: &ClientConfig,
    ceremony: &Ceremony,
    credential: &serde_json::Value,
) -> Result<(RegisteredKey, CeremonyAnswer)> {
    let own = credential_id_of(credential)?;
    let answer = post(t, cfg, ceremony, credential).await?;
    let posted = answer
        .registered
        .clone()
        .ok_or(Error::Protocol("registration without registered key"))?;
    if posted.credential_id != own {
        return Err(Error::RegistrationMismatch);
    }
    let st = status(t, cfg, ceremony).await?;
    match st.registered {
        Some(r) if r.credential_id == own && st.satisfied => Ok((posted, answer)),
        _ => Err(Error::RegistrationMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_ids() {
        let c = serde_json::json!({ "id": "AQID", "rawId": "AQID", "type": "public-key" });
        assert_eq!(credential_id_of(&c).unwrap(), vec![1, 2, 3]);
        assert!(credential_id_of(&serde_json::json!({})).is_err());
    }
}
