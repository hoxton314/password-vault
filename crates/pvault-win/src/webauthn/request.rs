//! The server's options (`toJSON` form) → a neutral request for `webauthn.dll`, and the
//! `clientDataJSON` we write. Same reading of the options as Linux (`pvault_native::ctap`), so
//! both platforms answer a ceremony the same way.

use pvault_core::device::approval::{APPROVAL_RP_ID, APPROVAL_USER_NAME};
use pvault_core::encoding::decode_b64url;
use pvault_core::encoding::tags::APPROVAL_TOUCH;
use serde_json::Value;

use super::WebAuthnError;

/// COSE ES256 (RFC 9053).
pub const ES256: i32 = -7;
/// COSE EdDSA (RFC 9053).
pub const EDDSA: i32 = -8;

/// `WEBAUTHN_MAX_USER_ID_LENGTH` (webauthn.h); WebAuthn's own limit too.
const MAX_USER_ID: usize = 64;

/// The user-verification requirement handed to `webauthn.dll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    /// PIN + touch (D52): every ceremony for the server, and the PIN approval fallback.
    Required,
    /// Touch only: the approval touch on a local approval key (crypto §8.4), and making one.
    Discouraged,
}

/// The attestation conveyance preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attestation {
    /// The key's own attestation (the server checks the AAGUID against D58's allowlist).
    Direct,
    /// None (local approval keys: nobody checks it).
    None,
}

/// A `makeCredential`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateRequest {
    /// RP id.
    pub rp_id: String,
    /// RP name.
    pub rp_name: String,
    /// `user.id` (≤ 64 bytes).
    pub user_id: Vec<u8>,
    /// `user.name`.
    pub user_name: String,
    /// `user.displayName`.
    pub user_display: String,
    /// COSE algorithms in order of preference: ES256 first, then EdDSA, only those offered.
    pub algs: Vec<i32>,
    /// `excludeCredentials`.
    pub exclude: Vec<Vec<u8>>,
    /// The client data bytes `webauthn.dll` hashes into `clientDataHash` (our `clientDataJSON`,
    /// or the approval preimage).
    pub client_data: Vec<u8>,
    /// credProtect level, always **required** (`bRequireCredProtect`).
    pub cred_protect: u8,
    /// UV requirement.
    pub uv: UserVerification,
    /// Attestation conveyance.
    pub attestation: Attestation,
}

/// A `getAssertion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetRequest {
    /// RP id.
    pub rp_id: String,
    /// `allowCredentials` (never empty: our credentials are not discoverable).
    pub allow: Vec<Vec<u8>>,
    /// The client data bytes `webauthn.dll` hashes.
    pub client_data: Vec<u8>,
    /// UV requirement.
    pub uv: UserVerification,
}

/// The server sends either the bare options or `{"publicKey": {...}}`.
fn inner(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

fn b64(v: &Value, path: &[&str], what: &'static str) -> Result<Vec<u8>, WebAuthnError> {
    text(v, path)
        .and_then(|s| decode_b64url(s).ok())
        .ok_or(WebAuthnError::BadOptions(what))
}

fn credential_list(v: Option<&Value>) -> Result<Vec<Vec<u8>>, WebAuthnError> {
    let Some(list) = v else { return Ok(Vec::new()) };
    let list = list
        .as_array()
        .ok_or(WebAuthnError::BadOptions("credential list"))?;
    list.iter()
        .map(|c| b64(c, &["id"], "credential id"))
        .collect()
}

/// `clientDataJSON` (WebAuthn L3 §5.8.1.1, `type`, `challenge`, `origin`, `crossOrigin` in that
/// order), byte for byte what Linux writes. `challenge` is the server's base64url text, as is.
pub fn client_data_json(kind: &str, challenge_b64url: &str, origin: &str) -> Vec<u8> {
    let s = |v: &str| serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into());
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        s(kind),
        s(challenge_b64url),
        s(origin)
    )
    .into_bytes()
}

/// The server's challenge, checked to be base64url (it is copied as text into clientDataJSON).
fn challenge(o: &Value) -> Result<&str, WebAuthnError> {
    let c = text(o, &["challenge"]).ok_or(WebAuthnError::BadOptions("challenge"))?;
    decode_b64url(c).map_err(|_| WebAuthnError::BadOptions("challenge"))?;
    Ok(c)
}

/// Reads the server's creation options. Always credProtect 3 required and UV required (D52),
/// whatever the options say; `rk` is never asked for.
pub fn create_request(options: &Value, origin: &str) -> Result<CreateRequest, WebAuthnError> {
    let o = inner(options);
    let client_data = client_data_json("webauthn.create", challenge(o)?, origin);
    let offered: Vec<i64> = o
        .get("pubKeyCredParams")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|p| p["alg"].as_i64()).collect())
        .unwrap_or_default();
    let algs: Vec<i32> = [ES256, EDDSA]
        .into_iter()
        .filter(|a| offered.contains(&i64::from(*a)))
        .collect();
    if algs.is_empty() {
        return Err(WebAuthnError::BadOptions(
            "no ES256 or EdDSA in pubKeyCredParams",
        ));
    }
    let user_id = b64(o, &["user", "id"], "user.id")?;
    if user_id.is_empty() || user_id.len() > MAX_USER_ID {
        return Err(WebAuthnError::BadOptions("user.id length"));
    }
    let user_name = text(o, &["user", "name"]).unwrap_or("pvault").to_owned();
    Ok(CreateRequest {
        rp_id: text(o, &["rp", "id"])
            .ok_or(WebAuthnError::BadOptions("rp.id"))?
            .to_owned(),
        rp_name: text(o, &["rp", "name"])
            .unwrap_or("Password Vault")
            .to_owned(),
        user_id,
        user_display: text(o, &["user", "displayName"])
            .unwrap_or(&user_name)
            .to_owned(),
        user_name,
        algs,
        exclude: credential_list(o.get("excludeCredentials"))?,
        client_data,
        cred_protect: 3,
        uv: UserVerification::Required,
        attestation: Attestation::Direct,
    })
}

/// Reads the server's request options (login, enrolment, step-up). UV required.
pub fn get_request(options: &Value, origin: &str) -> Result<GetRequest, WebAuthnError> {
    let o = inner(options);
    let client_data = client_data_json("webauthn.get", challenge(o)?, origin);
    let allow = credential_list(o.get("allowCredentials"))?;
    if allow.is_empty() {
        return Err(WebAuthnError::BadOptions("allowCredentials is empty"));
    }
    Ok(GetRequest {
        rp_id: text(o, &["rpId"])
            .ok_or(WebAuthnError::BadOptions("rpId"))?
            .to_owned(),
        allow,
        client_data,
        uv: UserVerification::Required,
    })
}

/// The client data bytes of an approval: `"pvault/v1/approval-touch"\0 ‖ challenge`.
/// `webauthn.dll` hashes them with SHA-256, which gives exactly crypto §8.4's `clientDataHash`
/// (core `approval_client_data_hash`). Not JSON: no browser and no server are involved.
pub fn approval_client_data(challenge: &[u8; 32]) -> Vec<u8> {
    let mut v = APPROVAL_TOUCH.as_bytes().to_vec();
    v.extend_from_slice(challenge);
    v
}

/// The approval touch: UP only (UV discouraged) on one of `approval_ids` under
/// [`APPROVAL_RP_ID`]. `approval_ids` must not be empty.
pub fn approval_touch_request(
    approval_ids: &[Vec<u8>],
    challenge: &[u8; 32],
) -> Result<GetRequest, WebAuthnError> {
    if approval_ids.is_empty() {
        return Err(WebAuthnError::NoCredentials);
    }
    Ok(GetRequest {
        rp_id: APPROVAL_RP_ID.into(),
        allow: approval_ids.to_vec(),
        client_data: approval_client_data(challenge),
        uv: UserVerification::Discouraged,
    })
}

/// The approval fallback: PIN + touch (UV required) on one of the account's server credentials
/// under `rp_id`, over the same approval hash.
pub fn approval_pin_request(
    rp_id: &str,
    server_ids: &[Vec<u8>],
    challenge: &[u8; 32],
) -> Result<GetRequest, WebAuthnError> {
    if server_ids.is_empty() {
        return Err(WebAuthnError::NoCredentials);
    }
    Ok(GetRequest {
        rp_id: rp_id.into(),
        allow: server_ids.to_vec(),
        client_data: approval_client_data(challenge),
        uv: UserVerification::Required,
    })
}

/// A local approval key (crypto §8.4): credProtect 2 (required), `rk` false, ES256 only, under
/// [`APPROVAL_RP_ID`]. `user_id` and `challenge` are fresh random values from the caller. UV is
/// "discouraged": Windows still asks the PIN if the key needs it to make a credential.
pub fn approval_key_request(user_id: [u8; 16], challenge: &[u8; 32]) -> CreateRequest {
    CreateRequest {
        rp_id: APPROVAL_RP_ID.into(),
        rp_name: "Password Vault local approvals".into(),
        user_id: user_id.to_vec(),
        user_name: APPROVAL_USER_NAME.into(),
        user_display: APPROVAL_USER_NAME.into(),
        algs: vec![ES256],
        exclude: Vec::new(),
        client_data: approval_client_data(challenge),
        cred_protect: 2,
        uv: UserVerification::Discouraged,
        attestation: Attestation::None,
    }
}

#[cfg(test)]
mod tests {
    use pvault_core::client::Platform;
    use pvault_core::device::approval::approval_client_data_hash;
    use pvault_core::encoding::encode_b64url;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    use super::*;

    static WINDOWS_ORIGIN: std::sync::LazyLock<&str> =
        std::sync::LazyLock::new(|| Platform::Windows.ceremony_origin().unwrap());

    fn creation() -> Value {
        json!({
            "rp": {"id": "vault.example.com", "name": "Password Vault"},
            "user": {"id": encode_b64url(b"user-1"), "name": "alice", "displayName": "Alice"},
            "challenge": encode_b64url(&[7u8; 32]),
            "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}, {"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"type": "public-key", "id": encode_b64url(b"old")}],
            "authenticatorSelection": {"userVerification": "preferred", "residentKey": "discouraged"},
            "attestation": "none",
            "extensions": {"credentialProtectionPolicy": "userVerificationOptional"},
        })
    }

    #[test]
    fn client_data_matches_linux_byte_for_byte() {
        let cdj = client_data_json("webauthn.get", "abc_-", *WINDOWS_ORIGIN);
        assert_eq!(
            std::str::from_utf8(&cdj).unwrap(),
            r#"{"type":"webauthn.get","challenge":"abc_-","origin":"https://windows.pvault.invalid","crossOrigin":false}"#
        );
        let v: Value = serde_json::from_slice(&client_data_json("t", "a\"b", "o")).unwrap();
        assert_eq!(v["challenge"], "a\"b");
    }

    #[test]
    fn creation_options_to_request() {
        for opts in [creation(), json!({"publicKey": creation()})] {
            let r = create_request(&opts, &WINDOWS_ORIGIN).unwrap();
            assert_eq!(r.rp_id, "vault.example.com");
            assert_eq!(r.user_id, b"user-1");
            assert_eq!(r.user_display, "Alice");
            assert_eq!(r.algs, vec![ES256, EDDSA], "ES256 first, RSA dropped");
            assert_eq!(r.exclude, vec![b"old".to_vec()]);
            // D52 whatever the server asked for.
            assert_eq!(r.cred_protect, 3);
            assert_eq!(r.uv, UserVerification::Required);
            // D58 needs the attestation whatever the server asked for.
            assert_eq!(r.attestation, Attestation::Direct);
            let v: Value = serde_json::from_slice(&r.client_data).unwrap();
            assert_eq!(v["type"], "webauthn.create");
            assert_eq!(v["origin"], *WINDOWS_ORIGIN);
            assert_eq!(v["crossOrigin"], false);
            assert_eq!(v["challenge"], encode_b64url(&[7u8; 32]));
        }
    }

    #[test]
    fn bad_creation_options() {
        let mut o = creation();
        o["pubKeyCredParams"] = json!([{"type": "public-key", "alg": -257}]);
        assert!(matches!(
            create_request(&o, &WINDOWS_ORIGIN),
            Err(WebAuthnError::BadOptions(_))
        ));
        let mut o = creation();
        o["challenge"] = json!("not base64url!");
        assert!(create_request(&o, &WINDOWS_ORIGIN).is_err());
        let mut o = creation();
        o.as_object_mut().unwrap().remove("rp");
        assert!(create_request(&o, &WINDOWS_ORIGIN).is_err());
        let mut o = creation();
        o["user"]["id"] = json!(encode_b64url(&[1u8; 65]));
        assert!(create_request(&o, &WINDOWS_ORIGIN).is_err());
    }

    #[test]
    fn request_options_to_request() {
        let o = json!({
            "challenge": encode_b64url(&[1u8; 32]), "rpId": "vault.example.com",
            "allowCredentials": [{"type": "public-key", "id": encode_b64url(b"k1")},
                                 {"type": "public-key", "id": encode_b64url(b"k2")}],
            "userVerification": "discouraged",
        });
        let r = get_request(&o, &WINDOWS_ORIGIN).unwrap();
        assert_eq!(r.allow, vec![b"k1".to_vec(), b"k2".to_vec()]);
        assert_eq!(
            r.uv,
            UserVerification::Required,
            "D52 whatever the server says"
        );
        let v: Value = serde_json::from_slice(&r.client_data).unwrap();
        assert_eq!(v["type"], "webauthn.get");
        let mut o = o;
        o["allowCredentials"] = json!([]);
        assert!(get_request(&o, &WINDOWS_ORIGIN).is_err());
    }

    #[test]
    fn approval_client_data_hashes_to_the_core_approval_hash() {
        let c = [9u8; 32];
        let h: [u8; 32] = Sha256::digest(approval_client_data(&c)).into();
        assert_eq!(h, approval_client_data_hash(&c));
    }

    #[test]
    fn approval_requests() {
        let c = [3u8; 32];
        let t = approval_touch_request(&[b"a".to_vec()], &c).unwrap();
        assert_eq!(t.rp_id, APPROVAL_RP_ID);
        assert_eq!(t.uv, UserVerification::Discouraged);
        assert_eq!(
            approval_touch_request(&[], &c),
            Err(WebAuthnError::NoCredentials)
        );
        let p = approval_pin_request("vault.example.com", &[b"s".to_vec()], &c).unwrap();
        assert_eq!(p.uv, UserVerification::Required);
        assert_eq!(p.client_data, t.client_data);
        let k = approval_key_request([1; 16], &c);
        assert_eq!(k.cred_protect, 2);
        assert_eq!(k.algs, vec![ES256]);
        assert_eq!(k.rp_id, APPROVAL_RP_ID);
    }
}
