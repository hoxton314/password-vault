//! What `webauthn.dll` answered → checked locally (what Linux checks) → the `toJSON()` credential
//! the core posts, or the approval result.

use ciborium::Value as Cbor;
use pvault_core::device::approval::approval_rp_id_hash;
use pvault_core::encoding::encode_b64url;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::WebAuthnError;
use super::request::{CreateRequest, GetRequest};

/// WebAuthn `authenticatorData` flag bits.
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// COSE ES256.
const ES256: i128 = -7;

/// A `makeCredential` answer, copied out of `WEBAUTHN_CREDENTIAL_ATTESTATION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeCredentialOut {
    /// `pwszFormatType` (`packed`, `fido-u2f`, `none`, …).
    pub format: String,
    /// `authenticatorData` as the key signed it.
    pub auth_data: Vec<u8>,
    /// The CBOR attestationObject Windows built (`fmt`, `attStmt`, `authData`).
    pub attestation_object: Vec<u8>,
    /// `pbCredentialId`.
    pub credential_id: Vec<u8>,
    /// The credProtect extension output (a `WEBAUTHN_USER_VERIFICATION_*` value = the credProtect
    /// level), if Windows returned one.
    pub cred_protect: Option<u32>,
}

/// A `getAssertion` answer, copied out of `WEBAUTHN_ASSERTION`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertionOut {
    /// The credential that answered.
    pub credential_id: Vec<u8>,
    /// `authenticatorData` as the key signed it.
    pub auth_data: Vec<u8>,
    /// The signature (ASN.1 DER for ES256).
    pub signature: Vec<u8>,
    /// `user.id`, if returned.
    pub user_handle: Option<Vec<u8>>,
}

/// A local approval key just made (crypto §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKeyOut {
    /// Its credential id.
    pub credential_id: Vec<u8>,
    /// Its ES256 public key, 65 B uncompressed SEC1.
    pub public_key: Vec<u8>,
    /// The counter at creation.
    pub sign_count: u32,
}

/// The parts of `authenticatorData` the client checks (WebAuthn L3 §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthData {
    /// `rpIdHash`.
    pub rp_id_hash: [u8; 32],
    /// Flags byte.
    pub flags: u8,
    /// Signature counter.
    pub sign_count: u32,
    /// The new credential's id (registrations).
    pub credential_id: Option<Vec<u8>>,
    /// Its public key as 65 B uncompressed SEC1, if it is an ES256 (EC2, P-256) key.
    pub es256_public_key: Option<Vec<u8>>,
    /// The `credProtect` extension output, if present.
    pub cred_protect: Option<u8>,
}

fn device(w: &str) -> WebAuthnError {
    WebAuthnError::Device(w.into())
}

impl AuthData {
    /// Parses `authenticatorData`.
    pub fn parse(b: &[u8]) -> Result<Self, WebAuthnError> {
        let bad = |w: &str| WebAuthnError::Device(format!("authenticator data: {w}"));
        if b.len() < 37 {
            return Err(bad("too short"));
        }
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&b[..32]);
        let flags = b[32];
        let sign_count = u32::from_be_bytes([b[33], b[34], b[35], b[36]]);
        let mut rest = &b[37..];
        let (mut credential_id, mut es256_public_key) = (None, None);
        if flags & FLAG_AT != 0 {
            if rest.len() < 18 {
                return Err(bad("attested credential data"));
            }
            let n = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
            rest = &rest[18..];
            if rest.len() < n {
                return Err(bad("credential id"));
            }
            credential_id = Some(rest[..n].to_vec());
            rest = &rest[n..];
            let mut cursor = std::io::Cursor::new(rest);
            let key: Cbor = ciborium::from_reader(&mut cursor).map_err(|_| bad("COSE key"))?;
            let used = usize::try_from(cursor.position()).map_err(|_| bad("COSE key"))?;
            rest = &rest[used..];
            es256_public_key = cose_es256(&key);
        }
        let mut cred_protect = None;
        if flags & FLAG_ED != 0 {
            let ext: Cbor = ciborium::from_reader(rest).map_err(|_| bad("extensions"))?;
            if let Cbor::Map(m) = ext {
                cred_protect = m.iter().find_map(|(k, v)| match (k, v) {
                    (Cbor::Text(k), Cbor::Integer(i)) if k == "credProtect" => {
                        u8::try_from(i128::from(*i)).ok()
                    }
                    _ => None,
                });
            }
        }
        Ok(Self {
            rp_id_hash,
            flags,
            sign_count,
            credential_id,
            es256_public_key,
            cred_protect,
        })
    }
}

/// A COSE EC2 P-256 ES256 key (kty 2, alg -7, crv 1) as uncompressed SEC1.
fn cose_es256(key: &Cbor) -> Option<Vec<u8>> {
    let Cbor::Map(m) = key else { return None };
    let get = |label: i128| {
        m.iter().find_map(|(k, v)| match k {
            Cbor::Integer(i) if i128::from(*i) == label => Some(v),
            _ => None,
        })
    };
    let int = |label| match get(label) {
        Some(Cbor::Integer(i)) => Some(i128::from(*i)),
        _ => None,
    };
    let bytes = |label| match get(label) {
        Some(Cbor::Bytes(b)) if b.len() == 32 => Some(b.clone()),
        _ => None,
    };
    if int(1)? != 2 || int(3)? != ES256 || int(-1)? != 1 {
        return None;
    }
    let mut out = vec![0x04];
    out.extend(bytes(-2)?);
    out.extend(bytes(-3)?);
    Some(out)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The RP is the one asked, and the key saw a touch (and, with `uv`, the PIN).
fn check_flags(ad: &AuthData, rp_id_hash: &[u8; 32], uv: bool) -> Result<(), WebAuthnError> {
    if &ad.rp_id_hash != rp_id_hash {
        return Err(device("answer for another RP id"));
    }
    if ad.flags & FLAG_UP == 0 {
        return Err(device("answer without user presence"));
    }
    if uv && ad.flags & FLAG_UV == 0 {
        return Err(device("answer without user verification"));
    }
    Ok(())
}

/// The attestationObject is a CBOR map whose `authData` is exactly `auth_data` (the bytes we
/// checked) and which names its `fmt`.
fn check_attestation_object(obj: &[u8], auth_data: &[u8]) -> Result<(), WebAuthnError> {
    let v: Cbor =
        ciborium::from_reader(obj).map_err(|_| device("attestationObject is not CBOR"))?;
    let Cbor::Map(m) = v else {
        return Err(device("attestationObject is not a map"));
    };
    let field = |name: &str| {
        m.iter().find_map(|(k, v)| match k {
            Cbor::Text(k) if k == name => Some(v),
            _ => None,
        })
    };
    match field("authData") {
        Some(Cbor::Bytes(b)) if b == auth_data => {}
        _ => return Err(device("attestationObject authData differs")),
    }
    if !matches!(field("fmt"), Some(Cbor::Text(_))) || field("attStmt").is_none() {
        return Err(device("attestationObject without fmt / attStmt"));
    }
    Ok(())
}

/// Checks a registration for the server and returns it in `toJSON()` form: UP + UV, the RP's
/// hash, the credential id, credProtect = the level asked for (D52 "enforce": a key that ignored
/// it is never registered), the attestationObject's authData.
pub fn registration_json(
    req: &CreateRequest,
    out: &MakeCredentialOut,
) -> Result<Value, WebAuthnError> {
    let ad = AuthData::parse(&out.auth_data)?;
    check_flags(&ad, &sha256(req.rp_id.as_bytes()), true)?;
    let cred_id = ad
        .credential_id
        .clone()
        .ok_or_else(|| device("registration without credential data"))?;
    if !out.credential_id.is_empty() && out.credential_id != cred_id {
        return Err(device("credential id differs from the authenticator data"));
    }
    check_cred_protect(req, &ad, out.cred_protect)?;
    check_attestation_object(&out.attestation_object, &out.auth_data)?;
    let id = encode_b64url(&cred_id);
    Ok(json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "attestationObject": encode_b64url(&out.attestation_object),
            "clientDataJSON": encode_b64url(&req.client_data),
            "transports": ["usb"],
        },
        "authenticatorAttachment": "cross-platform",
        "clientExtensionResults": {},
    }))
}

/// credProtect in the authData must be the level asked for; Windows' own extension output, when
/// present, must agree.
fn check_cred_protect(
    req: &CreateRequest,
    ad: &AuthData,
    windows_says: Option<u32>,
) -> Result<(), WebAuthnError> {
    if ad.cred_protect != Some(req.cred_protect) {
        return Err(WebAuthnError::Unsupported(format!(
            "the key did not apply credProtect {}",
            req.cred_protect
        )));
    }
    if let Some(w) = windows_says
        && w != u32::from(req.cred_protect)
    {
        return Err(device("Windows reports another credProtect level"));
    }
    Ok(())
}

/// The credential that answered is one we allowed.
fn check_allowed(allow: &[Vec<u8>], out: &AssertionOut) -> Result<(), WebAuthnError> {
    if !allow.contains(&out.credential_id) {
        return Err(device("answered with another credential"));
    }
    Ok(())
}

/// Checks an assertion for the server (UV, RP, allowed credential) and returns it in `toJSON()`
/// form.
pub fn assertion_json(req: &GetRequest, out: &AssertionOut) -> Result<Value, WebAuthnError> {
    check_allowed(&req.allow, out)?;
    check_flags(
        &AuthData::parse(&out.auth_data)?,
        &sha256(req.rp_id.as_bytes()),
        true,
    )?;
    let id = encode_b64url(&out.credential_id);
    Ok(json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "authenticatorData": encode_b64url(&out.auth_data),
            "clientDataJSON": encode_b64url(&req.client_data),
            "signature": encode_b64url(&out.signature),
            "userHandle": out.user_handle.as_deref().map(encode_b64url),
        },
        "authenticatorAttachment": "cross-platform",
        "clientExtensionResults": {},
    }))
}

/// Checks an approval touch: an allowed approval key, the approval RP, UP. The caller still
/// verifies the signature and the counter (core `verify_approval_assertion`).
pub fn check_approval_touch(req: &GetRequest, out: &AssertionOut) -> Result<(), WebAuthnError> {
    check_allowed(&req.allow, out)?;
    check_flags(
        &AuthData::parse(&out.auth_data)?,
        &approval_rp_id_hash(),
        false,
    )
}

/// Checks a PIN approval: an allowed server credential, its RP, UP + UV.
pub fn check_approval_pin(req: &GetRequest, out: &AssertionOut) -> Result<(), WebAuthnError> {
    check_allowed(&req.allow, out)?;
    check_flags(
        &AuthData::parse(&out.auth_data)?,
        &sha256(req.rp_id.as_bytes()),
        true,
    )
}

/// Checks a new approval key (approval RP, UP, credProtect as asked, never 3: a credProtect-3 key
/// would refuse touch-only approvals) and returns it.
pub fn approval_key(
    req: &CreateRequest,
    out: &MakeCredentialOut,
) -> Result<ApprovalKeyOut, WebAuthnError> {
    let ad = AuthData::parse(&out.auth_data)?;
    check_flags(&ad, &approval_rp_id_hash(), false)?;
    if ad.cred_protect == Some(3) {
        return Err(WebAuthnError::Unsupported(
            "approval key came back credProtect 3".into(),
        ));
    }
    check_cred_protect(req, &ad, out.cred_protect)?;
    let credential_id = ad
        .credential_id
        .clone()
        .ok_or_else(|| device("no credential id"))?;
    if !out.credential_id.is_empty() && out.credential_id != credential_id {
        return Err(device("credential id differs from the authenticator data"));
    }
    Ok(ApprovalKeyOut {
        credential_id,
        public_key: ad
            .es256_public_key
            .ok_or_else(|| WebAuthnError::Unsupported("no ES256 key".into()))?,
        sign_count: ad.sign_count,
    })
}

#[cfg(test)]
mod tests {
    use pvault_core::client::Platform;
    use pvault_core::device::approval::APPROVAL_RP_ID;
    use pvault_core::encoding::decode_b64url;

    use super::super::request::{
        approval_key_request, approval_pin_request, approval_touch_request, create_request,
        get_request,
    };
    use super::*;

    static WINDOWS_ORIGIN: std::sync::LazyLock<&str> =
        std::sync::LazyLock::new(|| Platform::Windows.ceremony_origin().unwrap());

    fn cbor(v: &Cbor) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(v, &mut out).unwrap();
        out
    }

    fn cose(x: u8, y: u8) -> Vec<u8> {
        cbor(&Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
            (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
            (Cbor::Integer((-2).into()), Cbor::Bytes(vec![x; 32])),
            (Cbor::Integer((-3).into()), Cbor::Bytes(vec![y; 32])),
        ]))
    }

    fn reg_auth_data(rp: &str, flags: u8, cred_id: &[u8], cred_protect: Option<u8>) -> Vec<u8> {
        let mut ad = sha256(rp.as_bytes()).to_vec();
        ad.push(flags | FLAG_AT | if cred_protect.is_some() { FLAG_ED } else { 0 });
        ad.extend(9u32.to_be_bytes());
        ad.extend([0u8; 16]);
        ad.extend(u16::try_from(cred_id.len()).unwrap().to_be_bytes());
        ad.extend(cred_id);
        ad.extend(cose(1, 2));
        if let Some(p) = cred_protect {
            ad.extend(cbor(&Cbor::Map(vec![(
                Cbor::Text("credProtect".into()),
                Cbor::Integer(p.into()),
            )])));
        }
        ad
    }

    fn att_obj(ad: &[u8]) -> Vec<u8> {
        cbor(&Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("packed".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(vec![])),
            (Cbor::Text("authData".into()), Cbor::Bytes(ad.to_vec())),
        ]))
    }

    fn mc_out(ad: Vec<u8>, cred_protect: Option<u32>) -> MakeCredentialOut {
        MakeCredentialOut {
            format: "packed".into(),
            attestation_object: att_obj(&ad),
            auth_data: ad,
            credential_id: b"cred-id".to_vec(),
            cred_protect,
        }
    }

    fn creation() -> Value {
        json!({
            "rp": {"id": "vault.example.com", "name": "Password Vault"},
            "user": {"id": encode_b64url(b"user-1"), "name": "alice"},
            "challenge": encode_b64url(&[7u8; 32]),
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        })
    }

    const RP: &str = "vault.example.com";

    #[test]
    fn registration_checks_and_json() {
        let req = create_request(&creation(), &WINDOWS_ORIGIN).unwrap();
        let ad = reg_auth_data(RP, FLAG_UP | FLAG_UV, b"cred-id", Some(3));
        let v = registration_json(&req, &mc_out(ad.clone(), Some(3))).unwrap();
        assert_eq!(v["rawId"], encode_b64url(b"cred-id"));
        assert_eq!(
            pvault_core::client::credential_id_of(&v).unwrap(),
            b"cred-id"
        );
        assert_eq!(v["clientExtensionResults"], json!({}));
        let cdj = decode_b64url(v["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
        assert_eq!(cdj, req.client_data);
        let ao = decode_b64url(v["response"]["attestationObject"].as_str().unwrap()).unwrap();
        assert_eq!(ao, att_obj(&ad));
        // Windows' extension output may be absent.
        assert!(registration_json(&req, &mc_out(ad, None)).is_ok());
    }

    #[test]
    fn registration_refusals() {
        let req = create_request(&creation(), &WINDOWS_ORIGIN).unwrap();
        let bad = |ad: Vec<u8>, cp: Option<u32>| registration_json(&req, &mc_out(ad, cp)).is_err();
        // No credProtect, or a lower level (D52 enforce).
        assert!(bad(
            reg_auth_data(RP, FLAG_UP | FLAG_UV, b"cred-id", None),
            None
        ));
        assert!(bad(
            reg_auth_data(RP, FLAG_UP | FLAG_UV, b"cred-id", Some(2)),
            Some(2)
        ));
        // Windows' output disagreeing.
        assert!(bad(
            reg_auth_data(RP, FLAG_UP | FLAG_UV, b"cred-id", Some(3)),
            Some(1)
        ));
        // No UV, another RP.
        assert!(bad(reg_auth_data(RP, FLAG_UP, b"cred-id", Some(3)), None));
        assert!(bad(
            reg_auth_data("evil.example", FLAG_UP | FLAG_UV, b"cred-id", Some(3)),
            None
        ));
        // Credential id differing from pbCredentialId.
        assert!(bad(
            reg_auth_data(RP, FLAG_UP | FLAG_UV, b"other", Some(3)),
            None
        ));
        // attestationObject over other authData.
        let ad = reg_auth_data(RP, FLAG_UP | FLAG_UV, b"cred-id", Some(3));
        let mut out = mc_out(ad, None);
        out.attestation_object = att_obj(&reg_auth_data(RP, FLAG_UP | FLAG_UV, b"x", Some(3)));
        assert!(registration_json(&req, &out).is_err());
    }

    fn assert_ad(rp: &str, flags: u8) -> Vec<u8> {
        let mut ad = sha256(rp.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend(5u32.to_be_bytes());
        ad
    }

    fn a_out(id: &[u8], ad: Vec<u8>) -> AssertionOut {
        AssertionOut {
            credential_id: id.to_vec(),
            auth_data: ad,
            signature: vec![4, 5],
            user_handle: None,
        }
    }

    #[test]
    fn assertion_checks_and_json() {
        let o = json!({"challenge": encode_b64url(&[1u8; 32]), "rpId": RP,
                       "allowCredentials": [{"type": "public-key", "id": encode_b64url(b"k1")}]});
        let req = get_request(&o, &WINDOWS_ORIGIN).unwrap();
        let v = assertion_json(&req, &a_out(b"k1", assert_ad(RP, FLAG_UP | FLAG_UV))).unwrap();
        assert_eq!(v["response"]["signature"], encode_b64url(&[4, 5]));
        assert!(v["response"]["userHandle"].is_null());
        assert_eq!(v["clientExtensionResults"], json!({}));
        assert!(assertion_json(&req, &a_out(b"k2", assert_ad(RP, FLAG_UP | FLAG_UV))).is_err());
        assert!(assertion_json(&req, &a_out(b"k1", assert_ad(RP, FLAG_UP))).is_err());
        assert!(
            assertion_json(
                &req,
                &a_out(b"k1", assert_ad("x.example", FLAG_UP | FLAG_UV))
            )
            .is_err()
        );
    }

    #[test]
    fn approvals() {
        let c = [2u8; 32];
        let t = approval_touch_request(&[b"ak".to_vec()], &c).unwrap();
        assert!(
            check_approval_touch(&t, &a_out(b"ak", assert_ad(APPROVAL_RP_ID, FLAG_UP))).is_ok()
        );
        assert!(check_approval_touch(&t, &a_out(b"ak", assert_ad(APPROVAL_RP_ID, 0))).is_err());
        assert!(check_approval_touch(&t, &a_out(b"ak", assert_ad(RP, FLAG_UP))).is_err());
        assert!(
            check_approval_touch(&t, &a_out(b"zz", assert_ad(APPROVAL_RP_ID, FLAG_UP))).is_err()
        );

        let p = approval_pin_request(RP, &[b"s".to_vec()], &c).unwrap();
        assert!(check_approval_pin(&p, &a_out(b"s", assert_ad(RP, FLAG_UP | FLAG_UV))).is_ok());
        assert!(check_approval_pin(&p, &a_out(b"s", assert_ad(RP, FLAG_UP))).is_err());

        let k = approval_key_request([1; 16], &c);
        let ad = reg_auth_data(APPROVAL_RP_ID, FLAG_UP, b"cred-id", Some(2));
        let key = approval_key(&k, &mc_out(ad, Some(2))).unwrap();
        assert_eq!(key.credential_id, b"cred-id");
        assert_eq!(key.public_key.len(), 65);
        assert_eq!(key.sign_count, 9);
        let ad = reg_auth_data(APPROVAL_RP_ID, FLAG_UP, b"cred-id", Some(3));
        assert!(approval_key(&k, &mc_out(ad, None)).is_err());
        let ad = reg_auth_data(RP, FLAG_UP, b"cred-id", Some(2));
        assert!(approval_key(&k, &mc_out(ad, None)).is_err());
    }

    #[test]
    fn auth_data_parse_limits() {
        assert!(AuthData::parse(&[0u8; 36]).is_err());
        let mut cut = reg_auth_data(RP, FLAG_UP, b"cred", None);
        cut.truncate(60);
        assert!(AuthData::parse(&cut).is_err());
    }
}
