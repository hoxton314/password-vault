//! The WebAuthn client steps around CTAP2 (api.md §2, §4.5): read the server's options (`toJSON`
//! form), write `clientDataJSON` with the platform's origin, and put the authenticator's answer back
//! into the `toJSON()` credential the core posts. Pure: no device here, so it is unit-tested.

use ciborium::Value as Cbor;
use pvault_core::encoding::{decode_b64url, encode_b64url};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::CtapError;

/// COSE algorithm ids (RFC 9053).
const ES256: i64 = -7;
const EDDSA: i64 = -8;

/// WebAuthn `authenticatorData` flag bits.
pub(crate) const FLAG_UP: u8 = 0x01;
pub(crate) const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

/// A `makeCredential` request built from the server's creation options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeCredReq {
    /// SHA-256 of the `clientDataJSON` we wrote.
    pub client_data_hash: [u8; 32],
    /// RP id.
    pub rp_id: String,
    /// RP name.
    pub rp_name: String,
    /// `user.id`.
    pub user_id: Vec<u8>,
    /// `user.name`.
    pub user_name: String,
    /// `user.displayName`.
    pub user_display: String,
    /// COSE algorithm to ask for (libfido2 takes one): ES256 unless the server offers only EdDSA.
    pub alg: i64,
    /// `excludeCredentials`.
    pub exclude: Vec<Vec<u8>>,
    /// credProtect level (1, 2 or 3).
    pub cred_protect: u8,
}

/// A `getAssertion` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertReq {
    /// SHA-256 of the `clientDataJSON` (or the approval hash).
    pub client_data_hash: [u8; 32],
    /// RP id.
    pub rp_id: String,
    /// `allowCredentials`.
    pub allow: Vec<Vec<u8>>,
    /// Ask for user presence (a touch). `false` = a silent probe.
    pub up: bool,
}

/// What a `makeCredential` returns, as raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MakeCredOut {
    /// The attestation statement format (`packed`, `fido-u2f`, `none`, …).
    pub fmt: String,
    /// `attStmt`, CBOR as the key sent it.
    pub att_stmt: Vec<u8>,
    /// `authenticatorData` as the key signed it.
    pub auth_data: Vec<u8>,
}

/// What a `getAssertion` returns, as raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertOut {
    /// The credential that answered.
    pub credential_id: Vec<u8>,
    /// `authenticatorData` as the key signed it.
    pub auth_data: Vec<u8>,
    /// The signature (ASN.1 DER for ES256).
    pub signature: Vec<u8>,
    /// `user.id`, if the key returned one.
    pub user_handle: Option<Vec<u8>>,
}

/// The server sends either the bare options or `{"publicKey": {...}}` (webauthn-rs' own types).
fn inner(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(*k))?.as_str()
}

fn b64(v: &Value, path: &[&str], what: &'static str) -> Result<Vec<u8>, CtapError> {
    text(v, path)
        .and_then(|s| decode_b64url(s).ok())
        .ok_or(CtapError::BadOptions(what))
}

fn credential_list(v: Option<&Value>) -> Result<Vec<Vec<u8>>, CtapError> {
    let Some(list) = v else { return Ok(Vec::new()) };
    let list = list
        .as_array()
        .ok_or(CtapError::BadOptions("credential list"))?;
    list.iter()
        .map(|c| b64(c, &["id"], "credential id"))
        .collect()
}

/// `clientDataJSON` (WebAuthn L3 §5.8.1.1, the "JSON-compatible serialization": `type`,
/// `challenge`, `origin`, `crossOrigin` in that order). `challenge` is the base64url text the
/// server sent, copied as is.
pub fn client_data_json(kind: &str, challenge_b64url: &str, origin: &str) -> Vec<u8> {
    // serde_json escapes the strings; the field order is ours.
    let s = |v: &str| serde_json::to_string(v).unwrap_or_else(|_| "\"\"".into());
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":false}}",
        s(kind),
        s(challenge_b64url),
        s(origin)
    )
    .into_bytes()
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Reads the server's creation options. Always asks for credProtect 3 (D52), whatever the
/// options say; `rk` is never set (nothing stays on the key).
pub fn make_credential_request(
    options: &Value,
    origin: &str,
) -> Result<(MakeCredReq, Vec<u8>), CtapError> {
    let o = inner(options);
    let challenge = text(o, &["challenge"]).ok_or(CtapError::BadOptions("challenge"))?;
    // The challenge must be base64url (we copy it as text into clientDataJSON).
    decode_b64url(challenge).map_err(|_| CtapError::BadOptions("challenge"))?;
    let cdj = client_data_json("webauthn.create", challenge, origin);
    let algs: Vec<i64> = o
        .get("pubKeyCredParams")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|p| p["alg"].as_i64()).collect())
        .unwrap_or_default();
    let alg = if algs.contains(&ES256) {
        ES256
    } else if algs.contains(&EDDSA) {
        EDDSA
    } else {
        return Err(CtapError::BadOptions(
            "no ES256 or EdDSA in pubKeyCredParams",
        ));
    };
    let user_name = text(o, &["user", "name"]).unwrap_or("pvault").to_owned();
    let req = MakeCredReq {
        client_data_hash: sha256(&cdj),
        rp_id: text(o, &["rp", "id"])
            .ok_or(CtapError::BadOptions("rp.id"))?
            .to_owned(),
        rp_name: text(o, &["rp", "name"])
            .unwrap_or("Password Vault")
            .to_owned(),
        user_id: b64(o, &["user", "id"], "user.id")?,
        user_display: text(o, &["user", "displayName"])
            .unwrap_or(&user_name)
            .to_owned(),
        user_name,
        alg,
        exclude: credential_list(o.get("excludeCredentials"))?,
        cred_protect: 3,
    };
    Ok((req, cdj))
}

/// Reads the server's request options. `up` = true (a ceremony always needs a touch).
pub fn get_assertion_request(
    options: &Value,
    origin: &str,
) -> Result<(AssertReq, Vec<u8>), CtapError> {
    let o = inner(options);
    let challenge = text(o, &["challenge"]).ok_or(CtapError::BadOptions("challenge"))?;
    decode_b64url(challenge).map_err(|_| CtapError::BadOptions("challenge"))?;
    let cdj = client_data_json("webauthn.get", challenge, origin);
    let allow = credential_list(o.get("allowCredentials"))?;
    if allow.is_empty() {
        // Our credentials are never discoverable (rk = false): an empty list can't be answered.
        return Err(CtapError::BadOptions("allowCredentials is empty"));
    }
    let req = AssertReq {
        client_data_hash: sha256(&cdj),
        rp_id: text(o, &["rpId"])
            .ok_or(CtapError::BadOptions("rpId"))?
            .to_owned(),
        allow,
        up: true,
    };
    Ok((req, cdj))
}

fn cbor_bytes(v: &Cbor) -> Result<Vec<u8>, CtapError> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).map_err(|_| CtapError::Device("CBOR encoding".into()))?;
    Ok(out)
}

/// The registration in `toJSON()` form: the attestationObject is rebuilt from the raw pieces the
/// key sent (its own `authData` bytes and `attStmt`), so the signatures still verify.
pub fn registration_json(cdj: &[u8], out: &MakeCredOut) -> Result<Value, CtapError> {
    let parsed = AuthData::parse(&out.auth_data)?;
    let cred_id = parsed.credential_id.ok_or(CtapError::Device(
        "registration without credential data".into(),
    ))?;
    let att_stmt: Cbor = ciborium::from_reader(out.att_stmt.as_slice())
        .map_err(|_| CtapError::Device("attStmt is not CBOR".into()))?;
    let obj = Cbor::Map(vec![
        (Cbor::Text("fmt".into()), Cbor::Text(out.fmt.clone())),
        (Cbor::Text("attStmt".into()), att_stmt),
        (
            Cbor::Text("authData".into()),
            Cbor::Bytes(out.auth_data.clone()),
        ),
    ]);
    let id = encode_b64url(&cred_id);
    Ok(json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "attestationObject": encode_b64url(&cbor_bytes(&obj)?),
            "clientDataJSON": encode_b64url(cdj),
            "transports": ["usb"],
        },
        "authenticatorAttachment": "cross-platform",
        "clientExtensionResults": {},
    }))
}

/// The assertion in `toJSON()` form.
pub fn assertion_json(cdj: &[u8], out: &AssertOut) -> Value {
    let id = encode_b64url(&out.credential_id);
    json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "response": {
            "authenticatorData": encode_b64url(&out.auth_data),
            "clientDataJSON": encode_b64url(cdj),
            "signature": encode_b64url(&out.signature),
            "userHandle": out.user_handle.as_deref().map(encode_b64url),
        },
        "authenticatorAttachment": "cross-platform",
        "clientExtensionResults": {},
    })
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

impl AuthData {
    /// Parses `authenticatorData`.
    pub fn parse(b: &[u8]) -> Result<Self, CtapError> {
        let bad = |w: &'static str| CtapError::Device(format!("authenticator data: {w}"));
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
        if flags & 0x80 != 0 {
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
    let get = |label: i64| {
        m.iter().find_map(|(k, v)| match k {
            Cbor::Integer(i) if i128::from(*i) == i128::from(label) => Some(v),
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
    if int(1)? != 2 || int(3)? != i128::from(ES256) || int(-1)? != 1 {
        return None;
    }
    let mut out = vec![0x04];
    out.extend(bytes(-2)?);
    out.extend(bytes(-3)?);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://linux.pvault.invalid";

    fn creation() -> Value {
        json!({
            "rp": {"id": "vault.example.com", "name": "Password Vault"},
            "user": {"id": encode_b64url(b"user-1"), "name": "alice", "displayName": "Alice"},
            "challenge": encode_b64url(&[7u8; 32]),
            "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"type": "public-key", "id": encode_b64url(b"old")}],
            "authenticatorSelection": {"userVerification": "required", "residentKey": "discouraged"},
            "attestation": "direct",
            "extensions": {"credentialProtectionPolicy": "userVerificationRequired",
                           "enforceCredentialProtectionPolicy": true},
        })
    }

    #[test]
    fn client_data_is_ordered_and_escaped() {
        let cdj = client_data_json("webauthn.get", "abc_-", ORIGIN);
        assert_eq!(
            std::str::from_utf8(&cdj).unwrap(),
            r#"{"type":"webauthn.get","challenge":"abc_-","origin":"https://linux.pvault.invalid","crossOrigin":false}"#
        );
        let v: Value = serde_json::from_slice(&client_data_json("t", "a\"b", "o")).unwrap();
        assert_eq!(v["challenge"], "a\"b");
    }

    #[test]
    fn creation_options_to_request() {
        for opts in [creation(), json!({"publicKey": creation()})] {
            let (req, cdj) = make_credential_request(&opts, ORIGIN).unwrap();
            assert_eq!(req.rp_id, "vault.example.com");
            assert_eq!(req.user_id, b"user-1");
            assert_eq!(req.user_display, "Alice");
            assert_eq!(req.alg, ES256, "ES256 preferred whatever the order");
            assert_eq!(req.exclude, vec![b"old".to_vec()]);
            assert_eq!(req.cred_protect, 3);
            assert_eq!(req.client_data_hash, sha256(&cdj));
            let v: Value = serde_json::from_slice(&cdj).unwrap();
            assert_eq!(v["type"], "webauthn.create");
            assert_eq!(v["origin"], ORIGIN);
            assert_eq!(v["challenge"], encode_b64url(&[7u8; 32]));
        }
    }

    #[test]
    fn credprotect_three_even_if_the_server_asks_less() {
        let mut o = creation();
        o["extensions"]["credentialProtectionPolicy"] = json!("userVerificationOptional");
        assert_eq!(
            make_credential_request(&o, ORIGIN).unwrap().0.cred_protect,
            3
        );
    }

    #[test]
    fn bad_creation_options() {
        let mut o = creation();
        o["pubKeyCredParams"] = json!([{"type": "public-key", "alg": -257}]);
        assert!(matches!(
            make_credential_request(&o, ORIGIN),
            Err(CtapError::BadOptions(_))
        ));
        let mut o = creation();
        o["challenge"] = json!("not base64url!");
        assert!(make_credential_request(&o, ORIGIN).is_err());
        let mut o = creation();
        o.as_object_mut().unwrap().remove("rp");
        assert!(make_credential_request(&o, ORIGIN).is_err());
    }

    #[test]
    fn request_options_to_request() {
        let o = json!({
            "challenge": encode_b64url(&[1u8; 32]), "rpId": "vault.example.com",
            "allowCredentials": [{"type": "public-key", "id": encode_b64url(b"k1")},
                                 {"type": "public-key", "id": encode_b64url(b"k2")}],
            "userVerification": "required",
        });
        let (req, cdj) = get_assertion_request(&o, ORIGIN).unwrap();
        assert_eq!(req.allow, vec![b"k1".to_vec(), b"k2".to_vec()]);
        assert!(req.up);
        let v: Value = serde_json::from_slice(&cdj).unwrap();
        assert_eq!(v["type"], "webauthn.get");
        let mut o = o;
        o["allowCredentials"] = json!([]);
        assert!(get_assertion_request(&o, ORIGIN).is_err());
    }

    fn cose(x: u8, y: u8) -> Vec<u8> {
        cbor_bytes(&Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
            (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
            (Cbor::Integer((-2).into()), Cbor::Bytes(vec![x; 32])),
            (Cbor::Integer((-3).into()), Cbor::Bytes(vec![y; 32])),
        ]))
        .unwrap()
    }

    pub(crate) fn reg_auth_data(cred_id: &[u8], cred_protect: Option<u8>) -> Vec<u8> {
        let mut ad = sha256(b"vault.example.com").to_vec();
        ad.push(FLAG_UP | FLAG_UV | FLAG_AT | if cred_protect.is_some() { 0x80 } else { 0 });
        ad.extend(9u32.to_be_bytes());
        ad.extend([0u8; 16]);
        ad.extend(u16::try_from(cred_id.len()).unwrap().to_be_bytes());
        ad.extend(cred_id);
        ad.extend(cose(1, 2));
        if let Some(p) = cred_protect {
            ad.extend(
                cbor_bytes(&Cbor::Map(vec![(
                    Cbor::Text("credProtect".into()),
                    Cbor::Integer(p.into()),
                )]))
                .unwrap(),
            );
        }
        ad
    }

    #[test]
    fn auth_data_parses_credential_key_and_cred_protect() {
        let ad = AuthData::parse(&reg_auth_data(b"cred", Some(3))).unwrap();
        assert_eq!(ad.sign_count, 9);
        assert_eq!(ad.credential_id.as_deref(), Some(&b"cred"[..]));
        let pk = ad.es256_public_key.unwrap();
        assert_eq!(pk.len(), 65);
        assert_eq!(pk[0], 4);
        assert_eq!(ad.cred_protect, Some(3));
        let ad = AuthData::parse(&reg_auth_data(b"cred", None)).unwrap();
        assert_eq!(ad.cred_protect, None);
        assert!(AuthData::parse(&[0u8; 36]).is_err());
        let mut cut = reg_auth_data(b"cred", None);
        cut.truncate(60);
        assert!(AuthData::parse(&cut).is_err());
    }

    #[test]
    fn registration_and_assertion_json() {
        let ad = reg_auth_data(b"cred-id", Some(3));
        let att = cbor_bytes(&Cbor::Map(vec![(
            Cbor::Text("alg".into()),
            Cbor::Integer((-7).into()),
        )]))
        .unwrap();
        let out = MakeCredOut {
            fmt: "packed".into(),
            att_stmt: att,
            auth_data: ad.clone(),
        };
        let cdj = client_data_json("webauthn.create", "AA", ORIGIN);
        let v = registration_json(&cdj, &out).unwrap();
        assert_eq!(v["rawId"], encode_b64url(b"cred-id"));
        assert_eq!(
            pvault_core::client::credential_id_of(&v).unwrap(),
            b"cred-id"
        );
        let ao = decode_b64url(v["response"]["attestationObject"].as_str().unwrap()).unwrap();
        let ao: Cbor = ciborium::from_reader(ao.as_slice()).unwrap();
        let Cbor::Map(m) = ao else { panic!() };
        assert!(
            m.iter()
                .any(|(k, v)| k == &Cbor::Text("authData".into()) && v == &Cbor::Bytes(ad.clone()))
        );

        let a = AssertOut {
            credential_id: b"cred-id".to_vec(),
            auth_data: vec![1, 2, 3],
            signature: vec![4, 5],
            user_handle: None,
        };
        let v = assertion_json(&cdj, &a);
        assert_eq!(v["response"]["signature"], encode_b64url(&[4, 5]));
        assert!(v["response"]["userHandle"].is_null());
    }
}
