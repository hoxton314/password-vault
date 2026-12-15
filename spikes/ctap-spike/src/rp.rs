//! The local relying party, configured like `crates/pvault-server/src/webauthn/mod.rs`: RP ID
//! `vault.example.com`, the web origin first and the Linux label appended, attested-passkey API
//! (UV required, direct attestation, BE refused by the crate), the pinned YubiKey 5 CA list (D58,
//! The server's own `yubikey.rs` and DER files), then the D38 exact-origin check.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{
    AttestationCaList, AttestationCaListBuilder, AttestationMetadata, AttestedPasskey, Url, Uuid,
    Webauthn, WebauthnBuilder,
};

use crate::yubikey;

pub const RP_ID: &str = "vault.example.com";
pub const RP_NAME: &str = "password-vault";
pub const WEB_ORIGIN: &str = "https://vault.example.com";
pub const LINUX_ORIGIN: &str = "https://linux.pvault.invalid";

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64(s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| format!("base64url: {e}"))
}

pub fn webauthn() -> Webauthn {
    let web = Url::parse(WEB_ORIGIN).expect("web origin");
    let linux = Url::parse(LINUX_ORIGIN).expect("linux origin");
    WebauthnBuilder::new(RP_ID, &web)
        .expect("rp id / origin")
        .rp_name(RP_NAME)
        .append_allowed_origin(&linux)
        .build()
        .expect("webauthn builder")
}

fn ca_list_of(roots: &[&yubikey::Root]) -> AttestationCaList {
    let mut b = AttestationCaListBuilder::new();
    for m in yubikey::MODELS {
        let aaguid = Uuid::parse_str(m.aaguid).expect("aaguid");
        for r in m
            .roots
            .iter()
            .filter(|r| roots.iter().any(|x| x.sha256 == r.sha256))
        {
            b.insert_device_der(r.der, aaguid, m.description.to_owned(), BTreeMap::new())
                .expect("pinned root parses");
        }
    }
    b.build()
}

/// Production trust, exactly as the server builds it.
pub fn ca_list() -> AttestationCaList {
    let all: Vec<&yubikey::Root> = yubikey::ROOTS.to_vec();
    ca_list_of(&all)
}

/// Which pinned certificate(s) the attestation chains to: try each one alone.
pub fn verifying_roots(p: &AttestedPasskey) -> Vec<&'static str> {
    let data = &p.attestation().data;
    yubikey::ROOTS
        .iter()
        .filter(|r| {
            let l = ca_list_of(&[r]);
            !l.cas().is_empty()
                && matches!(
                    webauthn_rs_core::attestation::verify_attestation_ca_chain(
                        data,
                        &l,
                        SystemTime::now()
                    ),
                    Ok(Some(_))
                )
        })
        .map(|r| r.name)
        .collect()
}

/// The attested AAGUID, as the server reads it.
pub fn attested_aaguid(p: &AttestedPasskey) -> Option<Uuid> {
    match &p.attestation().metadata {
        AttestationMetadata::Packed { aaguid } | AttestationMetadata::Tpm { aaguid, .. } => {
            Some(*aaguid)
        }
        _ => None,
    }
}

pub fn uuid_text(b: &[u8]) -> String {
    Uuid::from_slice(b)
        .map(|u| u.hyphenated().to_string())
        .unwrap_or_else(|_| format!("<{} bytes>", b.len()))
}

/// api.md §4.5: first 8 bytes of SHA-256(credential_id), as "1a2b 3c4d 5e6f 7a8b".
pub fn fingerprint(cred_id: &[u8]) -> String {
    let h = Sha256::digest(cred_id);
    h[..8]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// clientDataJSON as a browser writes it (WebAuthn L3 §5.8.1 member order).
pub fn client_data(kind: &str, challenge_b64: &str, origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{challenge_b64}","origin":"{origin}","crossOrigin":false}}"#
    )
    .into_bytes()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The parts of authenticatorData the report shows.
pub struct AuthData {
    pub rp_id_hash_ok: bool,
    pub flags: u8,
    pub counter: u32,
    pub aaguid: Option<String>,
    pub cred_id: Option<Vec<u8>>,
    pub extensions: Option<Value>,
}

impl AuthData {
    pub fn parse(b: &[u8]) -> Result<Self, String> {
        if b.len() < 37 {
            return Err("authData too short".into());
        }
        let flags = b[32];
        let counter = u32::from_be_bytes([b[33], b[34], b[35], b[36]]);
        let mut rest = &b[37..];
        let (mut aaguid, mut cred_id) = (None, None);
        if flags & 0x40 != 0 {
            if rest.len() < 18 {
                return Err("attested data too short".into());
            }
            aaguid = Some(uuid_text(&rest[..16]));
            let n = u16::from_be_bytes([rest[16], rest[17]]) as usize;
            cred_id = Some(rest.get(18..18 + n).ok_or("cred id short")?.to_vec());
            rest = &rest[18 + n..];
            let mut c = Cursor::new(rest);
            let _cose: Value =
                ciborium::from_reader(&mut c).map_err(|e| format!("COSE key: {e}"))?;
            rest = &rest[c.position() as usize..];
        }
        let extensions = if flags & 0x80 != 0 {
            Some(ciborium::from_reader(rest).map_err(|e| format!("extensions: {e}"))?)
        } else {
            None
        };
        Ok(Self {
            rp_id_hash_ok: b[..32] == sha256(RP_ID.as_bytes()),
            flags,
            counter,
            aaguid,
            cred_id,
            extensions,
        })
    }

    pub fn flags_text(&self) -> String {
        let f = self.flags;
        let bit = |m: u8| u8::from(f & m != 0);
        format!(
            "UP={} UV={} BE={} BS={} AT={} ED={} (0x{f:02x})",
            bit(0x01),
            bit(0x04),
            bit(0x08),
            bit(0x10),
            bit(0x40),
            bit(0x80)
        )
    }

    /// The credProtect value in the authData extensions, if the key returned one.
    pub fn cred_protect(&self) -> Option<String> {
        let Some(Value::Map(m)) = &self.extensions else {
            return None;
        };
        m.iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == "credProtect"))
            .map(|(_, v)| match v {
                Value::Integer(i) => {
                    let n = i128::from(*i);
                    let name = match n {
                        1 => "userVerificationOptional",
                        2 => "userVerificationOptionalWithCredentialIDList",
                        3 => "userVerificationRequired",
                        _ => "?",
                    };
                    format!("{n} ({name})")
                }
                other => format!("{other:?}"),
            })
    }

    pub fn extension_keys(&self) -> Vec<String> {
        match &self.extensions {
            Some(Value::Map(m)) => m
                .iter()
                .map(|(k, _)| match k {
                    Value::Text(t) => t.clone(),
                    o => format!("{o:?}"),
                })
                .collect(),
            _ => vec![],
        }
    }
}
