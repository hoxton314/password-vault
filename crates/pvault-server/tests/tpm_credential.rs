//! Known-answer tests for the server-side TPM `MakeCredential` (crypto §26.11, D84 GAP-ATT-3c).
//!
//! - **google/go-tpm** `legacy/tpm2/credactivation/credential_activation_test.go`
//!   (`TestCredentialActivation`, RSA case; https://github.com/google/go-tpm, Apache-2.0): RSA-2048 EK,
//!   AK name SHA-256, a 16-byte seed and OAEP randomness from an all-zero reader, so the whole output
//!   (OAEP with label "IDENTITY\0" included) is deterministic. Its ECC case derives the ephemeral key
//!   inside Go's ECDH key generation, so it can't be reproduced outside Go; the ECC path is covered by
//!   the vectors below.
//! - `tests/vectors/tpm_credential.json` from the independent generator
//!   `tests/vectors/gen/tpm_credential_vectors.py` (pyca/cryptography: SP 800-108 KBKDFHMAC, SP 800-56A
//!   ConcatKDF, ECDH, AES-CFB, HMAC; every ECC vector checked there by an ActivateCredential emulation
//!   with the EK private key).

use pvault_server::attest::tpm::credential::{self, CredentialError, CredentialRng};
use pvault_server::attest::tpm::wire;
use serde_json::Value;

struct Zero;
impl CredentialRng for Zero {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CredentialError> {
        buf.fill(0);
        Ok(())
    }
}

struct Fixed(Vec<u8>);
impl CredentialRng for Fixed {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), CredentialError> {
        let n = buf.len();
        buf.copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
        Ok(())
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn b64(s: &str) -> Vec<u8> {
    data_encoding::BASE64.decode(s.as_bytes()).unwrap()
}

/// The go-tpm RSA EK (SubjectPublicKeyInfo, PEM body).
const GO_TPM_RSA_SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArIqmuAvuIcakIEPd2hZlavob21ehQ7zaHduJQNbNuKVSc1HTlvw9DkWN03b0SktcRIfsjw/omqPl60RhCx0jqxsYnf5Gk4jhfCnUeQVicAqHnUGrKjMkLIGTZVOpyqBEXHsdhugw6M5HVIKyfwNOKhvLZKRH8JkvtElVhLQ6E2+H83XoSpkt9oCnGPyN2Z5qRP+fhQiRylMCD8Rz8ABnYVqGBBrG+2cBt/0uFLjxHx2mm/4sI/1scG5xrcrDLva9WZB40MehW5VlS6Fwqq05dKtLGpk7ludjH38m2zhM5/UdKZ34skJaS/Aiyj+P5AT1BpJL2ZtjCbBdnMDUSbRF1QIDAQAB";
const GO_TPM_RSA_EXPECTED: &str = "AEQAIFjKZAUo3Wmgxu+CqHFzsQZr7BqawtprBmpXpZa77nb5S+iN6IcSPQLCKPZMNuunv7BIb4/VJA/xjMrj8RnQbjspCwEAJcQogjACOfStYTVjmR4p61ZbTTRt7ZNG5nc6iifq+TfnyfoU+E3T6Kount4M8fSUdMWlKx5A24Ms4ndi1VYOA+s4inPusyn1X1ZCHe5tNwT1E9jpVxc0jaUAVad6Q5cOgUyAp4qvc8wmaYXcIa/PzVfa6teF4iXxNqVDAYqpdmbP68v0Hk5gRqCa/tHAdg5avE3C20DP1SSvPitumWROL6mHMooVxjsyjPnHEBLo7y/BKwezEO/15xnBvPOvWs7ARIu1KdER+zrCJX9SMCPbn4cVMfLdrX70xko7XjdhV7pXtAeUeKmmKSYE45m5ZN0h83YgHXGDjf+ynWse10okyA==";

#[test]
fn go_tpm_rsa_vector() {
    use crypto_glue::traits::{DecodeDer, OwnedToRef, PublicKeyParts};
    let spki =
        crypto_glue::x509::SubjectPublicKeyInfoOwned::from_der(&b64(GO_TPM_RSA_SPKI)).unwrap();
    let key = crypto_glue::rsa::RS256PublicKey::try_from(spki.owned_to_ref()).unwrap();
    let modulus = key.n().to_be_bytes_trimmed_vartime().to_vec();
    let ek = wire::Public {
        alg: wire::ALG_RSA,
        name_alg: wire::ALG_SHA256,
        attributes: wire::attr::FIXED_TPM
            | wire::attr::FIXED_PARENT
            | wire::attr::RESTRICTED
            | wire::attr::DECRYPT,
        auth_policy: Vec::new(),
        symmetric: wire::SymDef { aes_bits: 128 },
        scheme: wire::ALG_NULL,
        scheme_hash: None,
        key: wire::KeyParams::Rsa {
            bits: 2048,
            exponent: 0,
            modulus,
        },
    };
    let mut ak_name = wire::ALG_SHA256.to_be_bytes().to_vec();
    ak_name.extend(b64("5snpf9qRfKD2Tb72eLAZqC/a/MyUhg+IvdwDZkTJK9w="));
    let secret = b64("AQIDBAUGBwgBAgMEBQYHCAECAwQFBgcIAQIDBAUGBwg=");
    let c =
        credential::make_credential_parsed(&ek, &ak_name, &secret, &mut Zero, Some(16)).unwrap();
    let mut got = c.credential_blob.clone();
    got.extend(&c.encrypted_secret);
    assert_eq!(got, b64(GO_TPM_RSA_EXPECTED));
}

#[test]
fn independent_vectors() {
    let v: Value = serde_json::from_str(include_str!("vectors/tpm_credential.json")).unwrap();
    let mut n = 0;
    for t in v["vectors"].as_array().unwrap() {
        let s = |k: &str| t[k].as_str().unwrap();
        match s("kind") {
            "kdfa" => {
                let out = credential::kdfa_sha256(
                    &hex(s("key")),
                    s("label"),
                    &hex(s("context_u")),
                    &hex(s("context_v")),
                    t["bits"].as_u64().unwrap() as u16,
                )
                .unwrap();
                assert_eq!(out, hex(s("out")), "{}", s("name"));
            }
            "kdfe" => {
                let out = credential::kdfe_sha256_256(
                    &hex(s("z")),
                    s("label"),
                    &hex(s("party_u")),
                    &hex(s("party_v")),
                );
                assert_eq!(out.to_vec(), hex(s("out")), "{}", s("name"));
            }
            "wrap" => {
                let c = credential::wrap(
                    &hex(s("seed")),
                    t["sym_bits"].as_u64().unwrap() as u16,
                    &hex(s("ak_name")),
                    &hex(s("secret")),
                    Vec::new(),
                )
                .unwrap();
                assert_eq!(
                    c.credential_blob,
                    hex(s("credential_blob")),
                    "{}",
                    s("name")
                );
            }
            "ecc" => {
                let ek_area = hex(s("ek_public_area"));
                assert_eq!(
                    wire::name(&hex(s("ak_public_area"))).unwrap(),
                    hex(s("ak_name"))
                );
                let c = credential::make_credential(
                    &ek_area,
                    &hex(s("ak_name")),
                    &hex(s("secret")),
                    &mut Fixed(hex(s("ephemeral_scalar"))),
                )
                .unwrap();
                assert_eq!(
                    c.credential_blob,
                    hex(s("credential_blob")),
                    "{}",
                    s("name")
                );
                assert_eq!(
                    c.encrypted_secret,
                    hex(s("encrypted_secret")),
                    "{}",
                    s("name")
                );
            }
            other => panic!("unknown vector kind {other}"),
        }
        n += 1;
    }
    assert_eq!(n, 7);
}

#[test]
fn unsupported_eks_are_refused() {
    let v: Value = serde_json::from_str(include_str!("vectors/tpm_credential.json")).unwrap();
    let t = v["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["kind"] == "ecc")
        .unwrap();
    let mut area = hex(t["ek_public_area"].as_str().unwrap());
    // Clear `decrypt` (objectAttributes, bytes 4..8): not a storage key.
    area[5] &= !0x02;
    assert_eq!(
        credential::make_credential(&area, &[0; 34], &[1; 32], &mut Zero).unwrap_err(),
        CredentialError::UnsupportedEk
    );
}
