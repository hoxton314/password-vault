//! Unit tests of the passkey authenticator. The outputs are checked with independent parsers and
//! verifiers: ciborium reads the CBOR back, p256's verifier checks the signature against the key
//! from the COSE_Key and from the SPKI; the server's `webauthn-rs` verifies the same flows end to end
//! in `pvault-wasm`'s binding tests (`client/e2e.rs`).

use ciborium::Value as Cbor;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde_json::Value;

use super::*;
use crate::rng::OsRng;

fn caller(frame: &str, top: Option<&str>) -> Caller {
    Caller::from_urls(frame, top).unwrap()
}

fn b64(v: &Value) -> Vec<u8> {
    decode_b64url(v.as_str().unwrap()).unwrap()
}

#[test]
fn caller_from_browser_urls() {
    let c = caller("https://Login.Example.com:443/x?y#z", None);
    assert_eq!(c.origin, "https://login.example.com");
    assert_eq!(c.host, "login.example.com");
    assert!(!c.cross_origin && c.top_origin.is_none());
    let c = caller(
        "https://pay.example.net:8443/f",
        Some("https://shop.example.com/cart"),
    );
    assert_eq!(c.origin, "https://pay.example.net:8443");
    assert!(c.cross_origin);
    assert_eq!(c.top_origin.as_deref(), Some("https://shop.example.com"));
    let c = caller("https://a.example.com/f", Some("https://a.example.com/"));
    assert!(
        !c.cross_origin && c.top_origin.is_none(),
        "same-origin frame"
    );
    let e = |f: &str, t: Option<&str>| Caller::from_urls(f, t).unwrap_err();
    assert_eq!(e("http://example.com/", None), PasskeyError::InsecureOrigin);
    assert_eq!(
        e("https://example.com/", Some("http://example.com/")),
        PasskeyError::InsecureOrigin
    );
    assert_eq!(e("https://192.168.1.2/", None), PasskeyError::IpOrigin);
    assert_eq!(e("https://[::1]/", None), PasskeyError::IpOrigin);
    assert_eq!(e("chrome-extension://abc/x", None), PasskeyError::BadUrl);
    assert_eq!(e("not a url", None), PasskeyError::BadUrl);
}

/// Review P4C-6: `crossOrigin` over the whole ancestor chain.
#[test]
fn caller_cross_origin_over_the_frame_chain() {
    let chain = |a: &[&str]| {
        Caller::from_frame_chain("https://a.example.com/f", Some("https://a.example.com/"), a)
    };
    // A → B → A: the top is same-origin, an ancestor isn't.
    let c = chain(&["https://b.example.net", "https://a.example.com"]).unwrap();
    assert!(c.cross_origin);
    assert_eq!(c.top_origin.as_deref(), Some("https://a.example.com"));
    // Same-origin all the way.
    let c = chain(&["https://a.example.com", "https://a.example.com:443"]).unwrap();
    assert!(!c.cross_origin && c.top_origin.is_none());
    // A masked or opaque ancestor counts as cross-origin.
    assert!(
        chain(&["null", "https://a.example.com"])
            .unwrap()
            .cross_origin
    );
    assert!(chain(&["", "https://a.example.com"]).unwrap().cross_origin);
    // Another port or scheme is another origin.
    assert!(chain(&["https://a.example.com:8443"]).unwrap().cross_origin);
    assert!(chain(&["http://a.example.com"]).unwrap().cross_origin);
    // No ancestors = from_urls.
    assert_eq!(
        chain(&[]).unwrap(),
        Caller::from_urls("https://a.example.com/f", Some("https://a.example.com/")).unwrap()
    );
    // The top page has no ancestors.
    assert_eq!(
        Caller::from_frame_chain("https://a.example.com/", None, &["https://a.example.com"])
            .unwrap_err(),
        PasskeyError::BadUrl
    );
}

#[test]
fn rp_id_must_be_the_frame_host_or_a_registrable_suffix() {
    let c = caller(
        "https://login.shop.example.co.uk/",
        Some("https://other.example/"),
    );
    for ok in [
        "login.shop.example.co.uk",
        "shop.example.co.uk",
        "example.co.uk",
        "EXAMPLE.co.uk",
    ] {
        assert!(check_rp_id(ok, &c).is_ok(), "{ok}");
    }
    assert_eq!(check_rp_id("EXAMPLE.co.uk", &c).unwrap(), "example.co.uk");
    for (bad, why) in [
        ("co.uk", PasskeyError::RpIdInvalid),
        ("uk", PasskeyError::RpIdInvalid),
        ("", PasskeyError::RpIdInvalid),
        ("example.co.uk.", PasskeyError::RpIdInvalid),
        ("example.co.uk:443", PasskeyError::RpIdInvalid),
        ("https://example.co.uk", PasskeyError::RpIdInvalid),
        ("example.co.uk/x", PasskeyError::RpIdInvalid),
        ("1.2.3.4", PasskeyError::RpIdInvalid),
        ("[::1]", PasskeyError::RpIdInvalid),
        ("other.example", PasskeyError::RpIdMismatch),
        ("ample.co.uk", PasskeyError::RpIdMismatch),
        ("hop.example.co.uk", PasskeyError::RpIdMismatch),
        ("x.login.shop.example.co.uk", PasskeyError::RpIdMismatch),
    ] {
        assert_eq!(check_rp_id(bad, &c), Err(why), "{bad:?}");
    }
    // The frame decides, not the top page (TM-R26).
    let framed = caller(
        "https://idp.example.org/",
        Some("https://shop.example.com/"),
    );
    assert_eq!(
        check_rp_id("example.com", &framed),
        Err(PasskeyError::RpIdMismatch)
    );
    assert!(check_rp_id("example.org", &framed).is_ok());
    // A PSL private-section suffix is a public suffix too.
    let gh = caller("https://me.github.io/", None);
    assert_eq!(
        check_rp_id("github.io", &gh),
        Err(PasskeyError::RpIdInvalid)
    );
    assert!(check_rp_id("me.github.io", &gh).is_ok());
    // IDN: the A-label form.
    let idn = caller("https://bücher.example/", None);
    assert_eq!(
        check_rp_id("bücher.example", &idn).unwrap(),
        "xn--bcher-kva.example"
    );
}

#[test]
fn client_data_json_serialisation_order() {
    let c = caller("https://example.com/login", None);
    assert_eq!(
        client_data_json(Ceremony::Get, &[1, 2, 3], &c),
        r#"{"type":"webauthn.get","challenge":"AQID","origin":"https://example.com","crossOrigin":false}"#
    );
    let c = caller(
        "https://idp.example.org:8443/f",
        Some("https://shop.example.com/"),
    );
    let s = client_data_json(Ceremony::Create, &[0xff; 4], &c);
    assert_eq!(
        s,
        r#"{"type":"webauthn.create","challenge":"_____w","origin":"https://idp.example.org:8443","crossOrigin":true,"topOrigin":"https://shop.example.com"}"#
    );
    let v: Value = serde_json::from_str(&s).unwrap();
    assert_eq!(v["crossOrigin"], true);
    let mut out = String::new();
    ccd_string(&mut out, "a\"b\\c\u{1}é");
    assert_eq!(out, "\"a\\\"b\\\\c\\u0001é\"");
}

fn create_json(rp_id: Option<&str>, uv: &str) -> String {
    let mut rp = json!({"name": "Example"});
    if let Some(id) = rp_id {
        rp["id"] = json!(id);
    }
    json!({
        "rp": rp,
        "user": {"id": encode_b64url(b"user-1"), "name": "alex@example.com", "displayName": "Alex"},
        "challenge": encode_b64url(&[7; 32]),
        "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
        "excludeCredentials": [{"type": "public-key", "id": encode_b64url(&[9; 16])}, {"type": "other", "id": "!"}],
        "authenticatorSelection": {"residentKey": "required", "userVerification": uv},
        "attestation": "direct",
        "extensions": {"credProps": true},
    })
    .to_string()
}

#[test]
fn create_options_parse_and_checks() {
    let c = caller("https://login.example.com/", None);
    let o = CreateOptions::parse(&create_json(Some("example.com"), "required"), &c).unwrap();
    assert_eq!(o.rp_id, "example.com");
    assert_eq!(o.rp_name, "Example");
    assert_eq!(o.user_handle, b"user-1");
    assert_eq!(o.user_name, "alex@example.com");
    assert_eq!(
        o.exclude,
        vec![vec![9; 16]],
        "non-public-key descriptors ignored"
    );
    assert!(o.user_verification.required() && o.cred_props);
    let o = CreateOptions::parse(&create_json(None, "discouraged"), &c).unwrap();
    assert_eq!(
        o.rp_id, "login.example.com",
        "default RP ID = the frame's host"
    );
    assert_eq!(o.user_verification, UserVerification::Discouraged);
    assert_eq!(
        CreateOptions::parse(&create_json(Some("evil.com"), "preferred"), &c),
        Err(PasskeyError::RpIdMismatch)
    );
    let mut v: Value = serde_json::from_str(&create_json(None, "x")).unwrap();
    assert_eq!(
        CreateOptions::parse(&v.to_string(), &c)
            .unwrap()
            .user_verification,
        UserVerification::Preferred
    );
    v["pubKeyCredParams"] = json!([{"type": "public-key", "alg": -257}]);
    assert_eq!(
        CreateOptions::parse(&v.to_string(), &c),
        Err(PasskeyError::UnsupportedAlgorithm)
    );
    v["pubKeyCredParams"] = json!([]);
    assert!(
        CreateOptions::parse(&v.to_string(), &c).is_ok(),
        "empty = ES256 + RS256"
    );
    v["authenticatorSelection"]["authenticatorAttachment"] = json!("cross-platform");
    assert_eq!(
        CreateOptions::parse(&v.to_string(), &c),
        Err(PasskeyError::CrossPlatformRequired)
    );
    for bad in [
        json!({}),
        json!({"rp": {}, "user": {"id": "", "name": "a"}, "challenge": "AQID", "pubKeyCredParams": []}),
        json!({"rp": {}, "user": {"id": encode_b64url(&[1; 65]), "name": "a"}, "challenge": "AQID", "pubKeyCredParams": []}),
        json!({"rp": {}, "user": {"id": "AQ", "name": "a"}, "challenge": "AQID=", "pubKeyCredParams": []}),
        json!({"rp": {}, "user": {"id": "AQ"}, "challenge": "AQID", "pubKeyCredParams": []}),
        json!({"rp": {}, "user": {"id": "AQ", "name": "a"}, "challenge": "AQID"}),
        json!([]),
    ] {
        assert_eq!(
            CreateOptions::parse(&bad.to_string(), &c),
            Err(PasskeyError::BadOptions),
            "{bad}"
        );
    }
    assert_eq!(CreateOptions::parse("{", &c), Err(PasskeyError::BadOptions));
    let huge = format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_OPTIONS_JSON));
    assert_eq!(
        CreateOptions::parse(&huge, &c),
        Err(PasskeyError::BadOptions)
    );
}

#[test]
fn get_options_parse_and_accepts() {
    let c = caller("https://login.example.com/", None);
    let j = json!({
        "challenge": encode_b64url(&[5; 32]),
        "rpId": "example.com",
        "allowCredentials": [{"type": "public-key", "id": encode_b64url(&[1; 16])}],
        "userVerification": "required",
    });
    let o = GetOptions::parse(&j.to_string(), &c).unwrap();
    assert_eq!(o.rp_id, "example.com");
    assert!(o.user_verification.required());
    let r = |id: &[u8], rp: &str| PasskeyRef {
        credential_id: id.to_vec(),
        rp_id: rp.into(),
        user_handle: vec![1],
        user_name: "u".into(),
        user_display_name: None,
        created_at: 0,
        label: None,
        extra: Extra::default(),
    };
    assert!(o.accepts(&r(&[1; 16], "example.com")));
    assert!(
        !o.accepts(&r(&[2; 16], "example.com")),
        "not in allowCredentials"
    );
    assert!(!o.accepts(&r(&[1; 16], "login.example.com")), "other RP ID");
    let any = GetOptions::parse(&json!({"challenge": "AQID"}).to_string(), &c).unwrap();
    assert_eq!(any.rp_id, "login.example.com");
    assert!(any.accepts(&r(&[2; 16], "login.example.com")));
    assert_eq!(
        GetOptions::parse(&json!({"challenge": "AQID", "rpId": "com"}).to_string(), &c),
        Err(PasskeyError::RpIdInvalid)
    );
    assert_eq!(
        GetOptions::parse(
            &json!({"challenge": "AQID", "rpId": "example.org"}).to_string(),
            &c
        ),
        Err(PasskeyError::RpIdMismatch)
    );
}

/// Parses an attestation object and its authData back with ciborium; returns (flags, credential id,
/// COSE map, counter).
fn read_attestation(att: &[u8], rp_id: &str) -> (u8, Vec<u8>, Vec<(Cbor, Cbor)>, u32) {
    let v: Cbor = ciborium::from_reader(att).unwrap();
    let m = v.as_map().unwrap();
    let keys: Vec<&str> = m.iter().map(|(k, _)| k.as_text().unwrap()).collect();
    assert_eq!(keys, ["fmt", "attStmt", "authData"]);
    assert_eq!(m[0].1.as_text(), Some("none"));
    assert!(m[1].1.as_map().unwrap().is_empty());
    let ad = m[2].1.as_bytes().unwrap();
    assert_eq!(&ad[..32], Sha256::digest(rp_id.as_bytes()).as_slice());
    let flags = ad[32];
    let counter = u32::from_be_bytes(ad[33..37].try_into().unwrap());
    assert_eq!(&ad[37..53], &AAGUID);
    let len = usize::from(u16::from_be_bytes([ad[53], ad[54]]));
    let cred = ad[55..55 + len].to_vec();
    let mut rest = &ad[55 + len..];
    let cose: Cbor = ciborium::from_reader(&mut rest).unwrap();
    assert!(rest.is_empty(), "no extension data");
    (flags, cred, cose.as_map().unwrap().clone(), counter)
}

fn verifying_key_from_cose(cose: &[(Cbor, Cbor)]) -> VerifyingKey {
    let int = |c: &Cbor| i128::from(c.as_integer().unwrap());
    let keys: Vec<i128> = cose.iter().map(|(k, _)| int(k)).collect();
    assert_eq!(keys, [1, 3, -1, -2, -3], "canonical order");
    assert_eq!(int(&cose[0].1), 2, "EC2");
    assert_eq!(int(&cose[1].1), -7, "ES256");
    assert_eq!(int(&cose[2].1), 1, "P-256");
    let mut sec1 = vec![4u8];
    sec1.extend_from_slice(cose[3].1.as_bytes().unwrap());
    sec1.extend_from_slice(cose[4].1.as_bytes().unwrap());
    VerifyingKey::from_sec1_bytes(&sec1).unwrap()
}

#[test]
fn create_then_assert_verifies_independently() {
    let c = caller("https://login.example.com/signup", None);
    let o = CreateOptions::parse(&create_json(Some("example.com"), "preferred"), &c).unwrap();
    let p = create(&mut OsRng, &o, &c, true, 1_700_000_000_000).unwrap();
    assert_eq!(p.reference.credential_id.len(), CREDENTIAL_ID_LEN);
    assert_eq!(p.reference.credential_id, p.secret.credential_id);
    assert_eq!(p.reference.rp_id, "example.com");
    assert_eq!(p.reference.user_handle, b"user-1");
    assert_eq!(p.reference.user_display_name.as_deref(), Some("Alex"));
    assert_eq!(p.reference.created_at, 1_700_000_000_000);
    assert_eq!((p.secret.alg, p.secret.sign_count), (COSE_ES256, 0));
    assert!(p.secret.backup_eligible && p.secret.backup_state);

    let r: Value = serde_json::from_str(&p.response_json).unwrap();
    assert_eq!(r["type"], "public-key");
    assert_eq!(b64(&r["rawId"]), p.reference.credential_id);
    assert_eq!(r["id"], r["rawId"]);
    assert_eq!(r["clientExtensionResults"]["credProps"]["rk"], true);
    let cdj: Value = serde_json::from_slice(&b64(&r["response"]["clientDataJSON"])).unwrap();
    assert_eq!(cdj["type"], "webauthn.create");
    assert_eq!(cdj["origin"], "https://login.example.com");
    assert_eq!(b64(&cdj["challenge"]), vec![7; 32]);
    let (flags, cred, cose, counter) =
        read_attestation(&b64(&r["response"]["attestationObject"]), "example.com");
    assert_eq!(flags, FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT);
    assert_eq!(counter, 0);
    assert_eq!(cred, p.reference.credential_id);
    let vk = verifying_key_from_cose(&cose);
    let spki = VerifyingKey::from_public_key_der(&b64(&r["response"]["publicKey"])).unwrap();
    assert_eq!(vk, spki, "COSE_Key and SPKI are the same key");
    assert_eq!(r["response"]["publicKeyAlgorithm"], -7);
    // The private key is PKCS#8 and belongs to that public key.
    let sk = SigningKey::from_pkcs8_der(p.secret.private_key.expose_secret()).unwrap();
    assert_eq!(*sk.verifying_key(), vk);

    // Assertion from a subdomain, without UV.
    let c2 = caller("https://www.example.com/login", None);
    let g = GetOptions::parse(
        &json!({"challenge": encode_b64url(b"assert-challenge"), "rpId": "example.com"})
            .to_string(),
        &c2,
    )
    .unwrap();
    let a: Value =
        serde_json::from_str(&assert(&g, &c2, &p.reference, &p.secret, false).unwrap()).unwrap();
    assert_eq!(b64(&a["rawId"]), p.reference.credential_id);
    assert_eq!(b64(&a["response"]["userHandle"]), b"user-1");
    let ad = b64(&a["response"]["authenticatorData"]);
    assert_eq!(ad.len(), 37);
    assert_eq!(&ad[..32], Sha256::digest(b"example.com").as_slice());
    assert_eq!(ad[32], FLAG_UP | FLAG_BE | FLAG_BS, "no UV, no AT");
    assert_eq!(&ad[33..], &[0, 0, 0, 0]);
    let cdj_bytes = b64(&a["response"]["clientDataJSON"]);
    let cdj: Value = serde_json::from_slice(&cdj_bytes).unwrap();
    assert_eq!(cdj["type"], "webauthn.get");
    assert_eq!(cdj["origin"], "https://www.example.com");
    let mut signed = ad.clone();
    signed.extend_from_slice(&Sha256::digest(&cdj_bytes));
    let sig = DerSignature::try_from(b64(&a["response"]["signature"]).as_slice()).unwrap();
    vk.verify(&signed, &sig).unwrap();
    // A tampered message fails.
    signed[0] ^= 1;
    assert!(vk.verify(&signed, &sig).is_err());

    // UV flag when verified.
    let a: Value =
        serde_json::from_str(&assert(&g, &c2, &p.reference, &p.secret, true).unwrap()).unwrap();
    assert_eq!(
        b64(&a["response"]["authenticatorData"])[32] & FLAG_UV,
        FLAG_UV
    );
}

#[test]
fn assert_refuses_mismatched_parts() {
    let c = caller("https://example.com/", None);
    let o = CreateOptions::parse(&create_json(None, "preferred"), &c).unwrap();
    let p = create(&mut OsRng, &o, &c, false, 0).unwrap();
    let g = GetOptions::parse(&json!({"challenge": "AQID"}).to_string(), &c).unwrap();
    let other = create(&mut OsRng, &o, &c, false, 0).unwrap();
    assert_eq!(
        assert(&g, &c, &p.reference, &other.secret, false),
        Err(PasskeyError::BadKey)
    );
    let mut eddsa = create(&mut OsRng, &o, &c, false, 0).unwrap();
    eddsa.secret.alg = -8;
    assert_eq!(
        assert(&g, &c, &eddsa.reference, &eddsa.secret, false),
        Err(PasskeyError::BadKey)
    );
    let g2 = GetOptions::parse(
        &json!({"challenge": "AQID", "allowCredentials": [{"type": "public-key", "id": "AQID"}]})
            .to_string(),
        &c,
    )
    .unwrap();
    assert_eq!(
        assert(&g2, &c, &p.reference, &p.secret, false),
        Err(PasskeyError::BadKey)
    );
}

#[test]
fn authenticator_data_layout() {
    let d = authenticator_data("example.com", false, Some((&[1, 2, 3], &[0xa0])));
    assert_eq!(d.len(), 37 + 16 + 2 + 3 + 1);
    assert_eq!(d[32], FLAG_UP | FLAG_BE | FLAG_BS | FLAG_AT);
    assert_eq!(&d[53..55], &[0, 3]);
    assert_eq!(&d[55..58], &[1, 2, 3]);
}
