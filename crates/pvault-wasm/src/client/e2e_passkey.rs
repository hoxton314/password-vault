//! The passkey provider end to end, natively: the extension's session against the real server
//! in-process, and the relying party played by the server's own `webauthn-rs` (an independent
//! verifier of `pvault_core::passkey`): registration with UV, the stored login on another device,
//! an assertion, a second credential for the same account, `excludeCredentials`, RP ID and https
//! checks, UV and D24 rules.

use pvault_core::model::passkeys_consistent;
use webauthn_rs::prelude::{
    PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

use super::*;
use crate::client::session::Frame;

const FRAME: &str = "https://example.test/signup";

fn rp() -> Webauthn {
    let origin = Url::parse("https://example.test").unwrap();
    WebauthnBuilder::new("example.test", &origin)
        .unwrap()
        .build()
        .unwrap()
}

/// The `publicKey` member of a webauthn-rs challenge, as the page's options JSON.
fn public_key<S: serde::Serialize>(ccr: &S) -> String {
    serde_json::to_value(ccr).unwrap()["publicKey"].to_string()
}

#[tokio::test]
async fn passkeys_with_webauthn_rs_as_the_relying_party() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let ext = || InProc {
        app: app.clone(),
        node: LAPTOP,
    };
    let e = Enrolling::begin(
        ext(),
        config(&app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        None,
        ext_signer(),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    let mut s = e.finish(&cred.to_string()).await.unwrap();
    let rp = rp();
    let user = Uuid::from_bytes([42; 16]);

    // Registration: webauthn-rs asks for UV (required), so a click alone is refused.
    let (ccr, reg) = rp
        .start_passkey_registration(user, "alex", "Alex", None)
        .unwrap();
    let opts = public_key(&ccr);
    let pre = json(
        &s.passkey_create_preflight(&opts, Frame::of(FRAME, None))
            .unwrap(),
    );
    assert_eq!(pre["rp_id"], "example.test");
    assert_eq!(pre["user_name"], "alex");
    assert_eq!(pre["uv_required"], true);
    assert_eq!(pre["excluded"], false);
    assert_eq!(pre["target"]["action"], "new");
    assert!(pre["target"]["vaults"].is_null(), "one writable vault");
    assert_eq!(
        s.passkey_create(&opts, FRAME, None, None, None).await.err(),
        Some("uv_required")
    );
    assert_eq!(
        s.passkey_create(&opts, FRAME, None, Some(secret("wrong")), None)
            .await
            .err(),
        Some("invalid_credentials")
    );
    // TM-R26: another site, an http page, a frame of another site in this page.
    for (frame, top, code) in [
        ("https://evil.test/", None, "passkey_rp_id_mismatch"),
        ("http://example.test/", None, "passkey_insecure_origin"),
        ("https://127.0.0.1/", None, "passkey_ip_origin"),
        (
            "https://evil.test/f",
            Some("https://example.test/"),
            "passkey_rp_id_mismatch",
        ),
    ] {
        assert_eq!(
            s.passkey_create_preflight(&opts, Frame::of(frame, top))
                .err(),
            Some(code),
            "{frame}"
        );
        assert_eq!(
            s.passkey_create(&opts, frame, top, Some(secret(MP)), None)
                .await
                .err(),
            Some(code)
        );
    }
    let out = json(
        &s.passkey_create(&opts, FRAME, None, Some(secret(MP)), None)
            .await
            .unwrap(),
    );
    let reg_cred: RegisterPublicKeyCredential =
        serde_json::from_value(out["credential"].clone()).unwrap();
    let passkey = rp.finish_passkey_registration(&reg_cred, &reg).unwrap();
    let pk_item = ItemId::from_b64url(out["item_id"].as_str().unwrap()).unwrap();
    assert_eq!(out["vault_id"], v.to_b64url());
    assert_ne!(pk_item, item, "a new login");

    // The laptop sees the stored login: data-model §2.4.
    laptop.sync().await.unwrap();
    let (ov, det) = login_details(&laptop, v, pk_item);
    let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) else {
        panic!("login");
    };
    assert_eq!(ov.common.title, "example.test");
    assert_eq!(lo.username.as_deref(), Some("alex"));
    assert_eq!(lo.urls, [UrlEntry::web("https://example.test/")]);
    assert!(!lo.has_password);
    assert_eq!(lo.passkeys.len(), 1);
    assert_eq!(lo.passkeys[0].rp_id, "example.test");
    assert_eq!(lo.passkeys[0].user_handle, user.as_bytes());
    assert_eq!(lo.passkeys[0].credential_id, passkey.cred_id().as_slice());
    assert!(passkeys_consistent(lo, ld));
    let sec = &ld.passkey_secrets[0];
    assert_eq!((sec.alg, sec.sign_count), (-7, 0));
    assert!(sec.backup_eligible && sec.backup_state);

    // Assertion verified by webauthn-rs (UV required again).
    let (rcr, auth) = rp
        .start_passkey_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    let gopts = public_key(&rcr);
    let cands = json(
        &s.passkey_candidates(&gopts, Frame::of(FRAME, None))
            .unwrap(),
    );
    assert_eq!(cands["rp_id"], "example.test");
    assert_eq!(cands["uv_required"], true);
    let list = cands["candidates"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    let c0 = &list[0];
    assert_eq!(c0["item_id"], pk_item.to_b64url());
    assert_eq!(c0["user_name"], "alex");
    let cred_id =
        pvault_core::encoding::decode_b64url(c0["credential_id"].as_str().unwrap()).unwrap();
    assert_eq!(
        s.passkey_get(&gopts, v, pk_item, &cred_id, Frame::of(FRAME, None), None)
            .err(),
        Some("uv_required")
    );
    assert_eq!(
        s.passkey_get(
            &gopts,
            v,
            item,
            &cred_id,
            Frame::of(FRAME, None),
            Some(secret(MP))
        )
        .err(),
        Some("no_match"),
        "another item"
    );
    assert_eq!(
        s.passkey_get(
            &gopts,
            v,
            pk_item,
            &cred_id,
            Frame::of("https://evil.test/", None),
            Some(secret(MP))
        )
        .err(),
        Some("passkey_rp_id_mismatch")
    );
    let a = s
        .passkey_get(
            &gopts,
            v,
            pk_item,
            &cred_id,
            Frame::of(FRAME, None),
            Some(secret(MP)),
        )
        .unwrap();
    let pkc: PublicKeyCredential = serde_json::from_str(&a).unwrap();
    assert_eq!(pkc.get_user_unique_id(), Some(user.as_bytes().as_slice()));
    let result = rp.finish_passkey_authentication(&pkc, &auth).unwrap();
    assert!(result.user_verified());
    assert!(result.backup_eligible() && result.backup_state());
    assert_eq!(result.counter(), 0);

    // "Last used" (AP-D3, data-model §21.2): the extension records the use after the assertion,
    // once; the write is an ordinary item write the laptop syncs; one per passkey per day.
    assert_eq!(s.passkey_record_use().await, Ok(true));
    assert_eq!(s.passkey_record_use().await, Ok(false), "nothing pending");
    laptop.sync().await.unwrap();
    let (_, det) = login_details(&laptop, v, pk_item);
    let DetailsBody::Login(ld) = &det.body else {
        panic!("login");
    };
    let day = ld.passkey_secrets[0].last_used_at.expect("last_used_at");
    assert_eq!(day % pvault_core::passkey::DAY_MS, 0, "a UTC day");
    let (rcr2, _) = rp
        .start_passkey_authentication(std::slice::from_ref(&passkey))
        .unwrap();
    s.passkey_get(
        &public_key(&rcr2),
        v,
        pk_item,
        &cred_id,
        Frame::of(FRAME, None),
        Some(secret(MP)),
    )
    .unwrap();
    assert_eq!(s.passkey_record_use().await, Ok(false), "once a day");

    // A subdomain page may use the parent's passkey. Every use needs the MP (TM-R26 per-use UV,
    // C2), also when the RP only prefers UV, and the assertion then says UV.
    let preferred = serde_json::json!({
        "challenge": "AAECAwQFBgcICQoLDA0ODw",
        "rpId": "example.test",
        "userVerification": "preferred",
    })
    .to_string();
    let sub = "https://login.example.test/";
    assert_eq!(
        s.passkey_get(&preferred, v, pk_item, &cred_id, Frame::of(sub, None), None)
            .err(),
        Some("uv_required"),
        "no assertion without the MP"
    );
    let a = json(
        &s.passkey_get(
            &preferred,
            v,
            pk_item,
            &cred_id,
            Frame::of(sub, None),
            Some(secret(MP)),
        )
        .unwrap(),
    );
    let ad =
        pvault_core::encoding::decode_b64url(a["response"]["authenticatorData"].as_str().unwrap())
            .unwrap();
    assert_eq!(ad[32], 0x01 | 0x04 | 0x08 | 0x10, "UP, UV, BE, BS");
    // An allowCredentials list without this credential: no candidates.
    let other = serde_json::json!({
        "challenge": "AAECAwQFBgcICQoLDA0ODw",
        "allowCredentials": [{"type": "public-key", "id": "AQIDBA"}],
    })
    .to_string();
    assert_eq!(
        json(
            &s.passkey_candidates(&other, Frame::of(FRAME, None))
                .unwrap()
        )["candidates"],
        serde_json::json!([])
    );
    assert_eq!(
        s.passkey_candidates(&preferred, Frame::of("https://shop.test/", None))
            .err(),
        Some("passkey_rp_id_mismatch")
    );

    // A second registration for the same account goes into the same login, next to the first.
    let (ccr2, reg2) = rp
        .start_passkey_registration(user, "alex", "Alex", None)
        .unwrap();
    let opts2 = public_key(&ccr2);
    let pre2 = json(
        &s.passkey_create_preflight(&opts2, Frame::of(FRAME, None))
            .unwrap(),
    );
    assert_eq!(pre2["target"]["action"], "add");
    assert_eq!(pre2["target"]["item_id"], pk_item.to_b64url());
    let out2 = json(
        &s.passkey_create(&opts2, FRAME, None, Some(secret(MP)), None)
            .await
            .unwrap(),
    );
    assert_eq!(out2["item_id"], pk_item.to_b64url());
    let reg_cred2: RegisterPublicKeyCredential =
        serde_json::from_value(out2["credential"].clone()).unwrap();
    let passkey2 = rp.finish_passkey_registration(&reg_cred2, &reg2).unwrap();
    assert_ne!(passkey2.cred_id(), passkey.cred_id());

    // excludeCredentials naming a credential the vault holds: refused before anything is made.
    let (ccr3, _) = rp
        .start_passkey_registration(user, "alex", "Alex", Some(vec![passkey.cred_id().clone()]))
        .unwrap();
    let opts3 = public_key(&ccr3);
    assert_eq!(
        json(
            &s.passkey_create_preflight(&opts3, Frame::of(FRAME, None))
                .unwrap()
        )["excluded"],
        true
    );
    assert_eq!(
        s.passkey_create(&opts3, FRAME, None, Some(secret(MP)), None)
            .await
            .err(),
        Some("passkey_excluded")
    );

    // D24: a sensitive login is covered by the same per-use MP check.
    laptop.sync().await.unwrap();
    let (ov, det) = login_details(&laptop, v, pk_item);
    if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&ov.body, &det.body) {
        assert_eq!(lo.passkeys.len(), 2);
        assert!(passkeys_consistent(lo, ld));
    } else {
        panic!("login");
    }
    let base = laptop.edit_base(&v, &pk_item).unwrap();
    let (mut ov, det) = base.parts().unwrap();
    ov.common.sensitive = true;
    laptop
        .commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    s.sync().await.unwrap();
    assert_eq!(
        s.passkey_get(
            &preferred,
            v,
            pk_item,
            &cred_id,
            Frame::of(FRAME, None),
            None
        )
        .err(),
        Some("uv_required")
    );
    assert!(
        s.passkey_get(
            &preferred,
            v,
            pk_item,
            &cred_id,
            Frame::of(FRAME, None),
            Some(secret(MP))
        )
        .is_ok()
    );

    // Trashed: never offered.
    let base = laptop.edit_base(&v, &pk_item).unwrap();
    let (mut ov, det) = base.parts().unwrap();
    ov.common.trashed_at = Some(ov.common.updated_at + 1);
    laptop
        .commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    s.sync().await.unwrap();
    assert_eq!(
        json(
            &s.passkey_candidates(&gopts, Frame::of(FRAME, None))
                .unwrap()
        )["candidates"],
        serde_json::json!([])
    );
    assert_eq!(
        s.passkey_get(
            &preferred,
            v,
            pk_item,
            &cred_id,
            Frame::of(FRAME, None),
            Some(secret(MP))
        )
        .err(),
        Some("no_match")
    );
}

/// The core's client-level passkey operations as a mobile client calls them (the OS gives the
/// `clientDataHash`; here the test plays the OS and builds the `clientDataJSON` itself): create into a
/// new login and into a given one, metadata listings, assertions verified by webauthn-rs, D24.
#[tokio::test]
async fn core_client_passkey_api_as_mobile_uses_it() {
    use pvault_core::client::{PasskeyCreate, PasskeyTarget};
    use pvault_core::passkey::{
        Caller, Ceremony, assertion_response_json, client_data_hash, client_data_json,
        registration_response_json,
    };

    let app = Arc::new(wa::app_with_extension().await);
    let (mut phone, v, item, _keys) = signup(&app).await;
    let rp = rp();
    let os = Caller::from_urls("https://example.test/", None).unwrap();
    let user = Uuid::from_bytes([7; 16]);
    let (ccr, reg) = rp
        .start_passkey_registration(user, "dana", "Dana", None)
        .unwrap();
    let opts = json(&public_key(&ccr));
    let challenge =
        pvault_core::encoding::decode_b64url(opts["challenge"].as_str().unwrap()).unwrap();
    let cdj = client_data_json(Ceremony::Create, &challenge, &os);
    let hash = client_data_hash(&cdj);
    let req = |target, uv, reauth, hash| PasskeyCreate {
        rp_id: "example.test",
        user_handle: user.as_bytes(),
        user_name: "dana",
        display_name: Some("Dana"),
        client_data_hash: hash,
        algs: &[-7, -257],
        exclude: &[],
        target,
        uv,
        reauth,
        login_url: None,
        title: None,
    };
    let c = phone
        .passkey_create(req(PasskeyTarget::NewLogin(None), true, true, &hash))
        .await
        .unwrap();
    assert_eq!(c.vault_id, v);
    let reg_json = registration_response_json(
        &cdj,
        &c.credential_id,
        &c.attestation_object,
        &c.authenticator_data,
        &c.public_key_spki,
        false,
    );
    let pk = rp
        .finish_passkey_registration(&serde_json::from_str(&reg_json).unwrap(), &reg)
        .unwrap();
    assert_eq!(pk.cred_id().as_slice(), c.credential_id.as_slice());
    // Unsupported algorithms only.
    let rs_only = PasskeyCreate {
        algs: &[-257],
        ..req(PasskeyTarget::NewLogin(None), true, true, &hash)
    };
    assert_eq!(
        phone.passkey_create(rs_only).await.err().map(|e| e.code()),
        Some("passkey_unsupported_algorithm")
    );
    // Into a given login (the seeded one), next to its password.
    let c2 = phone
        .passkey_create(req(PasskeyTarget::Item(v, item), false, false, &hash))
        .await
        .unwrap();
    assert_eq!(c2.item_id, item);
    let (ov, _) = login_details(&phone, v, item);
    let OverviewBody::Login(lo) = &ov.body else {
        panic!("login");
    };
    assert_eq!(lo.passkeys.len(), 1);
    assert!(lo.has_password, "the password stays");
    assert_eq!(phone.all_passkey_refs().unwrap().len(), 2);
    assert_eq!(phone.passkey_refs("example.test").unwrap().len(), 2);
    assert!(phone.passkey_refs("other.test").unwrap().is_empty());

    // Assertion with the OS's hash, verified by webauthn-rs.
    let (rcr, auth) = rp.start_passkey_authentication(&[pk]).unwrap();
    let gopts = json(&public_key(&rcr));
    let gchallenge =
        pvault_core::encoding::decode_b64url(gopts["challenge"].as_str().unwrap()).unwrap();
    let gcdj = client_data_json(Ceremony::Get, &gchallenge, &os);
    let allow = vec![c.credential_id.clone()];
    let a = phone
        .passkey_assert(
            "example.test",
            None,
            &allow,
            &client_data_hash(&gcdj),
            true,
            false,
        )
        .unwrap();
    assert_eq!(a.item_id, c.item_id);
    assert_eq!(a.assertion.user_handle, user.as_bytes());
    let pkc: PublicKeyCredential =
        serde_json::from_str(&assertion_response_json(&gcdj, &a.assertion)).unwrap();
    assert!(
        rp.finish_passkey_authentication(&pkc, &auth)
            .unwrap()
            .user_verified()
    );
    assert_eq!(
        phone
            .passkey_assert("example.test", Some(&[1, 2, 3]), &[], &hash, true, false)
            .err()
            .map(|e| e.code()),
        Some("passkey_no_credential")
    );
    // excludeCredentials.
    let excl = PasskeyCreate {
        exclude: &allow,
        ..req(PasskeyTarget::NewLogin(None), true, true, &hash)
    };
    assert_eq!(
        phone.passkey_create(excl).await.err().map(|e| e.code()),
        Some("passkey_excluded")
    );
    // D24: sensitive → reauth needed for assertions and for adding.
    let base = phone.edit_base(&v, &c.item_id).unwrap();
    let (mut ov, det) = base.parts().unwrap();
    ov.common.sensitive = true;
    phone
        .commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    assert_eq!(
        phone
            .passkey_assert(
                "example.test",
                Some(&c.credential_id),
                &[],
                &hash,
                true,
                false
            )
            .err()
            .map(|e| e.code()),
        Some("reauth_required")
    );
    assert!(
        phone
            .passkey_assert(
                "example.test",
                Some(&c.credential_id),
                &[],
                &hash,
                false,
                true
            )
            .is_ok()
    );
    assert_eq!(
        phone
            .passkey_create(req(PasskeyTarget::Item(v, c.item_id), true, false, &hash))
            .await
            .err()
            .map(|e| e.code()),
        Some("reauth_required")
    );
}
