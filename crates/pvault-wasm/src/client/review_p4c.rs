//! Phase 4 passkey review C (docs/spec/review/phase4-passkeys-c.md): regression tests. Each started as
//! the reviewer's proof of a weakness and now asserts the fixed behaviour.

use super::*;
use crate::client::session::Frame;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use pvault_core::encoding::decode_b64url;
use pvault_core::model::{DetailsBody, OverviewBody};
use sha2::{Digest, Sha256};

const FRAME: &str = "https://example.test/signup";
const CREATE: &str = r#"{"rp":{"id":"example.test","name":"PayPal"},"user":{"id":"dXNlci0x","name":"erin"},
    "challenge":"AAECAwQFBgcICQoLDA0ODw","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#;
const GET: &str = r#"{"challenge":"AAECAwQFBgcICQoLDA0ODw","rpId":"example.test","userVerification":"discouraged"}"#;

async fn extension(
    app: &Arc<TestApp>,
) -> (Client<InProc, SoftwareSigner>, VaultId, Session<InProc>) {
    let (laptop, v, _item, mut keys) = signup(app).await;
    let e = Enrolling::begin(
        InProc {
            app: app.clone(),
            node: LAPTOP,
        },
        config(app, "extension"),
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
    let s = e.finish(&cred.to_string()).await.unwrap();
    (laptop, v, s)
}

/// The verifying key of the passkey `cred` in login `(v, i)`, from its stored private key.
fn key_of(c: &Client<InProc, SoftwareSigner>, v: VaultId, i: ItemId, cred: &[u8]) -> VerifyingKey {
    let (_, det) = login_details(c, v, i);
    let DetailsBody::Login(ld) = &det.body else {
        panic!("not a login")
    };
    let s = ld
        .passkey_secrets
        .iter()
        .find(|s| s.credential_id == cred)
        .unwrap();
    *SigningKey::from_pkcs8_der(s.private_key.expose_secret())
        .unwrap()
        .verifying_key()
}

/// Whether an `AuthenticationResponseJSON`'s signature verifies under `key`.
fn verifies(assertion: &str, key: &VerifyingKey) -> bool {
    let a = json(assertion);
    let r = &a["response"];
    let b = |k: &str| decode_b64url(r[k].as_str().unwrap()).unwrap();
    let mut msg = b("authenticatorData");
    msg.extend_from_slice(&Sha256::digest(b("clientDataJSON")));
    let sig = DerSignature::try_from(b("signature").as_slice()).unwrap();
    key.verify(&msg, &sig).is_ok()
}

/// P4C-5: two logins holding one credential id (a conflict copy, an import, a shared-vault co-writer
/// with a key of their own): the owner's pick decides, and exactly that login's key signs. Without a
/// pick (`Client::passkey_assert_from(None, …)`, the mobile path) an ambiguous id is refused.
#[tokio::test]
async fn p4c_5_duplicate_credential_id_shadows_a_candidate() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, mut s) = extension(&app).await;
    let out = json(
        &s.passkey_create(CREATE, FRAME, None, Some(secret(MP)), None)
            .await
            .unwrap(),
    );
    let i1 = ItemId::from_b64url(out["item_id"].as_str().unwrap()).unwrap();

    // A second login with the same credential id but another private key.
    laptop.sync().await.unwrap();
    let (ov, mut det) = login_details(&laptop, v, i1);
    let other = pvault_core::passkey::make_credential(
        &mut OsRng,
        "example.test",
        b"user-1",
        "erin",
        None,
        &[0; 32],
        &[-7],
        false,
        1,
    )
    .unwrap();
    let DetailsBody::Login(ld) = &mut det.body else {
        panic!("not a login")
    };
    ld.passkey_secrets[0].private_key = other.secret.private_key;
    let copy = ItemEdit::new_item(v, &ov, &det).unwrap();
    let i2 = copy.item_id;
    laptop.commit(v, vec![copy], vec![]).await.unwrap();
    s.sync().await.unwrap();

    let cands = json(&s.passkey_candidates(GET, Frame::of(FRAME, None)).unwrap());
    let list = cands["candidates"].as_array().unwrap();
    assert_eq!(list.len(), 2, "the confirm window lists both logins");
    let cred_id = decode_b64url(list[0]["credential_id"].as_str().unwrap()).unwrap();
    for i in [i1, i2] {
        let a = s
            .passkey_get(
                GET,
                v,
                i,
                &cred_id,
                Frame::of(FRAME, None),
                Some(secret(MP)),
            )
            .unwrap();
        let other = if i == i1 { i2 } else { i1 };
        assert!(
            verifies(&a, &key_of(&laptop, v, i, &cred_id)),
            "the picked login signs"
        );
        assert!(!verifies(&a, &key_of(&laptop, v, other, &cred_id)));
    }

    // The core API the mobile clients use.
    let hash = [7u8; 32];
    let assert_from = |from| {
        laptop
            .passkey_assert_from(from, "example.test", &cred_id, &[], &hash, false, false)
            .map(|a| (a.vault_id, a.item_id))
            .map_err(|e| e.code())
    };
    assert_eq!(assert_from(None), Err("passkey_ambiguous"));
    assert_eq!(assert_from(Some((v, i2))), Ok((v, i2)));
    assert_eq!(assert_from(Some((v, i1))), Ok((v, i1)));
    // `passkey_assert` (no pick) keeps its first-match behaviour.
    let a = laptop
        .passkey_assert("example.test", Some(&cred_id), &[], &hash, false, false)
        .unwrap();
    assert!([i1, i2].contains(&a.item_id));
}

/// P4C-4: a create is written only by its commit; the prepare writes nothing, a dropped (discarded)
/// request leaves no credential, and a repeated prepare / commit under one request id makes exactly
/// one credential. Concern C2: the new login is titled with the RP ID, not the page's `rp.name`.
#[tokio::test]
async fn p4c_4_create_is_committed_once_and_only_on_commit() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut laptop, v, mut s) = extension(&app).await;
    let logins = |c: &Client<InProc, SoftwareSigner>| -> Vec<(ItemId, String)> {
        c.overviews(&v)
            .unwrap()
            .into_iter()
            .filter(|(_, ov)| matches!(&ov.body, OverviewBody::Login(l) if !l.passkeys.is_empty()))
            .map(|(i, ov)| (i, ov.common.title.clone()))
            .collect()
    };
    let frame = Frame::of(FRAME, None);

    // Prepared, then the request ended: discarded, nothing written.
    s.passkey_create_prepare(CREATE, frame, Some(secret(MP)), None, "r1")
        .unwrap();
    s.passkey_create_discard("r1");
    assert_eq!(
        s.passkey_create_commit("r1").await.err(),
        Some("no_request")
    );
    laptop.sync().await.unwrap();
    assert!(logins(&laptop).is_empty(), "a prepare writes nothing");

    // A double confirm: one credential, the same answer twice.
    s.passkey_create_prepare(CREATE, frame, Some(secret(MP)), None, "r2")
        .unwrap();
    s.passkey_create_prepare(CREATE, frame, Some(secret(MP)), None, "r2")
        .unwrap();
    let a = s.passkey_create_commit("r2").await.unwrap();
    let b = s.passkey_create_commit("r2").await.unwrap();
    assert_eq!(a, b);
    s.passkey_create_prepare(CREATE, frame, Some(secret(MP)), None, "r2")
        .unwrap();
    assert_eq!(
        s.passkey_create_commit("r2").await.unwrap(),
        a,
        "a late prepare is a no-op"
    );
    laptop.sync().await.unwrap();
    let l = logins(&laptop);
    assert_eq!(l.len(), 1, "one credential for one request: {l:?}");
    assert_eq!(l[0].1, "example.test", "titled with the RP ID, not rp.name");
}

/// P4C-6: `crossOrigin` covers the whole frame chain: a frame same-origin with the top page but
/// nested in a cross-origin frame (A → B → A) signs `crossOrigin: true` with the top origin.
#[tokio::test]
async fn p4c_6_cross_origin_over_the_ancestor_chain() {
    let app = Arc::new(wa::app_with_extension().await);
    let (_laptop, v, mut s) = extension(&app).await;
    let out = json(
        &s.passkey_create(CREATE, FRAME, None, Some(secret(MP)), None)
            .await
            .unwrap(),
    );
    let item = ItemId::from_b64url(out["item_id"].as_str().unwrap()).unwrap();
    let cred = decode_b64url(out["credential"]["rawId"].as_str().unwrap()).unwrap();
    let cdj = |ancestors: &[String], s: &mut Session<InProc>| {
        let frame = Frame {
            url: FRAME,
            top: Some("https://example.test/"),
            ancestors,
        };
        let a = json(
            &s.passkey_get(GET, v, item, &cred, frame, Some(secret(MP)))
                .unwrap(),
        );
        let raw = decode_b64url(a["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
        json(&String::from_utf8(raw).unwrap())
    };
    let nested = [
        "https://widget.other.test".to_owned(),
        "https://example.test".to_owned(),
    ];
    let c = cdj(&nested, &mut s);
    assert_eq!(c["crossOrigin"], true);
    assert_eq!(c["topOrigin"], "https://example.test");
    let same = [
        "https://example.test".to_owned(),
        "https://example.test".to_owned(),
    ];
    let c = cdj(&same, &mut s);
    assert_eq!(c["crossOrigin"], false);
    assert!(c.get("topOrigin").is_none());
}

/// Concern C1 → owner decision C2 (TM-R26 "user verification prompt per use"): every create and
/// every assertion needs the `MP` in the same call, whatever the RP asks (`discouraged`, no
/// `userVerification` at all); without it nothing is made or signed, and with it UV = 1.
#[tokio::test]
async fn c2_every_create_and_assertion_needs_the_mp() {
    let app = Arc::new(wa::app_with_extension().await);
    let (_laptop, v, mut s) = extension(&app).await;
    let frame = Frame::of(FRAME, None);
    assert_eq!(
        s.passkey_create_prepare(CREATE, frame, None, None, "c1")
            .err(),
        Some("uv_required"),
        "a create without the MP"
    );
    assert_eq!(
        s.passkey_create_commit("c1").await.err(),
        Some("no_request")
    );
    let out = json(
        &s.passkey_create(CREATE, FRAME, None, Some(secret(MP)), None)
            .await
            .unwrap(),
    );
    let item = ItemId::from_b64url(out["item_id"].as_str().unwrap()).unwrap();
    let cred = decode_b64url(out["credential"]["rawId"].as_str().unwrap()).unwrap();
    let flags =
        |j: &serde_json::Value, k: &str| decode_b64url(j["response"][k].as_str().unwrap()).unwrap();
    let att = flags(&out["credential"], "authenticatorData");
    assert_eq!(att[32] & 0x04, 0x04, "the registration says UV");
    assert_eq!(
        s.passkey_get(GET, v, item, &cred, frame, None).err(),
        Some("uv_required"),
        "an assertion without the MP (the RP said discouraged)"
    );
    let a = json(
        &s.passkey_get(GET, v, item, &cred, frame, Some(secret(MP)))
            .unwrap(),
    );
    assert_eq!(flags(&a, "authenticatorData")[32] & 0x05, 0x05, "UP and UV");
}
