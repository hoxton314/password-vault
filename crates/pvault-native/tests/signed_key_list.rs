//! D88 against the real server (IP-4): the signed key list, the server's COSE `public_key`, the
//! keyed `policy` step-up's evidence event and the derived step-up challenge (crypto §8.2). A keyed
//! account signed up from a Linux device with two synthetic YubiKeys; nothing keyless (the server's
//! own suite covers that). **Test only**: synthetic secrets.

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "support/dev_server.rs"]
mod dev_server;
#[path = "support/ext_harness.rs"]
mod ext_harness;

use authenticator::{Key, LINUX_ORIGIN, RP_ID};
use dev_server::{DEV_PEER, DevServer};
use pvault_core::client::{Platform, Setup, SoftwareSigner};
use pvault_core::device::StepUpPurpose;
use pvault_core::encoding::{DeviceId, encode_b64url};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::policy::keys::{
    event_evidence, key_add_evidence, native_registration_origins, registration_key,
};
use pvault_core::policy::{AccountPolicy, KeyEntry, LooseningEvidence};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use pvault_native::transport::{TransportOptions, UnixTransport};
use sha2::{Digest, Sha256};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_list_public_keys_and_policy_step_up_evidence() {
    authenticator::trust_ca();
    let dir = tempfile::tempdir().unwrap();
    let raw = OsRng.array::<32>().unwrap();
    let token = SecretString::from_str_copy(&encode_b64url(&raw));
    let hash: [u8; 32] = Sha256::digest(raw).into();
    let server = DevServer::start(dir.path(), Some(hash)).await;
    let transport = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());

    let setup = Setup::new(
        transport,
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        ext_harness::client_config("linux/0.0.0"),
        DeviceId::random(&mut OsRng).unwrap(),
        Platform::Linux,
        "d88",
    );
    let mut flow = setup.signup_begin(&token, "alice").await.unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    let mut registered = Vec::new();
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(&options, LINUX_ORIGIN);
        registered.push(registration_key(&cred).expect("the registration's COSE key"));
        setup.signup_register(&mut flow, &cred).await.unwrap();
    }
    let account_id = flow.account_id();
    let record = flow.new_kdf_record().unwrap();
    let mp = SecretString::from_str_copy("test-only Wb4eQ9uA6hS3dK7fT2zC5jN8pR4");
    let (ak, kek) = {
        let r = record.clone();
        tokio::task::spawn_blocking(move || derive_auth_key_and_kek(&mp, &r))
            .await
            .unwrap()
            .unwrap()
    };
    let material = setup.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut c, _) = setup
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["A", "B"],
        )
        .await
        .unwrap();
    c.sync().await.unwrap();
    let me = c.device_state().device_id;

    // The server names each key's COSE public key; it is the one the registration produced.
    let listed = c.security_keys().await.unwrap();
    for (id, aaguid, cose) in &registered {
        let k = listed
            .iter()
            .find(|k| &k.credential_id == id)
            .expect("listed");
        assert_eq!(k.public_key.as_deref(), Some(cose.as_slice()));
        let _ = aaguid;
    }

    // The signed key list (D88), written by this device.
    let mut fields = AccountPolicy::default();
    for (id, aaguid, cose) in &registered {
        fields.security_keys.insert(
            id.clone(),
            KeyEntry {
                public_key: cose.clone(),
                aaguid: *aaguid,
                added_at_ms: 1,
                added_by: *me.as_bytes(),
                removed_at_ms: None,
                evidence: None,
                removed_evidence: None,
            },
        );
    }
    c.write_account_policy(&fields).await.unwrap();
    let trusted = c.remembered_account_policy().unwrap().unwrap();
    assert_eq!(trusted.security_keys.len(), 2);

    // A keyed `policy` step-up made for the next record's `params_hash` (crypto §8.2): the write
    // answers with its evidence event (api.md §19.4).
    let mut next_fields = trusted.clone();
    next_fields.idle_lock_s = Some(600);
    let intended = c.intended_account_policy(&next_fields).unwrap();
    let hash = intended.params_hash();
    let cer = c
        .begin_stepup(StepUpPurpose::Policy, Some(&hash))
        .await
        .unwrap();
    let assertion = keys[0].assert(&cer.options, LINUX_ORIGIN);
    c.answer_ceremony(&cer, &assertion).await.unwrap();
    let event_id = c
        .set_policy_bound(14 * 86_400, hash)
        .await
        .unwrap()
        .expect("the server names the evidence event");

    // Another device's check: the event's step-up verifies under a key of the vetted record, for
    // exactly this record (the server derived the challenge with core's builder).
    let ev = c.account_event(&event_id).await.unwrap();
    assert_eq!(ev.kind, "policy_step_up");
    assert_eq!(ev.target.as_deref(), Some(hash.as_slice()));
    let evidence = event_evidence(&trusted, &intended, &ev, true, RP_ID, &account_id);
    assert!(
        matches!(evidence, Some(LooseningEvidence::Event { event_id: id, .. }) if id == event_id),
        "{ev:?}"
    );
    // Another record can't cite it.
    let mut other_fields = trusted.clone();
    other_fields.idle_lock_s = Some(3600);
    let other = c.intended_account_policy(&other_fields).unwrap();
    assert!(event_evidence(&trusted, &other, &ev, true, RP_ID, &account_id).is_none());
    // A record without that key proves nothing.
    let mut stranger = trusted.clone();
    stranger.security_keys.clear();
    assert!(event_evidence(&stranger, &intended, &ev, true, RP_ID, &account_id).is_none());

    // The bound key add (D88 chain of trust, crypto §8.2): begin without a step-up, register,
    // then a `key_add` step-up by an existing key for SHA-256 of this registration's challenge;
    // finish names the `key_add` evidence event.
    let new_key = Key::new();
    let cer = c.begin_key_add_bound().await.unwrap();
    let reg = new_key.register(&cer.options, LINUX_ORIGIN);
    let (new_id, new_aaguid, new_cose) = registration_key(&reg).unwrap();
    let target = pvault_core::client::key_add_stepup_target(&cer, &reg).unwrap();
    let step = c
        .begin_stepup(StepUpPurpose::KeyAdd, Some(&target))
        .await
        .unwrap();
    let assertion = keys[1].assert(&step.options, LINUX_ORIGIN);
    c.answer_ceremony(&step, &assertion).await.unwrap();
    let added = c.finish_key_add(&cer, &reg, "third").await.unwrap();
    let ev_id = pvault_core::encoding::decode_b64url_array::<16>(
        added
            .event_id
            .as_deref()
            .expect("the key_add evidence event"),
    )
    .unwrap();
    let ev = c.account_event(&ev_id).await.unwrap();
    assert_eq!(ev.kind, "key_add");
    let entry = KeyEntry {
        public_key: new_cose.clone(),
        aaguid: new_aaguid,
        added_at_ms: 2,
        added_by: *me.as_bytes(),
        removed_at_ms: None,
        evidence: Some(ev_id),
        removed_evidence: None,
    };
    let origins = native_registration_origins(RP_ID);
    let check = key_add_evidence(
        &trusted.security_keys,
        &new_id,
        &entry,
        &ev,
        RP_ID,
        &origins,
        &account_id,
    );
    assert!(check.is_some(), "{ev:?}");
    // Another public key under that id, or a device that trusts neither existing key: not proven.
    let mut swapped = entry.clone();
    swapped.public_key = registered[0].2.clone();
    assert!(
        key_add_evidence(
            &trusted.security_keys,
            &new_id,
            &swapped,
            &ev,
            RP_ID,
            &origins,
            &account_id
        )
        .is_none()
    );
    assert!(
        key_add_evidence(
            &Default::default(),
            &new_id,
            &entry,
            &ev,
            RP_ID,
            &origins,
            &account_id
        )
        .is_none()
    );
    keys.push(new_key);
    server.stop().await;
}

/// D97 review follow-ups against the real server: a keyed key removal answers its `key_remove`
/// evidence event; the lookup by credential (F2) finds it; the remover writes it as the entry's
/// `removed_evidence`; and a device that remembers the record before the removal proves the removal
/// with `key_removal_evidence` (event fetch, native-device lookup, a signer it trusts) and vets the
/// new record without an alert. The `key_remove` step-up's `allowCredentials` leaves the removed key
/// out, which the core now checks (F3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_removal_is_proven_to_a_device_that_remembers_the_key() {
    use pvault_core::client::{Client, MemoryTrustedKeyStore};
    authenticator::trust_ca();
    let dir = tempfile::tempdir().unwrap();
    let raw = OsRng.array::<32>().unwrap();
    let token = SecretString::from_str_copy(&encode_b64url(&raw));
    let hash: [u8; 32] = Sha256::digest(raw).into();
    let server = DevServer::start(dir.path(), Some(hash)).await;
    let transport = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());
    let setup = Setup::new(
        transport,
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        ext_harness::client_config("linux/0.0.0"),
        DeviceId::random(&mut OsRng).unwrap(),
        Platform::Linux,
        "d97",
    );
    let mut flow = setup.signup_begin(&token, "alice").await.unwrap();
    let mut keys = [Key::new(), Key::new(), Key::new()];
    let mut registered = Vec::new();
    for k in &keys[..2] {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(&options, LINUX_ORIGIN);
        registered.push(registration_key(&cred).unwrap());
        setup.signup_register(&mut flow, &cred).await.unwrap();
    }
    let record = flow.new_kdf_record().unwrap();
    let mp = SecretString::from_str_copy("test-only Wb4eQ9uA6hS3dK7fT2zC5jN8pR4");
    let derive = |mp: &SecretString, r: &pvault_core::kdf::CheckedKdfParams| {
        let (mp, r) = (mp.clone_secret(), r.clone());
        tokio::task::spawn_blocking(move || derive_auth_key_and_kek(&mp, &r))
    };
    let (ak, kek) = derive(&mp, &record).await.unwrap().unwrap();
    let material = setup.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut c, _) = setup
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &["A"],
        )
        .await
        .unwrap();
    c.sync().await.unwrap();
    let me = *c.device_state().device_id.as_bytes();
    let entry = |(_, aaguid, cose): &(Vec<u8>, [u8; 16], Vec<u8>), evidence| KeyEntry {
        public_key: cose.clone(),
        aaguid: *aaguid,
        added_at_ms: 1,
        added_by: me,
        removed_at_ms: None,
        evidence,
        removed_evidence: None,
    };
    // A third key (bound add), so one can go while `min_security_keys` (2) still holds.
    let cer = c.begin_key_add_bound().await.unwrap();
    let reg = keys[2].register(&cer.options, LINUX_ORIGIN);
    let third = registration_key(&reg).unwrap();
    let target = pvault_core::client::key_add_stepup_target(&cer, &reg).unwrap();
    let step = c
        .begin_stepup(StepUpPurpose::KeyAdd, Some(&target))
        .await
        .unwrap();
    c.answer_ceremony(&step, &keys[0].assert(&step.options, LINUX_ORIGIN))
        .await
        .unwrap();
    let added = c.finish_key_add(&cer, &reg, "third").await.unwrap();
    let add_ev =
        pvault_core::encoding::decode_b64url_array::<16>(added.event_id.as_deref().unwrap())
            .unwrap();
    let mut fields = AccountPolicy::default();
    for r in &registered {
        fields.security_keys.insert(r.0.clone(), entry(r, None));
    }
    fields
        .security_keys
        .insert(third.0.clone(), entry(&third, Some(add_ev)));
    c.write_account_policy(&fields).await.unwrap();
    let before = c.device_state().clone();

    // The removal of the third key: the step-up must come from another key (F3: the core refuses a
    // ceremony that lists the removed key; the server's leaves it out).
    let gone = third.0.clone();
    let step = c
        .begin_stepup(StepUpPurpose::KeyRemove, Some(&gone))
        .await
        .unwrap();
    c.answer_ceremony(&step, &keys[1].assert(&step.options, LINUX_ORIGIN))
        .await
        .unwrap();
    let ev = c
        .remove_key_event(&gone)
        .await
        .unwrap()
        .expect("the key_remove evidence event");
    // F2: found by credential, and it verifies for this device.
    assert_eq!(
        c.account_events_for("key_remove", &gone).await.unwrap(),
        vec![ev]
    );
    let store = MemoryTrustedKeyStore::default();
    let found = c
        .find_removal_evidence(&store, std::slice::from_ref(&gone))
        .await;
    assert_eq!(found.get(&gone), Some(&ev));
    // The remover marks it removed with its evidence (as the daemon does).
    c.update_key_list(|keys, _| {
        let e = keys.get_mut(&gone).unwrap();
        e.removed_at_ms = Some(2);
        e.removed_evidence = Some(ev);
    })
    .await
    .unwrap();

    // Another device's view: it remembers the record from before the removal.
    let (t, s, mut state) = c.into_parts();
    state.remembered_policy = before.remembered_policy.clone();
    let mut other = Client::new(t, s, ext_harness::client_config("linux/0.0.0"), state);
    let pre = other.prelogin().await.unwrap();
    let (ak, kek) = derive(&mp, &pre.params).await.unwrap().unwrap();
    other
        .login_native(&pre.params, ak, kek, None)
        .await
        .unwrap();
    other.sync().await.unwrap();
    let store = MemoryTrustedKeyStore::default();
    let removals = other.key_removal_evidence(&store).await;
    assert_eq!(removals, std::collections::BTreeSet::from([gone.clone()]));
    // Without the proof the removal alerts; with it the record is accepted quietly.
    let stored = other.account_policy_raw().unwrap().unwrap().unwrap();
    let r0 = before.remembered_policy().unwrap().unwrap();
    let unproven = AccountPolicy::check_update_with(Some(&r0), &stored, None, &Default::default());
    assert!(unproven.alert, "an unproven removal alerts");
    let u = other
        .vet_account_policy_with(None, &removals)
        .unwrap()
        .unwrap();
    assert!(!u.alert, "{:?}", u.rejected);
    let kept = other.remembered_account_policy().unwrap().unwrap();
    assert_eq!(kept.key_entry(&gone).unwrap().removed_evidence, Some(ev));
    server.stop().await;
}
