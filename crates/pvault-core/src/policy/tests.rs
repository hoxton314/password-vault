use std::collections::{BTreeSet, HashMap};

use ciborium::Value;

use super::network::{NetworkProfile, RouteCheck};
use super::*;

fn parse(pairs: &[(&str, &str)]) -> Result<CompiledPolicy, ProfileError> {
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    CompiledPolicy::from_profile(|k| m.get(k).cloned(), pairs.iter().map(|(k, _)| *k))
}

#[test]
fn missing_keys_are_strict() {
    assert_eq!(parse(&[]).unwrap(), CompiledPolicy::STRICT);
    let s = CompiledPolicy::STRICT;
    assert!(!s.allow_keyless);
    assert_eq!(s.mp_min_bits, 80);
    assert_eq!(s.mp_max_age_s, 14 * 86_400);
    assert_eq!(s.idle_lock_s, 15 * 60);
    assert_eq!(s.clipboard_clear_s, 30);
    assert_eq!(s.mobile_bg_lock_s, 60);
    assert_eq!(s.pin_tries, 5);
    assert_eq!(s.kdf_min, KdfMin { m_mib: 64, t: 3 });
    assert_eq!(
        s.client_policy_header(),
        Some(("Pvault-Client-Policy", "keyless=0"))
    );
}

/// The owner's build (no `PVAULT_POLICY_*` in their profile) and every test build are Strict, so
/// nothing changes for them (IP-1 brief).
#[test]
fn this_build_is_strict_unless_the_profile_says_otherwise() {
    let any_policy_env = std::env::vars().any(|(k, _)| k.starts_with("PVAULT_POLICY_"));
    if !any_policy_env {
        assert_eq!(COMPILED, CompiledPolicy::STRICT);
    }
}

#[test]
fn values_and_ranges() {
    let p = parse(&[
        ("PVAULT_POLICY_ALLOW_KEYLESS", "yes"),
        ("PVAULT_POLICY_MP_MIN_BITS", "90"),
        ("PVAULT_POLICY_MP_MAX_AGE", "30d"),
        ("PVAULT_POLICY_KDF_MIN", "128, 4"),
        ("PVAULT_POLICY_APPROVAL", "touch_or_biometric"),
        ("PVAULT_POLICY_QUICK_UNLOCK", "mobile_only"),
        ("PVAULT_POLICY_IDLE_LOCK", "1h"),
        ("PVAULT_POLICY_CLIPBOARD_CLEAR", "2m"),
        ("PVAULT_POLICY_MOBILE_BG_LOCK", "0s"),
        ("PVAULT_POLICY_LOCK_ON_SCREEN_LOCK", "off"),
        ("PVAULT_POLICY_PASTE", "off"),
        ("PVAULT_POLICY_PIN_MIN", "8"),
        ("PVAULT_POLICY_PIN_TRIES", "10"),
        ("PVAULT_POLICY_KEYRING_UNTIL_REBOOT", "forbid"),
    ])
    .unwrap();
    assert!(p.allow_keyless);
    assert_eq!(p.mp_min_bits, 90);
    assert_eq!(p.mp_max_age_s, 30 * 86_400);
    assert_eq!(p.kdf_min, KdfMin { m_mib: 128, t: 4 });
    assert_eq!(p.approval, Approval::TouchOrBiometric);
    assert_eq!(p.quick_unlock, QuickUnlock::MobileOnly);
    assert_eq!(p.idle_lock_s, 3600);
    assert_eq!(p.clipboard_clear_s, 120);
    assert_eq!(p.mobile_bg_lock_s, 0);
    assert!(!p.lock_on_screen_lock && !p.paste);
    assert_eq!(p.keyring_until_reboot, Permit::Forbid);
    assert_eq!(p.client_policy_header(), None);

    for (k, v) in [
        ("PVAULT_POLICY_MP_MIN_BITS", "79"), // D79: 80 can't be lowered
        ("PVAULT_POLICY_MP_MIN_BITS", "129"),
        ("PVAULT_POLICY_MP_MAX_AGE", "59m"),
        ("PVAULT_POLICY_MP_MAX_AGE", "31d"),
        ("PVAULT_POLICY_MP_MAX_AGE", "14"),
        ("PVAULT_POLICY_MP_MAX_AGE", "14w"),
        ("PVAULT_POLICY_KDF_MIN", "96,3"),
        ("PVAULT_POLICY_KDF_MIN", "64,2"),
        ("PVAULT_POLICY_KDF_MIN", "64"),
        ("PVAULT_POLICY_IDLE_LOCK", "59s"),
        ("PVAULT_POLICY_IDLE_LOCK", "25h"),
        ("PVAULT_POLICY_CLIPBOARD_CLEAR", "4s"),
        ("PVAULT_POLICY_MOBILE_BG_LOCK", "16m"),
        ("PVAULT_POLICY_PIN_MIN", "3"),
        ("PVAULT_POLICY_PIN_MIN", "13"),
        ("PVAULT_POLICY_PIN_TRIES", "2"),
        ("PVAULT_POLICY_PIN_TRIES", "11"),
        ("PVAULT_POLICY_ALLOW_KEYLESS", "true"),
        ("PVAULT_POLICY_PASTE", "no"),
        ("PVAULT_POLICY_APPROVAL", "click"),
        ("PVAULT_POLICY_QUICK_UNLOCK", "desktop"),
        ("PVAULT_POLICY_SSH_SESSION_CONFIRM", "on"),
        ("PVAULT_POLICY_MP_MIN_BITS", "-80"),
        ("PVAULT_POLICY_MP_MIN_BITS", "99999999999"),
    ] {
        assert!(
            matches!(parse(&[(k, v)]), Err(ProfileError::Invalid { .. })),
            "{k}={v}"
        );
    }
    assert_eq!(
        parse(&[("PVAULT_POLICY_IDEL_LOCK", "5m")]),
        Err(ProfileError::UnknownKey("PVAULT_POLICY_IDEL_LOCK".into()))
    );
}

#[test]
fn rust_source_round_trips_through_the_build() {
    // The literal build.rs writes must name every field (a compile error otherwise); here: the
    // canonical lines reproduce the policy.
    let p = parse(&[
        ("PVAULT_POLICY_IDLE_LOCK", "5m"),
        ("PVAULT_POLICY_SSH_AGENT", "off"),
    ])
    .unwrap();
    let lines = p.canonical_lines();
    assert_eq!(lines.len(), profile::POLICY_KEYS.len());
    let back = parse(
        &lines
            .iter()
            .map(|l| l.split_once('=').unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(back, p);
    assert!(p.rust_literal().starts_with("CompiledPolicy {"));
}

/// install-policy.md §4: the anchor hash of Strict, fixed here so the installer (IP-3) can check its
/// own computation against it.
#[test]
fn anchor_hash_of_strict() {
    let lines = CompiledPolicy::STRICT.canonical_lines().join("\n");
    assert_eq!(
        lines,
        "PVAULT_POLICY_ALLOW_KEYLESS=no\n\
         PVAULT_POLICY_APPROVAL=touch\n\
         PVAULT_POLICY_CLIPBOARD_CLEAR=30s\n\
         PVAULT_POLICY_FILL_CARDS_IDS=on\n\
         PVAULT_POLICY_IDLE_LOCK=900s\n\
         PVAULT_POLICY_KDF_MIN=64,3\n\
         PVAULT_POLICY_KEYRING_UNTIL_REBOOT=allow\n\
         PVAULT_POLICY_LOCK_ON_SCREEN_LOCK=on\n\
         PVAULT_POLICY_MOBILE_BG_LOCK=60s\n\
         PVAULT_POLICY_MP_MAX_AGE=1209600s\n\
         PVAULT_POLICY_MP_MIN_BITS=80\n\
         PVAULT_POLICY_PASSKEYS=on\n\
         PVAULT_POLICY_PASTE=on\n\
         PVAULT_POLICY_PERSISTENT_QUICK_UNLOCK=allow\n\
         PVAULT_POLICY_PIN_MIN=4\n\
         PVAULT_POLICY_PIN_TRIES=5\n\
         PVAULT_POLICY_QUICK_UNLOCK=all\n\
         PVAULT_POLICY_SSH_AGENT=on\n\
         PVAULT_POLICY_SSH_SESSION_CONFIRM=allow"
    );
    let hex = CompiledPolicy::STRICT.anchor_sha256_hex();
    assert_eq!(hex.len(), 64);
    use sha2::Digest as _;
    let want: [u8; 32] = sha2::Sha256::digest(format!("{lines}\n")).into();
    assert_eq!(CompiledPolicy::STRICT.anchor_sha256(), want);
    assert!(!CompiledPolicy::STRICT.anchor_differs(None));
    assert!(!CompiledPolicy::STRICT.anchor_differs(Some(&hex.to_uppercase())));
    assert!(CompiledPolicy::STRICT.anchor_differs(Some("00")));
}

#[test]
fn network_profiles() {
    let ok = |a: Option<&str>, b: Option<&str>, r: Option<&str>| NetworkProfile::parse(a, b, r);
    let ts = ok(Some("100.64.0.10"), Some("fd7a:115c:a1e0::a"), None).unwrap();
    assert_eq!(ts.route, RouteCheck::Tailscale);
    assert!(ts.pinned());
    // One address is enough.
    assert!(ok(None, Some("fd7a:115c:a1e0::a"), None).unwrap().pinned());
    // A WireGuard address needs vpn:<iface>.
    assert!(ok(Some("10.8.0.1"), None, None).is_err());
    let wg = ok(Some("10.8.0.1"), None, Some("vpn:wg0")).unwrap();
    assert_eq!(wg.route, RouteCheck::Vpn("wg0".to_owned()));
    assert_eq!(wg.route.interface(), Some("wg0"));
    assert_eq!(wg.route.to_profile_value(), "vpn:wg0");
    // No pin: only an explicit none.
    assert!(ok(None, None, None).is_err());
    assert!(ok(None, None, Some("tailscale")).is_err());
    assert!(ok(None, None, Some("vpn:wg0")).is_err());
    let dns = ok(None, None, Some("none")).unwrap();
    assert!(!dns.pinned() && dns.route.interface().is_none());
    for bad in [
        "vpn:",
        "vpn:this-name-is-too-long",
        "vpn:wg 0",
        "vpn:a/b",
        "wireguard",
        "vpn:..",
    ] {
        assert!(ok(Some("10.8.0.1"), None, Some(bad)).is_err(), "{bad}");
    }
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "nope",
    ] {
        assert!(ok(Some(bad), None, Some("vpn:wg0")).is_err(), "{bad}");
    }
    assert!(ok(None, Some("::1"), Some("vpn:wg0")).is_err());
    assert!(ok(None, Some("ff02::1"), Some("none")).is_err());
}

// --- the signed record ----------------------------------------------------------------------------

fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn u(n: u64) -> Value {
    Value::Integer(n.into())
}

fn record(entries: Vec<(&str, Value)>) -> AccountPolicy {
    let mut m = vec![(t("v"), u(1))];
    m.extend(entries.into_iter().map(|(k, v)| (t(k), v)));
    AccountPolicy::from_value(&Value::Map(m)).unwrap()
}

#[test]
fn record_parse_and_round_trip() {
    let r = record(vec![
        ("security_mode", t("keyless")),
        ("mp_min_bits", u(90)),
        ("idle_lock_s", u(300)),
        ("approval", t("touch")),
        (
            "features_off",
            Value::Array(vec![t("paste"), t("ssh_agent")]),
        ),
        ("keyring_until_reboot", t("forbid")),
        ("future_key", u(7)),
        ("loosened_by_action", Value::Bytes(vec![9; 16])),
    ]);
    assert_eq!(r.security_mode, Some(SecurityMode::Keyless));
    assert_eq!(r.mp_min_bits, Some(90));
    assert!(r.features_off.contains(&Feature::Paste));
    assert!(r.keyring_until_reboot_forbid);
    assert_eq!(r.loosened_by_action, Some([9; 16]));
    assert!(r.malformed_fields().is_empty());
    let back = AccountPolicy::from_value(&r.to_value()).unwrap();
    assert_eq!(back, r);
    // Unknown keys are kept.
    let Value::Map(m) = r.to_value() else {
        panic!()
    };
    assert!(m.iter().any(|(k, _)| *k == t("future_key")));

    let bad = record(vec![
        ("mp_min_bits", u(79)),
        ("approval", t("click")),
        ("features_off", Value::Array(vec![t("everything")])),
        ("loosened_by_action", Value::Bytes(vec![1; 15])),
        ("keyring_until_reboot", t("allow")),
    ]);
    let mut names = bad.malformed_fields().to_vec();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "approval",
            "features_off",
            "keyring_until_reboot",
            "loosened_by_action",
            "mp_min_bits"
        ]
    );
    assert_eq!(bad.mp_min_bits, None);

    assert_eq!(
        AccountPolicy::from_value(&Value::Map(vec![(t("v"), u(2))])),
        Err(PolicyRecordError::UnsupportedVersion)
    );
    assert_eq!(
        AccountPolicy::from_value(&u(1)),
        Err(PolicyRecordError::NotAMap)
    );
    assert_eq!(
        AccountPolicy::from_value(&Value::Map(vec![(t("v"), u(1)), (t("v"), u(1))])),
        Err(PolicyRecordError::DuplicateKey)
    );
}

#[test]
fn canonical_cbor_sorts_keys_bytewise() {
    // RFC 8949 §4.2.1: shorter encoded keys first ("v" before "pin_min"), then bytewise.
    let a = Value::Map(vec![
        (t("pin_min"), u(6)),
        (t("v"), u(1)),
        (t("approval"), t("touch")),
    ]);
    let b = Value::Map(vec![
        (t("approval"), t("touch")),
        (t("v"), u(1)),
        (t("pin_min"), u(6)),
    ]);
    let ca = canonical_cbor(&a);
    assert_eq!(ca, canonical_cbor(&b));
    assert_eq!(&ca[..4], &[0xa3, 0x61, b'v', 0x01]);
    // The params hash ignores loosened_by_action (it can't hash its own action id).
    let mut r = record(vec![("idle_lock_s", u(300))]);
    let h = r.params_hash();
    r.loosened_by_action = Some([1; 16]);
    assert_eq!(r.params_hash(), h);
    r.idle_lock_s = Some(301);
    assert_ne!(r.params_hash(), h);
}

// --- effective ------------------------------------------------------------------------------------

fn eff(signed: Option<&AccountPolicy>) -> EffectivePolicy {
    effective(&CompiledPolicy::STRICT, signed, None, None)
}

#[test]
fn strict_alone_is_strict() {
    let e = eff(None);
    let s = CompiledPolicy::STRICT;
    assert_eq!(e.mode, AccountMode::Keyed);
    assert_eq!(e.mode_notice, ModeNotice::None);
    assert_eq!(e.mp_min_bits, s.mp_min_bits);
    assert_eq!(e.mp_max_age_s, u64::from(s.mp_max_age_s));
    assert_eq!(e.idle_lock_s, s.idle_lock_s);
    assert!(e.ignored.is_empty());
    assert_eq!(e.pin_min_for(crate::client::Platform::Linux), 4);
    assert_eq!(e.pin_min_for(crate::client::Platform::Windows), 6);
}

/// One test per option direction (install-policy.md §8): the record tightens, never loosens.
#[test]
fn record_only_tightens() {
    let tight = record(vec![
        ("mp_min_bits", u(96)),
        ("mp_max_age_s", u(86_400)),
        ("idle_lock_s", u(120)),
        ("clipboard_clear_s", u(10)),
        ("mobile_bg_lock_s", u(0)),
        ("pin_min", u(8)),
        ("pin_tries", u(3)),
        ("quick_unlock", t("none")),
        ("persistent_quick_unlock", t("forbid")),
        ("ssh_session_confirm", t("forbid")),
        ("keyring_until_reboot", t("forbid")),
        ("approval", t("touch")),
        (
            "features_off",
            Value::Array(vec![
                t("ssh_agent"),
                t("passkeys"),
                t("fill_cards_ids"),
                t("paste"),
            ]),
        ),
    ]);
    let e = eff(Some(&tight));
    assert_eq!(e.mp_min_bits, 96);
    assert_eq!(e.mp_max_age_s, 86_400);
    assert_eq!(e.idle_lock_s, 120);
    assert_eq!(e.clipboard_clear_s, 10);
    assert_eq!(e.mobile_bg_lock_s, 0);
    assert_eq!(e.pin_min, 8);
    assert_eq!(e.pin_tries, 3);
    assert_eq!(e.quick_unlock, QuickUnlock::None);
    assert_eq!(e.persistent_quick_unlock, Permit::Forbid);
    assert_eq!(e.ssh_session_confirm, Permit::Forbid);
    assert_eq!(e.keyring_until_reboot, Permit::Forbid);
    assert!(!e.ssh_agent && !e.passkeys && !e.fill_cards_ids && !e.paste);
    assert!(e.ignored.is_empty(), "{:?}", e.ignored);

    let loose = record(vec![
        ("mp_max_age_s", u(30 * 86_400)),
        ("idle_lock_s", u(3600)),
        ("clipboard_clear_s", u(600)),
        ("mobile_bg_lock_s", u(900)),
        ("pin_min", u(2)),
        ("pin_tries", u(10)),
        ("approval", t("touch_or_biometric")),
        ("quick_unlock", t("all")),
    ]);
    let e = eff(Some(&loose));
    assert_eq!(
        e,
        EffectivePolicy {
            ignored: e.ignored.clone(),
            ..eff(None)
        }
    );
    assert_eq!(
        e.ignored,
        [
            "approval",
            "clipboard_clear_s",
            "idle_lock_s",
            "mobile_bg_lock_s",
            "mp_max_age_s",
            "pin_min",
            "pin_tries",
        ]
    );
    // Out of range in the strict direction is ignored too (never below the invariant ranges).
    let silly = record(vec![("clipboard_clear_s", u(1)), ("mp_min_bits", u(200))]);
    let e = eff(Some(&silly));
    assert_eq!(e.clipboard_clear_s, 30);
    assert_eq!(e.mp_min_bits, 80);
    assert_eq!(e.ignored, ["clipboard_clear_s", "mp_min_bits"]);
    // quick_unlock: mobile_only is stricter than all.
    let mo = record(vec![("quick_unlock", t("mobile_only"))]);
    assert_eq!(eff(Some(&mo)).quick_unlock, QuickUnlock::MobileOnly);
}

#[test]
fn server_values_count_only_when_stricter() {
    let server = ServerPolicy {
        mp_max_age_s_max: Some(7 * 86_400),
        web_session_s: Some(7200),
        features: ServerFeatures {
            paste: Some(false),
            web_viewer: Some(false),
            hibp: Some(true),
        },
        ..ServerPolicy::default()
    };
    let e = effective(&CompiledPolicy::STRICT, None, Some(&server), None);
    assert_eq!(e.mp_max_age_s, 7 * 86_400);
    assert!(!e.paste);
    assert_eq!(e.web_viewer, Some(false));
    assert_eq!(e.web_session_s, Some(7200));
    // Looser server values change nothing.
    let lax = ServerPolicy {
        mp_max_age_s_max: Some(30 * 86_400),
        features: ServerFeatures {
            paste: Some(true),
            ..ServerFeatures::default()
        },
        ..ServerPolicy::default()
    };
    let compiled_no_paste = CompiledPolicy {
        paste: false,
        ..CompiledPolicy::STRICT
    };
    let e = effective(&compiled_no_paste, None, Some(&lax), None);
    assert_eq!(e.mp_max_age_s, 14 * 86_400);
    assert!(!e.paste);
    // The account's own value.
    let acct = ServerAccount {
        mp_max_age_s: Some(3600),
        ..ServerAccount::default()
    };
    assert_eq!(
        effective(&CompiledPolicy::STRICT, None, None, Some(&acct)).mp_max_age_s,
        3600
    );
    // The server's JSON parses, also with fields this core doesn't know.
    let json = r#"{"preset":"strict","min_security_keys":2,"authenticators":"mds_l1",
        "keyless_allowed":false,"keyless_delay_min_s":3600,"keyless_delay_default_s":86400,
        "mp_max_age_s_max":1209600,"stepup_validity_s":300,"recovery_cooldown_s":86400,
        "recovery_claim_window_s":259200,"web_session_s":43200,
        "features":{"web_viewer":true,"hibp":true,"paste":true},"gate":"tailscale","new":1}"#;
    let p: ServerPolicy = serde_json::from_str(json).unwrap();
    assert_eq!(p.min_security_keys, Some(2));
}

#[test]
fn keyless_needs_build_record_and_server() {
    let keyless_build = CompiledPolicy {
        allow_keyless: true,
        ..CompiledPolicy::STRICT
    };
    let signed = record(vec![("security_mode", t("keyless"))]);
    let server = ServerAccount {
        account_mode: Some(ServerMode::Keyless),
        ..ServerAccount::default()
    };
    let keyed_server = ServerAccount {
        account_mode: Some(ServerMode::Keyed),
        ..ServerAccount::default()
    };
    let mode = |c: &CompiledPolicy, r: Option<&AccountPolicy>, a: &ServerAccount| {
        let e = effective(c, r, None, Some(a));
        (e.mode, e.mode_notice)
    };
    assert_eq!(
        mode(&keyless_build, Some(&signed), &server),
        (AccountMode::Keyless, ModeNotice::None)
    );
    assert_eq!(
        mode(&keyless_build, None, &server),
        (AccountMode::Keyed, ModeNotice::NotConfirmed)
    );
    assert_eq!(
        mode(&CompiledPolicy::STRICT, Some(&signed), &server),
        (AccountMode::Keyed, ModeNotice::RefusedByBuild)
    );
    assert_eq!(
        mode(&keyless_build, Some(&signed), &keyed_server),
        (AccountMode::Keyed, ModeNotice::None)
    );
}

#[test]
fn loosening_needs_evidence() {
    let prev = record(vec![
        ("idle_lock_s", u(120)),
        ("features_off", Value::Array(vec![t("paste")])),
    ]);
    // Tightening further: accepted as is.
    let tighter = record(vec![
        ("idle_lock_s", u(60)),
        ("features_off", Value::Array(vec![t("paste")])),
    ]);
    let c = AccountPolicy::check_loosening(&prev, &tighter, None);
    assert!(!c.alert && c.accepted == tighter);

    // Loosening without evidence: reverted field by field, alert.
    let mut looser = record(vec![("idle_lock_s", u(600))]);
    let c = AccountPolicy::check_loosening(&prev, &looser, None);
    assert!(c.alert);
    assert_eq!(
        c.rejected,
        [LoosenedField::IdleLock, LoosenedField::FeaturesOff]
    );
    assert_eq!(c.accepted.idle_lock_s, Some(120));
    assert!(c.accepted.features_off.contains(&Feature::Paste));

    // Keyless: the finished `policy` action with the record's hash.
    looser.loosened_by_action = Some([5; 16]);
    let action = LooseningEvidence::Action {
        action_id: [5; 16],
        kind: "policy".into(),
        state: "finished".into(),
        params_hash: Some(looser.params_hash()),
    };
    let c = AccountPolicy::check_loosening(&prev, &looser, Some(&action));
    assert!(!c.alert, "{:?}", c.rejected);
    assert_eq!(c.accepted, looser);
    // Wrong hash, state, kind or id: refused.
    for bad in [
        LooseningEvidence::Action {
            action_id: [5; 16],
            kind: "policy".into(),
            state: "finished".into(),
            params_hash: Some([0; 32]),
        },
        LooseningEvidence::Action {
            action_id: [5; 16],
            kind: "policy".into(),
            state: "pending".into(),
            params_hash: Some(looser.params_hash()),
        },
        LooseningEvidence::Action {
            action_id: [6; 16],
            kind: "policy".into(),
            state: "finished".into(),
            params_hash: Some(looser.params_hash()),
        },
        LooseningEvidence::Event {
            event_id: [5; 16],
            kind: "policy_step_up".into(),
            by_native_device: false,
            target: Some(looser.params_hash().to_vec()),
        },
        // IP-9 weakness 2 (D97): a step-up event for another record proves nothing here.
        LooseningEvidence::Event {
            event_id: [5; 16],
            kind: "policy_step_up".into(),
            by_native_device: true,
            target: Some(prev.params_hash().to_vec()),
        },
        LooseningEvidence::Event {
            event_id: [5; 16],
            kind: "policy_step_up".into(),
            by_native_device: true,
            target: None,
        },
    ] {
        assert!(
            AccountPolicy::check_loosening(&prev, &looser, Some(&bad)).alert,
            "{bad:?}"
        );
    }
    // Keyed: the policy step-up event of a native device.
    let ev = LooseningEvidence::Event {
        event_id: [5; 16],
        kind: POLICY_STEP_UP_EVENT.into(),
        by_native_device: true,
        target: Some(looser.params_hash().to_vec()),
    };
    assert!(!AccountPolicy::check_loosening(&prev, &looser, Some(&ev)).alert);

    // security_mode → keyless needs the downgrade event, not a policy action.
    let mut keyed = record(vec![("security_mode", t("keyed"))]);
    keyed.security_keys.insert(vec![1], key_entry(None, None));
    let mut keyless = record(vec![("security_mode", t("keyless"))]);
    keyless
        .security_keys
        .insert(vec![1], key_entry(Some(9), None));
    keyless.loosened_by_action = Some([7; 16]);
    let c = AccountPolicy::check_loosening(&keyed, &keyless, None);
    assert_eq!(
        c.rejected,
        [LoosenedField::SecurityMode, LoosenedField::KeyRemoved]
    );
    assert_eq!(c.accepted.security_mode, Some(SecurityMode::Keyed));
    let down = LooseningEvidence::Event {
        event_id: [7; 16],
        kind: KEYLESS_DOWNGRADE_EVENT.into(),
        by_native_device: true,
        target: Some(vec![1]),
    };
    let c = AccountPolicy::check_loosening(&keyed, &keyless, Some(&down));
    assert!(!c.alert, "{:?}", c.rejected);
    // IP-9 weakness 2 (D97): the downgrade is bound to the record that removes its key. An event
    // for another key, or for a key that was already removed, proves nothing.
    for target in [Some(vec![2]), None] {
        let other = LooseningEvidence::Event {
            event_id: [7; 16],
            kind: KEYLESS_DOWNGRADE_EVENT.into(),
            by_native_device: true,
            target,
        };
        let c = AccountPolicy::check_loosening(&keyed, &keyless, Some(&other));
        assert!(c.rejected.contains(&LoosenedField::SecurityMode));
    }
    let mut keyed_gone = keyed.clone();
    keyed_gone
        .security_keys
        .insert(vec![1], key_entry(Some(3), None));
    let mut keyless_again = keyless.clone();
    keyless_again
        .security_keys
        .insert(vec![1], key_entry(Some(3), None));
    let c = AccountPolicy::check_loosening(&keyed_gone, &keyless_again, Some(&down));
    assert_eq!(
        c.rejected,
        [LoosenedField::SecurityMode],
        "a replayed downgrade"
    );
    // keyless → keyed (a new key added, the old one stays removed) is a tightening.
    let mut upgraded = keyed_gone.clone();
    upgraded
        .security_keys
        .insert(vec![2], key_entry(None, None));
    assert!(!AccountPolicy::check_loosening(&keyless_again, &upgraded, None).alert);
    // Un-removing the old key instead is a rewritten key list, never proven.
    let c = AccountPolicy::check_loosening(&keyless, &keyed, None);
    assert_eq!(c.rejected, [LoosenedField::KeyListRewritten]);
}

// --- the revision chain (orchestrator decision 2026-11-25, IP-1 Q3) ----------------------------

fn remembered(p: &AccountPolicy) -> RememberedPolicy {
    RememberedPolicy {
        revision: p.revision.unwrap(),
        hash: p.record_hash(),
        values: p.clone(),
    }
}

#[test]
fn successor_chains_revision_and_hash() {
    let first = AccountPolicy::successor(None, &record(vec![("idle_lock_s", u(300))]));
    assert_eq!(first.revision, Some(1));
    assert_eq!(first.prev_hash, None);
    let second = AccountPolicy::successor(Some(&first), &record(vec![("idle_lock_s", u(120))]));
    assert_eq!(second.revision, Some(2));
    assert_eq!(second.prev_hash, Some(first.record_hash()));
    // The hash of a parsed record equals the hash of the record as written.
    let parsed = AccountPolicy::from_value(&second.to_value()).unwrap();
    assert_eq!(parsed.record_hash(), second.record_hash());
    // Remembered bytes round-trip.
    let r = remembered(&second);
    let back = RememberedPolicy::from_bytes(&r.to_bytes()).unwrap();
    assert_eq!((back.revision, back.hash), (r.revision, r.hash));
    assert_eq!(back.values.idle_lock_s, Some(120));
    assert_eq!(back.values.revision, Some(2));
    assert!(RememberedPolicy::from_bytes(&[0; 10]).is_err());
}

#[test]
fn check_update_rules() {
    let r1 = AccountPolicy::successor(None, &record(vec![("idle_lock_s", u(300))]));
    let mem = remembered(&r1);

    // A fresh device accepts the record and remembers it.
    let u0 = AccountPolicy::check_update(None, &r1, None);
    assert!(!u0.alert && u0.remember.as_ref().unwrap().revision == 1);

    // +1 with the right prev_hash, tighter: accepted.
    let r2 = AccountPolicy::successor(Some(&r1), &record(vec![("idle_lock_s", u(120))]));
    let up = AccountPolicy::check_update(Some(&mem), &r2, None);
    assert!(!up.alert, "{up:?}");
    assert_eq!(up.remember.unwrap().revision, 2);

    // +1 with another prev_hash: refused as a whole, remembered values kept.
    let mut forged = r2.clone();
    forged.prev_hash = Some([9; 32]);
    let forged = AccountPolicy::from_value(&forged.to_value()).unwrap();
    let up = AccountPolicy::check_update(Some(&mem), &forged, None);
    assert_eq!(up.chain_error, Some(PolicyChainError::PrevHashMismatch));
    assert!(up.alert && up.remember.is_none());
    assert_eq!(up.accepted.unwrap().idle_lock_s, Some(300));

    // Rollback and fork.
    let mem2 = remembered(&r2);
    let up = AccountPolicy::check_update(Some(&mem2), &r1, None);
    assert_eq!(up.chain_error, Some(PolicyChainError::Rollback));
    let mut other2 = AccountPolicy::successor(Some(&r1), &record(vec![("idle_lock_s", u(60))]));
    other2.revision = Some(2);
    let up = AccountPolicy::check_update(Some(&mem2), &other2, None);
    assert_eq!(up.chain_error, Some(PolicyChainError::Fork));
    // The same record again: unchanged, no alert.
    let up = AccountPolicy::check_update(Some(&mem2), &r2, None);
    assert!(!up.alert && up.remember.is_none());

    // No revision: refused.
    let up = AccountPolicy::check_update(Some(&mem), &record(vec![]), None);
    assert_eq!(up.chain_error, Some(PolicyChainError::NoRevision));

    // A gap is allowed, but a field looser than the remembered values needs evidence.
    let mut r5 = AccountPolicy::successor(Some(&r2), &record(vec![("idle_lock_s", u(900))]));
    r5.revision = Some(5);
    let up = AccountPolicy::check_update(Some(&mem2), &r5, None);
    assert!(up.alert && up.chain_error.is_none());
    assert_eq!(up.rejected, [LoosenedField::IdleLock]);
    assert_eq!(up.accepted.unwrap().idle_lock_s, Some(120));
    let rem = up.remember.unwrap();
    assert_eq!((rem.revision, rem.values.idle_lock_s), (5, Some(120)));
    // With evidence it is accepted.
    r5.loosened_by_action = Some([4; 16]);
    let ev = LooseningEvidence::Event {
        event_id: [4; 16],
        kind: POLICY_STEP_UP_EVENT.into(),
        by_native_device: true,
        target: Some(r5.params_hash().to_vec()),
    };
    let up = AccountPolicy::check_update(Some(&mem2), &r5, Some(&ev));
    assert!(!up.alert, "{up:?}");
    assert_eq!(up.accepted.unwrap().idle_lock_s, Some(900));
}

// --- the signed key list in the loosening check (IP-9 weakness 3, D97) --------------------------

fn key_entry(removed: Option<u64>, removed_evidence: Option<[u8; 16]>) -> KeyEntry {
    KeyEntry {
        public_key: vec![0xa5; 77],
        aaguid: [0x11; 16],
        added_at_ms: 2,
        added_by: [0x22; 16],
        removed_at_ms: removed,
        evidence: None,
        removed_evidence,
    }
}

fn keyed_with(keys: &[(u8, Option<u64>)]) -> AccountPolicy {
    let mut p = record(vec![("idle_lock_s", u(300))]);
    for (id, removed) in keys {
        p.security_keys.insert(vec![*id], key_entry(*removed, None));
    }
    p
}

#[test]
fn a_key_removal_needs_its_evidence() {
    let prev = keyed_with(&[(1, None), (2, None)]);
    let mut next = keyed_with(&[(1, None), (2, Some(9))]);
    next.security_keys
        .get_mut(&vec![2])
        .unwrap()
        .removed_evidence = Some([0xe2; 16]);
    assert_eq!(next.loosened_from(&prev), [LoosenedField::KeyRemoved]);
    assert_eq!(
        next.keys_removed_from(&prev)
            .into_iter()
            .collect::<Vec<_>>(),
        [vec![2u8]]
    );
    // Unproven: the alert is raised, and the removal is kept (the stricter side for trust).
    let c = AccountPolicy::check_loosening(&prev, &next, None);
    assert!(c.alert);
    assert_eq!(c.rejected, [LoosenedField::KeyRemoved]);
    assert_eq!(c.accepted.security_keys[&vec![2u8]].removed_at_ms, Some(9));
    assert!(LoosenedField::KeyRemoved.own_write_may_leave_unproven());
    // Proven (the entry's removal event verified by the caller): accepted, no alert.
    let proven: BTreeSet<Vec<u8>> = [vec![2u8]].into();
    let c = AccountPolicy::check_loosening_with(&prev, &next, None, &proven);
    assert!(!c.alert, "{:?}", c.rejected);
    // Evidence for another key proves nothing for this one.
    let other: BTreeSet<Vec<u8>> = [vec![1u8]].into();
    assert!(AccountPolicy::check_loosening_with(&prev, &next, None, &other).alert);
    // check_update carries the proofs through.
    let mem = RememberedPolicy {
        revision: 1,
        hash: [0; 32],
        values: prev.clone(),
    };
    let mut n2 = next.clone();
    n2.revision = Some(3);
    assert!(AccountPolicy::check_update(Some(&mem), &n2, None).alert);
    assert!(!AccountPolicy::check_update_with(Some(&mem), &n2, None, &proven).alert);
    // Adding a key is no loosening (trust comes from the chain, D88).
    let added = keyed_with(&[(1, None), (2, None), (3, None)]);
    assert!(added.loosened_from(&prev).is_empty());
}

#[test]
fn a_rewritten_key_list_is_never_proven() {
    let prev = keyed_with(&[(1, None), (2, Some(5))]);
    let all: BTreeSet<Vec<u8>> = [vec![1u8], vec![2u8]].into();
    // A removed key made active again.
    let back = keyed_with(&[(1, None), (2, None)]);
    let c = AccountPolicy::check_loosening_with(&prev, &back, None, &all);
    assert_eq!(c.rejected, [LoosenedField::KeyListRewritten]);
    assert_eq!(c.accepted.security_keys[&vec![2u8]].removed_at_ms, Some(5));
    assert!(!LoosenedField::KeyListRewritten.own_write_may_leave_unproven());
    // An entry dropped: it comes back, marked removed.
    let dropped = keyed_with(&[(2, Some(5))]);
    let c = AccountPolicy::check_loosening_with(&prev, &dropped, None, &all);
    assert!(c.rejected.contains(&LoosenedField::KeyListRewritten));
    let restored = &c.accepted.security_keys[&vec![1u8]];
    assert!(restored.removed_at_ms.is_some());
    assert_eq!(
        restored.public_key,
        prev.security_keys[&vec![1u8]].public_key
    );
    // Another public key under the same id: the old one is restored.
    let mut swapped = prev.clone();
    swapped
        .security_keys
        .get_mut(&vec![1u8])
        .unwrap()
        .public_key = vec![0x5a; 77];
    let c = AccountPolicy::check_loosening_with(&prev, &swapped, None, &all);
    assert_eq!(c.rejected, [LoosenedField::KeyListRewritten]);
    assert_eq!(c.accepted.security_keys, prev.security_keys);
    // A removal's evidence rewritten later.
    let mut re = prev.clone();
    re.security_keys
        .get_mut(&vec![2u8])
        .unwrap()
        .removed_evidence = Some([1; 16]);
    let c = AccountPolicy::check_loosening(&prev, &re, None);
    assert_eq!(c.rejected, [LoosenedField::KeyListRewritten]);
    assert_eq!(c.accepted.security_keys, prev.security_keys);
}

#[test]
fn removed_evidence_round_trips_and_is_hashed() {
    let mut p = keyed_with(&[(1, Some(9))]);
    p.security_keys
        .get_mut(&vec![1u8])
        .unwrap()
        .removed_evidence = Some([0xe2; 16]);
    let back = AccountPolicy::from_value(&p.to_value()).unwrap();
    assert_eq!(back.security_keys, p.security_keys);
    let mut q = p.clone();
    q.security_keys
        .get_mut(&vec![1u8])
        .unwrap()
        .removed_evidence = None;
    assert_ne!(p.record_hash(), q.record_hash());
}

/// D97 review F1: a stale downgrade event can't be replayed to a device that skipped revisions.
/// Real history: r1 keyed with K; r2 the downgrade (K removed, keyless); r3 K2 added (keyed again).
/// A device that remembers r1 gets r4: keyless, K removed, K2 still active, citing the r2 event.
#[test]
fn a_stale_downgrade_is_not_replayed_over_skipped_revisions() {
    let k = vec![1u8];
    let k2 = vec![2u8];
    let mut f1 = record(vec![("security_mode", t("keyed"))]);
    f1.security_keys.insert(k.clone(), key_entry(None, None));
    let r1 = AccountPolicy::successor(None, &f1);
    let mem = remembered(&r1);
    let down = LooseningEvidence::Event {
        event_id: [7; 16],
        kind: KEYLESS_DOWNGRADE_EVENT.into(),
        by_native_device: true,
        target: Some(k.clone()),
    };
    // r4 as the server forges it (r2, r3 skipped): K2 active, the account "keyless".
    let mut f4 = record(vec![("security_mode", t("keyless"))]);
    f4.security_keys.insert(k.clone(), key_entry(Some(9), None));
    f4.security_keys.insert(k2.clone(), key_entry(None, None));
    f4.loosened_by_action = Some([7; 16]);
    let mut r4 = AccountPolicy::successor(Some(&r1), &f4);
    r4.revision = Some(4);
    let u4 = AccountPolicy::check_update(Some(&mem), &r4, Some(&down));
    assert!(u4.alert);
    assert!(u4.rejected.contains(&LoosenedField::SecurityMode));
    assert_eq!(
        u4.accepted.unwrap().security_mode,
        Some(SecurityMode::Keyed)
    );
    // The same with K2 listed already removed but without a proof of that removal.
    let mut f4b = f4.clone();
    f4b.security_keys
        .insert(k2.clone(), key_entry(Some(8), None));
    let mut r4b = AccountPolicy::successor(Some(&r1), &f4b);
    r4b.revision = Some(4);
    let u = AccountPolicy::check_update(Some(&mem), &r4b, Some(&down));
    assert!(u.rejected.contains(&LoosenedField::SecurityMode), "{u:?}");
    assert_eq!(
        r4b.keys_newly_removed_from(&r1),
        BTreeSet::from([k.clone(), k2.clone()])
    );
    // With K2's removal proven (its own `key_remove` event checked by the caller), the record is
    // the keyless state a real history leaves, and the downgrade proves it.
    let u = AccountPolicy::check_update_with(
        Some(&mem),
        &r4b,
        Some(&down),
        &BTreeSet::from([k2.clone()]),
    );
    assert!(!u.alert, "{:?}", u.rejected);
    assert_eq!(
        u.accepted.unwrap().security_mode,
        Some(SecurityMode::Keyless)
    );
    // The honest next revision still passes: r2 right after r1.
    let mut f2 = record(vec![("security_mode", t("keyless"))]);
    f2.security_keys.insert(k.clone(), key_entry(Some(9), None));
    f2.loosened_by_action = Some([7; 16]);
    let r2 = AccountPolicy::successor(Some(&r1), &f2);
    assert!(!AccountPolicy::check_update(Some(&mem), &r2, Some(&down)).alert);
}

/// D97 review F4: the downgrade's last key carries the downgrade event as its `removed_evidence`,
/// so a device that skipped the downgrade record still vets a later record that cites something
/// else (here a keyless `policy` action) without an alert. Without that entry proof (what the
/// daemon wrote before F4) the same record alerts.
#[test]
fn a_device_that_skipped_the_downgrade_vets_a_later_record() {
    let k = vec![1u8];
    let mut f1 = record(vec![("security_mode", t("keyed")), ("idle_lock_s", u(300))]);
    f1.security_keys.insert(k.clone(), key_entry(None, None));
    let r1 = AccountPolicy::successor(None, &f1);
    let mem = remembered(&r1);
    // r2 (skipped here): the downgrade. r3: a keyless loosening by a `policy` action.
    let mut f3 = record(vec![
        ("security_mode", t("keyless")),
        ("idle_lock_s", u(600)),
    ]);
    f3.security_keys
        .insert(k.clone(), key_entry(Some(9), Some([7; 16])));
    f3.loosened_by_action = Some([6; 16]);
    let mut r3 = AccountPolicy::successor(Some(&r1), &f3);
    r3.revision = Some(3);
    let action = LooseningEvidence::Action {
        action_id: [6; 16],
        kind: "policy".into(),
        state: "finished".into(),
        params_hash: Some(r3.params_hash()),
    };
    let proven = BTreeSet::from([k.clone()]);
    // The entry's downgrade proof (verified by the caller): accepted quietly.
    let u = AccountPolicy::check_update_full(Some(&mem), &r3, Some(&action), &proven, Some(&k));
    assert!(!u.alert, "{:?}", u.rejected);
    let accepted = u.accepted.unwrap();
    assert_eq!(accepted.security_mode, Some(SecurityMode::Keyless));
    assert_eq!(accepted.idle_lock_s, Some(600));
    // Without it (the key removed, but not by a verified downgrade): the mode alerts.
    let u = AccountPolicy::check_update_with(Some(&mem), &r3, Some(&action), &proven);
    assert_eq!(u.rejected, [LoosenedField::SecurityMode]);
    // The entry proof is bound like the event (F1): another key still active refuses it, and an
    // entry proof the caller didn't verify proves nothing.
    let mut f3b = f3.clone();
    f3b.security_keys.insert(vec![2], key_entry(None, None));
    let mut r3b = AccountPolicy::successor(Some(&r1), &f3b);
    r3b.revision = Some(3);
    let u = AccountPolicy::check_update_full(Some(&mem), &r3b, None, &proven, Some(&k));
    assert!(u.rejected.contains(&LoosenedField::SecurityMode));
    let u = AccountPolicy::check_update_full(
        Some(&mem),
        &r3,
        Some(&action),
        &BTreeSet::new(),
        Some(&k),
    );
    assert!(u.rejected.contains(&LoosenedField::SecurityMode));
}
