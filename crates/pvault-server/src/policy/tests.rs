use super::*;

fn parse(t: &str) -> Result<ServerPolicyConfig, PolicyError> {
    ServerPolicyConfig::from_policy_toml(t)
}

#[test]
fn empty_file_is_strict() {
    let p = parse("").unwrap();
    assert!(p.present);
    let mut strict = ServerPolicyConfig::STRICT;
    strict.present = true;
    strict.preset = "strict".into();
    assert_eq!(p, strict);
    assert!(!p.keyless_allowed());
    assert_eq!(p.keyed_min_keys(), 2);
}

#[test]
fn strict_meta_matches_today() {
    let m = ServerPolicyConfig::STRICT.meta();
    assert_eq!(m.preset.as_deref(), Some("strict"));
    assert_eq!(m.min_security_keys, Some(2));
    assert_eq!(m.keyless_allowed, Some(false));
    assert_eq!(m.stepup_validity_s, Some(300));
    assert_eq!(m.recovery_cooldown_s, Some(86_400));
    assert_eq!(m.recovery_claim_window_s, Some(259_200));
    assert_eq!(m.web_session_s, Some(43_200));
    assert_eq!(m.mp_max_age_s_max, Some(14 * 86_400));
    assert_eq!(m.gate.as_deref(), Some("tailscale"));
    assert_eq!(m.features.web_viewer, Some(true));
}

#[test]
fn ranges_are_checked_with_the_key_named() {
    for (t, key) in [
        (
            "[accounts]\nmin_security_keys = 6",
            "accounts.min_security_keys",
        ),
        ("[stepup]\nvalidity = \"16m\"", "stepup.validity"),
        ("[stepup]\nvalidity = \"30s\"", "stepup.validity"),
        ("[recovery]\ncooldown = \"30m\"", "recovery.cooldown"),
        (
            "[recovery]\nclaim_window = \"15d\"",
            "recovery.claim_window",
        ),
        ("[recovery]\nmax_failures = 0", "recovery.max_failures"),
        ("[sessions]\nweb_max = \"25h\"", "sessions.web_max"),
        ("[keyless]\ndelay_min = \"2d\"", "keyless.delay_min"),
        (
            "[keyless]\ndelay_default = \"30m\"",
            "keyless.delay_default",
        ),
        ("[devices]\nmax = 101", "devices.max"),
        ("[audit]\nretention = \"30d\"", "audit.retention"),
        (
            "[vaults]\ntrash_days_default = 0",
            "vaults.trash_days_default",
        ),
        (
            "[vaults]\ntrash_days_default = 60",
            "vaults.trash_days_default",
        ),
        ("[kdf]\nnew_account = \"128,3\"", "kdf.new_account"),
        (
            "[quotas]\nitems_per_vault = 30000",
            "quotas.items_per_vault",
        ),
        ("[paste]\nmax_lifetime = \"12h\"", "paste.max_lifetime"),
        ("[webauthn]\nmds_refresh = \"8d\"", "webauthn.mds_refresh"),
        ("[kdf]\nnew_account = \"32,3\"", "kdf.new_account"),
        ("[accounts]\nmp_max_age = \"31d\"", "accounts.mp_max_age"),
    ] {
        let e = parse(t).unwrap_err();
        assert_eq!(e.key, key, "{t}");
    }
}

#[test]
fn unknown_keys_and_words_are_refused() {
    assert!(parse("[accounts]\nmin_keys = 2").is_err());
    assert!(parse("[nonsense]\nx = 1").is_err());
    assert_eq!(
        parse("[webauthn]\nauthenticators = \"any\"")
            .unwrap_err()
            .key,
        "webauthn.authenticators"
    );
    assert_eq!(parse("preset = \"loose\"").unwrap_err().key, "preset");
    assert_eq!(
        parse("[alerts.events]\nno_such_event = \"off\"")
            .unwrap_err()
            .key,
        "alerts.events"
    );
}

#[test]
fn loosened_values_are_resolved() {
    let p = parse(
        "preset = \"relaxed\"\n[accounts]\nmin_security_keys = 1\n[recovery]\ncooldown = \"1h\"\n\
         max_failures = 10\n[stepup]\nvalidity = \"15m\"\n[sessions]\nweb_max = \"24h\"\n\
         [paste]\nmax_lifetime = \"never\"\n[features]\nhibp = false\n",
    )
    .unwrap();
    assert_eq!(p.preset, "relaxed");
    assert_eq!(p.min_security_keys, 1);
    assert_eq!(p.recovery_cooldown_s, 3600);
    assert_eq!(p.recovery_max_failures, 10);
    assert_eq!(p.stepup_validity_s, 900);
    assert_eq!(p.web_session_s, 86_400);
    assert_eq!(p.paste_max_lifetime_s, None);
    assert!(!p.feature_hibp);
    assert_eq!(p.meta().features.hibp, Some(false));
}

#[test]
fn gate_modes_and_binding() {
    let p = parse("[gate]\nmode = \"none\"\nsources = [\"10.8.0.0/24\", \"fd00::/48\"]").unwrap();
    assert_eq!(p.gate_mode, GateMode::None);
    assert_eq!(p.peer_binding, PeerBinding::Prefix);
    assert_eq!(p.gate_sources.len(), 2);
    let p = parse("[gate]\nmode = \"none\"\n[sessions]\npeer_binding = \"off\"").unwrap();
    assert_eq!(p.peer_binding, PeerBinding::Off);
    assert_eq!(
        parse("[sessions]\npeer_binding = \"exact\"")
            .unwrap_err()
            .key,
        "sessions.peer_binding"
    );
    assert_eq!(
        parse("[gate]\nsources = [\"10.0.0.0/8\"]").unwrap_err().key,
        "gate.sources"
    );
    assert_eq!(
        parse("[gate]\nmode = \"none\"\nsources = [\"10.0.0.1/8\"]")
            .unwrap_err()
            .key,
        "gate.sources"
    );
    assert_eq!(
        parse("[gate]\nmode = \"none\"\n[gate.tailscale]\nlogins = [\"a@example.com\"]")
            .unwrap_err()
            .key,
        "gate.tailscale.logins"
    );
}

#[test]
fn keyless_cross_checks() {
    // Gate none with empty sources and min keys 0 is refused (D86, crypto §26.4).
    assert_eq!(
        parse("[accounts]\nmin_security_keys = 0\n[gate]\nmode = \"none\"")
            .unwrap_err()
            .key,
        "accounts.min_security_keys"
    );
    assert!(
        parse(
            "[accounts]\nmin_security_keys = 0\n[gate]\nmode = \"none\"\nsources = [\"10.0.0.0/8\"]"
        )
        .is_ok()
    );
    // D90 (from IP-3): sources that together cover all of IPv4 or all of IPv6 count as empty, as
    // in the installer's `pol_sources_open` (deploy/tests/policy-test.sh's open-* cases).
    let keyless = |sources: &str| {
        parse(&format!(
            "[accounts]\nmin_security_keys = 0\n[gate]\nmode = \"none\"\nsources = [{sources}]"
        ))
    };
    for open in [
        r#""0.0.0.0/0""#,
        r#""10.8.0.21/32", "::/0""#,
        r#""0.0.0.0/1", "128.0.0.0/1""#,
        r#""::/1", "8000::/1""#,
        r#""0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1", "10.0.0.0/8""#,
    ] {
        assert_eq!(
            keyless(open).unwrap_err().key,
            "accounts.min_security_keys",
            "{open}"
        );
    }
    for closed in [
        r#""0.0.0.0/1", "128.0.0.0/2""#,
        r#""0.0.0.0/1", "::/1""#,
        r#""10.8.0.21/32", "fd00::/8""#,
        r#""255.255.255.255/32""#,
    ] {
        assert!(keyless(closed).is_ok(), "{closed}");
    }
    // No alert channel with keyless accounts is refused (install-policy §3.8).
    assert_eq!(
        parse("[accounts]\nmin_security_keys = 0\n[alerts]\nchannel = \"none\"")
            .unwrap_err()
            .key,
        "accounts.min_security_keys"
    );
    let p = parse("[accounts]\nmin_security_keys = 0").unwrap();
    assert!(p.keyless_allowed());
    assert_eq!(p.keyed_min_keys(), 1);
}

#[test]
fn always_on_events_stay_on() {
    assert!(parse("[alerts.events]\nrecovery_started = \"off\"").is_err());
    assert!(parse("[alerts.events]\naction_started = \"normal\"").is_err());
    let p = parse("[alerts.events]\nsignup = \"off\"\nkey_added = \"high\"").unwrap();
    assert_eq!(p.event_setting("signup"), Some(EventSetting::Off));
    assert_eq!(p.event_setting("key_added"), Some(EventSetting::High));
    assert_eq!(p.event_setting("mp_changed"), None);
    assert!(parse("[alerts]\nchannel = \"ntfy\"").is_err());
}

#[test]
fn cidr_and_peer_keys() {
    let c = Cidr::parse("192.168.10.0/24").unwrap();
    assert!(c.contains("192.168.10.77".parse().unwrap()));
    assert!(!c.contains("192.168.11.1".parse().unwrap()));
    assert!(c.contains("::ffff:192.168.10.1".parse().unwrap()));
    let c6 = Cidr::parse("2001:db8:1::/48").unwrap();
    assert!(c6.contains("2001:db8:1:2::5".parse().unwrap()));
    assert!(!c6.contains("2001:db8:2::5".parse().unwrap()));
    assert!(
        Cidr::parse("0.0.0.0/0")
            .unwrap()
            .contains("8.8.8.8".parse().unwrap())
    );
    assert!(Cidr::parse("10.0.0.0/33").is_none());
    assert!(Cidr::parse("10.0.0.0/ 8").is_none());
    assert_eq!(peer_prefix("198.51.100.7".parse().unwrap()), "198.51.100.7");
    assert_eq!(
        peer_prefix("2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap()),
        "2001:db8:1:2::/64"
    );
    assert_eq!(
        peer_prefix("::ffff:198.51.100.7".parse().unwrap()),
        "198.51.100.7"
    );
}

#[test]
fn every_alert_has_a_distinct_event_name() {
    use crate::routes::misc::push::Alert;
    let mut names: Vec<_> = Alert::ALL.iter().map(|a| a.event_name()).collect();
    let n = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), n);
    assert!(Alert::is_event_name("webauthn_failures"));
    assert!(Alert::is_event_name("keyless_downgrade"));
}
