//! Generator properties through the public API: draw order with a fixed RNG, uniformity, and that the
//! `MP` generator's output always meets the D33 strength rule.

use pvault_core::generator::{
    PageHints, PassphraseOptions, PasswordRules, ResolvedPolicy, Separator, generate_passphrase,
    generate_password, resolve_policy, uniform_index,
};
use pvault_core::rng::{FixedRng, OsRng};
use pvault_core::strength::check_master_password;

fn be(x: u32) -> Vec<u8> {
    x.to_be_bytes().to_vec()
}

#[test]
fn password_draw_order_is_documented_order() {
    // Policy: pool "0123456789" (digits only), 24 characters (10^24 ≈ 2^79.7, above the floor).
    let rules = PasswordRules::parse("required: digit").unwrap();
    let p = resolve_policy(Some(&rules), None, None).unwrap();
    assert_eq!(p.length(), 24);
    assert_eq!(p.pool().as_bytes(), b"0123456789");
    // n = 10: limit = 10 · ⌊2^32/10⌋ = 4294967290, so 4294967290..=u32::MAX are rejected.
    let mut entries = vec![be(u32::MAX), be(4_294_967_290), be(13)];
    entries.extend((1..24).map(be));
    let mut rng = FixedRng::strict(entries);
    let g = generate_password(&mut rng, &p).unwrap();
    assert_eq!(g.secret.expose_secret(), "312345678901234567890123");
    assert!(rng.is_exhausted());
}

#[test]
fn uniform_index_is_roughly_uniform() {
    // Chi-square over 7 buckets, 70,000 draws: 6 degrees of freedom, p = 1e-6 critical value ≈ 35.9.
    let n = 7u32;
    let draws = 70_000u32;
    let mut counts = [0u32; 7];
    for _ in 0..draws {
        counts[uniform_index(&mut OsRng, n).unwrap() as usize] += 1;
    }
    let expected = f64::from(draws) / f64::from(n);
    let chi: f64 = counts
        .iter()
        .map(|&c| (f64::from(c) - expected).powi(2) / expected)
        .sum();
    assert!(chi < 35.9, "chi-square {chi}: {counts:?}");
}

#[test]
fn generated_master_passphrases_always_pass_d33() {
    for _ in 0..200 {
        let g = generate_passphrase(&mut OsRng, &PassphraseOptions::default()).unwrap();
        let s = check_master_password(&g.secret, &[]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.diceware_words, 7);
    }
    for sep in [Separator::Hyphen, Separator::Dot, Separator::Underscore] {
        let o = PassphraseOptions {
            separator: sep,
            ..PassphraseOptions::default()
        };
        let g = generate_passphrase(&mut OsRng, &o).unwrap();
        assert!(check_master_password(&g.secret, &[]).is_ok());
    }
    // Six words never do.
    let six = PassphraseOptions {
        words: 6,
        ..PassphraseOptions::default()
    };
    for _ in 0..20 {
        let g = generate_passphrase(&mut OsRng, &six).unwrap();
        assert!(check_master_password(&g.secret, &[]).is_err());
    }
}

#[test]
fn site_policies_are_respected() {
    let page = PageHints {
        passwordrules: Some(
            "required: upper; required: digit; required: [-_]; allowed: lower; max-consecutive: 2; \
             maxlength: 20"
                .into(),
        ),
        ..PageHints::default()
    };
    let p = resolve_policy(None, Some(&page), None).unwrap();
    assert_eq!(p.length(), 20);
    for _ in 0..200 {
        let g = generate_password(&mut OsRng, &p).unwrap();
        let s = g.secret.expose_secret().as_bytes();
        assert_eq!(s.len(), 20);
        assert!(s.iter().any(u8::is_ascii_uppercase));
        assert!(s.iter().any(u8::is_ascii_digit));
        assert!(s.iter().any(|b| *b == b'-' || *b == b'_'));
        assert!(
            s.iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        );
        assert!(s.windows(3).all(|w| !(w[0] == w[1] && w[1] == w[2])));
        assert!(g.entropy_bits >= 64.0);
    }
    let d = ResolvedPolicy::default_policy();
    let g = generate_password(&mut OsRng, &d).unwrap();
    assert_eq!(g.secret.expose_secret().len(), 24);
}
