//! `pvault-admin policy check FILE` (install-policy.md §8): `deploy/setup.sh` runs it before writing
//! anything. `FILE` is `/etc/password-vault/policy.toml`, the same shape as `server.toml`'s `[policy]`
//! table, parsed by the server's own code ([`pvault_server::policy`]), so the check and the server
//! agree by construction. Unknown keys and out-of-range values are refused with the key named.
//!
//! `pvault-admin policy anchor PROFILE` prints `client_anchor_sha256` (install-policy.md §4, §8) of
//! a deployment profile's `PVAULT_POLICY_*` lines, computed by pvault-core's own
//! [`CompiledPolicy`] exactly as a client build does, so the
//! installer needn't recompute it (D90, from IP-3).

use pvault_core::policy::CompiledPolicy;
use pvault_core::policy::profile::POLICY_PREFIX;

use crate::AdminResult;

/// Checks policy text; on success the resolved policy, one `key = value` line each.
pub fn check(text: &str) -> AdminResult<String> {
    let p = pvault_server::policy::ServerPolicyConfig::from_policy_toml(text)
        .map_err(|e| format!("policy: {e}"))?;
    Ok(p.resolved_lines().join("\n"))
}

/// `KEY=value` from profile text as the client build reads it (pvault-core's `build.rs`): the last
/// non-empty value wins; `#` lines are comments.
fn lookup(text: &str, key: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim().to_owned())
        .rfind(|v| !v.is_empty())
}

/// The client anchor hash (lower-case hex) of a deployment profile's text. Only the file counts:
/// unlike a client build, no `PVAULT_POLICY_*` environment variable is read.
pub fn anchor(profile: &str) -> AdminResult<String> {
    let present: Vec<&str> = profile
        .lines()
        .filter_map(|l| l.trim().split_once('=').map(|(k, _)| k.trim()))
        .filter(|k| k.starts_with(POLICY_PREFIX))
        .collect();
    let p = CompiledPolicy::from_profile(|k| lookup(profile, k), present)
        .map_err(|e| format!("profile: {e}"))?;
    Ok(p.anchor_sha256_hex())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_is_core_s_hash_of_the_profile() {
        let strict = CompiledPolicy::STRICT.anchor_sha256_hex();
        assert_eq!(anchor("").unwrap(), strict);
        assert_eq!(
            anchor("PVAULT_SERVER_HOST=vault.example.com\n# PVAULT_POLICY_PIN_MIN=8\n").unwrap(),
            strict
        );
        let six = anchor("PVAULT_POLICY_PIN_MIN=4\nPVAULT_POLICY_PIN_MIN=6\n").unwrap();
        assert_ne!(six, strict);
        assert_eq!(six, anchor("PVAULT_POLICY_PIN_MIN=6").unwrap());
        assert_eq!(six.len(), 64);
        assert!(
            anchor("PVAULT_POLICY_NOPE=on")
                .unwrap_err()
                .contains("PVAULT_POLICY_NOPE")
        );
        assert!(anchor("PVAULT_POLICY_PIN_MIN=abc").is_err());
    }

    /// D90 (from IP-3): the Android attestation keys are printed, and an unset optional key is a
    /// comment, never `""`.
    #[test]
    fn android_keys_and_unset_keys_print_properly() {
        let out = check("").unwrap();
        assert!(out.contains("# webauthn.without_mds: not set"), "{out}");
        assert!(!out.contains("without_mds = \"\""), "{out}");
        assert!(
            out.contains("# attestation.android_package: not set"),
            "{out}"
        );
        assert!(
            out.contains("attestation.android_cert_sha256 = []"),
            "{out}"
        );
        let digest = "AB".repeat(32);
        let src = format!(
            "[webauthn]\nwithout_mds = \"refuse\"\n[attestation]\nandroid_package = \"dev.example.pvault\"\n\
             android_cert_sha256 = [\"{digest}\"]\n"
        );
        let out = check(&src).unwrap();
        assert!(out.contains("webauthn.without_mds = \"refuse\""), "{out}");
        assert!(
            out.contains("attestation.android_package = \"dev.example.pvault\""),
            "{out}"
        );
        let lower = "ab".repeat(32);
        assert!(
            out.contains(&format!("attestation.android_cert_sha256 = [\"{lower}\"]")),
            "{out}"
        );
    }

    #[test]
    fn strict_and_refusals() {
        let out = check("").unwrap();
        assert!(out.contains("accounts.min_security_keys = 2"));
        assert!(out.contains("recovery.cooldown = \"1d\""));
        assert!(out.contains("gate.mode = \"tailscale\""));
        let e = check("[recovery]\ncooldown = \"10m\"").unwrap_err();
        assert!(e.contains("recovery.cooldown"), "{e}");
        assert!(check("[bogus]\nx = 1").is_err());
    }

    #[test]
    fn resolved_output_parses_back_to_the_same_policy() {
        let src = "preset = \"balanced\"\n[accounts]\nmin_security_keys = 1\n[recovery]\ncooldown = \"12h\"\n\
                   [gate]\nmode = \"none\"\nsources = [\"10.8.0.0/24\"]\n";
        let a = pvault_server::policy::ServerPolicyConfig::from_policy_toml(src).unwrap();
        let out = check(src).unwrap();
        assert!(out.contains("recovery.cooldown = \"12h\""));
        assert!(out.contains("gate.sources = [\"10.8.0.0/24\"]"));
        assert!(out.contains("sessions.peer_binding = \"prefix\""));
        assert_eq!(a.recovery_cooldown_s, 12 * 3600);
    }
}
