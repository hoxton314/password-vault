//! The MDS BLOB payload (FIDO MDS v3.1 §3.1.6, Metadata Statement v3.1 §4) parsed into the fields
//! api.md §20.1 needs, and the §20.1 rules per AAGUID.
//!
//! Parsing is tolerant by design (api.md §20.2, research/fido-mds3.md §5): every field is optional,
//! unknown fields are ignored, an unknown `status` string is kept as [`Status::Other`], status reports
//! stay a list in BLOB order, and an entry that doesn't parse is skipped (counted) instead of failing
//! the whole BLOB. Only `no`, `nextUpdate` and the `entries` array are required.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

/// One `AuthenticatorStatus` (MDS v3.1 §3.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// `NOT_FIDO_CERTIFIED`.
    NotFidoCertified,
    /// The legacy bare `FIDO_CERTIFIED` (does **not** count as L1, api.md §20.1 rule 2).
    FidoCertified,
    /// `FIDO_CERTIFIED_L1` … `FIDO_CERTIFIED_L3plus`.
    Certified(Level),
    /// `USER_VERIFICATION_BYPASS`.
    UserVerificationBypass,
    /// `ATTESTATION_KEY_COMPROMISE`.
    AttestationKeyCompromise,
    /// `USER_KEY_REMOTE_COMPROMISE`.
    UserKeyRemoteCompromise,
    /// `USER_KEY_PHYSICAL_COMPROMISE`.
    UserKeyPhysicalCompromise,
    /// `REVOKED`.
    Revoked,
    /// Anything else (`UPDATE_AVAILABLE`, `SELF_ASSERTION_SUBMITTED`, `FIPS140_*`, future values).
    Other(String),
}

impl Status {
    /// Parses a status string; never fails.
    pub fn parse(s: &str) -> Self {
        match s {
            "NOT_FIDO_CERTIFIED" => Self::NotFidoCertified,
            "FIDO_CERTIFIED" => Self::FidoCertified,
            "USER_VERIFICATION_BYPASS" => Self::UserVerificationBypass,
            "ATTESTATION_KEY_COMPROMISE" => Self::AttestationKeyCompromise,
            "USER_KEY_REMOTE_COMPROMISE" => Self::UserKeyRemoteCompromise,
            "USER_KEY_PHYSICAL_COMPROMISE" => Self::UserKeyPhysicalCompromise,
            "REVOKED" => Self::Revoked,
            other => match Level::from_status(other) {
                Some(l) => Self::Certified(l),
                None => Self::Other(other.to_owned()),
            },
        }
    }

    /// api.md §20.1 rule 3: a compromise or `REVOKED` report (whatever its date or version).
    pub fn is_compromise(&self) -> bool {
        matches!(
            self,
            Self::UserVerificationBypass
                | Self::AttestationKeyCompromise
                | Self::UserKeyRemoteCompromise
                | Self::UserKeyPhysicalCompromise
                | Self::Revoked
        )
    }

    /// The status string as FIDO writes it.
    pub fn as_str(&self) -> &str {
        match self {
            Self::NotFidoCertified => "NOT_FIDO_CERTIFIED",
            Self::FidoCertified => "FIDO_CERTIFIED",
            Self::Certified(l) => l.status(),
            Self::UserVerificationBypass => "USER_VERIFICATION_BYPASS",
            Self::AttestationKeyCompromise => "ATTESTATION_KEY_COMPROMISE",
            Self::UserKeyRemoteCompromise => "USER_KEY_REMOTE_COMPROMISE",
            Self::UserKeyPhysicalCompromise => "USER_KEY_PHYSICAL_COMPROMISE",
            Self::Revoked => "REVOKED",
            Self::Other(s) => s,
        }
    }
}

/// A FIDO certification level, ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// `FIDO_CERTIFIED_L1`.
    L1,
    /// `FIDO_CERTIFIED_L1plus`.
    L1plus,
    /// `FIDO_CERTIFIED_L2`.
    L2,
    /// `FIDO_CERTIFIED_L2plus`.
    L2plus,
    /// `FIDO_CERTIFIED_L3`.
    L3,
    /// `FIDO_CERTIFIED_L3plus`.
    L3plus,
}

impl Level {
    fn from_status(s: &str) -> Option<Self> {
        Some(match s {
            "FIDO_CERTIFIED_L1" => Self::L1,
            "FIDO_CERTIFIED_L1plus" => Self::L1plus,
            "FIDO_CERTIFIED_L2" => Self::L2,
            "FIDO_CERTIFIED_L2plus" => Self::L2plus,
            "FIDO_CERTIFIED_L3" => Self::L3,
            "FIDO_CERTIFIED_L3plus" => Self::L3plus,
            _ => return None,
        })
    }

    const fn status(self) -> &'static str {
        match self {
            Self::L1 => "FIDO_CERTIFIED_L1",
            Self::L1plus => "FIDO_CERTIFIED_L1plus",
            Self::L2 => "FIDO_CERTIFIED_L2",
            Self::L2plus => "FIDO_CERTIFIED_L2plus",
            Self::L3 => "FIDO_CERTIFIED_L3",
            Self::L3plus => "FIDO_CERTIFIED_L3plus",
        }
    }

    /// The short form stored and sent (`webauthn_credentials.cert_level`, api.md §20.4).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L1 => "L1",
            Self::L1plus => "L1plus",
            Self::L2 => "L2",
            Self::L2plus => "L2plus",
            Self::L3 => "L3",
            Self::L3plus => "L3plus",
        }
    }
}

/// One FIDO2 entry, reduced to what §20.1 reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The AAGUID, 16 bytes.
    pub aaguid: [u8; 16],
    /// `metadataStatement.description`.
    pub description: String,
    /// `attestationRootCertificates`, DER.
    pub roots: Vec<Vec<u8>>,
    /// `statusReports` in BLOB order.
    pub statuses: Vec<Status>,
    /// Some `userVerificationDetails` combination has a method other than `none` and
    /// `presence_internal`.
    pub uv_method: bool,
    /// `authenticatorGetInfo.options` has `clientPin` or `uv` present (presence, not value).
    pub uv_option: bool,
    /// `multiDeviceCredentialSupport` absent or `unsupported`.
    pub single_device: bool,
    /// `keyProtection` contains `hardware` or `secure_element`.
    pub hardware: bool,
}

impl Entry {
    /// The highest certification level among the reports (`None` = none of L1…L3plus).
    pub fn level(&self) -> Option<Level> {
        self.statuses
            .iter()
            .filter_map(|s| match s {
                Status::Certified(l) => Some(*l),
                _ => None,
            })
            .max()
    }

    /// The first compromise or `REVOKED` report, if any (api.md §20.1 rule 3, §20.3 flag).
    pub fn compromise(&self) -> Option<&Status> {
        self.statuses.iter().find(|s| s.is_compromise())
    }
}

/// The verified BLOB's payload, reduced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    /// `no`.
    pub no: u64,
    /// `nextUpdate` (`YYYY-MM-DD`).
    pub next_update: String,
    /// FIDO2 entries (with an AAGUID) by AAGUID.
    pub entries: BTreeMap<[u8; 16], Entry>,
    /// Entries that didn't parse and were skipped.
    pub skipped: usize,
}

#[derive(Deserialize)]
struct RawPayload {
    no: u64,
    #[serde(rename = "nextUpdate")]
    next_update: String,
    entries: Vec<Value>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawEntry {
    aaguid: Option<String>,
    #[serde(rename = "metadataStatement")]
    statement: Option<RawStatement>,
    #[serde(rename = "statusReports")]
    status_reports: Vec<RawStatus>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawStatus {
    status: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawStatement {
    description: Option<String>,
    #[serde(rename = "attestationRootCertificates")]
    attestation_root_certificates: Vec<String>,
    #[serde(rename = "userVerificationDetails")]
    user_verification_details: Vec<Vec<RawUv>>,
    #[serde(rename = "authenticatorGetInfo")]
    authenticator_get_info: Option<RawGetInfo>,
    #[serde(rename = "keyProtection")]
    key_protection: Vec<String>,
    #[serde(rename = "multiDeviceCredentialSupport")]
    multi_device_credential_support: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawUv {
    #[serde(rename = "userVerificationMethod")]
    user_verification_method: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawGetInfo {
    options: BTreeMap<String, Value>,
}

/// A payload that can't be used at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadError;

/// Parses the JWS payload (JSON) of a BLOB whose signature was verified.
pub fn parse_payload(json: &[u8]) -> Result<Payload, PayloadError> {
    let raw: RawPayload = serde_json::from_slice(json).map_err(|_| PayloadError)?;
    let mut entries = BTreeMap::new();
    let mut skipped = 0;
    for v in raw.entries {
        let Ok(e) = serde_json::from_value::<RawEntry>(v) else {
            skipped += 1;
            continue;
        };
        // FIDO2 entries only (they carry an AAGUID); U2F/UAF entries are ignored.
        let Some(aaguid) = e.aaguid.as_deref().and_then(parse_aaguid) else {
            continue;
        };
        let Some(st) = e.statement else {
            skipped += 1;
            continue;
        };
        let roots: Option<Vec<Vec<u8>>> = st
            .attestation_root_certificates
            .iter()
            .map(|c| {
                data_encoding::BASE64
                    .decode(c.as_bytes())
                    .ok()
                    .filter(|d| !d.is_empty())
            })
            .collect();
        let Some(roots) = roots else {
            skipped += 1;
            continue;
        };
        let uv_method = st.user_verification_details.iter().any(|combo| {
            combo.iter().any(|m| {
                !matches!(
                    m.user_verification_method.as_str(),
                    "none" | "presence_internal" | ""
                )
            })
        });
        let uv_option = st
            .authenticator_get_info
            .as_ref()
            .is_some_and(|g| g.options.contains_key("clientPin") || g.options.contains_key("uv"));
        let single_device = matches!(
            st.multi_device_credential_support.as_deref(),
            None | Some("unsupported")
        );
        let hardware = st
            .key_protection
            .iter()
            .any(|k| k == "hardware" || k == "secure_element");
        entries.insert(
            aaguid,
            Entry {
                aaguid,
                description: st.description.unwrap_or_default(),
                roots,
                statuses: e
                    .status_reports
                    .iter()
                    .map(|s| Status::parse(&s.status))
                    .collect(),
                uv_method,
                uv_option,
                single_device,
                hardware,
            },
        );
    }
    Ok(Payload {
        no: raw.no,
        next_update: raw.next_update,
        entries,
        skipped,
    })
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (or 32 hex digits) → 16 bytes.
pub fn parse_aaguid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || (s.len() != 32 && s.len() != 36) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The `details.reason` of a refused registration (api.md §20.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Rules 1, 6, 7: no entry, no roots, not hardware, not on the YubiKey list.
    NotAllowed,
    /// Rule 2.
    NotCertified,
    /// Rule 3.
    Compromised,
    /// Rule 4.
    UvMissing,
    /// Rule 5.
    Synced,
}

impl Refusal {
    /// The wire reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAllowed => "not_allowed_authenticator",
            Self::NotCertified => "not_certified",
            Self::Compromised => "compromised_model",
            Self::UvMissing => "uv_missing",
            Self::Synced => "synced_credential",
        }
    }
}

/// The policy a registration is judged under (`policy.webauthn.authenticators`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Criteria {
    /// The minimum level: L1 (`mds_l1`) or L2 (`mds_l2`, `yubikey` keeps L1).
    pub min_level: Level,
    /// Rule 7: only D58's YubiKey AAGUIDs.
    pub yubikey_only: bool,
}

impl Criteria {
    /// From the configured option.
    pub fn from_policy(a: crate::policy::Authenticators) -> Self {
        use crate::policy::Authenticators as A;
        match a {
            A::MdsL1 => Self {
                min_level: Level::L1,
                yubikey_only: false,
            },
            A::MdsL2 => Self {
                min_level: Level::L2,
                yubikey_only: false,
            },
            A::Yubikey => Self {
                min_level: Level::L1,
                yubikey_only: true,
            },
        }
    }

    /// api.md §20.1 rules 2–7 for one entry (rule 1's chain is the attestation check itself, against
    /// the roots of accepted entries only). Rules are checked in table order.
    pub fn judge(&self, e: &Entry) -> Result<Level, Refusal> {
        if e.roots.is_empty() {
            return Err(Refusal::NotAllowed);
        }
        let level = e.level().ok_or(Refusal::NotCertified)?;
        if level < self.min_level {
            return Err(Refusal::NotCertified);
        }
        if e.compromise().is_some() {
            return Err(Refusal::Compromised);
        }
        if !(e.uv_method && e.uv_option) {
            return Err(Refusal::UvMissing);
        }
        if !e.single_device {
            return Err(Refusal::Synced);
        }
        if !e.hardware {
            return Err(Refusal::NotAllowed);
        }
        if self.yubikey_only && !is_yubikey(&e.aaguid) {
            return Err(Refusal::NotAllowed);
        }
        Ok(level)
    }
}

fn is_yubikey(aaguid: &[u8; 16]) -> bool {
    let s = uuid_string(aaguid);
    super::super::yubikey::model(&s).is_some()
}

/// The hyphenated lower-case form of an AAGUID.
pub fn uuid_string(a: &[u8; 16]) -> String {
    let h: String = a.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(statuses: &[&str]) -> Entry {
        Entry {
            aaguid: [1; 16],
            description: "Test Key".into(),
            roots: vec![vec![0x30, 0x00]],
            statuses: statuses.iter().map(|s| Status::parse(s)).collect(),
            uv_method: true,
            uv_option: true,
            single_device: true,
            hardware: true,
        }
    }

    const L1: Criteria = Criteria {
        min_level: Level::L1,
        yubikey_only: false,
    };
    const L2: Criteria = Criteria {
        min_level: Level::L2,
        yubikey_only: false,
    };

    #[test]
    fn statuses_parse_and_unknown_is_kept() {
        assert_eq!(
            Status::parse("FIDO_CERTIFIED_L2plus"),
            Status::Certified(Level::L2plus)
        );
        assert_eq!(
            Status::parse("FIPS140_CERTIFIED_L2"),
            Status::Other("FIPS140_CERTIFIED_L2".into())
        );
        assert!(Status::parse("REVOKED").is_compromise());
        assert!(!Status::parse("UPDATE_AVAILABLE").is_compromise());
        assert_eq!(Status::parse("SOMETHING_NEW").as_str(), "SOMETHING_NEW");
    }

    #[test]
    fn rules_in_table_order() {
        assert_eq!(L1.judge(&entry(&["FIDO_CERTIFIED_L1"])), Ok(Level::L1));
        assert_eq!(
            L2.judge(&entry(&["FIDO_CERTIFIED_L1"])),
            Err(Refusal::NotCertified)
        );
        assert_eq!(
            L2.judge(&entry(&["FIDO_CERTIFIED_L3plus"])),
            Ok(Level::L3plus)
        );
        // The legacy bare FIDO_CERTIFIED doesn't count (rule 2).
        assert_eq!(
            L1.judge(&entry(&["FIDO_CERTIFIED"])),
            Err(Refusal::NotCertified)
        );
        assert_eq!(
            L1.judge(&entry(&["NOT_FIDO_CERTIFIED", "FIDO_CERTIFIED"])),
            Err(Refusal::NotCertified)
        );
        // A compromise anywhere in the history refuses, even with a later update (rule 3).
        assert_eq!(
            L1.judge(&entry(&[
                "FIDO_CERTIFIED_L1",
                "USER_VERIFICATION_BYPASS",
                "UPDATE_AVAILABLE"
            ])),
            Err(Refusal::Compromised)
        );
        assert_eq!(
            L1.judge(&entry(&["FIDO_CERTIFIED_L2", "REVOKED"])),
            Err(Refusal::Compromised)
        );
        let mut e = entry(&["FIDO_CERTIFIED_L1"]);
        e.uv_option = false;
        assert_eq!(L1.judge(&e), Err(Refusal::UvMissing));
        let mut e = entry(&["FIDO_CERTIFIED_L1"]);
        e.uv_method = false;
        assert_eq!(L1.judge(&e), Err(Refusal::UvMissing));
        let mut e = entry(&["FIDO_CERTIFIED_L1"]);
        e.single_device = false;
        assert_eq!(L1.judge(&e), Err(Refusal::Synced));
        let mut e = entry(&["FIDO_CERTIFIED_L1"]);
        e.hardware = false;
        assert_eq!(L1.judge(&e), Err(Refusal::NotAllowed));
        let mut e = entry(&["FIDO_CERTIFIED_L1"]);
        e.roots.clear();
        assert_eq!(L1.judge(&e), Err(Refusal::NotAllowed));
        // Rule 7: not a YubiKey AAGUID.
        let yk = Criteria {
            min_level: Level::L1,
            yubikey_only: true,
        };
        assert_eq!(
            yk.judge(&entry(&["FIDO_CERTIFIED_L1"])),
            Err(Refusal::NotAllowed)
        );
    }

    #[test]
    fn payload_is_tolerant() {
        let json = br#"{"legalHeader":"x","no":304,"nextUpdate":"2027-01-01","entries":[
          {"aaguid":"0b4f3699-4016-4fa5-8e32-9948e0dce59c","statusReports":[{"status":"FIDO_CERTIFIED_L1","effectiveDate":"2020-01-01"},{"status":"FIPS140_CERTIFIED_L3"}],
           "metadataStatement":{"description":"Key A","attestationRootCertificates":["MAA="],
             "userVerificationDetails":[[{"userVerificationMethod":"presence_internal"}],[{"userVerificationMethod":"passcode_external"}]],
             "authenticatorGetInfo":{"options":{"clientPin":false}},"keyProtection":["hardware","secure_element"],"newField":1}},
          {"aaguid":"not-a-uuid","metadataStatement":{}},
          {"aaid":"4746#F816","metadataStatement":{"description":"UAF"}},
          {"aaguid":"11111111-2222-3333-4444-555555555555","statusReports":"oops"},
          {"aaguid":"11111111-2222-3333-4444-666666666666"}
        ]}"#;
        let p = parse_payload(json).unwrap();
        assert_eq!(p.no, 304);
        assert_eq!(p.next_update, "2027-01-01");
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.skipped, 2);
        let e = p.entries.values().next().unwrap();
        assert_eq!(
            uuid_string(&e.aaguid),
            "0b4f3699-4016-4fa5-8e32-9948e0dce59c"
        );
        assert_eq!(e.description, "Key A");
        assert_eq!(e.roots, vec![vec![0x30, 0x00]]);
        assert!(e.uv_method && e.uv_option && e.single_device && e.hardware);
        assert_eq!(e.statuses[1], Status::Other("FIPS140_CERTIFIED_L3".into()));
        assert_eq!(L1.judge(e), Ok(Level::L1));
        assert!(parse_payload(br#"{"no":1,"entries":[]}"#).is_err());
    }
}
