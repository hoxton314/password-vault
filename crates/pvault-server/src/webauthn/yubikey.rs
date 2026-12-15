//! The YubiKey 5 Series allowlist (D58): every non-preview "YubiKey 5 …" entry of the FIDO Metadata
//! Service with the attestation roots MDS lists for it.
//!
//! **Source.** FIDO MDS3 blob no. 300 (`nextUpdate` 2026-12-01), whose RS256 signature and chain to
//! GlobalSign Root R3 (SHA-256 `CB:B5:22:D7:…:C5:3B`) were verified in the Phase 2 spike and again when
//! this table was written (2026-11-13). The rows are research/webauthn-spike.md §4's table, which came
//! from that blob; each row's description and root fingerprints were cross-checked against the blob's
//! `metadataStatement` (`description`, `attestationRootCertificates`). The eight DER files in `roots/`
//! are those `attestationRootCertificates`, named by the first 8 bytes of their SHA-256 and pinned by
//! the full hash in [`ROOTS`].
//!
//! The server never talks to MDS (api.md §2 rule 3). Refresh this table, with the same verification,
//! when the owner buys a key model that isn't listed. **Production trust is exactly this table**; the
//! test-only CA of the integration tests is added by `super::trust_test_ca`, which exists only with
//! the `test-support` feature.

/// One pinned attestation certificate (a root, or for the "Yubico Attestation Root 1" hierarchy an
/// intermediate that MDS lists as a trust anchor too).
#[derive(Debug, Clone, Copy)]
pub struct Root {
    /// Subject CN, for logs and docs.
    pub name: &'static str,
    /// SHA-256 of the DER, hex.
    pub sha256: &'static str,
    /// The DER bytes.
    pub der: &'static [u8],
}

macro_rules! root {
    ($name:literal, $file:literal, $sha:literal) => {
        Root {
            name: $name,
            sha256: $sha,
            der: include_bytes!(concat!("roots/", $file, ".der")),
        }
    };
}

/// Yubico U2F Root CA Serial 457200631 (the 2014 U2F PKI), valid to 2050-09-04.
const U2F_2014_ROOT: Root = root!(
    "Yubico U2F Root CA Serial 457200631",
    "0fa1386f80eb8713",
    "0fa1386f80eb8713263ae5c1d84deb455bdf08aea50ab05503cefee82b092d42"
);
/// Yubico FIDO Root CA Serial 450203556 (2024), valid to 2060-04-30.
const FIDO_2024_ROOT: Root = root!(
    "Yubico FIDO Root CA Serial 450203556",
    "35f1a54b353bfb71",
    "35f1a54b353bfb711e6d42adbeb76c0e9dead095018e6a94783ba2192fd6faad"
);
/// "Yubico Attestation Root 1" hierarchy (firmware 5.7.4 and later): the root and the five
/// intermediates MDS lists alongside it.
const AR1_ROOTS: [Root; 6] = [
    root!(
        "Yubico Attestation Root 1",
        "62760c6a6ef91679",
        "62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8"
    ),
    root!(
        "Yubico Attestation Intermediate A 1",
        "4698a1d3389c3ec6",
        "4698a1d3389c3ec60016c216250f1d0439922832d65142327436376dc2942b55"
    ),
    root!(
        "Yubico Attestation Intermediate B 1",
        "d4cc3f456fdaf4e7",
        "d4cc3f456fdaf4e7812a21aab1dfe9d8e27d24e2fd2d6f21c9940109f0daa754"
    ),
    root!(
        "Yubico FIDO Attestation A 1",
        "4ebabc9cbc964f72",
        "4ebabc9cbc964f722c985f3784d057e9ef5dcf454dcb4f767fccca58cf16a4e8"
    ),
    root!(
        "Yubico FIDO Attestation B 1",
        "4eadda86ff62cff9",
        "4eadda86ff62cff987e111a07910d8554de42f71d5d6da7744610e09012dd319"
    ),
    root!(
        "Yubico FIDO Attestation B2 1",
        "3c6fe819adbd80af",
        "3c6fe819adbd80afe75dc90af7bba34c95b2b7ac64384816e033f63b7c93848b"
    ),
];

const U2F_2014: &[Root] = &[U2F_2014_ROOT];
const FIDO_2024: &[Root] = &[FIDO_2024_ROOT];
const AR1: &[Root] = &AR1_ROOTS;

/// Every pinned certificate (each appears once).
pub const ROOTS: [&Root; 8] = [
    &U2F_2014_ROOT,
    &FIDO_2024_ROOT,
    &AR1_ROOTS[0],
    &AR1_ROOTS[1],
    &AR1_ROOTS[2],
    &AR1_ROOTS[3],
    &AR1_ROOTS[4],
    &AR1_ROOTS[5],
];

/// One allowed model (MDS entry).
#[derive(Debug, Clone, Copy)]
pub struct Model {
    /// AAGUID, lower-case hyphenated.
    pub aaguid: &'static str,
    /// MDS `description` (shown next to the key as its model, api.md §4.11).
    pub description: &'static str,
    /// MDS `authenticatorVersion` as firmware, for reference.
    pub firmware: &'static str,
    /// The certificates MDS lists for it; the AAGUID is trusted under each.
    pub roots: &'static [Root],
}

/// All YubiKey 5 Series AAGUIDs (D58), research/webauthn-spike.md §4.
#[rustfmt::skip]
pub const MODELS: &[Model] = &[
    Model { aaguid: "cb69481e-8ff7-4039-93ec-0a2729a154a8", description: "YubiKey 5 Series", firmware: "5.1", roots: U2F_2014 },
    Model { aaguid: "ee882879-721c-4913-9775-3dfcce97072a", description: "YubiKey 5 Series", firmware: "5.4.2", roots: U2F_2014 },
    Model { aaguid: "19083c3d-8383-4b18-bc03-8f1c9ab2fd1b", description: "YubiKey 5 Series", firmware: "5.7.1", roots: U2F_2014 },
    Model { aaguid: "ff4dac45-ede8-4ec2-aced-cf66103f4335", description: "YubiKey 5 Series", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "0a357157-9b18-4c8a-920e-d156e972b2f8", description: "YubiKey 5 Series (Consumer Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "20ac7a17-c814-4833-93fe-539f0d5e3389", description: "YubiKey 5 Series (Enterprise Profile)", firmware: "5.7.1", roots: FIDO_2024 },
    Model { aaguid: "4599062e-6926-4fe7-9566-9e8fb1aedaa0", description: "YubiKey 5 Series (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "524de2de-982f-49b4-a769-2b5e3b73ad79", description: "YubiKey 5 Series (Enterprise Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "fa2b99dc-9e39-4257-8f92-4a30d23c4118", description: "YubiKey 5 Series with NFC", firmware: "5.1", roots: U2F_2014 },
    Model { aaguid: "2fc0579f-8113-47ea-b116-bb5a8db9202a", description: "YubiKey 5 Series with NFC", firmware: "5.4.2", roots: U2F_2014 },
    Model { aaguid: "a25342c0-3cdc-4414-8e46-f4807fca511c", description: "YubiKey 5 Series with NFC", firmware: "5.7.1", roots: U2F_2014 },
    Model { aaguid: "d7781e5d-e353-46aa-afe2-3ca49f13332a", description: "YubiKey 5 Series with NFC", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "f4ce5fc0-57d3-46f5-a736-efb7d5bc63b5", description: "YubiKey 5 Series with NFC (Consumer Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "7dab85a5-d16d-4eaf-a7ef-4c1385b151c5", description: "YubiKey 5 Series with NFC (Consumer Profile) KVZR57-2", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "9eb7eabc-9db5-49a1-b6c3-555a802093f4", description: "YubiKey 5 Series with NFC KVZR57", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "1ac71f64-468d-4fe0-bef1-0e5f2f551f18", description: "YubiKey 5 Series with NFC (Enterprise Profile)", firmware: "5.7.1", roots: FIDO_2024 },
    Model { aaguid: "6ab56fad-881f-4a43-acb2-0be065924522", description: "YubiKey 5 Series with NFC (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "41e39911-c669-4811-b860-c6ad0b411b96", description: "YubiKey 5 Series with NFC (Enterprise Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "662ef48a-95e2-4aaa-a6c1-5b9c40375824", description: "YubiKey 5 Series with NFC - Enhanced PIN", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "b2c1a50b-dad8-4dc7-ba4d-0ce9597904bc", description: "YubiKey 5 Series with NFC - Enhanced PIN (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "0ebd9f2c-f685-441c-8c3e-a02a234a840a", description: "YubiKey 5 Series with NFC Enhanced PIN (Consumer Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "9a3f2abd-a73d-439c-9ee7-1b53a857eaa7", description: "YubiKey 5 Series with NFC Enhanced PIN (Enterprise Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "c5ef55ff-ad9a-4b9f-b580-adebafe026d0", description: "YubiKey 5 Series with Lightning", firmware: "5.4.2", roots: U2F_2014 },
    Model { aaguid: "a02167b9-ae71-4ac7-9a07-06432ebb6f1c", description: "YubiKey 5 Series with Lightning", firmware: "5.7.1", roots: U2F_2014 },
    Model { aaguid: "24673149-6c86-42e7-98d9-433fb5b73296", description: "YubiKey 5 Series with Lightning", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "03012cb7-4fb2-42e7-9e8d-a81f10e2a5e9", description: "YubiKey 5 Series with Lightning (Consumer Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "b90e7dc1-316e-4fee-a25a-56a666a670fe", description: "YubiKey 5 Series with Lightning (Enterprise Profile)", firmware: "5.7.1", roots: FIDO_2024 },
    Model { aaguid: "3b24bf49-1d45-4484-a917-13175df0867b", description: "YubiKey 5 Series with Lightning (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "c3479970-e58a-4f70-836f-853bf42fb063", description: "YubiKey 5 Series with Lightning (Enterprise Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "73bb0cd4-e502-49b8-9c6f-b59445bf720b", description: "YubiKey 5 FIPS Series", firmware: "5.4.2", roots: U2F_2014 },
    Model { aaguid: "57f7de54-c807-4eab-b1c6-1c9be7984e92", description: "YubiKey 5 FIPS Series", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "905b4cb4-ed6f-4da9-92fc-45e0d4e9b5c7", description: "YubiKey 5 FIPS Series (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "c1f9a0bc-1dd2-404a-b27f-8e29047a43fd", description: "YubiKey 5 FIPS Series with NFC", firmware: "5.4.2", roots: U2F_2014 },
    Model { aaguid: "fcc0118f-cd45-435b-8da1-9782b2da0715", description: "YubiKey 5 FIPS Series with NFC", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "79f3c8ba-9e35-484b-8f47-53a5a0f5c630", description: "YubiKey 5 FIPS Series with NFC (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "85203421-48f9-4355-9bc8-8a53846e5083", description: "YubiKey 5 FIPS Series with Lightning", firmware: "5.4.2", roots: U2F_2014 },
    Model { aaguid: "7b96457d-e3cd-432b-9ceb-c9fdd7ef7432", description: "YubiKey 5 FIPS Series with Lightning", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "3a662962-c6d4-4023-bebb-98ae92e78e20", description: "YubiKey 5 FIPS Series with Lightning (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "3aa78eb1-ddd8-46a8-a821-8f8ec57a7bd5", description: "YubiKey 5 CCN Series with NFC", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "eb7ef748-cbe0-4b40-b8f6-07bd2d592d35", description: "YubiKey 5 CCN Series with NFC (Consumer Profile)", firmware: "5.8.0", roots: AR1 },
    Model { aaguid: "4fc84f16-2545-4e53-b8fc-7bf4d7282a10", description: "YubiKey 5 CCN Series with NFC (Enterprise Profile)", firmware: "5.7.4", roots: AR1 },
    Model { aaguid: "3ec9c8d3-a5a7-415b-a7b5-f1d606368d3f", description: "YubiKey 5 CCN Series with NFC (Enterprise Profile)", firmware: "5.8.0", roots: AR1 },
];

/// The model of an allowed AAGUID (lower-case hyphenated text, as `Uuid`'s `Display` writes it).
pub fn model(aaguid: &str) -> Option<&'static Model> {
    MODELS.iter().find(|m| m.aaguid == aaguid)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn roots_are_pinned() {
        for r in ROOTS {
            let h: [u8; 32] = Sha256::digest(r.der).into();
            let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, r.sha256, "{}", r.name);
        }
    }

    #[test]
    fn table_is_yubikey_5_only_and_unique() {
        assert_eq!(MODELS.len(), 42);
        let mut seen = std::collections::BTreeSet::new();
        for m in MODELS {
            assert!(m.description.starts_with("YubiKey 5 "), "{}", m.description);
            assert!(seen.insert(m.aaguid), "duplicate {}", m.aaguid);
            assert_eq!(m.aaguid.len(), 36);
            assert_eq!(m.aaguid, m.aaguid.to_ascii_lowercase());
            assert!(!m.roots.is_empty());
        }
    }
}
