# FIDO MDS3 and `webauthn-rs`: research for D77 (2026-11-25)

Read-only research for the "any certified FIDO2 key" decision (api.md §20). Every claim cites a primary
source. Items that couldn't be verified are marked **unverified**. The crate sources were read from the
`.crate` files on static.crates.io. The live BLOB was downloaded once, on 2026-11-25, and its header and
payload were decoded locally.

## 1. The BLOB

- **URL.** `https://mds3.fidoalliance.org/` answers `301` to `https://mds.fidoalliance.org/`, which is
  the URL `fido-mds` hard-codes. Anyone can download it, with no token. [FIDO-MD]
- **The live BLOB on 2026-11-25:**
  - JWT, `alg` RS256, with three certificates in `x5c`: the leaf `CN=mds.fidoalliance.org`, then
    `GlobalSign GCC R46 EV TLS CA 2025`, then `GlobalSign Root R46` cross-signed by
    `GlobalSign Root CA - R3`.
  - `no` = 303 (the ETag is `"303"` too), `nextUpdate` = 2026-12-01.
  - 544 entries, 372 of them FIDO2 (with an AAGUID). About 11 MB.
- **Root.** FIDO's metadata page names GlobalSign Root R46. `fido-mds` 0.6.2 trusts both R3 and R46
  (`mds.rs`). [FIDO-MD, SRC-MDS]
- **Spec.** MDS v3.1 Proposed Standard 2025-05-21, which replaces v3.0 (2021). [MDS31]
  - §3.1.6: `no` is "consecutive and strictly monotonic", and `nextUpdate` is the latest date of the
    next publication.
  - §3.2: check the chain to the anchor per RFC 5280, and "all certificates in the chain MUST be checked
    for revocation" (CRLs). Ignore the BLOB if the signature is invalid or `no` ≤ the cached `no`.
- **Update frequency.** The RP chooses (§2.2). The FIDO page suggests about once a month, with caching.
  [MDS31, FIDO-MD]
- **Licence.** The `legalHeader` says "Retrieval and use of this BLOB indicates acceptance of the
  appropriate agreement located at https://fidoalliance.org/metadata/metadata-legal-terms/". [FIDO-MD]

## 2. `AuthenticatorStatus` (MDS v3.1 §3.1.4)

- **All values:**
  - `NOT_FIDO_CERTIFIED`, `FIDO_CERTIFIED`, `USER_VERIFICATION_BYPASS`, `ATTESTATION_KEY_COMPROMISE`,
    `USER_KEY_REMOTE_COMPROMISE`, `USER_KEY_PHYSICAL_COMPROMISE`, `UPDATE_AVAILABLE`, `REVOKED`,
    `SELF_ASSERTION_SUBMITTED`;
  - `FIDO_CERTIFIED_L1`, `FIDO_CERTIFIED_L1plus`, `FIDO_CERTIFIED_L2`, `FIDO_CERTIFIED_L2plus`,
    `FIDO_CERTIFIED_L3`, `FIDO_CERTIFIED_L3plus`;
  - `FIPS140_CERTIFIED_L1` … `FIPS140_CERTIFIED_L4`.
- **Security notifications (§3.1.4.2):** `USER_VERIFICATION_BYPASS`, `ATTESTATION_KEY_COMPROMISE`,
  `USER_KEY_REMOTE_COMPROMISE`, `USER_KEY_PHYSICAL_COMPROMISE`.
- **`REVOKED`** is a certification status: RPs "SHOULD reject any future registration".
- **`UPDATE_AVAILABLE`** is informational.
- **`FIDO_CERTIFIED`** "is phased out and will be replaced by `FIDO_CERTIFIED_L1`", and L1 is "the more
  strict successor", so the two are not equivalent.
- **`authenticatorVersion`:** for a certification it is the minimum certified version; for a security
  notification, the minimum affected version.
- **Ordering of `statusReports`:** no normative rule found. **Unverified.**
- **The live BLOB:**
  - Statuses present: `FIDO_CERTIFIED`, `FIDO_CERTIFIED_L1`, `L2`, `L3plus`, `NOT_FIDO_CERTIFIED`,
    `REVOKED`. No FIPS statuses.
  - Only 1 of 372 FIDO2 entries has a security notification or `REVOKED` in its history, and only 1 has
    nothing but the legacy `FIDO_CERTIFIED`.
  - Every YubiKey 5 entry except the "Preview" builds lists `FIDO_CERTIFIED_L1` or `L2`.
  - api.md §20.1's rules accept 268 models at L1+ and 111 at L2+. 24 FIDO2 entries have neither
    `hardware` nor `secure_element` in `keyProtection`; 16 declare `multiDeviceCredentialSupport`
    (15 `implicit`, 1 `explicit`). (Computed from the live BLOB, `no` 303.)

## 3. Metadata statement fields (Metadata Statement v3.1 §4) [MSS31, REG]

- **`userVerificationDetails`** is an OR-list of AND-combinations. "Can do UV" means some combination
  has a method other than `none`/`presence_internal`.
- **`authenticatorGetInfo`** is required for FIDO2 entries and describes a factory-new key. Read
  `clientPin`/`uv` by presence, not value: `false` means "supported, not set". (These CTAP semantics
  come from the CTAP 2.1 spec; not re-checked in this run.)
- **`attestationTypes`:** `basic_full`, `basic_surrogate`, `attca`, `anonca`, `none`.
- **`keyProtection`:** `software`, `hardware`, `tee`, `secure_element`, `remote_handle`.
- **`multiDeviceCredentialSupport`:** `unsupported` (the default), `explicit` or `implicit`.

## 4. Backup eligibility

- **WebAuthn L3 (W3C Recommendation 2026-08-25):**
  - The authData flags are bit 3 = BE and bit 4 = BS.
  - BE is fixed at creation; BE=0 with BS=1 is invalid. [W3C §6.1, §6.1.3]
- **`webauthn-rs` 0.6.2, `start_attested_passkey_registration`:**
  - It forces direct attestation, required UV, `reject_synchronised_authenticators(true)`,
    credProtect `UserVerificationRequired` (enforced), and the formats `Packed`/`Tpm`.
  - Core rejects BE (`CredentialMayNotBeHardwareBound`) and BS without BE.
  - At authentication, `allow_backup_eligible_upgrade = false`. [SRC-RS]
- With a CA list set, `self`/`none` attestation is refused (`AttestationNotVerifiable`). Core also
  enforces that the attestation CA is listed for the credential's AAGUID (`AttestationUntrustedAaguid`)
  unless a CA has `blanket_allow` (webauthn-rs-core `src/attestation.rs`, `verify_attestation_ca_chain`). [SRC-RS]
- "Synced passkeys send no attestation" comes only from the crate's own comment. **Unverified** against
  a platform source.

## 5. `fido-mds` 0.6.2 (MPL-2.0, released with `webauthn-rs` 0.6.2 on 2026-10-31)

- **What it does:**
  - `mds::FidoMds::from_str` verifies the JWS and its x5c chain against R3/R46 (`compact_jwt` 0.6).
  - The high-level `FidoMds` keeps only `fido2`/`u2f`/`uaf` and drops `no`/`nextUpdate`.
  - `fido2_query(&Query)`.
  - `fido2_to_attestation_ca_list` builds the CA list with
    `AttestationCaListBuilder::insert_device_der(der, aaguid, desc, alt_desc)`.
- **What it doesn't do:**
  - No CRL check (nor in `compact_jwt`, `webauthn-rs-core` or `webauthn-attestation-ca`).
  - No network fetch.
  - No enforcement of `no`/`nextUpdate`.
- **Pitfalls:**
  - `status_reports` is a `BTreeSet` ordered only by `effective_date`, so reports with the same date
    are deduplicated (YubiKey 5's `FIDO_CERTIFIED_L1` and `FIDO_CERTIFIED`, both 2020-05-12).
  - `status gte` / `lt` match any historical report, while `eq` matches the last one.
  - `exclude_compromised_devices` also drops devices with a historical `UPDATE_AVAILABLE` or
    `SELF_ASSERTION_SUBMITTED`.
  - A later `REVOKED` still matches `gte l1`.
  - Firmware version is never compared.
  - The status enum has **no `FIPS140_*` variants and no `#[serde(other)]`**, so the first FIPS status
    in the BLOB probably fails the parse (**unverified**, not tested).

**Consequence for api.md §20.2:** the server verifies the JWS with `compact_jwt`, parses the subset it
needs with its own tolerant `serde` structs, checks CRLs and `no` itself, and builds the CA list with
`webauthn-attestation-ca`. It doesn't use `fido_mds::FidoMds` for decisions.

## 6. Certification levels

`FIDO_CERTIFIED` is not equal to L1 in the spec. `fido-mds` treats them as equal (both 10, and `valid`
maps to L1). §3.1.4.1 also says that certification "does NOT cover the security characteristics of
multi-device keys". [MDS31, SRC-MDS]

## Sources

- [MDS31] https://fidoalliance.org/specs/mds/fido-metadata-service-v3.1-ps-20250521.html: §2.2,
  §3.1.3, §3.1.4.1–3, §3.1.6, §3.2
- [MSS31] https://fidoalliance.org/specs/mds/fido-metadata-statement-v3.1-ps-20250521.html: §4
- [REG] https://fidoalliance.org/specs/common-specs/fido-registry-v2.2-ps-20220523.html
- [FIDO-MD] https://fidoalliance.org/metadata/ and https://fidoalliance.org/metadata/metadata-legal-terms/
- [W3C] https://www.w3.org/TR/webauthn-3/: §6.1, §6.1.3
- [SRC-MDS] fido-mds 0.6.2 `src/lib.rs`, `src/mds.rs`, `src/query.rs`
  (https://github.com/kanidm/webauthn-rs/tree/master/fido-mds)
- [SRC-RS] webauthn-rs 0.6.2 `src/lib.rs`; webauthn-rs-core 0.6.2 `src/core.rs` (660–736),
  `src/attestation.rs`; webauthn-attestation-ca 0.6.2 `src/lib.rs`
