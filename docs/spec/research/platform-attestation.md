# Platform key attestation: research for D83 Q3 (2026-11-25)

Read-only research for crypto §26.11. Sources are listed at the end. **Unverified** marks what couldn't
be confirmed from a primary source.

## Android Key Attestation [1][2]

- **The chain.** Generate the key with `setAttestationChallenge(nonce)`, then send the whole chain
  from `getCertificateChain`.
- **Verify on the server:**
  - signatures up to a Google root;
  - no certificate serial in the status list;
  - **only the first KeyDescription extension (1.3.6.1.4.1.11129.2.1.17) counting from the root**;
    an optional provisioning-info extension (…2.1.30) may come before it.
- **Fields:**
  - `attestationSecurityLevel` / `keyMintSecurityLevel` (Software=0, TrustedEnvironment=1,
    StrongBox=2), `attestationChallenge`;
  - in `hardwareEnforced`: purpose, algorithm, ecCurve, noAuthRequired, userAuthType, authTimeout,
    origin = GENERATED;
  - `rootOfTrust`: deviceLocked, verifiedBootState Verified=0 … Failed=3;
  - `attestationApplicationId`: package and signing-certificate digests.
- **Roots** (JSON at `android.googleapis.com/attestation/root`): the RSA-4096 root, and the new
  P-384 "Key Attestation CA1" (valid 2025-07-17 to 2035-07-15, signing from 2026-02-01). Pin both by
  public key. Expired factory certificates stay trusted; check the validity of RKP certificates.
  Android 16 launches are RKP only.
- **Status list:** `android.googleapis.com/attestation/status`, JSON keyed by lower-case hex serial;
  status REVOKED or SUSPENDED. `Cache-Control: max-age=86400`. 2228 entries on 2026-11-25.
- **Limits:**
  - no attestation before Android 8, and pre-7 devices use a shared software key;
  - non-Play devices may use other roots;
  - root on a locked bootloader isn't visible;
  - leaked keyboxes are caught only once revoked.
- **Rust:** no maintained dedicated crate. Use the RustCrypto `der` / `x509-cert` / `x509-verify`.
  `webauthn-rs-core`'s `verify_android_key_attestation` serves as reference.

## Apple App Attest [5]–[13]

- `attestKey` attests only a key made by App Attest's `generateKey` [5]. No API attests a plain
  Secure Enclave key. Binding the app's own SE keys through `clientDataHash` is our construction, and
  it proves app integrity only.
- **Server checks** [6][7]:
  - `fmt` `apple-appattest`, x5c to the Apple App Attestation Root CA;
  - nonce = `SHA-256(authData ‖ clientDataHash)`, which equals OID 1.2.840.113635.100.8.2;
  - keyId = `SHA-256(credCert pk)`;
  - rpIdHash = `SHA-256("TeamID.bundleID")`;
  - counter 0;
  - aaguid production (`appattest`+7×0x00) or development (documented as `appattestdevelop` in one
    place and `appattestsandbox` in another: accept both);
  - keep the receipt.
- **Assertions:** the counter is strictly increasing.
- **Capability:** **paid program only** (ADP/ADEP) [11]. Development builds use the sandbox unless the
  entitlement says production [12].
- **Extensions:** only Action, extensible SSO and watchOS extensions are supported, so **not the
  AutoFill extension** [13].
- `attestKey` contacts Apple and is throttled. Keys don't survive a reinstall.
- **macOS:** `isSupported` is documented as false on Mac [10], while the framework lists macOS 11+.
  **Unverified.**
- **Rust:** `appattest` 0.1.1 (MIT). Its maintenance is unverified.

## TPM 2.0, Linux [14]–[19]

- **EK certificate.** NV 0x01C00002 (RSA) / 0x01C0000A (ECC P-256), plus the high range. AMD fTPM
  certificates can be fetched from `https://ftpm.amd.com/pki/aia/<hex of SHA-256 prefix>` and Intel
  PTT ones from `https://ekop.intel.com/ekcertservice/`, as `tpm2_getekcertificate` does.
- **Flow:**
  1. The client makes an AK.
  2. Server `MakeCredential` (EK pub, AK Name), client `ActivateCredential`.
  3. `TPM2_Certify(key, AK, qualifyingData = nonce)`.
  4. The server checks magic, extraData, Name = `nameAlg ‖ H(TPMT_PUBLIC)`, the attributes
     `fixedTPM | fixedParent | sensitiveDataOrigin | sign`, and the curve.
- `tss-esapi` 7.7.0 (Apache-2.0) has `certify`, `certify_creation`, `activate_credential`,
  `make_credential` (TPM-side) and `retrieve_ek_pubcert`. There's no pure-Rust server-side
  `MakeCredential` crate (unverified).
- **Roots:** Microsoft's signed `TrustedTpm.cab` (2026-11-17 copy: AMD, Atmel, Infineon, Intel,
  Microsoft Pluton, NationZ, Nuvoton, QC, STMicro), packaged in Rust by `certval_stores_tpm`
  1.0.0-rc.1.
- **No EK certificate means no proof of genuineness**, because swtpm passes the same protocol. The
  alternative is an EKPub allowlist [19].
- **The authValue (PIN) is not provable:** `TPMT_PUBLIC` has no field for it.
- TCG section numbers weren't checked (the PDF wasn't parsed).

## AMD and Intel firmware-TPM EK chains (checked 2026-11-25)

- **TrustedTpm.cab** (2026-11-17 copy) was extracted locally.
  - AMD roots: "AMD fTPM EK Root R2", "AMD fTPM EK Root E3", "AMD Root CA R4", "AMD Pluton Global
    Factory ICA", "Microsoft Pluton Root CA 2021".
  - AMD intermediates: 18 fTPM families × RSA/ECC (`AMD-fTPM-{RSA,ECC}-ICA-<family>Family-…`), "AMD
    fTPM EK MDS-02 CA R2/E3" (from 2026-02-01) and Pluton per-device ICAs.
  - Intel roots: `EKRootPublicKey.cer` ("TPM EK root cert signing"), the On-Die CA root, DICE roots
    and ODCA CA2 intermediates.
- **The owner's AMD fTPM (RPL family).** Its EK certificate (issuer `CN=PRG-RPL`) matches the cab's
  `AMD-fTPM-RSA-ICA-RPLFamily` intermediate. That intermediate's issuer `CN=AMDTPM` (AKI
  `578C545F…`) is **not in the cab**.
  - AMD serves it through the AIA URL `ftpm.amd.com/pki/aia/264D39A23CEB5D5B49D610044EEBD121`, the
    same bytes over http and https.
  - It is self-signed, 2014-10-23 to 2039-10-23, SHA-256
    `67BD2472A546751CACA5F358A78F80727531671338960A9BCFDFBE6A34D0C6A1`.
  - Its key differs from "AMD fTPM EK Root R2", which has the same validity dates.
  - `openssl verify -partial_chain` of the RPL RSA intermediate under it: OK.
- **Revocation:** AMD's CRL distribution point `http://ftpm.amd.com/pki/crl` answered HTTP 400. OCSP
  `http://ftpm.amd.com/pki/ocsp` is listed but wasn't tested.
- **Fetch URLs:** tpm2-tools `tpm2_getekcertificate` (AMD: `ftpm.amd.com/pki/aia/` + hex of a
  SHA-256 prefix; Intel: `ekop.intel.com/ekcertservice/` + base64url SHA-256) [15].

## Windows PCP [19]–[22]

- `NCryptCreateClaim` is documented only for VBS keys [20].
- google/go-attestation reads EK certificates through PCP properties (`PCP_*EKNVCERT`), creates and
  activates AKs through PCP, and sends raw `TPM2_Certify` through TBS [21]. It calls Windows support
  less mature.
- Whether this works without admin rights is unverified (`Get-TpmEndorsementKeyInfo` is documented
  from an elevated prompt [19]).

## Sources

1. https://developer.android.com/privacy-and-security/security-key-attestation
2. https://source.android.com/docs/security/features/keystore/attestation
3. crates.io API (der, x509-cert, x509-verify, cms, x509-parser, appattest, certval_stores_tpm,
   tss-esapi), 2026-11-25
4. https://github.com/kanidm/webauthn-rs/blob/master/webauthn-rs-core/src/attestation.rs
5. https://developer.apple.com/documentation/devicecheck/dcappattestservice/attestkey(_:clientdatahash:completionhandler:)
6. https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server
7. https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide
8. https://developer.apple.com/documentation/devicecheck/assessing-fraud-risk
9. https://developer.apple.com/documentation/devicecheck/preparing-to-use-the-app-attest-service
10. https://developer.apple.com/documentation/devicecheck/dcappattestservice/issupported
11. https://developer.apple.com/help/account/reference/supported-capabilities-ios
12. https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.devicecheck.appattest-environment
13. https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity
14. https://github.com/parallaxsecond/rust-tss-esapi
15. https://github.com/tpm2-software/tpm2-tools (tpm2_getekcertificate)
16. https://trustedcomputinggroup.org/wp-content/uploads/TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-Version-2.6_pub.pdf
17. https://community.intel.com/t5/Processors/How-to-verify-an-Intel-PTT-endorsement-key-certificate/m-p/1603153 (forum)
18. https://learn.microsoft.com/en-us/windows-server/security/guarded-fabric-shielded-vm/guarded-fabric-install-trusted-tpm-root-certificates
19. https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/tpm-key-attestation
20. https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreateclaim
21. https://github.com/google/go-attestation
22. https://github.com/mingw-w64/mingw-w64/blob/master/mingw-w64-headers/include/ncrypt.h
