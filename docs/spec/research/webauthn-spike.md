# Research: `webauthn-rs` spike (Phase 2)

Phase 2, before the server's WebAuthn code. Scope: the `webauthn-rs` items api.md §2 names as open:
version and licence, whether one `Webauthn` instance accepts all our origins for RP ID
`vault.example.com`, how to get the credential policy (UV required, `direct` attestation with a YubiKey
AAGUID allowlist, no BE credentials, `excludeCredentials`), how ceremony state and credentials are stored,
and what the crate can't do as api.md is written.

Everything here was run on 2026-11-13 on the server with Rust 1.100.0 against **`webauthn-rs` 0.6.2** (and
`-core`, `-proto`, `webauthn-attestation-ca` 0.6.2, `crypto-glue` 0.2.2). Line references are to those
crates as published on crates.io.

**How it was tested.** A scratch crate (not in the repo) runs real `start_*`/`finish_*` ceremonies against
a **synthetic authenticator**: P-256 credential keys, `packed` attestation signed by a throwaway CA (taken
from `webauthn-authenticator-rs`'s `SoftToken`), with origin, rpIdHash, UP/UV/BE/BS flags, AAGUID,
attestation format, credProtect and sign counter all set per case. One extra case replays a **real
YubiKey 5Ci registration** (the test vector in `webauthn-rs-core`'s `core.rs`) against the Yubico roots
taken from the FIDO Metadata Service. No physical YubiKey was used; see §8 for what that leaves open.

## Summary

- **Version and licence.** `webauthn-rs` 0.6.2, **MPL-2.0**, MSRV 1.89. Builds and passes clippy with Rust
  1.100 in our workspace. **No OpenSSL any more**: 0.6 uses RustCrypto through Kanidm's `crypto-glue`, on
  the same generation we pin (`digest` 0.11, `sha2` 0.11, `p256` 0.14). All new licences are already in
  `deny.toml`'s allow list.
- **`cargo deny` fails as is** (§1.2): one advisory (RUSTSEC-2023-0071, `rsa` 0.10.0-rc.19, not
  applicable: verify-only) and 12 duplicate crates. 8 of them come from `crypto-glue`'s unused `argon2`
  0.5, which drags in the previous RustCrypto generation, **including `digest` 0.10 and `rand_core`
  0.6**, which crypto.md §1 (CR-15) names explicitly. With the exceptions in §1.2, `cargo deny check`
  passes. These exceptions need the orchestrator's (and, for CR-15, the owner's) agreement.
- **Origins: yes, one instance takes all of them** (§2). `https://vault.example.com`,
  `chrome-extension://<id>`, `https://linux.pvault.invalid`, and also opaque strings such as
  `android:apk-key-hash:…`, are accepted for registration and assertion; everything else (other ports,
  `http`, subdomains, `example.com`, other extensions, `moz-extension`, trailing slash, uppercase
  extension id) is rejected with `InvalidRPOrigin`. An rpIdHash for any other RP ID is rejected with
  `InvalidRPIDHash`. The fallback "verify `clientDataJSON.origin` ourselves" is **not needed** for
  acceptance. It **is** needed for the D38 platform ↔ origin binding (§2.3).
- **CR-21's premise is wrong for 0.6.2.** `origins_match` compares whole URLs for equality first, so an
  opaque origin like `pvault:linux` does match when configured exactly. Keeping
  `https://linux.pvault.invalid` is harmless; the reason given for it in api.md §2 and
  client-platforms.md B3 should be corrected.
- **API to use: `start_attested_passkey_registration` / `start_attested_passkey_authentication`** (feature
  `attestation`). It sends `userVerification: required`, `attestation: direct`, `residentKey:
  discouraged`, credProtect "UV required", and rejects BE credentials. **Not** the `securitykey` API: it
  uses UV `preferred` and accepts BE credentials (both verified, §3.3).
- **Policy checks all work** (§3): UV=0, UP=0, BE=1, BS without BE, unknown CA, AAGUID not on the list,
  `none`/self attestation, and a credential in `excludeCredentials` are all rejected. The real YubiKey 5Ci
  vector verifies against the MDS-sourced Yubico root and is rejected when its AAGUID isn't listed or when
  UV is required (that key had no PIN).
- **api.md §2 rule 4 can't work as written** (§5.1): attestation certificates are **batch** certificates,
  shared by many keys. Two YubiKeys from one batch have the same attestation certificate serial, so a
  uniqueness rule on `attestation_serial` would refuse the owner's second key. `excludeCredentials`
  (enforced by the authenticator) is the guarantee; the serial is information only.
- **AAGUIDs** come from the **FIDO MDS3 blob** (signature verified in this spike, chain to GlobalSign Root
  R3). Yubico's own AAGUID page is a support article rendered by JavaScript; MDS is the machine-readable
  source. MDS lists 71 non-preview Yubico entries under **three Yubico PKIs** (2014 U2F root, 2024 FIDO
  root, and the "Yubico Attestation Root 1" hierarchy for firmware 5.7.4 and later). §4 has the YubiKey 5
  list.
- **Persistence** (§6): ceremony state and credentials serialise with serde. Credential ≈ 1.4 KB JSON.
  Assertion state ≈ 1.4 KB per allowed credential. **Registration state ≈ 40 KB**, because
  `AttestedPasskeyRegistration` embeds the whole CA list with every AAGUID's description.
- **Sign counter** (§7): regression is rejected (`CredentialPossibleCompromise`), counter 0 is accepted.
  But the check runs against the credential **copy inside the ceremony state**, taken at `begin`, so two
  overlapping ceremonies can both pass with the same counter. The server needs its own compare-and-set
  on a `sign_count` column.

## 1. Version, licence, toolchain, `cargo deny`

### 1.1 Crates

| Crate | Version | Licence | Notes |
|---|---|---|---|
| `webauthn-rs` | 0.6.2 | MPL-2.0 | high-level API; pins `webauthn-rs-core = "=0.6.2"` |
| `webauthn-rs-core`, `-proto`, `webauthn-attestation-ca` | 0.6.2 | MPL-2.0 | |
| `crypto-glue` | 0.2.2 | MPL-2.0 | Kanidm's RustCrypto facade; pulls `rsa` 0.10.0-rc.19, `p384`, `p521`, `x509-cert` 0.3, and `argon2` 0.5 |
| `webauthn-rs-device-catalog` | 0.5.0-20230418 | MPL-2.0 | stale (2023); **don't use**, build our list from MDS (§4) |

MPL-2.0 is file-level copyleft and compatible with GPL-3.0-or-later (MPL-2.0 §3.3); it is already on our
allow list for the Public Suffix List. Adding `webauthn-rs` to `pvault-server` adds **68 crates** to the
workspace graph (`cargo tree` diff). It builds with `rustc 1.100.0`; `cargo clippy -p pvault-server` is
clean.

Features:

| Feature | Use | Why |
|---|---|---|
| `attestation` (default) | **yes** | the `AttestedPasskey` API (§3) |
| `danger-allow-state-serialisation` | **yes** | derives `Serialize`/`Deserialize` on the ceremony state types, so they can go into `ceremonies.webauthn_state`. The "danger" is storing state client-side; we keep it server-side. |
| `conditional-ui` | no | discoverable-credential autofill; we use non-resident security keys |
| `resident-key-support` | no | `residentKey: discouraged` |
| `danger-credential-internals` | no | exposes `Credential` internals; nothing below needs it |
| `danger-user-presence-only-security-keys` | **never** | turns UV off (D52) |

### 1.2 `cargo deny`

Checked by copying the workspace to a scratch dir, adding the dependency to `pvault-server`, and running
`cargo deny check` with our `deny.toml`. Result before exceptions: `advisories FAILED, bans FAILED,
licenses ok, sources ok`.

| Finding | Source | Assessment |
|---|---|---|
| RUSTSEC-2023-0071 (Marvin) on `rsa` 0.10.0-rc.19 | `crypto-glue` requires `rsa = "0.10.0-rc.18"` with feature `sha2`, which 0.10.0 final dropped, so `cargo update -p rsa --precise 0.10.0` fails | Not applicable: the advisory concerns private-key operations; `webauthn-rs-core` only uses `RS256VerifyingKey` (`crypto.rs:25`). rc.19 already uses `crypto-bigint` 0.7 (the fix). |
| `argon2` 0.5.3, `password-hash` 0.5, `blake2` 0.10, `digest` 0.10, `block-buffer` 0.10, `crypto-common` 0.1, `cpufeatures` 0.2, `rand_core` 0.6 | all via `crypto-glue` → `argon2` 0.5 | Never called by `webauthn-rs` (`grep argon2` in `-core` and `-attestation-ca`: no hits). Dead code in the server binary. But CR-15 lists `digest` and `rand_core` by name. |
| `base64` 0.21 + 0.23 | `-core`/`-proto` vs `crypto-glue` | encoding only |
| `thiserror` 1 + `thiserror-impl` 1 | `-core` | |
| `synstructure` 0.13 | `asn1-rs-derive` (proc-macro) | build time only |

With these additions, `cargo deny check` prints `advisories ok, bans ok, licenses ok, sources ok`:

```toml
[advisories]
ignore = [
    # rsa 0.10.0-rc.19, pulled by crypto-glue 0.2.2 (webauthn-rs-core 0.6.2). The advisory is about
    # private-key operations; webauthn-rs only verifies RS256 signatures (public key). The rc series
    # already uses crypto-bigint 0.7. Drop when crypto-glue moves to rsa >= 0.10.0.
    { id = "RUSTSEC-2023-0071", reason = "public-key verify only (webauthn-rs attestation)" },
]

[bans]
skip = [
    # … existing syn@2 entry …
    # webauthn-rs 0.6.2 (pvault-server only). crypto-glue 0.2.2 still depends on argon2 0.5, which
    # drags in the previous RustCrypto generation; webauthn-rs never calls it. Drop with crypto-glue.
    { crate = "argon2@0.5", reason = "webauthn-rs -> crypto-glue, unused" },
    { crate = "password-hash@0.5", reason = "via argon2 0.5" },
    { crate = "blake2@0.10", reason = "via argon2 0.5" },
    { crate = "digest@0.10", reason = "via argon2 0.5 (blake2 0.10)" },
    { crate = "block-buffer@0.10", reason = "via digest 0.10" },
    { crate = "crypto-common@0.1", reason = "via digest 0.10" },
    { crate = "cpufeatures@0.2", reason = "via argon2 0.5 / blake2 0.10" },
    { crate = "rand_core@0.6", reason = "via password-hash 0.5" },
    { crate = "base64@0.21", reason = "webauthn-rs-core / -proto" },
    { crate = "thiserror@1", reason = "webauthn-rs-core" },
    { crate = "thiserror-impl@1", reason = "webauthn-rs-core" },
    { crate = "synstructure@0.13", reason = "proc-macro build dependency (asn1-rs-derive)" },
]
```

`cargo-deny` 0.20 refuses a crate in both `skip` and `deny` (tried: "a crate was specified in both `skip`
and `deny`"), so a `wrappers = ["crypto-glue"]` fence can't be combined with the skip. A reviewer has to
watch that nothing of ours starts using the old generation. None of these crates reach `pvault-core` or
any client: `webauthn-rs` is a server-only dependency.

**Alternatives if the exceptions are refused:** wait for a `crypto-glue` release on `argon2` 0.6 and `rsa`
0.10 (nothing newer than 0.2.2 on crates.io today), or vendor/patch `crypto-glue` (we'd own a crypto
facade: not recommended). There's no other maintained Rust WebAuthn RP library with attestation chain
verification that I'd prefer.

### 1.3 `Cargo.toml` lines

Workspace `Cargo.toml`:

```toml
# --- server: WebAuthn (research/webauthn-spike.md) ---
webauthn-rs = { version = "0.6.2", default-features = false, features = ["attestation", "danger-allow-state-serialisation"] }
```

`crates/pvault-server/Cargo.toml`:

```toml
[dependencies]
webauthn-rs.workspace = true
serde_json.workspace = true
```

`webauthn_rs::prelude` re-exports `Url` and `Uuid`. The server doesn't need `webauthn-rs-core` or
`-proto` directly; the one options tweak (§3.2, `hints`) is done on the JSON.

## 2. Origins

### 2.1 Configuration

```rust
let web = Url::parse("https://vault.example.com")?;
let webauthn = WebauthnBuilder::new("vault.example.com", &web)?
    .rp_name("password-vault")
    .append_allowed_origin(&Url::parse("chrome-extension://<pinned id>")?)   // Phase 4
    .append_allowed_origin(&Url::parse("https://linux.pvault.invalid")?)     // Phase 3
    .build()?;
```

- The **first** origin must be one whose host equals the RP ID or is a subdomain of it
  (`WebauthnBuilder::new`, `lib.rs:286`). `new(rp_id, chrome-extension://…)` and `new(rp_id,
  https://linux.pvault.invalid)` both return `Err(Configuration)`. Extra origins go through
  `append_allowed_origin`, which checks nothing.
- `allow_subdomains` and `allow_any_port` stay **false** (the defaults).
- The default timeout is 300 000 ms, which matches the 5-minute ceremony TTL.

### 2.2 What is accepted

`origins_match` (`webauthn-rs-proto/src/origin.rs`) does: exact `Url` equality → accept; scheme differs →
reject; both tuple origins → same scheme, same port, same host (subdomains only if allowed); otherwise
(opaque) → reject. `url` normalises `https://vault.example.com` to `https://vault.example.com/`
on both sides, lower-cases special-scheme hosts and drops the default port. A `chrome-extension:` URL is a
non-special scheme: its `origin()` is opaque, so only exact equality matches, and its host is **not**
lower-cased and its empty path is **not** `/`.

Registration then assertion with each `clientDataJSON.origin`, server configured with the web origin,
`chrome-extension://abcdefghijklmnopabcdefghijklmnop` (synthetic id), `https://linux.pvault.invalid`,
`pvault:linux` and `android:apk-key-hash:AAAA`:

| `clientDataJSON.origin` | Registration | Assertion |
|---|---|---|
| `https://vault.example.com` | accepted | accepted |
| `chrome-extension://abcdefghijklmnopabcdefghijklmnop` | accepted | accepted |
| `https://linux.pvault.invalid` | accepted | accepted |
| `pvault:linux` (opaque, configured exactly) | accepted | accepted |
| `android:apk-key-hash:AAAA` (opaque, configured exactly) | accepted | accepted |
| `https://vault.example.com/` | accepted | accepted |
| `https://VAULT.example.com` | accepted | accepted |
| `https://vault.example.com:443` | accepted | accepted |
| `https://vault.example.com:8443` | `InvalidRPOrigin` | — |
| `http://vault.example.com` | `InvalidRPOrigin` | — |
| `https://evil.vault.example.com` | `InvalidRPOrigin` | — |
| `https://example.com`, `https://git.example.com` | `InvalidRPOrigin` | — |
| `https://evil.example` | `InvalidRPOrigin` | — |
| `chrome-extension://<id>/` (trailing slash) | `InvalidRPOrigin` | — |
| `chrome-extension://<other id>` | `InvalidRPOrigin` | — |
| `chrome-extension://<ID IN UPPER CASE>` | `InvalidRPOrigin` | — |
| `moz-extension://<id>` | `InvalidRPOrigin` | — |
| `https://linux.pvault.invalid.evil.example` | `InvalidRPOrigin` | — |
| `https://macos.pvault.invalid` (not configured) | `InvalidRPOrigin` | — |
| `pvault:LINUX` | `InvalidRPOrigin` | — |

The three "accepted" variants of the web origin are spellings browsers never send; they're the same
origin, so accepting them is correct. Config pitfall, also tested: configuring
`chrome-extension://<id>/` **with** a trailing slash rejects the real extension (`InvalidRPOrigin`).
Configure the extension origin exactly as the browser serialises it: no trailing slash, lower-case id.

**Native clients.** iOS's native security-key API reports `https://vault.example.com`
(client-platforms B1; to confirm in Phase 7, OPEN-API-14), and Android runs the ceremony in an Auth Tab on
that origin, so neither adds an entry. Should a raw-CTAP Android fallback ever ship, its
`android:apk-key-hash:…` origin works as an exact entry (row 5).

### 2.3 RP ID and other client-data checks

| Case | Result |
|---|---|
| registration, rpIdHash = SHA-256("example.com") | `InvalidRPIDHash` |
| registration, rpIdHash = SHA-256("evil.example") | `InvalidRPIDHash` |
| assertion, rpIdHash = SHA-256("example.com") | `InvalidRPIDHash` |
| registration, `crossOrigin: true` | `CredentialCrossOrigin` |
| origin `https://linux.pvault.invalid` (label) but rpIdHash for evil.example | `InvalidRPIDHash` |

The rpIdHash check is the real binding for raw-CTAP clients: the authenticator computes it, so a Linux
client can choose its origin label (CR-21) but not another RP's credential.

**D38 platform ↔ origin binding needs our own check.** The builder can't make an instance without the
https origin (§2.1), so "an extension-only instance" isn't possible, and `finish_*` doesn't return the
origin it matched. After `finish_*` succeeds, the server parses `clientDataJSON` itself (the field is
public: `reg.response.client_data_json`, `cred.response.client_data_json`), reads `origin`, compares it
**as an exact string** with the one the ceremony's `platform` allows (api.md §2), stores it in
`satisfied_origin` and the audit log. Tested: the read-back gives
`"chrome-extension://abcdefghijklmnopabcdefghijklmnop"`. The crate has already checked that it's one of
the allowed origins.

## 3. Credential policy

### 3.1 Which API

| `Webauthn` method | UV | Attestation | BE credentials | Fit |
|---|---|---|---|---|
| `start_passkey_registration` | required | none | allowed | no: synced passkeys |
| `start_securitykey_registration` | **preferred** (`lib.rs:882`) | `direct` if a CA list is given | **allowed** (`reject_synchronised_authenticators(false)`) | no |
| **`start_attested_passkey_registration`** | **required** | **direct**, CA list mandatory | **rejected** | **yes** |
| `WebauthnCore` builders | anything | anything | anything | possible, but "unsafe experts only" and more code of ours |

"Attested passkey" is the crate's name for "a hardware key that does its own UV, attested by a known
CA": exactly a YubiKey with a PIN. The `securitykey` API was tested: UV=0 and BE=1 registrations are both
**accepted** there. It's for "UP-only second factor", which D52 rules out.

### 3.2 Options the server sends

`start_attested_passkey_registration(user_id, name, display_name, exclude, ca_list,
Some(CrossPlatform))` produces (verbatim, synthetic values):

```json
{ "publicKey": {
    "rp": { "name": "password-vault", "id": "vault.example.com" },
    "user": { "id": "BwcHBwcHBwcHBwcHBwcHBw", "name": "owner", "displayName": "owner" },
    "challenge": "EXFE8b6iaxtqR53iS23wopgc3qUDVtW8CC_iJikAhV4",
    "pubKeyCredParams": [ {"type":"public-key","alg":-7}, {"type":"public-key","alg":-35}, {"type":"public-key","alg":-257} ],
    "timeout": 300000,
    "excludeCredentials": [ { "type": "public-key", "id": "AQEBAQEBAQEBAQEBAQEBAQ" } ],
    "authenticatorSelection": { "authenticatorAttachment": "cross-platform", "residentKey": "discouraged",
                                "requireResidentKey": false, "userVerification": "required" },
    "hints": [ "client-device", "security-key" ],
    "attestation": "direct",
    "attestationFormats": [ "packed", "tpm" ],
    "extensions": { "credentialProtectionPolicy": "userVerificationRequired",
                    "enforceCredentialProtectionPolicy": true, "uvm": true, "credProps": true,
                    "minPinLength": true, "hmacCreateSecret": true } } }
```

and `start_attested_passkey_authentication(&creds)`:

```json
{ "publicKey": { "challenge": "…", "timeout": 300000, "rpId": "vault.example.com",
    "allowCredentials": [ { "type": "public-key", "id": "…", "transports": ["usb"] } ],
    "userVerification": "required", "hints": [ "security-key", "client-device" ],
    "extensions": { "uvm": true } } }
```

Against api.md §2:

| api.md §2 | Crate output | Action |
|---|---|---|
| `userVerification: "required"` | yes (both ceremonies) | — |
| `authenticatorAttachment: "cross-platform"` | yes, from the last argument | pass `Some(CrossPlatform)` |
| `residentKey: "discouraged"` | yes | — |
| `hints: ["security-key"]` | `["client-device", "security-key"]` | **override in the JSON** before sending. `hints` is not part of the stored state, so this is safe (tested: overridden options + a `toJSON()`-shaped response still finish). |
| `attestation: "direct"` | yes | — |
| `excludeCredentials` | yes, from `exclude` | — |
| (not in spec) | credProtect UV-required (enforced), `uvm`, `credProps`, `minPinLength`, `hmacCreateSecret`, `attestationFormats: ["packed","tpm"]`, algs ES256/ES384/RS256 | document in api.md; all harmless for a YubiKey |

The options are the WebAuthn L3 JSON form inside a `{"publicKey": …}` wrapper: clients pass
`ccr.publicKey` to `PublicKeyCredential.parseCreationOptionsFromJSON`. The response side accepts the
`toJSON()` form: `clientExtensionResults` is an alias, and the extra fields (`authenticatorAttachment`,
`response.publicKey`, `response.publicKeyAlgorithm`, `response.authenticatorData`) are ignored (tested).

`user.id` must be a `Uuid`: use the 16-byte `account_id` (data-model §1: all ids are UUIDv4). That also
works during sign-up, before the account row exists.

### 3.3 What is checked (synthetic authenticator, origin `https://vault.example.com`)

| Case | Result | `details.reason` (proposed) |
|---|---|---|
| baseline: UV, `packed` with x5c, allowlisted AAGUID, BE=0 | accepted | — |
| registration UV=0 | `UserNotVerified` | `uv_missing` |
| assertion UV=0 (credential registered with UV) | `UserNotVerified` | `uv_missing` |
| registration UP=0 | `UserNotPresent` | `uv_missing` (UP or UV) |
| registration BE=1 | `CredentialMayNotBeHardwareBound` | `synced_credential` |
| registration BE=1 BS=1 (synced passkey) | `CredentialMayNotBeHardwareBound` | `synced_credential` |
| registration BE=0 BS=1 (invalid) | `CredentialMayNotBeHardwareBound` | `synced_credential` |
| assertion BE=1 on a BE=0 credential | `CredentialBackupEligibilityInconsistent` | `synced_credential` |
| AAGUID not on the list (trusted CA) | `AttestationUntrustedAaguid` | `not_allowed_authenticator` |
| chain to a CA not in the list | `AttestationChainNotTrusted(NoMatchingIssuer)` | `not_allowed_authenticator` |
| `fmt: "none"` | `AttestationNotVerifiable` | `not_allowed_authenticator` |
| `packed` self-attestation (no x5c) | `AttestationNotVerifiable` | `not_allowed_authenticator` |
| credential id that is in `excludeCredentials` | `CredentialAlteredAlgFromRequest` (sic) | `excluded_credential` |
| no credProtect in authData | accepted | — |
| credProtect = 1 (UV optional) | **accepted** | — |
| `securitykey` API: registration UV=0 | **accepted** | (don't use that API) |
| `securitykey` API: registration BE=1 | **accepted** | (don't use that API) |

Notes:

- **BE at assertion** is rejected as "inconsistent with registration". Since BE=1 credentials are never
  stored, that is the same thing as "BE set". Map both errors to `synced_credential`.
- **`excludeCredentials` at the server** is a credential-id comparison, reported with the misleading
  `CredentialAlteredAlgFromRequest` (the same variant is used when the authenticator ignores
  `pubKeyCredParams`, `core.rs:723`; the exclude check is `core.rs:745`). The real enforcement is on the authenticator, which refuses to
  create a second credential when it recognises one of the listed ids. The server must also keep
  `credential_id` unique across all accounts (the crate's docs say "you MUST assert"; the PK does it).
- **credProtect is requested, not verified.** The crate doesn't check the authenticator's credProtect
  output. That's acceptable: UV is checked on every assertion anyway, so credProtect is defence in depth
  on the key. The Phase 3 raw-CTAP client should still send credProtect 3 (`userVerificationRequired`).
- **AAGUID is only enforced for `packed` and `tpm`** (`core.rs:707`). Any other format with a non-blanket
  CA fails with `AttestationFormatMissingAaguid`, so a YubiKey answering in `fido-u2f` format would be
  refused. YubiKey 5 answers `packed` over CTAP2 (the real vector below is `packed`).
- Error mapping for the rest: `InvalidRPOrigin` / `CredentialCrossOrigin` → `wrong_origin`;
  `InvalidRPIDHash` → `wrong_rp_id`; `MismatchedChallenge`, `InvalidClientDataType`, parse errors →
  `invalid_response`; `CredentialNotFound` → `unknown_credential`; `CredentialPossibleCompromise` →
  `possible_clone` (§7).

### 3.4 Real YubiKey data

The YubiKey 5Ci registration vector from `webauthn-rs-core` (`core.rs`, `test_registration_ipados_5ci`:
`packed`, x5c issued by "Yubico U2F Root CA Serial 457200631", AAGUID `c5ef55ff-…`, flags UP+AT, **no
UV**), replayed through `WebauthnCore::register_credential` with a hand-made state carrying its challenge:

| CA list | UV policy | Result |
|---|---|---|
| all 71 MDS Yubico AAGUIDs under their MDS roots (§4) | preferred | accepted, metadata `Packed { aaguid: c5ef55ff-ad9a-4b9f-b580-adebafe026d0 }` |
| same | required | `UserNotVerified` (that key had no PIN) |
| U2F 2014 root, only `73bb0cd4-…` (YubiKey 5 FIPS) | preferred | `AttestationUntrustedAaguid` |

So the MDS root verifies a real Yubico chain, and the per-CA AAGUID list does its job. It also shows D52
in practice: a YubiKey without a PIN can't register. Browsers prompt the user to set a PIN when UV is
required and none is set; the UI should say so.

## 4. YubiKey AAGUIDs and roots

**Source.** The FIDO Alliance Metadata Service, `https://mds3.fidoalliance.org/` (blob no. 300,
`nextUpdate` 2026-12-01, 532 entries). The blob's RS256 signature was verified in this spike with the
leaf in its `x5c` header (`CN=mds.fidoalliance.org`), and the chain was verified **only** against
GlobalSign Root R3 (SHA-256 `CB:B5:22:D7:B7:F1:27:AD:6A:01:13:86:5B:DF:1C:D4:10:2E:7D:07:59:AF:63:5A:7C:F4:72:0D:C9:63:C5:3B`,
FIDO's documented MDS root): `openssl verify -no-CApath -no-CAstore` → OK. Yubico documents the list in
its support article "YubiKey hardware FIDO2 AAGUIDs"
(`https://support.yubico.com/hc/en-us/articles/360016648959-YubiKey-Hardware-FIDO2-AAGUIDs`), which renders
by JavaScript and couldn't be read as text; MDS is the machine-readable form of the same data.

"No FIDO MDS dependency" (api.md §2) still holds: we extract the list **once**, check it in, and the
server never talks to MDS. Refresh it when the owner buys a newer key model.

**Roots.** MDS gives each entry its `attestationRootCertificates`. Non-preview Yubico entries use eight
certificates in three PKIs:

| Label | Subject | SHA-256 (first 8 B) | Valid to |
|---|---|---|---|
| U2F-2014 | Yubico U2F Root CA Serial 457200631 | `0fa1386f80eb8713` | 2050-09-04 |
| FIDO-2024 | Yubico FIDO Root CA Serial 450203556 | `35f1a54b353bfb71` | 2060-04-30 |
| AR1 | Yubico Attestation Root 1 | `62760c6a6ef91679` | 9999 |
| AR1 | Yubico Attestation Intermediate A 1 | `4698a1d3389c3ec6` | 9999 |
| AR1 | Yubico Attestation Intermediate B 1 | `d4cc3f456fdaf4e7` | 9999 |
| AR1 | Yubico FIDO Attestation A 1 | `4ebabc9cbc964f72` | 9999 |
| AR1 | Yubico FIDO Attestation B 1 | `4eadda86ff62cff9` | 9999 |
| AR1 | Yubico FIDO Attestation B2 1 | `3c6fe819adbd80af` | 9999 |

All are RSA. For the AR1 entries MDS lists the root **and** its intermediates as trust anchors. That fits
`webauthn-rs`: its store (`crypto-glue` `X509Store::verify`) walks the x5c chain and then looks for a
store certificate whose subject equals the issuer of the last x5c certificate, so it works whether the key
sends the intermediate or not, as long as every AAGUID is inserted under **every** certificate MDS lists
for it (`AttestationCaListBuilder::insert_device_der` per pair). The store verifies `sha256WithRSA` and
`sha384WithRSA` signatures but not `sha512WithRSA`; only Root 1's own self-signature uses SHA-512, and the
store never checks an anchor's self-signature, so that doesn't matter.

**YubiKey 5 Series AAGUIDs** (MDS, non-preview; firmware from `authenticatorVersion`):

| MDS description | Firmware | AAGUID | Roots |
|---|---|---|---|
| YubiKey 5 Series | 5.1 | `cb69481e-8ff7-4039-93ec-0a2729a154a8` | U2F-2014 |
| YubiKey 5 Series | 5.4.2 | `ee882879-721c-4913-9775-3dfcce97072a` | U2F-2014 |
| YubiKey 5 Series | 5.7.1 | `19083c3d-8383-4b18-bc03-8f1c9ab2fd1b` | U2F-2014 |
| YubiKey 5 Series | 5.7.4 | `ff4dac45-ede8-4ec2-aced-cf66103f4335` | AR1 |
| YubiKey 5 Series (Consumer Profile) | 5.8.0 | `0a357157-9b18-4c8a-920e-d156e972b2f8` | AR1 |
| YubiKey 5 Series (Enterprise Profile) | 5.7.1 | `20ac7a17-c814-4833-93fe-539f0d5e3389` | FIDO-2024 |
| YubiKey 5 Series (Enterprise Profile) | 5.7.4 | `4599062e-6926-4fe7-9566-9e8fb1aedaa0` | AR1 |
| YubiKey 5 Series (Enterprise Profile) | 5.8.0 | `524de2de-982f-49b4-a769-2b5e3b73ad79` | AR1 |
| YubiKey 5 Series with NFC | 5.1 | `fa2b99dc-9e39-4257-8f92-4a30d23c4118` | U2F-2014 |
| YubiKey 5 Series with NFC | 5.4.2 | `2fc0579f-8113-47ea-b116-bb5a8db9202a` | U2F-2014 |
| YubiKey 5 Series with NFC | 5.7.1 | `a25342c0-3cdc-4414-8e46-f4807fca511c` | U2F-2014 |
| YubiKey 5 Series with NFC | 5.7.4 | `d7781e5d-e353-46aa-afe2-3ca49f13332a` | AR1 |
| YubiKey 5 Series with NFC (Consumer Profile) | 5.8.0 | `f4ce5fc0-57d3-46f5-a736-efb7d5bc63b5` | AR1 |
| YubiKey 5 Series with NFC (Consumer Profile) KVZR57-2 | 5.8.0 | `7dab85a5-d16d-4eaf-a7ef-4c1385b151c5` | AR1 |
| YubiKey 5 Series with NFC KVZR57 | 5.7.4 | `9eb7eabc-9db5-49a1-b6c3-555a802093f4` | AR1 |
| YubiKey 5 Series with NFC (Enterprise Profile) | 5.7.1 | `1ac71f64-468d-4fe0-bef1-0e5f2f551f18` | FIDO-2024 |
| YubiKey 5 Series with NFC (Enterprise Profile) | 5.7.4 | `6ab56fad-881f-4a43-acb2-0be065924522` | AR1 |
| YubiKey 5 Series with NFC (Enterprise Profile) | 5.8.0 | `41e39911-c669-4811-b860-c6ad0b411b96` | AR1 |
| YubiKey 5 Series with NFC - Enhanced PIN | 5.7.4 | `662ef48a-95e2-4aaa-a6c1-5b9c40375824` | AR1 |
| YubiKey 5 Series with NFC - Enhanced PIN (Enterprise Profile) | 5.7.4 | `b2c1a50b-dad8-4dc7-ba4d-0ce9597904bc` | AR1 |
| YubiKey 5 Series with NFC Enhanced PIN (Consumer Profile) | 5.8.0 | `0ebd9f2c-f685-441c-8c3e-a02a234a840a` | AR1 |
| YubiKey 5 Series with NFC Enhanced PIN (Enterprise Profile) | 5.8.0 | `9a3f2abd-a73d-439c-9ee7-1b53a857eaa7` | AR1 |
| YubiKey 5 Series with Lightning | 5.4.2 | `c5ef55ff-ad9a-4b9f-b580-adebafe026d0` | U2F-2014 |
| YubiKey 5 Series with Lightning | 5.7.1 | `a02167b9-ae71-4ac7-9a07-06432ebb6f1c` | U2F-2014 |
| YubiKey 5 Series with Lightning | 5.7.4 | `24673149-6c86-42e7-98d9-433fb5b73296` | AR1 |
| YubiKey 5 Series with Lightning (Consumer Profile) | 5.8.0 | `03012cb7-4fb2-42e7-9e8d-a81f10e2a5e9` | AR1 |
| YubiKey 5 Series with Lightning (Enterprise Profile) | 5.7.1 | `b90e7dc1-316e-4fee-a25a-56a666a670fe` | FIDO-2024 |
| YubiKey 5 Series with Lightning (Enterprise Profile) | 5.7.4 | `3b24bf49-1d45-4484-a917-13175df0867b` | AR1 |
| YubiKey 5 Series with Lightning (Enterprise Profile) | 5.8.0 | `c3479970-e58a-4f70-836f-853bf42fb063` | AR1 |
| YubiKey 5 FIPS Series | 5.4.2 | `73bb0cd4-e502-49b8-9c6f-b59445bf720b` | U2F-2014 |
| YubiKey 5 FIPS Series | 5.7.4 | `57f7de54-c807-4eab-b1c6-1c9be7984e92` | AR1 |
| YubiKey 5 FIPS Series (Enterprise Profile) | 5.7.4 | `905b4cb4-ed6f-4da9-92fc-45e0d4e9b5c7` | AR1 |
| YubiKey 5 FIPS Series with NFC | 5.4.2 | `c1f9a0bc-1dd2-404a-b27f-8e29047a43fd` | U2F-2014 |
| YubiKey 5 FIPS Series with NFC | 5.7.4 | `fcc0118f-cd45-435b-8da1-9782b2da0715` | AR1 |
| YubiKey 5 FIPS Series with NFC (Enterprise Profile) | 5.7.4 | `79f3c8ba-9e35-484b-8f47-53a5a0f5c630` | AR1 |
| YubiKey 5 FIPS Series with Lightning | 5.4.2 | `85203421-48f9-4355-9bc8-8a53846e5083` | U2F-2014 |
| YubiKey 5 FIPS Series with Lightning | 5.7.4 | `7b96457d-e3cd-432b-9ceb-c9fdd7ef7432` | AR1 |
| YubiKey 5 FIPS Series with Lightning (Enterprise Profile) | 5.7.4 | `3a662962-c6d4-4023-bebb-98ae92e78e20` | AR1 |
| YubiKey 5 CCN Series with NFC | 5.7.4 | `3aa78eb1-ddd8-46a8-a821-8f8ec57a7bd5` | AR1 |
| YubiKey 5 CCN Series with NFC (Consumer Profile) | 5.8.0 | `eb7ef748-cbe0-4b40-b8f6-07bd2d592d35` | AR1 |
| YubiKey 5 CCN Series with NFC (Enterprise Profile) | 5.7.4 | `4fc84f16-2545-4e53-b8fc-7bf4d7282a10` | AR1 |
| YubiKey 5 CCN Series with NFC (Enterprise Profile) | 5.8.0 | `3ec9c8d3-a5a7-415b-a7b5-f1d606368d3f` | AR1 |

"Enterprise Profile" AAGUIDs only appear on keys provisioned for enterprise attestation; listing them is
harmless. MDS has 29 further non-preview Yubico entries (YubiKey Bio, Security Key by Yubico, Security Key
NFC). Which models to allow is the owner's choice (D18 names none); the simplest rule is "every
non-preview Yubico entry in MDS". The 5Ci in §3.4 (`c5ef55ff-…`, firmware 5.4.2) matches row "with
Lightning, 5.4.2" in this table.

**Recommended shape in the repo:** a checked-in data file (e.g. `crates/pvault-server/data/yubico.toml`:
AAGUID, MDS description, list of root fingerprints) plus the eight DER certificates, produced by a small
script that verifies the MDS signature and chain first, as done here. The server builds one
`AttestationCaList` at start-up. The model name shown next to each key = the AAGUID's description.

## 5. What api.md §2/§4 asks that the crate can't do as written

### 5.1 Rule 4: "different attestation-certificate serials"

YubiKey attestation certificates are **batch** certificates: the leaf in the 5Ci vector is "Yubico U2F EE
Serial 737246328", and the 2014-era YubiKey 5 vector in the same file has "…Serial 413943488". FIDO
requires one attestation key to be shared by a large batch of devices (the privacy rule behind WebAuthn's
attestation-privacy section), so a serial identifies a batch, not a key. Two keys bought together very
likely share it. A rule "refuse a second registration with the same `attestation_serial`" would refuse
the owner's second YubiKey, and "different AAGUID-or-serial" can't distinguish two keys of one model and
batch.

**Closest faithful version:** keep rule 1 (`excludeCredentials` with every credential of the account and
of the sign-up / `needs_security_keys` window) as **the** guarantee. A YubiKey asked to register while one
of its own credentials is in the list refuses (`InvalidStateError` in the browser). Keep the "unplug the
first key" UI. Store the leaf serial, if at all, as information, with **no unique index**. Per-device
serials would need enterprise attestation, which Yubico only enables for RP IDs it has provisioned.

### 5.2 D38 origin binding

Done by the server on the parsed `clientDataJSON.origin` after `finish_*` (§2.3), not by the crate.

### 5.3 Sign counter across overlapping ceremonies

The counter check runs against the credential copy in the ceremony state (§7). The server adds a
compare-and-set on its own column.

### 5.4 `hints`

The crate sends `["client-device", "security-key"]`; the server overrides it to `["security-key"]` in the
options JSON (§3.2).

### 5.5 Registration state size

`AttestedPasskeyRegistration` carries the whole CA list (~40 KB JSON for 71 AAGUIDs under 8 CAs). Fine for
SQLite (rows are deleted 24 h after expiry; sign-up makes ≥ 2). If it matters: give each AAGUID a short
description in the list (29 AAGUIDs with 1-character descriptions: 17.8 KB), or use `WebauthnCore`
directly and store only the bare `RegistrationState` (441 B), passing the list at `finish`. Not worth the
extra code now.

### 5.6 Things that work as written

UV required (D52), `direct` + AAGUID allowlist with pinned roots (OPEN-API-8 / CR-4), BE rejection with
`attestation: direct`, `excludeCredentials`, all three origins (Phase 3–5) with one RP ID, step-up
`allowCredentials` minus `exclude_credential_id` (pass the account's keys without that one to
`start_attested_passkey_authentication`), and the 5-minute timeout.

## 6. Persistence

All JSON via `serde_json`. CBOR (`serde_cbor_2`) was measured too: 13 % smaller for the registration
state (34 846 B), 12 % larger for credentials. Not worth a second encoding.

| Blob | Type | Column | Size (JSON) |
|---|---|---|---|
| registration state | `AttestedPasskeyRegistration` | `ceremonies.webauthn_state` | 40 039 B with the 71-AAGUID Yubico list; 1 500 B with one CA and one AAGUID |
| assertion state | `AttestedPasskeyAuthentication` | `ceremonies.webauthn_state` | 4 312 B for 3 credentials (~1.4 KB each; it holds full copies) |
| new credential before commit | `AttestedPasskey` | `ceremonies.attestation_result` | ~1.4 KB |
| stored credential | `AttestedPasskey` | `webauthn_credentials.credential` | 1 394 B (P-256 key, x5c of one certificate, counter, flags, transports) |

Round trips tested: begin → JSON → back → finish succeeds for registration and assertion; a credential
read back from JSON authenticates.

What the server reads from an `AttestedPasskey` without extra features:

- `cred_id()` → `credential_id`.
- `attestation().metadata` → `Packed { aaguid }` → `aaguid`.
- `verify_attestation(&list)` → the `AttestationCa`; `aaguids()[aaguid].description_en()` → `model`.
- `attestation().data` (`Basic(chain)`) → leaf certificate, if the serial is kept as information (§5.1).

The credential JSON also holds the counter, BE/BS flags, the registration UV policy and transports. Treat
the blob as opaque and versioned by the crate: `webauthn-rs` has migrated its credential format before
(`CredentialV3` → `V5` in `-core/src/interface.rs`), so a crate upgrade must be tested against stored rows.

## 7. Sign counter and clone detection

`WebauthnCore` is built with `require_valid_counter_value: true` (`core.rs:215`). On assertion: if the new
counter or the stored one is > 0 and new ≤ stored → `CredentialPossibleCompromise`
(`authenticate_single_credential`). `AttestedPasskey::update_credential(&result)` raises the stored
counter and must be persisted.

| Case | Result |
|---|---|
| counter 5, stored 0 | accepted |
| counter 6, stored 5 | accepted |
| counter 6 again, stored 6 | `CredentialPossibleCompromise` |
| counter 3, stored 6 | `CredentialPossibleCompromise` |
| two ceremonies begun at stored 6; A finishes with 7 and is persisted | accepted |
| B then finishes with 7 too (its state still says 6) | **accepted** |
| authenticator that always reports 0 | accepted (no check possible) |

The last-but-one row is the gap: the state copies the credentials at `begin`, so within a ceremony's
5 minutes a stale copy can pass a repeated counter. Fix, in the same transaction as the ceremony
completion:

```sql
UPDATE webauthn_credentials
   SET credential = ?new_blob, sign_count = ?new, last_used_at = ?now
 WHERE credential_id = ?id AND (?new = 0 OR sign_count < ?new);
-- 0 rows changed with ?new > 0 → possible clone: reject the ceremony
```

`sign_count` starts at 0 at registration (the YubiKey's registration counter isn't exposed without
`danger-credential-internals`; starting at 0 only means the first assertion always passes the column
check, and the crate's own check still applies). On `possible_clone`: reject, audit, Pushover "YubiKey
<nickname> may be cloned". Don't delete the key automatically: that would let anyone with a recorded
assertion lock the owner out below the 2-key minimum.

## 8. Ceremonies: the calls

One `Webauthn` instance and one `AttestationCaList` for the process. `uid = Uuid::from_bytes(account_id)`.

| Ceremony (api.md) | begin | finish | then |
|---|---|---|---|
| `signup_register` (§3), `key_add` (§4.11) | `start_attested_passkey_registration(uid, username, username, Some(exclude), list.clone(), Some(AuthenticatorAttachment::CrossPlatform))`; `exclude` = the account's stored ids + every id in `attestation_result` of the same `window_id`; override `hints`; store state JSON | `finish_attested_passkey_registration(&reg, &state)` | origin vs `platform` (§2.3); `credential_id` unique; AAGUID + model (§6); store the `AttestedPasskey` in `attestation_result`, committed at `signup/finish` / `security-keys/finish` |
| `enrol` (§4.4), `login` for web (§4.3, D43) | `start_attested_passkey_authentication(&account_keys)` | `finish_attested_passkey_authentication(&cred, &state)` | origin vs `platform`; `result.user_verified()` is true by construction; sign-count CAS (§7); `update_credential` + persist; `satisfied_credential = result.cred_id()` |
| step-up (§4.9) | same, with `account_keys` minus `exclude_credential_id` | same | same; then the step-up record |

Map every `WebauthnError` to `422 webauthn_failed` with the `details.reason` in §3.3. All WebAuthn
failures count toward the rate limit when the ceremony is `authenticated` (CR-18).

Browser behaviour not tested here (no browser in the spike): Chrome and Firefox show a permission prompt
for `direct` attestation ("see the make and model of your security key"). If the user declines, the
browser sends anonymised (`none`) attestation and the registration fails with
`not_allowed_authenticator`. The registration UI should tell the user to allow it.

**Still to verify with hardware in Phase 2:** register and assert with the owner's two real YubiKeys
(model and firmware unknown here), in particular a firmware ≥ 5.7.4 key whose chain goes to "Yubico
Attestation Root 1" through MDS-listed intermediates; that path is reasoned from the store code, not run.

## 9. Spec changes to make

| # | File | Change |
|---|---|---|
| 1 | api.md §2 | Replace the "Phase 2 spike (blocking)" paragraph: resolved; `webauthn-rs` 0.6.2 accepts all three origins as configured strings (`append_allowed_origin`); configure them exactly as browsers serialise them (no trailing slash, lower-case extension id). The fallback isn't needed. |
| 2 | api.md §2, client-platforms.md B3 | Correct the CR-21 rationale: 0.6.2 matches opaque origins by exact equality, so `pvault:linux` would have worked. Keep `https://linux.pvault.invalid` (no reason to churn), drop "never compares equal". |
| 3 | api.md §2 (D38 binding) | State that the server reads `clientDataJSON.origin` after `finish_*` and compares it exactly with the origin the ceremony's `platform` allows; the crate only checks membership of the allowed set. |
| 4 | api.md §2 rule 4, data-model `webauthn_credentials.attestation_serial` + index | Attestation serials are per batch. Drop the "different serials" rule and the uniqueness use of the index; `excludeCredentials` (rule 1) is the guarantee. Keep the column as information or remove it. |
| 5 | api.md §2 rule 3 | Name the pinned PKIs (Yubico U2F Root CA Serial 457200631, Yubico FIDO Root CA Serial 450203556, Yubico Attestation Root 1 with its five intermediates, as MDS lists them) and the source: the list is extracted once from the signature-checked FIDO MDS3 blob and checked in; refreshed when a new key model is bought. Decide which models (only YubiKey 5 Series, or every non-preview Yubico entry). |
| 6 | api.md §2 WebAuthn policy | Record the options actually sent: `hints` overridden to `["security-key"]`; extensions credProtect (UV required, enforced), `uvm`, `credProps`, `minPinLength`, `hmacCreateSecret`; `attestationFormats` `packed`, `tpm`; algs ES256, ES384, RS256; `user.id` = `account_id`. Note credProtect output isn't verified (UV is, every time). |
| 7 | api.md §1.7 / §2 | `details.reason` values for `webauthn_failed`: `wrong_origin`, `wrong_rp_id`, `uv_missing`, `synced_credential`, `not_allowed_authenticator`, `excluded_credential`, `unknown_credential`, `possible_clone`, `invalid_response`. |
| 8 | api.md §4.11, data-model `webauthn_credentials` | Add `sign_count INTEGER NOT NULL DEFAULT 0` and the compare-and-set of §7; `possible_clone` → reject, audit, Pushover, no automatic removal. |
| 9 | data-model `webauthn_credentials.credential` | `webauthn-rs` **`AttestedPasskey`** as JSON (~1.4 KB), not `SecurityKey`. Opaque, crate-versioned: test stored rows on crate upgrades. |
| 10 | data-model `ceremonies.webauthn_state`, `attestation_result` | `AttestedPasskeyRegistration` / `AttestedPasskeyAuthentication` / `AttestedPasskey` as JSON; registration state is ~40 KB because it embeds the CA list. |
| 11 | api.md §4.11 (UI) | Registration UI: the key needs a PIN (the browser offers to set one); allow the browser's "make and model" prompt, otherwise the key is refused. |
| 12 | api.md §4.5 (Linux raw CTAP, Phase 3) | The client must send UV (PIN), credProtect 3 and the exact origin label; the server enforces UV and rpIdHash, not credProtect. |
| 13 | `deny.toml`, crypto.md §1 (CR-15) | Add the §1.2 exceptions, scoped to `webauthn-rs`, with a note in crypto.md §1 that `digest` 0.10 / `rand_core` 0.6 enter the **server** binary only, unused, through `crypto-glue`. Needs the orchestrator's and owner's agreement, since CR-15 names those crates. |
| 14 | workspace `Cargo.toml` | Add the line in §1.3. |
| 15 | api.md §9 OPEN-API-8 | Mark as confirmed implementable with `webauthn-rs` 0.6.2 (`start_attested_passkey_registration`). |
