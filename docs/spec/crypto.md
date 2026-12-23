# Crypto specification (v1)

Status: **draft, revised after the Phase 0 review and the owner's answers** (2026-11-12; see §17 and
§18), then aligned with the Phase 1 code (§19). Authoritative for the key hierarchy, the signed message formats, the challenge purposes and the shared
names in [README.md](README.md). Decisions D1–D56 are in [PLAN.md](../PLAN.md); the questions behind
D26–D55 are in [OWNER-DECISIONS.md](OWNER-DECISIONS.md). Where this document finds a decision weak, it
says so in [§15](#15-concerns-for-the-owner) and does not deviate.

Everything in this file is implemented once, in `crates/pvault-core`. No client implements any of it.

## 0. Scope and adversaries

| Adversary | What this spec promises |
|---|---|
| **Passive server / stolen backup** (DB file, blobs, any copy of a backup) | Learns ids, sizes (bucketed), timestamps, counts. **Can guess `MP` offline**: every backup holds `bundle_kek` and `AuthHash`, so each guess costs one client Argon2id (§2.5). There is no server-side pepper (D32). Mitigations: `MP` ≥ 80 bits (D33) and `age`-encrypted off-box backup copies (TM-R33). With the recovery kit, a backup decrypts at once (§7.3). |
| **Active malicious server** (the server root, live) | Cannot read items, forge items, swap items between slots, inject a vault key, or roll back below a device's high-water mark (§5). **Can** brute-force `MP` offline at Argon2id cost from the `AuthKey` it receives at every login (§2.5), replay that `AuthKey` until the next `MP` change, withhold or freeze updates (§5.3), and deny service. |
| **Active malicious server vs. the web viewer** | **No guarantee, on any browser.** The server serves the web viewer's code (D38: quick lookup, read and copy only). In Chromium MV3 an extension cannot read the bytes the page actually ran, so the web-bundle manifest (§16) is a **detector**, not a guarantee. Every "malicious server" row above holds only for code the server does not supply: the native apps (desktop, iOS, Android), the CLI/daemon and the extension (the daily driver, D38). A tampered viewer still receives `MP` and a YubiKey assertion at sign-in (D43), so it gets everything a full client gets; "viewer only" limits the honest UI, not a malicious one. |
| **Network attacker inside the tailnet** | TLS (Caddy) + D16/D26/D47 gate. Not a crypto concern here. |
| **Stolen unlocked device / code execution in a client process** | Out of scope for crypto. Reads whatever the session holds (§11). |
| **Stolen locked device** | Needs the platform biometric/PIN to release `KEK` (§8.3). A copied device signing key alone opens a session but no plaintext (§8.2). |

## 1. Primitives, crates and licences

> **Scoped exception (owner, D84):** server-side TPM 2.0 credential activation (`MakeCredential`, §26.11)
> is built from primitives exactly as the TPM 2.0 specification defines it, with test vectors. This is the
> only construction exempted from "no home-made cryptography", and only because it is a standard
> protocol with no maintained Rust implementation.

All crates come from **one release generation**, pinned in `Cargo.lock`, and were checked on crates.io on
2026-11-12. CI runs `cargo deny` with `multiple-versions = "deny"` for `rand_core`, `getrandom`, `aead`,
`digest`, `curve25519-dalek` and `sha2`, so two majors of these can never coexist. Every licence is
GPL-3.0-or-later compatible (Apache-2.0 is GPLv3-compatible; GPLv2-only compatibility doesn't matter here).

| Use | Primitive / standard | Crate (version) | Licence |
|---|---|---|---|
| Password KDF | Argon2id v0x13, RFC 9106 | `argon2` 0.6.0 (`zeroize`) | MIT OR Apache-2.0 |
| Key split, derivations | HKDF-SHA256, RFC 5869 | `hkdf` 0.13 + `sha2` 0.11 | MIT OR Apache-2.0 |
| Hashing, HMAC | SHA-256, FIPS 180-4; HMAC, RFC 2104 | `sha2` 0.11, `hmac` 0.13 | MIT OR Apache-2.0 |
| Symmetric AEAD | XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, RFC 8439 core) | `chacha20poly1305` 0.11 (aead 0.6) | MIT OR Apache-2.0 |
| Attachment streaming | STREAM (Hoang, Reyhanitabar, Rogaway, Vizár 2015), `StreamBE32` | `aead-stream` 0.6 | MIT OR Apache-2.0 |
| Public-key wrap of `VaultKey` | HPKE base mode, RFC 9180, KEM **X-Wing** (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem), KDF HKDF-SHA256, AEAD ChaCha20Poly1305. Decided (D35) | `hpke` 0.15 (features `mlkem`, `x25519`, `chacha`, `hkdfsha2`; pulls `x-wing` 0.1, `ml-kem` 0.3, `x25519-dalek` 3) | MIT OR Apache-2.0 |
| User signatures | Ed25519, RFC 8032 (pure), `verify_strict` + canonical public key (below) | `ed25519-dalek` 3.0 (`zeroize`, `rand_core`) | BSD-3-Clause |
| Device signatures on iOS/Android/TPM | ECDSA P-256 / SHA-256, FIPS 186-5 | `p256` 0.14 (`ecdsa`) for verification | MIT OR Apache-2.0 |
| Constant-time compare | — | `subtle` 2.6 | BSD-3-Clause |
| Secret hygiene | — | `zeroize` 1.9, `secrecy` 0.10 | MIT OR Apache-2.0 |
| RNG | OS CSPRNG | `getrandom` 0.4, `rand_core` 0.10 (§12) | MIT OR Apache-2.0 |
| MP normalisation | Unicode NFC, UAX #15 | `unicode-normalization` | MIT OR Apache-2.0 |
| `MP` strength estimate (§2.5, D56) | zxcvbn (Wheeler 2016) | `zxcvbn` 3.1.1 | MIT |
| Base32 (recovery kit, OTP seeds), base64url (wire) | RFC 4648; Crockford Base32 | `data-encoding` 2.11 | MIT |
| Recovery-kit QR | ISO/IEC 18004 | none in the core: each client renders the QR from the payload string and ECC level the core returns (§7.2) | — |
| Linux TPM | TPM 2.0 ESAPI | `tss-esapi` 7 | Apache-2.0 |

`x-wing` 0.1 and `ml-kem` 0.3 are pre-1.0 and unaudited. X-Wing is a hybrid: its shared secret stays as
strong as X25519 even if the ML-KEM part or its implementation is broken, provided the combiner is
correct (the KATs in §13 check it).

**Server-only exception to the one-generation rule (CR-15, D57).** `webauthn-rs` 0.6.2 (pvault-server
only) depends on `crypto-glue` 0.2.2, which pulls the previous RustCrypto generation: `digest` 0.10 and
`rand_core` 0.6 (with `argon2` 0.5, `password-hash` 0.5, `blake2` 0.10, `block-buffer` 0.10,
`crypto-common` 0.1, `cpufeatures` 0.2). They reach **only the server binary**, never `pvault-core`,
`pvault-wasm` or a client (check with `cargo tree -i digest@0.10`), and the server never calls them
(crypto-glue's argon2 is dead code there; the server's `AuthHash` is the core's `argon2` 0.6). `deny.toml`
lists each of them as a targeted `skip` with this reason instead of a tree skip, so a second version of
anything else is still refused. Drop the entries when `crypto-glue` moves to the current generation;
re-check at every `webauthn-rs` upgrade (research/webauthn-spike.md §1.2).

`curve25519-dalek` 5.0 comes in transitively, through `ed25519-dalek` 3, `x25519-dalek` 3 and `hpke` 0.15.
The tree holds one version of it (BSD-3-Clause), so the `cargo deny` ban above holds. The `kat` feature
of `hpke` 0.15 exports nothing a downstream crate can call, so it is not enabled; the HPKE known-answer
tests (§13) run through the core's own hooks, compiled only under `cfg(test)` or the `test-vectors`
feature.

**Ed25519 verification** (manifests, device signatures, the web bundle) is `verify_strict` plus the one
check it lacks: the public key `A` must be canonically encoded (decoding and re-encoding gives the same
bytes). In full: `A` decodes, is canonical and is not of small order; `S < L`; `R` decodes, is canonical
and is not of small order; then the cofactorless equation with `R` compared as bytes. One shared
function in the core does this for every caller.

Rejected: `ring` (no XChaCha/Argon2, licence mix), `libsodium` bindings (C dependency, WASM build pain),
`opaque-ke` (D19, see §2.5), a symmetric `UserSymKey` self-grant and a classical DHKEM(X25519) grant suite
(both superseded by X-Wing, D35).

**Suite agility.** None. v1 fixes the suite above. Every stored blob starts with, or is bound to, a format
byte `fmt = 0x01`. A future suite gets new domain tags (`pvault/v2/...`) and a migration, never negotiation.

### 1.1 Encoding rules (apply everywhere)

- Integers: **big-endian**, fixed width (`u8`, `u16`, `u32`, `u64`).
- Ids (`account_id`, `vault_id`, `item_id`, `device_id`, `attachment_id`, `recovery_id`): 16 raw bytes
  (UUID bytes; generator chosen in `data-model.md`, client-generated, random).
- Domain tags: ASCII string followed by one `0x00` byte, written `"pvault/v1/x"\0` below. Every HKDF
  `info`, AEAD AD, HPKE `info`, HMAC input and signed message starts with a distinct tag (§1.2).
- Variable-length fields inside hashed or signed structures: `u32` length prefix.
- Lists inside hashed or signed structures: sorted ascending by their key, keys unique.
- On the wire (JSON): binary as base64url without padding. In test vectors: lowercase hex.
- AEAD blobs: `nonce (24) ‖ ciphertext ‖ tag (16)` unless stated.

### 1.2 Domain tags

| Tag | Used in |
|---|---|
| `pvault/v1/auth-key` | HKDF info: `MK` → `AuthKey` |
| `pvault/v1/kek` | HKDF info: `MK` → `KEK` |
| `pvault/v1/recovery-wrap` | HKDF info: `RecoveryKey` → `RecoveryWrapKey` |
| `pvault/v1/recovery-auth` | HKDF info: `RecoveryKey` → `RecoveryAuthKey` |
| `pvault/v1/recovery-checksum` | SHA-256 prefix for the printed checksum |
| `pvault/v1/bundle/kek` | AD: user key bundle wrapped by `KEK` |
| `pvault/v1/bundle/recovery` | AD: user key bundle wrapped by `RecoveryWrapKey` |
| `pvault/v1/vault-key` | HPKE info: `VaultKey` grant |
| `pvault/v1/item-key` | AD: `ItemKey` wrapped by `VaultKey` |
| `pvault/v1/item/overview` | AD: item overview part |
| `pvault/v1/item/details` | AD: item details part |
| `pvault/v1/attachment` | AD: every attachment STREAM chunk |
| `pvault/v1/account-manifest` | Ed25519 message prefix (all `AccountManifest` kinds) |
| `pvault/v1/vault-manifest` | Ed25519 message prefix |
| `pvault/v1/item-record` | SHA-256 prefix for item record hash |
| `pvault/v1/device-login` | device signature message prefix (`DeviceSignKP`) |
| `pvault/v1/device-op` | device signature message prefix (`DeviceSignKP`) |
| `pvault/v1/device-key` | AD: `DeviceSignKP` seed wrapped by `KEK` (Linux without TPM, §8.1) |
| `pvault/v1/local-unlock` | AD: device-local `KEK` blob (§8.3) |
| `pvault/v1/prelogin-decoy` | HMAC input prefix: pre-login decoy `account_id` and salt for unknown usernames, keyed by `decoy_secret` (§2.4) |
| `pvault/v1/hibp-decoy` | HMAC input prefix: deterministic HIBP decoy prefixes and padding pool from `hibp_decoy_key` (api.md §7.1, CR-9) |
| `pvault/v1/web-bundle` | Ed25519 message prefix: web-bundle manifest (`ReleaseSignKP`, §16) |
| `pvault/v1/approval-keys` | `DeviceSignKP` message prefix: the device's local approval keys (§8.4) |
| `pvault/v1/device-key-change` | the **new** `DeviceSignKP` proves possession at an in-place key upgrade (§25, D74) |
| `pvault/v1/approval-touch` | SHA-256 prefix: `clientDataHash` of a local approval touch (§8.4) |
| `pvault/v1/stepup-challenge` | SHA-256 prefix: the derived WebAuthn challenge of a step-up, binding purpose and target (§8.2) |
| `pvault/v1/device-approval` | `ApprovalSignKP` message prefix: approvals, cancels and keyless confirmations (§26.5, D76) |
| `pvault/v1/approval-key` | the new `ApprovalSignKP` proves possession at registration (§26.5) |
| `pvault/v1/app-attest` | SHA-256 prefix: App Attest `clientDataHash` binding the device keys (§26.11) |
| `pvault/v1/self-grant` | **Retired** (D35 chose X-Wing). Never reuse this tag. |
| `pvault/v1/server-wrap`, `pvault/v1/auth-pepper` | **Retired** (D32: no `ServerStorageKey`). Never reuse these tags. |
| `pvault/v1/server-identity` | **Reserved**: app-level server identity key (OPEN-12); not used in v1 |
| `pvault/v1/vault-key-commit` | **Reserved for D15**: `VaultKey` commitment in a signed member list (§5.3, CR-24) |
| `pvault/v1/paste-root` | HPKE info: `PasteRootKey` grant to the user's own `UserKP.pk` (§23, D72) |
| `pvault/v1/paste-root-sig` | Ed25519 message prefix: `UserSignKP` signature over a paste-root grant (§23) |
| `pvault/v1/paste-key` | AD: `PasteKey` wrapped by `PasteRootKey` (§23) |
| `pvault/v1/paste/body` | AD: paste body (§23) |
| `pvault/v1/paste/file` | AD: every STREAM chunk of a paste file (§23) |
| `pvault/v1/paste-match` | HMAC input prefix: vault-secret match set (§23.7) |

## 2. Key hierarchy

```
 MP ──NFC──► Argon2id(salt, KdfParams) ──► MK (32)
                                            │ HKDF-Expand(PRK=MK)
                       ┌────────────────────┴────────────────────┐
              info "auth-key"‖account_id                info "kek"‖account_id
                       ▼                                          ▼
                 AuthKey (32) ──► server: AuthHash          KEK (32)  ◄── LocalWrapKey ◄── DeviceUnlockKey
                 (sent at login)  = Argon2id(AuthKey,         │          (device-local blob,   (SE / Keystore /
                                     server_salt)             │           §8.3)                  TPM, §8)
                                                             │ XChaCha20-Poly1305
 RecoveryKey (32) ─HKDF─► RecoveryWrapKey (32) ──────────────┤
       │                                                     ▼
       └──HKDF─► RecoveryAuthKey (32) ─► server:      UserKeyBundle = { UserKP.sk (X-Wing seed),
                                         RecoveryAuthHash               UserSignKP.sk (Ed25519 seed) }
                                                             │
                     HPKE base, X-Wing (to UserKP.pk) ───────┤ UserSignKP signs AccountManifest,
                                                             ▼            VaultManifest (§5)
                                                     VaultKey (32), one per vault
                                                             │ XChaCha20-Poly1305
                                                             ▼
                                                     ItemKey (32), one per item
                                                             │ XChaCha20-Poly1305
                                              ┌──────────────┴──────────────┐
                                        overview part                 details part
                                  (title, URLs, username …)  (secrets … AttachmentKey per file)
                                                                             │ STREAM
                                                                             ▼
                                                                      attachment blob

 DeviceSignKP (per device; P-256 in hardware or Ed25519) ── signs login / device ops (§8.1)
 ReleaseSignKP (owner, offline, §16)
```

### 2.1 Key table

| Key | Size | Origin | Lives (at rest) | Wrapped by | Changes when |
|---|---|---|---|---|---|
| `MP` | user-chosen | user | user's head only | — | MP change |
| `MK` | 32 B | Argon2id(NFC(`MP`), salt, `KdfParams`) | RAM, only during derivation; zeroized after HKDF | — | MP or `KdfParams` change |
| `AuthKey` | 32 B | HKDF(`MK`, `auth-key`) | never stored client-side; server stores only `AuthHash` | — | with `MK` |
| `KEK` | 32 B | HKDF(`MK`, `kek`) | RAM while unlocked; on device only inside the local blob (§8.3) | `LocalWrapKey` (device-local) | with `MK` |
| `UserKP` | X-Wing: 32 B seed / 1216 B pk | client RNG at sign-up | sk: server, inside `UserKeyBundle`; pk: server, in clear + in `AccountManifest` | `KEK`; `RecoveryWrapKey` | user key rotation (§9) |
| `UserSignKP` | Ed25519, 32 B seed / 32 B pk | client RNG at sign-up | same as `UserKP` | same | user key rotation |
| `RecoveryKey` | 32 B (256 bit) | client RNG at sign-up | **paper only** (recovery kit); never on server, never on disk | — | kit regeneration, **user key rotation**, recovery |
| `RecoveryWrapKey` | 32 B | HKDF(`RecoveryKey`, `recovery-wrap`) | RAM during recovery/regeneration/self-test only | — | with `RecoveryKey` |
| `RecoveryAuthKey` | 32 B | HKDF(`RecoveryKey`, `recovery-auth`) | server stores only `RecoveryAuthHash` | — | with `RecoveryKey` |
| `VaultKey` | 32 B | client RNG at vault creation | server, as HPKE grant per member | HPKE to member's `UserKP.pk` | vault key rotation (§9) |
| `ItemKey` | 32 B | client RNG at item creation | server, inside item record | `VaultKey` | full vault key rotation; never on edit |
| `AttachmentKey` | 32 B | client RNG per file upload | inside the item's **details** part | (`ItemKey` via details) | file replaced |
| `DeviceSignKP` | P-256 (hardware) or Ed25519 | device at enrolment | device (§8.1); pk on server | platform | re-enrolment (on iOS/Android also biometric enrolment change, D42) |
| `DeviceUnlockKey` | platform-defined (P-256 SE / AES-256 Keystore / TPM key) | platform hardware at biometric opt-in | hardware, non-exportable | — | biometric re-enrolment, opt-out, MP change |
| `LocalWrapKey` | 32 B | device RNG per local blob | device, wrapped by `DeviceUnlockKey` | `DeviceUnlockKey` | every MP entry |
| `ReleaseSignKP` | Ed25519 | owner, offline | owner (release signing, TM-R31); pk compiled into clients | — | release-key roll |

### 2.2 `KdfParams` record

Stored per account on the server, returned at pre-login, and **signed** inside the `AccountManifest` (§5).

| Field | Type | v1 value / rule |
|---|---|---|
| `alg` | u8 | `0x01` = Argon2id, version 0x13 |
| `m_kib` | u32 | memory in KiB |
| `t` | u32 | iterations |
| `p` | u32 | lanes; **must be 1** in v1 (WASM is single-threaded; lanes add no attacker cost) |
| `salt` | 16 B | client RNG at sign-up and at every MP change |

Canonical bytes (29 B): `alg ‖ m_kib ‖ t ‖ p ‖ salt`. Argon2 secret (`K`) and associated data (`X`) are
empty; output length 32.

`MK = Argon2id(P = UTF-8(NFC(MP)), S = salt, m = m_kib, t, p, T = 32)`. No trimming, no case folding.
NFC (not NFKC), so that compatibility characters are not collapsed, but composed and decomposed input from
different keyboards (iOS vs desktop) gives the same bytes.

**Parameters.** `OPEN-1`: concrete defaults come from `research/client-platforms.md` (its current
recommendation: 64 MiB / t=3 / p=1).

### 2.3 Downgrade protection (client-enforced)

A malicious server could serve weak `KdfParams` (or a new `account_id`) at pre-login so that the `AuthKey` it
then receives is cheap to brute-force. The client **must** check the response **before** running Argon2id
and sending anything.

**Remembered record.** Each device keeps, per `(server_origin, username)`, where `server_origin` is the
compiled-in `https://vault.example.com` and `username` is NFC-normalised and lower-cased: the `account_id`
and the last `KdfParams` it unlocked with. It is updated only after a successful unlock whose verified
`AccountManifest` head (§5.1) carries exactly that record. It is non-secret on-device metadata and
**must** persist on the device (D31, covered by D20).

| Check | Rule | On failure |
|---|---|---|
| Format | `alg == 0x01`, `p == 1`, `salt` 16 B | refuse, `kdf_unsupported` |
| Floor (compiled into core) | `m_kib ≥ FLOOR_M_KIB` and `t ≥ FLOOR_T` | refuse, `kdf_below_floor`; no override in the UI |
| Ceiling | `m_kib ≤ 262 144` (256 MiB) and `t ≤ 10` | refuse, `kdf_above_ceiling` |
| Account id | if remembered: `account_id == remembered.account_id` | refuse, `account_id_changed`. **No override**: only "forget this server" (= fresh device, §5.3) clears it |
| Params | if remembered: `m_kib ≥ remembered.m_kib`, `t ≥ remembered.t` | refuse, `kdf_downgraded` |
| Salt / params changed (and not lower) | allowed, with the notice "Your master password or its settings changed on another device" | — |
| After unlock | the record used equals the one in the verified `AccountManifest` head; if it differs from the remembered one, the verified chain from the HWM must contain the signed change to exactly this record | lock, `kdf_mismatch`, alert |

**Recommended floor:** `FLOOR_M_KIB = 65 536` (64 MiB), `FLOOR_T = 3`. The floor and the ceiling are
constants in `pvault-core`, changed only by a release. The floor must never be above the chosen default.
The iOS AutoFill extension never runs Argon2id (it unlocks via `DeviceUnlockKey` or hands off to the
main app), so the floor isn't lowered for it.

**Ceiling.** 256 MiB is below iOS Safari's reliable WASM memory (~300 MB, `client-platforms.md`), which
still matters for the web viewer on a phone. The
`KdfParams` upgrade flow (§9) refuses a target above the lowest per-platform ceiling of any enrolled
device (the core knows each device's platform from the device list), so an honest upgrade never locks out
the phone. The core's record check covers the floor and the compiled ceiling only; the per-platform
ceiling needs the device list, so the native app's upgrade flow checks it before calling the core.

A device without memory (first sign-in, cleared web storage) is protected by the floor only.

### 2.4 Auth-key split (D19)

```
AuthKey = HKDF-Expand(PRK = MK, info = "pvault/v1/auth-key"\0 ‖ account_id, L = 32)
KEK     = HKDF-Expand(PRK = MK, info = "pvault/v1/kek"\0      ‖ account_id, L = 32)
```

`MK` is already uniform, so HKDF-Extract is skipped (`Hkdf::<Sha256>::from_prk`). HKDF-Expand outputs with
different `info` are independent; knowing `AuthKey` reveals nothing about `KEK` except through guessing `MP`.

**Server storage.** `AuthHash = Argon2id(AuthKey, server_salt (16 B, server RNG), m = 19 456 KiB, t = 2,
p = 1)` as a PHC string. No pepper (D32). Verification with `argon2`'s `verify_password` (constant time).
The server never stores `AuthKey`.

A fast hash would stop pass-the-hash just as well, because `AuthKey` has 256 bits. The slow hash only adds
cost for someone guessing `MP` against a stolen `AuthHash`. It is cheap defence in depth.

**`AuthKey` is a replayable credential** (CR-22). Whoever sees one (Caddy's memory, a debug log, root) can
present it to every endpoint that takes `auth_key` until the next `MP` change. Endpoints that take it are
listed in `api.md`; each is an exposure. Accepted residual: only the server root is in that position.

**Pre-login, salt delivery, account existence.** `POST /v1/prelogin {username}` returns
`{account_id, kdf_params}` without authentication. For an unknown username the server returns a decoy:
`h = HMAC-SHA256(decoy_secret, "pvault/v1/prelogin-decoy"\0 ‖ u)` (`decoy_secret`: a 32 B server
random secret, name as in api.md and data-model.md), `account_id = h[0..16]`, `salt = h[16..32]`, and the
default parameters (`DEFAULT_M_KIB`, `DEFAULT_T`, `p = 1`). `u` is the UTF-8 of the username normalised as
in §2.3 (NFC, lower-case, NFC again: the core's `normalize_username`, the form `accounts.username` is stored
in), with no length prefix (it is the last field). So the decoy for a name is stable, and spellings that
reach the same account get the same decoy. Core: `kdf::prelogin_decoy`; vectors `prelogin-decoy.json`. Every endpoint that verifies an `AuthKey` (`auth/login`, `enrol/begin`, …) runs one
dummy Argon2id at the server parameters when the account is unknown, so timing doesn't differ either. With
a single user and the D16/D26/D47 gate this protects little; it is there so D15 doesn't leak account existence.

### 2.5 Honest comparison with OPAQUE (RFC 9807)

| Attack | Auth-key split (this spec) | OPAQUE (`opaque-ke`) |
|---|---|---|
| Stolen DB/backup, offline guessing of `MP` | **Yes**: trial-unwrap of `bundle_kek` (or a guess against `AuthHash`), one client Argon2id per guess. Accepted (D32). | No if the OPRF seed is kept out of backups; yes otherwise. |
| Live malicious server, offline guessing | **Yes**: it receives `AuthKey` at every login. One client Argon2id per guess. | Yes, with the OPRF key; same cost per guess. |
| Precomputation before a compromise | **Possible**: salt and params are public at pre-login to anyone past the gate, and in every backup. | Not possible. |
| Observer of a login (Caddy memory, debug log) | Gets `AuthKey`: offline guessing and replay. | Learns nothing usable. |
| Implementation risk | Small: HKDF + Argon2 + TLS. | Larger: OPRF, 3-message AKE, WASM + UniFFI ports of `opaque-ke`. |

Bottom line: the owner kept the split without a pepper (D19, D32). OPAQUE's one real gain here (an
uncrackable backup, if its OPRF seed stays out of backups) is not matched. A stolen backup and a **live**
compromised server are both bounded by `MP` entropy × Argon2id cost; the mitigations are the 80-bit
minimum (D33) and `age`-encrypted off-box backup copies (TM-R33), which keep the backup itself away from
an attacker who reaches only the backup storage. Rough cost at 64 MiB / t=3, assuming ~10³ guesses/s per
high-end GPU (bandwidth estimate, `OPEN-1` to measure):

| `MP` entropy (vs. the attacker's guessing model) | Expected GPU-time (half the space) |
|---|---|
| 30 bit (typical human password) | ~6 GPU-days |
| 40 bit | ~17 GPU-years |
| 50 bit | ~1.8·10⁴ GPU-years |
| 64 bit (5-word diceware ≈ 64.6) | ~2.9·10⁸ GPU-years |
| 70 bit | ~1.9·10¹⁰ GPU-years |
| 80 bit (7-word diceware ≈ 90.5 is above this; 6 words ≈ 77.5 is not) | ~1.9·10¹³ GPU-years |

Hence the requirement (D33, refined by D56): the client **must** refuse a weak `MP` at sign-up, at every
`MP` change and at recovery. The rule, as the owner decided it (D56):

> A master password passes if **either** (a) it contains distinct EFF long-list words and log2 of the
> word choices plus zxcvbn's estimate of the rest is ≥ 80 bits, with zxcvbn on the whole MP at its cap
> as a pattern guard (7 random words pass, 6 are refused), **or** (b) it has no list words, zxcvbn finds
> no pattern (estimate at its cap), and length × log2(size of the character classes used) is ≥ 80 bits.
> No override. The "zxcvbn ≥ 10^24" clause is retired.

Why: `zxcvbn` 3.1.1 counts guesses in a saturating `u64`, so its estimate stops at about 10^19.3 (≈ 2^64,
"its cap"); a "≥ 10^24" test can never pass. It also doesn't know that diceware words come from a
7,776-word list, and rates a random 6-word phrase far above 2^80. So list words are counted as
diceware, and `zxcvbn` judges only what is left and whether the whole `MP` hides a pattern.

In practice (b) needs about **20 or more random characters**: `zxcvbn` 3.1.1 reaches its cap only from
about 20 random characters (all four classes; 22 lower-case letters, 25 digits). The owner kept it that
strict on 2026-11-12 rather than loosening (b) to "no pattern found", which would accept about 13–14
random characters but also well-known phrases in languages `zxcvbn` has no dictionary for (the Polish
pangram `zażółćgęśląjaźń`). Diceware (7 words) is the easy path, and the generator offers it.

How the core reads (a) and (b) (revised 2026-11-12 after the security review found famous phrases
accepted; module docs of `strength` have the detail and the measurements):

- The `MP` is NFC-normalised first (the form the KDF hashes). Words are runs of ASCII letters, also split
  where an upper-case letter follows a lower-case one; a run (lower-cased) on the EFF long list is a
  word, and a listed hyphenated word (`t-shirt`) counts once. Only **distinct** words count; `w` words
  are worth log2(7776 · 7775 · … · (7777 − w)) bits. "The rest" is the text between and around the
  words, without the punctuation that touches a word (a trailing `!` must not lift 6 words over the
  line).
- **zxcvbn's estimate is never summed or used as "no pattern" when it is at its cap.** zxcvbn multiplies
  its matches' guesses, so any ~30 characters of dictionary words saturate the `u64`, and once saturated
  its choice of match sequence is arbitrary (`the quick brown fox jumps over the lazy dog` came back as
  one "bruteforce" match and passed). Instead the core **scans** a text: it cuts it (first 100
  characters, as zxcvbn) into pieces of at most 18 characters, where zxcvbn's estimate stays below 10^18
  and never saturates, lets zxcvbn read each piece, and keeps the cut whose matches have the smallest
  **sum of log2(guesses)**. Dictionary matches count at their rank-based guesses, with zxcvbn's floors.
  The scan yields *patterns* (bits of dictionary, spatial, repeat, sequence, date and regex matches) and
  *random* (bits of bruteforce runs that contain a letter or digit; a run of only spaces and
  punctuation is a separator and counts for nothing).
- **Pattern guard**: *patterns ≤ random*, i.e. what zxcvbn recognises may not outweigh what it can't.
- **(a)** passes if `diceware_bits(w)` + random + patterns of the rest ≥ 80, zxcvbn on the whole `MP` is
  at its cap, and, when the words alone are under 80 bits, the rest passes the pattern guard. 7 random
  words pass whatever else is there; 6 are refused; 6 words and a random digit pass (≈ 81.0; the digit
  `1` reads as a l33t "i" in zxcvbn 3.1.1 and is refused); 6 words and a symbol, a name or a keyboard
  walk are refused.
- **(b)** passes if zxcvbn on the whole `MP` is at its cap, the whole `MP` passes the pattern guard, and
  length × log2(classes used) ≥ 80. The owner's "zxcvbn finds no pattern" is read as the guard rather
  than "no match at all": zxcvbn finds a short word or a keyboard pair in most random strings, and a
  strict reading refused 15–20% of random ASCII strings and 55–70% of lower-case ones, more the longer
  they were. With the guard, every random ASCII string at the cap passed (22–32 characters, 2026-11-12)
  and 94–98% of lower-case ones, while every famous phrase in `mp-strength.json` is refused.
- Limit: the scan knows only zxcvbn's dictionaries. A phrase in another language reads as random once it
  is long enough (`Pchnąć w tę łódź jeża lub ośm skrzyń fig` passes (b)); `zażółćgęśląjaźń` is refused
  only because zxcvbn doesn't reach its cap on 15 characters.

**OC-1 tightening (owner 2026-11-25, D81; rule numbers D83 Q4).** Only wordlist diceware
(rule (a)) or truly random strings earn full bits; text the checker has no dictionary for is scored
conservatively. Rule (b) changes as follows; (a) is unchanged:

- In (b) the character-class estimate becomes (hybrid rule, orchestrator decision 2026-11-25, IP-1
  Q5, owner to confirm; it replaces D83 Q4's runs-only rule, which let short-word phrases through):
  - **phrase mode**: the `MP`, split on whitespace, has **at least 2 tokens made only of letters,
    each 2 or more letters long** (orchestrator decision 2026-11-25, IP-1 Q5, owner to confirm: a
    random password that merely contains a space is not a phrase). Then every letter (Unicode
    letters of any script, after NFC) counts **2 bits**, every whitespace character **0**;
  - **otherwise**: every maximal run of **5 or more letters** (case ignored for the run boundary)
    counts **2 bits per character**, and whitespace is an ordinary symbol;
  - everything else (digits, symbols, letters in runs of 1–4 outside phrase mode) keeps log2(size of
    the classes used in the whole `MP`).

  2 bits per character is an upper bound for natural-language text (Shannon's estimates for English
  are 0.6–1.3 bits per character; the margin covers other languages and mixed case). The total must
  still be ≥ the minimum (80 bits, or the policy's higher `mp_min_bits`), and zxcvbn's cap and the
  pattern guard still apply. A refusal that only this rule causes has its own reason,
  `letter_runs`.
- This is stricter than "truly random strings earn full bits" for random lower-case strings (a
  25-character one, ~117 bits, is refused): the effect below was put to the owner with Q4 and accepted
  (D83). The generator never produces lower-case-only random passwords for the `MP`.
- Effect (measured 2026-11-25 on 4000 random strings per row):
  - `Pchnąć w tę łódź jeża lub ośm skrzyń fig`: phrase mode, 32 letters = 64 bits, refused; without
    its spaces (one 32-letter run) also 64, refused. `zażółćgęśląjaźń` is refused (below zxcvbn's cap).
  - Random lower-case strings need 40 letters (exactly 80 bits); 30 are refused.
  - `ala ma kota i psa oraz rybki`: phrase mode, 22 letters = 44 bits, refused.
  - Random strings over the four ASCII classes (printable ASCII, space included) pass at 98.1 %
    (20 characters), 99.2 % (22) and 99.9 % (26); 0.03 % of them read as phrases.
  - Letters and digits: 81 % pass at 30 characters, 97 % at 36.
  - 7-word diceware passes through (a) as before; a natural sentence passes only past ~40 letters
    and only with the guard.
- The refusal message says which rule applied ("long runs of letters are scored as a phrase; use the
  generator's 7 words or a random password").
- Test vectors: `mp-strength.json` gains the Polish phrases above (with and without spaces), a
  40-character random lower-case string (pass) and a 30-character one (refuse).

The check runs in `pvault-core` (`strength` module; one estimator for every client); the generator
offers 7-word diceware with distinct words. A client must not offer an override. The floor is 80 bits
and can only be raised per install or per account (install-policy §3.2, D79).

### 2.6 Server storage key — removed (D32)

The owner declined a server-side pepper key (D32). The server stores `AuthHash` over `AuthKey` (§2.4) and
`bundle_kek` exactly as the client uploads it (§3.2); there is no at-rest wrap and no key to keep out of
backups. The section number is kept so that references from other files still resolve. Consequence: see
§0 and §2.5 (a stolen backup allows offline `MP` guessing).

## 3. User key pairs and the user key bundle

### 3.1 Generation

At sign-up the client draws the `UserKP` seed (32 B, X-Wing `KeyGen` from seed) and the `UserSignKP` seed
(32 B). Public keys are derived. The `UserKP` seed **is** the X-Wing private key: X-Wing's decapsulation
key is the 32 B seed itself (draft-connolly-cfrg-xwing-kem §5), and the public key comes from its
`GenerateKeyPairDerand`. HPKE's `DeriveKeyPair` is not used anywhere. The `UserSignKP` seed is the
RFC 8032 Ed25519 secret key. **Clients never trust a public key served by the server for their own
account**: after unwrapping the bundle they recompute both public keys and compare them with the
verified `AccountManifest` head; mismatch = lock + alert.

### 3.2 `UserKeyBundle`

Plaintext (65 B): `fmt (0x01) ‖ xwing_seed (32) ‖ ed25519_seed (32)`.

| Copy | Key | AD |
|---|---|---|
| `bundle_kek` | `KEK` | `"pvault/v1/bundle/kek"\0 ‖ account_id ‖ user_key_epoch u32 ‖ KdfParams (29 B)` |
| `bundle_recovery` | `RecoveryWrapKey` | `"pvault/v1/bundle/recovery"\0 ‖ account_id ‖ user_key_epoch u32 ‖ recovery_gen u32` |

Each: XChaCha20-Poly1305, fresh 24 B random nonce, blob = `nonce ‖ ct(65) ‖ tag(16)` = 105 B.
`user_key_epoch` starts at 1 and increments on user key rotation; `recovery_gen` increments on every new
`RecoveryKey`. Both blobs are committed by hash in every `AccountManifest` (§5.1, CR-8). Binding
`KdfParams` into the AD makes a lied-about record fail decryption (detection after the fact; prevention is
§2.3).

### 3.3 Vault key grants (HPKE)

`VaultKey` is wrapped to each member's `UserKP.pk` with **HPKE base mode** (RFC 9180 §5.1.1, single-shot
`seal`). Suite (D35): KEM X-Wing `0x647A`, KDF `0x0001`, AEAD `0x0003`. The KEM id is confirmed (OPEN-4, §14) and
pinned by a compile-time assertion and the KATs in §13.

```
info  = "pvault/v1/vault-key"\0 ‖ vault_id ‖ recipient_account_id ‖ vault_key_epoch u32
aad   = empty
grant = enc (1120) ‖ ct (32) ‖ tag (16)   = 1168 B
```

HPKE rather than a hand-rolled ECIES: it is a standard with test vectors and does the KEM + KDF + AEAD
key schedule. Base mode rather than
Auth mode: authorship comes from the signed `AccountManifest` (§5), which commits to the exact grant bytes
(`grant_hash`). **Without that signature a malicious server could wrap a key of its own choice to the
user's public key**, and the user would then write new items under a key the server knows. A client must
not use a `VaultKey` whose grant hash is not in a verified manifest.

**Opening a grant** takes the vault's entry from the **verified** account head as a required input:
`vault_id`, `vault_key_epoch` and `grant_hash`, as a type (`VerifiedGrant`) that only manifest
verification produces, so a caller can't pass a hash it computed from the served grant itself. The core
checks `SHA-256(grant)` against its `grant_hash` first (`grant_hash_mismatch`), then that the open context
names the same vault and `vault_key_epoch` (`grant_context_mismatch`), then `vault_key_epoch ≥ 1`
(`invalid_epoch`), then the length (1168 B), then decapsulates. There is no call that opens a grant
without it.

**Small-order X25519 points.** RFC 9180 §7.1.4's all-zero check belongs to DHKEM(X25519). X-Wing
(draft-connolly-cfrg-xwing-kem §5.4, §5.5) has no such check and `hpke` 0.15 adds none, so a small-order
X25519 component would leave the hybrid resting on ML-KEM alone. The core therefore refuses, with
`x25519_low_order`:

- a recipient public key whose X25519 part (bytes 1184–1215 of the 1216 B key) is a small-order point,
  whenever it parses a `UserKP.pk` (own key from the manifest, or a member's);
- a grant whose ephemeral X25519 part (bytes 1088–1119 of `enc`) is a small-order point, before
  decapsulation.

The test is X25519 with a fixed, public probe scalar: it gives the all-zero output exactly on the
small-order inputs (on the curve or its twist, in any encoding). It reuses `hpke`'s own DHKEM(X25519)
decapsulation, so there is no new curve code. Honest senders never produce such a point.

**Epochs start at 1.** `user_key_epoch`, `recovery_gen` and `signer_epoch` start at 1 and only grow; the
bundle AD and every manifest refuse 0. `vault_key_epoch` starts at 1 when the vault is created and
grows by one on every vault key rotation (§9); writers **must not** use 0, and the core refuses it
everywhere it appears: account-manifest vault entries and vault manifests (`malformed`), grant seal and
open (`invalid_epoch`), and the item key wrap, unwrap and part functions (`invalid_vault_key_epoch`).
Along the account chain `recovery_gen` never decreases (`recovery_gen_decreased`), and a kind 0x01
transition sets it to exactly the previous + 1 (§5.4).

Before sharing (D15), a member list signed by the vault owner must also commit to the key itself
(CR-24): `vault_key_commit = SHA-256("pvault/v1/vault-key-commit"\0 ‖ vault_id ‖ vault_key_epoch u32 ‖
VaultKey)`. XChaCha20-Poly1305 is not key-committing, so otherwise a malicious owner could hand two members
different `VaultKey`s and one `wrapped_item_key` that opens to a different `ItemKey` under each.

## 4. Item encryption

### 4.1 Item record

| Field | Bytes | Notes |
|---|---|---|
| `fmt` | 1 | `0x01` |
| `vault_id`, `item_id` | 16 + 16 | |
| `item_type` | u16 | registry in `data-model.md` |
| `revision` | u64 | client-set, starts at 1, +1 on every new record for the item (edit, re-encryption, key rotation) |
| `vault_key_epoch` | u32 | which `VaultKey` wrapped `wrapped_item_key` |
| `wrapped_item_key` | 72 | `nonce ‖ ct(32) ‖ tag`, key `VaultKey`, AD below |
| `overview` | var | AEAD blob, key `ItemKey` |
| `details` | var | AEAD blob, key `ItemKey` |

`ItemKey` wrap AD: `"pvault/v1/item-key"\0 ‖ vault_id ‖ item_id ‖ vault_key_epoch u32`.
`ItemKey` is reused across revisions of the item (fresh nonce each time it is re-wrapped). Revision 0 is
refused when a part is sealed or opened (`invalid_revision`).

Part AD (identical for both parts except the tag):

```
"pvault/v1/item/overview"\0  |  "pvault/v1/item/details"\0
‖ fmt u8 ‖ vault_id (16) ‖ item_id (16) ‖ item_type u16 ‖ revision u64
```

This stops moving a blob to another item or vault (ids), type confusion (a note decrypted as a login),
and swapping overview and details. It does **not** stop serving an older valid revision; that is §5.

**Why two parts.** `overview` = what the list, search, matcher and D20 platform indexes need: title,
URLs + match rules, username, icons, tags, flags (`sensitive`, `needs_rotation`), timestamps the user
sees. `details` = everything secret: passwords, TOTP seeds, notes, card numbers, passkey private keys,
SSH keys, password history, `AttachmentKey`s. Clients decrypt `details` only when they need a value, so
secrets of items not in use are not in memory (§10, §11). Exact field split: `data-model.md`.

### 4.2 Plaintext framing and padding

Plaintext = `len u32 ‖ payload ‖ 0x00 padding` up to the next multiple of **256 B** (minimum 256). The
payload is CBOR via `ciborium` (data-model.md §1.1); it need not be canonical, since every hash and
signature here is over ciphertext. Decryption must check `len ≤ total − 4` (`bad_frame_length`), that the
plaintext is **exactly** `padded_len(len)` bytes, i.e. `4 + len` rounded up to the next multiple of 256
(minimum 256), and that all padding bytes are zero (`bad_padding`). The exact-size rule gives every
payload one valid plaintext: a part padded further than a writer would pad it is refused. The server
therefore sees part sizes in 256 B buckets, not password lengths.

### 4.3 Nonces

Every AEAD encryption in this spec uses a fresh 24 B nonce from the OS RNG (§12). XChaCha20's 192-bit
nonce makes random collisions negligible (2⁻⁹⁶ at 2⁴⁸ messages per key). Never a counter, never reused;
re-encrypting the same plaintext gets a new nonce. The only exception is STREAM (§6), whose 19 B prefix is
random and whose counter is internal.

### 4.4 What the server sees

Ids, `item_type`, `revision`, `vault_key_epoch`, bucketed part sizes, attachment sizes, create/update
timestamps of its own, which device uploaded what, and the manifest structure (item count per vault).
`item_type` is visible by design (cheap, lets the server enforce size limits); `OPEN-5` if the owner
wants it hidden (move it into `overview`).

### 4.5 Key commitment

ChaCha20-Poly1305 is not key-committing. Partitioning-oracle attacks (Len–Grubbs–Ristenpart 2021) apply
to password-derived keys: a malicious server could serve a crafted `bundle_kek` and watch whether the
client proceeds. We accept this because the same server already receives `AuthKey` (§2.5) and can guess
offline without any oracle. Random keys (`VaultKey`, `ItemKey`) are not attacker-chosen while there is one
user; for sharing see §3.3 (CR-24).

## 5. Rollback, omission and swap protection

### 5.1 Mechanism: signed manifests + device high-water marks

Two kinds of chained manifest, signed with `UserSignKP` (Ed25519, `verify_strict`). Rotation and restore
**append** manifests; historic manifests are never rewritten.

**`AccountManifest`** (one chain per account, retained by the server forever)

```
body =
"pvault/v1/account-manifest"\0
‖ fmt u8 (0x01) ‖ kind u8            0x00 normal · 0x01 key transition (§5.4) · 0x02 restore (§5.5)
‖ account_id (16) ‖ seq u64 ‖ prev_hash (32, zeros for seq 1)
‖ user_key_epoch u32 ‖ recovery_gen u32 ‖ KdfParams (29)
‖ user_kem_pk (1216, X-Wing) ‖ user_ed25519_pk (32)
‖ bundle_kek_hash (32) ‖ bundle_recovery_hash (32)             SHA-256 of the 105 B blobs (CR-8)
‖ writer_device_id (16) ‖ created_at_ms u64
‖ abandoned_seq u64 ‖ abandoned_hash (32)                       kind 0x02 only, else zeros
‖ vault_count u32 ‖ vault_count × ( vault_id (16) ‖ vault_key_epoch u32 ‖ grant_hash (32)
                                    ‖ checkpoint_seq u64 ‖ checkpoint_hash (32) )   sorted by vault_id, unique
manifest = body ‖ sig (64, by user_ed25519_pk)
                ‖ [ sig_prev (64, by the previous epoch's user_ed25519_pk) ]       kind 0x01 only
```

**`VaultManifest`** (one chain per vault)

```
body =
"pvault/v1/vault-manifest"\0
‖ fmt u8 ‖ vault_id (16) ‖ seq u64 ‖ prev_hash (32)
‖ vault_key_epoch u32 ‖ signer_epoch u32 ‖ writer_device_id (16) ‖ created_at_ms u64
‖ item_count u32 ‖ item_count × ( item_id (16) ‖ revision u64 ‖ record_hash (32) )   sorted by item_id, unique
manifest = body ‖ sig (64, by the user_ed25519_pk of signer_epoch)
```

```
record_hash = SHA-256( "pvault/v1/item-record"\0 ‖ fmt u8 (0x01) ‖ vault_id (16) ‖ item_id (16)
                       ‖ item_type u16 ‖ revision u64 ‖ vault_key_epoch u32
                       ‖ wrapped_item_key (72, no length prefix)
                       ‖ overview (u32 len ‖ bytes) ‖ details (u32 len ‖ bytes) )
```

The fields are those of §4.1 in its order. `wrapped_item_key` has a fixed length, so only the two parts
carry a length prefix. `grant_hash = SHA-256(grant)`. A manifest's hash, used for `prev_hash`, HWMs and
checkpoints, is `SHA-256(manifest)` (body and every signature).

**Checkpoints.** Each vault entry in an `AccountManifest` names a verified head of that vault's chain
(`checkpoint_seq`, `checkpoint_hash`). The writer sets it to the newest vault head it has verified. Key
transitions and restores **must** set it to the vault heads they create. Normal account writes **should**
refresh it. Because the account chain is never pruned, checkpoints let a device re-prove vault continuity
without the vault chain (§5.6).

**Write rule.** Every item create/edit/delete, vault create/delete, grant change, `KdfParams` change, kit
change, key rotation and restore produces the next manifest(s) (`seq + 1`, `prev_hash` chained) in the
same atomic API call as the data change. The server accepts it only as a compare-and-swap on `seq`
(`api.md`). Deletion = the item is absent from the next manifest. A device **must not** sign an
`AccountManifest` whose `bundle_*_hash` differs from the blobs it uploaded or verified.

**High-water mark (HWM).** Per device, keyed by `(server_origin, account_id, chain kind, chain id)`:
`seq`, `hash`. Plus, per account, `epoch_keys`: `{user_key_epoch → user_ed25519_pk}` for every epoch the
device has verified, never shrunk. Plus, per account, `last_restore`: the seq and hash of the newest
restore manifest (kind 0x02) the device verified (§5.5 step 3). All non-secret; each device **must**
persist them (D31), and only after a whole sync verified.

**Read rule.** The client must verify, in order:

1. **Account chain from HWM to head.** The server supplies every manifest with `seq > HWM.seq` up to the
   head (`GET /v1/sync`, api.md §5.2). The first must have `seq = HWM.seq + 1` and `prev_hash = HWM.hash`;
   each next one `seq + 1` and `prev_hash` = hash of its predecessor; the last must equal the served head.
   If `head.seq = HWM.seq`, its hash must equal `HWM.hash`. Signatures: kind 0x00 is verified with the key
   of the **current epoch established by the chain so far** (starting from `epoch_keys[HWM epoch]`), and its
   `user_key_epoch` must equal that epoch. Kind 0x01 follows §5.4, kind 0x02 §5.5. The head's
   `user_ed25519_pk` and `user_kem_pk` must equal the keys derived from the decrypted bundle (§3.1), and
   `SHA-256(bundle_kek)` the head's `bundle_kek_hash`.
2. **Each vault chain from its HWM to head** (`GET /v1/vaults/{vault_id}/manifests?after=`), with the same
   linkage rules. Each manifest is verified with `epoch_keys[signer_epoch]`. `signer_epoch` never
   decreases along a chain, and a manifest with `signer_epoch = e` is accepted only while `e` is current,
   or if its `seq <` the `checkpoint_seq` that the key transition into `e + 1` recorded for this vault
   (so a stolen old key can't extend a vault after the rotation). Strictly below: §5.4 step 1 makes the
   checkpoint manifest itself, signed with the new key, so an old-key manifest **at** that seq is never
   legitimate. The head must equal the served head and,
   if the account head's checkpoint for this vault is newer than the vault HWM, the chain must pass through
   that checkpoint.
3. Every item record it uses hashes to the listed `record_hash` at the listed `revision`.
4. No item outside the manifest is shown; every listed item is present (missing = error, not skipped).

Then it raises the HWMs to the heads. **Cost:** one signature verification and one SHA-256 per
manifest in the gap (~50 µs native each), plus the manifest bytes: ~56 B per item per vault manifest, and
~1.4 KB + 92 B per vault per account manifest. A device offline for 1 000 commits on a 2 000-item vault
downloads ~110 MB. **Chain unavailable** (410, or a link missing): **fail closed** (§5.6).

Device signatures are deliberately **not** used for integrity: the server controls the device registry
and could register a key of its own. Only the user's key, verified from inside the decrypted bundle, is
trusted. `writer_device_id` and `created_at_ms` are informational and shown in the UI ("last change:
Pixel, 10:42").

### 5.2 What this stops

| Attack | Stopped by |
|---|---|
| Serve an older revision of an item | `record_hash` + `revision` in the current manifest |
| Hide (omit) an item | listed item missing → error |
| Inject an item / vault | not in manifest, or manifest signature fails |
| Swap items or vaults | ids in AD + manifest |
| Roll back the whole vault or account | HWM + chain linkage on any device that has seen a newer state |
| Serve a fork with a higher `seq` | `prev_hash` chain must link to the HWM hash |
| Replace `bundle_recovery` / `bundle_kek` with garbage | `bundle_*_hash` in the head; kit self-test (§7.4) |
| Inject a server-chosen `VaultKey` | `grant_hash` in signed `AccountManifest` (§3.3) |
| Serve weak `KdfParams` / swap public keys | `KdfParams` and public keys in the signed `AccountManifest`; §2.3 |
| Extend the history with a rotated-out signing key | epoch rules (§5.4) |

### 5.3 Residual risk (state this to the owner)

- **Fresh device / cleared storage:** no HWM, so the server can serve *any* old, validly signed state.
  The UI shows the head's `created_at_ms`, writer device and `user_key_epoch`; the user is the only check.
  **This binds enrolment, not only recovery (D105 (h), audit run 2):** after the first verified sync
  of a freshly enrolled device, the enrolment's done screen shows the head's `seq`, `created_at_ms`,
  writer device and `user_key_epoch`, and says to stop and sign the device out if it looks older than
  the last change the user remembers (the same four fields as the recovery claim, §7.3 step 3).
  The core gives them (`Client::first_verified_head`: the head accepted with no remembered chain
  state; `None` once a state was carried over, §2.3); the Linux CLI and desktop show them from the
  daemon's enrolment result, the extension from the WASM session; Android and iOS follow (PLAN §7).
- **Fork / freeze:** the server can show device A and device B different branches after the fork point,
  or stop delivering updates to one device. Each device stays internally consistent. Detection only by
  comparing heads across devices (`OPEN-6`).
- **Old HWM:** a device whose HWM is old can be served any newer state the server holds that links to it.
- An attacker with `UserSignKP.sk` (`MP` + DB, or the kit + DB) can sign anything. That is full
  compromise; §9 says how to recover.
- **Vault membership is not signed.** `VaultManifest` lists items, not members, so a server can add a
  `vault_grants` row. Harmless single-user: clients use only grants listed in their own `AccountManifest`.
  **Must be fixed before sharing (D15):** a member list with each member's public keys and the
  `vault_key_commit` (§3.3), signed by the vault owner, inside `VaultManifest` (data-model OPEN-DM-1).
- **Ed25519 isn't post-quantum.** A future quantum attacker could forge manifests (integrity), not decrypt
  data (confidentiality, which X-Wing protects, D35).

### 5.4 User-key epoch transition (CR-2)

A user key rotation (§9) appends, in one atomic commit:

1. One `VaultManifest` per vault (`seq + 1`, chained), `signer_epoch = e + 1`, signed by the **new**
   `UserSignKP`. Item lists are unchanged unless the rotation also rotates vault keys.
2. One `AccountManifest` of **kind 0x01**: `user_key_epoch = e + 1`, the new public keys, new bundle
   hashes, new `recovery_gen` (§7, CR-3), every vault's new grant hash, and `checkpoint_*` = the heads made
   in step 1. It carries `sig` by the new key **and** `sig_prev` by the epoch-`e` key, both over the same
   body.

Verification of a kind 0x01 manifest: `user_key_epoch` = current + 1; `sig_prev` verifies with the
current epoch key; `sig` verifies with the body's `user_ed25519_pk`; `recovery_gen` = the previous
manifest's + 1 (§9, CR-3: every rotation makes a new `RecoveryKey`; otherwise `recovery_gen_not_bumped`,
or `recovery_gen_decreased` if lower). Then `epoch_keys[e + 1]` := that key and it becomes current. Any
other epoch change, or a transition with one signature, is rejected. A kind 0x00 manifest signed by an
older epoch key after a transition is rejected. Rotation never re-signs history.

`recovery_gen` along the chain (all kinds): it never decreases. Kind 0x00 may keep it or raise it (kit
regeneration and recovery raise it by one, §9). A kind 0x02 restore regression resets the baseline to the
restore manifest's, since a backup may predate a kit regeneration. The device keeps the HWM's
`recovery_gen` in its verifier state for this check.

### 5.5 Restore from backup (DC-26)

After a real disaster restore, the server's heads are older than the devices' HWMs, and every device
correctly refuses them. The legitimate path:

1. On one device the owner signs in with `MP` and a **YubiKey step-up**. The client shows: "The server
   is at change N from <date>. This device has seen change M from <date>. M − N changes will be lost",
   plus the vault changes that will be lost (the vault manifests this device has seen beyond the
   restored vault heads; item edits are vault-only commits, so M − N can be 0 while edits are lost).
   The owner confirms by typing the word `RESTORE`.

   **A restore is needed** when the device's account HWM is not in the restored account chain, **or**
   any of its vault HWMs is ahead of or off the restored vault chain: the restored vault head has a lower
   seq, or the restored chain has another hash at the HWM's seq, or the restored head no longer lists the
   vault. Otherwise the client refuses (`restore_not_needed`). (A vault HWM below the part of the restored
   chain that was served can't be compared and doesn't count.) **Availability fix (Phase 1):** the first
   implementation looked at the account HWM only, so a backup taken before vault-only commits could never
   be restored: every device refused the restored vaults as `rollback`, and the owner's device answered
   `restore_not_needed`. When the account HWM is in the restored chain, the kind 0x02 manifest abandons
   that HWM and links to it, so other devices take it through the linked path below.
2. The client verifies the restored chain as for a fresh device, then appends an `AccountManifest` of
   **kind 0x02** to the restored head: `abandoned_seq`/`abandoned_hash` = its own account HWM,
   `checkpoint_*` = the restored vault heads, signed with the current-epoch key (which must equal its
   `epoch_keys` for the restored epoch).
3. Another device with HWM `(M', H')` accepts the regression only if the served chain starts with a
   kind 0x02 manifest (the server serves the chain from the latest restore, below) and all of these
   hold:
   - its `user_key_epoch` is the epoch `e` the device knows as current, its `user_ed25519_pk` is
     `epoch_keys[e]`, and its signature verifies with that key;
   - `abandoned_seq ≥ M'`, and if `abandoned_seq = M'`, `abandoned_hash = H'` (otherwise the two
     histories forked: `fork`);
   - its `seq` is **above** the device's `last_restore` seq, if it has one (`restore_replayed`);
   - it names a checkpoint for every vault it lists.

   It then resets its account HWM to that manifest, resets every vault HWM and checkpoint to the
   manifest's checkpoints, records the manifest as `last_restore`, continues normal verification from
   there, and shows a persistent alert ("account restored from backup by <device> on <date>").

   **Security fix (Phase 1): restore replay.** Without the `last_restore` condition the rule could be
   replayed. `R`, a restore at seq `r`, carries `abandoned_seq = M`, the restoring device's old HWM, which
   is above `r`. After another device accepts `R` and moves on to HWM `r + k`, the conditions above still
   hold for `R` as long as `r + k < M`. A malicious server could serve the chain from `R` again and roll
   the device back to `R`, as often as it liked, dropping everything written after it. Remembering the newest verified restore and refusing any restore at or below its
   seq closes this. **Consequence:** a later restore from a backup **older than an earlier restore**
   appends its kind 0x02 manifest at a seq ≤ the earlier one's, so devices that saw the earlier restore
   refuse it; they must "forget this server" and enrol again, as in the residual below.

   A restore that **links** to the device's HWM (the device was behind the backup point, or only vault
   chains moved after it) is verified like any manifest of the current epoch. Nothing regresses at the
   account level, but the device's vault HWMs still move to the restore's checkpoints, it is recorded as
   `last_restore` (so serving the chain from it again is `restore_replayed` too), and the alert is shown.
   The alert's "regressed" flag is set when the account HWM went back **or** any vault HWM did (above the
   restore's checkpoint, at its seq with another hash, or a vault the restore no longer lists).

Server rules (api.md §5): a kind 0x02 commit is accepted only while `server_meta.restore_pending` is set,
which only the deploy restore script sets; while it is set, normal (kind 0x00) commits are refused until the
owner's restore manifest acknowledges it. `GET /v1/sync` serves the chain **from the latest restore
manifest** to any device whose account HWM is above the server head or doesn't match the chain, so step 3
can run. These are robustness rules: a malicious server gains nothing from them, because acceptance on the
device rests only on the user-signed kind 0x02 manifest, `abandoned_seq ≥ M'` and `last_restore`.

Residual: **a backup older than the last user-key rotation can't be restored past other devices' HWMs**,
because the restored state only holds the old epoch's keys and those were rotated for a reason. Other
devices must then "forget this server" and enrol again (fresh device). The same holds for a backup older
than an earlier restore (step 3). The TM-R33 restore test must include a device with a newer HWM, and a
replay of an already accepted restore.

### 5.6 When a chain is unavailable (CR-6)

| Chain | Missing link / 410 | Action |
|---|---|---|
| Account chain | never legitimate (retained forever) | **Fail closed.** Error "server history inconsistent". No re-anchor offered. |
| Vault chain | The server must retain vault manifests back to the oldest HWM of any non-revoked device **seen within the last 180 days** (it learns HWMs from `after=` parameters); devices unseen longer no longer pin history, so an honest server 410s only to such a device | **Automatic re-anchor, only outside the retention window:** if the device has no HWM for this vault, or its last verified sync of this vault is **more than 180 days** ago by its own clock, and the verified account chain holds a checkpoint for this vault with `checkpoint_seq ≥ HWM.seq`, re-anchor the vault HWM there (it is user-signed and reached through the verified account chain), then verify from it to the head. Otherwise fail closed (`chain_unavailable`): inside the window an honest server still holds the chain from the HWM. This is the path for a device returning after more than 180 days: its vault HWMs are past the retained window, and it re-anchors through the newest account-chain checkpoint at or above its vault HWM (always present if any account write refreshed checkpoints since; §5.1 "should refresh"). A re-anchor that skips a HWM the device had verified raises a **fork-suspect warning** the UI must show (vault, `from_seq`, `to_seq`; not a dismissable info line). If no checkpoint applies, or the device is inside the window, only the manual re-anchor below is left. |

**Security fix (Phase 1): fork hidden by a checkpoint.** The first implementation re-anchored
automatically whenever a newer checkpoint existed. A malicious server could fork vault V between devices
A and B; B's ordinary account write then refreshes V's checkpoint (§5.1) to B's branch; served to A as a
`410` (or with `head` = that checkpoint and no chain), A re-anchored onto B's branch with only an info
event, and A's own writes after the fork point disappeared. `merge_checkpoint` couldn't see it, since the
checkpoint and A's HWM are at different seqs. The retention window closes this: while the device's last
verified sync of the vault is within 180 days, the server must serve the chain from the HWM, and that
chain shows the fork (`fork`).

The device keeps, per vault, the time of its last verified sync of that vault (`last_verified_ms`, device
clock, set by every verified sync of the vault and by a manual re-anchor; unknown after a restore resets
the vault, and in state migrated from version 1). The verifier takes the device clock as `now`, never a
server-supplied time. Unknown, or later than `now` (clock moved back): fail closed. Residual: a server
that withholds a vault from a device for more than 180 days (every sync of that vault failing) can then
re-anchor it onto another branch; the fork-suspect warning is what the user sees, and comparing heads
across devices (`OPEN-6`) is the check. A device with no HWM for the vault has no own history to lose,
so it re-anchors without the warning (§5.3 fresh-device residual).

**Server retention (Phase 2 note; api.md §5.2, data-model §5.2).** What an honest server keeps so that
every case above verifies: the vault chain from (1) each granted account head's checkpoint **and** from
the checkpoint of its latest kind 0x02 manifest that lists the vault: a device with no vault HWM starts
at one of these; one whose account chain crosses a restore gets that restore's checkpoint as its vault
HWM with no last-verified time (§5.5, §5.7), so it can't re-anchor past it; a vault with no checkpoint is
never pruned; (2) the HWM of every non-revoked device seen within **190 days** (ten more than
`VAULT_RETENTION_MS`, so a device inside its own window by its clock never meets an avoidable `410`);
(3) the last 50. Clients read every vault's manifests from their HWM on every sync (that is how the
server learns the pin) and writers refresh checkpoints (§5.1). Consequence of (1): the chain from the
latest restore's checkpoint is kept until the next restore. Letting a device with no prior vault HWM
treat a crossed restore's checkpoint as a re-anchor point (HWM `None`) instead would let the server drop
it; that is a core change and is not made here.

Manual re-anchor of a **vault** chain (never the account chain) stays possible but can't be triggered by the
server alone. It needs all of the following:

- the served head is not older than the HWM (`head.seq ≥ HWM.seq`);
- `MP` re-entry, checked locally by re-deriving `KEK` and comparing in constant time;
- a YubiKey step-up;
- a full-screen warning showing the seq gap, the head's writer and time, "your data may have been rolled
  back or forked";
- an account event and an alert on the next sync of every other device.

It is never automatic and has no "don't ask again". It sets the vault's last verified time to `now`.

### 5.7 Fail-closed readings (Phase 1)

Where §5.1–§5.6 left a case open, the core takes the reading below. Every error is fail-closed: the
client locks and alerts, and the persisted state doesn't change.

| Case | Rule (error code) |
|---|---|
| Fresh device | The chain must start at seq 1, kind 0x00, `user_key_epoch` 1; that first key is trusted (§5.3). Anything else: `epoch_mismatch` or `chain_gap`. |
| Encoding | seq 0 refused; seq 1 needs a zero `prev_hash`; `user_key_epoch`, `signer_epoch`, `recovery_gen` and `vault_key_epoch` 0 refused (account vault entries and vault manifests, §3.3); `abandoned_*` non-zero exactly on kind 0x02; `sig_prev` present exactly on kind 0x01; a checkpoint with seq 0 (= absent) needs a zero hash; unknown kind and trailing bytes refused (`malformed`); unsorted or duplicate lists (`unsorted`, `duplicate`). |
| Kinds 0x01 and 0x02 | must name a checkpoint for **every** vault they list (`missing_checkpoint`). |
| Key transition | the new key must differ from the current one (`key_mismatch`); `user_key_epoch` above current + 1 is `epoch_jump`; `recovery_gen` must be the previous + 1 (`recovery_gen_not_bumped`). |
| `recovery_gen` | never decreases along the account chain (`recovery_gen_decreased`), checked from the HWM's value the device remembers (unknown on a fresh device or in migrated state: the first manifest sets it); a restore regression resets it to the restore manifest's. Kind 0x00 may raise it by more than one (only "never decreases" is enforced). |
| `epoch_keys` | never overwritten: another key for an epoch already known is `epoch_key_conflict`. |
| Checkpoints | two signed checkpoints of one vault at the same seq must agree, and one at the vault HWM's seq must equal the HWM (`checkpoint_mismatch`). A vault chain must pass through **every** signed checkpoint above its anchor (the newest one and each transition's), not only the newest; a head below one is `rollback`. |
| A served manifest that doesn't link | at or below the HWM seq: `rollback`; at HWM + 1 with another `prev_hash`, or a head at the HWM seq with another hash: `fork`; later: `chain_gap`. |
| Vault chain after a restore | the vault's `signer_epoch` is unknown until its next verified head; the never-decreasing rule restarts from there. |
| Automatic vault re-anchor (§5.6) | allowed without a vault HWM, or when the vault's last verified sync is more than 180 days (`VAULT_RETENTION_MS`, strictly more) before the device clock `now`; otherwise a chain served from the checkpoint, a head equal to the checkpoint, or a re-anchor point asked for after a `410` is `chain_unavailable`. Unknown last-verified time or one after `now`: `chain_unavailable`. A re-anchor that skips a verified HWM emits the fork-suspect warning after the re-anchor event. |
| Manual vault re-anchor (§5.6) | also refused when a signed checkpoint lies above the served head (`rollback`) or names another hash at its seq (`checkpoint_mismatch`). |
| Restore on the owner's device (§5.5 steps 1–2) | refused when the device has no HWM, or when its account HWM is in the restored chain **and** every vault HWM is on the restored vault chain at or below its head (`restore_not_needed`), or when the restored head isn't in the device's current epoch with the same key (`restore_unknown_epoch`). |
| Restore alert | "regressed" also when a vault HWM went back under a linked restore (§5.5). |
| `vault_key_epoch` along the chains (orchestrator 2026-11-22, audit run 1 / crypto §9, G8) | a vault's `vault_key_epoch` never decreases along the served account chain's entries (a kind 0x02 restore starts the comparison over) or along its served vault chain (`vault_key_epoch_decreased`); the verified vault head names the same `vault_key_epoch` as the verified account head's entry (`vault_epoch_mismatch`). A server can't forge either without the signing key: defence in depth. |
| Verifier state | version 2 adds per-vault `last_verified_ms` and the HWM's `recovery_gen`; a version 1 record is migrated with both unknown (fail-closed values, rows above). |

## 6. Attachments

- `AttachmentKey` (32 B) random per file, stored with `attachment_id`, file name, MIME type, plaintext
  size, `chunk_size` and `blob_hash = SHA-256(blob)` in the item's **details** part. The item record hash
  (§5) therefore pins the exact blob; replacing or rolling back a file without the item is detected.
- Construction: STREAM with `StreamBE32<XChaCha20Poly1305>` (`aead_stream::EncryptorBE32`): per-chunk
  nonce = `prefix (19 B random) ‖ counter u32 ‖ last_flag u8`. The last chunk is sealed with
  `encrypt_last`, so **truncation and reordering** fail authentication; an extension after the last chunk
  is rejected because no chunk may follow a `last_flag = 1` chunk.
- Chunk size: **64 KiB** plaintext (65 552 B ciphertext). Max file size 2³² chunks; the server limit is set
  in `api.md`. An empty file is one empty last chunk.
- **Canonical chunking.** A file of `n` bytes has `max(1, ⌈n / 65 536⌉)` chunks. Every chunk but the last
  is exactly 64 KiB; the last holds 1–65 536 bytes, and is empty only when the whole file is empty. So a
  64 KiB file is one full last chunk, never a full chunk plus an empty one. Decryption refuses any other
  shape (`noncanonical_chunking`), so a file has exactly one valid blob for a given key and prefix.
- Per-chunk AD (same for every chunk): `"pvault/v1/attachment"\0 ‖ fmt u8 ‖ vault_id ‖ item_id ‖ attachment_id ‖ chunk_size u32`.
- Blob layout: `magic "PVA1" (4) ‖ fmt u8 ‖ prefix (19) ‖ chunk₀ ‖ … ‖ chunkₙ (last)`.
- Decrypting clients must not release plaintext of chunk *k* to an output that can't be rolled back (e.g.
  "open with") before the whole blob has verified: the last chunk authenticated, nothing after it, and
  `SHA-256(blob)` equal to `blob_hash`. Streaming to a buffer in RAM is fine (D3: no attachment plaintext
  on disk; "save as" is an explicit user export).
- Leak: file size (to 64 KiB + exact last chunk). Accepted.

## 7. Recovery key and kit (D4, D18)

### 7.1 Key and derivations

`RecoveryKey` = 32 random bytes (256 bit, TM-R16). It is a uniform key, so it needs no slow KDF:

```
PRK             = HKDF-Extract(salt = account_id, IKM = RecoveryKey)
RecoveryWrapKey = HKDF-Expand(PRK, "pvault/v1/recovery-wrap"\0 ‖ recovery_gen u32, 32)
RecoveryAuthKey = HKDF-Expand(PRK, "pvault/v1/recovery-auth"\0 ‖ recovery_gen u32, 32)
```

The server stores `RecoveryAuthHash = Argon2id(RecoveryAuthKey, server_salt, 19 456 KiB, t=2, p=1)` and
`bundle_recovery`. It sees `RecoveryAuthKey` only during a
recovery, which reveals nothing about `RecoveryWrapKey` (independent HKDF outputs). 256 bit (TM-R16) keeps
a 128-bit margin even against Grover. The kit is typed rarely and is normally scanned.

**One `RecoveryKey` per user-key epoch (CR-3).** A new `RecoveryKey` is generated at sign-up, at every kit
regeneration, at **every user key rotation**, and at every recovery. So each kit opens bundles of exactly
one `user_key_epoch`, and the current kit can't open a pre-rotation `bundle_recovery` that the server or a
backup still holds. (Bumping `recovery_gen` alone would not do this: `recovery_gen` is public.)

### 7.2 Printed encoding

Crockford Base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`), 256 bit → 52 symbols (the last symbol
holds 1 key bit + 4 zero pad bits; nonzero pad bits are rejected), plus a 4-symbol checksum (the first
20 bits of `SHA-256("pvault/v1/recovery-checksum"\0 ‖ RecoveryKey)`): 56 symbols in 14 groups of 4.

```
PV1-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-CCCC
```

Input parsing, in this order. Each failure has its own code (the typo classes of `recovery-key.json`):

1. Drop spaces, tabs, CR, LF and hyphens. Map each remaining character: ASCII only, case-insensitive,
   `I` and `L` → `1`, `O` → `0` (Crockford). Count the symbols.
2. A character outside the alphabet after mapping (non-ASCII, `U`, punctuation) →
   `recovery_invalid_char`. It names the group (1–14) of the first such character when the count is right
   and the character isn't in the prefix.
3. Neither 56 symbols nor 59 → `recovery_wrong_length`.
4. 59 symbols whose first three aren't `PV1` → `recovery_bad_prefix` (with `PV1`, the prefix is dropped).
5. The 4 pad bits of the last key symbol (in group 13) not zero → `recovery_nonzero_padding`.
6. Wrong checksum → `recovery_bad_checksum`, with an optional group hint (below).

**Group hint.** The core tries every single-symbol substitution among the 52 key symbols (keeping the pad
bits zero) and every swap of two neighbouring key symbols, and checks the checksum group itself for one
wrong symbol or one swapped neighbour pair. Each fix that makes the checksum match marks its group; a swap
across a group boundary marks both groups. Only when exactly one group is marked does the UI say "typo
in group N?"; otherwise it gives no hint. It is a hint only: a 20-bit checksum misses ~1 in 10⁶ random
errors, and a missed typo just fails the self-test or server auth. The checksum is a function of the key
and adds nothing for someone who has the whole string.

QR: the same string, uppercase, QR alphanumeric mode, ECC level M. Plain text, no URL scheme (so a phone
camera does not open or upload it). The core returns the payload string and the ECC level; each client
renders the QR itself (the core has no QR crate). The kit also shows: account name, `https://vault.example.com`,
creation date, `user_key_epoch`, `recovery_gen`, and the warning text in §7.3.

**Getting it onto paper (CR-19).** The kit is rendered on the client only (TM-R16).

- **Primary path: write it down by hand** (14 groups of 4), then run the self-test (§7.4) on what was
  written.
- **Printing is offered, with what we can and can't promise.** Any print goes through the OS print
  pipeline:
  - CUPS spool files in `/var/spool/cups` are deleted after the job, not wiped, and kept if
    `PreserveJobFiles` is on;
  - "Save as PDF" printers write a file;
  - network printers may store jobs.

  We can't prevent spooling. The print dialog therefore warns: use a directly attached printer, not a
  network or PDF printer; on Linux set `PreserveJobFiles No`. The kit page sets no title or filename that
  hints at its content.
- The QR is printed only if the owner prints. Hand-written kits are typed in at recovery.
- **Windows kit file (OC-5, owner 2026-11-25).** Windows has no RAM-only folder, so the kit page is
  written to `%LOCALAPPDATA%\PasswordVault\run\` (user-only DACL) and opened in the default browser.
  That file **must** be deleted automatically: when the owner confirms in the app that the kit has been
  printed or written down, when the kit dialog closes for any reason, and at the latest 10 minutes
  after it was written; and at every app start any leftover kit file is deleted first. Deletion
  overwrites the file's contents once before unlinking (best effort; NTFS may keep copies). If the
  delete fails (the browser holds the file open, a permissions error), the app retries every 5 s for
  a minute, then shows a blocking warning naming the full path and telling the owner to delete it
  and empty the recycle bin; the warning is shown again at the next start while the file exists.
  The browser's own history and cache may keep the page: the dialog says so and suggests a private
  window. Linux keeps its tmpfs path (no change).

### 7.3 Recovery flow (crypto view; messages in `api.md`)

Recovery runs only in a native app: the desktop app, iOS or Android (D38). The web viewer offers no
recovery, and the extension doesn't either.

1. Client parses the kit, derives `RecoveryAuthKey`, `RecoveryWrapKey`.
2. `POST /v1/recover/start {account_id, recovery_auth_key, device}` → the server verifies against
   `RecoveryAuthHash` and starts the **24 h cool-down** (§7.5, D34): it answers with a `recovery_id`,
   `not_before` and `claim_until`, and returns nothing secret yet. Between `not_before` and `claim_until`
   (72 h later), a second `recover/start` from the same device, with the kit entered again, claims the
   recovery and returns `bundle_recovery`, the account chain and a recovery-scoped session.
3. Client unwraps the bundle and verifies the account chain as a fresh device (§5.3). It requires: the
   head's `bundle_recovery_hash` = `SHA-256(bundle_recovery)`, the bundle's `user_key_epoch` and
   `recovery_gen` = the head's, and the derived public keys = the head's. It shows `user_key_epoch` and
   the head's `created_at_ms` and writer. Then it chooses a new `MP` and a new salt, derives new `MK`,
   `AuthKey` and `KEK`, makes a new `bundle_kek`, and **always** a new `RecoveryKey` (`recovery_gen + 1`)
   and kit, which must pass the self-test (§7.4) before step 4.
4. `POST /v1/recover/finish` atomically stores: new `AuthHash`, `KdfParams`, `bundle_kek`,
   `RecoveryAuthHash`, `bundle_recovery`, and a signed `AccountManifest` (head + 1). The server **deletes
   all WebAuthn credentials and revokes all other devices** (D18); the user must then register ≥ 2
   YubiKeys before normal use.
5. A device revoked by the recovery **should**, on its next request, fetch the account chain from its HWM
   (`api.md` must allow this read for a revoked device), verify that the post-recovery head extends its
   HWM (§5.1, §5.4), and alert loudly if it doesn't.

**Why the kit is the most powerful secret:** with the kit and any device that passes the D16/D26/D47 gate,
an attacker gets the user's private keys (all data) and can lock the owner out (new `MP`, YubiKeys
removed). `MP` alone is not enough (YubiKey needed); the kit alone is. The gate means the kit is useless
from outside the owner's tailnet devices, **but** the kit plus any copy of a DB backup decrypts
everything offline, instantly, with no server contact, cool-down or alert (CR-25). The cool-down (§7.5)
protects account control, not confidentiality (D34). UI text must say this when the kit is shown.

### 7.4 Kit self-test (CR-8)

A local check that the kit opens the current `bundle_recovery`. It makes no recovery call and never sends
`RecoveryAuthKey`.

1. Parse the typed or scanned kit (§7.2), derive `RecoveryWrapKey` for the current `recovery_gen`.
2. Decrypt `bundle_recovery` (the freshly made one, or the one from `GET /v1/sync`) and check the AD fields.
3. Derive both public keys and compare them with the session's (or the new) keys, and check
   `SHA-256(bundle_recovery)` against the head's `bundle_recovery_hash` (once committed).

When: **before** the commit at sign-up, kit regeneration, user key rotation and recovery (the new kit must
pass, or the commit is not sent and the old kit stays valid); offered yearly afterwards (account policy,
`api.md`).

### 7.5 Recovery cool-down (D34)

> The cool-down, claim window and wrong-kit limit are install-time options (install-policy §3.7, defaults
> as below). On keyless accounts a recovery can't be cancelled (§26.3.2, D83: the kit wins); keyed
> accounts keep the Cancel row below unchanged.

A kit recovery takes effect no earlier than **24 h** after it starts. Any enrolled device can cancel it
until it finishes. It protects **account control** (who sets the new `MP` and YubiKeys), **not
confidentiality**: the kit plus any backup copy still decrypts everything offline at once (§7.3, C3).
Messages, errors and the server's state table are in `api.md` §4.12; the row is `recoveries` in
`data-model.md`.

**States:** `pending` → `claimed` → `finished`; from `pending` or `claimed` also `cancelled`, `superseded`
or `expired`. Ended rows are kept for audit, never deleted.

| Step | What happens |
|---|---|
| **Start** (`recover/start`) | The server verifies `RecoveryAuthKey`, then forgets it. It records `recovery_id`, `not_before = now + 24 h`, `claim_until = not_before + 72 h`, the recovering device (`device_id`, `sign_alg`, `sign_pk`), the node and the current `recovery_gen`. It sends a **high-priority Pushover** at once, records an account event, and returns `202` with no bundle, chain or session. At most one `pending`/`claimed` recovery per account. |
| **Pending** (24 h) | The account keeps working normally for enrolled devices (logins, unlocks, sync, commits, enrolment). Only a second `recover/start` is locked. Every enrolled device shows a persistent banner with the node, the time left and **Cancel recovery**. |
| **Recovering client** | Persists only `recovery_id`, `not_before` and its new `DeviceSignKP` (non-secret state and a device key, D3). It **must not** keep the kit, `RecoveryWrapKey` or `RecoveryAuthKey` on disk or across the wait; the user enters the kit again after `not_before`. It shows a countdown. |
| **Cancel** | From any enrolled device, in a session of kind `mp`, `unlock` or `web` (not `recovery`): device-op `0x0A` with `target = recovery_id` + a YubiKey step-up (§8.2, D42). No `MP` is needed beyond what the session already has. Allowed while `pending` or `claimed`. The row becomes `cancelled`; Pushover "Recovery cancelled by <device>". The owner should then regenerate the kit (§9), since whoever started the recovery holds it. |
| **Superseded** | A kit regeneration or a user key rotation (§9) changes `recovery_gen`, so an open recovery ends as `superseded` in the same transaction. Its kit would no longer verify anyway. |
| **Claim** (second `recover/start`) | Only after `not_before` and before `claim_until`, only from the same `device_id` + `sign_pk`, and only if `RecoveryAuthKey` verifies against the **current** `RecoveryAuthHash`. The row becomes `claimed`; the server returns `bundle_recovery`, the chain and a recovery session, and the client continues at §7.3 step 3. A claim may be repeated until `claim_until` if the recovery session lapsed. |
| **Expire** | A `pending` or `claimed` row past `claim_until` becomes `expired`. A new recovery starts from the beginning (another 24 h). |
| **Finish** | `recover/finish` from a `claimed` row (§7.3 step 4); the row becomes `finished`. |

If every YubiKey is lost (D18), no device can cancel, which is the intended case: the owner is the one
recovering and waits 24 h.

## 8. Devices

### 8.1 `DeviceSignKP`

Generated on the device at enrolment. Its public key is registered with the server together with a
WebAuthn assertion (D5a) and an `AuthKey` proof. Non-exportable hardware keys are the default where the
platform has them (CR-5); key material, not vault data, so allowed under D3.

Where the YubiKey assertion comes from (details in `api.md`):

- **iOS:** the **native** security-key prompt (`ASAuthorizationSecurityKeyPublicKeyCredentialProvider`) in
  a development-signed build, with the associated domain `webcredentials:vault.example.com?mode=developer`,
  so the device fetches `apple-app-site-association` itself over the tailnet (D29). The browser-sheet
  ceremony (`/ceremony` page) is only the fallback if the Phase 7 spike shows `?mode=developer` doesn't work.
- **Android:** Auth Tab / Custom Tab against the `/ceremony` page (unchanged).
- **Linux desktop / CLI:** raw CTAP2 to the YubiKey.
- **Extension and web viewer:** `navigator.credentials` in their own pages.

Which client may enrol what (D38): the native apps and the extension enrol themselves as devices. The web
viewer also registers its own `DeviceSignKP`, but asks for the YubiKey at **every** sign-in (D43, §8.2).
Registering YubiKeys, the device list, revoking other devices, kit and key changes happen only in the
native apps; cancelling a pending recovery works from any enrolled client (§7.5).

| Platform | Algorithm | Storage |
|---|---|---|
| iOS / iPadOS | ECDSA P-256 | Secure Enclave key, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, shared access group (app + AutoFill extension), access control `.privateKeyUsage` + `.biometryCurrentSet` (D42). The app or extension evaluates one `LAContext` (Face ID / Touch ID) per unlock and passes it via `kSecUseAuthenticationContext` to both this key and `DeviceUnlockKey`, so one prompt covers both and background refreshes reuse the context until lock (then `invalidate()`); non-exportable |
| Android | ECDSA P-256 | Keystore EC key, `PURPOSE_SIGN`, `DIGEST_SHA256`, StrongBox if present else TEE, `setUserAuthenticationRequired(true)` with a time-bound `setUserAuthenticationParameters(T, AUTH_BIOMETRIC_STRONG)` (D42); non-exportable. `OPEN:` Phase 8 picks `T` so that one biometric prompt per unlock covers login and refreshes while the app is in use |
| Linux with TPM 2.0 | ECDSA P-256 | TPM-resident signing key (`tss-esapi`), key blob usable only by this TPM in `~/.local/share/pvault/`; the TPM signs, the key is never unsealed. Any same-uid process can ask for signatures but can't copy the key. Not biometric-bound (the TPM can't check a fingerprint); the YubiKey step-up (§8.2) and D46 approvals are the protection. |
| Linux without TPM | Ed25519 | Seed wrapped by `KEK`: `XChaCha20-Poly1305(KEK, nonce, seed, AD = "pvault/v1/device-key"\0 ‖ account_id ‖ device_id)` in `~/.local/share/pvault/device.key`. Usable only after `MP` entry (the daemon needs `MP` at every start anyway). After an `MP` change elsewhere the blob no longer opens → the device enrols again (MP + YubiKey). |
| Extension / web viewer | Ed25519, else ECDSA P-256 | WebCrypto key, **non-extractable**, in IndexedDB (Ed25519 in Chromium ≥ 137, Safari 17, Firefox 129; P-256 where Ed25519 is missing). Not biometric-bound (no browser API for it). "Non-extractable" means only that the WebCrypto API won't export it: the key sits in the browser profile on disk, and a same-uid reader of the profile can copy it (X9). |

Biometric binding (D42) has two costs. A device with no biometrics enrolled gets the same key with
`.userPresence` (iOS) or `AUTH_DEVICE_CREDENTIAL` (Android) instead. And a change to the enrolled
fingerprints or face invalidates the key, so the device enrols again (`MP` + YubiKey), the same as
`DeviceUnlockKey` (§8.3).

**Signature formats** (`sign_alg`, bound into every signed message):

| `sign_alg` | Algorithm | Encoding |
|---|---|---|
| `0x01` | Ed25519, RFC 8032 pure, `verify_strict` + canonical `A` (§1) | 64 B. Public key 32 B; a non-canonical or small-order key is refused at enrolment and at verification. |
| `0x02` | ECDSA P-256 with SHA-256 over the message | 64 B IEEE P1363 `r ‖ s`. The client converts the DER from SecKey/Keystore and normalises to **low-S**. The core's verifier refuses high-S itself (`p256` accepts it, so the check is explicit) and `r` or `s` out of range. Public key: 65 B uncompressed SEC1 only (compressed forms refused, so a key has one registered encoding). |

The server stores `sign_alg` with the public key at enrolment and rejects a message whose `sign_alg`
differs.

**Challenge purposes: the single table** (api.md and data-model.md use these names and codes). Each
challenge is single-use and bound server-side to `(account, device, purpose)`. The server rejects a
signature whose `purpose` byte differs from the stored purpose of its challenge.

| `purpose` | Code | Challenge from | Endpoint | Message | `auth_key_hash` field |
|---|---|---|---|---|---|
| `login` | `0x01` | `POST /v1/auth/challenge {purpose: login}` | `POST /v1/auth/login` | device-login | `SHA-256(auth_key)` of the `auth_key` in the same request body |
| `unlock` | `0x02` | `POST /v1/auth/challenge {purpose: unlock}` | `POST /v1/auth/unlock` | device-login | 32 zero bytes |
| `refresh` | `0x03` | `next_challenge`, or `auth/challenge {purpose: refresh}` | `POST /v1/session/refresh` | device-login | 32 zero bytes |
| `enrol` | `0x04` | `POST /v1/enrol/begin` | `POST /v1/enrol/finish` | device-login | 32 zero bytes. `AuthKey` is verified at `begin`; the ceremony is bound to `sign_pk` from `begin` (CR-11). Nothing about `AuthKey` is kept between the calls. |
| `signup` | `0x05` | `POST /v1/signup/begin` | `POST /v1/signup/finish` | device-login | `SHA-256(auth_key)` of the same body |
| `recover` | `0x06` | `POST /v1/recover/start` | `POST /v1/recover/finish` | device-login | `SHA-256(auth_key)` of the same body (the new one) |
| `op` | `0x07` | `POST /v1/auth/challenge {purpose: op}` (session) | every device-op endpoint below | device-op | — |

Messages:

```
device-login = "pvault/v1/device-login"\0 ‖ sign_alg u8 ‖ purpose u8 ‖ challenge (32)
               ‖ account_id (16) ‖ device_id (16) ‖ auth_key_hash (32)

device-op    = "pvault/v1/device-op"\0 ‖ sign_alg u8 ‖ op_code u8 ‖ challenge (32)
               ‖ account_id (16) ‖ device_id (16) ‖ target (u32 len ‖ bytes) ‖ SHA-256(exact request body)
```

The server can verify `auth_key_hash` because the `auth_key` travels in the same request. `target` is the
path parameter of the endpoint as raw bytes (empty if none). The server derives `op_code` and `target`
from the route it is serving, not from the request (CR-12).

| `op_code` | Endpoint | `target` |
|---|---|---|
| `0x01` | `POST /v1/devices/{id}/revoke` | `device_id` (16) |
| `0x02` | `POST /v1/security-keys/begin` | empty |
| `0x03` | `POST /v1/security-keys/finish` | empty |
| `0x04` | `DELETE /v1/security-keys/{cred}` | credential id bytes |
| `0x05` | `POST /v1/account/password` (MP or `KdfParams` change) | empty |
| `0x06` | `POST /v1/account/recovery-kit` | empty |
| `0x07` | `POST /v1/account/policy` | empty |
| `0x08` | `POST /v1/account/commit` (incl. restore, §5.5) | empty |
| `0x09` | `POST /v1/account/rotate-keys` | empty |
| `0x0A` | `POST /v1/recover/{id}/cancel` | `recovery_id` (16) |
| `0x0B` | `POST /v1/devices/{id}/key` (D74 device key upgrade, §25; the caller's own id only) | `device_id` (16) |
| `0x0C` | `POST /v1/approvals/{id}/approve` (keyless, §26.4) | `approval_id` (16) |
| `0x0D` | `POST /v1/actions/{id}/cancel` (keyless, §26.3.2) | `action_id` (16) |
| `0x0E` | `POST /v1/approvals/{id}/deny` (keyless, §26.4) | `approval_id` (16) |
| `0x0F` | `POST /v1/devices/{id}/approval-key` (§26.5; the caller's own id only) | `device_id` (16) |
| `0x10` | `POST /v1/account/reanchor` (keyless start/finish of a manual re-anchor, §26.3) | `vault_id` (16) |
| `0x11` | `POST /v1/devices/{id}/attest` (attest the current keys, §26.11; own id only) | `device_id` (16) |

`boot_marker` (api.md §4.6) is sent beside the signature and is **not signed**: it is unauthenticated
policy data, like the local blob's `boot_id` (§8.3), and a rooted device can lie about it either way.

Ordinary requests use the short-lived bearer session token from `api.md` (no per-request signature). The
device signature proves "this enrolled device": an **access-control** fact enforced by the server, not an
integrity guarantee against the server (§5.1).

Revocation: the server marks the device revoked and refuses its logins and sessions (except the chain read
in §7.3 step 5). The device cannot be wiped remotely. If a revoked device may still hold a local `KEK`
blob (lost phone), the owner should change `MP`. If the attacker may also have a DB copy, see §9.

### 8.2 Login kinds and D22

| Kind | Proves | Allowed when |
|---|---|---|
| `MP` login | `AuthKey` + `DeviceSignKP` (+ WebAuthn on enrolment and on the web, D5a) | always |
| Quick unlock | `DeviceSignKP` only; `KEK` comes from the local blob | server: last `MP` login from this device ≤ 14 days ago (D22, adjustable), device not revoked, `boot_marker` unchanged |

`DeviceSignKP` is biometric-bound only on iOS and Android (§8.1, D42). On Linux and in the browser, whoever
can use it can open an `unlock` session and download ciphertext. That yields no plaintext without `KEK`,
which stays behind `DeviceUnlockKey`.

The web viewer has no quick unlock and asks for `MP` + YubiKey at **every** sign-in (D43).

> **Keyless accounts (D76, §26):** these operations are delayed actions instead of step-ups (§26.3), and
> new devices are approved from an enrolled device (§26.4). Keyed accounts: unchanged, as below.

**Operations that change who or what can reach the account need a YubiKey step-up** (CR-5, D42): device
revoke (`0x01`), security-key add (`0x02`) and remove (`0x04`), MP change (`0x05`), kit regeneration (`0x06`),
policy (`0x07`), key rotation (`0x09`), restore (`0x08` kind 0x02) and recovery cancel (`0x0A`) require a
fresh YubiKey assertion in addition to the device-op signature. Exception: a device revoking **itself**
(`0x01` with `target` = its own `device_id`, i.e. sign-out) needs no step-up, since it only takes access
away from the caller; revoking any **other** device does. A recovery cancel needs no `MP` beyond the
session's own (an `mp`, `unlock` or `web` session is enough), only the step-up (§7.5). An `unlock` session without step-up can only read, sync and
commit items. Adding a YubiKey takes **one** step-up: `key_add` is consumed by
`security-keys/begin` (`0x02`), and `security-keys/finish` (`0x03`) completes that begin's ceremony with
the device-op signature alone.

**How the step-up binds to the device signature.** The two are separate proofs checked together by the
server, not one combined signature (`api.md` owns the endpoints):

1. The session asks for a step-up for one `purpose`; the server runs a WebAuthn `get` with a **derived**
   challenge and, on success, records `(session, purpose, target, time)`. The session belongs to exactly one
   `device_id`. The challenge (orchestrator decision 2026-11-25, IP-4, owner to confirm):

   ```
   challenge = SHA-256("pvault/v1/stepup-challenge"\0 ‖ nonce (32, fresh random) ‖ purpose name (u32 len ‖ UTF-8)
                       ‖ target (u32 len ‖ bytes; empty for none) ‖ account_id (16) ‖ device_id (16))
   ```

   built by core's `device::stepup_challenge`, which the server and the clients both call. The server keeps
   `nonce` with the account event the step-up authorised and returns it, with the assertion
   (credential id, `authenticatorData`, `clientDataJSON`, signature), from `GET /v1/account/events/{event_id}` (api §19.5).
   Another device then checks the touch itself (`device::verify_stepup_assertion`): `type`
   `webauthn.get`, the challenge recomputed for the purpose and target it expects, `rpIdHash`, UP and UV,
   and the ES256 signature under the key's public key from a key list it trusts. This is the evidence of a
   keyed loosening of the signed account policy and of the downgrade to keyless (install-policy §5,
   §26.6). Vectors: `tests/vectors/stepup.json`.

   **The asking client checks the challenge before the touch (IP-9 weakness 1, D97).** `stepup/begin`
   also returns the `nonce` (`ceremony.stepup_nonce`, api §4.9). Before it hands the options to an
   authenticator, the client recomputes the challenge with core's `device::check_stepup_options` from
   the nonce and the **purpose and target it asked for** (and its own account and device ids) and refuses
   the ceremony (`stepup_challenge_mismatch`, nothing touched) when the options' challenge differs, the
   nonce is missing, or the ceremony is not a `stepup` for that purpose. For `key_remove` it also
   refuses an `allowCredentials` that is empty or names the key being removed (D97 review F3,
   `device::check_key_remove_credentials`): otherwise the server could collect that key's own
   `key_remove` assertion, which looks like the downgrade's evidence. Only the explicit downgrade
   (§26.6) asks for exactly the last key. A server (or a relay in front of
   it) can then no longer collect a touch labelled as one operation for another one, such as a key
   removal shown as a master-password change. The check is fail-closed: a server before D97 sends no
   nonce, so clients with the check need the server updated first. Covered: every client that runs the
   `get` itself with the core-checked options (native CTAP on Linux and Windows, the iOS prompt, WebAuthn
   in the extension and the viewer). **Not covered (residual, threat-model):** the Android handoff page
   (`/ceremony/…`) is served by the server, which builds the page's challenge itself, so a hostile
   server can still relabel a touch made there; its evidence (step 1) still shows the real purpose to the
   other devices.
2. The operation request carries the device-op signature (§8.1), which covers `op_code`, `target`, a fresh
   `op` challenge and `SHA-256(request body)`.
3. The server accepts only if the step-up was made **by the same session**, for the purpose that matches
   `op_code`, for **exactly** the same `target`, within 5 minutes, and was not used before. It consumes
   both. Targets: `policy` → optionally the signed record's `params_hash` (32 B; IP-4, orchestrator decision
   2026-11-25: a loosening's evidence is bound to the record it proves; a step-up without it proves no record),
   `revoke` → the device id, `key_remove` → the credential id being removed,
   `recover_cancel` → the `recovery_id`, `key_add` → optionally `SHA-256(C ‖ authData)` of a bound
   key add's registration (below); every other purpose has none. "Exactly" includes the empty
   target: a step-up made for a target can't be spent on a target-less operation. A record dated after
   the server's clock counts as expired. The core's check runs in this order: missing, other session,
   wrong purpose, wrong target, expired.

**Bound key add and the chain of trust (D88; orchestrator decision 2026-11-26, owner to confirm).** A
device trusts a security key's public key only if it registered the key itself (sign-up, a key add), proved
it with one assertion (the backfill), or holds **evidence chaining back to a key it already trusts**. The
keyed key add carries that evidence: `security-keys/begin {bound: true}` takes no step-up and returns the
registration ceremony with challenge `C`; after the registration, the device makes a `key_add` step-up
**with a key already on the account** for target `SHA-256(C ‖ authData)`, `authData` being the
registration's authenticator data (it holds the credential id and public key, so one touch vouches for
exactly one registration; orchestrator decision (A) 2026-11-26; pvault-core `key_add_target`); `finish` checks that record (same session,
`key_add`, exactly that target, within the validity window), consumes it and records a `key_add` evidence
event (api §19.5) holding the step-up assertion verbatim, its nonce and the registration's
`clientDataJSON` + `attestationObject`. The new key's entry in the signed key list cites that event as
`evidence`. Another device accepts the entry only if, with nothing taken from attestation-certificate
trust (pvault-core `policy::keys::key_add_evidence`):
- the step-up assertion verifies under an active key it already trusts, with the derived challenge
  recomputed for `key_add` and target `SHA-256(C ‖ authData)` of the event's registration, for the
  event's device (another credential's registration under the same `C` hashes to another target);
- the registration's `clientDataJSON` has `type` `webauthn.create`, an origin the native apps register
  from (the Linux and Windows labels, the web origin), and challenge `C`;
- the `attestationObject`'s `authData` has this RP's `rpIdHash`, UP and UV, and names the entry's
  credential id, AAGUID and exactly its COSE public key.

A `packed` self attestation's signature is verified too, and the result notes which format it was
(other formats are reported, not checked): the binding rests on the challenge and `authData`. Entries
proven this way join the device's trusted set, so a chain of adds is followed key by key. On keyless
accounts the entry's evidence is the applied `key_add` action instead (§26.6), accepted only while the
device's vetted record says `keyless` (on a keyed account an unsigned action proves nothing); it vouches only for the
public key its `summary.public_key_sha256` names (SHA-256 of the key's uncompressed SEC1 point, set by
the server at start from the verified registration; orchestrator decision (C) 2026-11-26). A device that
has no trusted set yet (it predates the chain of trust) seeds it once from the entries of its remembered
record that it added itself (`added_by`, decision (B)); every other key needs a touch on that device,
never trust on first sight of the server's list. Two cases are accepted
gaps (threat-model K10, K11): the first key after a recovery has nothing to chain from, and a device
that can't fetch an event (pruned after 180 days, or offline) has to confirm the key by touch.
Without `bound` (a `needs_security_keys` account with no key yet), the add works as before and the key
is unconfirmed on other devices until confirmed by touch.

**Which registration a bound add may use (D92 Q-B, narrowed by D93).** A bound add needs a
registration the client received **from the authenticator itself** (native CTAP, as the Linux daemon
does through libfido2). A registration relayed by the server can't be used: the credential
fingerprint the user confirms covers only the credential id, not the public key, so a compromised
server could return the confirmed id with a public key of its own and the user's step-up touch would
then vouch for that key. So the `/ceremony` page's registration, which `GET /v1/ceremonies/{id}`
returns to the starting session (api §4.5), never leads to a trusted-set entry or a signed key-list
entry. Android registers keys through that page, so it uses the **unbound** add only and shows each key
as not confirmed on that phone; such a key becomes trusted the D88 way on a device that talks to it
natively. The trusted set and the key-list writes are pvault-core's (`client::trusted_keys`, used by
the Linux daemon); a client stores only the set's bytes, which the core `KEK`-tags with the scheme of §26.5 (salt `pvault/v1/linux-local-tags`, the same on every client; `device::local_tags`): a set that fails the tag, as after an `MP` change on another device, reads as absent and is seeded again, never trusted (D96). Android hands the bytes to app-private storage through the FFI `TrustedSetStore`. Roadmap: native CTAP on Android (USB/NFC), so
the phone holds its own registration and can make the bound add.

So a copied device key alone can't perform these operations (no YubiKey), and a YubiKey touch made for one
operation can't be spent on another operation or another target. The device-op signature binds the
operation to the device; it adds no factor. Only the native apps offer these operations (D38), except
recovery cancel and revoking the caller's own device, which every client role may do (`api.md` §4.16).

The 14-day rule is enforced by the **server** (it knows the last `AuthKey` proof per device) and also by
the local blob's `not_after` (§8.3). The restart rule is enforced by binding the blob to the boot id.

### 8.3 `DeviceUnlockKey` and the local blob (D6)

To keep one core code path, the core seals `KEK` itself and the platform only wraps a 32 B random
`LocalWrapKey`:

```
local_blob = XChaCha20-Poly1305(LocalWrapKey, nonce, plaintext = KEK,
   AD = "pvault/v1/local-unlock"\0 ‖ account_id ‖ device_id ‖ user_key_epoch u32
        ‖ SHA-256(KdfParams) ‖ boot_id (16) ‖ not_after_ms u64)
stored  = local_blob ‖ platform_wrap(LocalWrapKey) ‖ boot_id ‖ not_after_ms
```

A new `LocalWrapKey` and blob are made at every `MP` entry. A blob with a different `boot_id`, or read when
`now > not_after_ms`, is deleted unread; the limit is inclusive (at `now = not_after_ms` it still
opens). An empty `platform_wrap` is refused when the record is written and when it is parsed. Clock and boot id are attacker-controlled on a rooted device, so these two
checks are policy, not crypto; the server-side 14-day check is the real one.

| Platform | `DeviceUnlockKey` | `platform_wrap` | User-auth binding | `boot_id` |
|---|---|---|---|---|
| iOS / iPadOS | Secure Enclave P-256 key (`kSecAttrTokenIDSecureEnclave`), access control `.privateKeyUsage` + `.biometryCurrentSet`, `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | `SecKeyCreateEncryptedData(pk, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM, LocalWrapKey)`; blob in Keychain (app group) | Face ID / Touch ID per decrypt; key invalidated on biometric enrolment change | sysctl `kern.bootsessionuuid` |
| Android | Keystore AES-256-GCM, `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`, `setInvalidatedByBiometricEnrollment(true)`, `setUnlockedDeviceRequired(true)`, StrongBox if available else TEE | AES-GCM via `BiometricPrompt.CryptoObject`, AAD = our AD | per-use strong biometric | `Settings.Global.BOOT_COUNT` (u32, zero-padded) |
| Linux, TPM 2.0 | TPM sealed data object under the SRK (`tss-esapi`), `PolicyAuthValue` = local unlock PIN (on a device with an approval key, the same PIN as the approval key's, §26.5.1); TPM dictionary-attack lockout limits guessing | TPM2_Create/Unseal of `LocalWrapKey`; `stored` kept in `$XDG_RUNTIME_DIR/pvault/` (tmpfs, gone at logout/reboot) | PIN typed in the daemon prompt. `fprintd` may gate the prompt but is **UI only**, not bound to the key | `/proc/sys/kernel/random/boot_id` |
| Linux, no TPM | none | — | — | — |
| Web viewer | none | — | — | — |
| Extension, standalone | none (no quick unlock; unlock needs `MP`) | — | — | — |
| Extension, paired (Linux, D65; Windows, D103) | none in the extension: it holds **no vault keys and no `KEK`**; it is unlocked exactly while the daemon is, over native messaging (§8.5), and the daemon's own row above applies | — | unlock happens in the daemon's prompt (D61) | — |

**Persistent variant (Linux, D64, per device, off by default).** With "Require the master password
after a restart" turned off, the record is sealed with `boot_id = PERSISTENT_BOOT_ID`
(`"pvault:persist:1"`, 16 B; its 7th byte can't occur in a kernel v4 `boot_id`) in the AD and the
trailer, and stored as `boot_marker (16) ‖ stored` in `~/.local/share/pvault/quick-unlock.persist`
(0600) with its own wrong-PIN count next to it, so it survives reboots until `not_after_ms` (the `MP`
entry + 14 days, as before). A persistent and a boot-bound blob can't stand in for each other: the
trailer is checked against the kind's expected id, and the AD binds it. The `TPM` sealing is
unchanged (`PolicyAuthValue` = PIN, DA lockout). The setting is a file
`quick-unlock.persistent` = `v2 ‖ g ‖ hex(HMAC-SHA-256(KEK, "pvault/v2/linux-quick-unlock-persistent"
‖ account_id ‖ device_id ‖ g u64))`, where `g` is a **generation** bumped by every change of the
setting (off, on, and turning quick unlock off) and recorded in a per-device secure note in the
Keyring vault ("pvault: quick-unlock setting, device …", D63's pattern: signed, server-versioned,
TM-R4) and in RAM. A setting whose tag verifies but whose `g` is below the record or the RAM floor
(a copy saved while it was off and written back after it was turned on) fails closed: it and the
persistent record are deleted, and the next seal is boot-bound. A PIN unlock through a persistent
record checks the tag under the `KEK` the record releases (constant time) before anything else, and
the generation once the vault is open; either failing deletes the record and the setting, drops the
vault and asks for the master password. `boot_marker` is the one sent at the `MP` login the record was sealed after (the
server stored it), so api.md §4.6's `restart` check passes after a reboot; that check is policy, not
crypto (above). Offline guessing is still impossible (the TPM checks the PIN); a thief of the
powered-off device gets online guesses bounded by the TPM's DA lockout. The 5-wrong-PIN limit (which
survives reboots) binds only guesses sent through the daemon: the count is a file the user owns, so
same-uid code or a thief who copies the record and unseals it with the TPM directly is bounded by the
DA lockout alone (audit run 1, documentation fix).

**Verify-only use (D66).** While unlocked, the same record (boot-bound or persistent) also checks the
PIN for a **user verification** (a passkey create or assertion, threat-model TM-R26): the daemon
unseals it through the TPM with the PIN (`PolicyAuthValue`), checks that the `KEK` it releases is this
session's (constant time; a record another same-uid process sealed under a PIN of its own releases
another one and is refused, audit run 1 C1; the same check guards "Confirm it's you", D61), and, for a
persistent record, the setting tag, then **discards** it at once. The accounting is the unlock's: the
attempt is charged to the record's wrong-PIN count before the TPM call, a right PIN resets it, the
fifth wrong PIN in a row deletes the record (then the `MP` is asked), and the TPM's DA lockout applies.
Nothing is resealed and the session is unchanged. No usable record → the `MP`.

No-TPM Linux, web viewer and standalone extension: no quick unlock; `KEK` lives only in RAM until lock, and unlock needs
`MP`. A software-wrapped `KEK` on disk (e.g. under a PIN-derived key) is **not** allowed: a short PIN is
brute-forced offline in seconds, which would quietly undo D3. PCR binding on Linux is not used (it breaks
on every kernel/firmware update); `OPEN-8` if the owner wants it.

### 8.4 Local approval keys (Linux, D46; added Phase 3)

The account's server credentials are credProtect 3 (D52), so a YubiKey hides them from a request
without the PIN. A D46 approval (ssh signature, Secret Service access, a secret released to a second IPC
client) should be one touch. So the Linux daemon keeps, per security key, a second credential that is
**local only**:

- made lazily at the first approval on that key: after a PIN approval (UV assertion for one of the
  account's server credentials over the approval hash below, which proves the key is the account's), a
  `makeCredential` on the same key with the same PIN (one more touch): RP id `pvault-approval.invalid`
  (reserved TLD, RFC 6761: no web origin can ever use it and it never equals the server's RP id),
  credProtect 2, `rk` = false, ES256. The server never sees it.
- stored in `~/.local/share/pvault/approval-keys.bin`, signed by the device's `DeviceSignKP` and
  wrapped in the Linux daemon's `KEK` tag (IP-9 review follow-up; the `pvault-tag v1` line of the
  local tagged files, §26.5.1 "Which key is the stored key"; a master-password change on this device
  tags it again under the new `KEK`):

```
approval-keys = "pvault/v1/approval-keys"\0 ‖ sign_alg u8 ‖ account_id (16) ‖ device_id (16)
                ‖ list(key) sorted by credential_id
key           = server_credential_id var ‖ credential_id var ‖ public_key (65, SEC1) ‖ sign_count u32
stored        = approval-keys ‖ signature (64)
```

- an approval = `getAssertion` with UP only, `allowCredentials` = the approval keys whose
  `server_credential_id` is still among the account's keys, `clientDataHash =
  SHA-256("pvault/v1/approval-touch"\0 ‖ challenge)` over a fresh 32 B random challenge (no
  clientDataJSON: no browser, no server). The daemon checks `rpIdHash`, the UP flag, the ES256 signature
  (DER, high-S accepted as in WebAuthn) over `authData ‖ clientDataHash`, and that the counter grew
  (unless 0 both times). Only then is the request approved; the new counter is stored.
- No approval key for the plugged-in key, or a file that doesn't verify (no tag or a wrong tag, wrong
  account/device/key, edited): the approval falls back to PIN + touch on a server credential, in the
  prompt overlay, which writes a fresh tagged file. A file from before the tag is refused the same way
  (once per install); it is never trusted on first use.

**What it protects:** a touch on one of the account's keys at this machine; a same-uid process can't
fake a touch (no HID access to forge a device; `uhid` is root-only) or replay an old one (fresh
challenge), and can't move a removed key's entry onto a current one or add its own key. That rests
on the `KEK` tag, not the signature: a TPM `DeviceSignKP` has no auth value, so a same-uid process with `/dev/tpmrm0`
access can sign a forged set, but it can't tag one without the `KEK`, which is in RAM only while the
vault is unlocked (the signature still binds the set to this device's key). **What it doesn't:** the
PIN (anyone holding the key can approve with a touch, as D46 intends); a same-uid process can delete
the file or put back an older tagged one under the same `KEK` (a removed key's entry still needs its
server credential among the account's keys; an older copy only brings back older counters, which
weakens the counter check for those keys); anything to the server.

### 8.5 Native-messaging pairing keys (Linux, D65; Windows, D103; TM-R42)

The extension paired with the daemon (protocol 2 of `pvault-nm-host`) and the daemon authenticate each
other end to end; the host only relays. Two keys, neither of them a vault key, and neither wraps
anything:

| Key | Algorithm | Where | Notes |
|---|---|---|---|
| Daemon NM key `D` | ECDSA P-256 | `$XDG_DATA_HOME/pvault/nm-daemon.key`, PKCS#8 DER, 0600, made by the daemon on first use and written atomically (a 0600 temporary file, fsynced, hard-linked into place, so an existing key is never overwritten; review D65A-4). A file that isn't a key is moved aside (`nm-daemon.key.corrupt-<ms>`) and replaced; existing pairings then fail authentication and the owner pairs again | Its public key is sent in `welcome` and pinned by the extension at pairing. Same-uid readable (X9) |
| Extension pairing key `E` | ECDSA P-256, WebCrypto, `extractable: false` | The extension's IndexedDB (`pvault-nm` / `keys`, entries `active` and `pending:<attempt>`) | A pairing makes a `pending` key that becomes `active` only after a `paired` whose `daemon_sig` verifies **and** the daemon's `ok` to `pair_confirm` (v2.2: the owner typed code 2). Its public key is pinned by the daemon in `$XDG_DATA_HOME/pvault/paired-browsers.json` (0600). "Non-extractable" means the WebCrypto API won't export it; the key material still sits in the browser profile on disk, so a same-uid reader of the profile can copy it, and same-uid code can use it in place (X9, threat-model §15) |

On Windows (D103) both daemon files are in `%LOCALAPPDATA%\PasswordVault\data\`. Instead of the mode
0600, each is created with a protected DACL that allows only the user's SID (the temporary file too, so
no wider DACL ever exists on it). Everything else in this section is the same code and the same bytes.

Encodings: public keys are 65-byte uncompressed SEC1 (`0x04 ‖ X ‖ Y`); signatures are ECDSA P-256 /
SHA-256 in the 64-byte IEEE P1363 form `r ‖ s` (WebCrypto's), high-S accepted by the daemon; binary
fields travel as base64url without padding. Lengths: `pairing_id` 16 B (daemon random), every nonce
32 B (OS random). Every hashed or signed string is `label ‖ 0x00 ‖ fields`, fixed-length fields in this
order:

Pairing (v2.1, commit then reveal; lead-approved 2026-11-17, review D65A-1; v2.2, code 2 back the
other way, review D65C-3):

```
commit_input = "pvault/v1/nm-pair-commit"\0 ‖ pair_ext_nonce (32)
code_input   = "pvault/v1/nm-pair"\0        ‖ ext_key (65) ‖ daemon_key (65) ‖ pairing_id (16) ‖ pair_daemon_nonce (32) ‖ pair_ext_nonce (32)
paired_msg   = "pvault/v1/nm-paired"\0      ‖ ext_key (65) ‖ daemon_key (65) ‖ pairing_id (16) ‖ pair_daemon_nonce (32) ‖ pair_ext_nonce (32)
code2_input  = "pvault/v1/nm-pair-d2e"\0    ‖ ext_key (65) ‖ daemon_key (65) ‖ pairing_id (16) ‖ pair_daemon_nonce (32) ‖ pair_ext_nonce (32)

commit       = SHA-256(commit_input)                      (sent in pair_begin)
code         = first 6 characters of Crockford base32(SHA-256(code_input))
               (alphabet 0123456789ABCDEFGHJKMNPQRSTVWXYZ, most significant bit first, no padding)
paired.daemon_sig = Sign_D(paired_msg)
code2        = first 6 characters of Crockford base32(SHA-256(code2_input))   (v2.2)
```

1. The extension makes a fresh `pair_ext_nonce` and sends `pair_begin {ext_key, label, commit}`.
   `label` is exactly `<browser> on <system>`, browser ∈ {Edge, Chrome, Chromium, Brave, goon}, system ∈
   {Linux, Windows, macOS, ChromeOS} (20 strings; review D65D-1; `goon`, D98, is a browser that speaks
   this protocol to the daemon itself, without the extension). The daemon refuses anything else with
   `bad_request` before any pairing starts (logged without the text, counted toward the pairing limit
   below), and its prompts show the label only from that set. The label reaches the owner's prompt
   before any code or touch, from a peer nobody has authenticated yet: free text there could carry a
   fake code 2 or an instruction into a genuine Password Vault window.
2. The daemon answers `pair_pending {pairing_id, pair_daemon_nonce}` (both random) and raises **no
   prompt yet**.
3. The extension sends `pair_reveal {pairing_id, pair_ext_nonce}`; the daemon checks it opens `commit`
   (else the pairing ends: `pair_refused`, `bad_reveal`) and only then raises its prompt. The extension
   shows the code only after sending the reveal.
4. The owner types the code into the daemon's prompt and touches a YubiKey; `paired` carries
   `daemon_sig`, which the extension verifies with the `daemon_key` from `welcome` (unsigned or wrong:
   refuse, pin nothing, alert). Since v2.2 `paired` is **provisional**: the daemon has stored nothing.
5. (v2.2) The daemon's prompt switches to showing `code2` ("Type this code in your browser"); the owner
   types it into the extension's setup page ("Type the code shown in the Password Vault window. If no
   window appeared, stop: something else is answering."), which computes `code2` itself and compares
   (normalised as the daemon does, no early exit). A match sends `pair_confirm {pairing_id}`: the daemon
   stores the pairing, answers `ok` and closes its prompt, and only then does the extension pin the
   daemon key and promote its pending key. A mismatch (one try) or a cancel sends `pair_abort
   {pairing_id}`: the daemon discards the pairing and closes its prompt; the extension pins nothing. No
   answer within 2 minutes of `paired`, or the owner's Cancel on the daemon's prompt, abandons it too.
   Each of these counts toward the pairing limit below. Once `pair_confirm` is sent the extension is
   **confirming** (review D65D-2): neither its own timer nor a cancel (another setup tab starting a
   pairing) sends `pair_abort`; it waits for the daemon's answer, and after a cancel that answer ends
   the attempt unpinned. If the daemon stored a pairing the extension then never pinned (that case, or
   a confirmed pairing left on the "key changed" screen when the tab or worker went away), the owner
   sees it in the desktop app's Settings → Paired browsers and removes it there. The extension's
   pending key `E` of such an attempt is discarded when the attempt ends, and every leftover pending
   key at worker start.

Authentication (per connection):

```
daemon_msg  = "pvault/v1/nm-auth/daemon"\0 ‖ pairing_id (16) ‖ ext_nonce (32) ‖ daemon_nonce (32)
ext_msg     = "pvault/v1/nm-auth/ext"\0    ‖ pairing_id (16) ‖ ext_nonce (32) ‖ daemon_nonce (32)
daemon_sig  = Sign_D(daemon_msg)    ext_sig = Sign_E(ext_msg)
```

- The authentication's `daemon_nonce` is fresh per connection and used once (`auth_begin` →
  `auth_challenge`; the first `auth_finish` consumes it). `ext_nonce` is the extension's, fresh per
  connection.
- The code binds both public keys, the pairing and both parties' nonces to what the owner types. Each
  side's random value is fixed before it sees the other's: the extension commits to its nonce before the
  daemon's nonce arrives, and the daemon's nonce is out before the extension reveals. A relay that swapped
  either key therefore can't grind its own nonce to make the two codes agree (as it could with v2, where
  the code had no extension nonce: 2^30 SHA-256, seconds); the codes agree only by chance, 2^-30 per
  attempt. A relay could still abandon a daemon-side attempt the moment it sees the daemon's code
  doesn't fit and start another (no prompt is shown before the reveal), each a fresh 2^-30 chance; the
  daemon-wide **pairing limit** closes that retry gap (lead's spec, 2026-11-17): every pairing that ends
  without `paired` (abandoned before or after the reveal, `bad_reveal`, 3 wrong codes, denied, no
  touch, timeout, a lock) counts, from all connections together; a `pair_begin` that finds 3 in the
  last minute starts a **5-minute cool-down**, during which every `pair_begin` is refused at once
  (`pair_refused`, reason `cooldown`, `details.retry_after_s`); a successful pairing clears the count
  and the cool-down. Remaining chance: at most 3 tries a minute, so at most 18 in any 5-minute
  cool-down window (about 18 × 2^-30 ≈ 2^-25.8, 1 in 60 million), and at most 12 while the extension
  waits for one pairing the owner started (3 minutes: ≈ 2^-26.4); going faster buys a 5-minute stop
  instead. See TM-R42's implementation note. 6 Crockford characters = 30 bits; the owner gets three
  tries per pairing.
- Code 2 (v2.2) confirms the other direction: the code proves to the daemon that the owner sees the
  extension it pins; code 2 proves to the extension that the owner sees **the daemon whose key it was
  told** in `welcome`. Under v2.1 a host with a key of its own could complete a first pairing on the
  extension's side with no prompt at all (it signs its own `paired`; review D65C-3). Now it would have to
  show the owner the right `code2`, which needs a window the owner takes for the desktop app's: what is
  left is same-uid code that draws a convincing fake Password Vault window showing its own `code2`
  (X9). A relay that swapped keys can't use the real prompt's `code2`: like the code, it covers both
  keys and both nonces, so the two sides' values agree only by chance (2^-30). Code 2 is not a secret (it is on screen); it carries no key.
  Both sides normalise what was typed the same way (review D65D-3): ASCII only, spaces and hyphens
  dropped, letters upper-cased, `O`→`0`, `I`/`L`→`1`; any other character (a tab, a non-ASCII letter
  such as `ß` or a full-width `Ａ`) means no match. Compared without an early exit. The vector file's
  `code_normalise` cases are checked by both sides.
- Nothing here protects messages after the handshake: the authentication marks the IPC connection, not
  each message (accepted with D65, threat-model §15).
- Vectors: `extension/test/unit/fixtures/nm-vectors.json` (Node crypto, `extension/scripts/gen-nm-vectors.mjs`,
  synthetic throwaway keys), checked by the extension's unit tests and, with the same values, by
  `crates/pvault-daemon/src/nm/crypto.rs`'s tests (`extension_vectors`, and `extension_vectors_v21_v22`
  for the commitment, the v2.1 code, `paired`'s signature and v2.2's code 2, byte for byte, plus the
  `pair_labels` set and the `code_normalise` cases), which read the same JSON file (review D65C-4: no
  copied constants).

## 9. Key changes

Every operation below is one atomic commit with the manifests it lists, and every one that writes a new
`bundle_recovery` runs the kit self-test (§7.4) first.

| Operation | Requires | New keys | Re-encrypted / appended | Not changed (and what that means) |
|---|---|---|---|---|
| **MP change** | unlocked session + `MP` + device-op `0x05` + step-up (D42) | salt, `MK`, `AuthKey`, `KEK` | `bundle_kek`, `AuthHash`, `KdfParams`; `AccountManifest` kind 0x00 | `UserKP`, vault/item keys. Someone with the old `KEK` **and** an old bundle copy keeps the private keys → user key rotation. Local blobs and no-TPM device-key blobs on other devices stop opening. |
| **KdfParams upgrade** | as MP change, same `MP` | salt, `MK`, `AuthKey`, `KEK` | as MP change | as above. Never below the floor, never above the lowest enrolled platform's ceiling (§2.3). |
| **Recovery kit regeneration** | unlocked session + `MP` + YubiKey + device-op `0x06` | `RecoveryKey` (`recovery_gen + 1`) | `bundle_recovery`, `RecoveryAuthHash`; `AccountManifest` kind 0x00 | **Old kit + any old backup still yields the private keys.** If the old kit may be exposed, rotate the user key instead (which also makes a new kit). |
| **User key rotation** | unlocked session + `MP` + YubiKey + device-op `0x09` | `UserKP`, `UserSignKP` (`user_key_epoch + 1`), **and `RecoveryKey`** (`recovery_gen + 1`, CR-3) | both bundle copies, every HPKE grant (including the paste-root grant, §23.2), one appended `VaultManifest` per vault + one `AccountManifest` kind 0x01 (§5.4). History is never re-signed. | `VaultKey`s: an attacker who had the old private key and old grants keeps the vault keys → combine with a full vault key rotation for a real compromise. |
| **Vault key rotation, light** | write access to the vault | `VaultKey` (`vault_key_epoch + 1`) | every grant of that vault; every `wrapped_item_key` (each record `revision + 1`); `VaultManifest`, `AccountManifest` | `ItemKey`s and payloads. Holders of the old `VaultKey` already unwrapped them. Hygiene only. |
| **Vault key rotation, full** (compromise, member removal in D15) | same | `VaultKey` + every `ItemKey` | every item (both parts, `revision + 1`), grants, manifests; attachments re-encrypted only if their `AttachmentKey` may be known (option, slow) | — |
| **Device revocation** | device-op `0x01` + step-up (D42; not for self-revoke), or recovery | — | — | No crypto change. See §8.1. |
| **Recovery** | kit + 24 h cool-down (§7.5, D34) | as MP change + new `RecoveryKey` | as MP change + kit regeneration | YubiKeys and devices are reset by the server (D18). |
| **Restore** | `MP` + YubiKey + device-op `0x08` | — | `AccountManifest` kind 0x02 (§5.5) | — |

**Full compromise response** (kit or `MP` exposed and a DB copy possibly taken): user key rotation (which
also makes a new kit) + MP change + full vault key rotation + rotate the actual passwords. The data in the
stolen copy is lost anyway; the rotation protects future data. The UI offers this as one guided action.

**Light rotation re-seals the parts** (orchestrator 2026-11-22, audit run 1 / crypto §9, G1): every
re-wrapped record gets `revision + 1` and the part AD binds the revision (§4.1), so a light rotation
re-seals both parts under the **same** `ItemKey` (fresh nonces, same plaintext); "`ItemKey`s and
payloads not changed" means the key and the plaintext. It never touches attachments. The UI says
"hygiene only: anyone who already had a key still has the items it opened". How rotations run (order,
conflicts, attachments, residuals): §24.

## 10. Sensitive entries (D24, D36)

**This is not crypto-enforced, and can't be at reasonable cost.** The owner accepted it as a UI policy
enforced by the core and the daemon, not a separate key (D36). Once a session is unlocked it holds the
`VaultKey`, so it can unwrap any `ItemKey`. Encrypting sensitive items under a separate key outside the
vault hierarchy would break sharing (D15) and still put that key in the same process memory after one
reveal.

What is specified instead (implemented once in `pvault-core` and the daemon, not per UI):

- The core's API returns `details` of an item flagged `sensitive` only with a fresh **re-auth proof**:
  - on iOS/Android, a successful `LAContext` / `BiometricPrompt` operation with a per-use hardware key
    (separate from `DeviceUnlockKey`);
  - on Linux, the daemon prompt with a fingerprint or YubiKey touch (the same approval rule as D46), or
    the TPM PIN / `MP`;
  - in the extension and the web viewer, the `MP` (re-derived `KEK`, compared in constant time with the
    session's). The web viewer can reveal and copy, so it applies there too.
- The core does not keep `details` of sensitive items decrypted after use (zeroized after the copy/fill).
- Honest scope: defends against someone using an unlocked, unattended device and against shoulder
  surfing. It does not defend against malware in the client process, which can wait for the next reveal.
  On mobile the proof reaches the core as a result from Swift/Kotlin, so the platform layer, not the core,
  is the real enforcement point (CR-26). "Enforced in `pvault-core`" (TM-R37) means "implemented once",
  not "a security boundary".

The UI must not present it as encryption.

## 11. Memory hygiene

- All key types are newtypes over `secrecy::SecretBox<[u8; 32]>` / `Zeroizing`, implement `ZeroizeOnDrop`,
  and have no `Debug`/`Display`/`Serialize` that prints bytes. `Clone` only where needed.
- Buffers for plaintext are pre-sized (no `Vec` growth, which leaves stale copies); decrypted strings are
  `Zeroizing<String>`.
- **Argon2id working memory.** `argon2` 0.6's `hash_password_into` frees its working memory (`m` KiB)
  without wiping it, even with the crate's `zeroize` feature, and the last blocks are enough to recompute
  the output (`MK`). So **every** Argon2id call (client `MK`, server `AuthHash` and `RecoveryAuthHash`)
  goes through one core function that allocates the blocks itself with `try_reserve_exact` (an
  allocation failure is an error, not an abort, on WASM and phones), calls
  `hash_password_into_with_memory`, and zeroizes the blocks before they are freed. Nothing else may call
  `argon2` directly.
- **`zxcvbn` copies the `MP`.** `zxcvbn` 3.1.1 copies the password into ordinary heap strings, and its
  result holds fragments; neither can be wiped from outside the crate. The core drops the result before
  returning and keeps its own copies in zeroizing buffers. Accepted as best effort: it touches the `MP`
  only during the strength check at sign-up, `MP` change and recovery.
- Native (daemon, CLI, iOS, Android): best-effort `mlock` of the key arena (`memsec` or `region`), core
  dumps off (`prctl(PR_SET_DUMPABLE, 0)`, `RLIMIT_CORE = 0`, `MADV_DONTDUMP` on Linux). Lock before
  suspend via a logind delay inhibitor (D22 already locks on suspend; this also keeps keys out of a
  hibernation image).
- **WASM (web viewer, extension):** no `mlock`, no control over the JS heap. Rust can zeroize WASM linear
  memory, but the `MP` typed into an `<input>` and every value shown in the DOM or copied exists as an
  immutable JS string that cannot be wiped and lives until GC. Rules:
  - Read the `MP` once into a `Uint8Array` (`TextEncoder`), pass it into WASM, clear the input's value.
  - Keep keys and decrypted `details` inside WASM; JS gets a value only to show or copy it, on demand.
  - **Lock = discard the realm:** the web viewer reloads the page; the extension clears session storage and
    closes its offscreen document (below). This is the only reliable wipe in a browser.
- **Extension (CR-17, DC-23):**
  - Key material (`KEK`, private keys, `VaultKey`s) lives **only** in the WASM instance of the
    long-lived offscreen document. It is never serialised to JS-visible storage.
  - `chrome.storage.session` (in memory, cleared at browser exit) holds only the session token and
    non-key UI state. Its access level stays at the default `TRUSTED_CONTEXTS`;
    `setAccessLevel(TRUSTED_AND_UNTRUSTED_CONTEXTS)` is never called.
  - If the offscreen document dies, the keys are gone and the user unlocks again (MP, or the daemon on
    Linux). Lock = `chrome.storage.session.clear()` + close the offscreen document. After a lock a
    fresh, keyless offscreen document may come up for the form-field classifier only (it never holds
    keys, a session or a pending save; orchestrator 2026-11-19, D68, form-fill.md §2).
  - The in-page iframe UI renders with `textContent` only, under Trusted Types.
  - `chrome.storage.session` counts as RAM for D3 (D30). This supersedes data-model §7's "unlocked
    session state" in `storage.session`: keys stay in the offscreen document even so.
- Consequence for the owner: in the web viewer, "locked" means "keys gone from WASM and the page reloaded", but
  the browser process may still hold freed copies of strings until the memory is reused. Native clients
  and the extension's own pages are better here.

## 12. Randomness

All randomness comes from the OS CSPRNG through `getrandom` 0.4 (directly or as `rand_core` 0.10's
`OsRng`/`SysRng`). No userspace PRNG, no seeding from time. On RNG error the operation fails; there is no
fallback.

| Target | Source |
|---|---|
| Linux (server, daemon, CLI) | `getrandom(2)` |
| Android | `getrandom(2)` |
| iOS | getrandom's Apple backend (`CCRandomGenerateBytes`) |
| Web viewer / extension (`wasm32-unknown-unknown`) | `crypto.getRandomValues` via `getrandom` 0.4 feature **`wasm_js`**. The feature is enabled only in the WASM wrapper crate (`pvault-wasm`), never in `pvault-core` itself (getrandom's own advice: libraries must not enable it). No `RUSTFLAGS` cfg is needed in 0.4. Without the feature the WASM build fails to compile, which is the desired failure. |
| Platform-native keys (SE, Keystore, TPM, WebCrypto) | the platform's own generator |

Test vectors need determinism: the core takes an RNG through a trait internally; a fixed-output RNG exists
only under `#[cfg(test)]` or the non-default `test-vectors` feature, which release builds must not enable
(CI checks `cargo tree -e features` for release artefacts).

## 13. Test-vector plan

Location: `crates/pvault-core/tests/vectors/*.json`. Format: one file per construction,

```json
{ "construction": "item-envelope", "spec": "crypto.md §4", "version": 1,
  "vectors": [ { "name": "...", "inputs": { "...": "hex" }, "rng": ["hex", "..."],
                 "expected": { "...": "hex" } | null, "error": null | "kdf_below_floor" } ] }
```

| File | Content | Includes negative cases |
|---|---|---|
| `argon2id.json` | RFC 9106 §5.3 vector + our `KdfParams` encodings + NFC cases (composed vs decomposed `é`) | below floor, above ceiling, `p ≠ 1`, downgrade vs remembered record, `account_id` change — must fail **before** hashing |
| `kdf-split.json` | `MK` → `AuthKey`, `KEK`; `AuthHash` over `AuthKey` | — |
| `prelogin-decoy.json` | §2.4 pre-login decoy: `account_id`, salt and `KdfParams` from `decoy_secret` and the normalised username (upper-case and decomposed spellings) | — |
| `mp-strength.json` | `MP` strength rule (D33, D56) on synthetic passwords and diceware phrases around the 80-bit line | 6-word diceware and common patterns must be refused |
| `bundle.json` | `bundle_kek`, `bundle_recovery` | wrong `KdfParams` in AD, wrong epoch |
| `hpke.json` | `hpke` KATs for X-Wing / HKDF-SHA256 / ChaCha20Poly1305 (hpke-pq) + the X-Wing draft's own vectors + our grants | small-order X25519 part in a recipient key and in `enc` (§3.3), malformed encapsulation, grant hash mismatch |
| `item-envelope.json` | `ItemKey` wrap, overview/details parts, padding | swapped item_id, swapped part tag, bad padding, wrong revision |
| `attachment-stream.json` | 0, 1, 64 KiB, 64 KiB+1 byte files | truncated, reordered, extended, last flag missing |
| `manifest.json` | account + vault manifests, `record_hash`, signatures, checkpoints | bad signature, `seq` below HWM, same `seq` other hash, forked branch with higher `seq`, gap in chain, missing listed item, unlisted item, unsorted or duplicate list, `bundle_*_hash` mismatch |
| `manifest-epoch.json` | chain across a key transition (kind 0x01, both signatures); vault chains across it | transition signed by the new key only; by the old key only; kind 0x00 by the old key after the transition; vault manifest by the old key beyond its checkpoint; epoch jump of 2 |
| `manifest-restore.json` | restore (kind 0x02) accepted by a device with a newer HWM | `abandoned_seq` below the device HWM; restore signed by an unknown epoch key |
| `recovery-key.json` | key → string → QR payload, derivations, kit self-test | each typo class, `I/L/O` mapping, bad checksum, nonzero pad bits, wrong length, kit of another `recovery_gen` |
| `device.json` | device-login (every `purpose`), device-op (every `op_code`), Ed25519 and P-256 (P1363, low-S), local blob, no-TPM device-key blob | stale `boot_id`, past `not_after`, signature replayed under another `purpose` / `op_code` / `target`, high-S, `sign_alg` mismatch |
| `web-bundle.json` | §16 manifest and signature | lower `release_counter`, file hash mismatch, CSP mismatch |
| `ed25519.json` | RFC 8032 §7.1 vectors + non-canonical signature cases | malleable `S`, small-order `R`, non-canonical `A` (strict, §1) |
| `totp.json` | RFC 4226 / RFC 6238 vectors, `otpauth://` parsing | seed under 10 B, `encoder=` (Steam), bad digits or period |

Every binding runs the same files: native `cargo test`; WASM via `wasm-bindgen-test` in CI (Node and a
headless browser); Swift and Kotlin test suites in CI that load the JSON through the UniFFI bindings
(Phase 7/8). A client release is blocked if any vector fails. Vectors are synthetic, generated once by a
reviewed generator and committed; a change to any `expected` value requires a spec change.

**Format extensions (Phase 1).** The generators live in `crates/pvault-core/tests/vectors/gen/`.

- Each file has a top-level `source` naming its generator and the references it copies verbatim. A
  vector may carry a free-text `comment`.
- **Per-file operation field.** A file with several operations selects one per vector: `inputs.op`
  (e.g. `encrypt`/`decrypt`, `seal_part`/`open_part`, `parse`/`generate`/`self_test`,
  `hotp`/`totp`/`uri`, `prelogin`/`mk`, `record_hash`/`account_manifest`/`scenario`) or, in
  `bundle.json`, `device.json`, `hpke.json`, `ed25519.json` and `web-bundle.json`, `inputs.kind`.
- **Manifest scenarios** (`op: "scenario"`, `steps: [...]`). A step without `op` is one sync
  (`account_chain`, `vaults`, bundles, keys, `kdf_params`). `op: "state"` sets the device's verifier
  state (account HWM, `current_epoch`, `epoch_keys`, `transitions`, vault HWMs and checkpoints,
  `last_restore`), so a case can start mid-history. `op: "manual_reanchor"` and `op: "reanchor_point"`
  exercise §5.6. A sync step may omit `account_head` (it is then the last manifest of `account_chain`) and
  `user_kem_pk` (it is then the head's own key).
- **Plaintext given by length.** Large inputs aren't spelled out: `attachment-stream.json` encrypt vectors
  carry `plaintext_len`, and plaintext byte `i` is `i mod 251`.

## 14. OPEN items

| # | Question | Options | Recommendation |
|---|---|---|---|
| OPEN-1 | Argon2id default `m`, `t` | — | **closed: v1 frozen 2026-11-12** at default = floor **64 MiB / t=3 / p=1**, ceiling **256 MiB / t=10** (the values already compiled into `kdf::params`). Median ms, default / ceiling: the server native 73 / 1249; WASM in Node on the server (also the `docker` CI runner's hardware) 113 / 1550; Edge 156 on the Mac 111 / 1517; **Safari 27 on the Mac 3877 / 51004; Safari on the owner's iPhone 16 Pro 2388 / 34604**. WebKit ran this WASM 20–35× slower than Chromium on the same hardware. Likely cause (research 2026-11-12; the owner accepts it as expected for plain http, and Phase 5 re-measures Safari over https): the bench was served over **plain http to a non-loopback host**, which puts the page in WebKit's "Enhanced Security" WebContent process, which runs without JIT (WebKit PR #76806: that process reaches `ExecutableAllocator::disableJIT()` at launch and must not carry `allow-jit`; PR #78725: only localhost/loopback http is exempt). The real web viewer is served over https from `vault.example.com`, so these Safari numbers are a worst case. The default stays: the worst browser sign-in is about 4 s, acceptable for the quick-lookup web viewer (D38, D43); the extension is Edge, and the native apps don't run WASM. The ceiling is only the most a client accepts from the server. The iOS app and Android are measured in Phases 7/8 and may only **raise** the floor or the default (a release + the §9 upgrade flow), never lower them. iOS extension never runs Argon2id. |
| OPEN-2 | `MP` strength rule | — | **closed (D33, refined by D56):** rule in §2.5; estimator `zxcvbn` 3.1.1 (MIT); the generator offers 7-word diceware with distinct words. |
| OPEN-3 | Server hash parameters for `AuthHash` / `RecoveryAuthHash` | Argon2id 19 MiB/t=2 vs SHA-256 | Argon2id 19 MiB/t=2 (cheap, rare logins). The server verifies a stored hash only at exactly these parameters (m, t, p, empty secret and AD, 16 B salt, 32 B output), so changing them later is a code change plus a rehash at each account's next login. |
| OPEN-4 | Post-quantum | — | **closed (D35):** X-Wing HPKE. KEM id **`0x647A`** confirmed in Phase 1: `hpke` 0.15.1's source exports X-Wing with that id; draft-connolly-cfrg-xwing-kem §7 registers it ("25722 = 25519 + 203"); and the hpke-pq test vector for X-Wing / HKDF-SHA256 / ChaCha20Poly1305 (`hpkewg/hpke-pq@6433c8f`, in `hpke.json`) passes. A compile-time assertion pins it. |
| OPEN-5 | Hide `item_type` from the server | keep visible / move to overview | keep visible |
| OPEN-6 | Fork detection across devices | head-fingerprint screen; daemon gossip | fingerprint screen in the Linux desktop app, Phase 3 (D51; cheap) |
| OPEN-7 | Device key algorithms | as §8.1 | closed by §8.1: P-256 in hardware, Ed25519 otherwise, `sign_alg` bound |
| OPEN-8 | Linux TPM PCR binding | none / PCR 7 | none; PCR 7 optional later |
| OPEN-9 | "Restart" in D22 | device reboot / app restart | device reboot |
| OPEN-10 | Recovery always regenerates the kit | — | closed: always (§7.3) |
| OPEN-11 | `UserSymKey` self-grant | — | closed: dropped (D35); tag retired |
| OPEN-12 | Server identity (api OPEN-API-4, TM-R34, CR-7) | Tailscale-IP pin; TLS SPKI pin; app-level server key | Native clients, the daemon and (where it can) the extension connect only to the server tailnet IP, so WireGuard authenticates the node. No app-level key in v1; the tag stays reserved. |
| OPEN-13 | Server storage key | — | **closed (D32):** not adopted; §2.6 removed |
| OPEN-14 | Step-up for destructive ops | — | **closed (D42):** adopted as §8.2 |
| OPEN-15 | Format version of the persisted verifier state | — | **closed (Phase 1 integration):** `VerifierState` has `version` (`VERIFIER_STATE_VERSION = 1`, CBOR `encode`/`decode` reads it first); `RememberedKdf` is `version u32 ‖ account_id ‖ KdfParams` (49 B). Policy in `src/persist.rs`: same version decoded strictly; a newer version is refused and the platform must keep the bytes, never reset them; version 0 or missing is malformed. |

## 15. Concerns for the owner

- **C1 — Backups are only as strong as the master password** (D32). Every backup holds `bundle_kek` and
  `AuthHash`, crackable at one Argon2id per guess, with the salt in the backup itself. The 80-bit
  minimum (D33) keeps that out of reach; `age`-encrypted off-box copies (TM-R33) keep the backup away from
  whoever reaches only the backup storage. A weak `MP` would undo both, so the client check (§2.5) has no
  override.
- **C2 — The live server always gets an offline guessing oracle and a replayable credential.** Under D19,
  `AuthKey` reaches the server (and Caddy) at every `MP` login. A compromised server can brute-force `MP` from
  it and replay it until the next `MP` change. Mitigation: ≥ 80-bit `MP` (D33).
- **C3 — The recovery kit is a full takeover token** (D18). With an owner tailnet device it takes over the
  account. With any DB backup copy it decrypts everything offline, with no alert and no cool-down
  (CR-25). The 24 h cool-down (§7.5, D34) gives the owner time to cancel a takeover, not to protect the
  data. Store the kit like a passport, not next to the YubiKeys.
- **C4 — Harvest-now, decrypt-later.** Resolved by X-Wing grants (D35). X-Wing and ML-KEM crates are
  pre-1.0 and unaudited; the hybrid keeps X25519-level security if they are flawed. Manifest signatures
  (Ed25519) stay classical.
- **C5 — The web viewer has no malicious-server guarantee** (§0, §16). D38 limits it to quick lookup, but a
  tampered viewer still gets `MP` and a YubiKey touch at sign-in. Use it only on devices without the
  extension or a native app.
- **C6 — High-water marks, `epoch_keys` and remembered `KdfParams` are stored on devices** (D31).
  Non-secret, but needed for rollback and downgrade protection. Clearing them (a fresh device) falls back to
  the floor and the user's own check (§5.3).
- **C7 — D24 is UI policy, not encryption** (§10, accepted as D36).
- **C8 — Rotations are not free.** Changing `MP` or regenerating the kit does not undo an earlier leak
  plus a DB copy; only user + vault key rotation does (§9). A backup older than the last user key rotation
  can't be restored without re-enrolling the other devices (§5.5).
- **C9 — Biometric-bound device keys re-enrol on biometric change** (§8.1, D42). Adding a fingerprint or
  re-enrolling Face ID invalidates the iOS/Android `DeviceSignKP`, so the phone needs `MP` + YubiKey again.
  That is the intended effect, but it will surprise the owner the first time.
- **C10 — The word count can't tell random words from chosen ones** (D56 (a)). Seven different EFF
  words picked by hand (a sentence) count the same as seven random ones. The pattern guard catches what
  `zxcvbn` knows; a hand-picked phrase it doesn't know passes. Use the generator's phrase.
- **C11 — A second restore from an older backup locks other devices out** (§5.5, restore-replay fix).
  Devices that accepted one restore refuse a later restore from a backup older than it; they enrol again.

## 16. Web-bundle manifest (CR-1, crypto part)

A **detector**, not a guarantee (§0): it lets the extension and native clients notice a tampered or
rolled-back **web viewer** bundle (D38) **when they fetch it themselves**. It still matters with a
viewer-only web app: the viewer handles `MP`, a YubiKey assertion and decrypted values (§0). It can't
prove what a page actually ran, because an MV3 extension can't read the page's response bodies and a server can serve the verifier different
bytes. The UI never says "verified" on the strength of it.

Signed by `ReleaseSignKP` (Ed25519, owner-held, offline; TM-R31), never by the server. Its public key is
compiled into the extension and the native apps.

```
body =
"pvault/v1/web-bundle"\0
‖ fmt u8 (0x01) ‖ release_counter u64 ‖ created_at_ms u64
‖ version_string (u32 len ‖ UTF-8)
‖ header_count u32 ‖ header_count × ( name (u32 len ‖ lower-case ASCII) ‖ value (u32 len ‖ bytes) )
      sorted by name; must include content-security-policy, cross-origin-opener-policy,
      cross-origin-embedder-policy, x-content-type-options, referrer-policy as served
‖ file_count u32 ‖ file_count × ( path (u32 len ‖ UTF-8, absolute, e.g. "/assets/app-3f2a.js")
                                  ‖ content_type (u32 len ‖ ASCII) ‖ SHA-256(content) (32) )
      sorted by path; covers every served path: "/", "/ceremony" (Android and the iOS fallback, §8.1),
      HTML, JS, WASM, CSS, fonts, icons
manifest = body ‖ sig (64)
```

Served as `/bundle-manifest.json` (`{"manifest": "<base64url>"}`). A verifier checks the signature,
rejects `release_counter` below the highest it has seen for this origin (remembered like an HWM; this is
the anti-rollback), then compares every file hash and header value it fetched. A mismatch is reported as
"the server is serving a web viewer that wasn't released by you".

## 17. Review resolution

Findings from `review/crypto-protocol.md` (CR-*) and `review/deploy-clients.md` (DC-*) that touch this file.

| Finding | Resolution in crypto.md |
|---|---|
| CR-1 | §16 defines the signed web-bundle manifest (tag, `ReleaseSignKP`, `release_counter` anti-rollback, paths + security headers); §0/C5 say plainly that the web viewer has no malicious-server guarantee and the check is a detector. Owner chose native apps for management, the extension as the daily driver and a viewer-only web app (D38). |
| CR-2 | §5.4: dual-signed kind 0x01 transition manifest, epoch keys established by the verified chain, `signer_epoch` in `VaultManifest`, checkpoint-bounded acceptance of old-epoch vault manifests; rotation appends, never re-signs. Vectors in `manifest-epoch.json`. |
| CR-3 | §7.1 and §9: a user key rotation always makes a new `RecoveryKey`, so a kit opens exactly one epoch. §7.3: recovery checks bundle hash, epoch and `recovery_gen` against the head, shows epoch and date; revoked devices check the post-recovery head against their HWM. |
| CR-4 | Not crypto (WebAuthn policy) → api.md. |
| CR-5 | §8.1: hardware non-exportable P-256 device keys on iOS/Android/TPM; no plaintext key file on Linux without a TPM (KEK-wrapped). §8.2: YubiKey step-up for operations that change access, bound to the device-op signature through the session (D42); device keys biometric-bound on iOS/Android (D42). |
| CR-6 | §5.6: never re-anchor the account chain; vault chains re-anchor automatically only through a signed checkpoint in the verified account chain; manual vault re-anchor needs `head.seq ≥ HWM.seq`, `MP`, YubiKey step-up, warning and alerts, never automatic. Server retention requirement stated. |
| CR-7 | OPEN-12 now recommends the Tailscale-IP pin; no app-level key in v1. |
| CR-8 | §5.1: `bundle_kek_hash` and `bundle_recovery_hash` in every `AccountManifest`; devices refuse to sign mismatches. §7.4: local kit self-test before every commit of a new kit, offered yearly. |
| CR-9 | Not in this file (HIBP decoys) → api.md. |
| CR-10 | §8.1 holds the single purposes table (`login`, `unlock`, `refresh`, `enrol`, `signup`, `recover`, `op`), each mapped to one endpoint, with the server-side purpose check. |
| CR-11 | `enrol` signs 32 zero bytes; `auth_key_hash` is used only where the `auth_key` is in the same request, so the server can always verify it. |
| CR-12 | device-op message now carries `op_code` and `target`, both derived by the server from the route; `sign_alg` bound too. |
| CR-13 | §2.3: remembered record keyed by `(server_origin, username)`, `account_id` change refused with no override, salt/params change allowed only upward and must appear as a signed change in the verified chain. |
| CR-14 | Not in this file → api.md / data-model.md. |
| CR-15 | §1: one generation, checked on crates.io 2026-11-12 (`argon2` 0.6.0, `chacha20poly1305` 0.11, `aead-stream` 0.6, `hkdf` 0.13, `sha2` 0.11, `hpke` 0.15.1, `x25519-dalek`/`ed25519-dalek` 3.0.0, `getrandom` 0.4, `rand_core` 0.10, `p256` 0.14); `cargo deny` multiple-versions ban. §12 updated for getrandom 0.4. |
| CR-16 | §2.3: ceiling 256 MiB / t=10; KDF upgrades capped at the lowest enrolled platform's ceiling. |
| CR-17 | §11: keys only in the offscreen document's WASM; `storage.session` holds the token only; `TRUSTED_CONTEXTS`; lock clears it. (Also DC-23.) |
| CR-18 | Not in this file (rate limits) → api.md. |
| CR-19 | §7.2: hand-writing is the primary path with the self-test; printing is offered with an honest warning (spooler, PDF, network printers, `PreserveJobFiles No`). |
| CR-20 | Self-grant: dropped (D35; data-model's `accounts.self_grant` can go). Vault list in `AccountManifest`: unique (§1.1, §5.1). ECDSA: §8.1 (SHA-256, P1363, low-S, `sign_alg` bound). Full vault rotation: `revision + 1` (§4.1, §9). Decoy prelogin `h[0..16]`/`h[16..32]` and dummy Argon2id on unknown-account paths (§2.4). Session kind `signup`, cool-down device binding and `next_challenge` TTL → api.md / data-model.md. |
| CR-21 | Not in this file → api.md. |
| CR-22 | Pepper key proposed, **owner declined (D32)**: §2.6 removed, stolen backups allow offline `MP` guessing, mitigated by the 80-bit minimum (D33) and `age`-encrypted off-box copies (TM-R33). §2.4 states `AuthKey` replay; §2.5 table updated. |
| CR-23 | §1, §3.3: X-Wing HPKE, decided (D35); classical fallback suite and self-grant dropped. |
| CR-24 | §3.3, §5.3: `vault_key_commit` required in the signed member list before D15; tag reserved. |
| CR-25 | §7.3 and C3 say the kit plus a backup decrypts offline with no cool-down. The 24 h cool-down (§7.5, D34) covers account takeover only. |
| CR-26 | §10 states the platform layer is the enforcement point on mobile; "enforced in core" = implemented once. |
| DC-23 | Same as CR-17 (§11). |
| Sync: HIBP tag | §1.2 adds `pvault/v1/hibp-decoy` (api.md CR-9 decoys). |
| Sync: self-revoke | §8.2: revoking the device itself (sign-out) needs no step-up; revoking others does (D42, D54). |
| Sync: retention | §5.6: devices unseen for 180 days no longer pin vault history; on return they re-anchor through an account-chain checkpoint, else fail closed. |
| Sync: restore server rules | §5.5: kind 0x02 accepted only while `restore_pending`, normal commits refused meanwhile; `/v1/sync` serves the chain from the latest restore manifest to devices above or off the head. |
| DC-26 | §5.5: owner-authorised restore (kind 0x02 manifest with `abandoned_seq`/`abandoned_hash`, MP + YubiKey, typed confirmation); other devices accept a regression only with it; residual for pre-rotation backups stated. |

## 18. Owner decisions applied (2026-11-12)

| D | What changed here |
|---|---|
| D29 | §8.1: iOS enrols and steps up with the native security-key prompt (development-signed build, `?mode=developer`); the browser sheet is only a fallback. §16: `/ceremony` stays for Android and that fallback. |
| D30 | §11: `chrome.storage.session` counts as RAM; keys still live only in the offscreen document. |
| D31 | §2.3, §5.1, C6: remembered `KdfParams`, HWMs and `epoch_keys` must persist on each device. |
| D32 | §2.6 removed (stub kept for references); `ServerStorageKey`, `bundle_kek_at_rest`, the peppered `AuthHash` and the `server-wrap`/`auth-pepper` tags gone (tags retired). §0, §2.5, C1: stolen backups allow offline guessing; mitigations D33 + TM-R33. |
| D33 | §2.5, OPEN-2, C1, C2: `MP` ≥ 80 bits, enforced in the core with no override; `mp-strength.json` vectors. |
| D34 | §7.3 step 2 and new §7.5: 24 h cool-down as a state machine aligned with api.md §4.12 (pending / claimed / finished / cancelled / superseded / expired, 72 h claim window, rows kept for audit); cancel from any enrolled device (`mp`, `unlock` or `web` session + op `0x0A` + step-up); the account keeps working while pending; C3, CR-25. |
| D35 | §1, §1.2, §3.3, OPEN-4/11, C4: X-Wing decided; classical fallback suite and self-grant dropped. The `hpke` KEM-id check stays a Phase 1 `OPEN:`. |
| D36 | §10, C7: sensitive entries are UI policy, stated as accepted. |
| D38 | §0, §7.3, §8.1, §8.2, §10, §11, §16, C5: the web viewer is read-and-copy only; recovery, YubiKey registration, device list and key changes are native-app operations; the bundle manifest now protects the viewer. |
| D42 | §8.1, §8.2, §9, C9: YubiKey step-up for revoke, recovery cancel and key changes, bound to the device-op signature through the session, purpose and target; `DeviceSignKP` biometric-bound on iOS/Android. |
| D43 | §8.1, §8.2: the web viewer asks for `MP` + YubiKey at every sign-in. |
| D51 | OPEN-6: the fork-detection screen lands with the Linux desktop app (Phase 3). |
| D54 | §8.2 self-revoke (sign-out) exemption confirmed by the owner; api.md §4.9 agrees. |
| D52 | WebAuthn user verification is `required` everywhere (YubiKey PIN + touch). |
| D56 | §2.5, OPEN-2, §13, C10: `MP` strength rule refined (EFF words + rest ≥ 80 bits with a pattern guard, or a pattern-free random string with length × log2(classes) ≥ 80 bits); the "zxcvbn ≥ 10^24" clause retired. |

## 19. Phase 1 implementation feedback (2026-11-12)

The Phase 1 module agents resolved these points in `crates/pvault-core`; the spec now says what the code
does. Paths are relative to `crates/pvault-core/`.

| § | Change | Code |
|---|---|---|
| §1 | `kat` dropped from the `hpke` features (it exports nothing usable); KATs run through the core's own hooks | `src/keys/grant.rs` (`kat`), `Cargo.toml` |
| §1 | `data-encoding` 2.11 and `zxcvbn` 3.1.1 added; `curve25519-dalek` 5.0 noted as transitive, one version | `Cargo.lock`, `src/kdf/recovery.rs`, `src/otp/base32.rs`, `src/strength/mod.rs` |
| §1, §7.2 | No QR crate in the core: it returns the payload and ECC level `M`; clients render | `src/kdf/recovery.rs` (`QR_ECC_LEVEL`, `qr_payload`) |
| §1, §8.1 | Ed25519 = `verify_strict` + canonical `A`, one shared function for every caller | `src/device/ed25519.rs` (manifests move onto it from `src/manifest/sig.rs`) |
| §2.3 | Per-platform KDF ceiling is checked by the caller, not the core | `src/kdf/params.rs` (`new_record_for_signup_or_change`) |
| §2.3, §9 | A new record (sign-up, `MP` change, `KdfParams` upgrade) is made by `new_record_for_signup_or_change`, which draws the salt itself, so it can't be mistaken for (or fed) a server-supplied record; `check_prelogin` is the only path for one (was `check_new_record`, review 2026-11-12) | `src/kdf/params.rs`, `src/kdf/mod.rs` |
| §2.5 | D56 replaces the "zxcvbn ≥ 10^24" clause; how words, rest and guard are read | `src/strength/mod.rs` (branch (b) replaces the retired clause) |
| §2.5 | **Security fix** (review 2026-11-12): famous phrases passed because zxcvbn's capped estimate was read as "no pattern". Now a non-saturating scan (pieces ≤ 18 characters, minimum sum of log2(guesses)) and the pattern guard *patterns ≤ random* decide both branches; 40 famous-phrase vectors added | `src/strength/mod.rs` (`scan`), `tests/vectors/gen/strength_mp.py`, `tests/strength_samples.rs` |
| §3.1 | The `UserKP` seed is the X-Wing private key; `DeriveKeyPair` unused | `src/keys/user_kp.rs` |
| §3.3 | Explicit small-order X25519 refusal for recipient keys and grant `enc` (`x25519_low_order`) | `src/keys/user_kp.rs` (`x25519_is_small_order`), `src/keys/grant.rs` (`open_into`) |
| §3.3 | Opening a grant requires the expected `grant_hash`, checked first | `src/keys/grant.rs` (`open_vault_key_grant`) |
| §3.3 | The expected hash comes as `VerifiedGrant` (vault, `vault_key_epoch`, `grant_hash` of a verified head; only `SyncOutcome::grant` / `AccountChainOutcome::grant` make one); the open context must match it (`grant_context_mismatch`) | `src/manifest/verify.rs` (`VerifiedGrant`), `src/keys/grant.rs` |
| §3.3, §5.4, §5.7 | `recovery_gen` 0 and `vault_key_epoch` 0 refused in manifests, grants and the item envelope; `recovery_gen` never decreases; kind 0x01 sets it to previous + 1 | `src/manifest/account.rs`, `src/manifest/vault.rs`, `src/manifest/verify.rs` (`advance_recovery_gen`), `src/keys/grant.rs`, `src/envelope/mod.rs` |
| §3.3 | Epochs and generations start at 1; 0 refused | `src/keys/bundle.rs`, `src/manifest/account.rs` (`check_common`) |
| §4.1 | Revision 0 refused (`invalid_revision`) | `src/envelope/mod.rs` (`ItemContext::check`) |
| §4.2 | Plaintext must be exactly `padded_len(len)` | `src/envelope/mod.rs` (`unframe`) |
| §5.1 | `record_hash` byte layout spelled out (`wrapped_item_key` without a length prefix) | `src/manifest/record.rs` |
| §5.1 | Rule 2: old-epoch vault manifest only at `seq <` the transition checkpoint | `src/manifest/verify.rs` (`check_vault_manifest`) |
| §5.1, §5.5 | **Security fix**: `last_restore` remembered; a restore at or below it is `restore_replayed` | `src/manifest/state.rs`, `src/manifest/verify.rs` (`accept_restore_regression`) |
| §5.5 | Restore must start the served chain; `abandoned_hash` checked at equal seq; linked restores still reset vault HWMs | `src/manifest/verify.rs` |
| §5.5 | **Availability fix**: a restore is also needed when a vault HWM is ahead of or off the restored vault chain (vault-only commits after the backup); `lost_vault_changes`; the alert's "regressed" covers vault HWMs | `src/manifest/restore.rs` (`prepare_restore`), `src/manifest/verify.rs` (`apply_restore`) |
| §5.6 | **Security fix**: the automatic vault re-anchor only when the vault's last verified sync is more than 180 days old (or there is no HWM), else `chain_unavailable`; fork-suspect warning event; `now_ms` (device clock) passed to the verifier | `src/manifest/verify.rs` (`verify_vault_chain`, `vault_reanchor_point`, `ChainEvent::VaultForkSuspect`), `src/manifest/mod.rs` (`VAULT_RETENTION_MS`) |
| §5.7 | New: the fail-closed readings table | `src/manifest/account.rs`, `src/manifest/verify.rs`, `src/manifest/restore.rs` |
| §6 | Canonical chunking rule (`noncanonical_chunking`); release only after the blob hash matched | `src/attachment/mod.rs` |
| §7.2 | Parse order, typo-class codes, group-hint search | `src/kdf/recovery.rs` (`parse_printed`, `checksum_hint`) |
| §8.1 | P-256: core refuses high-S and out-of-range `r`/`s`; uncompressed SEC1 keys only | `src/device/sign.rs` |
| §8.2 | Step-up `key_add` consumed at `begin` (`0x02`); `finish` (`0x03`) needs none; exact target match, check order | `src/device/stepup.rs` (`required_step_up`, `check_step_up`) |
| §8.3 | `not_after_ms` inclusive; empty `platform_wrap` refused | `src/device/local.rs` |
| §11 | All Argon2id through the wiped-memory path; `zxcvbn` copies accepted as best effort | `src/kdf/argon.rs`, `src/strength/mod.rs` |
| §13 | Vector-format extensions: `source`, per-file `op`/`kind`, scenario `state` op, omitted head and `user_kem_pk`, plaintext by length | `tests/vectors/`, `tests/vectors/gen/` |
| §13 | Manifest scenarios carry the device clock (`now_ms`) and pin the whole persisted state (`recovery_gen`, `transitions`, `last_restore`, per-vault checkpoint, `signer_epoch`, `last_verified_ms`); review PoCs kept as vectors and unit tests | `tests/manifest_vectors.rs`, `tests/vectors/gen/manifest_gen.py`, `src/manifest/tests.rs` |
| §14 | OPEN-15: verifier state version 2, with a version 1 migration | `src/manifest/state.rs` |
| §14 | OPEN-1 the server numbers; OPEN-2 closed per D56; OPEN-3 exact-parameter verify; OPEN-4 closed with evidence; new OPEN-15 (verifier-state version) | `src/kdf/server.rs`, `src/keys/grant.rs` (`GRANT_KEM_ID`), `src/manifest/state.rs` |
| §15 | New C10 (hand-picked words), C11 (second restore from an older backup) | — |
| §2.4 | Pre-login decoy made precise: the HMAC input is the §2.3-normalised username (UTF-8, no length prefix); default `KdfParams` cost (Phase 2, `auth` agent) | `src/kdf/decoy.rs` (`prelogin_decoy`), `tests/decoy_vectors.rs`, `tests/vectors/gen/prelogin_decoy.py` |
| §1 | CR-15: server-only exception to the one-generation rule (`digest` 0.10, `rand_core` 0.6 and the rest of `crypto-glue`'s tree through `webauthn-rs`, D57), unused by the server, refused anywhere else by targeted `deny.toml` skips (Phase 2 merge) | `deny.toml` |
| §5.6 | Phase 2 data review: server retention note (fresh-device anchor = head checkpoint or latest restore checkpoint; 190-day pin window; normative "manifests from the HWM on every sync"); a possible core change to stop retaining from the restore checkpoint noted, not made | `crates/pvault-server/src/routes/sync/retention.rs` |

## 20. Phase 3 implementation feedback (2026-11-15)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §5.3, §14 OPEN-6 | **Fork-detection fingerprint (proposed construction, no new crypto):** per chain, the verified head's `seq` plus the first 8 bytes of its manifest hash `SHA-256(manifest)` (§5.1), written like the device fingerprints (`"#42 1a2b 3c4d 5e6f 7a8b"`); one for the account chain and one per vault (vault-only commits never touch the account chain). Same `seq`, different fingerprint = forked. 64 bits suffice because the server can't sign manifests, so it can't search for a collision | `src/client/fingerprint.rs` |
| §8.1 | The no-TPM `DeviceSignKP` blob is re-wrapped under the new `KEK` after this device's own `MP` change (otherwise it would stop opening on the device that made the change) | `src/client/device.rs` (`DeviceSigner::wrapped_for_storage`), `src/client/account.rs` (`change_master_password`) |
| §7.3, §7.2 | A fresh device recovering needs `recovery_gen` to derive `RecoveryAuthKey` before the claim tells it; the client takes the value printed on the kit (§7.2 lists it on the kit page). Not a deviation, but nowhere stated as an input | `src/client/setup.rs` (`recover_start`, `recover_claim`) |
| §10 | **SPEC-DEVIATION (daemon):** the sensitive-item re-auth (D24) is enforced in the daemon only; core's client API has no re-auth-proof gate yet. On Linux the proof is the `MP` typed again (`KEK` re-derived with the remembered record, compared in constant time with the session's), three tries per use, no grace window. Reveal, copy and OTP count as use; `username` (overview) is not gated. A core gate can replace it later | `crates/pvault-daemon/src/backend/vault.rs` (`Vault::gate`, `reauthenticate`) |
| §8.3 | **SPEC-DEVIATION (daemon):** "a new `LocalWrapKey` and blob at every `MP` entry" needs the PIN at every entry. The daemon seals when the UI sends the PIN: `EnableQuickUnlock {pin}` (Settings, `MP` confirmed again), or, once quick unlock is on, **with the `MP` entry itself** (2026-11-17): a device-local flag `~/.local/share/pvault/quick-unlock.enabled` = `v1 ‖ hex(HMAC-SHA-256(KEK, "pvault/v1/linux-quick-unlock-on" ‖ account_id ‖ device_id))` (no secret) makes every `MP` unlock or confirm without a record for this boot offer an optional PIN field (`UnlockWithPasswordAndPin`, the D61 prompt's `PromptAnswer::Unlock.quick_unlock_pin`), and the daemon seals right after the `MP` with no second prompt. **The seal checks the tag under that unlock's `KEK` first** (constant time): a forged flag only shows the field and is deleted, so it turns nothing on without `EnableQuickUnlock`'s `MP` confirm (review 4). `EnableQuickUnlock` writes the tag; a PIN unlock through a record re-writes a missing or stale one (it proves quick unlock was turned on); an `MP` change on this device re-tags a flag that verified under the old `KEK`; one on another device leaves it stale, so the next seal deletes it and quick unlock must be turned on again. A skipped PIN leaves quick unlock on with no record; `SetQuickUnlockPin {pin}` seals one later from the same unlock's `MP` `KEK`, only for **the connection that typed the `MP` in this lock period** (not a PIN-confirmed owner, not the panel after a PIN) and only while this boot has **no record** (a valid one is changed with `EnableQuickUnlock`, `MP` again; it would also reset the wrong-PIN count). After a PIN unlock there is no `MP` `KEK`: `MasterPasswordRequired`. A key add after a PIN unlock (its `security-keys/begin` carries the `AuthKey` and needs an `mp` session, api.md §4.8a) asks for the `MP` in the daemon (`ConfirmMasterPassword`, checked against this unlock's `KEK`), logs in with it (an `MP` entry, as “Confirm it’s you”) and runs the add on that login's session, ended right after; the vault keeps its `unlock` session (owner decision 2026-11-30, `DaemonBackend::mp_session_for`). That login moves the server's `boot_marker`, so when it ends this device's PIN record (D64's from an earlier boot) the prompt offers the PIN as well (`offer_quick_pin`) and the daemon seals a new record from this `MP` entry, as an `MP` unlock with the PIN does (owner decision 2026-11-30). So after a reboot the owner types the `MP` and the PIN once, not the `MP` twice. A record from an earlier entry stays valid until its own `not_after_ms`, which is that `MP` entry + 14 days (not the time quick unlock was turned on). PIN ≥ 4 characters (D60; was 6; ≥ 6 when the TPM reports `lockoutAuthSet` = 0 or it can't be read, checked at every seal, audit run 1 N3: its DA counter can then be reset by anything that reaches the TPM); the record is deleted after 5 wrong PINs in a row or on `KeyUnusable`/stale/expired, kept on TPM lockout. **Daemon restart ≠ D22 restart** (OPEN-9 = device reboot): at start the daemon checks the record (this `boot_id`, `not_after_ms`, wrong-PIN count under the limit) and, if it is valid, starts locked with the PIN allowed and the `MP` age taken from `not_after_ms` (the "MP due" time doesn't reset); otherwise it deletes the record and wants the `MP`. The server's `boot_marker` check (api.md §4.6) passes for a restart in the same boot | `crates/pvault-daemon/src/backend/mod.rs` (`enable_quick`, `unlock_quick`, `quick_unlock_mp_age_ms`), `src/session.rs` (`resume_quick_unlock`) |
| §8.3 | **SPEC-DEVIATION (D64, owner 2026-11-17, per device, off by default, Linux only: Windows reports it unavailable and refuses it with `NotImplemented`):** with "Require the master password after a restart" off, the record is persistent (above): bound to `PERSISTENT_BOOT_ID`, in the data dir, ended by `not_after_ms`, 5 wrong PINs (the count survives reboots), an `MP` change (this device: records dropped, the setting re-tagged if it verified under the old `KEK`; another device: the server's `mp_changed`, then the record is dropped), sign-out, or turning the setting back on (deleted at once). Turning it off needs the owner connection and `confirm_mp`; the record becomes persistent when it is next sealed, which needs the PIN: at once when the PIN comes with the switch, or later with "Seal now" (`SetSettings.quick_unlock_pin`: owner only, needs this boot's record and is checked against it first, a wrong one counting as at unlock), otherwise at the next `MP` entry with the PIN (owner bug 2026-11-18: a PIN-only day left the next restart asking for the `MP`). After a PIN unlock the `MP` typed for it (and for "Confirm it's you" when this boot has no record, so a seal can follow) is a real server login (prelogin + login with this boot's marker, its session ended at once), so a seal from it is a genuine `MP` entry: the server's MP clock and `boot_marker` and the record's `not_after` agree; with the server unreachable (20 s) nothing is sealed. The vault keeps the PIN unlock's session, so the daemon's MP-due clock and the `MP` change still follow the unlock. With a record for this boot there is no such login (a persistent record carries an older boot's marker, which the login would replace). **A persistent record sealed in an earlier boot (orchestrator, owner bug 2026-11-18, branch `d64-record-lost`):** at daemon start it is resumed (PIN offered, the `MP` age from its `not_after_ms`, not the boot clock). For "has a record for this boot" above it counts as **none** while locked: an `MP` unlock in this boot is a server login that moves the `boot_marker`, so it retires the record right after the login (logged `mp_login_moved_marker`) and the PIN typed with that `MP` reseals a new one; the prompt therefore offers the PIN field with the `MP` in that state (also after a refused PIN). An `MP` unlock with the PIN left empty ends quick unlock until the next `MP` + PIN (owner to decide whether it should keep the record instead). Every record deletion is logged with a reason code. A plain `confirm_mp` for other loosenings stays local. A forged or restored setting can't make a persistent record usable: the tag must verify under the record's own `KEK`. **Rollback (review 5):** the setting carries a generation `g` in its tag, recorded in a per-device secure note in the Keyring vault and in RAM (review 7: the record first, then the file; turning it on fails if the record can't be written; the next generation counts only a file whose tag verifies; the "Keyring" vault is created if missing, as D63 does: vaults are account-wide and synced); a copy below the record fails closed (setting and record deleted, the seal boot-bound, a PIN unlock through such a record refused once the vault is open). `DisableQuickUnlock` also turns D64 off with a new generation, so turning quick unlock on again starts with the master password required after a restart. Residual: a record that couldn't be written (server unreachable when the setting changed) is retried at every unlock; until it is, only the daemon's RAM floor stops a replay, so a replay after a daemon restart in that window succeeds; a record that doesn't parse, or a vault that can't be read, fails closed. **Review 6:** both daemon records (D63's and D64's: secure notes with the exact record titles in the Keyring vault) are daemon-internal: `locate()` and `ListItems` hide them from every IPC client (the owner too), so no client can read, update, trash, restore or delete one, and `CreateItem`/`UpdateItem` refuse a look-alike; only the daemon's record writers touch them. A **missing** record now fails closed too: for D64 whenever the setting file exists (its `g` ≥ 1) unless this daemon's own write of that record is still due; for D63 when the keyring-apps file was changed (`g` > 0) by an earlier daemon run. `next_persist_generation` refuses the change when the record can't be read. `DisableQuickUnlock` bumps D64's generation even when the setting file is already gone. (So the residual above narrows: with no record at all, a missing record fails closed; a replay still passes only when an older record exists and the newer one wasn't written before a daemon restart.) The client sends the stored login `boot_marker`, so the server can't tell a reboot from a daemon restart on this device | `crates/pvault-core/src/device/local.rs` (`PERSISTENT_BOOT_ID`), `crates/pvault-daemon/src/backend/{mod,store,vault}.rs` (`QuickKind`, `check_persistent_setting`, `set_quick_survives_restart`, `after_mp_change`) |
| §8.1, §8.3 | **TPM SRK pin (P3A-12):** every TPM key blob (format `pvtpm` v2) records the SRK's name (`nameAlg ‖ H(public)`, as ESYS computed it from `CreatePrimary`'s `outPublic`, the key it salts sessions to). Signer load, unseal, and a pinned seal compare the re-created SRK's name first and answer `KeyUnusable` on a mismatch (a cleared TPM, or a bus interposer substituting its SRK), before any salted session. `seal_quick_unlock_pinned` takes the signer's name, so a new seal is checked against the name pinned at enrolment; trust on first use, so it can't catch an interposer present at enrolment. v1 blobs still load, unchecked. Only matters for a discrete TPM | `crates/pvault-native/src/tpm/{mod,signer,unlock}.rs` |
| §11 | **Token wiping (P3A-8):** the `Authorization` value is built in an exact-size buffer (no `format!` growth copies) inside the wiping `Request`; the native transport hands it to hyper as a `Bytes` that owns a `Zeroizing` buffer; the session token is parsed into a zeroizing `WireSecret`. `Response` already wiped its body and headers on drop (`ZeroizeOnDrop`), and the native reader grows the body by copy-and-wipe and moves it into `Response`. Not ours to wipe: hyper's connection read/write buffers and `Bytes` frames, rustls's plaintext/record buffers, serde_json's scratch buffer for strings with escapes | `src/client/{http,wire}.rs`; `crates/pvault-native/src/transport/mod.rs` |
| §8.4 (new), §1.2 | **Local approval keys** for D46 touches (credProtect 2, RP id `pvault-approval.invalid`, local only), made lazily after the first PIN approval on each security key, stored signed by `DeviceSignKP` and bound to `account_id`/`device_id` (and, IP-9 review follow-up, `KEK`-tagged on Linux; an untagged or wrongly tagged file falls back to PIN + touch), checked by signature over a fresh challenge and a growing counter. Two new domain tags (`approval-keys`, `approval-touch`). What it protects and what not: §8.4 | `src/device/approval.rs`; `crates/pvault-daemon/src/backend/approvals.rs` |
| §8.3 (Windows, Phase 9) | **Quick-unlock record lifetime on Windows (P9B-1).** There is no tmpfs: the record lives in `%LOCALAPPDATA%\PasswordVault\run\`. `pvault-winsvc` deletes it (and its wrong-PIN count, and the PCP key behind it) at logoff and end of session (`WTS_SESSION_LOGOFF`, `WM_QUERYENDSESSION`, `WM_ENDSESSION`), synchronously in the session handler right after the lock, and at start when it is stale (its `boot_id` = boot counter + logon-session LUID differs, or it is expired). A plain daemon stop / restart within one logon keeps it, as on Linux. A power cut or a killed process skips the logoff deletion; the record then stays on disk until the next start, where the `boot_id` check deletes it unread. The `boot_id` check stays policy, not crypto (as above): the PIN and the TPM are the protection | `crates/pvault-winsvc/src/{events.rs,parts.rs,win.rs}` (`ends_logon`, `forget_quick_unlock`, `startup_cleanup`) |
| §8.3, D60 (Windows, Phase 9) | **SPEC-DEVIATION (owner to confirm): quick-unlock PIN ≥ 6 characters on Windows (P9B-2).** D60's case for 4 rests on the fTPM lockout as the desktop's Linux has it (32 tries, then one per 2 h). Windows provisions TPM 2.0 itself (32 tries, then one per 10 minutes) and keeps the TPM owner / lockout authorisation, so an administrator can reset the lockout: direct guessing by same-user code is much cheaper. `pvault-winsvc` refuses a shorter PIN when quick unlock is turned on ("On Windows the quick-unlock PIN needs at least 6 characters"); the daemon's 5-wrong-PINs deletion is unchanged, and Linux keeps 4 | `crates/pvault-winsvc/src/{events.rs,parts.rs}` (`WINDOWS_MIN_QUICK_PIN`, `WinQuickUnlock::wrap`), `crates/pvault-win/src/ncrypt/mod.rs` |

## 21. Phase 4 implementation feedback (2026-11-17)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §8.1 | **Extension device key: resolved, now as specified** (2026-11-17, commit `b4ec9ee`; replaces Phase 4's SPEC-DEVIATION, which wrapped an Ed25519 seed by `KEK` in the persisted `DeviceState`). New provided method `DeviceSigner::sign_async` (boxed future, `Send` natively, defaults to `sign`; additive, every existing signer unchanged) and every flow signs through it. The extension's `DeviceSignKP` is a non-extractable WebCrypto key in IndexedDB, Ed25519 where supported, else ECDSA P-256 (`sign_alg` `0x02`); the binding normalises P-256 signatures to low-S and verifies every signature with the registered key before sending. The device state holds no key blob, so unlock is prelogin → Argon2id → the server's login (no local `MP` verifier; review P4B-6's offline oracle is gone, threat-model §14, OPEN-11 closed). An `MP` change on another device no longer needs a re-enrolment: the new `MP` unlocks. The D24 re-auth (§10) compares the re-derived `KEK` with the session's in constant time. Enrolment and re-enrolment make a fresh key; it replaces the old one only after `enrol/finish`. A stored state of the old kind, or a missing key, is refused at unlock with `reenrol_required` (project lead: no old path kept), and the re-enrolment carries the old state over (row below); the stale device can be revoked from the desktop app's device list | `src/client/device.rs` (`sign_async`, `SignFuture`), `src/client/{auth,setup,http}.rs`; `crates/pvault-wasm/src/client/` (`signer.rs`, `session.rs`, `js.rs`); `extension/src/offscreen/device-key.ts` |
| §2.3, §5.3 | **Unlock never resets on the pre-login alone (review P4B-1).** The extension's unlock runs the remembered-record checks first, then logs in with the served record: an honest re-salt works (the first sync's "after unlock" check demands the signed change, else `kdf_mismatch`), and a refused login after a record change is `kdf_changed_mp_refused` (type the new `MP`; nothing reset). (Until the WebCrypto key, row above, unlock also tried the remembered record locally and answered `kdf_changed_reenrol` when the blob opened with neither; with no blob that case is gone.) Re-enrolment takes the stored state: the pre-login is checked against its remembered record and account, and new `Client::carry_over` (additive) copies its remembered record, verifier state (HWMs, epoch keys, `last_restore`) and event cursor into the new device before the first sync. Only "forget this server" (the extension deletes the state) starts from nothing, as §2.3 says | `src/client/mod.rs` (`Client::carry_over`); `crates/pvault-wasm/src/client/session.rs` (`Session::unlock`, `Enrolling::begin`/`finish`) |
| §10 | **Extension re-auth (D24; reviews P4B-2/3/4/6):** the grant is one use of one item within **60 s** (`REAUTH_GRANT_MS`), gone with the session at lock; **three** wrong `MP`s in a row and `reauthenticate` refuses (`reauth_locked`) until a new unlock (the daemon's three tries, §20). A password change of a sensitive login needs the grant too, and the save detection never compares a submitted password with a sensitive login's (no oracle). The manual fill (TM-R25) has its own binding-level gate (https top page or same-origin https frame, fill-eligible, D24) | `crates/pvault-wasm/src/client/session.rs` (`gate`, `reauthenticate`, `find_for_save`, `update_password`, `manual_fill_values`) |
| §11 | **Extension secret outputs (review P4B-10):** fill values, copied fields and TOTP codes are built in pre-sized `Zeroizing` buffers (sized for the worst JSON escape, so they never grow) and copied straight from WASM memory into the JS string (`JsValue::from_str`), then wiped. Residual as this section states for WASM: the JS string can't be wiped and lives until GC; lock closes the offscreen document | `crates/pvault-wasm/src/client/{session,js}.rs` (`secret_json`, `secret_str`) |

## 22. Phases 7–8 implementation feedback (2026-11-17)

| § | Change | Code |
|---|---|---|
| §8.3 | **Mobile reseal at every `MP` entry (review C4).** `unlock_with_password`, `enter_master_password` and `change_master_password` take the app's `LocalKeyWrapper` (absent = quick unlock off) and seal the new record inside the call, from that entry's `KEK` (after an `MP` change the new one) with `not_after_ms` = entry + `mp_max_age_s`; the `MP` change counts from the change (the server sets `last_mp_login_at = now`, api.md §4.14). They hand a `QuickUnlockSeal` (`Replace{record}` / `Delete{reason}`) to the app's `QuickUnlockSink` callback, which they call exactly once **as soon as the entry took effect** (the server accepted the login or the change), on success and also when the call then fails (the sync after the login refused or failed, e.g. `rollback` while `restore_pending`; review P78E-3), so the old record never stays after an `MP` entry and no error path can skip it. A call that fails before the entry took effect (wrong `MP`, no network) doesn't call it. The record is sealed after the sync attempt, so `not_after` uses the account's `mp_max_age_s` when the sync worked (else the last known value or the 14-day default; the server enforces the real limit). A quick unlock seals nothing. A failed seal deletes the old record and leaves the entry done. The platform wrap stays in the app (iOS: SE public-key ECIES, no prompt; Android: the encrypt `Cipher` authenticated by the same `BiometricPrompt` that opens the device key's window before the entry). **Interim, orchestrator 2026-11-17: setup flows don't seal.** Sign-up, enrolment and recovery finish are `MP` entries but send no `boot_marker` (the server stores NULL), so a record sealed then would always be refused with `mp_required` / `restart` (api.md §4.6). They delete any old record; quick unlock starts at the next `MP` unlock. Sending the boot marker at those three finishes is an open owner question | `crates/pvault-ffi/src/client.rs` (`QuickUnlockSeal`, `QuickUnlockSink`, `sync_after_mp_login`, `reseal_after_mp_entry`), `src/client_account.rs`; `apps/ios/VaultKit/Session/VaultSession.swift`, `apps/android/.../session/{VaultSession,QuickUnlockRecord}.kt` |

## 23. Pastes (D72, 2026-11-22)

Paste (D72) is a per-user store of short-lived or pinned text, images and files, sent between the
account's own devices. Wire and server rules: api.md §18; storage: data-model.md §18; client behaviour:
[paste.md](paste.md). Everything below lives in `pvault-core` (`paste` module) and reuses only
constructions already in this file: the HPKE X-Wing grant of §3.3, the XChaCha20-Poly1305 key wrap and
part framing of §4, the STREAM of §6 and the Ed25519 signatures of §5.1.

### 23.1 Why a key of its own (orchestrator 2026-11-22, D72)

D72 P2: pastes are **per user**, never readable by another user, also not through a shared vault. A
`VaultKey` can't be the root: a vault (the personal one included) may be shared once D15/Phase 10
exists. So each account has one **`PasteRootKey`** (32 random bytes), held only by the account's own
user key pair.

### 23.2 The paste-root grant

```
info  = "pvault/v1/paste-root"\0 ‖ account_id ‖ user_key_epoch u32 ‖ paste_root_epoch u32
grant = HPKE base-mode seal of PasteRootKey to UserKP.pk     (suite and checks exactly as §3.3; 1168 B)
msg   = "pvault/v1/paste-root-sig"\0 ‖ account_id ‖ user_key_epoch u32 ‖ paste_root_epoch u32 ‖ SHA-256(grant)
sig   = Ed25519(UserSignKP of user_key_epoch, msg)          (64 B, verified with verify_strict)
```

- **Authorship is the signature.** HPKE base mode lets anyone seal to a public key, so without `sig` a
  malicious server could plant a root key it knows (the same reason §3.3 needs the manifest). A client
  **must not** open, or write under, a paste-root grant whose `sig` doesn't verify under the
  `user_ed25519_pk` of that `user_key_epoch` taken from the **verified** account chain (`epoch_keys`).
  The core type `VerifiedPasteRoot` is produced only by that check; the open function takes it.
- **Opening** also requires `user_key_epoch` = the current verified epoch (only the current X-Wing seed
  is in the bundle), `paste_root_epoch ≥ 1`, length 1168 B, and the §3.3 small-order checks; then the
  decapsulated key is the `PasteRootKey`.
- **Creation.** The first client that needs pastes and finds no grant draws a `PasteRootKey`, seals and
  signs it with `paste_root_epoch = 1`, and stores it (`PUT /v1/paste-root`, api §18.3). A concurrent
  creation loses with `409 paste_root_exists`; the loser drops its key and uses the stored one.
- **User key rotation** (§9): the rotating client re-seals the **same** `PasteRootKey` to the new
  `UserKP.pk` and signs with the new `UserSignKP` (same `paste_root_epoch`, new `user_key_epoch`) in the
  same operation, so live pastes stay readable. A client that meets a grant for an older user epoch it
  can no longer open treats pastes as unavailable and may only **reset** (below); it never reuses or
  re-signs a grant it can't open.
- **Reset** (settings action, any client with the user keys): new `PasteRootKey` with
  `paste_root_epoch` = max(stored, the device's HWM) + 1 (check 6); the server deletes every paste of older root epochs. Used after a suspected
  exposure of the key. Nothing else rotates it.

### 23.3 Paste record

| Field | Bytes | Notes |
|---|---|---|
| `fmt` | 1 | `0x01` |
| `wrapped_paste_key` | 72 | `nonce ‖ ct(32) ‖ tag`, key `PasteRootKey` |
| `body` | var | `nonce (24) ‖ AEAD(len u32 ‖ CBOR ‖ zero padding to 256 B) ‖ tag (16)`, key `PasteKey`; framing, padding and checks exactly as §4.2 |

`PasteKey` = 32 random bytes per paste (§12), never reused.

```
PasteKey wrap AD = "pvault/v1/paste-key"\0 ‖ account_id ‖ paste_id ‖ paste_root_epoch u32
body AD          = "pvault/v1/paste/body"\0 ‖ fmt u8 ‖ account_id ‖ paste_id ‖ sender_device_id
                   ‖ client_created_at u64 ‖ flags u8 ‖ target_device_id (16 B, zeros = none)
flags            = bit 0: one-time (burn after read); bits 1–7 zero (refused otherwise)
```

The AD values travel in the paste header (api §18.2); the client rebuilds the AD from the header, so a
server that changes the sender, the creation time, the one-time flag or the target makes decryption
fail. **Not bound** (orchestrator 2026-11-22, D72) (server-side, mutable by the account's devices, api §18.4): `expires_at` and
`pinned`. Binding them would make "keep" and "pin" a re-encryption, and buys nothing: the server can
always keep ciphertext longer than asked or delete it early. Body maximum: the details-part limit,
**1 048 316 B** CBOR payload (data-model §5.4).

### 23.4 Paste files

A file or image paste carries its bytes as a separate blob: STREAM `StreamBE32<XChaCha20Poly1305>`
under a fresh random `FileKey` (32 B) that sits, with the name, MIME type, size, `chunk_size` and
`blob_hash = SHA-256(blob)`, in the encrypted body. Construction, canonical chunking, blob layout
(`"PVA1" ‖ fmt ‖ prefix ‖ chunks`) and the release rule (no plaintext out before the whole blob
verified) are exactly §6. Only the AD differs:

```
chunk AD = "pvault/v1/paste/file"\0 ‖ fmt u8 ‖ account_id ‖ paste_id ‖ chunk_size u32
```

So a paste blob never opens as an attachment and vice versa, and the body's `blob_hash` pins the blob.

### 23.5 Client checks (normative)

1. Verify the paste-root grant (§23.2) before any open or seal.
2. `paste_root_epoch` of the header = the verified grant's; otherwise the paste is shown as
   unreadable (it belongs to a reset root) and never opened.
3. Open the key wrap, then the body with the rebuilt AD; refuse non-zero flag bits, a body with
   `kind = "file"` but no blob, or a blob whose hash differs from the body's `blob_hash`.
4. Ignore a paste whose `expires_at` (server header) has passed by the device clock plus 2 min; ignore a
   `paste_id` already taken or deleted in this session (replay of a burnt paste). **Liveness (D105
   (b), audit run 2):** the session's memory ends at a lock, and the server chooses what each list
   holds, so a paste is **notified or applied to the clipboard** only if it (i) came in a list
   started for a nudge that isn't the unlock's first list, (ii) was in no earlier list of this
   unlock, and (iii) has an AD-bound `client_created_at` ≥ the unlock's start − 30 s, ≥ the device
   clock − 120 s, and ≤ the device clock + 30 s. Anything else (a paste withheld across a lock, or
   served again after its delete, take or expiry) is at most listed. One function of the core
   decides (`paste::is_live_arrival`); clients don't restate it (paste.md §5.3).
5. The sender of a paste is shown by the `sender_device_id` from the AD, named from the account's
   device list. With one user every writer is the owner; the AD stops the server from re-attributing a
   paste between devices.
6. **Paste-root epoch high-water mark** (orchestrator 2026-11-22, D72): each device persists, with its
   other HWMs (verifier state, data-model §7, same class as D31), the highest `paste_root_epoch` it has
   verified for the account. A verified grant with a lower `paste_root_epoch` is refused
   (`paste_root_rollback`): the client seals nothing, opens nothing new, and raises the client-side alert
   that a manifest rollback raises (api §5.2 "lock and alert", `rollback_detected` class; there is no
   Pushover for it, since that path goes through the server). Unlike a manifest rollback it does **not**
   lock the vault (items aren't at risk; a lock would repeat at every unlock while the server keeps
   serving the old grant); the paste feature stays off until a grant at or above the HWM verifies.
   A freshly enrolled or recovered device has no HWM (enrolment carries none, as for the vault HWMs,
   api §5.2): its first verified grant is trusted on first sight (§5.3 fresh-device residual). A
   re-enrolment in the same browser profile (extension, web viewer) carries the verifier state
   over, this HWM with the vault HWMs; a native re-enrolment is sign-out + enrol and starts as a
   fresh device (D105 (g)). A device whose HWM is
   above the server's stored epoch (a restored server) recovers by a reset to max(stored, HWM) + 1
   (api §18.3); a root below the HWM is never accepted, so the reset rule can't roll a device back.
7. **Header fields bound in the AD never change silently**: when a list, update or upload answer
   carries a header for a paste the client already opened, only `expires_at`, `pinned` and the server's
   own `created_at` / sizes are taken from it; a change of `sender_device_id`, `target_device_id`,
   `client_created_at`, `burn` or `paste_root_epoch` marks the paste unreadable and drops its plaintext.
   `taken: true` is accepted only from a take answer for a one-time paste.

### 23.6 What the server sees

Paste ids, sender and target device ids, `client_created_at`, its own times, `expires_at`, `pinned`,
the one-time flag, the root and user epochs, the grant and signature, body size in 256 B buckets, blob
size (64 KiB granularity plus the exact last chunk), and who fetched or took which paste when. Never:
content, file names, MIME types, the Secret flag, titles, page URLs or sources (api §18.9, D72 P9).

### 23.7 Matching a paste against vault secrets (D72 P5; orchestrator 2026-11-22, D72)

`Client::matches_vault_secret(text) -> bool`, on clients that hold vault keys (Linux daemon, standalone
extension, web viewer, Android, iOS).

**Normalisation** (same for set entries and the checked text): trim leading and trailing Unicode
whitespace; card numbers additionally keep digits only (on both sides: an entry from a card `number`,
and a candidate text that is 12–19 digits after removing spaces and dashes). Values under **4**
characters after normalisation are neither stored nor matched (`false`).

**Fields** (the values the UI masks by default), in every vault of the account, trashed and archived
items included: login `password` and its `password_history`, TOTP/HOTP secrets, card `number`, `cvv`
and `pin`, `hidden` custom fields, `ssh_key` private key text and passphrase, `keyring_secret` secrets
that are valid UTF-8, identity `national_id`, `passport_no`, `licence_no`.

**Match set.** The first check after an unlock builds, in RAM next to the session, a set of
`HMAC-SHA256(MatchKey, "pvault/v1/paste-match"\0 ‖ normalised value)` over every field above, where
`MatchKey` is 32 random bytes drawn at that build (§12) and never leaves the process. Each value is
zeroized as soon as its HMAC is computed; the set holds only the 32-byte tags. A check is one HMAC of
the normalised text and a set lookup. After a sync or commit that changed items the set is marked stale
and rebuilt (new `MatchKey`) at the next check; lock drops the set and the key (zeroized). The HMAC is
the existing `hmac`/`sha2` primitive (§1); keying it per unlock means the set reveals nothing usable
outside this process run, and a memory dump of it is no better than a dump of the unlocked session.

Building the set decrypts the `details` part of every item once per unlock and once per change. This
is an **exception** to §4.1's "details only when a value is needed" (orchestrator 2026-11-22, D72),
accepted because only the tags stay resident. A match only marks the paste Secret (more protection); a
miss changes nothing. It is a hint, not a guarantee: a secret the vault doesn't hold, or one embedded in
a longer text, is not detected (paste.md §6).

### 23.8 Memory

Decrypted paste bodies and files live in RAM in zeroizing buffers (§11), are dropped on lock, and are
never written to disk except by an explicit "Save as…" (the §6 export rule). WASM clients follow §11's
JS-string caveat.

## 24. Vault key rotation (orchestrator 2026-11-22, audit run 1 / crypto §9)

Built on branch `vault-key-rotation` (security audit run 1, "Major threats" item 1). Core:
`pvault-core` `client/vault_rotation.rs`, `client/account.rs` (`commit_rotation_with`). Wire: api.md
§4.15 (`rotate-keys`, unchanged). Each row was proposed by the rotation session and approved by the
orchestrator on 2026-11-22.

| Gap | Rule |
|---|---|
| G1 light rotation | §9 note: parts re-sealed under the same `ItemKey` at `revision + 1`; attachments untouched; UI text "hygiene only: anyone who already had a key still has the items it opened". Full: a new `ItemKey` per item. Parts are re-sealed from their decrypted payload bytes as they are (data-model §1.2 rule 7), so read-only items rotate too. |
| G2 full compromise response | One guided action, in this order: (1) **`MP` change, mandatory** (the response assumes everything leaked; the flow says why), so the new bundle is never sealed under a possibly known `KEK`; (2) one `rotate-keys` commit = kind 0x01 user-key rotation + full vault key rotation of every vault with attachments re-encrypted. The new kit is committed only after it was shown, typed back (§7.4 self-test) and the owner ticked "I've stored the new kit"; after the commit the UI says the old kit is useless; (3) the paste-root reset (G3); (4) the passwords at the sites (the rotation queue / vault health; no automatic `needs_rotation` writes). Each step is atomic; an interrupted flow is run again (repeating a step is harmless). |
| G3 pastes | A vault key rotation alone never touches the paste root (§23, per user). The full compromise response also runs the §23.2 reset; its warning names how many live pastes it deletes. |
| G4 attachments | Full rotation re-encrypts attachments when asked (always in the compromise response): each file is downloaded and verified (§6), re-encrypted under a new `AttachmentKey` with a new `attachment_id`, uploaded **before** the commit (and before the step-up, which lasts 5 minutes), and the rotation put lists the new ids, so the old blobs become `orphan`. A file that can't be read (gone, or failing its hash or authentication) or details this reader can't re-encode leave that item's attachments as they are (counted and shown); a transport or server failure aborts. **Residuals:** old blobs stay on the server as orphans for up to 7 days (the live-item orphan grace, api.md §6), and the nightly server backups keep old blobs and old ciphertext, encrypted under the old keys, for up to 7 snapshots. Unused uploads are removed by the 24 h GC. The temporary doubling counts against the attachment quota (a refusal is shown). |
| G5 concurrency | On `409 manifest_conflict` / `item_conflict` / `item_deleted` the client syncs and rebuilds the whole rotation from the new head (fresh keys), at most 3 times (api.md §5.5 pattern), then fails with `conflict_retries_exhausted`. Re-encrypted attachments are reused only for items still at the revision they were made from. A prepared user-key rotation is refused when the user epoch or `recovery_gen` moved meanwhile (its bundle and kit are bound to them): prepare again. Devices still on the old epoch hit the CAS, sync, and merge onto the new key. |
| G6 resumability | No persisted resume protocol: `rotate-keys` is one transaction. Failing before the commit = run again; a lost answer = the transport's resend with the same `Idempotency-Key`, or the next sync shows the new epoch (the daemon checks with a sync before reporting a failure, so a committed kit is never shown as failed). Limits: 20 000 puts per vault, 256 MiB per body; a larger vault is refused up front (`rotation_too_large`). |
| G7 torn reads | A sync whose vault reads see a newer `vault_key_epoch` than the account head it read first is read again (at most 2 times) instead of failing; the retry count is logged (no values). |
| G8 client checks | §5.7 row "`vault_key_epoch` along the chains". |
| G9 D24 | The rotation decrypts every item's details inside the core with no per-item re-auth: the operation's `MP` + YubiKey step-up covers it; plaintext is wiped after the re-seal and never returned to a UI. |
| G11 skipped items named (OC-15, owner 2026-11-25) | A full rotation that leaves attachments under their old keys (G4) **must** name every affected item (title and vault) and attachment (file name), not only count them, in the result screen and in `pvault rotate` output (names only, never contents), and offer **Retry these** which re-runs G4 for just those items (a light rotation of the same vaults is not needed again). The result is kept in RAM until dismissed so the list can be copied; it is never written to disk. After a compromise response the list says "these files stay under a possibly known key: replace or delete them". |
| G12 paste reset default (OC-16, owner 2026-11-25) | In the full compromise response (G2 step 3) the paste-root reset is the **default** answer: the step is preselected and proceeds unless the owner explicitly chooses **Keep pastes** (an opt-in checkbox with the warning "live pastes stay under the old paste key"). A light or full vault rotation outside the compromise response still never touches pastes (G3). |
| G10 sharing | Not built (D15). Follow-up: re-grant every member, and a full rotation on member removal. Until then a client keeps the key of a vault it can only read. |


## 25. Device key upgrade (D74, owner 2026-11-24; questions OPEN-D74-1…7 answered by the orchestrator 2026-11-24, all as recommended)

A Linux device that enrolled with a software (Ed25519, §8.1 "Linux without TPM") `DeviceSignKP`
moves to a TPM-resident P-256 key **in place**: same `device_id`, so everything bound to the device id
stays (its D73 Keyring vault, D63 `keyring-apps.bin` and D64 records and their anchors, the D65
extension pairing, which uses its own NM key §8.5, the approval keys §8.4 after a re-sign, its
high-water marks and verifier state). Nothing in the account chain names a device key (§5.1: only
`writer_device_id`), so no manifest, grant or bundle changes. Built from the parts §8.1/§8.2 already
use: a device-op signature by the **current** key, a server-verified YubiKey step-up (TM-R48), and
one new signed message by the **new** key. No new primitive.

**Proof of possession of the new key** (new domain tag `pvault/v1/device-key-change`, §1.2):

```
device-key-change = "pvault/v1/device-key-change"\0 ‖ new sign_alg u8 ‖ challenge (32)
                    ‖ account_id (16) ‖ device_id (16)
                    ‖ old sign_alg u8 ‖ SHA-256(old sign_pk) (32)
                    ‖ new sign_pk (u32 len ‖ bytes)
```

`challenge` is the same single-use `op` challenge (purpose `0x07`, 60 s) that the current key's
device-op signature covers, so both signatures belong to one request and neither can be reused. The
new key's signature uses §8.1's formats (P-256 P1363 low-S, the core's verifier) and the new key the
§8.1 encoding rules (65 B uncompressed SEC1; Ed25519 canonical, not small-order).

**Request** (api.md §4.10a): `POST /v1/devices/{own id}/key` with body
`{sign_alg, sign_pk, key_sig}` (`key_sig` = the new key over `device-key-change`), a device-op
signature by the **current** key: new `op_code 0x0B`, `target` = the caller's own `device_id`, over
`SHA-256(exact body)` as every device op; and a step-up (OPEN-D74-1) for `target` = the same
`device_id`.

| Check (server, one transaction) | Refusal |
|---|---|
| session of this device, native role, `mp` session (no `AuthKey` in the body) | `403` |
| device-op signature by the **registered** key | `signature_invalid` |
| step-up purpose / target / session / ≤ 5 min / unused (§8.2, core `check_step_up`) | `403 stepup_required` |
| current key Ed25519, new key P-256 and well-formed, platform `linux` or `windows`, the new key not any device's key (P-256 → anything refused) | `400` (`details.field`; `details.reason = "already_hardware_key"`) / `403` (platform) |
| `key_sig` verifies under the new key over `device-key-change` built from the stored challenge and **stored** current key | `signature_invalid` |
| then: `sign_alg`, `sign_pk` replaced; `quick_unlock = quick_unlock_for(platform, new alg)`; challenge and step-up consumed; **every other session of this device ended** (end reason `logout`, see below); its ceremonies dropped; audit + account event + Pushover (normal priority) | — |

**Replay and rollback.** The `op` challenge is single use and bound to `(account, device, op)`; the
step-up is consumed in the same transaction. Once swapped, the old key verifies nothing for this
device (logins, refresh, device ops), so a copy of the old software key is worthless for this device
from then on (it never was a TPM key, so it may exist; that is why the swap is worth doing). Going
back needs a new step-up and a signature by the **current** (TPM) key; the server refuses a
P-256 → Ed25519 swap. A lost answer is retried with the same `Idempotency-Key` and the
same body (api.md §1.6 stores the device-op response).

**Client order (the device must never lose both keys).** (1) Make the TPM key (blob not yet the
device's); (2) write `device-key.upgrade` (0600: the new key's TPM blob; no secret, the blob is
useless off this TPM; the public key is read from it) **before** sending; (3) step-up, request; (4) on success: the device state with the new `sign_alg`/`sign_pk` and no `device_key_blob`
is saved **first**, then `device-key.upgrade` becomes `device-key.tpm` (a crash between the two
leaves a P-256 state and a staged blob with the same public key, which the next unlock commits);
the approval-keys file (§8.4), verified under the old key before the upgrade, is re-signed with
the new one; (5) the running session continues and refreshes with the new key.
If the answer is lost and the retry can't settle it, the next `MP` login tries the old key first;
`signature_invalid` with a pending upgrade present → the pending key is tried, and if it signs in
the local swap (4) is finished; if the old key works the upgrade didn't happen and the pending file
is deleted. A software key is never deleted before the server has accepted the new one, and
while a staged key exists a new upgrade is refused (it could otherwise replace or discard a key the
server already holds). Any error from the upgrade request, an API error too (a gateway's 502, a
resend after the server committed), discards the staged key only if the server's device list
still shows the old key (review 2026-11-24); and an `MP` login with the old key always discards it.
The approval-keys file is re-signed on every swap path (the request's success and both recoveries)
before the new state is saved; it is read and written with the `KEK` tag (§8.4), so only a file
whose tag verifies is re-signed.

**What it does not change.** `KEK`, the `MP`, quick-unlock state (a software-key device has none:
§8.3; after the upgrade it can be turned on as on any TPM device), `boot_marker`,
`last_mp_login_at` (an upgrade is not an `MP` entry).

**Questions and answers** (orchestrator 2026-11-24: every question as recommended; implementation
choices for the owner to confirm are in internal development note):

| # | Question | Recommendation |
|---|---|---|
| OPEN-D74-1 | Which YubiKey check. The owner's words were "after the D46 touch confirmation (owner connection)". A D46 touch is checked **locally** (the server never sees it), and TM-R48 requires a **server-verified** step-up for operations that change who can act for the account. | A server-verified step-up (raw CTAP, PIN + touch, D52) with a **new purpose `device_key`** (`target` = own device id), started from the owner connection only. That needs **server migration 0008**: `ceremonies.purpose` has a CHECK list, so the (short-lived, 24 h) table is rebuilt with `device_key` added. Reusing an existing purpose would let a touch for one operation be spent on another (§8.2). |
| OPEN-D74-2 | Session kind and `AuthKey` | `mp` session required (as `mp_change`/`restore`); no `AuthKey` in the body: a software-key device's sessions are always `mp` (no quick unlock), and the touch is the factor. |
| OPEN-D74-3 | Which swaps | Only Ed25519 → P-256, platform `linux` (and `windows` server-side, same rule as `quick_unlock_for`; its client later). P-256 → anything refused (a lost TPM key can't sign the request anyway: that is a re-enrolment). |
| OPEN-D74-4 | Sessions and tokens bound to the old key | End every **other** session of the device (they were opened with the old key); the calling session continues and refreshes with the new key. Pending challenges are not key-bound and simply expire. |
| OPEN-D74-5 | Alert | Audit `device_key_changed` + account event + Pushover at normal priority, like an enrolment. |
| OPEN-D74-6 | What other devices see | `GET /v1/devices` gains `sign_alg` and `key_fingerprint` (additive); the desktop device list shows "software key" / "hardware key" (plain words, D123; was "TPM key"). |
| OPEN-D74-7 | Client scope | `pvault device upgrade-key` only (owner's shape); Settings and `pvault status` point to it; no desktop button in this round. After the upgrade the command prints how to turn quick unlock on (it doesn't ask for a PIN itself). The approval-keys file (§8.4) is verified under the old key and re-signed with the new one, so approvals stay one touch. |

**Implementation notes (2026-11-24, branch `device-key`).** Other sessions of the device end with
the existing reason `logout` rather than a new `key_changed`: `sessions.end_reason` has a CHECK
list too, and clients treat every `session_ended` the same, so a second table rebuild (of live
data) wasn't worth a new label (choice in the handoff). Core: `Client::change_device_key`,
`DeviceKeyChangeMessage`, op `0x0B`, step-up `device_key`; vectors `device.json` kinds
`device-key-change` / `device-key-change-verify` from `tests/vectors/gen/device_vectors.py`.
Server: `routes/auth/devices.rs` (`change_key`), migration `0008_device_key.sql`. Daemon:
`backend/account.rs` (`upgrade_device_key`), recovery in `backend/mod.rs` (`unlock_mp`), staging
in `backend/tpm.rs`.

## 26. Keyless mode: 0 security keys (D76, owner 2026-11-25)

Status: **spec, not built**. Owner decision in internal development note ("0-keys mode is
supported"); answers to the open points are recorded in §26.10. Wire: api.md §19.
Tables: data-model §20. Threats: threat-model §19. Policy switches: install-policy.md §3.1, §3.3.

An account runs in **keyless mode** when it has no registered security key, the server allows it
(`min_security_keys = 0`), and the client build allows it (`PVAULT_POLICY_ALLOW_KEYLESS`). A keyed
account (≥ 1 key) is unchanged by this section: §8.2's step-ups, D43, D46 and D5a stay as written.

### 26.1 Factors

| Factor | What it is | Where it comes from |
|---|---|---|
| `MP` | `AuthKey` proof (§2.4) | typed on the device |
| Hardware device key | `DeviceSignKP` as P-256 in a TPM, Secure Enclave or Android Keystore (StrongBox if present) | §8.1 hardware rows; **never** the software rows |
| Approval key `ApprovalSignKP` | a second hardware P-256 key per native device whose every use needs a fresh local user check (§26.5) | made at enrolment or recovery; registered with the server |

**Keyless mode needs an `MP` and a hardware device key** for everything that the keyed mode does with
`MP` + YubiKey, and a delay for anything that changes who can reach the account (§26.3). The kit
(§7) is the way back when no device is left; recovery itself is unchanged apart from §26.8.

### 26.2 Refusing software device keys

- Enrolment, sign-up and recovery of a **native** device (`linux`, `cli`, `windows`, `macos`, `ios`,
  `android`) on a keyless account need `sign_alg = 0x02` (P-256). `0x01` (Ed25519, the §8.1 "Linux
  without TPM" software key) is refused (`403 hardware_key_required`, api §19.1). D74a's
  `--software-key` is not offered for keyless accounts; the client refuses before sending.
- **Platform key attestation is required** (owner, D83 Q3): on a keyless account the server accepts a
  native device's `DeviceSignKP` and `ApprovalSignKP` only with a platform attestation it verifies
  (§26.11: TPM EK/AK on Linux and Windows, Android Key Attestation, Apple App Attest), so a modified
  client can't pass off a software key. On keyed accounts attestation stays optional.
- **Extension and web viewer devices** keep their non-extractable WebCrypto keys (§8.1; software by
  nature). They may sign in, but they can never approve, cancel or start an account-changing action
  (§26.5, Q2). The paired extension (D65) has no device of its own and is unaffected.
- A keyed account with a software-key device can't downgrade to keyless while that device is enrolled
  (§26.6): it must upgrade the key first (D74) or be revoked.

### 26.3 Delayed actions (the step-up replacement)

Every operation that §8.2 protects with a YubiKey step-up is, on a keyless account, a **delayed
action**: it takes effect no earlier than the account's delay (`action_delay_s`, default 24 h,
install-policy §3.3) after it starts, every enrolled device and the alert channel learn at once, and
it can be cancelled until then. This is the recovery cool-down (§7.5) applied to the other
account-changing operations, with the same shape of states.

**Covered operations** (owner list, mapped to §8.1's op codes):

| Action kind | Operation | Completion |
|---|---|---|
| `mp_change` | MP or `KdfParams` change (`0x05`) | **claim**: the initiator finishes it (below) |
| `kit_regen` | kit regeneration (`0x06`) | claim |
| `rotate_keys` | user/vault key rotation (`0x09`) | claim |
| `restore` | restore manifest (`0x08` kind 0x02) | claim |
| `reanchor` | manual vault re-anchor (§5.6) | claim (the right to re-anchor is granted at `not_before`) |
| `revoke` | revoking **another** device (`0x01`) | **auto**: the server applies it at `not_before` |
| `key_add` | adding a security key (`0x02`/`0x03`): the upgrade to keyed mode | auto (ceremony at start, key active at `not_before`) |
| `device_key` | device-key change (`0x0B`, D74). **Not on keyless accounts (D101):** there is no `device_key` action; a keyless device that needs a new device key re-enrols (§26.4), an Android one rotates through api row 69 | — (never started; the server answers `400 unsupported_kind`) |
| `approval_key` | registering or replacing a device's `ApprovalSignKP` after enrolment (`0x0F`) | auto |
| `delay_lower` | lowering `action_delay_s` (`0x07`) | auto, under the **current** delay |
| `policy` | raising `mp_max_age_s` (`0x07`); loosening the signed account policy (install-policy §5) | auto (server value) / claim (signed record) |

Not delayed, and needing no step-up on a keyless account: self-revoke (sign-out, D54); **raising**
the delay or tightening any policy (it takes power away from the caller); an action **cancel**
(§26.3.2; a keyless account has no recovery cancel, D83); `export` (client policy; it needs an approval-key signature or the `MP`
again, §26.5). Key removal (`0x04`) can't happen on a keyless account (it has none).

**State machine** (`delayed_actions.state`, data-model §20.2), the recovery machine of §7.5 with an
`applied` end for auto kinds:

```
                start (MP + hardware device)                 auto kind: not_before reached ──► applied
 (none) ─────────────────────────────────────► pending ─┤
                                                 │  │    └ claim kind: not_before reached ──► ready ── finish ──► finished
          cancel (§26.3.3) ◄─────────────────────┘  │                                          │
                ▼                                    └──► superseded / expired ◄───────────────┘
            cancelled
```

- **Start.** The operation's own endpoint, called on a keyless account, from an `mp` session of a
  native device with a hardware key, with the operation's usual device-op signature and `AuthKey`
  (every covered row requires `AuthKey` in the body; for `revoke`, `reanchor` and `device_key`, which
  have none today, keyless mode adds it). The server checks everything the operation would check
  **now** (target exists, ranges, a key-add ceremony verified, a new device key's proof), stores the
  action (kind, target, the parameters that are fixed at start, the initiating device and session),
  sends a **high-priority alert** "Account change requested from <device>: <kind> <target>; it takes
  effect at <time> unless cancelled", records an account event, and answers `202` with the action.
  Every enrolled device shows a persistent banner with **Cancel**, as for a recovery. At most one
  open action per `(kind, target)` and at most 8 open **per initiating device** (`409 action_pending`).
  A start by a device **senior** to the initiator of an open action with the same `(kind, target)`
  supersedes it (the junior one ends `superseded`), so an attacker's device can't pre-occupy the
  owner's `revoke` of it; a junior or equal start gets `409 action_pending`. Limits are per device,
  never per account (CR-18 / TM-R52), review 2026-11-25.
- **Parameters fixed at start** (so what the owner sees in the alert is what happens): `revoke` → the
  device id; `key_add` → the verified new credential (AAGUID, model, fingerprint), stored and not
  usable until applied; `device_key` → the new public key and its `key_sig` (§25) over the start's
  challenge; `approval_key` → the new public key and its proof (§26.5); `delay_lower` → the new value;
  `policy` → the new `mp_max_age_s` or the hash of the loosened record. Claim kinds fix nothing but the
  kind: their new secrets can't wait 24 h on a device (D3), so the client asks for them at finish.
- **Pending.** The account works normally. A reminder push goes out 1 h before `not_before` (once,
  only while `pending`), as for recovery.
- **Auto kinds at `not_before`.** The server's job (every 60 s, and lazily on any request of the
  account) re-checks the target (a revoked or vanished target → `superseded`) and applies the stored
  parameters in one transaction with the operation's usual effects (sessions ended, audit, event,
  normal-priority push "…was applied").
- **Claim kinds.** At `not_before` the row becomes `ready`; between `not_before` and `claim_until =
  not_before + claim window` (72 h, the recovery claim window option, install-policy §3.7), the
  **initiating device**, in an `mp` session, sends the operation's normal request with `action_id`
  and `AuthKey` again. The server checks it is of the stored kind, applies it exactly as the keyed
  path would after a step-up, and marks the row `finished`. A claim may be retried until
  `claim_until` (a lost answer); after it, `expired`. **A frozen initiator can't finish** (owner,
  D89 item 2): while the initiating device is under revocation by a senior device (§26.3.2
  "Freezing"), its finishing request is refused (`403 device_under_revocation`) for every claim
  kind; the row stays `ready` and, unless the revoke is cancelled first (the device can then finish
  it) or applies first (the revoke supersedes it), it ends `expired` at `claim_until` with
  `end_reason = frozen` (api §19.2).
- **Superseded.** A finished recovery supersedes every open action. A finished `mp_change` supersedes
  open claim actions started before it (their initiator must re-prove the new `MP` anyway). A
  finished `rotate_keys` or `kit_regen` supersedes an open `kit_regen`. Revoking a device supersedes
  the actions it started.
- **Cancelled by a key add** (owner, D89 item 3 and addendum 2026-12-02). When a `key_add` is
  applied (the account becomes keyed, §26.6), every other open (`pending` or `ready`) delayed action
  of the account is `cancelled` in the same transaction, whichever device started it (the key-adding
  device's own included, and other `key_add`s too), with `end_reason = key_added` and no
  `ended_by_device`; one high-priority push lists them ("N pending account changes cancelled because
  a security key was added: …"). **A device `revoke` is never cancelled this way**, whoever started
  it: it stays open and applies at its `not_before` on the now keyed account (a revoke removes
  access, so letting it run is never the risky direction). From then on the account is keyed and
  every other such operation needs its step-up (§8.2): a keyless action must not take effect on a
  keyed account without one.
  The same holds for a security-key ceremony that was begun under keyless rules and not yet finished
  (D105 (a), audit run 2): the applied `key_add` ends the account's open `key_add` ceremonies, and
  `security-keys/finish` refuses a ceremony whose recorded mode is not the account's mode at finish
  (api.md §19.1 rows 20–21), so a registration begun without a step-up never becomes a keyed add.
- **A frozen initiator's key add waits** (owner, D89 addendum 2026-12-02). A `key_add` whose
  initiator is frozen (§26.3.2: the target of an open revoke started by a senior device) does not
  apply at its `not_before`: it stays `pending` while that revoke is open, without expiring (auto
  kinds have no claim window). When the revoke applies, the revoked device's actions are superseded
  (above), the `key_add` with them, and its stored credential is deleted; it cancels nothing. When the
  revoke is cancelled, the `key_add` applies at the next settle, and only then cancels the other
  open actions. Within one settle the due actions run before the claim-window expiries, so a revoke
  applied in that settle supersedes the revoked device's claims (`superseded`) before one could
  expire as `frozen`.
- **Delay 0** (an account that chose it, where the server allows it; owner, D89 item 4): auto kinds
  start and apply in the same request (the row is written `applied` at once). Claim kinds are
  `ready` at once (`not_before` = the start time) and the initiator finishes them with the usual
  finishing request; `claim_until` is still `not_before` + the 72 h claim window. The alert still
  goes out.

#### 26.3.1 Changing the delay is itself delayed

`action_delay_s` lives on the server (`accounts.action_delay_s`, data-model §20.1), range
`[keyless.delay_min, 14 d]` (install-policy §3.3). **Raising** it applies at once. **Lowering** it is
the `delay_lower` action and waits the **current** delay, so an attacker who has just obtained the
factors can't set the delay to 0 first. While a `delay_lower` is pending, other actions started use
the current (higher) value. If the server's `delay_min` is raised above an account's value, the
account's value is lifted at once (alert).

The immediate changes (raising the delay, lowering `mp_max_age_s`) are account-security changes
too, so they need an **approver device** like a start does (hardware key, attested, not frozen;
§26.11, §26.3.2). A sign-in-only or frozen device is refused: it could otherwise raise the delay to
14 days and so stretch the owner's revoke of that very device (D105 (e), audit run 2). An attested
attacker device keeps this lever, as §26.3.3 accepts; the kit is the way out.

#### 26.3.2 Who may cancel (owner 2026-11-25, D83 Q1: seniority, and the kit wins)

A delayed action can be cancelled by:

1. its initiating device, or
2. a **native** device with a **hardware** device key that was enrolled **before** the initiating
   device (`devices.enrolled_at` strictly earlier; a device kept through a D74 key upgrade keeps its
   `enrolled_at`; a device made by a recovery dates from the recovery's finish),

whether or not the action targets the cancelling device (owner, D89 item 1, changing D83 Q1's "a
device never cancels an action aimed at itself"): a `revoke` of device X can be cancelled from X
when X was enrolled before the device that started it. A **junior** target still can't cancel (a
`revoke` of X started by a device senior to X freezes X, below), so an attacker's new device can't
stop the owner's revoke of it, while the owner's device can stop an attacker's revoke of it.
(`device_key`/`approval_key` changes target their own initiator, rule 1.)

**A kit recovery on a keyless account can't be cancelled at all** (owner, D83 Q1: "the recovery kit
wins"). `MP` + an enrolled device is exactly what a keyless attacker may hold, so letting it cancel a
recovery would let that attacker lock the owner out of the one way back. The recovery still waits the
cool-down (§7.5) and alerts at start, claim and finish; it just has no Cancel. To keep this rule from
being sidestepped, while a recovery is `pending` or `claimed` on a keyless account a `kit_regen` or
`rotate_keys` action can neither start nor finish (`409 recovery_pending`): either would change
`RecoveryAuthHash` and so defeat the claim; nor can a `restore` finish (api §5.2a's restore would
otherwise supersede the recovery), nor can **any mode change** apply: a `key_add` started before or
during the recovery stays `pending` past its `not_before` until the recovery ends (a finished recovery
supersedes it), and a keyed account can't remove its last key while a recovery is open
(`409 recovery_pending`). Which rule applies is fixed **when the recovery starts**: the recovery row
records `cancellable` = 1 on a keyed account and 0 on a keyless one (data-model §20.4), and a later
mode change never flips it (review 2026-11-25: otherwise an attacker's `key_add` applied during the
cool-down would bring back a YubiKey cancel for the attacker's own key). A keyed account keeps D34 unchanged (any enrolled device with a YubiKey
step-up, §7.5), so the owner's mitigation against a stolen kit is to **add a security key**, before a
recovery starts (a `key_add` started during a recovery waits its own delay and normally applies after
the recovery can be claimed). Threat-model §19.2 K5.

**Freezing a device under revocation** (review 2026-11-25). A device that is the target of an open
`revoke` started by a device **senior** to it can't approve, deny, cancel, start or finish anything
until the revoke is cancelled or applied (`403 device_under_revocation`; finishing its own `ready`
claim actions too, D89 item 2, §26.3 "Claim kinds"); a revoke started by a junior device
freezes nothing (otherwise an attacker's new device could freeze the owner's). So once the owner
starts revoking an attacker's device, that device can't approve more devices for the 24 h the revoke
waits. Devices it approved before are listed on the revoke screen ("approved by this device") with
one-tap revoke for each, all preselected; they are junior to the owner's devices too, so each revoke
freezes them at once. Owner confirmed (D86).

**After an `MP` change** (api §4.14, unchanged): every other session ends and every other device's
`last_mp_login_at` becomes NULL, so a device without the new `MP` can open no session (MP login needs
it, quick unlock is refused with `mp_changed`) and therefore can't approve, deny or cancel any more.

The cancel request is device-op `0x0D` (`target` = `action_id`) signed by `DeviceSignKP`, **plus** an approval-key signature over the same challenge
(§26.5), or, on a device without an approval key, `AuthKey`. Cancelling needs no delay.

**Why seniority.** In keyless mode the `MP` and an enrolled hardware device are the whole credential,
so without a tie-breaker an attacker holding both and the owner cancel each other forever. The
attacker's realistic path to a device is getting a **new** one approved (phished `MP` plus a relayed
code, §26.4): that device is junior to all of the owner's, so it can't cancel the owner's revoke of
it, and the owner can cancel everything it starts, including its revoke of the owner's only device
(D89 item 1: a one-device owner is no longer stuck with a junior attacker's revoke). An attacker who holds the owner's **oldest**
hardware device and the `MP` wins this contest; that is stated in threat-model §19 (K2), and the
answer there is to add a security key, which ends keyless mode.

#### 26.3.3 What the delay protects

Like the recovery cool-down (§7.5, D34) it protects **account control**, not confidentiality: anyone
with the `MP` and an enrolled hardware device can already sign in and decrypt every item, at once,
exactly as on a keyed account (a keyed account's native MP login needs no YubiKey either, §8.2). The
delay stops that person from locking the owner out, changing the `MP`, adding their own key or
removing the owner's devices before the owner can react. It does nothing if nobody sees the alert,
which is why an alert channel is required with keyless mode (install-policy §3.8).

### 26.4 New devices and web sign-ins: device approval with a typed code

On a keyless account, enrolment (§8.1, api §4.4), web viewer sign-in (D43, api §4.3) and sign-up of a
second account member (later, D15) replace the WebAuthn ceremony with an **approval** by an enrolled
native hardware device:

1. **New side** (the device enrolling, or the web viewer signing in): `MP` → `AuthKey`; it sends
   `enrol/begin` as today, or, for a web sign-in, `auth/login` without `approval_id` (the challenge
   from `auth/challenge`, `AuthKey` and the device-login signature, all checked as in api §4.3). The
   server verifies `AuthKey` (and for the web the device signature) **before** anything is created or
   pushed, and answers with an `approval` instead of a ceremony or a session: `{approval_id, code, expires_at, fingerprint}`. `code` is 8
   Crockford base32 characters (40 bits) from the server's CSPRNG, shown on the new side **only**; it
   is never returned to any other device and the server stores only `SHA-256(approval_id ‖ code)`.
   `fingerprint` is §4.4's fingerprint of the new `sign_pk` (for a web sign-in, of the web device's
   key). TTL 10 minutes. The challenge it is bound to becomes **`reserved`** for this approval (a
   challenge state between unused and used, data-model §20.3) with its expiry extended to the
   approval's; only the finishing call for this approval can consume it.
   **Network source (owner, D86).** On a keyless account the new side's peer must also be an allowed
   network source **before** the approval is created:
   - gate `tailscale`: the node is in `clients.conf`, which gate 2 already enforces on every request;
   - gate `none`: the peer address is inside `gate.sources`, which must be non-empty. A keyless
     account on a server with gate `none` and empty `gate.sources` can't enrol new devices or sign in
     to the web viewer (`403 source_not_allowed`), and the installer refuses `min_security_keys = 0`
     together with gate `none` and empty sources.
2. **Approving side**: every native hardware device of the account sees the pending approval (sync
   `account.approvals`, a WebSocket nudge, api §19.3) with the device name, platform, fingerprint and
   requesting peer: the network address and, with gate `tailscale`, the node name. The screen carries
   a fixed warning: "Only approve a device you are holding right now. Nobody from Password Vault will
   ever ask you for this code." The owner opens it and **types the code shown on the new side** (a typed code,
   not a yes/no tap: the owner must be looking at the new device), checks the fingerprint, and
   confirms with the approval key's local check (PIN through the TPM, Face ID / Touch ID / device
   passcode, Android biometric or device credential; §26.5) or, on a device without an approval key,
   the `MP`. The request is device-op `0x0C` (`target` = `approval_id`) by `DeviceSignKP` plus the
   approval-key signature (or `AuthKey`), body `{code}`.

   **Peer comparison** (IP-9 weakness 4, D97). A live phishing page that relays the owner's master
   password makes the approval come from the relay's node, and shows the owner the real code. The
   server therefore adds to each approval it lists to an approver (api §19.3) the approver's own
   peer (`viewer_peer`) and two flags: `same_peer` (created from the same node or address as the
   listing request) and `peer_known` (another live device of the account was enrolled from or last
   seen on that node). The screen shows both peers next to each other ("Signing in from … / This
   device: …") and, unless one flag is true, a second warning in the danger style (pvault-core
   `APPROVAL_PEER_WARNING`: "This request comes from a network address none of your devices has
   used. If you are not setting up a device there yourself right now, deny it: a web page asking you
   to approve a sign-in is an attack."); the PIN prompt's text names it too. A server that sends no
   flags counts as unknown (core `Approval::peer_match`). The flags only warn: a real new device on a
   new node looks the same, and who may approve stays as above. The server is trusted for these
   facts as it is for `peer` (a hostile server could also just lie about the peer). The approval's
   TTL stays 10 minutes; a shorter one is an open question to the owner (it would narrow the relay's
   window but leave less time to walk to the new device).
3. The server compares `SHA-256(approval_id ‖ code)` in constant time. A wrong code counts toward the
   approval (3 wrong codes end it, `denied`) and toward the approving session's failure count
   (api §1.8). A right code marks the approval `approved` by that device.
4. **New side** finishes as today: `enrol/finish` with `approval_id` in place of `ceremony_id` and a
   fresh device-login signature (purpose `enrol`) over the reserved challenge, or (web) a second
   `auth/login` with `approval_id` that **re-sends and re-verifies** `AuthKey` and the device
   signature over the reserved challenge: `approval_id` and the challenge (both seen by the polling
   route) are never enough on their own.

A **deny** on any approving device (op `0x0E`, no code and no approval-key check: a click may always
deny, D46) ends the approval at once and pushes "Sign-in denied on <device>". So a stolen unlocked
device or same-uid malware can deny every enrolment while it has a session: a denial of service the
owner ends by revoking it (threat-model K3/K4). Every approval start pushes (normal priority) "New device waiting for
approval: <name> (<platform>) from <peer>"; an approval completes with the usual "New device
enrolled" push. Who may approve: the same set as §26.3.2's cancellers, minus the seniority rule
(any native hardware device of the account). A web viewer or extension device never approves.

**Enrolment is not a delayed action** (owner list). The typed code plus the approver's local check
is the factor that the YubiKey touch is on a keyed account. **The new device's own approval key** is
made and registered inside `enrol/finish` (§26.5), so it is covered by the same approval; registering
or replacing one later is the delayed `approval_key` action.

**Web viewer**: approval at **every** sign-in, as D43 asks for the YubiKey every time. The web
viewer's own device key is a WebCrypto key; it is never an approver.

**With no device left** the account can't approve anything: the recovery kit is the way back (§7,
§26.8).

### 26.5 Approval keys: what replaces the D46 touch and the step-up touch

Each native device on a keyless account holds an `ApprovalSignKP`, a second hardware P-256 key whose
**every use** needs a fresh local user check. It signs approvals (§26.4), action cancels
(§26.3.2) and, locally, D46 approvals (§26.7). Signature: §8.1's P-256 format over

```
device-approval = "pvault/v1/device-approval"\0 ‖ op_code u8 ‖ challenge (32) ‖ account_id (16)
                  ‖ device_id (16) ‖ target (u32 len ‖ bytes) ‖ SHA-256(exact request body)
```

(the same fields as `device-op`, a distinct tag, so a `DeviceSignKP` signature can never stand in for
it and the reverse).

| Platform | `ApprovalSignKP` | Local check per use | Notes |
|---|---|---|---|
| Linux, TPM 2.0 | TPM-resident P-256 signing key under the SRK with `authValue` = the device's **PIN**, the same PIN as quick unlock (§26.5.1; D90 (1), owner 2026-12-02, reverses IP-4 Q5), chosen when the key is made, changed only via `TPM2_ObjectChangeAuth`; authorised through `userWithAuth` by an HMAC session salted with the SRK (§26.11 checks `userWithAuth = 1`), `tss-esapi` | the PIN typed into the daemon's own prompt; the **TPM** checks it (DA lockout, D60's numbers) | One PIN for quick unlock and approvals, one "Change PIN" for both (§26.5.1). fprintd isn't used for this key: D114's fingerprint approvals are for keyed accounts only (`fingerprint.md` §1); here it could only ever be an extra UI gate in front of the PIN prompt. |
| Windows | Platform Crypto Provider key, P-256, with the quick-unlock PIN (`NCRYPT_PIN_PROPERTY`) | PIN in the app's own dialog; the TPM checks it (OC-2's ≥ 6 characters) | Windows Hello biometrics are roadmap (OC-3). |
| iOS / iPadOS | Secure Enclave P-256, `.privateKeyUsage` + `.biometryCurrentSet` (`.userPresence` without biometrics), `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | Face ID / Touch ID (or the passcode) **per use**: a fresh `LAContext`, `touchIDAuthenticationAllowableReuseDuration = 0`, never the unlock's shared context | The `DeviceSignKP`'s context reuse (§8.1) does not apply. |
| Android | Keystore P-256 `PURPOSE_SIGN`, StrongBox if present, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG \| AUTH_DEVICE_CREDENTIAL)` | BiometricPrompt per use (`CryptoObject` with the `Signature`) | Unlike `DeviceSignKP`'s 900 s window (OC-10), timeout 0. |
| macOS | roadmap (Secure Enclave + Touch ID, as iOS) | — | Keyed accounts: until then a macOS device approves with the `MP`. Keyless accounts: a Mac approves only with App Attest, else it is sign-in only (D85, §26.11). |
| Extension, web viewer | none | — | Never an approver. |

A device without an approval key (no TPM PIN set up yet, macOS) approves and cancels with `AuthKey`
instead: the `MP` typed in the native app. **A click alone never approves** (owner, 2026-11-25).

**What the server checks.** The signature verifies under the device's registered approval key. **What
it can't check:** that the platform really enforced the local check (a modified client could create a
key without user auth: attestation (§26.11) closes this on Android, where the KeyDescription states the
auth parameters, but not on TPMs, GAP-ATT-3b, nor fully on iOS, GAP-ATT-2) and that a human, not
same-uid malware with the PIN, did it. On Linux and Windows the PIN is the factor, checked by the TPM: same-uid malware needs the PIN
(a keylogger gets it once) and the TPM's lockout bounds guessing. On iOS/Android the platform's
biometric prompt is the factor. Threat-model §19 (K4).

**Registration.** The approval public key is sent in `enrol/finish` and `recover/finish` (field
`approval_key`, with a proof-of-possession signature by the new key over the request's challenge,
the `device-key-change` pattern of §25 with tag `pvault/v1/approval-key`), or later as the delayed
action `approval_key` (op `0x0F`). The message (orchestrator decision 2026-11-25, IP-1 Q1, owner to
confirm):

```
approval-key = "pvault/v1/approval-key"\0 ‖ 0x02 (approval alg) ‖ challenge (32) ‖ account_id (16)
               ‖ device_id (16) ‖ sign_alg u8 ‖ SHA-256(sign_pk) (32) ‖ approval_pk (u32 len ‖ 65 B)
```

`challenge` is the registering request's own challenge (`enrol`, `signup` or `recover`; row 66's
`op` challenge); `sign_alg`/`sign_pk` are the device's `DeviceSignKP` (§25's old-key slot). As in
§25, **both** keys sign it: the new approval key (`approval_key_sig`, proof of possession) and the
device key (`approval_key_device_sig`), and the server verifies both (the device key under the
`sign_pk` of the same enrolment / sign-up / recovery, or the stored key for row 66). Vectors:
`keyless.json` kinds `approval-key`, `approval-key-verify`, `approval-key-device-verify`. Keyed accounts may register one too (then D46 can use it under
install-policy option 11 for biometrics); it changes nothing on the server for them.

#### 26.5.1 Linux: one PIN for quick unlock and approvals (D90 (1), owner 2026-12-02)

On Linux a device has **one PIN**: the approval key's `authValue` and the PIN its quick-unlock record
(§8.3) is sealed under are the same. The two TPM objects stay separate (the sealed `LocalWrapKey` and
`ApprovalSignKP`); what is shared is the PIN, and the rules below keep them equal.

- **Setting it.** The PIN is chosen when the approval key is made: keyless sign-up, enrolment and
  recovery (§26.8, §26.4), and Settings on a device without a usable key (row 66). Its length is
  install-policy option 17's minimum (and at least §8.3's longer floor on a TPM whose lockout can be
  reset without a password, audit run 1 N3), at most 32 bytes. In a keyless setup, setting it also
  **turns quick unlock on** (the flag and a record sealed under it, §8.3) when quick unlock is
  available on this device (option 16 = `all`, a TPM device key, the server not refusing it);
  otherwise only the approval key uses it. Making the key in Settings counts as a keyless setup on a
  keyless account. On any account, a quick-unlock record that exists when a new key is made is sealed
  again under the new PIN (or, after a PIN unlock with no `MP` entry to seal from, deleted, so the next
  `MP` unlock seals it).
- **Every quick-unlock seal checks it.** On a device with an approval key, a seal (turning quick
  unlock on, the reseal at an `MP` entry, the PIN given right after an unlock) first signs a fresh
  local `approval-touch` challenge (§8.4's prefix, never sent) with the approval key and the typed
  PIN, and verifies it under the stored key. A wrong PIN seals nothing; the TPM counts it.
- **Off and on.** Turning quick unlock off deletes the records and the flag; the approval key keeps
  the PIN. Turning it on again asks for that PIN (checked as above): "Use your PIN", not a new one.
- **Change PIN** (old + new; the one Settings entry and `pvault pin change`). Atomic from the user's
  view, no server call (the approval key's public key doesn't change):
  1. the quick-unlock record, if there is one, is opened with the old PIN (§8.3's wrong-PIN
     accounting; it must release this session's `KEK`, as for D61);
  2. the approval key: `TPM2_ObjectChangeAuth` old → new, the new blob saved (the old blob stays in
     memory: it still loads, with the old PIN);
  3. the record's `LocalWrapKey` is wrapped again under the new PIN and saved (`local_blob`,
     `boot_id` and `not_after_ms` unchanged).
  A wrong old PIN fails at 1 or 2 with nothing changed. If 3 fails, the old approval blob is written
  back; if that fails too, the record is deleted (the next unlock asks for the `MP` and seals under
  the new PIN). The two never end up on different PINs. Without a record (quick unlock off, or none
  since the reboot) only step 2 runs. The three steps hold the quick-unlock turn (one PIN check at a
  time), so turning quick unlock off meanwhile waits for them. A "Change PIN" is refused while a
  replacement approval key is waiting for its delay (row 66 `Started`).
  **A crash between 2 and 3** (power loss, a killed daemon) is the one way the two can end up on
  different PINs: before step 2 a `pin-change` marker (a plain data-dir file, like `one-pin`) is
  written, and it is removed only after step 3 (or after the old blob was written back, or when step 2
  was refused). While it exists the device counts as having two PINs, as a device from before D90
  does (below): the next "Change PIN" asks for the old quick-unlock PIN as well and sets both, and a
  checked seal (turning quick unlock on, a marked reseal at an `MP` entry) also ends it.
- **One lockout.** Both objects are DA-protected, so the TPM's single dictionary-attack counter takes
  every wrong PIN, at unlocks and at approvals. Once it locks out, **both** fall back to the master
  password: unlocking (§8.3), approvals and cancels (`AuthKey`, §26.5), and local D46 approvals
  (§26.7: the `MP`, checked locally against this unlock's `KEK`). §8.3's own count (option 18) still
  deletes the record after that many wrong PINs at unlock or D61/D66 prompts.
- **Existing devices (made before D90, with two PINs).** A device whose approval key was made before
  this rule has no `one-pin` marker in its data directory (a plain file, not a secret: deleting it
  only skips the consistency check). On such a device nothing changes by itself: seals at an `MP`
  entry aren't checked against the approval key until the next PIN change. The next "Change PIN"
  asks for the old quick-unlock PIN as well when a record exists ("old quick-unlock PIN, if it was
  different"; empty = the same), uses it in step 1, sets the new PIN on both and writes the marker.
  Turning quick unlock on (off → on) also checks the PIN against the approval key and writes the
  marker. Every approval key made from now on writes it (and ends a `pin-change` marker). A new key
  made while quick unlock isn't available on the device deletes any quick-unlock record left from
  before (it would be sealed under another PIN).
- **Wording.** Prompts, errors and Settings say "PIN" (never "approval PIN"); there is no separate
  approval-PIN entry and no "your approval PIN is separate" note.
- **A PIN change doesn't void copies (IP-9 review L3).** `TPM2_ObjectChangeAuth` makes a **new**
  blob; a copy of the old approval-key blob (or of a quick-unlock record) still loads on this TPM
  with the old PIN. "Change PIN" therefore protects against someone who learns the *new* PIN later,
  not against someone who already copied the files and knows the old one. After a suspected leak of
  the PIN together with the data directory, the key is **replaced**, not its PIN changed: remove the
  device and sign it in again (a new approval key, registered anew). Settings' and `pvault pin
  change`'s Change PIN text says so.
- **Which key is "the stored key" (IP-9 review H1).** The approval key's blob is a plain data-dir
  file that same-uid code can swap. Each check "under the stored key" above and in §26.7 is a check
  under the key **pinned** in `approval-key.pin` (the key's 65-byte public key, in a `KEK`-tagged
  file: the tag is HMAC-SHA-256 under HKDF-SHA-256(salt `pvault/v1/linux-local-tags`, IKM = `KEK`,
  info = `account_id ‖ device_id`) over the file name, `0x00` and the body, so it can be written only
  while the vault is unlocked). A key is pinned only on evidence that the server registered it: when
  `enrol/finish`, `signup/finish`, `recover/finish` or row 66 applied it (the key the daemon made
  and sent), when a pending key's `approval_key` action is applied **and** names the same
  `approval_pk` (a pending blob naming another key is not promoted), or when the server accepted an
  approval or a cancel signed with it (the daemon sends only signatures that verify under the key it
  names), or when a row 66 or row 69 reply's `approval_pk_sha256` equals SHA-256 of the stored key's
  65-byte public key (D99: the server names the key it holds; a reply without the field, or with
  another key's hash, pins nothing). The quick-unlock seal's consistency check above may use the unpinned key (it decides
  nothing about access). The pin goes at sign-out with the other local files.

### 26.6 Moving between keyed and keyless mode

- **Keyless → keyed (adding a key).** The delayed action `key_add`: the WebAuthn registration
  ceremony runs at **start**, with the accepted-authenticator checks (api §20), so the key is
  present when the owner starts it; the verified credential is stored inactive. At `not_before` the
  server activates it and the account is keyed from then on: step-ups use it (§8.2), web sign-ins
  need it (D43), D46 touches come back, and every other open delayed action except a device revoke
  is cancelled with a push (D89 item 3 and addendum, §26.3 "Cancelled by a key add"). A `key_add`
  whose initiator is frozen waits until the revoke ends (§26.3 "A frozen initiator's key add
  waits"). A second key can then be added the keyed way (step-up with the
  first). If `min_security_keys` is ≥ 2 the account stays `below_key_count` until it has enough.
- **Keyed → keyless (removing the last key).** Only when the server allows it
  (`min_security_keys = 0`), the build allows it, no recovery is open, and every enrolled **native**
  device has a hardware key **with a verified platform attestation** (§26.2, §26.11; an existing key
  is attested with `POST /v1/devices/{id}/attest`, api row 69). `DELETE /v1/security-keys/{last}` with a step-up `key_remove` **made with that same
  key** (the one exception to §8.2's "another key" rule, which can't apply to the last key). It takes
  effect at once (the key proves the owner), sets `action_delay_s` to the server default, pushes at
  high priority "Security keys removed: the account is now keyless (delay <d>)", and requires the
  calling device to have an approval key (else `409 approval_key_required`).
- **The signed mode.** After either transition completes, the native device that completed it (the
  initiator of `key_add` on its next sync after `applied`; the remover at once) writes
  `security_mode` into the signed account policy (install-policy §5, data-model §20.1). Clients treat
  the account as keyless only if the signed record **and** the server both say so (install-policy
  §1); a mismatch keeps the keyed behaviour and shows "account mode not confirmed".

### 26.7 Local approvals (D46) in keyless mode, per platform

D46's YubiKey touch becomes a use of the approval key, checked locally like §8.4 (the server sees
none of these):

| Platform | Approval for Secret Service, ssh-agent, CLI/native-messaging reveal, D62/D63 |
|---|---|
| Linux | The daemon signs a fresh challenge (`pvault/v1/approval-touch` prefix, §8.4) with `ApprovalSignKP`; the TPM requires the PIN, typed in the daemon's own prompt; the daemon verifies the signature under the registered key. While the TPM is locked out, the `MP` instead (§26.5.1). fprintd is never enough on its own on a keyless account (the approval key needs the PIN); it may be shown as an extra gate in front of the PIN. |
| Windows | Same, with the PCP key and its PIN. |
| macOS | Roadmap: Touch ID through the Secure Enclave key. |
| iOS / Android | No D46 approvals exist there; D24 re-auth is unchanged (crypto §10). |

A click can still only deny. D66's passkey user verification (quick-unlock PIN through the TPM) is
unchanged here (on keyed accounts D114 adds a fingerprint beside the PIN, `fingerprint.md` §3). On a keyed account the touch stays the method (owner: "Key touch stays the method whenever
the account has a key"), with fingerprint/biometrics only where option 11 allows them.

**Linux details (IP-9 review H1/M1/M2/L2, 2026-12-11).**

- "The registered key" is the key pinned in `approval-key.pin` (§26.5.1). A stored key that isn't
  pinned (an install from before this rule, or a blob that isn't the pinned key) never approves
  locally: the D46 prompt asks for the `MP` instead (checked as after a lockout) and says the PIN
  is confirmed by the next approval or cancel made with it. **Migration:** an existing device is
  pinned by server evidence only (its next sign-in approval or action cancel with the PIN, a
  new key's applied row 66, or a row 69 attestation whose reply names the stored key by its
  `approval_pk_sha256`, D99); there is no trust-on-first-use of the blob. **Confirm step (D101):**
  a device whose stored key is unpinned offers "Confirm this device's PIN" (`pvault pin confirm`,
  the desktop account-security screen, IPC `confirm_approval_pin`): the daemon asks the PIN in its
  overlay, runs row 68/69 for the stored keys with it, and pins the key only if the row 69 reply's
  `approval_pk_sha256` names it; a reply naming another key pins nothing and the prompt tells the
  user to set a new PIN (which registers a new key with row 66). When the server has another
  approval key registered, row 69 itself refuses the evidence (`422 attestation_invalid`, reason
  `tpm_key_attributes`: the certified key isn't the registered one); the client shows that
  refusal with the same "set a new PIN" text.
- Every prompt that takes the device's PIN (D46 approvals, sign-in approvals, cancels, row 69's
  certify) appears **only in the daemon's own prompt overlay**, never in the requesting connection
  or a vault window; without an overlay it fails.
- The prompt says what the PIN authorises: for a D46 approval the requester and item as before; for a
  sign-in approval the network address the server saw, the new device's name and platform labelled
  "as reported by the new device", and its fingerprint (D94); for a cancel the change, who started
  it, and its target.
- Approvals and cancels (§26.5) take the `MP` instead of the PIN only on a device without an approval
  key or after the TPM locked out (§26.5.1, one lockout); an `MP` answer otherwise is asked again.
- The requests that approve, deny, cancel, claim, set the PIN, write the account policy, downgrade to
  keyless or confirm security keys are the **owner connection's** only (`pvault-native` `Request` docs).
- So are the two requests that **start** an auto-applied delayed action through the daemon on a
  keyless account: revoking **another** device and adding a security key (D105 (d), audit run 2).
  They are sent with the session's `AuthKey` and have no touch, so a connection that never typed a
  factor must not be able to start them. Signing out this device (D54) stays open to any connection,
  and on a keyed account both stay as before (their step-up needs the key's touch).

### 26.8 Sign-up and recovery

- **Sign-up** on a server with `min_security_keys = 0` may register 0 keys (`signup/finish` without
  credentials) only from a native device with a hardware key, which also registers its approval key.
  The account starts keyless with the server's default delay; the client writes the signed record.
- **Recovery** (§7.3, §7.5) is unchanged, with two differences on a server that allows keyless
  accounts: `recover/finish` from a hardware-key device may leave the account `active` and keyless
  (the client chose it; it registers an approval key in the same request) instead of
  `needs_security_keys`; and on a keyless account the recovery can't be cancelled (§26.3.2, D83 Q1).
  A recovery still deletes every security
  key, revokes every device and supersedes every open delayed action.

### 26.9 What does not change

`KEK`, the bundles, manifests, items and grants; quick unlock (§8.3) and its `boot_marker`/MP-age
rules; D24 re-auth (§10); the 80-bit `MP` floor; zero-knowledge; the server enforcing everything in
§26.3 (the client shows banners and countdowns but decides nothing).

### 26.10 Decisions recorded here

| # | Question | Answer |
|---|---|---|
| Q1 | Tie-breaker between an attacker with `MP` + an enrolled device and the owner | **Owner, D83:** seniority for delayed actions; a kit recovery on a keyless account can't be cancelled (§26.3.2) |
| Q2 | Which devices approve and cancel | **Owner, D83:** native devices with a hardware key only; extension and web devices never (§26.2) |
| Q3 | "Refuse software device keys" | **Owner, D83:** platform key attestation is **required** in v1 for keyless accounts (§26.11); optional for keyed accounts |
| — | Typed code, not a tap; 40-bit code; 10 min TTL; 3 wrong codes | Owner confirmed (D86) |
| — | Auto vs claim kinds (§26.3) | Owner confirmed (D86) |
| — | Downgrade to keyless takes effect at once (the last key proves the owner) | Owner confirmed (D86) |
| — | At most 8 open actions per device; one per `(kind, target)`, a senior start supersedes; a senior device's open revoke freezes its target | Owner confirmed (D86) (review 2026-11-25) |
| — | Keyless edge cases (IP-2c review) | **Owner, D89 (2026-11-26):** (1) a device enrolled before the initiator may cancel an action that targets it (§26.3.2); (2) a frozen device can't finish its own claim actions, they expire (§26.3); (3) an applied `key_add` cancels every open keyless delayed action, with a push (§26.3, §26.6); (4) delay 0 makes claim kinds `ready` at once, the 72 h finish window unchanged (§26.3). **Addendum (owner, 2026-12-02):** (A) a device revoke is never cancelled by a key add; (B) a `key_add` whose initiator is frozen waits while the revoke is open, is superseded when it applies, applies at the next settle when it is cancelled (§26.3, §26.6) |

### 26.11 Platform key attestation (owner, D83 Q3: required for keyless accounts)

Status: **spec, not built.** Every gap was answered by the owner on 2026-11-25: GAP-ATT-1…4 as D84 and
GAP-ATT-5…7 as D85 (below).

**Approver status (D84).** On a keyless account a native device is one of:
- **attested**: its keys passed this section's attestation. It may approve, cancel and start delayed
  actions (§26.3–§26.5).
- **sign-in only**: enrolled with a hardware-declared key (`sign_alg = 2`) but without attestation. It
  signs in, reads and writes items like the extension role (D83 Q2), and never approves, cancels or
  starts anything (`403 attestation_required`).

  Only three cases may be sign-in only:
  - an iOS build without App Attest (the free-account build, GAP-ATT-1);
  - a macOS install without App Attest (D85, GAP-ATT-5);
  - a Windows device until the Windows spike passes (GAP-ATT-4).

  Every other native platform must attest to enrol at all. The status is stored as
  `devices.attested`. A device becomes attested later with row 69; it never falls back the other
  way.
Research with sources: `docs/spec/research/platform-attestation.md` (2026-11-25).

**Rule.** On a keyless account the server registers a native device's `DeviceSignKP` and
`ApprovalSignKP` (enrolment, sign-up, recovery, `device_key`, `approval_key`) only with a platform
attestation it has verified, bound to a fresh server challenge (the request's `enrol`/`signup`/
`recover`/`op` challenge, 32 B, single use). No attestation, or one that fails, is
`403 attestation_required` / `422 attestation_invalid` (`details.reason`). On keyed accounts the same
evidence is accepted and recorded but optional (`devices.attested` = 0 or 1, the UI shows it). A
keyed account can downgrade to keyless (§26.6) only when every native device is attested.

**Which challenge each chain carries (D92 Q-A).** Check 5 stays strict: an Android chain carries the
challenge of the request that registers **that** key; a stale or derived challenge is never accepted.
- Enrolment and sign-up: the device asks for a challenge first (api §19.3 row 71), makes both keys
  with it, and `begin` takes it as the flow's challenge; `finish` checks both chains against it.
- Recovery: the start's row-71 challenge is kept with the recovery; at `recover/finish` the
  `DeviceSignKP` chain (made before the start) is checked against it, the `ApprovalSignKP` chain (made
  after the claim) against the claim's `recover` challenge.
- Row 66: a new approval key made with the request's `op` challenge; the device's key is not
  registered there, so no device chain is checked when the device is already attested.
- Row 69: always a key made with the request's `op` challenge. An Android device whose `DeviceSignKP`
  has no such chain is attested by replacing that key (`device_key`, the §25 swap; the old key signs
  the handover), which also drops its approval key.

The evidence travels as `attestation: {format, …}` in the request that registers the key; the
server verifies it in the same transaction and keeps a digest and the verdict (data-model §20.1
`devices.attestation_format`, `attested_at`), never re-asks for an unchanged key.

| Platform | Format | Client sends | Server verifies | Gap |
|---|---|---|---|---|
| Android | `android-key` | the Keystore certificate chain of each key, made with `setAttestationChallenge(challenge)` | (1) chain to a **pinned Google root**: the RSA-4096 root and the P-384 "Key Attestation CA1" (signing since 2026-02-01), pinned by public key; (2) no certificate's serial in Google's **status list** (`android.googleapis.com/attestation/status`, fetched per its `Cache-Control` `max-age`, clamped to 1 h–24 h, cached; RKP certificates' validity checked; factory certificates may be expired); (3) the **first** KeyDescription (OID 1.3.6.1.4.1.11129.2.1.17) counted from the root; (4) `attestationSecurityLevel` and `keyMintSecurityLevel` ≥ TrustedEnvironment (StrongBox recorded); (5) `attestationChallenge` = the challenge; (6) in `hardwareEnforced`: purpose SIGN, algorithm EC, curve P-256, origin GENERATED; `DeviceSignKP`: `userAuthType` strong biometric, `authTimeout` = the client's T (OC-10); `ApprovalSignKP`: per-use auth (no `authTimeout`), biometric or device credential, `noAuthRequired` absent; (7) `rootOfTrust.deviceLocked = true` and `verifiedBootState = Verified` or `SelfSigned` (D85: a locked bootloader with a custom OS such as GrapheneOS is accepted; an unlocked bootloader, `Unverified` or `Failed` is always refused; the key must still be at least TrustedEnvironment, check 4); (9) **the leaf certificate's public key equals the key being registered** (`sign_pk` / `approval_pk`; one chain per key), so a genuine phone can't vouch for a different, software key; (8) `attestationApplicationId` = the profile's app id and the release signing-certificate digest (compiled into the server config from the profile) | none for supported devices; devices that can't produce this (software level, non-Google roots, unlocked bootloader) simply can't be native devices of a keyless account. Root on a locked bootloader and leaked-but-unrevoked keyboxes are residuals (threat-model K8). |
| iOS / iPadOS | `apple-appattest` | at enrolment: an App Attest attestation of a fresh App Attest key whose `clientDataHash` = `SHA-256("pvault/v1/app-attest"\0 ‖ challenge ‖ SHA-256(DeviceSignKP.pk) ‖ SHA-256(ApprovalSignKP.pk))`; later key changes: an App Attest **assertion** over the same structure | Apple's procedure: `fmt` `apple-appattest`; `x5c` to the pinned **Apple App Attestation Root CA**; nonce OID 1.2.840.113635.100.8.2 = `SHA-256(authData ‖ clientDataHash)`; key id = `SHA-256(credCert pk)`; `rpIdHash` = `SHA-256("<TeamID>.<bundle id>")` from the profile; counter 0 (assertions: strictly growing, stored); aaguid production, or development (`appattestdevelop`, also `appattestsandbox`) only when `[policy.attestation] apple_development = true`; receipt stored. The App Attest key id is stored per device | **GAP-ATT-1** (no attestation for a free Apple account) and **GAP-ATT-2** (App Attest attests only its own key, not the SE keys) |
| Linux (TPM 2.0) | `tpm` | the EK certificate (NV 0x01C0000A ECC or 0x01C00002 RSA, or for AMD/Intel firmware TPMs fetched by the client from the vendor's EK service, as `tpm2_getekcertificate` does: §26.11.1), plus the intermediates it fetched through the certificates' AIA links, the EK public key, a restricted signing AK, then the credential-activation answer, and `TPM2_Certify` of each key by the AK with `qualifyingData` = the attestation challenge from row 68 | EK certificate chain to a vendor root from Microsoft's signed **TrustedTpm.cab** bundle (vendored, refreshed with server releases; Authenticode verified when vendored), EK cert's public key = the EK public; **the AK's own public area** checked first: `restricted`, `sign`, `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, not `decrypt` (a non-restricted key could sign a forged `TPMS_ATTEST` carrying the `TPM_GENERATED` magic), and **no policy**: `adminWithPolicy` clear and an empty `authPolicy` (D105 (k), audit run 2, hardening: the proof rests on the TPM refusing ADMIN authorisation of an object it doesn't hold, so a public area made to be authorised by a policy alone is refused whatever a TPM would do with it; every client template is like this: the Linux daemon's AK from `tss-esapi`'s `abstraction::ak`, its device key and its approval key); AK bound to the EK by a server-side `MakeCredential` / client `ActivateCredential` round through `POST /v1/attestation/tpm/begin` (api row 68: credential blob + a 32 B attestation challenge, TTL 5 min, bound to account, device id and the context challenge; the registering request returns the activated secret); the certified public area's point **equals the key being registered**; `TPMS_ATTEST` magic `TPM_GENERATED_VALUE`, type certify, `extraData` = challenge, signature by the AK; the certified Name = `nameAlg ‖ H(TPMT_PUBLIC)` of the public area the client sent; attributes `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `sign`, not `decrypt`, no policy (`adminWithPolicy` clear, empty `authPolicy`, as for the AK); ECC P-256; for `ApprovalSignKP` `userWithAuth = 1` | **GAP-ATT-3** (TPM without an EK certificate; the PIN isn't provable; server-side MakeCredential needs code built from primitives) |
| Windows (PCP) | `tpm` (same evidence) | the same TPM evidence, obtained through the Platform Crypto Provider (EK certificate via `PCP_ECC_EKNVCERT` / `PCP_RSA_EKNVCERT` / `PCP_EKNVCERT`, AK and activation via PCP, `TPM2_Certify` sent through TBS on the PCP key handles, as google/go-attestation does) | as Linux | **GAP-ATT-4** (the Windows path is undocumented by Microsoft for TPM keys) |
| macOS | `apple-appattest` | as iOS (the macOS build's bundle id) | as iOS, plus the macOS-only `aclBlob` check (OID 1.2.840.113635.100.8.6) | **D85:** the iOS rule. A Mac approves only when App Attest succeeds; otherwise it is sign-in only. Apple documents macOS support inconsistently, so verify it when the macOS app is built |

**Offline servers.** Every check above works without the server reaching the internet except the
Android status list. **D85:** the server keeps using the last list it fetched. When the list is more than
**7 days** stale it pushes a warning, repeated weekly. When it is more than **30 days** stale it refuses
**new** Android approver enrolments and attestations (`422 attestation_invalid`, `details.reason =
"status_list_stale"`). Android devices that are already approvers keep working. The installer warns
about this for an offline server. Apple attestation needs the **device** to reach Apple; TPM
firmware-EK certificates need the **device** to reach the vendor once.

**What attestation proves, and doesn't.** Android and TPM: that the key was generated in and can't
leave that hardware, with the attributes listed. iOS: that a genuine, unmodified build of the app on
genuine Apple hardware vouched for the two public keys (GAP-ATT-2). None of them proves who holds the
device, and on TPMs not that a PIN was set (GAP-ATT-3).

#### 26.11.1 Firmware-TPM EK certificates fetched online (AMD fTPM, Intel PTT; D86)

Firmware TPMs often keep no EK certificate in NV. The owner's desktop (AMD Ryzen 7800X3D) is one
(owner's check, 2026-11-25): NV 0x01C00002 and 0x01C0000A are absent, and `tpm2_getekcertificate`
fetched an RSA EK certificate from AMD with an empty subject (normal for EK certificates) and issuer
`CN=PRG-RPL, O=Advanced Micro Devices, OU=Engineering, L=Santa Clara, ST=CA, C=US`. This is the
**certificate route**, not the EK allowlist of D84.

- **Client.** It reads the EK public key, builds the vendor URL exactly as tpm2-tools does, and fetches
  over HTTPS:
  - AMD: `https://ftpm.amd.com/pki/aia/` + upper-case hex of the first 16 bytes of
    `SHA-256(00 00 22 22 ‖ exponent ‖ modulus)` for RSA, or `SHA-256(00 00 44 44 ‖ x ‖ y)` for ECC;
  - Intel PTT: `https://ekop.intel.com/ekcertservice/` + base64url of `SHA-256` of the EK public key.

  It then follows each certificate's AIA "CA Issuers" link up to a self-signed certificate. It sends
  the EK certificate and the intermediates with the attestation. The server never fetches anything for
  a client, and the client's fetches carry no account data. The fetched certificates are public, so a
  wrong or missing one only makes the attestation fail.
- **Server.** It verifies the chain to a **pinned root**, checks the EK certificate's public key equals
  the EK public key the client used for activation, and checks the TCG EK-certificate profile basics:
  - the issuer is a CA;
  - the EK certificate isn't a CA;
  - the dates are valid, or expired factory certificates are accepted as for Android (TPM EK
    certificates are long-lived);
  - the subjectAltName TPM manufacturer, if present, is recorded.
- **AMD roots and intermediates.** These come from Microsoft's signed `TrustedTpm.cab` (copy of
  2026-11-17), its AMD folder:
  - roots "AMD fTPM EK Root R2" (2014–2039), "AMD fTPM EK Root E3" (2024–2049), "AMD Root CA R4" and,
    for Pluton, "Microsoft Pluton Root CA 2021";
  - per-family intermediates "AMD-fTPM-{RSA,ECC}-ICA-<family>Family", 18 families including
    **RPL** (subject `CN=PRG-RPL`, the issuer of the owner's desktop certificate), plus "AMD fTPM EK MDS-02 CA
    R2/E3".

  **The RPL family intermediates are not signed by any root in the cab.** Their issuer is
  `CN=AMDTPM, O=Advanced Micro Devices, L=Sunnyvale` (AKI `57:8C:54:5F…`). That self-signed root is
  served at `https://ftpm.amd.com/pki/aia/264D39A23CEB5D5B49D610044EEBD121` (identical over http and
  https with a valid Web PKI certificate). It is valid 2014-10-23 to 2039-10-23, its SHA-256
  fingerprint is `67BD2472A546751CACA5F358A78F80727531671338960A9BCFDFBE6A34D0C6A1`, and it has a
  different key from "AMD fTPM EK Root R2" despite the same dates. The RPL RSA intermediate verifies
  under it (checked 2026-11-25).

  The server therefore pins the cab's AMD roots **plus this `AMDTPM` root**, vendored with its
  fingerprint and provenance in `crates/pvault-server/src/attest/tpm_roots/` (README: "fetched from
  AMD over HTTPS on 2026-11-25; not in Microsoft's TrustedTpm.cab"). Other AMD family intermediates
  missing from the cab are fetched by the client through AIA and must chain to a pinned root.
- **Intel PTT** is covered by the same rule (D87: untested on hardware, an IP-2c test item, not a
  decision). The cab's Intel folder has the "TPM EK root cert signing"
  root (`EKRootPublicKey.cer`, 2014–2049), the On-Die CA roots and intermediates for newer platforms
  (ADL, MTL, LNL, PTL "ODCA CA2" issuing CAs) and per-platform EPID-era EK intermediates. **Untested
  on Intel hardware** (no Intel device in the owner's fleet was checked), so the first Intel enrolment
  is the test, and a failure there is reported as a gap, not patched with a fallback.
- **Revocation.** AMD's chains list CRL `http://ftpm.amd.com/pki/crl`, which answered `400` on
  2026-11-25, and OCSP `http://ftpm.amd.com/pki/ocsp`. **Owner, D87:**
  - At enrolment (and at `attest`), the server checks every EK-chain certificate's revocation through
    the sources the certificates list: a CRL if it answers, else OCSP.
  - A revoked certificate refuses the attestation.
  - If **no** revocation source answers, the TPM is accepted, and the device is recorded as
    "revocation unchecked" in `devices.attestation_revocation` (`checked` / `unchecked`), shown in the
    device details, in the audit row of the enrolment and in the push.
  - IP-2c tests AMD's OCSP. This applies to every TPM vendor's chain, not only AMD's.
  - **IP-2c result (2026-11-25, from the build host, with the real "RPL RSA" AMD intermediate issued by
    `AMDTPM`):** the OCSP responder answered `501` to a POST request and `200` with an **empty body**
    to a GET request; the CRL answered `400`. No source gives a usable answer, so AMD chains are
    recorded `unchecked` today. Re-testing with the owner's own EK certificate (desktop) is an owner step.
    Intel PTT stays untested (no Intel device checked).
- **Refreshing roots.** The vendored cab content and the `AMDTPM` root are refreshed with server
  releases. A new cab is accepted only with a valid Microsoft Authenticode signature; a new
  stand-alone root only with a spec change.

**Attesting an existing key** (keyed accounts, e.g. before a downgrade): `POST /v1/devices/{own id}/attest`
(api row 69) with the same evidence for the device's current keys; it only adds evidence, so it needs
an `mp` session, `AuthKey` and device-op `0x11`, and no step-up or delay.

**Gaps returned to the owner, with the owner's answers (D84) for 1–4:**

- **GAP-ATT-1 → D84:** an iOS install is an approver only when App Attest succeeds (owner: "verify if the
  app have proven real hardware, accept it then, unallow the unproven apps"). The free-account build has
  no App Attest, so it enrols as **sign-in only**. Both builds may be installed side by side and enrolled
  as separate devices: they have different bundle ids (the paid build's from the profile, the free one
  with a `.free` suffix, and the server's `[apple]` config lists both). Each is judged by its own
  attestation, with no fallback between them.
- *(original question)* **GAP-ATT-1, iOS with a free Apple account.** The App Attest capability needs a paid Apple
  Developer Program membership. The owner's paid membership is planned for ≈ 2027-02 (PLAN §4 iOS);
  until then an iOS device can't be a native device of a keyless account. (The AutoFill extension
  doesn't need its own attestation: it uses the app's keys.)
- **GAP-ATT-2 → D84: accepted.** The App Attest binding above (the attested app vouches for its
  Secure Enclave keys through `clientDataHash`) counts as proven hardware for iOS.
- *(original question)* **GAP-ATT-2, App Attest doesn't attest Secure Enclave keys.** Apple has no API that attests a
  `SecKeyCreateRandomKey` Secure Enclave key; the binding above makes the attested app vouch for the
  keys, so a residency or access-control claim rests on the app's own code being unmodified (which
  App Attest does prove). Accept this binding as "attested" for iOS, or treat iOS as not attestable?
- **GAP-ATT-3 → D84:**
  - **(c)** Server-side TCG credential activation (`MakeCredential`: KDFa per TPM 2.0 Part 1,
    AES-128-CFB, HMAC-SHA-256 integrity, RSA-OAEP or ECDH seed encryption to the EK) is implemented
    **exactly as the TPM 2.0 specification describes**, from maintained RustCrypto primitive crates,
    with test vectors cross-checked against `tpm2-tools` / a real TPM's `ActivateCredential`. The owner
    OKs this as an **explicit, scoped exception** to "no home-made cryptography" (CLAUDE.md, §1): it is
    a standard protocol, not new crypto, and the exception covers this construction only.
  - **(a)** A TPM without an EK certificate is accepted only if the admin has allowlisted its EK public
    key **before** the enrolment:
    - the list is `/etc/password-vault/tpm-ek-allow.conf` (`root:pvault` 0640, bind-mounted read-only,
      not in the DB, read at start and on `SIGHUP`, missing = empty), the same pattern as
      `clients.conf`;
    - each line is `<SHA-256 of the EK's TPMT_PUBLIC, hex> <name>`;
    - it is edited only by `sudo bash deploy/setup.sh --allow-tpm-ek <hex|file> --name <device>` /
      `--remove-tpm-ek`, which shows the fingerprint (first 16 hex digits in 4 groups) and asks for
      confirmation;
    - on the client, `pvault device ek-fingerprint` (and the enrolment screen) shows the same
      fingerprint, so the admin compares the two before adding it (the CLI also prints the full
      64-hex SHA-256, the value the allowlist line holds);
    - a client whose TPM has no EK certificate in NV (and no vendor service it can use: none for its
      manufacturer, or a fetch from it that fails) sends row 68
      with an empty `ek_cert` and `ek_chain` (D100 F3); the server's allowlist check comes first, and
      an EK that isn't allowlisted is refused as before;
    - an allowlisted EK skips only the certificate-chain check; activation, `TPM2_Certify` and every
      attribute check still apply. Audit and push name the device "(EK allowlisted)".
  - **(b)** The PIN on `ApprovalSignKP` stays client-enforced; threat-model §19.2 K4 says so.
- *(original question)* **GAP-ATT-3, TPMs.** (a) A TPM whose EK certificate is neither in NV nor available from a vendor
  service can't be told from a software TPM (swtpm passes the same protocol); the only alternative is
  allowlisting that EK public key out of band (Microsoft's "EKPub" model). Whether the owner's AMD
  fTPM (a Ryzen 7000-series desktop) has its certificate in NV or needs the AMD service is unverified: run
  `tpm2_getekcertificate` there. (b) The server can't verify that `ApprovalSignKP` has a non-empty
  authValue (the PIN): `TPMT_PUBLIC` has no such field, and a policy of `PolicyAuthValue` passes with
  an empty one. (c) The server-side `MakeCredential` (KDFa, AES-CFB, HMAC, RSA-OAEP or ECDH, per the
  TPM 2.0 spec) has no maintained Rust crate; it would be written from RustCrypto primitives, which
  the project's "no home-made cryptography" rule needs the owner to allow (it is a specified
  construction with test vectors from `tpm2-tools`, not a new design).
- **GAP-ATT-5 → D85:** a Mac follows the iOS rule. It approves only when App Attest succeeds, else it is
  sign-in only. Verify this when the macOS app is built.
- **GAP-ATT-6 → D85:** `SelfSigned` with a locked bootloader is accepted. An unlocked bootloader is always
  refused. The key must be hardware-backed.
- **GAP-ATT-7 → D85:** the server keeps using the last list. Push a warning after 7 days stale; after 30 days
  stale, refuse new Android approvers. Existing approvers keep working.
- *(original question)* **GAP-ATT-5, macOS.** App Attest availability on macOS is contradictory in Apple's documentation;
  until it is tested on hardware, can a macOS device be a native device of a keyless account?
- *(original question)* **GAP-ATT-6, Android custom OS.** `verifiedBootState = SelfSigned` with a locked bootloader (e.g.
  GrapheneOS) is a sound configuration that the draft rule refuses. Accept `SelfSigned` (optionally
  with a pinned `verifiedBootKey`), or only `Verified`?
- *(original question)* **GAP-ATT-7, offline server and the Android status list.** Keep using the last list (with a stale
  warning), or refuse new Android attestations once the list is older than N days?
- **GAP-ATT-4 → D84: spike first.** A Windows attestation spike (PLAN phase IP-5a) has to show the
  PCP + TBS route working as an ordinary user before any Windows keyless-approver work. Until it
  passes, Windows devices on keyless accounts are **sign-in only**: they sign in but never approve or
  cancel. The spike also records the public areas the Platform Crypto Provider makes for the AK and
  the certified keys: the "no policy" rule above (D105 (k)) was set from the Linux templates, no
  Windows client makes TPM evidence yet, and PCP chooses its keys' `authPolicy` itself, so the rule
  is confirmed or adjusted for Windows with the spike's result.
- *(original question)* **GAP-ATT-4, Windows.** Microsoft documents `NCryptCreateClaim` only for VBS keys; the TPM path above
  (PCP properties + raw `TPM2_Certify` via TBS) is what google/go-attestation uses and calls less
  mature; whether it works without administrator rights is unverified.

Data: `devices` gains `attested` (0/1), `attestation_format`, `attested_at`, `attestation_digest`
(SHA-256 of the evidence; the evidence itself isn't kept), and for iOS `app_attest_key_id`,
`app_attest_pk` (needed to verify later assertions) and `app_attest_counter`; server tables `attestation_roots` (built in) and `android_status_cache`.
Install policy: `[policy.attestation] apple_development` (default false), Android status-list refresh
(default from `Cache-Control`, clamped to 1 h–24 h: a longer `max-age` is capped at 24 h so a
revocation is seen within a day; IP-9 review L4, D94).

## 27. QR decoding and migration parsing in the core (Phase AP, D111, owner 2026-12-18)

Amends §1 and the §7.2 remark "the core has no QR crate": the core **decodes** one-time-code QRs;
rendering the recovery-kit QR stays in the clients.

- §1 table, new row: **QR decoding** (ISO/IEC 18004) of a one-time-code QR from an image, in
  `pvault-core` behind a cargo feature `qr` (on for `pvault-desktop`, `pvault-ffi`, `pvault-cli`; off
  for `pvault-wasm` and `pvault-server`, so the viewer and the server don't carry it). Crate (AP-D5):
  **`rqrr`** (MIT OR Apache-2.0, pure Rust, no `unsafe`-heavy C bindings). Image
  decoding: `png` (already a core dependency) and `zune-jpeg` (MIT/Apache/Zlib) for JPEG; other formats
  refused. Recovery-kit QR **rendering** stays in the clients (§7.2 unchanged).
- Input limits before decoding: file ≤ 8 MiB, ≤ 4096 × 4096 pixels, ≤ 16 M pixels, grey-scaled in the
  core; a decode is a pure function (bytes in, the QR payloads out as `Vec<SecretString>`, since a
  migration payload holds seeds; no I/O, no logging of the payloads). Payloads that are not `otpauth://`
  or `otpauth-migration://` are refused with a code (`qr_not_otp`), the text is not echoed.
- Bounded detector work (review F1, 2026-12-19): the grey image is box-downscaled to at most 1024 px on
  its longest side, and an image with more than 64 finder-pattern candidates (1:1:3:1:1 runs counted
  before `rqrr` runs) is refused with `qr_too_complex`. A panic inside `rqrr` (it has overflowing
  arithmetic on hostile input) is caught and refused as `qr_image_undecodable`.
- `otpauth-migration://` protobuf: **`prost`** (AP-D6) with hand-written `#[derive(prost::Message)]`
  structs for the five messages (no `protoc`, no `build.rs`), Apache-2.0.
- Test vectors (`crates/pvault-core/tests/vectors/qr/`): synthetic seeds only. (1) QR images generated
  with the `qrcode` crate (already in `Cargo.lock`, dev-dependency) for every ECC level and a few
  rotations/scales, round-tripped; (2) a fixed set of PNG/JPEG fixtures checked in with their expected
  payloads (screenshots of synthetic exports, including a 2-part migration batch); (3) protobuf payloads
  with known decodings, including `MD5`, unknown enum values, a truncated payload and an over-long
  varint; (4) fuzz target `qr_decode` and `migration_parse` (cargo-fuzz, not in CI gate).
