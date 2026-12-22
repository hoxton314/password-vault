# docs/spec

Threat model, crypto, protocol and data-model specs. Written in Phase 0, before any product code.
Background and decisions D1–D121: [docs/PLAN.md](../PLAN.md).

## Phase 0 work breakdown

The orchestrating session (see PLAN §6) splits Phase 0 into the documents below. Each document has
**one owner** at a time; nobody else edits it. Cross-document changes go through the orchestrator.

| File | Content | Wave | Depends on |
|---|---|---|---|
| `threat-model.md` ✅ | Assets, actors, trust boundaries, attacker capabilities, what is and isn't defended | 1 | — |
| `crypto.md` ✅ | Key hierarchy, KDF, auth-key split, wrapping, item/attachment encryption, recovery, devices, test-vector plan | 1 | — |
| `url-matching.md` + `url-matching-cases.json` ✅ | Match modes, normalisation, the shared test table every client runs | 1 | — |
| `rotation-agent.md` ✅ | Import → rotation queue (no agent, D50); agent mode kept as a deferred design (D28, D48) | 1 | — |
| `form-fill.md` (F1) | The form-field classifier (D68): feature record, field types and form intents, scoring, training corpus | F1 | `research/form-fill.md` |
| `fingerprint.md` (D114) | Fingerprint approvals and passkey verification through fprintd on Linux | — | threat-model TM-R40, install-policy option 11 |
| `rescue.md` (D119) | The rescue reader and the PC's own encrypted copy: opening the account without the server | — | crypto, data-model |
| `paste.md` (D72) | Paste: client behaviour; crypto §23, api §18, data-model §18, TM-R55 | P-0 | `research/lan-paste.md` |
| `research/tailscale-gate.md` ✅ | The access gate (D16, D23, D26, D27, D47): whois shim, unix sockets, explicit vault-client list, Caddy forwarding | 1 | — |
| `research/client-platforms.md` ✅ | Argon2id parameters on the slowest targets; native WebAuthn for a tailnet-only RP | 1 | — |
| `data-model.md` ✅ | Item types and fields, vaults, history, flags, what the server stores and sees | 2 | crypto |
| `api.md` ✅ | Endpoints, sign-up/sign-in/enrolment flows, sessions, sync and conflicts, attachments, HIBP proxy, audit log | 2 | crypto, data-model |
| `review/` ✅ | Independent security review of the whole spec (fresh agent + `/security-review`) | 3 | all |

Phase 0 is done when every file above exists, the review's findings are resolved or accepted by the
owner, and the owner has agreed the spec.

## Conventions for every spec file

- Decisions D1–D59 are fixed. If a document finds one is unsafe or unworkable, it says so in a
  **"Concerns for the owner"** section at the end instead of silently deviating.
- Anything not settled is marked `OPEN:` with the options and a recommendation.
- Normative language: **must**, **should**, **may**.
- No home-made cryptography: name the construction, the RFC or paper, and the Rust crate.
- Pseudo-code and byte layouts are welcome; product code is not (Phase 1).
- Test data and examples are synthetic. Never a real password, key or address book entry.
- Plain English, short sentences, tables where they help.

## Shared names

`crypto.md` is authoritative for these; other documents use them as written.

| Name | Meaning |
|---|---|
| `MP` | Master password |
| `MK` | Master key, Argon2id(NFC(MP), salt, `KdfParams`) |
| `KdfParams` | Per-account Argon2id record (alg, m, t, p, salt); clients enforce a compiled-in floor and ceiling |
| `AuthKey` | Derived from MK, sent to the server, stored there only as a slow hash |
| `AuthHash` | The server's Argon2id hash of `AuthKey` (no pepper, D32) |
| `KEK` | Key-encryption key derived from MK, never leaves the device |
| `UserKP` | User's HPKE key pair for vault grants: X-Wing (ML-KEM-768 + X25519), decided (D35) |
| `UserSignKP` | User's Ed25519 key pair; signs the manifests |
| `UserKeyBundle` | `UserKP` private key + `UserSignKP` seed, stored on the server wrapped by KEK and by `RecoveryWrapKey` |
| `RecoveryKey` | Random 256-bit key printed in the recovery kit (D4, D18) |
| `RecoveryWrapKey`, `RecoveryAuthKey` | HKDF outputs of `RecoveryKey`; the server stores only `RecoveryAuthHash` |
| `VaultKey` | Random per vault, wrapped to each member's public key |
| `ItemKey` | Random per item, wrapped by VaultKey |
| `AttachmentKey` | Random per file, stored in the item's details part |
| `AccountManifest`, `VaultManifest` | Seq-chained, `UserSignKP`-signed lists of what exists (rollback/omission defence) |
| `HWM` | A device's remembered high-water mark of manifest seqs |
| `last_restore` | The newest restore manifest (kind 0x02) a device verified; a restore at or below its seq is refused (crypto §5.5, restore-replay fix) |
| Account manifest kinds | `0x00` normal, `0x01` key transition (dual-signed), `0x02` restore from backup |
| `epoch_keys`, `checkpoint` | User-key epochs learned from the verified account chain; account-chain checkpoints that let a vault chain re-anchor |
| `ReleaseSignKP` | Owner-held key, off the server, that signs the web-bundle manifest (a detector, not a guarantee) |
| `DeviceSignKP` | Per-device signing key pair registered at enrolment: P-256 in platform hardware, else Ed25519 |
| `DeviceUnlockKey` | Platform hardware key (Secure Enclave / Keystore / TPM) that wraps `LocalWrapKey` (D6) |
| `LocalWrapKey` | Random key that seals KEK locally, itself wrapped by `DeviceUnlockKey` |
| Session kinds | `mp` (MP login), `unlock` (quick unlock; restricted to read, sync and item commits without a step-up), `recovery` (kit recovery, after the cool-down claim), `web` (web viewer; MP + YubiKey every time, D43). No `signup` kind |
| Client roles (D38) | **native** (desktop app, CLI, iOS, Android: setup and management), **extension** (the daily driver: autofill, save prompts), **web viewer** (quick lookup: read and copy). Follows the device's `platform` |
| `platform` | Device platform, fixed at enrolment: `linux`, `cli`, `ios`, `android`, `macos`, `windows` (native), `extension`, `web` (viewer) |
| `allowed_frame_origins` | Per-item list of `{origin, top}` pairs where a fill into a cross-origin frame is allowed; empty by default, so such frames are copy-only (D49, url-matching §3) |

## Phase 1 implementation feedback (2026-11-12)

- Decision range now D1–D59 (D56: MP strength rule, crypto.md §2.5).
- New shared name `last_restore` (crypto.md §5.5; `crates/pvault-core/src/manifest/state.rs`).
