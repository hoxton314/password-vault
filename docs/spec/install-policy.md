# Install-time policy (v1)

Status: **spec, not built** (2026-11-25). Source: the owner's decisions of 2026-11-25 in
internal development note ("Owner decisions", which override its draft) and PLAN D75–D82.
Related sections:
- keyless mode: crypto §26, api §19, data-model §20, threat-model §19;
- accepted authenticators (FIDO MDS3): api §20, data-model §20.4;
- the VPN-agnostic gate: api §21, threat-model TM-R34 (revised) and §19.

**Principle.** The defaults are today's strict values, so an installation that never touches this file
behaves exactly as master `c8b9d5d` does. An admin can loosen a value only within the range stated
here. The installer shows a warning for each loosening and a summary before writing anything. A
short list of security invariants is never configurable (§7).

## 1. Where an option lives

The server is not trusted for confidentiality (D2). The options therefore fall into four kinds:

| Kind | Stored in | Who enforces | How the other side learns it |
|---|---|---|---|
| **S: server-enforced** | `/etc/password-vault/policy.toml` (the admin's source of truth, root 0640, kept across runs), rendered by `deploy/setup.sh` into `server.toml [policy]` | the server | Clients read it from `GET /v1/meta` → `policy` (unsigned, §4). A client uses a server value only for display, or where it is **stricter** than its own anchor. |
| **C: client trust anchor** | the build-time **deployment profile** (`deploy/profile.env`, keys `PVAULT_POLICY_*`), compiled into every client by `crates/pvault-core/build.rs` (and `scripts/lib/profile.mjs`, the Android Gradle build, iOS `Profile.xcconfig`, as for the server pin) | each client, in `pvault-core` or the daemon | Compiled in, so nothing at run time can loosen it. It can only be tightened, either by the signed account policy (A) or by a stricter server value (S). |
| **A: signed account policy** | the `account_policy` map in the personal vault's `vault_settings` item (data-model §20.1). It is written by the owner's native client and authenticated by the vault manifest under `UserSignKP` (TM-R5), so the server can't forge it. | each client | Synced like any item. Clients apply `strictest(compiled anchor, signed value)`. |
| **H: host settings** | `deploy/host.env` (as today: backups, alerts, data root) | `setup.sh` and the backup job | Not seen by clients. |

**Raise-only rule for client anchors.** For every C option, a client computes its effective value as
`strictest(compiled, signed account policy, server value)`. "Strictest" is defined per option in §3
(lower for time limits, higher for minimums, `off` before `on` for features, `refuse` before `allow`).
No runtime input can make a client looser than its build: not the server, not `config.toml`
(TM-R47) and not the signed record. To loosen an anchor, rebuild with a changed profile and reinstall
the client (§6.3).

**Why the signed record exists.** Some client behaviour depends on account state that only the server
knows, chiefly "does this account have security keys?" (keyless mode changes the D46 approvals, §3.4).
If a client believed an unsigned "0 keys" from the server, a malicious server could switch it to
weaker local approvals. So the account's **security mode** (`keyed` / `keyless`) is also recorded in
the signed account policy, by the owner's device that completes the change (crypto §26.6). A client
uses the **stricter** of the signed mode and the server's mode: it treats the account as keyless only
if both say so.

## 2. Presets

The installer offers three presets. After choosing one, any single value can be overridden.

- **Strict** (default) = today's behaviour, value for value.
- **Balanced** = one security key, a 12 h recovery cool-down, a 30-day MP age, fingerprint allowed for
  approvals, otherwise Strict.
- **Relaxed** = the loosest value in every range that still respects §7. Before anything is written,
  the installer shows a red warning summary that must be confirmed by typing `relaxed`.

`policy.toml` records the preset name and every value, resolved. A later change of the preset's
definition in the code never changes an installed server silently.

## 3. Options

Columns: default (= Strict) / Balanced / Relaxed, the allowed range, the kind (§1), the
`policy.toml` key or profile key, and the direction that counts as stricter.

- ⚠ = an installer warning when the value is looser than Strict.
- ⚠⚠ = a red warning that must be confirmed one by one.

### 3.1 Accounts and sign-up

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 1 | Minimum security keys per account | 2 | 1 ⚠ | 0 ⚠⚠ | 0–5 | S | `accounts.min_security_keys` | higher |
| 1a | Keyless mode allowed in this build | no | no | yes | yes/no | C | `PVAULT_POLICY_ALLOW_KEYLESS` | no |
| 2 | Accepted authenticators | `mds_l1` | `mds_l1` | `mds_l1` | `yubikey` / `mds_l2` / `mds_l1` | S | `webauthn.authenticators` | `yubikey` > `mds_l2` > `mds_l1` |
| 2b' | Without MDS data (no internet at install, terms not accepted) | `yubikey` or `refuse`, the admin must choose; no default (D86) | — | — | `yubikey` / `refuse` | S | `webauthn.without_mds` | `refuse` |
| 2a | MDS blob refresh | daily | daily | daily | 1 h–7 d | S | `webauthn.mds_refresh` | — |
| 2b | Block an already-registered key whose model gets a compromise status | no (alert + flag) | no | no | yes/no | S | `webauthn.mds_block_compromised_existing` | yes |
| 3 | Sign-up mode | one owner, one-time token (D41) | same | same | `token` (invite tokens and open sign-up come with D15/Phase 10) | S | `accounts.signup` | — |
| 4 | Software device keys (D74a, `--software-key`) | allowed on keyed accounts | allowed | allowed | `allow` / `refuse` | S | `devices.software_keys` | `refuse` |
| 5 | Maximum enrolled devices | unlimited (0) | 0 | 0 | 0 or 1–100 | S | `devices.max` | lower, non-zero |

- **Option 1 and keyless mode.** An account may run in keyless mode only when **both** hold:
  - the server allows it (`min_security_keys = 0`);
  - the client build allows it (`PVAULT_POLICY_ALLOW_KEYLESS = yes`).

  If the build doesn't allow it, the client refuses to sign up, recover or downgrade into keyless mode,
  and refuses to act on a server that claims the account is keyless (§1). Keyless accounts never
  accept software device keys, whatever option 4 says (crypto §26.2).
- **Option 1 ≥ 1 on a server that has keyless accounts** (the value was raised later): the account
  keeps working. The server marks it `below_key_count` in `GET /v1/session` (never in the session-less `/v1/meta`), and every native client shows a
  banner asking for keys. Adding the first key follows keyless rules (a delayed action), so raising the
  value can't be used to skip the delay. Owner confirmed (D86).
- **Option 1 = 1.** The recovery kit becomes the only fallback when that key is lost (the warning says
  so). D18's "at least two" becomes "at least `min_security_keys`" everywhere it is enforced (api §4.11,
  §3; TM-R17 revised).
- **Option 2**, the accepted authenticators (api §20):
  - `mds_l1` is the owner's default: attestation verified against FIDO MDS3, FIDO certified L1 or
    higher, UV-capable, no compromise or revoked status, not backup-eligible.
  - `mds_l2` additionally requires L2 or higher.
  - `yubikey` is D58's model allowlist, applied on top of the MDS checks.

  There is no looser value: the "any FIDO2 key, no attestation" draft option was not adopted.

### 3.2 Master password and KDF

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 7 | Minimum MP strength | 80 bits | 80 | 80 | **80–128 bits, raise-only** | C (+ A) | `PVAULT_POLICY_MP_MIN_BITS` | higher |
| 8 | MP re-entry interval, server ceiling and new-account default | 14 d | 30 d ⚠ | 30 d ⚠ | 1 h–30 d | S | `accounts.mp_max_age` | lower |
| 8a | MP re-entry interval, client ceiling | 14 d | 30 d ⚠ | 30 d ⚠ | 1 h–30 d | C | `PVAULT_POLICY_MP_MAX_AGE` | lower |
| 9 | Per-device "MP after reboot" opt-out (D64) | allowed, off per device | allowed | allowed | `allow` / `forbid` | C | `PVAULT_POLICY_PERSISTENT_QUICK_UNLOCK` | `forbid` |
| 10 | Argon2id for new accounts and the server KDF floor | 64 MiB / t=3 | same | same | 64, 128, 256 MiB; t 3–10 | S + C | `kdf.new_account`; `PVAULT_POLICY_KDF_MIN` | higher |

- **Option 7** is the owner's 2026-11-25 decision: 80 bits can't be lowered, and TM-R15 stands. The
  installer doesn't offer values below 80, and the profile parser refuses them. The owner can also
  raise it per account in the signed account policy, so all of their clients enforce, for example, 90.
- **Option 8 / 8a** closes today's mismatch: the server allows 30 d while the Linux client caps at 14.
  - Both now come from the install policy.
  - The per-account `mp_max_age_s` (api §4.15) stays, and must be ≤ the server ceiling.
  - The client applies `min(8a, the account value)`.
- **Option 10.** The compiled KDF floor and ceiling (crypto §2.3) are invariants. This option can only
  raise the floor that the server announces and that clients apply.

### 3.3 Step-up and delays

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 14 | Step-up method, keyed accounts | security key (D42) | same | same | fixed | — | — | — |
| 14a | Step-up method, keyless accounts | delayed action (crypto §26.3) | same | same | fixed | — | — | — |
| 15 | Step-up validity | 5 min | 5 min | 15 min ⚠ | 1–15 min | S | `stepup.validity` | lower |
| 15a | Keyless delay, default for new keyless accounts | 24 h | 24 h | 1 h ⚠⚠ | 0–14 d | S | `keyless.delay_default` | higher |
| 15b | Keyless delay, lowest value an account may choose | 1 h | 1 h | 0 ⚠⚠ | 0–24 h | S | `keyless.delay_min` | higher |

- **Option 15a/15b.** The owner's design: each account can choose its own delay with a strong warning,
  down to none if the server allows it. Lowering the delay is itself a delayed action under the
  current delay; raising it takes effect at once (crypto §26.4).
  - **Owner confirmed (D86):** Strict sets the lowest choosable value (15b) to 1 h, not 0. A
    server admin has to choose 0 explicitly.
  - An account value below a later-raised 15b is lifted to 15b at once, with an alert.

### 3.4 Approvals (D46) and local features

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 11 | Factor for keyring / Secret Service / ssh-agent / secret-release approvals | key touch on keyed accounts; on keyless accounts the approval key's check (Linux/Windows: the quick-unlock PIN through the TPM; fprintd only as an extra gate) | + fingerprint (fprintd) on keyed accounts ⚠ | same as Balanced | `touch` / `touch_or_biometric` | C (+ A) | `PVAULT_POLICY_APPROVAL` | `touch` |
| 12 | Keyring open until reboot (D63) | allowed, off per device | allowed | allowed | `allow` / `forbid` | C | `PVAULT_POLICY_KEYRING_UNTIL_REBOOT` | `forbid` |
| 13 | ssh-agent "per session" confirm mode | allowed | allowed | allowed | `allow` / `forbid` | C | `PVAULT_POLICY_SSH_SESSION_CONFIRM` | `forbid` |

- **A click can only ever deny.** The draft's "click-to-approve" option was not adopted; it is an
  invariant (§7).
- **`touch_or_biometric` is built on Linux** through fprintd (D114, `fingerprint.md`). It also lets a
  fingerprint be the user verification of a paired passkey (`fingerprint.md` §3), beside the PIN. Other
  platforms have no fingerprint approvals yet and ask for the touch.
- On a keyless account the factor of option 11 is fixed by crypto §26.7, because there is no key to
  touch.
- When the account gains a key, the touch comes back (D46). This follows the signed security mode (§1).

### 3.5 Unlock

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 16 | Quick unlock (PIN / biometrics) | mobile + desktop with a hardware key | same | same | `all` / `mobile_only` / `none` | C | `PVAULT_POLICY_QUICK_UNLOCK` | `none` |
| 17 | Minimum quick-unlock PIN length (on Linux also the approval key's: one PIN, crypto §26.5.1) | 4 Linux, 6 Windows (D60, OC-2) | same | same | platform floor–12, raise-only | C | `PVAULT_POLICY_PIN_MIN` | higher |
| 18 | Wrong PINs before the quick-unlock record is wiped | 5 | 5 | 10 ⚠ | 3–10 | C | `PVAULT_POLICY_PIN_TRIES` | lower |

- **Option 17.** The platform floors (4 on Linux, 6 on Windows) are invariants. The option can only
  raise them.

### 3.6 Lock and clipboard (the admin sets the ceiling; users can still tighten)

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 19 | Idle lock ceiling | 15 min | 15 min | 60 min ⚠ | 1 min–24 h (⚠⚠ over 60 min) | C | `PVAULT_POLICY_IDLE_LOCK` | lower |
| 20 | Clipboard clear | 30 s | 30 s | 120 s ⚠ | 5–600 s | C | `PVAULT_POLICY_CLIPBOARD_CLEAR` | lower |
| 21 | Mobile background lock | 60 s | 60 s | 5 min ⚠ | 0–15 min | C | `PVAULT_POLICY_MOBILE_BG_LOCK` | lower |
| 22 | Web viewer session | 12 h | 12 h | 24 h ⚠ | 15 min–24 h | S | `sessions.web_max` | lower |
| 23 | Lock on screen lock / suspend | on | on | on | `on` / `off` ⚠⚠ | C | `PVAULT_POLICY_LOCK_ON_SCREEN_LOCK` | `on` |

- **Strict's ceilings are today's maxima** (orchestrator decision 2026-11-25, IP-4, owner to
  confirm): with option 19, 20 or 23 at its Strict value, that value is the **default**, and the user
  may still choose up to today's limits in Settings (idle up to 24 h, clipboard up to 600 s, lock on
  screen lock switchable, each loosening with the `MP` again, TM-R47). A tighter ceiling is an
  admin's choice: a value other than Strict's (Balanced, Relaxed or explicit) is both the default and
  the ceiling. The signed account policy and stricter server values tighten the ceiling at run time
  (§1), as soon as the record is vetted.

### 3.7 Recovery

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key | Stricter |
|---|---|---|---|---|---|---|---|---|
| 24 | Recovery cool-down | 24 h | 12 h ⚠ | 1 h ⚠⚠ | 1 h–14 d | S | `recovery.cooldown` | higher |
| 25 | Claim window after the cool-down | 72 h | 72 h | 72 h | 24 h–14 d | S | `recovery.claim_window` | lower |
| 26 | Wrong recovery-key attempts per peer per 24 h | 3 | 3 | 10 ⚠ | 1–10 | S | `recovery.max_failures` | lower |

### 3.8 Rate limits, alerts

| # | Option | Strict | Balanced | Relaxed | Range | Kind | Key |
|---|---|---|---|---|---|---|---|
| 27 | Failure thresholds (`AuthKey`, WebAuthn, approval codes, recovery, setup token) | `normal` (today's table, api §1.8) | `normal` | `normal` | `normal` / `strict` (half the free attempts, double the block) | S | `rate_limits.profile` |
| 28 | Alert channel | Pushover | Pushover | Pushover | `pushover` / `ntfy` / `webhook` / `none` ⚠⚠ | S + H | `alerts.channel` |
| 28a | Per-event on/off and priority | all on | all on | all on | see below | S | `[alerts.events]` |

- **Always on, at high priority**: recovery started, claimed or finished; delayed action started; a
  flood of delayed-action starts (`action_flood`, api §19.2, D97 follow-up); a
  clone detected (`possible_clone`); an audit-chain break; an MDS compromise status on a registered key;
  a keyless downgrade. Choosing `none` for these is refused unless `alerts.channel = none`, which is
  itself ⚠⚠. Then the installer also says that keyless mode's delay protects nothing nobody hears about.
- `backup_overdue` (no good nightly backup for 36 h, api §7, D123) is on at high priority by default and
  can be switched off like the ordinary events.
- **Gate `none` with empty `gate.sources` together with `min_security_keys = 0` is refused** (D86, crypto §26.4). A `gate.sources` whose blocks together cover all of IPv4 or all of IPv6 (`0.0.0.0/0`, `::/0`, `0.0.0.0/1` + `128.0.0.0/1`, …) counts as empty: refused by the installer, `pvault-admin policy check` and the server's start alike (D90, from IP-3).
- **`none` together with `min_security_keys = 0` is refused.** Owner confirmed (D86): without an
  alert channel, the delay's only notice is the in-app banner.

### 3.9 Data, quotas, retention

| # | Option | Default (all presets) | Range | Kind | Key |
|---|---|---|---|---|---|
| 29 | Quotas: attachment / account bytes / items per vault | 256 MiB / 10 GiB / 20 000 | 1 MiB–4 GiB / 100 MiB–1 TiB / 1 000–100 000 | S | `quotas.*` |
| 30 | Paste limits (existing `[paste]`) + maximum paste lifetime | as today + 366 d | 1 d–3650 d, or `never` | S | `[paste]`, `paste.max_lifetime`. With a finite value a paste that never expires is refused (create and update); "never" is offered by clients only when the value is `never` (D90; `GET /v1/meta` `paste_max_lifetime_s`, api §18.4). A paste made as never-expiring before a finite value was set expires at its creation time plus the value: the paste GC sets its `expires_at` (clients see it in the list), and one already older goes at that pass (D90 addendum, data-model §18.2) |
| 31 | Trash retention for new vaults | 30 d | 1–365 d | S (announced; the client writes it into `vault_settings`) | `vaults.trash_days_default` |
| 32 | Audit log retention | 2 y | 90 d–10 y | S | `audit.retention` |
| 33 | Backups: schedule, local keep count, off-box target and keep count | 03:10, 7, none, 3 | as `host.env` | H | `host.env` |

- **Option 33.** Off-box copies are always `age`-encrypted (TM-R33, invariant), so the installer
  requires a recipients file before it enables them.

### 3.10 Features

| # | Feature | Default | Kind | Key |
|---|---|---|---|---|
| 34 | Web viewer | on | S | `features.web_viewer` |
| 35 | HIBP breach check through the server (off = no outbound HIBP calls) | on | S | `features.hibp` |
| 36 | Paste / clipboard sync | on | S + C | `features.paste`, `PVAULT_POLICY_PASTE` |
| 37 | ssh-agent | on | C | `PVAULT_POLICY_SSH_AGENT` |
| 38 | Passkey provider | on | C | `PVAULT_POLICY_PASSKEYS` |
| 39 | Autofill of cards and identities | on | C | `PVAULT_POLICY_FILL_CARDS_IDS` |

- A feature turned off on the server answers `403 feature_disabled`.
- A feature turned off in the build isn't compiled into the UI, or is refused by the core. The signed
  account policy can turn any C feature off, never on.

### 3.11 Network (api §21)

| # | Option | Default | Range | Kind | Key |
|---|---|---|---|---|---|
| 40 | Gate mode | `tailscale` | `tailscale` / `none` ⚠ | S | `gate.mode` |
| 40a | Allowed Tailscale logins (gate `tailscale`) | the one owner login | a list | S | `gate.tailscale.logins` |
| 40b | Source allowlist (gate `none`) | empty = any source that reached the proxy ⚠ | CIDRs | S | `gate.sources` |
| 40c | Session binding to the peer | node (gate `tailscale`); `prefix` (gate `none`) | `exact` / `prefix` / `off` ⚠ | S | `sessions.peer_binding` |
| 41 | Pinned server addresses in clients | the two Tailscale addresses | one or both addresses, or empty ⚠ = DNS + Web PKI | C | `PVAULT_SERVER_IPV4`, `PVAULT_SERVER_IPV6` |
| 41a | Client route check | `tailscale` | `tailscale` / `vpn:<interface>` / `none` ⚠ | C | `PVAULT_ROUTE_CHECK` |

- `clients.conf` stays the device list for gate `tailscale`.
- With gate `none`, network admission is the admin's job (a VPN, a firewall, a reverse proxy rule). The
  installer shows the warning of api §21.5.

## 4. How clients learn server values

`GET /v1/meta` (no session, gate only) gains an additive `policy` object:

```jsonc
"policy": {
  "preset": "strict",                    // informational
  "min_security_keys": 2,
  "authenticators": "mds_l1",
  "keyless_allowed": false,              // min_security_keys == 0
  "keyless_delay_min_s": 3600, "keyless_delay_default_s": 86400,
  "mp_max_age_s_max": 1209600,
  "stepup_validity_s": 300,
  "recovery_cooldown_s": 86400, "recovery_claim_window_s": 259200,
  "web_session_s": 43200,
  "features": { "web_viewer": true, "hibp": true, "paste": true },
  "gate": "tailscale",
  // per account, only in GET /v1/session (never here): "below_key_count", "keys_below_authenticator_policy"
}
```

- **Clients use it for display only.** A client applies a server value to its own behaviour only when
  it is **stricter** than the client's anchor. Example: a server web session of 2 h makes the viewer
  reload sooner.
- **A server that lies here can only make clients stricter or fail.** Every refusal is enforced on the
  server side anyway.
- The installer also writes a hash of the client-anchor section into `server.toml`
  (`[policy] client_anchor_sha256`). `/v1/meta` returns it. A client whose compiled anchors hash
  differently shows a one-time notice: "This app was built with a different policy than the server's
  installation; rebuild it to pick up the server's choices." This is informational and changes nothing.
  Owner confirmed (D86).

## 5. The signed account policy

The record is described in data-model §20.1. The owner edits it in a native app (Settings → Security →
Account policy). Every field may only be **stricter** than the compiled anchors. A client ignores a
looser field and logs that it did so (no values).

The record holds:
- `security_mode`, written only by the account-mode transitions of crypto §26.6;
- `mp_min_bits`, `mp_max_age_s`, `approval`, `idle_lock_s`, `clipboard_clear_s`, `mobile_bg_lock_s`,
  `pin_min`, `pin_tries`;
- the C feature switches (`ssh_agent`, `passkeys`, `fill_cards_ids`, `paste`, which can only be
  switched off);
- `quick_unlock`, `keyring_until_reboot`, `persistent_quick_unlock` (which can only be forbidden).

Changes go through the ordinary `vault_settings` commit. **Loosening an existing value** (back towards
the compiled anchor) is an account-changing action on keyless accounts (a delayed action, crypto
§26.3). On keyed accounts it needs a `policy` step-up. Tightening needs neither. "Loosened"
means looser than the values of the last record this device accepted, which it remembers with that
record's revision and hash (data-model §20.1, revision chain; orchestrator decision 2026-11-25, IP-1
Q3, owner to confirm). A client that sees a
loosened field checks `loosened_by_action` (data-model §20.1): the named finished `policy` action (keyless)
must carry the SHA-256 of this record's canonical CBOR without `loosened_by_action` (data-model
§20.1 `params_hash`), or the named account event must be a `policy`
step-up (keyed) by a native device of the account; otherwise it keeps the stricter value and alerts.
The server could forge an event, but not the owner-signed record, so this check guards against a stale or
buggy client writing a looser record, not against the server. `security_mode` changes reference the
`key_add` action or the downgrade event the same way.

## 6. The installer

### 6.1 `deploy/setup.sh --interactive`

Runs as root on the server; every step is rerunnable.

1. Reads `/etc/password-vault/policy.toml` if it exists and offers it as the starting point ("keep the
   current policy?"). Otherwise it starts from Strict.
2. Asks for the preset (§2), then offers "change single values?" and walks §3.1–§3.11 in order. Each
   question shows the range and the Strict value.
3. Asks about the network: gate mode and, for `none`, the source CIDRs. It then reads the profile
   (`PVAULT_PROFILE`) to show whether the client builds pin addresses or use DNS.
4. Shows the **warning summary**: one line per loosened value, grouped ⚠ / ⚠⚠, each with its
   consequence. The texts are fixed in `deploy/policy-warnings.txt`, so reviews see them. Example
   lines:
   - "Minimum security keys 0: anyone with your master password and one of your enrolled devices
     controls the account after a 24 h delay unless you cancel."
   - "Pinned server addresses empty: a stolen DNS/TLS certificate for vault.example.com lets an
     attacker receive your clients' sign-ins (TM-R34)."
   - "Alert channel none: you won't hear about recoveries or delayed actions."
5. Asks for confirmation: each ⚠⚠ one by one with the word `relaxed` (or `loosen`), then `yes` for
   the whole policy (non-interactive runs use `--accept-loosening=all`, §6.2). Then it writes:
   - `/etc/password-vault/policy.toml`, the server part (S), and renders it into `server.toml`;
   - the client part (C) into the profile file named by `PVAULT_PROFILE` (or `deploy/profile.env`), as
     `PVAULT_POLICY_*` lines, with a backup `profile.env.bak-<stamp>`. If the profile isn't writable
     (it lives on a build machine), it prints the lines to paste instead.
6. Prints which client builds must be rebuilt (any C change) and restarts the server (any S change).

### 6.2 `deploy/setup.sh --policy FILE`

The non-interactive equivalent, for scripted installs:
- `FILE` is TOML with `preset = "…"`, a `[server]` table (S keys of §3) and a `[client]` table (C keys).
- Unknown keys and out-of-range values are refused with the key named.
- Loosenings need `--accept-loosening` (⚠) or `--accept-loosening=all` (⚠⚠), else exit 4. The summary
  is printed either way.
- `--policy-show` prints the effective policy and the warning summary. `--dry-run DIR` renders
  everything without installing, as today.

### 6.3 Changing values later

- **Server values (S):** run `setup.sh --interactive` again, or edit `policy.toml` and run
  `setup.sh`. The server re-reads its config on restart, and setup restarts it. The change is audited
  (`policy_changed`, `detail` = the keys changed, old and new values) and pushed. Keyed-account step-up
  rules don't apply: the admin is root on the server, which is outside the account's protection anyway
  (threat-model X5).
- **Client anchors (C):** they take effect only in clients built after the change. Loosening needs a
  rebuild and a reinstall; tightening for already-installed clients is done with the signed account
  policy (§5) instead, which applies on the next sync.
- **Lowering `min_security_keys` to 0** doesn't move any account to keyless mode. The owner then
  downgrades the account explicitly (crypto §26.6). **Raising it** never removes anything: see §3.1.

## 7. Never configurable (invariants), with reasons

| Invariant | Why it can't be an option |
|---|---|
| Zero-knowledge, no server pepper, online-only, no secrets on disk (D2, D3, D32) | The product's whole security claim. A pepper would change the key schedule for every account. |
| MP strength ≥ 80 bits, raise-only (D33/D56, TM-R15; owner 2026-11-25) | With no pepper, the MP's strength is the only defence of a stolen DB copy. |
| The compiled KDF floor and ceiling; the client refuses a downgrade from the remembered record (crypto §2.3, TM-R1) | A server-supplied floor is the downgrade attack. |
| Recovery key ≥ 256 bits; the kit is shown only on native clients (TM-R16) | The kit is the most powerful secret (D18). |
| No software-wrapped `KEK` on disk; the server enforces the MP age (crypto §8.3, TM-R18) | A short-PIN-wrapped `KEK` is broken offline in seconds. |
| Step-up binding: same session, purpose and target, single use (crypto §8.2). Only the validity window is tunable | Otherwise one touch can be spent on another operation. |
| WebAuthn user verification required (D52); backup-eligible credentials refused | A synced passkey is not a hardware factor. |
| A click can only deny. On keyed accounts an approval needs a factor a same-uid process can't inject (a key touch, D46, TM-R40); on keyless accounts it needs the approval key's per-use check, which on Linux/Windows is the TPM-checked PIN, injectable by same-uid malware that has keylogged it (owner's choice, D76; threat-model K4) | The owner restated it on 2026-11-25. |
| Keyless mode needs a hardware device key; account-changing actions are delayed, and lowering the delay is itself delayed (crypto §26) | Otherwise an attacker sets the delay to 0 first. |
| No account-wide block on unauthenticated failures (CR-18, TM-R14) | That would hand lock-out to anyone who passes the gate. |
| Rollback checks and the 180-day re-anchor window, tied to server retention (TM-R4, crypto §5.6) | They are part of the manifest scheme. |
| Clipboard marked sensitive; the MP and the kit never go to the clipboard (TM-R24); no fallback to an unmarked clipboard for a secret (OC-6) | — |
| ssh keys never exported; the destination shown; session-bind required (TM-R22) | — |
| Secret Service exposes only Keyring vaults (TM-R21, D73) | — |
| Lock zeroizes keys (TM-R19) | — |
| `config.toml` may only tighten (TM-R47) | — |
| The web viewer is read-only, except for pastes (D38, D72 P6) | It trusts the server's code. |
| Origin and frame rules for autofill (D7, D39, D49, D69) | — |
| The pin, when set, is compiled in and never runtime-configurable (TM-R34) | A runtime override is the redirect attack. |
| Recovery, delayed-action and compromise alerts can't be switched off individually (§3.8) | They are the only notice of an account takeover in progress. |
| Off-box backup copies are `age`-encrypted (TM-R33) | No pepper, as above. |

## 8. Implementation notes (normative)

- **Server.**
  - `crates/pvault-server/src/config.rs` gains `[policy]` with every S key. Unknown keys are refused
    and ranges are checked at load: an out-of-range value fails the start, never clamps silently.
  - `policy.toml` is parsed by the same code, through a `pvault-admin policy check FILE` subcommand that
    `setup.sh` calls before writing anything.
- **Client anchors.**
  - `crates/pvault-core/build.rs` reads `PVAULT_POLICY_*` (same precedence as the pin: environment, then
    `PVAULT_PROFILE`, then `deploy/profile.env`) and emits one `const POLICY: CompiledPolicy`.
  - A key outside its range fails the build. A missing key = Strict. An unknown `PVAULT_POLICY_*`
    key fails the build too (a typo would otherwise keep Strict silently).
  - Value syntax (orchestrator decision 2026-11-25, IP-1 Q4, owner to confirm): durations are an
    unsigned integer and a unit `s`, `m`, `h` or `d` (`14d`, `15m`, `30s`);
    `PVAULT_POLICY_KDF_MIN = <MiB>,<t>` (`64,3`); switches and choices are the words of §3
    (`yes`/`no`, `allow`/`forbid`, `on`/`off`, `touch`/`touch_or_biometric`,
    `all`/`mobile_only`/`none`); numbers are unsigned integers.
  - The client-anchor hash of §4 is SHA-256 over every `PVAULT_POLICY_*` key's resolved value as
    `KEY=value\n` lines, sorted by key, durations written in seconds (`30s`)
    (`CompiledPolicy::anchor_sha256`). `pvault-admin policy anchor PROFILE` prints it for a profile's
    `PVAULT_POLICY_*` lines through that same function; the installer records its output (D90) and
    falls back to computing it in bash only when no helper with that command is available.
  - The JS builds (`scripts/lib/profile.mjs`), Gradle and Xcode read the same keys only to pass them
    into the core: the policy logic is in `pvault-core` alone.
- **Effective values.** `pvault-core::policy::effective(compiled, signed, server) -> EffectivePolicy`
  is the one function every client calls. It has unit tests for each option's "stricter" direction.
- **Tests.**
  - A Strict install renders a `server.toml` whose behaviour equals today's: an integration test runs
    the existing server test suite with the rendered file.
  - Each ⚠⚠ value has a test that `--policy` refuses it without `--accept-loosening=all`.
