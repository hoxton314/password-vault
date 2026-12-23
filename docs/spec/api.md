# API and protocol

Status: **Phase 0 draft, revised for owner decisions D26–D56**, 2026-11-12, then aligned with the Phase 1 core (§13). Owner of this file: the data-model/API spec writer.
Depends on [crypto.md](crypto.md) (authoritative for every key, signature message and manifest),
[data-model.md](data-model.md) (records, tables, limits), [threat-model.md](threat-model.md) (`TM-R*`),
[research/tailscale-gate.md](research/tailscale-gate.md) (gate), [research/client-platforms.md](research/client-platforms.md)
(WebAuthn per platform), [rotation-agent.md](rotation-agent.md) (rotation writes). Shared names as in
[README.md](README.md). Product: `pvault-server` (axum, SQLite), PLAN §2.

Contents: 1 Transport · 2 Conventions · 3 Account creation · 4 Authentication, devices, sessions ·
5 Sync · 6 Attachments · 7 HIBP, audit, health · 8 Endpoint table · 9 OPEN · 10 Concerns · 11 Review resolution ·
12 Owner decisions applied · 13–17 implementation feedback (Phases 1, 2, 3, 7–8, 4/D65).

---

## 1. Transport

### 1.1 Path of a request

```
client ──WireGuard──► Caddy @100.64.0.10:443 (TLS, CF DNS cert)
                        gate 1: remote_ip ∈ vault-client node IPs (§1.2a, D47)   (TM-R10)
                        header_up X-Pvault-Peer {http.request.remote.host}      (overwrites)
                        reverse_proxy unix//run/password-vault/server.sock
                      ──► pvault-server (container, non-root uid, no TCP listener)  (TM-R9, TM-R12)
                        gate 2: whois via /run/pvault-whois/whois.sock (D26)       (TM-R10, TM-R11)
                                + node_stable_id ∈ clients.conf (D47)
                        then routing, auth, rate limits
```

- Caddy reaches the server over a unix socket, not a TCP port (D27). The whois answer comes from a
  host-side shim (D26): a small Rust binary (`pvault-whois`, D59), static non-root user `pvault-whois`,
  one route on its own socket.
  The container gets **no** tailscaled socket (this replaces the socket mount of D23). On the server the
  tailscaled LocalAPI socket is `root:tailscale-api` 0660 in a 0750 dir (since 2026-11-12), so the deploy
  script adds `pvault-whois` to group `tailscale-api` (the server `the tailscaled socket-group drop-in` `MEMBERS`)
  and nothing else.
- The server listens **only** on two unix sockets. The three socket directories are created by
  **`systemd-tmpfiles`** (`/etc/tmpfiles.d/password-vault.conf`, applied at boot and again by an
  `ExecStartPre=+systemd-tmpfiles --create …` line in each unit), **not** by `RuntimeDirectory=`:

  | Dir (tmpfiles `d` line) | Socket, created by | Socket owner / mode | Served |
  |---|---|---|---|
  | `/run/password-vault` `pvault:caddy` **2750** | `server.sock`, the server (uid `pvault`) | `pvault:caddy` 0660 (group inherited from the setgid dir) | API + static web app, via Caddy |
  | `/run/password-vault-health` `pvault:pvault` 0700 | `health.sock`, the server | `pvault:pvault` 0600 | `/healthz`, `/readyz` only (§7.4), read by root (`the host health-check script`, root bypasses the mode); not proxied, not gated |
  | `/run/pvault-whois` `pvault-whois:pvault` **2750** | `whois.sock`, the shim (uid `pvault-whois`) | `pvault-whois:pvault` 0660 (group inherited) | read by the server |

  Why this shape (deployment note): systemd creates a `RuntimeDirectory=` owned by the unit's
  `User=`/`Group=` and re-chowns it before **every** `Exec*` line. The container unit is rootful podman, so
  it runs as root and the dir would come out `root:root`, which uid `pvault` can't write. A socket also
  takes its group from the creating process (`pvault`), not from Caddy, unless the directory is setgid.
  Hence tmpfiles-created setgid dirs with the reader's group; the server and the shim set the socket mode
  explicitly after `bind()` (umask 007, then `chmod`). Planting is still impossible (DC-28): `/run` is
  writable only by root, and tmpfiles runs as root before either service. The fallback, if
  `RuntimeDirectory=` is ever wanted, is a `chgrp`/`chmod 2750` as the **last** `ExecStartPost=` line,
  but the server may bind before that line runs, so it is not the recommended design.

  `pvault` = the server's dedicated uid (TM-R12), passed to the container with `--user`; the three dirs
  are bind-mounted into it. The server unlinks a stale socket only if it owns it, and refuses to start if
  a socket dir's owner, group or mode differs from the table.
- **Two routers, two listeners.** `health.sock` gets its own router with exactly two routes; the API
  router is never mounted on it. Deploy test: `curl --unix-socket …/health.sock http://x/v1/meta` → 404.
- **Shim authenticity.** Before trusting a whois answer the server checks the shim socket's peer uid
  (`SO_PEERCRED`) equals the `pvault-whois` uid from its config; mismatch → `503 unavailable` and every
  request is denied (DC-28).
- No published TCP port. Outbound HTTPS (HIBP, Pushover) leaves through the default podman bridge.
- **Caddy's admin API is part of both gates** (review DC-1, OWNER-DECISIONS C6): whoever can reconfigure
  Caddy can drop gate 1 and forge `X-Pvault-Peer`. Deploy precondition: `admin` on a unix socket owned by
  `caddy` mode 0600, or `admin off`. **Met on the server since 2026-11-12** (`the Caddy admin-socket setup`,
  `/run/caddy/admin.sock`). The deploy script still checks it, and the deploy test and
  `the host health-check script` check that `curl http://127.0.0.1:2019/` fails for an unprivileged user. The server
  refuses nothing here itself; it is listed so a later Caddy change can't silently undo it.

### 1.2 Gate 2 (every request on `server.sock`)

> **Gate modes (D78, §21).** This section is gate mode `tailscale`, the default. With `gate.mode = "none"`
> gate 2 checks only the trusted proxy socket and the optional `gate.sources` (§21.1), and the peer
> address replaces `node_stable_id` everywhere below.

Normative, from tailscale-gate §2.1. The middleware runs before routing, including for static files.

1. Exactly one `X-Pvault-Peer` header, a bare IPv4 in `100.64.0.0/10` or IPv6 in `fd7a:115c:a1e0::/48`.
   `X-Forwarded-*` are ignored for identity.
2. `GET /whois?addr=<ip>` on the shim, 1 s timeout. No negative cache; positive cache ≤ 10 s keyed by IP.
3. Allow only if: HTTP 200, `login == "alice@example.com"` (exact, case-sensitive),
   `tagged == false`, `self == false` (D26: the server itself is always refused, even its own processes),
   **and `node_stable_id` ∈ `clients.conf` (§1.2a, D47)** (TM-R10, TM-R39).
4. Anything else (missing/duplicate header, parse error, shim error, timeout, 404, other login, node not
   listed) → **403 `gate_denied`**, body without detail, aggregated audit row (data-model §5.2), no
   Pushover. A listed login on an unlisted node is audited with its `node_name` (so the owner can see a
   new device being refused).
5. The request context carries `node_stable_id` and `node_name` for sessions, audit and rate limits.

### 1.2a Vault-client node list (D47, DC-2)

"Any node logged in as the owner" includes nodes that run other people's code (the Mac runs
coworker CI as `alice`, a smart-home hub add-ons, the KVM appliance, unmanaged Windows). The owner chose an
**explicit list of vault-client nodes** (D47), enforced in both layers from one source. This narrows D16.

- **Source of truth:** `/etc/password-vault/clients.conf` (`root:pvault` 0640, bind-mounted read-only into
  the container, not in the DB, not writable by the server uid). One line per node:
  `<StableID> <name>` (tailscale-gate §4.5); `#` comments allowed.
- Edited only by the owner, through the `deploy/` setup script (`--add-client <tailscale name>`,
  `--remove-client`), which refuses nodes that are tagged, not owned by the owner's login, advertise
  routes or an exit node, are missing from the netmap, or are the server itself, and rewrites the Caddy
  `remote_ip` list from the same file.
- **Gate 1** (Caddy) gets the listed nodes' IPs at setup time; **gate 2** (server) checks the live
  `node_stable_id` returned by the shim against the StableIDs. The server reads the file at start and on
  `SIGHUP`; a missing or unparsable file → deny all.
- **Initial list** (owner to fill in at deploy): the iPhone, the iPad, the laptop, desktop, the
  Android phone once it exists. **Not listed:** `mac-mini`, `smart-home-hub`, `kvm`,
  `desktop-windows`.
- Adding a device = re-run the setup script. Enrolment of a new device therefore needs the owner at a
  root shell once per device; that is intended.

### 1.3 Encoding

- Requests and responses: `application/json; charset=utf-8`, except attachment parts and downloads
  (`application/octet-stream`). Binary values: base64url without padding (crypto §1.1). Ids: base64url
  of 16 bytes. Times: integer ms since epoch.
- Requests are parsed with `deny_unknown_fields`; unknown fields → 400 `bad_request`. Clients ignore
  unknown response fields (forward compatibility).
- `KdfParams` travel as the 29-byte canonical record (crypto §2.2), base64url, field `kdf_params`.
  Manifests travel as the full signed bytes (crypto §5.1), base64url.
- Item record on the wire (`ItemRecord`): `{vault_id, item_id, item_type, revision, vault_key_epoch,
  wrapped_item_key, overview, details}`; `fmt` is implied (`0x01`). The server recomputes `record_hash`.
- Max request body: 1 MiB by default; 32 MiB for commits; 8 MiB + 64 KiB for attachment parts.
  A large body (over 1 MiB) is buffered only after the route's role, the per-session request limit
  and, on device-op routes, the session's signature block have passed, and all such bodies share a
  384 MiB budget (over it: `429 rate_limited`, retry); Caddy refuses bodies over 256 MiB (audit
  run 1, C4). Both hold with or without an `Idempotency-Key` (attachment and paste parts accept a
  request without one, §1.6; audit run 2, D105 (i)).

### 1.4 Versioning

- Path prefix `/v1/`. A breaking change gets `/v2/`, served alongside `/v1/` for at least one release.
- Every client sends `Pvault-Client: <platform>/<semver>`. `GET /v1/meta` returns `min_client` per
  platform; an older client gets **426 `client_too_old`** on every other endpoint.
- Response header `Pvault-Server: <semver>`.

### 1.5 Authentication material

| Material | How sent | Notes |
|---|---|---|
| Session token `pvs1.<session_id b64>.<secret b64 (32 B)>` | Native, CLI, extension: `Authorization: Bearer …`. Web viewer: cookie `__Host-pvault` (only for `web` sessions, §4.16) (`Secure; HttpOnly; SameSite=Strict; Path=/`) | TTL 5 min, refreshed with a `DeviceSignKP` signature (§4.8). The server stores only SHA-256(secret). TM-R8. |
| Device-login signature | JSON field `device_sig` | crypto §8.1 `"pvault/v1/device-login"` message (`sign_alg`, `purpose`, challenge, ids, `auth_key_hash`); `auth_key_hash` = `SHA-256(auth_key)` of the `auth_key` **in the same body** for `login`, `signup`, `recover`, and 32 zero bytes for `unlock`, `refresh`, `enrol` |
| Device-op signature | Headers `Pvault-Challenge`, `Pvault-Device-Sig` | crypto §8.1 `"pvault/v1/device-op"` message: `sign_alg`, `op_code`, challenge (purpose `op`), account, device, `target` (the path parameter) and SHA-256 of the **exact request body bytes**. The server derives `op_code` and `target` from the route it serves (crypto §8.1 table, CR-12), never from the request. |
| Step-up | Server-side record on the session (`stepup_at`, `stepup_purpose`, `stepup_target`) | Set by a verified WebAuthn assertion (§4.9); valid 5 min, consumed by one operation with the same purpose and target |
| CSRF | Header `Pvault-Csrf: 1` on every non-GET request, any auth kind | With `SameSite=Strict` and **no CORS headers ever sent**, a cross-site page can't make the browser send it. Missing → 403 `csrf`. |

`AuthKey` and `RecoveryAuthKey` are sent only in the bodies of the endpoints that verify them, never in
headers or URLs, and are dropped from memory after hashing.

### 1.6 Idempotency

Every non-GET request **may** carry `Idempotency-Key: <22-char base64url random>`; commits, attachment
creation and every device-op endpoint (§1.5) **must**. The lookup runs
**after** authentication and is scoped to `(key, account)`. The server stores `request hash, status,
response` for 24 h. Same key + same body → the stored response; same key + different body → 422
`idempotency_mismatch`.

**Session-creating endpoints are never response-cached** (CR-14): `signup/finish`, `auth/login`,
`auth/unlock`, `enrol/finish`, `session/refresh`, `recover/start`, `recover/finish`. Their responses
carry a bearer token and `next_challenge`; they rely on their single-use challenge instead, and a retry
of a processed request gets **409 `already_processed`**, after which the client starts the flow again.
No stored response ever contains a token, challenge, bundle or `AuthKey`-derived value.

### 1.7 Error model

```json
{ "error": { "code": "manifest_conflict", "message": "Vault changed on the server.",
             "retry_after_s": null, "details": { "head_seq": 812 } } }
```

`code` is the stable contract; `message` is English for logs and developers, never shown raw to users;
`details` is per-code and never contains secrets.

| HTTP | `code` | When |
|---|---|---|
| 400 | `bad_request` | Malformed JSON, unknown field, bad base64, wrong lengths |
| 401 | `unauthenticated` | No or unknown token |
| 401 | `session_expired` | Token TTL passed (refresh it) or absolute expiry passed (sign in) — `details.refreshable` |
| 401 | `session_ended` | Locked, logged out, revoked, MP changed elsewhere, recovery — `details.reason` |
| 401 | `session_node_mismatch` | Token used from another tailnet node than it was created on |
| 401 | `invalid_credentials` | Wrong `AuthKey`/`RecoveryAuthKey`, unknown account, bad challenge (one code for all) |
| 401 | `signature_invalid` | Device signature does not verify, or challenge expired/used/wrong purpose |
| 401 | `device_revoked` | `details.reason` (`user`, `recovery`, `self`) and `details.at` |
| 401 | `mp_required` | Quick unlock refused: `details.reason` ∈ `mp_age`, `restart`, `mp_changed`, `not_supported` |
| 403 | `gate_denied` | Gate 2 (§1.2) |
| 403 | `csrf` | Missing `Pvault-Csrf` |
| 403 | `forbidden` | Authenticated but not allowed (vault role, session kind, account state) |
| 403 | `native_app_required` | The caller's client role may not use this endpoint (§4.16, D38): `details.role` ∈ `web`, `extension` |
| 403 | `stepup_required` | Operation needs a fresh YubiKey step-up for `details.purpose` |
| 403 | `webauthn_required` | Web sign-in or enrolment without a satisfied ceremony |
| 403 | `signup_closed` / `setup_token_invalid` | §3 |
| 404 | `not_found` | Unknown id within the caller's account |
| 409 | `manifest_conflict` | `base_seq` ≠ head; `details.head_seq` |
| 409 | `item_conflict` | Revision mismatch; `details.items: [{item_id, server_revision}]` |
| 409 | `item_deleted` | Put to a tombstoned id |
| 409 | `min_security_keys` | Delete would leave fewer than 2 YubiKeys (D18, TM-R17) |
| 409 | `recovery_pending` | A recovery is already pending for the account, or a claim before `not_before` (§4.12): `details.recovery_id`, `details.not_before`. Keyless accounts (§19.1): also a `kit_regen`, `rotate_keys` or `restore` start/finish, or a last-key removal, while a recovery is open |
| 409 | `recovery_cancelled` | Claim, finish or cancel of a recovery that has ended: `details.reason` ∈ `cancelled`, `superseded`, `expired`, `finished`, `details.at` |
| 409 | `upload_conflict` | Attachment part or `complete` not in the expected state (§6): `details.state`, `details.received` |
| 409 | `attachment_exists` | Attachment create with an existing id but another vault, item or size (§6) |
| 409 | `attachment_linked` | Abort of a `linked` or `orphan` attachment (§6): `details.state` |
| 410 | `cursor_expired` | Delta cursor older than tombstone retention: do a full fetch |
| 410 | `ceremony_expired` | Ceremony past TTL or already consumed |
| 416 | `range_not_satisfiable` | Attachment download `Range` outside the blob (§6): `details.size`, `Content-Range: bytes */<size>` |
| 413 | `too_large` | Body or part over the limit (data-model §5.4) |
| 422 | `manifest_invalid` | Manifest doesn't parse, chain, verify, or match the write (§5.3) |
| 422 | `kdf_below_floor` | Server-side defence-in-depth floor check (crypto §2.3) on sign-up / MP change |
| 422 | `webauthn_failed` | Assertion/attestation invalid, wrong origin, UV missing — `details.reason` (§2) |
| 422 | `idempotency_mismatch` | §1.6 |
| 422 | `blob_invalid` | Attachment `complete` whose hash, length or header doesn't match (§6): `details.reason`; the upload is discarded |
| 409 | `already_processed` | Retry of a session-creating request (§1.6) |
| 426 | `client_too_old` | §1.4 |
| 429 | `rate_limited` | §1.8; `retry_after_s` and `Retry-After` header |
| 502 | `upstream_unavailable` | HIBP unreachable |
| 503 | `unavailable` | DB locked/unwritable, shim down (as a server error, distinct from `gate_denied`) |

Failures never say which factor failed beyond the table above: `invalid_credentials` covers unknown
account, wrong `AuthKey` and a bad challenge alike.

### 1.8 Rate limits (TM-R14)

> **D78 (§21.1):** with `gate.mode = "none"`, read "node" as "peer" (`peer_key`: IPv4 address, IPv6 /64)
> throughout this table. Keyless mode adds the approval and delayed-action rows of §19.2–§19.3.
> `rate_limits.profile = "strict"` (install-policy §3.8) halves the free attempts and doubles the blocks.

Keys use the whois `node_stable_id` (not the IP) and the account. State is persisted (data-model
`rate_limits`). Exponential back-off = after the free failures, each further failure doubles the block.

**Principle (CR-18, DC-3): unauthenticated failures block per `(account, node)`, never account-wide.**
Anyone who passes the gate can make failures happen; an account-wide block would let them lock the
owner out of sign-in or the recovery kit. Account-wide counts exist only for **alerts** and for a high
hard cap that only failures carrying a valid enrolled-device signature can reach.

| Scope (block key) | Free | Then | Cap | Alert (account-wide count) |
|---|---|---|---|---|
| `prelogin` per node | 30 / min | 429 | — | — |
| `AuthKey` failures per `(account, node)` (login, enrol, MP change, key/kit/policy ops) | 5 / 15 min | block 2^(n−5) s | 1 h | Pushover at 10 failures / 24 h across nodes, again at 50, 100 and every further 100 |
| `AuthKey` failures per account **with a valid device signature** (an enrolled device guessing) | 20 / 24 h | block that **device** 24 h | — | Pushover at the 5th, 25th, 50th and every further 50th |
| WebAuthn failures per `(account, node)`, counted only on ceremonies created after a valid `AuthKey`, a session, or a valid sign-up token (CR-18) | 5 / 15 min | block 2^(n−5) s | 15 min | Pushover at 10 / 24 h, again at 50, 100, … |
| `RecoveryAuthKey` failures per node | 3 / 24 h | block that node 24 h | 24 h | Pushover high priority at every failure; **no account-wide block** (a 256-bit key needs no guessing limit) |
| Setup-token failures per node | 5 / h | block that node 24 h | — | Pushover at the 1st |
| Ceremony `GET`/`POST` per node | 30 / min | 429 | — | — |
| `auth/challenge` per node | 60 / min | 429 | — | — |
| Device-signature failures on **session-less** requests (`auth/login`, `auth/unlock`, `enrol/finish`, `signup/finish`) per `(device, node)` | 10 / 15 min | block that `(device, node)` pair 15 min | — | Pushover at 50 / 24 h per device across all nodes, again at 250, 500, …; **never blocks** |
| Device-signature failures **inside a session** (`session/refresh`, every device-op, `recover/finish`) per session | 10 / 15 min | block that session's signed requests 15 min | — | — |
| HIBP per session | 30 req / min | 429 | — | — |
| Any authenticated request per session | 600 / min | 429 | — | — |
| Sign-up begin per node | 10 / h | 429 | — | — |
| Enrol begin per node (checked before the `AuthKey` reservation; audit run 1, C5) | 10 / min | 429 | — | — |
| Attachment bytes per session | 2 GiB / h | 429 | — | — |
| Paste creates per session (§18.7) | 60 / min | 429 | — | — |
| WebSocket handshakes per session (§18.5) | 10 / min | 429 | — | — |

A successful `AuthKey` login resets that `(account, node)` counter only. With the node allowlist (§1.2a)
the attacker has to be on a listed node, which makes per-node blocking match "per attacker device".

**Device signatures follow the same principle** (security review 2026-11-13, finding 1). Anyone past the
gate who knows an `(account_id, device_id)` pair (device ids are in every session's `/v1/sync` events
and `writer_device_id`) can send bad signatures to the session-less routes, so those failures block only
the `(device, node)` pair that sent them, never the device's logins from other nodes and never a
session-bound path. A refresh, a device-op or `recover/finish` already carries a valid session token;
its signature failures count against **that session** only, so they can't stop another device's
revoke or recovery cancel either. The per-device count across nodes exists only to alert (template
"forged device signatures", device name, sending node, count). Before this, 10 garbage `auth/unlock`s
blocked the device everywhere for 15 min (MP login, unlock, refresh and every device-op including
revoke and recovery cancel), with no alert.

**Expensive checks reserve their attempt** (review 2026-11-13, finding 2). For `AuthKey` and
`RecoveryAuthKey`, the block check and the count of the attempt happen in **one write transaction before
the Argon2id**; a success then resets the `(account, node)` counter (`AuthKey`) or takes the
reservation back (`RecoveryAuthKey`: one failure less, and the block lifted if it came from this
attempt, so a correct kit neither blocks the node nor forgives its earlier wrong kits). A check and a
count in separate transactions let 40 concurrent wrong `AuthKey`s from one node all reach Argon2id
(40 × 401, no 429); now a concurrent burst gets exactly the free allowance (5 `AuthKey` checks, 3
recovery-key checks) and the rest are `429` before any work. The unknown-account equaliser is
unchanged: a decoy reserves and runs the dummy Argon2id exactly like a real account. An Argon2id that
fails for a server reason (out of memory) stays counted.

**One Argon2id per node at a time.** Besides the server-wide cap of 4 concurrent Argon2id runs, each
node has at most one in flight (a per-node lock around the hash), so one node flooding wrong keys holds
at most one of the 4 permits and the owner's sign-in from another node isn't starved.

**Alert bands.** An account-wide alert count pushes when it reaches its threshold `t`, then at `5t`,
`10t` and every further `10t` within its window (10, 50, 100, 200, … for `t = 10`), with the count in
the message, so a growing flood is reported again without one push per failure.

Unknown-account paths (`enrol/begin`, `auth/login`, `recover/start` with an unknown or decoy
`account_id`) run a dummy Argon2id with the server parameters so timing matches a real failure (CR-20).

### 1.9 Logging (TM-R13)

The access log has: time, method, route template (not the raw path), status, latency, `node_name`,
session id prefix (8 hex). Never: bodies, `Authorization`, cookies, `AuthKey`, `RecoveryAuthKey`,
tokens, challenges, signatures, HIBP prefixes, query strings, ceremony ids, ciphertext. Panics are
caught and logged without request data.

### 1.10 Static web app

`GET /`, `/assets/*`, `/ceremony`, `/bundle-manifest.json` and `/.well-known/apple-app-site-association`
(§4.5a) serve files baked into the image (TM-R12).
Headers on every HTML response: the CSP of TM-R6, `Cross-Origin-Opener-Policy: same-origin`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` for HTML and
`immutable` for hashed assets. `/bundle-manifest.json` is the owner-signed file list of TM-R7, served
as-is (the server can't produce a valid one). Per review CR-1 it is a **detector, not a guarantee**: an
MV3 extension can only re-fetch the files, and a malicious server can serve the genuine bytes to that
re-fetch and other bytes to the page. No client UI may say "verified" on the strength of it. Format:
crypto §16 (signed by the owner's offline `ReleaseSignKP`, `release_counter` anti-rollback, covers every
served path plus the security headers), served as `{"manifest": "<base64url>"}`. The headers the server
sends must equal the ones in the manifest byte for byte. D38 narrows what the hosted code is used for: the web
app is only a viewer. A malicious bundle still captures the `MP` typed into it (TM §4.1), but its own
session can't call the management endpoints (§4.16).

**Settled in Phase 2** (`crates/pvault-server/src/routes/misc/statics.rs`): files come from
`outbound.static_dir` (the image's bundle dir): `GET /` → `index.html`, `GET /ceremony` →
`ceremony.html`, `GET /assets/<path>` → `assets/<path>`, `GET /bundle-manifest.json` → that file as-is
(`application/json`). A missing file → 404 `not_found`. Asset paths are checked per component (no empty,
`.`-prefixed or `..` components, no `\` or NUL, depth ≤ 8), then canonicalised and required to stay
under the static dir (symlinks out of it → 404); only regular files ≤ 32 MiB. Content types by
extension (`html`, `js`/`mjs`, `css`, `wasm`, `json`/`map`, `webmanifest`, `svg`, `png`, `ico`, `woff2`,
`woff`, `ttf` (the self-hosted TTF fonts of `crates/pvault-ui/fonts`, added in Phase 5), `txt`; else `application/octet-stream`). **Every** static response (not only HTML) carries the
four security headers; `Cache-Control` is `no-store` except non-HTML files under `/assets/`
(`public, max-age=31536000, immutable`). The exact CSP string, which the bundle manifest must repeat
byte for byte:

```
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'
```

TM-R6's list plus `style-src`, `img-src`, `font-src`, `manifest-src 'self'` (with `default-src 'none'`
the viewer could otherwise load no stylesheet, image or font of its own; all same-origin, no inline).
Static paths are not versioned (no `Pvault-Client` needed), are GET/HEAD only, and set no cookie.

---

## 2. Common objects

```jsonc
// Device, as sent at sign-up / enrolment / recovery
"device": { "device_id": "<id>", "name": "Pixel 9", "platform": "android",   // data-model devices.platform
            "sign_alg": 1, "sign_pk": "<b64>" }   // crypto §8.1: 1 = Ed25519 (32 B pk), 2 = ECDSA P-256 (65 B uncompressed pk)

// Session, returned by every endpoint that creates one
"session": { "session_id": "<id>", "token": "pvs1.…",          // omitted for web (cookie set instead)
             "kind": "mp" | "unlock" | "recovery" | "web",          // "web" = viewer, §4.16
             "token_expires_at": 0, "absolute_expires_at": 0,
             "next_challenge": "<b64 32 B>",                     // purpose "refresh", for §4.8
             "account_state": "active" | "needs_security_keys" }

// WebAuthn options are the standard PublicKeyCredential{Creation,Request}Options JSON
// (WebAuthn L3 toJSON form), base64url binary
"ceremony": { "ceremony_id": "<id>", "kind": "...", "options": { ... }, "expires_at": 0,
              "handoff_url": "https://vault.example.com/ceremony#id=<id>" }   // Android, iOS fallback (§4.5)
```

**WebAuthn policy** (client-platforms B5): RP ID `vault.example.com`; `userVerification: "required"`
(D52); registration with `authenticatorAttachment: "cross-platform"`, `residentKey:
"discouraged"`, `hints: ["security-key"]`.

Implemented with `webauthn-rs` 0.6.2's **attested-passkey** API (`start/finish_attested_passkey_*`,
D57; research/webauthn-spike.md §3), not its `securitykey` API (UV only `preferred`, BE accepted). What
The server sends, exactly (Phase 2):

- `ceremony.options` is the WebAuthn L3 `PublicKeyCredentialCreationOptions` /
  `PublicKeyCredentialRequestOptions` JSON (the `publicKey` member, base64url binary), for
  `PublicKeyCredential.parse{Creation,Request}OptionsFromJSON`. The response is the credential's
  `toJSON()` form (extra members such as `authenticatorAttachment`, `clientExtensionResults`,
  `response.publicKey` are ignored).
- Registration: `user.id` = the 16-byte `account_id`, `user.name` = `user.displayName` = username;
  `pubKeyCredParams` ES256, ES384, RS256; `timeout` 300 000; `attestation: "direct"`,
  `attestationFormats: ["packed", "tpm"]`; `excludeCredentials` (rule 1); extensions
  `credentialProtectionPolicy: "userVerificationRequired"` with `enforceCredentialProtectionPolicy`,
  `uvm`, `credProps`, `minPinLength`, `hmacCreateSecret`. The crate sends `hints: ["client-device",
  "security-key"]`; the server overrides it to `["security-key"]` (it isn't part of the stored state).
  credProtect is requested, not verified; UV is verified on every ceremony.
- Assertion: `rpId`, `allowCredentials` (the account's keys, minus the excluded one for a `key_remove`
  step-up), `userVerification: "required"`, `hints: ["security-key"]`, extension `uvm`.
- Every failure is `422 webauthn_failed` with `details.reason` ∈ `wrong_origin` (origin not allowed,
  not the platform's, or `crossOrigin`), `wrong_rp_id`, `uv_missing` (UV or UP flag), `synced_credential`
  (BE set, or BE/BS inconsistent), `not_allowed_authenticator` (no/self/`none` attestation, chain to no
  pinned root, AAGUID not listed), `excluded_credential` (already registered or in
  `excludeCredentials`), `unknown_credential` (not an allowed key), `possible_clone` (rule 5),
  `invalid_response` (wrong challenge or type, malformed). Failures are audited (`webauthn_failed`) and,
  on ceremonies created after a valid `AuthKey`, session or setup token, counted per `(account, node)`
  (§1.8, CR-18); a ceremony stays open for another try after a failure.

**Two distinct hardware keys (CR-4, D18, TM-R17).** The server, not the UI, enforces:

1. `excludeCredentials` on every registration = the account's stored keys **plus every credential
   registered earlier in the same sign-up or the same post-recovery `needs_security_keys` window**
   (kept on the ceremony rows, data-model `ceremonies.attestation_result`). One YubiKey can't be
   registered twice under two credential ids.
2. **Reject** any registration or assertion whose authenticator data has the **BE (backup-eligible)**
   flag set (`422 webauthn_failed`, `details.reason = "synced_credential"`). This rules out iCloud/Google
   synced passkeys reached over hybrid transport and works with `attestation: "none"`.
3. **Attestation: `direct`, with an AAGUID allowlist of YubiKey models** (**superseded as the default by §20, D77**: FIDO MDS3, certified L1+, UV-capable, no compromise status, not backup-eligible; the YubiKey list below remains as the stricter `webauthn.authenticators = "yubikey"`) (Yubico's attestation roots
   pinned in the server, no FIDO MDS dependency). The AAGUID and model name are stored and shown next to
   each key. A registration whose attestation doesn't chain to a pinned root, or whose AAGUID isn't
   listed → `422 webauthn_failed`, `details.reason = "not_allowed_authenticator"`. This supersedes the
   earlier `none` recommendation (OPEN-API-8, closed: `direct`). **Allowed models (D58): all YubiKey 5
   Series**, 42 AAGUIDs, each trusted under the certificates the FIDO Metadata Service lists for it:
   the three Yubico PKIs "Yubico U2F Root CA Serial 457200631", "Yubico FIDO Root CA Serial 450203556"
   and "Yubico Attestation Root 1" with its five intermediates (Attestation Intermediate A 1 / B 1, FIDO
   Attestation A 1 / B 1 / B2 1). The list was extracted once from the signature-verified FIDO MDS3 blob
   (chain to GlobalSign Root R3) and is checked in (`crates/pvault-server/src/webauthn/yubikey.rs`, the
   eight DER files pinned by SHA-256); the server never talks to MDS. Refresh it, with the same
   verification, when a new key model is bought. Only `packed` (and `tpm`) attestation carries an AAGUID
   the crate checks, so a key answering in `fido-u2f` format is refused; YubiKey 5 answers `packed`.
4. **No attestation-serial rule.** YubiKey attestation certificates are per production batch, so two
   keys bought together usually share one; a uniqueness rule would refuse the owner's second key
   (research/webauthn-spike.md §5.1). (1) is the guarantee, enforced by the authenticator, plus a
   server-side credential-id check (unique across all accounts and within the window).
   `webauthn_credentials.attestation_serial` stays as information only, with no index. The UI asks the
   user to unplug the first key before registering the second.
5. **Sign counter.** The crate rejects a counter that didn't go up against the copy of the credential
   in the ceremony state, taken at begin, so two overlapping ceremonies could both pass with one counter.
   The server therefore keeps `webauthn_credentials.sign_count` and, in the transaction that satisfies an
   assertion, runs `UPDATE … SET credential, sign_count = new, last_used_at WHERE credential_id = ? AND
   (new = 0 OR sign_count < new)`; no row changed → `possible_clone`: the ceremony is refused, audited,
   and Pushover sends a high-priority "YubiKey <nickname> may be cloned". The key is **never** removed
   automatically (a recorded assertion would otherwise let anyone push the account below two keys). An
   authenticator that always reports 0 passes (no check is possible).

**Allowed `clientDataJSON.origin` values** (server config, exact strings, no wildcards):

| Origin | Client | Meaning of the check | When |
|---|---|---|---|
| `https://linux.pvault.invalid` | Linux desktop app, daemon and CLI over raw CTAP (sign-up, enrolment, key registration, step-ups) | **Label only** (CR-21): raw CTAP lets the client write `clientDataJSON` itself, so any process that can reach the YubiKey over HID can claim any origin, including the web one. It records which client claims it did the ceremony; it is not a security check. D46's fingerprint/YubiKey-touch approvals cover the Linux side. | Phase 3 |
| `https://windows.pvault.invalid` | Windows desktop app and its background process through `webauthn.dll` (sign-up, enrolment, key registration, step-ups, Phase 9) | **Label only**, as the Linux one: `webauthn.dll` takes `clientDataJSON` from the caller, so any process of the user can claim any origin. Windows itself asks for the PIN and the touch in its own dialog. | Phase 9 |
| `chrome-extension://<pinned id>` | extension pages (host-permission RP-ID claim) | **Real check**: the browser sets it; other extensions get a different origin | Phase 4 |
| `https://vault.example.com` | web viewer (Phase 5); the iOS app's native security-key prompt (Phase 7, D29: iOS sets this origin for an app whose associated domain it has verified, §4.5a; confirm the exact value in the Phase 7 spike); the `/ceremony` page in the Android Auth Tab (Phase 8) and in the iOS fallback sheet | **Real check** for browsers and for iOS: the browser or the OS sets it; a phishing site or an unentitled app can't | Phase 5 (web viewer); the `/ceremony` page was built for Phase 8 on 2026-11-17 (`web/ceremony/`) |

**Platform ↔ origin binding (D38).** At enrolment and sign-up the server stores the ceremony's origin
(`devices.enrolled_origin`) and requires it to fit the declared `platform`: `linux`/`cli` → the Linux
label; `extension` → the pinned extension origin; `web`, `ios`, `android` → `https://vault.example.com`;
`windows` → the Windows label (Phase 9); `macos` → defined in its Phase 9 part. A browser page can't produce the Linux label or the extension
origin, so the hosted web code can't enrol itself as the desktop app or the extension. It **can** still
claim `ios` or `android` (same origin); see §4.16 and concern 10.

**Phase 2 spike: resolved** (research/webauthn-spike.md §2). One `webauthn-rs` 0.6.2 instance with RP ID
`vault.example.com` accepts all three origins as configured strings (`https://vault.example.com`
first, the others via `append_allowed_origin`); no fallback is needed. Configure them exactly as
browsers serialise them: no trailing slash, lower-case extension id (`[webauthn]` in the server config;
`extension_origin` stays unset until Phase 4). The crate only checks that the origin is **one of** the
allowed set, so the **D38 binding is the server's own check**: after `finish_*` succeeds, the server
reads `clientDataJSON.origin` and compares it, as an exact string, with the one origin the ceremony's
`platform` allows; a mismatch is `wrong_origin`. `macos`/`windows` have no origin yet, so their
ceremonies fail until Phase 9. The origin is stored on the ceremony (`satisfied_origin`), the device
(`enrolled_origin`) or the key (`created_origin`), and in the audit log (`webauthn_origin`), where the
audit view labels the Linux origin "(client-asserted)". Correction to CR-21's premise: 0.6.2 compares a
configured opaque origin by exact equality, so `pvault:linux` would have worked too; the `.invalid`
form is kept (no reason to churn).

**Server identity pinning for non-browser clients (CR-7, TM-R34).** (**D78, §21.3:** the pinned addresses are optional in the profile; with none, clients use DNS + Web PKI and the installer warns; the route check becomes `PVAULT_ROUTE_CHECK`.) Native apps, the Linux daemon/CLI
and the extension's own API calls **must** treat the server as "the server Tailscale node", not "whatever
DNS says":

| Client | Connects to | Server identity check |
|---|---|---|
| iOS, Android, Linux desktop/daemon/CLI (later macOS, Windows) | `https://100.64.0.10:443` with SNI and `Host` = `vault.example.com`; DNS is never consulted (DC-31: also keeps working when the LAN DNS resolver is down). The IP is compiled in and overridable only in a debug build. | (1) Web PKI for `vault.example.com` as usual; (2) the IP is inside the CGNAT range, so the OS routes it over `tailscale0` to the node holding that address, which only the server node key can hold; (3) the client checks the system route for the IP is the Tailscale interface/VPN where the platform exposes it (Linux: `ip route get`; iOS/Android: VPN active) and refuses otherwise. |
| Extension | `https://vault.example.com` (MV3 `fetch` can't pin an IP or SNI) | The extension observes the `ip` field of `webRequest.onResponseStarted` for its own API requests (host permission covers it). It sends `GET /v1/meta` first and sends `AuthKey`, a session token or a ceremony only if that response came from `100.64.0.10`; any later API response from another IP locks the extension and alerts. Best effort: a check after the fact per connection, not a pin (residual in §10). |
| Web viewer | the page's own origin | none beyond Web PKI (the web viewer trusts the server anyway, §4.16) |

**Values come from the build-time deployment profile.** The host name (`vault.example.com` in this
spec), the two Tailscale addresses (`100.64.0.10`, `fd7a:115c:a1e0::a` here) and the app id are not in
the source: every client build compiles them in from `deploy/profile.env` (or `PVAULT_PROFILE` /
`PVAULT_SERVER_*`; `crates/pvault-core/build.rs`, `scripts/lib/profile.mjs`, the Android Gradle build,
the iOS `Rust/Profile.xcconfig`). The pin semantics are unchanged: compiled in, never configurable at
run time, failing closed. A build without a profile is pinned to the placeholders and reaches no server;
the prod extension build refuses it without `--allow-placeholder`. See docs/SELF-HOSTING.md.

A DNS/certificate attacker without the server's node key can then mint a valid certificate but can't receive
the native clients' traffic. An app-level server signing key (crypto OPEN-12, tag reserved) adds nothing
against the server root and is **not** adopted (OPEN-API-4 closed: Tailscale IP pin).

---

## 3. Account creation (single account)

**Locking (D41, TM-R51).** Sign-up needs a **one-time setup token**: the `deploy/` script generates 32 random bytes,
writes them base64url to `/etc/password-vault/setup-token` (root 0600) and passes only its SHA-256 to
The server, which stores it in `server_meta.setup_token_hash` if no account exists. The owner reads the
file with `sudo cat` and pastes it once. At `signup/finish` the server, in one transaction, creates the
account, deletes the token hash and sets `signup_closed = 1`. From then on `signup/*` returns 403
`signup_closed` forever; nothing in the API resets it (D15's second user will need an owner-signed
invitation flow, OPEN-API-7). The gate (§1.2) is the first lock; the token stops a race by any other
process that passes the gate before the owner (e.g. The server itself, if Self were ever allowed).

**Token format (fixed by the deploy scripts).** The token is 32 random bytes, handed to the owner as
base64url without padding; the server is given `base64url(SHA-256(raw 32 bytes))`
(`PVAULT_SETUP_TOKEN_SHA256`) and stores the raw hash. Both `signup/begin` and `signup/finish` decode the
submitted `setup_token` as base64url to **exactly 32 bytes** (anything else, padding included, is a
wrong token: `403 setup_token_invalid`, counted), hash it and compare in constant time. Wrong tokens
count per node (5 / h, then that node is blocked 24 h, §1.8) and push at the first failure; a closed
sign-up answers `403 signup_closed` before the token is looked at.

Sign-up runs in a **native app** (D38): the Linux desktop app first (Phase 3), later iOS, Android,
macOS and Windows. `signup/begin` refuses a `device.platform` of `web` or `extension` with
`403 native_app_required`, and the registration ceremonies must carry the origin that fits the platform
(§2). On Linux the YubiKey steps are raw CTAP `makeCredential` calls with the label origin; the
attestation checks of §2 apply unchanged.

```mermaid
sequenceDiagram
  participant C as Native app (Linux desktop)
  participant S as Server
  participant Y as YubiKey ×2
  C->>S: GET /v1/meta
  S-->>C: signup_open=true
  Note over C: draw account_id, device_id, DeviceSignKP
  C->>S: POST /v1/signup/begin {setup_token, account_id, username, device}
  S-->>C: {signup_id, challenge(purpose signup, 15 min), challenge_expires_at, ceremony(signup_register)}
  loop at least twice (distinct keys, §2)
    C->>Y: CTAP makeCredential (options; native prompt on iOS/Android later)
    C->>S: POST /v1/ceremonies/{id} {credential}
    S-->>C: {satisfied, registered_count, next ceremony}
  end
  Note over C: MP (≥ 80-bit strength check, TM-R15, D33), KdfParams = defaults, salt;<br/>MK→AuthKey,KEK; UserKP, UserSignKP; RecoveryKey (kit shown, then the kit self-test, crypto §7 / CR-8);<br/>bundles; VaultKey, grant; vault_settings item; VaultManifest seq 1; AccountManifest seq 1
  C->>S: POST /v1/signup/finish {signup_id, setup_token, kdf_params, auth_key, recovery_auth_key,<br/>bundle_kek, bundle_recovery, user_kem_pk, user_ed25519_pk, account_manifest, vault{…}, key_nicknames, challenge, device_sig}
  S-->>C: {session}
```

`signup/finish` server checks, all in one transaction: token hash matches (constant time); ≥ 2
registrations satisfied on this sign-up; `kdf_params` ≥ the server's copy of the floor; the
`AccountManifest` (seq 1, zero `prev_hash`) verifies with the submitted `user_ed25519_pk`, lists the
vault with `SHA-256(grant)`, and carries the same `kdf_params`, public keys, `recovery_gen = 1`,
`user_key_epoch = 1`; the `VaultManifest` (seq 1) verifies and lists exactly the submitted items;
`device_sig` is the crypto §8.1 device-login message with purpose `signup` and `SHA-256(auth_key)` of
the `auth_key` in this same body; the account manifest carries `bundle_kek_hash` /
`bundle_recovery_hash` of the submitted blobs; the kit self-test (crypto §7.4) passed on the client before
this request. Then: `AuthHash` (Argon2id over `AuthKey`, no pepper, crypto §2.4, D32) and
`RecoveryAuthHash` (crypto §7.1) computed, `bundle_kek` stored as uploaded, rows created, `devices.last_mp_login_at = now`, audit `signup`, Pushover
"Password Vault account created on <node_name>".

**Wire details (Phase 2).**

- `signup/begin {setup_token, account_id, username, device}`: role of `device.platform` first (403),
  then fields (username normalised to lower-case NFC and `[a-z0-9._-]{3,64}`; device name 1–64
  characters; `sign_pk` must parse for `sign_alg`; 400), the per-node throttle (10 / h), the token. A
  `signups` row (data-model §5.2) lives as long as the `signup` challenge (15 min); its id is also the
  `window_id` of its registration ceremonies.
- **Keyless sign-up (D100 F2, orchestrator decision 2026-12-14).** `keyless: true` in the `begin` body
  (optional, default `false`) makes the sign-up keyless from the start. After the field checks: keyless
  accounts allowed (`min_security_keys = 0`, else `409 min_security_keys`), the request has no
  `Pvault-Client-Policy: keyless=0` (else `409 client_policy`), a native device has a hardware-declared
  key (`sign_alg = 2`, else `403 hardware_key_required`). Then the server starts **no** security-key
  ceremony and the answer has no `ceremony`, so a keyless sign-up never needs FIDO metadata (§20.2's
  `refuse` concerns security-key registrations only). The `signups` row records the form
  (`signups.keyless`, data-model §5.2) and `finish` accepts only that form: a keyless sign-up needs 0
  keys and `approval_key` (else `403 webauthn_required`, `details.required = 0`); a keyed sign-up is
  never finished as a keyless one (0 keys is `403 webauthn_required` as before, an `approval_key` sent
  with it doesn't change that). Without the flag the sign-up is keyed: a ceremony is created as before, and a client older than this flag can no longer finish a keyless sign-up (server and Linux daemon update together). A client that sends `keyless: true`
  and gets a `ceremony` back refuses the answer.
- `POST /v1/ceremonies/{id}` on a `signup_register` ceremony answers `{satisfied: true, registered,
  registered_count, next}`: `next` is a new registration ceremony of the same sign-up whose
  `excludeCredentials` lists every key registered so far (`null` once the sign-up expired). The client
  stops after ≥ 2. `registered` names the key that answered; `signup/finish` answers `{session,
  security_keys: [{credential_id, credential_fingerprint, aaguid, model, nickname}]}`, and the client
  checks both against the keys it registered (§4.5, "Who answered a registration").
- `signup/finish` body: `signup_id`, `setup_token`, `kdf_params` (29 B), `auth_key`,
  `recovery_auth_key`, `bundle_kek`, `bundle_recovery` (105 B each), `user_kem_pk` (1216 B, must parse),
  `user_ed25519_pk` (32 B), `account_manifest`, `vault: {vault_id, grant (1168 B), vault_manifest, puts:
  [{record: ItemRecord}]}` (the shape of `account/commit`'s `vault_creates[]`, ≤ 200 puts, revision 1,
  epoch 1, exactly one `vault_settings` item), `key_nicknames: [{credential_id, nickname}]` (optional;
  default "YubiKey 1", "YubiKey 2", … in registration order), `challenge` (the `signup` challenge from
  `begin`, needed to verify `device_sig`; not in the Phase 0 list) and `device_sig`. The manifests are
  checked with the core's `verify_sync` from a fresh verifier state (genesis, crypto §5.3) plus "seq 1,
  kind 0x00, epoch 1, `recovery_gen` 1, exactly one vault". Errors: consumed sign-up (a retry, CR-14) →
  `409 already_processed` (checked before the token, since sign-up is closed by then); wrong token 403;
  unknown sign-up 404; expired 410 `ceremony_expired`; < 2 keys `403 webauthn_required`
  (`details.registered_count`); floor `422 kdf_below_floor`; manifests `422 manifest_invalid`
  (`details.reason` = the core's code); a bad `device_sig` burns the challenge (`401
  signature_invalid`). Body limit 1 MiB (the first vault holds only `vault_settings`).
- The vault rows are written in the shape the sync API reads (`vaults.head_seq = 1`, the owner's
  `vault_grants` row, a seq-1 `vault_manifests` row with `signer_epoch`, items with the server's
  `record_hash`, `changed_seq = 1`). The credentials get `sign_count = 0`; the device
  `enrolled_origin` = the registrations' origin; the session is `mp`.

---

## 4. Authentication, devices, sessions

### 4.1 Pre-login (TM-R1)

`POST /v1/prelogin {username}` → `{account_id, kdf_params}`. Unknown username → decoy (crypto §2.4):
`account_id` and `salt` from `HMAC-SHA256(decoy_secret, "pvault/v1/prelogin-decoy"\0 ‖ username)` (crypto §1.2, §2.4), default parameters, same
shape and timing. The **client** then enforces, before running Argon2id: format, floor, ceiling, and
"not below the remembered record" (crypto §2.3). The server never relies on this.

Server details (Phase 2): the typed name is normalised as crypto §2.3 (NFC, lower-case, NFC) and must then
match the stored format `[a-z0-9._-]{3,64}` (data-model §5.2), else `400 bad_request` (a name that can't
exist says nothing about which do). The decoy is always derived and the account always looked up, so
both paths do the same work; the decoy for a name is stable. Throttle: 30 / min per node (§1.8). An
unknown or decoy `account_id` then gets a well-formed challenge (§4.2) and, at `auth/login`, a dummy
Argon2id and `invalid_credentials` (§1.8, CR-20).

### 4.2 Challenges

`POST /v1/auth/challenge {account_id, device_id, purpose}` → `{challenge, expires_at, ceremony?}`.

The purposes, codes, endpoints and `auth_key_hash` rules are **crypto.md §8.1's single table**; this
spec adds only TTLs. The server stores the purpose with the challenge and rejects a signature whose
signed purpose byte differs from it.

| `purpose` | TTL |
|---|---|
| `login` 0x01, `unlock` 0x02, `op` 0x07 | 60 s |
| `refresh` 0x03 (`next_challenge`) | 10 min |
| `enrol` 0x04 | 5 min |
| `signup` 0x05 | 15 min |
| `recover` 0x06 | 30 min |

For a `web` device, `auth/challenge {purpose: login}` also returns a `login` ceremony (D5a, D43).

Challenges are 32 B, single use, bound to `(account, device, purpose)`. Unknown account or device gets a
well-formed challenge that can never verify (no enumeration).

`auth/challenge` issues `login`, `unlock` and `refresh` (gate only; `refresh` is the fallback when a
client lost its `next_challenge`) and `op` (session required; `account_id`/`device_id` must be the
session's own, else `400`; no session → `401 unauthenticated`). `enrol`, `signup` and `recover`
challenges come only from their own endpoints: `400 bad_request` here. The `login` ceremony is created
only for an enrolled, non-revoked `web` device (unknown ids get none); it is bound to the device and to
this challenge (`ceremonies.bound_challenge`) and counts as unauthenticated for the WebAuthn failure
limit (§1.8, CR-18). Throttle: 60 / min per node. No idempotency layer (the response is a challenge,
§1.6).

### 4.3 MP login on an enrolled device (native, CLI/daemon, extension, web viewer)

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Server
  C->>S: POST /v1/prelogin {username}
  S-->>C: {account_id, kdf_params}
  Note over C: check floor/ceiling/remembered (crypto §2.3); Argon2id; AuthKey, KEK
  C->>S: POST /v1/auth/challenge {account_id, device_id, purpose: login}
  S-->>C: {challenge, ceremony?(web only)}
  opt web viewer (D5a, D43)
    C->>C: navigator.credentials.get(ceremony.options)
    C->>S: POST /v1/ceremonies/{id} {credential}
  end
  C->>S: POST /v1/auth/login {account_id, device_id, challenge, auth_key, device_sig, boot_marker?, ceremony_id?}
  S-->>C: {session}
  C->>S: GET /v1/sync … (§5)
  Note over C: unwrap bundle_kek with KEK (AD binds kdf_params);<br/>verify AccountManifest, recompute own public keys (TM-R3)
```

Server order in `auth/login`: rate limit → challenge (unused, purpose, binding) → `AuthKey` vs
`AuthHash` → device exists for the account and is not revoked → `device_sig` → for `web`: ceremony
`login` satisfied for this device and challenge → create session `kind = mp` (`kind = web` for a `web`
device, §4.16); `last_mp_login_at = now`;
`boot_marker` stored (native only) → audit `login`. Failures → `invalid_credentials`,
`device_revoked` (only after `AuthKey` verified), `signature_invalid`, `webauthn_required`.

Server details (Phase 2):

- "Rate limit" = the `(account, node)` `AuthKey` block and the claimed device's device-signature block
  **from this node** (`(device, node)`, §1.8), checked before the challenge is touched (a blocked
  attempt doesn't burn it).
- A challenge that was already **used** → `409 already_processed` (§1.6: a retry of a processed
  request); unknown, expired, other purpose or other binding → `invalid_credentials`.
- The `device_sig` is *computed* before the `AuthKey` check (pure, no side effect) so that a wrong
  `AuthKey` under a valid enrolled-device signature also counts toward that device's 20 / 24 h cap
  (§1.8); its result is acted on only at its place in the order. A failed signature counts toward the
  per-device signature limit.
- Unknown device (after a correct `AuthKey`) → `invalid_credentials`.
- Web: `ceremony_id` must name a `login` ceremony of this account and device, bound to this login's
  challenge, satisfied, unconsumed and unexpired; it is consumed with the session. Anything else →
  `403 webauthn_required` (the challenge is burnt; the viewer starts over). For other devices
  `ceremony_id` is ignored.
- `boot_marker` from an extension or web device is ignored (stored as NULL).
- Refusals after the challenge are audited as `login_failed` (`detail.reason` ∈ `auth_key`,
  `device_revoked`, `device_sig`, `webauthn_required`) when the device is known.

Native and extension MP logins need no YubiKey (D5a: enrolment and **web** sign-in only). The web viewer
asks for the YubiKey at **every** sign-in (D43), and has no quick unlock. It is a device like any other:
its `DeviceSignKP` is a non-extractable WebCrypto key in IndexedDB (crypto §8.1). Its first sign-in on a
browser profile is an enrolment (§4.4, MP + YubiKey, one touch), which creates its `web` device; if that
storage was cleared, it enrols again. Either way the user sees the same thing: MP + one YubiKey touch.

### 4.4 Device enrolment (MP + YubiKey + new `DeviceSignKP`)

> **Keyless accounts (D76):** the WebAuthn ceremony is replaced by an approval with a typed code from an
> enrolled native hardware device (crypto §26.4, §19.3); native devices must have `sign_alg = 2`.

```mermaid
sequenceDiagram
  participant A as New device
  participant B as Ceremony surface (§4.5: native prompt / extension tab / web page / browser sheet)
  participant S as Server
  A->>S: POST /v1/prelogin {username}
  Note over A: Argon2id → AuthKey, KEK; new device_id + DeviceSignKP
  A->>S: POST /v1/enrol/begin {account_id, auth_key, device}
  S-->>A: {ceremony(enrol, WebAuthn get), challenge(enrol, 5 min), fingerprint}
  A->>B: run ceremony (inline or native; Android and iOS fallback: open handoff_url)
  B->>S: GET /v1/ceremonies/{id}
  S-->>B: {kind, device_name, platform, fingerprint, options}
  B->>B: navigator.credentials.get (YubiKey touch + PIN)
  B->>S: POST /v1/ceremonies/{id} {credential}
  S-->>B: {satisfied: true}
  B-->>A: (handoff only) pvault-auth://ceremony-done?id=<id>, no secret
  A->>S: POST /v1/enrol/finish {ceremony_id, challenge, device_sig}
  S-->>A: {session}
```

- `enrol/begin`: per-node throttle (10 / min, §1.8), rate limit, `AuthKey` verified (failures count as login failures), account `active`
  (a pending recovery doesn't block enrolment, crypto §7.5), device id unused; creates the ceremony bound to `(account, device_id, sign_pk)`, TTL **5 min**.
- `enrol/finish`: ceremony satisfied, not consumed, same device, satisfied origin fits `platform` (§2); `device_sig` is the crypto §8.1
  device-login message (purpose `enrol`, challenge from `begin`, **32 zero bytes** for `auth_key_hash`,
  CR-11) verified with the `sign_pk` from `begin`. `AuthKey` was verified at `begin`; nothing about it is
  kept between the calls. Creates the `devices` row (`enrolled_with_credential`, `enrolled_node`,
  `enrolled_origin`), a session `kind = mp` (`web` for a web device), audit `device_enrolled`, account event, **Pushover** "New device enrolled: <name>
  (<platform>) from <node_name>" (TM-R13).
- `fingerprint` = first 8 bytes of `SHA-256(sign_pk)` as 4 hex groups. The app shows it before opening the
  sheet; the ceremony page shows it next to the device name. A mismatch means "stop".
- **Wire details (Phase 2).** `enrol/begin {account_id, auth_key, device}` → `{ceremony, challenge,
  challenge_expires_at, fingerprint}`; the fingerprint is written `"1a2b 3c4d 5e6f 7a8b"` (lower-case,
  space-separated). Any role may enrol itself (§4.16); a `needs_security_keys` account → `403 forbidden`
  (`details.reason = "account_state"`); a device id already in use → `400 bad_request`
  (`details.field = "device.device_id"`). `enrol/finish` order: ceremony exists and is `enrol` (404) →
  the device's signature-failure block from this node (429, `(device, node)`, §1.8) → `device_sig` (a
  failure burns the challenge and counts for that pair) → one transaction: ceremony satisfied (`403 webauthn_required`), not consumed (`409
  already_processed`, the CR-14 retry answer), not past its 5-minute TTL (`410 ceremony_expired`, even if
  satisfied in time), origin fits the platform, challenge consumed, account active, device id unused.
  `last_mp_login_at` = when `begin` verified the `AuthKey`; `quick_unlock` = 1 for `ios`/`android` (a
  Linux TPM path isn't declared in the `device` object yet). The assertion runs the sign-counter
  compare-and-set (§2 rule 5).

### 4.5 Ceremony surfaces per platform (client-platforms B5, D29)

| Client | Where the WebAuthn step runs | Return path |
|---|---|---|
| Linux desktop app / daemon / CLI (Phase 3) | raw CTAP2 through Yubico libfido2 (`fido2-rs`; client-platforms OPEN B-3, closed), origin label `https://linux.pvault.invalid` (§2) | — |
| Extension (Phase 4) | its own enrolment/unlock **tab** (not the popup), RP ID claimed via host permission | — (no web fallback: §2/D38 binds an `extension` ceremony to the pinned extension origin; if the browser refuses the RP-ID claim, the setup page says to set up from the desktop app or pair with it, D65; §17) |
| Web viewer (Phase 5) | the same page, inline | — |
| iOS / iPadOS (Phase 7) | **native**: `ASAuthorizationSecurityKeyPublicKeyCredentialProvider` in the app, RP ID `vault.example.com`, allowed because the app's `webcredentials:vault.example.com?mode=developer` association verifies (§4.5a, D29) | — |
| iOS fallback (only if the Phase 7 spike shows `?mode=developer` failing) | `ASWebAuthenticationSession` (ephemeral) on `handoff_url` | redirect to `pvault-auth://ceremony-done?id=<id>` (custom scheme, delivered only to the starter) |
| Android (Phase 8) | Auth Tab (Chrome ≥ 137) / Custom Tab on `handoff_url` (unchanged) | same custom-scheme redirect |

**Handoff rules (normative; Android, and iOS only in the fallback):**

- The ceremony id travels in the URL **fragment** (`/ceremony#id=…`), so it is not in Caddy logs, server
  access logs or a `Referer`. The page reads it with JS and calls `GET /v1/ceremonies/{id}`.
- A ceremony id is single-use, 128-bit, TTL 5 min, and **not a bearer credential**: satisfying it only
  marks the server-side ceremony; its result is consumed only by the device whose `DeviceSignKP` signs
  `enrol/finish` (enrolment) or by the session that started it (step-up, key add). A stolen or forged
  callback lets the app try to finish, which fails unless the YubiKey step really happened.
- The ceremony page never asks for `MP` and loads no secrets; it is the static `/ceremony` page of the
  web bundle, under the same CSP. Its residual risk is the web-app trust issue limited to the WebAuthn
  ceremony (client-platforms B1).
- The same mechanism serves step-ups (§4.9) and key registration (§4.11) on Android (and on iOS in the
  fallback). On iOS with the native prompt, step-ups and key registration run in the app like enrolment.

**The ceremony endpoints (rows 4, 5; Phase 2).** Gate only, the id is the only key, 30 requests per node
per minute (§1.8).

- `GET /v1/ceremonies/{id}` → `{ceremony_id, kind, purpose, device_name, platform, fingerprint, options,
  expires_at, satisfied, registered}`; unknown → 404, malformed id → 400, consumed or past TTL → `410
  ceremony_expired`. A `login`/`stepup` row inserted without WebAuthn state is started here, once.
  `registered` is `null` except on a satisfied registration (`signup_register`, `key_add`), where it is
  the key that answered: `{credential_id, credential_fingerprint, aaguid, model}` (see "Who answered a
  registration" below).
  **`registration`** (D92 Q-B, additive): on a satisfied `key_add` ceremony, and only when the request
  carries a session that is the one that started the ceremony (`ceremonies.session_id`), the
  registration's public data `{client_data_json, attestation_object}` (base64url, as the page posted
  them); `null` for everyone else (the page itself, another session, no session). It is relayed by the
  server, so no client derives trust from it: no trusted-set or signed key-list entry, and no bound add
  (D93, crypto §8.2).
- `POST /v1/ceremonies/{id} {credential}` (the `toJSON()` form) → `{satisfied: true}`; a registration
  adds `registered` (as above), sign-up also `registered_count` and `next` (§3). Order: throttle → exists (404), open (410 if consumed, expired or
  already satisfied) → the `(account, node)` WebAuthn block for authenticated ceremonies (429) → the
  crate's checks and the origin ↔ platform check (§2) → one transaction: registrations check the
  credential id is unused (all accounts, and earlier in the window or in open `key_add` ceremonies) and
  keep the verified key in `attestation_result`; assertions run the sign-counter compare-and-set and,
  for a `stepup`, record the step-up on the bound session (`purpose`, `target`, credential; audit
  `stepup`); a `login` is only marked satisfied (`auth/login` consumes it). A `key_remove` step-up is
  refused when it is answered by the excluded key (`unknown_credential`). Kinds and who consumes them:
  `signup_register` → `signup/finish`; `key_add` → `security-keys/finish` of the same session; `enrol` →
  `enrol/finish` with that device's signature; `stepup` → the operation (§4.9); `login` → `auth/login`.

**Who answered a registration (security review 2026-11-13, finding 5; normative for clients).** A
registration ceremony (`signup_register`, `key_add`) is satisfied by the **first** valid answer from any
allowlisted key. The id is not a bearer credential for *consuming* the result (only the bound session or
sign-up can finish), but it is enough to *answer*: anyone past the gate who learns it within its 5 minutes
(the Android handoff URL, the iOS fallback) can register their own YubiKey, the owner's answer then gets
`410 ceremony_expired`, and `finish` would add the stranger's key. So the server names the key that
answered and the client must check it:

- **Server.** `credential_fingerprint` = the first 8 bytes of `SHA-256(credential_id)`, written like
  device fingerprints (`"1a2b 3c4d 5e6f 7a8b"`). It is in `registered` of the ceremony `GET` (once
  satisfied) and `POST` responses, in the `security-keys/finish` response and every `GET
  /v1/security-keys` entry (`credential_fingerprint` next to `aaguid` and `model`), and in the
  `signup/finish` response as `security_keys: [{credential_id, credential_fingerprint, aaguid, model,
  nickname}]`.
- **Where the client runs WebAuthn itself** (iOS native prompt, Linux raw CTAP, the extension tab, the web
  page): after the touch it `GET`s the ceremony and compares `registered.credential_id` with the id its
  own `create()` returned. A mismatch, or a `410` on its own `POST`, means **stop**: it doesn't call
  `finish` (sign-up: start over). It shows `model` next to what the key reports.
- **Handoff** (Android, iOS fallback): the ceremony page shows `registered.credential_fingerprint` and
  `model` from its `POST` response (or the error if its `POST` was refused). Before `finish`, the app
  `GET`s the ceremony and shows the same two values, and the user confirms they match what the page
  showed; otherwise the app doesn't finish.
- **After the fact**: if a mismatch is noticed after `finish`, the app offers to delete that key at once
  (§4.11 remove; sign-up: the account is new, so starting over is simpler). `key_added` also pushes the
  model (§7.2).
- **Residual risk (accepted).** The attacker must be on a listed owner node (gates 1–2), learn a 128-bit
  id that travels only in a URL fragment, answer within 5 minutes, and the owner must skip or misread the
  comparison. The server can't tell the two answers apart (both are valid allowlisted attestations);
  binding the ceremony to the answering browser would need a secret in the handoff URL, which would make
  the id a bearer credential again. Recorded as threat-model TM-R53.

### 4.5a `apple-app-site-association` (D29, TM-R49)

iOS development-signed builds (installed from the Mac, Developer Mode on the owner's iPhone) carry
the entitlement `webcredentials:vault.example.com?mode=developer`. In developer mode **the device
itself** fetches the association file from the server, not Apple's CDN, so a tailnet-only host works.
The server therefore serves it itself:

- `GET /.well-known/apple-app-site-association`: a static file baked into the image (TM-R12), built from
  `deploy/` config, `Content-Type: application/json`, no redirect, no auth, no cookies read.
- It is behind **both gates** like every route: the iPhone's own `swcd` fetches it over the tailnet, so
  the request comes from the iPhone's listed node and passes. An unlisted node gets 403 like for any other
  path; Apple's CDN is never involved and never needs to reach it. If the fetch fails, the native prompt
  is refused by iOS (fails closed) and the app shows the fallback (§4.5).
- Contents, in principle (TM-R49: only the pvault App ID, no wildcards): a `webcredentials` entry listing the app id(s) allowed to use the RP ID,
  `"<TeamID>.<bundle id>"` of the Password Vault app (and of its AutoFill extension only if that ever runs
  a ceremony of its own; v1: app only). No `applinks` (the app handles no web links) and no
  `appclips`. Example shape: `{"webcredentials": {"apps": ["ABCDE12345.dev.example.pvault"]}}` (synthetic
  ids).
- The Team ID and bundle id are public identifiers by design; the file reveals nothing about the vault.
  Its effect is that **whoever controls this file chooses which apps may run WebAuthn ceremonies for
  `vault.example.com`**, so it must come from the signed image, never from a writable path.
- In developer mode iOS accepts **any certificate** for this fetch (threat-model X1, TM-R49), and it
  resolves the name through ordinary DNS. A DNS spoof could therefore serve a different file. That only
  adds app ids, and such an app would still have to be development-signed for and installed on the
  owner's iPhone (threat-model X20); the YubiKey touch is still required. Accepted with D29.
- Android is unchanged (no `assetlinks.json`; the Auth Tab handoff needs none).
- **Settled in Phase 2** (`routes/misc/statics.rs`): the body is exactly
  `{"webcredentials":{"apps":["<team_id>.<bundle_id>"]}}` (one app, no whitespace),
  `Content-Type: application/json`, `Cache-Control: no-store`, for any query string (the developer-mode
  fetch, `?mode=developer` on the entitlement side, gets the same bytes); 404 when not configured.
  `// SPEC-DEVIATION: §4.5a, TM-R49`: the team id and bundle id come from the server config
  (`[apple] team_id, bundle_id` in `/etc/password-vault/server.toml`, root-owned, bind-mounted
  read-only), not from a file baked into the image, as the Phase 2 orchestration asked. The property
  TM-R49 needs, "never from a path the server uid can write", still holds: only root (X5, who controls
  the image too) can change it. The config is validated at start: `team_id` = 10 of `A-Z0-9`,
  `bundle_id` = reverse DNS of `A-Za-z0-9.-` with no empty label, so no wildcard can be configured.

### 4.6 Quick unlock (biometric re-unlock, D6/D22, TM-R18)

The client releases `KEK` locally (crypto §8.3) and proves the device to the server:

`POST /v1/auth/unlock {account_id, device_id, challenge, device_sig, boot_marker}` →
`{session(kind unlock)}`. `device_sig` = device-login message with 32 zero bytes for the `AuthKey` hash.

The server refuses with `401 mp_required` unless **all** hold:

| Check | Reason code |
|---|---|
| `devices.quick_unlock = 1` (ios, android, linux-TPM; never web/extension) | `not_supported` |
| `last_mp_login_at` not NULL (an MP change elsewhere sets it NULL) | `mp_changed` |
| `now − last_mp_login_at ≤ accounts.mp_max_age_s` (default 14 d, D22) | `mp_age` |
| `boot_marker` equals the one stored at the last MP login | `restart` |
| device not revoked, account `active` | `device_revoked` / `forbidden` |

`boot_marker` = first 16 bytes of `SHA-256(boot_id ‖ device_id)`, `boot_id` as in crypto §8.3. It is
policy against honest-but-stale clients; a rooted device can lie (crypto §8.3). On a Linux device with
D64's "Require the master password after a restart" off, the client sends the marker of the `MP`
login its persistent record was sealed after, so this check passes after a reboot there (owner
decision; no server change). Sent; the reboot times it
reveals are accepted (D44, data-model OPEN-DM-5 closed).
The local blob's own `not_after`/`boot_id` checks still apply first.

Server order (Phase 2): device-signature block of this `(device, node)` pair (`429`, §1.8) → challenge
(`unlock`; a used one → `409 already_processed`, otherwise `signature_invalid`) → the device of the
account → the signature (zero `auth_key_hash`; a bad one counts for the pair) → client role native (`403 native_app_required`) → the table above in its order →
session `unlock` with `absolute_expires_at = last_mp_login_at + mp_max_age_s`; `last_mp_login_at` is not
changed. An unknown device and a bad signature are both `401 signature_invalid`, so nothing about a
device's state (platform, age, boot marker) is revealed before its key signs; the role check therefore
comes after the signature rather than first (§4.16 "before any other check" assumes a session). The age
limit is inclusive. Refusals are audited as `unlock_refused` with `detail.reason`.

### 4.7 Session lifetime

| Session kind | Created by | `absolute_expires_at` |
|---|---|---|
| `mp` (native, extension, CLI) | §4.3, §4.4 | `last_mp_login_at + mp_max_age_s` |
| `web` (web viewer, D43) | §4.3, §4.4 (MP + YubiKey every time) | created + 12 h (OPEN-API-2); the page also reloads on lock (crypto §11). Read-only role (§4.16) |
| `unlock` | §4.6 | `last_mp_login_at + mp_max_age_s` |
| `recovery` | §4.12 claim | created + 30 min; only `recover/finish`, `GET /v1/sync`, vault reads |

Sign-up returns an `mp` session; there is no `signup` kind (CR-20).

**The web cookie's lifetime follows the session** (security review 2026-11-13, finding 3). The web
viewer's `__Host-pvault` cookie has no `Max-Age` of its own (it lives until the browser closes), so the
server expires it explicitly with `Set-Cookie: __Host-pvault=; Max-Age=0; Secure; HttpOnly;
SameSite=Strict; Path=/`: on `session/end` of a cookie session, and on every `401` that a session route
answers to a cookie-carried token (unknown, ended, revoked, other node, absolutely expired). The one
exception is `401 session_expired` with `refreshable: true`: the cookie is still needed for
`session/refresh`. Routes that work without a session ignore a dead cookie: `auth/challenge` with
purpose `login`, `unlock` or `refresh` ignores any token it carries, so a cookie the browser kept can't
block the next sign-in (it used to answer `401 session_ended` until the browser dropped the cookie);
purpose `op` still needs the session and answers with the session's own error.

Every session is bound to the `node_stable_id` it was created from (tailscale-gate OPEN, recommended
yes): use from another node → `session_node_mismatch`. (D78: the binding follows `sessions.peer_binding`, §21.1.) The server checks `ended_at`, device revocation
and account state on **every** request (a DB lookup by `token_hash`), so revocation is immediate.

While `accounts.state = needs_security_keys` (after recovery) every session may call only:
`/v1/session/*`, `GET /v1/sync`, vault reads, `/v1/security-keys/*`, `/v1/ceremonies/*`.

Settled at the Phase 2 merge (orchestrator decisions, 2026-11-13; `auth/session.rs`):

- "Vault reads" are `GET /v1/vaults/…` and the attachment download `GET /v1/attachments/{id}` (an
  attachment is item ciphertext like the item reads). This applies to `recovery` sessions too.
- `POST /v1/auth/challenge` is also allowed (the device-op challenge of `security-keys/begin`).
- `GET /v1/devices` and the **own-device** sign-out `POST /v1/devices/{own id}/revoke` are allowed (D54:
  no step-up). Revoking another device answers `403 forbidden` (`details.reason = "needs_security_keys"`).
  Step-ups (`stepup/begin`) and every other device change stay blocked: there is no key to step up with.
- A `recovery` session is not subject to this list but only to its own (`recover/finish`, `/v1/session/*`,
  `GET /v1/sync`, vault reads), so a second recovery can still finish if the device of the first was lost
  before any key was added.
- Defence in depth: a `recovery` session counts as ended (`401 session_ended`, `reason = "revoked"`) as
  soon as its recovery row is no longer `claimed`, even if a transition failed to end it.

### 4.8 Token refresh (TM-R8 proof of possession)

Tokens live **5 minutes**. Before expiry the client calls
`POST /v1/session/refresh {challenge, device_sig}` (current token in the usual place; an expired-TTL
token is accepted, an ended or absolutely-expired session is not). `challenge` is the `next_challenge`
from the previous session response (purpose `refresh`, 10 min TTL); `device_sig` = device-login message
with zero `AuthKey` hash. Response: a fresh `session` object with a new token and `next_challenge`; the
old token stops working at once.

A `refresh` challenge of this device that is already used → `409 already_processed` (§1.6); the client
signs in again. The `auth/challenge {purpose: refresh}` fallback (§4.2) gives a new one.

If the server no longer knows the session (`401 unauthenticated`), an unlocked daemon signs in again by
itself with `auth/unlock` (§4.6), where quick unlock is possible on the device, and goes on (D123). If the
server refuses that, the owner is told to lock and unlock. An ended session or a revoked device still locks
the vault.

So a stolen token is useful for at most 5 minutes and can't be extended without `DeviceSignKP`. An
unlocked client refreshes in the background for as long as it is unlocked; user-idle locking is the
client's job (D22, TM-R19). A per-request signature scheme was considered (OPEN-API-1).

### 4.8a What an `unlock` session may do (CR-5, D42)

`DeviceSignKP` is not bound to user presence on every platform (crypto §8.2; D42 asks for biometric
binding where the platform allows it, which crypto §8.1 decides per platform), so whoever can use it can
open `unlock` sessions. Those sessions are therefore limited to **read, sync, item commits, attachments,
HIBP, session/end and step-up begin**. Everything in the table of §4.9 that changes who or what can reach
the account needs either a fresh YubiKey step-up or (where marked) an `mp` session; the device-op
signature alone is never enough, because it is made by the same key. Attachment uploads are additionally
capped per session (§1.8). On top of this, every session is limited by its device's client role (§4.16).

### 4.9 Step-up (fresh YubiKey for one operation, D42)

> **Keyless accounts (D76, §19):** there is no step-up; every purpose below except `export` and
> `recover_cancel` becomes a delayed action (crypto §26.3), and `stepup/begin` answers `409 keyless_account`.

`POST /v1/stepup/begin {purpose, target?, exclude_credential_id?}` (session) → `{ceremony}` (WebAuthn get,
`allowCredentials` = the account's keys minus `exclude_credential_id`; for the downgrade, see the
`key_remove` row below). After `POST
/v1/ceremonies/{id}` succeeds, the session has `stepup_at = now`, `stepup_purpose = purpose`,
`stepup_target = target`. The operation that needs it checks, in this order (the core's
`check_step_up`, crypto §8.2): a record exists, it was made by **this session**, `purpose` matches the
operation, `target` equals the operation's device-op `target` **exactly**, and `0 ≤ now − stepup_at ≤ 5
min`. Then it clears the record in the same transaction as the operation.

`target` (base64url) is the device-op `target` of the operation the step-up is for (crypto §8.1). It
is **required** for four purposes and **must be absent** for the others (400 `bad_request`):

| `purpose` | `target` |
|---|---|
| `revoke` | the `device_id` being revoked (16 B) |
| `key_remove` | the credential id being removed. It must equal `exclude_credential_id`; if only one of the two is sent, the server copies it to the other. **Downgrade (D101):** when the target is the account's last active key, `allowCredentials` is exactly that key and nothing is excluded (the ceremony's `exclude_credential` stays empty), so the last key removes itself (crypto §26.6); `DELETE` takes such a step-up only as the downgrade (§19.1) |
| `recover_cancel` | the `recovery_id` (16 B) |
| `device_key` | the caller's own `device_id` (16 B; D74, §4.10a) |

Without a stored target the server couldn't meet the core's exact-target rule, and a touch made to
revoke one device could be spent on revoking another.

**The answer names its nonce** (IP-9 weakness 1, D97): `ceremony` also carries `stepup_nonce`
(base64url, 32 B), the nonce the derived challenge was built from (§19.5, crypto §8.2). Additive: older
clients ignore it. A client recomputes the challenge from the nonce and the purpose and target it asked
for and refuses the ceremony on any difference, or when `stepup_nonce` is missing
(`stepup_challenge_mismatch`, a client-side error; nothing is sent). For `key_remove` the client also
checks `allowCredentials` (D97 review F3): it must be non-empty and must not name the key being
removed, so the touch comes from another key (TM-R17); otherwise the same error. The one exception is
the downgrade (crypto §26.6), where the client asks the last key to remove itself and requires the list
to be exactly that key.

`stepup/begin` order (Phase 2): session → client role of the purpose (§4.16: extension and web only
`recover_cancel`, else `403 native_app_required`) → purpose name and target rules above (`400`) →
`mp_change` and `restore` need an `mp` session already here (`403 forbidden`, `details.reason =
"session_kind"`), so no YubiKey touch is wasted → a `stepup` ceremony row bound to the session, its
device, purpose, target and excluded key (`authenticated = 1`, TTL 5 min). The ceremony POST (§8 row 5)
records the step-up on the session. No idempotency layer (the response carries a WebAuthn challenge,
§1.6). `recovery` and `needs_security_keys` sessions can't call it (§4.7's list has no `/v1/stepup/*`).

| `purpose` | Needed by | Also requires |
|---|---|---|
| `key_add` | §4.11 add a YubiKey | `AuthKey` |
| `key_remove` | §4.11 remove one (`exclude_credential_id` = the key being removed: TM-R17 "another registered YubiKey") | `AuthKey` |
| `kit_regen` | §4.13 (crypto §9) | `AuthKey` |
| `rotate_keys` | §4.15 (crypto §9) | `AuthKey` |
| `revoke` | §4.10 revoking **another** device, op `0x01` (CR-5, D42). Revoking the caller's own device (sign-out) needs none (crypto §8.2) | — |
| `recover_cancel` | §4.12 cancelling a pending recovery (CR-5, D34, D42) | — (the YubiKey assertion is the owner's proof; any session kind of an enrolled device, incl. `unlock` and `web`) |
| `policy` | §4.15 changing `mp_max_age_s` (D42) | `AuthKey` |
| `mp_change` | §4.14 MP or `KdfParams` change (D42, crypto §8.2) | `AuthKey`, `mp` session |
| `restore` | §5.2a restore manifest (`account/commit` kind 0x02) | `AuthKey`, `mp` session |
| `reanchor` | §5.2 manual vault re-anchor (crypto §5.6); the server only records it | — |
| `device_key` | §4.10a D74 key upgrade, op `0x0B`; `target` = the caller's own device id; `mp` session | — |
| `approval_key` | §19 row 66, registering an `ApprovalSignKP` on a keyed account, op `0x0F`; `target` = the caller's own device id; `mp` session (D76) | `AuthKey` |
| `export` | client-side export in the core (rotation-agent §4.5 M7); the core asks the server to confirm (`GET /v1/session` shows the live step-up). Client policy, not a server-enforced boundary (CR-26). | — |

**Decided (D42, TM-R48), as crypto §8.2:** every row above except `export` requires the step-up, in addition to
the device-op signature, which binds the operation to the device and target but adds no factor. Without
it, a copied device key could revoke every other device or block a recovery indefinitely. The one
exception is a device revoking **itself** (sign-out): it removes only the caller's own access.

Where the step-up runs follows §4.5: raw CTAP on Linux, the extension's tab, the native prompt on iOS
(D29), the Auth Tab handoff on Android. Which client roles may ask for which purpose: §4.16.

### 4.10 Lock, logout, devices

- **Lock**: client drops keys (crypto §11) and calls `POST /v1/session/end {reason: "lock"}`. Failure
  to reach the server doesn't block locking; the token dies within 5 min anyway.
- **Logout** ("forget this device"): `POST /v1/devices/{own id}/revoke` (device-op `0x01`, no step-up:
  self-revoke, crypto §8.2) then local wipe (data-model §7). Every client role may do this for its own
  device. On native clients this is also the only way to enrol a device again (D101, D105 (g)): the
  wipe resets the device's rollback memory, the next enrolment starts as a fresh device (crypto §5.3),
  and the confirmation says so. Every "set this device up again" is this explicit, confirmed forget.
- `GET /v1/devices` (native apps only, D38) → `[{device_id, name, platform, enrolled_at, last_seen_at, last_seen_node,
  last_mp_login_at, quick_unlock, revoked_at, revoke_reason, current: bool, sign_alg, key_fingerprint}]`
  (a JSON array, oldest first, revoked devices included; `last_seen_node` is the `node_stable_id`;
  `sign_alg` 1 = software Ed25519 / 2 = hardware P-256 and `key_fingerprint` (§4.4 format) added
  for D74, additive).
- `PATCH /v1/devices/{id} {name}` (session, native apps only) → the device object above. `name` is trimmed
  and must be 1–64 characters without control characters (`400`); another account's device → `404`.
  Audit `device_renamed`. Optional idempotency key.
- `GET /v1/session` (S\*) → `{session_id, kind, account_id, device_id, platform, role, token_expires_at,
  absolute_expires_at, account_state, stepup: {purpose, expires_at} | null}`; never a token or challenge.
- `POST /v1/session/end {reason}`: `reason` ∈ `lock`, `logout` (`400` otherwise) → 204; ends this session
  only. A retry gets `401 session_ended`.
- `POST /v1/devices/{id}/revoke {reason?}` (session + device-op `0x01`, `target` = `id`; for another
  device: native apps only + step-up `revoke`, §4.9, D42): sets `revoked_at`, ends all of that device's sessions, drops its ceremonies, account event,
  audit, Pushover. The UI then suggests an MP change if the device may hold a local `KEK` blob (crypto
  §8.1).
  Server order (Phase 2): session → role (another device: native only; checked before the device-op
  signature, so a refused call doesn't spend its `op` challenge) → device-op signature → in one
  transaction: target is a device of the account (`404`), step-up via the core (`revoke` for another
  device, none for its own), then the effects. `revoke_reason` = `self` for its own device, `user`
  otherwise; `revoked_by` = the caller's device. The body is empty, `{}` or `{"reason": "…"}` (≤ 64
  characters, no control characters), kept only as `detail.note` in the audit row. Account event
  `device_revoked {device_id, name, platform, reason, by_device_id}`. Revoking an already revoked device
  is a no-op 204 (the step-up, if any, is still consumed). Idempotency key required.

### 4.10a Device key upgrade (D74, owner 2026-11-24; decided as in crypto §25)

A device keeps its `device_id` and replaces its `DeviceSignKP` (crypto §25: today only a Linux
software Ed25519 key → a TPM P-256 key).

`POST /v1/devices/{id}/key {sign_alg, sign_pk, key_sig}` (session; `id` = the caller's own device,
else `403 forbidden`; device-op `0x0B`, `target` = `id`; step-up `device_key` (`target` = `id`; `stepup/begin` refuses
another device's id and non-`mp` sessions, `403`);
Idempotency key required) → the device object of §4.10.

Server order: session → role native (`403 native_app_required`) → `id` is the session's device →
session kind `mp` (`403 forbidden`, `details.reason = "session_kind"`) → device-op
signature (current key) → one transaction: step-up via the core, new key checks (crypto §25 table;
`400 bad_request` with `details.field`), `key_sig`, then the swap: `sign_alg`, `sign_pk`,
`quick_unlock = quick_unlock_for(platform, sign_alg)`; every **other** session of the device ended
(end reason `logout`: the existing value, crypto §25 implementation notes); ceremonies bound to the device dropped. Audit
`device_key_changed` (`detail`: old and new `sign_alg` and key fingerprints, §4.4 format; no keys),
account event `device_key_changed {device_id, name, platform, sign_alg, fingerprint}`, **Pushover**
"Device key changed: <name> (<platform>) software key → TPM key, from <node_name>" (normal priority).
Rate limit: the device-op limits of §1.8.

The calling session continues; its next `session/refresh` is signed with the new key. Other
devices see the change in `GET /v1/devices`, which gains two additive fields per device:
`sign_alg` (`1` Ed25519 / software, `2` P-256 / hardware) and `key_fingerprint` (§4.4 format)
No migration of `devices` is needed; migration 0008 adds `device_key` to `ceremonies.purpose`.

Row 69 with `device_key` (D92 Q-A, §19.3) runs the same swap for an Android device that attests by
replacing its key: no `device_key` step-up there (the attestation and the old key's signature over the
body are the evidence), Pushover "… key replaced by an attested key".

### 4.11 Security keys (D18, TM-R17)

YubiKey enrolment and removal are native-app operations (D38, §4.16).

- `GET /v1/security-keys` → a JSON array `[{credential_id, credential_fingerprint, nickname, aaguid, model,
  created_at, last_used_at, created_origin}]` (model from the AAGUID allowlist, §2;
  `credential_fingerprint` per §4.5). `security-keys/finish` answers with the same object.
- **Add**: step-up `key_add` (skipped while `needs_security_keys`) →
  `POST /v1/security-keys/begin {auth_key}` + device-op `0x02` → `{ceremony (create)}` → ceremony POST →
  `POST /v1/security-keys/finish {ceremony_id, nickname}` + device-op `0x03` → credential row. The
  step-up is consumed at `begin`; `finish` needs none of its own, since it can only complete the
  ceremony that `begin` created in the same session (crypto §8.2). When the count
  reaches 2 in `needs_security_keys`, the account becomes `active`.
  The ceremony carries the account mode `begin` saw (keyed or keyless, §19.1); `finish` refuses the
  other one (`403 forbidden {reason: "keyed_account"}` / `409 keyless_account`, D105 (a)).
- **Bound add** (D88 chain of trust, crypto §8.2; orchestrator decision 2026-11-26, owner to confirm):
  `begin {auth_key, bound: true}` takes **no** step-up (on an `active` account, or a
  `needs_security_keys` one that already has a key; otherwise `bound` is ignored) and returns the
  ceremony; the client registers, then makes a `key_add` step-up whose `target` is
  `SHA-256(C ‖ authData)`: `C` the ceremony's challenge (`options.challenge`, decoded), `authData` the
  registration's authenticator data (from its `attestationObject`); `finish` requires that record (same session,
  exactly that target, within the validity window; else `403 stepup_required`), consumes it, records a
  `key_add` evidence event (§19.5) and answers the key with `event_id`. A bound step-up can't be spent
  on an unbound `begin` (its target differs) and vice versa.
- **Remove**: step-up `key_remove` with `exclude_credential_id` = that key →
  `DELETE /v1/security-keys/{credential_id}` with body `{auth_key}` + device-op `0x04`. In one transaction:
  count after delete ≥ 2, else **409 `min_security_keys`**. (D75: "2" is the server's `min_security_keys`, default 2, range 0–5, install-policy §3.1; the keyless downgrade is §19.1.)
- `PATCH /v1/security-keys/{credential_id} {nickname}` (session).
- Add and remove: audit, account event, Pushover.
- **Phase 2 details.** `begin`, `finish`, `PATCH` and `DELETE` need an `mp` session (an `unlock`
  session may only read, §4.8a; `403 forbidden`, `details.reason = "session_kind"`); the list takes any
  session kind of a native device. `begin`, `finish` and `DELETE` require an `Idempotency-Key` (device-op
  routes, §1.6); a replay of `begin` returns the same ceremony (its WebAuthn challenge is not a
  credential). `excludeCredentials` at `begin` = the account's keys plus keys registered in its other
  open `key_add` ceremonies; `finish` takes only a ceremony this session's `begin` created (else 404) and
  re-checks origin and credential-id uniqueness. `aaguid` is shown as the hyphenated UUID, `model` as
  the MDS description (§2 rule 3). `DELETE` takes `{auth_key}` with the credential id in the path (the
  device-op target); a `credential_id` in the body is accepted only if it equals the path. Its order:
  device-op signature → `AuthKey` → one transaction: step-up `key_remove` for exactly this key, not made
  with this key (`403 stepup_required`) → the key exists (404) → ≥ 2 keys remain for an `active` account
  (`409 min_security_keys`); any failure rolls back, so the step-up isn't spent. A removal made with a
  step-up from a ceremony records a `key_remove` evidence event (§19.5; `target` = the removed
  credential id, the other key's assertion) and answers **`200 {event_id}`** (IP-9 weakness 3, D97); the
  remover writes that id into the entry's `removed_evidence` in the signed key list (data-model
  §20.1). The downgrade (last key, §19.1) answers its own event the same way. Without an event (no
  ceremony behind the step-up, none in production) the answer stays `204`. Keys start with
  `sign_count = 0` (§2 rule 5). Nicknames: 1–64 characters, no control characters.
- **Registration UI.** The key needs a PIN (D52; the browser or app offers to set one), and the user must
  allow the browser's "see the make and model of your security key" prompt: declined, the browser sends
  `none` attestation and the key is refused (`not_allowed_authenticator`). The Phase 3 raw-CTAP client
  must send UV (PIN), credProtect 3 and the exact Linux origin label; the server enforces UV and
  `rpIdHash`, not credProtect.

### 4.12 Recovery-kit reset with a 24 h cool-down (D18, D34, crypto §7.3/§7.5, TM-R16)

> **Install policy (D75):** the cool-down, claim window and wrong-kit limit are `recovery.*` in
> install-policy §3.7 (defaults as below). **Keyless accounts (D76, D83):** a recovery can't be cancelled
> (the kit wins, crypto §26.3.2), and `recover/finish` may leave the account keyless (§19.1). Keyed accounts: as below.

Recovery runs only in a **native app** (D38): `recover/start` with a `device.platform` of `web` or
`extension` → `403 native_app_required`. The cool-down protects **account control** (who sets the new
`MP` and YubiKeys), **not confidentiality**: the kit plus any backup copy decrypts everything offline at
once (crypto §7.3, D34).

**State machine** (`recoveries.state`, data-model §5.2):

```
            recover/start (kit ok)                  recover/start again (kit ok, same device,
   (none) ───────────────────────► pending ───────── now ≥ not_before, now ≤ claim_until) ──► claimed
                                     │  │                                                     │
       recover/{id}/cancel           │  │ kit regenerated / keys rotated                      │ recover/finish
       (any enrolled device, SU) ◄───┘  └──► superseded        now > claim_until ──► expired   ▼
              ▼                                                                             finished
          cancelled            (claimed → cancelled / superseded / expired likewise, until finish)
```

| Step | Request | Server |
|---|---|---|
| **Start** | `POST /v1/recover/start {account_id, recovery_auth_key, device}` (gate + RK) | Role of `device.platform` (`403 native_app_required`), device fields (`sign_alg`, a key the core accepts, `name` 1–64 characters without control characters; a `device_id` that is already a `devices` row → `400 bad_request`, `details.reason = "device_id_in_use"`), rate limit (§1.8), verify `RecoveryAuthKey` against `RecoveryAuthHash`, then forget it. If a recovery is already `pending`/`claimed` → `409 recovery_pending` (`details.recovery_id`, `not_before`, `claim_until`); the refused start is still audited (`recovery_started`, outcome `denied`), one row per request; its high-priority push is banded per open recovery: the 1st refused start, then the 10th, 50th, 100th (and every further 100) within 24 h, those with a count line (`Count: <n> in 24 hours.`), so a kit holder can't queue one push per request ahead of later alerts (D105 (f), audit run 2). Else create the row: `not_before = now + 24 h`, `claim_until = not_before + 72 h`, the device (`device_id`, `sign_alg`, `sign_pk`, name, platform), the node, the current `recovery_gen`. **High-priority Pushover at once** (TM-R13, TM-R16): "Recovery started from <node_name> (<device name>); it completes after <time> unless cancelled". Account event `recovery_started` and audit. Response **`202 {recovery_id, not_before, claim_until}`**: no bundle, chain, challenge or session. |
| **Pending** (24 h) | — | The account works normally for enrolled devices: logins, unlocks, sync, commits, enrolment. **Locked meanwhile:** only a second `recover/start` (`409 recovery_pending`). Every device sees the recovery in `GET /v1/sync` (`account.recovery`, §5.2) and the event, and shows a persistent banner with the node, the time left and **Cancel recovery**. The server sends a second normal-priority Pushover 1 h before `not_before`: once (`recoveries.reminder_sent_at`), only while `pending`, only inside `[not_before − 1 h, not_before)`; a reminder the job missed is not sent late. |
| **Cancel** | `POST /v1/recover/{id}/cancel` | Any enrolled device, any session kind (`mp`, `unlock`, `web`; not `recovery`), + device-op `0x0A` (`target` = `recovery_id`) + step-up `recover_cancel` (D42) + `Idempotency-Key` (required, §1.6). State `cancelled`, `ended_by_device`; the recovering device's `recovery` sessions end (`revoked`); high-priority Pushover "Recovery cancelled by <device>"; event `recovery_cancelled {recovery_id, device_name}`; audit. The UI then tells the owner to regenerate the kit (§4.13), since whoever started the recovery holds it. Allowed while `pending` or `claimed`; an unknown id → `404 not_found`; an ended row → `409 recovery_cancelled`, and then the step-up is **not** spent (it is consumed in the cancelling transaction only). `204`. |
| **Superseded** | (side effect) | A kit regeneration (§4.13) or a user-key rotation (§4.15) changes `recovery_gen`, so the open recovery ends as `superseded` in the same transaction (its kit no longer verifies anyway, crypto §7.5): those endpoints call `routes::recovery::supersede_open`. Normal Pushover, event `recovery_superseded`, audit, the recovering device's `recovery` sessions end. As a backstop, an open row whose `recovery_gen` differs from the account's is treated as superseded by every recovery request and by the job. |
| **Claim** | `POST /v1/recover/start {account_id, recovery_auth_key, device, recovery_id}` after `not_before` | Same device (`device_id` + `sign_alg` + `sign_pk`) as the row, `RecoveryAuthKey` verified against the **current** `RecoveryAuthHash` (the user types the kit again; the client kept none of it, crypto §7.5). Allowed for `not_before ≤ now ≤ claim_until` (both ends inclusive). Unknown `recovery_id` → `404 not_found`; ended row → `409 recovery_cancelled` (`details.reason`, `details.at`; `reason = "finished"` for a finished row); other device or `now < not_before` → `409 recovery_pending` (`details.not_before`). On success (`200`): state `claimed`, response `{recovery_id, session(recovery), bundle_recovery, recovery_gen, user_key_epoch, head_seq, chain, challenge (purpose recover, 30 min), challenge_expires_at, claim_until}`; `Pvault-Account-Hwm` must be a non-negative integer (else `400`). High-priority Pushover "…was claimed from <node>…", event `recovery_claimed`, audit `recovery_claimed`. A claim may be repeated (new recovery session, new challenge) until `claim_until`; the earlier `recovery` session ends at once (`expired`). |
| **Finish** | `POST /v1/recover/finish {recovery_id, kdf_params, auth_key, bundle_kek, recovery_auth_key, bundle_recovery, account_manifest, challenge, device_sig}` | Session `recovery` (other kinds `403 forbidden`); `403 forbidden` with `details.reason = "restore_pending"` while a restore is unacknowledged (§5.2a: nothing is written on top of it); the row is this session's device's (else `404`), `claimed` and `now ≤ claim_until` (an ended row `409 recovery_cancelled`, a still-`pending` one `409 recovery_pending`); one transaction as below; state `finished`. High-priority Pushover "Recovery completed on <node> (<device>); all devices and YubiKeys were removed". Response `200 {session(mp, account_state needs_security_keys), recovery_id, account_state, head_seq}`. |
| **Expire** | (timer, every 60 s; and lazily on any recovery request) | `pending`/`claimed` with `now > claim_until` → `expired`; event `recovery_expired`, audit, normal Pushover; the recovering device's `recovery` sessions end (`expired`). Closed rows are purged 2 years after they closed. |

```mermaid
sequenceDiagram
  participant N as New device (native app)
  participant S as Server
  participant P as Pushover + enrolled devices
  Note over N: parse kit → RecoveryAuthKey; new device_id + DeviceSignKP
  N->>S: POST /v1/recover/start {account_id, recovery_auth_key, device}
  S->>P: high-priority "Recovery started from <node>" (TM-R13); account event
  S-->>N: 202 {recovery_id, not_before}
  Note over N: forget the kit; keep recovery_id + not_before + DeviceSignKP; countdown
  opt owner still has an enrolled device + a YubiKey
    P->>S: POST /v1/recover/{id}/cancel + DO 0x0A + SU(recover_cancel)
    S-->>P: 204; Pushover "cancelled"
  end
  Note over N: after not_before: user types the kit again
  N->>S: POST /v1/recover/start {…, recovery_id}
  S-->>N: {session(recovery), bundle_recovery, chain, challenge}
  N->>S: GET /v1/sync, vault reads
  Note over N: unwrap bundle, verify chain (crypto §5.1), new MP (≥ 80 bits, D33),<br/>new salt/MK/AuthKey/KEK, new RecoveryKey + kit (self-test, crypto §7.4)
  N->>S: POST /v1/recover/finish {…}
  S->>P: high-priority "Recovery completed"
  S-->>N: {session(mp), account_state: needs_security_keys}
  N->>S: register ≥ 2 YubiKeys (§4.11, no step-up in this state)
```

`recover/finish`, one transaction: `AccountManifest` = head + 1, chained, verifies with the account's
`user_ed25519_pk`, carries the new `kdf_params` and `recovery_gen + 1`; then new `AuthHash`,
`RecoveryAuthHash`, bundles, `kdf_params`; **delete every WebAuthn credential; revoke every other device
(`reason = recovery`); end every other session; drop every ceremony**; create the new device row;
`state = needs_security_keys`. Revoked devices learn on their next request (`401 device_revoked`,
`reason: recovery`, `at`) and show "Your vault was recovered on <date>"; the event is in
`account_events` too. Audit `recovery_started`, `recovery_cancelled`, `recovery_expired`,
`recovery_finished`, `recovery_failed`.

If every YubiKey is lost (D18), no device can cancel: that is the intended case, the owner is the one
recovering and waits 24 h.

Rate limit (§1.8): 3 wrong kits per **node** per 24 h; never an account-wide block (CR-18, DC-3).
Every failure pushes at high priority. A correct kit used to restart a recovery right after a cancel is
not rate-limited, but every start pushes, and the owner's answer is to regenerate the kit (which makes
the attacker's copy useless).

**`recover/finish` checks, settled in Phase 2.** Order: session kind → body (`kdf_params` format; below the
floor → `422 kdf_below_floor`; manifest decodes) → state and manifest checks → session not blocked for
signature failures → challenge consumed + `device_sig` (`401 signature_invalid`, counted per session,
§1.8) → Argon2id for the new
`AuthHash` and `RecoveryAuthHash` → the commit transaction re-runs the state and manifest checks and
applies everything. The state and manifest checks run **before** the challenge is burnt, so a malformed
request doesn't cost the client its challenge (a burnt one needs a repeated claim). Manifest: `seq` =
head + 1 and `prev_hash` = the head's hash, else `409 manifest_conflict`; verified with the core's chain
rules from the stored head and epoch keys (signature by the current `user_ed25519_pk`); kind 0x00; same
`user_key_epoch` and public keys; `recovery_gen` = stored + 1; `kdf_params` = the body's; the vault list
unchanged; `writer_device_id` = the recovering device; `bundle_*_hash` of the uploaded blobs; else
`422 manifest_invalid` (`details.reason`). Effects as listed below; other devices are revoked with
`revoked_by` = the new device, every session (the `recovery` one too) ends with `end_reason = recovery`.
The new `devices` row has `enrolled_origin = "(recovery)"` (no ceremony ran), `last_mp_login_at = now`,
and `quick_unlock` inferred from the platform (ios, android; linux only with a P-256 key, i.e. a TPM,
crypto §8.1). Failures with a bad kit or a bad signature are audited as `recovery_failed`.

Recovery and rollback (CR-3, crypto §7.3): the claim returns `bundle_recovery` and the full account
chain (`chain` from seq 1, or from `Pvault-Account-Hwm` if the device sends one). The client checks the
head's `bundle_recovery_hash`, epoch and `recovery_gen` against the bundle and shows the head's `seq`,
`created_at_ms`, writer device and `user_key_epoch` before the user confirms. `recover/finish` carries
the new `auth_key` in the same body as `device_sig` (purpose `recover`), and the new kit must have passed
the self-test (crypto §7.4). Revoked devices check continuity (crypto §7.3 step 5): every client sends
`Pvault-Account-Hwm: <seq>` on its requests, and a `401 device_revoked` with `reason: recovery` carries
`details.chain` = the signed account manifests after that seq. The revoked device verifies them from its
HWM (crypto §5.1) and alerts loudly if the post-recovery head does not extend its HWM. A user-key
rotation always makes a new kit (crypto §7.1).

### 4.13 Recovery-kit regeneration (crypto §9)

`POST /v1/account/recovery-kit {auth_key, recovery_auth_key, bundle_recovery, account_manifest}` +
device-op + step-up `kit_regen` (D42), native apps only (D38). The manifest must carry
`recovery_gen + 1` and the unchanged `kdf_params` and keys. Old `RecoveryAuthHash` and bundle are
overwritten; an open recovery becomes `superseded` (§4.12). Audit, event, Pushover.
The UI says that an old kit plus an old backup still opens the old bundle (crypto §9, C8).
Response `{head_seq, head_hash}`. A manifest built on an older head → `409 manifest_conflict`.

### 4.14 MP change and `KdfParams` upgrade (crypto §9, TM-R1, TM-R15)

`POST /v1/account/password {current_auth_key, kdf_params, auth_key, bundle_kek, account_manifest}` +
device-op `0x05` + step-up `mp_change` (crypto §8.2/§9, D42), `mp` session of a native app (D38). Checks: current `AuthKey` (counts toward login failures); new
`kdf_params` ≥ server floor (and ≤ the compiled-in ceiling: `422 kdf_below_floor` with
`details.reason = "kdf_above_ceiling"`); manifest = head + 1 with the new `kdf_params`, the new
`bundle_kek_hash` and everything else unchanged (an older head → `409 manifest_conflict`). Response
`{head_seq, head_hash}`. Effects: this session
continues; every other session ends (`mp_changed`); every other device gets `last_mp_login_at = NULL`
(so quick unlock fails with `mp_changed`); this device's `last_mp_login_at = now`; audit, event,
Pushover. The same endpoint with an unchanged MP and higher parameters is the KDF upgrade.

The MP strength rule (≥ 80 bits estimated, D33 as refined by D56, crypto §2.5, TM-R15) is enforced by the
client core only, at sign-up, MP change and recovery; the server can't see the MP.

### 4.15 Account policy and key rotation

- `POST /v1/account/policy {mp_max_age_s}` + device-op + `auth_key` + step-up `policy` (D42);
  `mp` session of a native app only: D22 "MP again after N days",
  range 1 h – 30 d (else 400). Lowering it also shortens the open `mp`/`unlock` sessions to
  `last_mp_login_at + mp_max_age_s` (§4.7). Response `{mp_max_age_s}`. Audit, event `policy_changed`.
- `POST /v1/account/rotate-keys` + device-op + step-up `rotate_keys` + `auth_key`: user key rotation
  and/or full vault key rotation (crypto §9, the "full compromise" action of crypto C8) in **one**
  transaction: new public keys and bundles, every grant, every re-wrapped item record, new manifests
  (each = head + 1). Body shape = the union of `account/commit` and `vaults/{id}/commit` (§5.3) for every
  vault. Can be large (32 MiB limit raised to 256 MiB for this route only). Native apps only; first
  client is the Linux desktop app (Phase 3, D51). An open recovery becomes `superseded` (§4.12).
  Every re-encrypted item gets `revision + 1` (CR-20), so §5.3 and §5.5 keep their "revisions only grow"
  assumption. The commit appends one `VaultManifest` per vault with `signer_epoch = e + 1` and one
  `AccountManifest` of kind 0x01 carrying `sig` and `sig_prev` (crypto §5.4), plus the new
  `bundle_recovery` and `RecoveryAuthKey` (every rotation makes a new kit, crypto §7.1; self-test first).
  Body: `{auth_key, base_seq, account_manifest, bundle_kek?, bundle_recovery?, recovery_auth_key?,
  vaults: [{vault_id, base_seq, manifest, grant, puts, deletes}]}`. **Kind 0x01** (user-key rotation,
  with or without vault keys): the three optional fields are required, `vaults` lists **every** live
  vault, each vault manifest is signed at `signer_epoch = e + 1`, and every checkpoint equals the vault
  head written here. **Kind 0x00** (vault-key rotation only): the three fields must be absent, keys,
  bundles and `recovery_gen` unchanged, `vaults` lists the rotated vaults. Per vault: the §5.3 checks
  (CAS on its head, revision + 1 per item) with `vault_key_epoch` current or current + 1; at current + 1
  every remaining item must be re-put at the new epoch (`422 manifest_invalid`,
  `details.reason = "items_not_rewrapped"`); `grant` replaces the caller's grant and must hash to the
  account entry's `grant_hash`. Up to 20 000 puts per vault (the 200-put cap is for ordinary commits).
  A stale vault `base_seq` → `409 manifest_conflict` with `details.vault_id`. Response `{head_seq,
  head_hash, vaults: [{vault_id, head_seq, head_hash}]}`; audit + event `keys_rotated`, Pushover.
  Client side (orchestrator 2026-11-22, audit run 1 / crypto §9; crypto §24): attachments of a full
  rotation are uploaded before the step-up and the commit; a `409` makes the client sync and rebuild
  (at most 3 times); light and full rotations, alone or with the user-key rotation, are native-app
  actions (Linux desktop Settings → Security, `pvault rotate`).

### 4.16 Client roles: native apps manage, extension fills, web views (D38, D43)

> **Keyless accounts (D76):** approvals (§19.3) and action cancels (§19.2) are native-only and need a
> hardware device key; extension and web devices can't approve or cancel, including recovery cancels
> (crypto §26.2).

The owner split the clients by role (D38). The server enforces the split per session from the **client
role** of the session's device, which follows `devices.platform` (data-model §5.2), fixed at enrolment
and bound to the enrolment ceremony's origin (§2):

| Role | Platforms | What it is for |
|---|---|---|
| **native** | `linux`, `cli` (Phase 3), `ios` (7), `android` (8), `macos`, `windows` (9) | Sign-up, recovery, recovery kit, YubiKey enrolment and removal, device list and revoke, item editing, import, MP/KDF/policy changes, key rotation, restore, everything else |
| **extension** | `extension` (Phase 4) | The daily driver: autofill, save/update prompts (item writes), TOTP, passkeys, rotation-queue writes (Phase 6) |
| **web** | `web` (Phase 5) | Quick-lookup viewer: read and copy. MP + YubiKey at every sign-in (D43); session kind `web` |

A call outside the caller's role → **`403 native_app_required`** (`details.role`), before any other
check except the gate. The table in §8 has the role of every endpoint. In short:

| Endpoint group | native | extension | web |
|---|---|---|---|
| Meta, prelogin, challenge, login, ceremonies, session get/refresh/end | yes | yes | yes |
| Enrolment of **itself** (`enrol/*`): how a new device gets its key | yes | yes | yes (its first sign-in) |
| Quick unlock (`auth/unlock`) | yes | no (no local blob) | no |
| Sign-up, recovery start/claim/finish | yes | no | no |
| Recovery **cancel** (D34: any enrolled device) | yes | yes | yes |
| Revoke **own** device (sign-out) | yes | yes | yes |
| Device list, rename, revoke others; security keys; `account/*` (MP, kit, policy, commit, rotate, restore) | yes | no | no |
| Sync, vault items, manifests (read) | yes | yes | yes |
| Vault commits (item create/update/delete) | yes | yes (save prompts, rotation) | **no** |
| Attachment download | yes | yes | yes |
| Attachment upload / complete / abort | yes | no | no |
| HIBP ranges (D21; vault health and rotation) | yes | yes | **no** (the viewer shows no health report) |
| Audit log read | yes | no | no |
| Client events (`audit/client-events`) | yes | yes (rotation events only) | no |
| Step-up purposes | all | `recover_cancel` only | `recover_cancel` only |
| Pastes (`/v1/pastes*`, `/v1/paste-root`, `/v1/ws`; §18, D72 P6) | yes | yes | **yes** (the one write the viewer may make; never items) |

Rules:

- **Web sessions are viewers.** The web viewer cannot sign up, recover, regenerate the kit, enrol or
  remove YubiKeys, list or revoke other devices, edit, import, upload, change the MP, KDF or policy,
  rotate keys or restore. It cannot run a manual vault re-anchor either (crypto §5.6 needs a step-up and a
  `client-events` post): a vault chain that needs one makes the viewer fail closed with "Open Password
  Vault on your computer". It may cancel a hostile recovery, because D34 says any enrolled device.
- **Web sign-in is MP + YubiKey every time** (D43). There is no `unlock` session for `web`, no bearer token
  (cookie only, §1.5), and the server refuses a cookie for any non-`web` session and a bearer token for a
  `web` session.
- **The extension** writes items (save prompts, rotation) but does no account management. Its vault UI is
  the popup / an extension page; the earlier proposal to make an extension page the daily management UI
  (B7 recommendation) is replaced by D38. An extension **paired with the Linux desktop app** (D65) has no
  device and no session of its own: it never talks to the server, and its saves and password updates are
  the Linux device's commits (role `native`), made by the daemon (threat-model §15).
- **Sign-up, recovery and enrolment of YubiKeys start from a native app**, the Linux desktop app first
  (Phase 3, D51). Until iOS/Android ship, the Linux desktop app is the only client that can manage the
  account; losing every Linux device means recovering from a new Linux install.
- **This is access control, not a cryptographic boundary.** The server can't see what a client does with
  the vault key, and `platform` is declared by the client at enrolment. The origin binding of §2 stops a
  browser page from enrolling as `linux`/`cli` or `extension`, but not as `ios`/`android` (same origin as
  the web viewer). So a malicious hosted bundle that has captured the `MP` could, with a second YubiKey
  touch, enrol itself as an "iOS" device and get native rights. Mitigation: the second touch and the
  Pushover "New device enrolled: … (ios)" alert (§4.4); concern 10.

---

## 5. Sync

### 5.1 Model

- Clients sync **whole vaults** (full, then deltas); there is no single-item read endpoint (TM-R35).
- The delta cursor is the vault's `VaultManifest.seq`: each item row carries `changed_seq`, the seq of the
  commit that last changed or deleted it (data-model §5.2).
- The server is untrusted for integrity: every check in crypto §5.1 runs on the client. The server also
  validates writes (§5.3) so that buggy clients can't corrupt the chain; that is a robustness property.

### 5.2 Reads

`GET /v1/sync?account_after=<seq>&account_after_hash=<b64>&events_after=<id>` →

```jsonc
{ "account": { "account_id", "state", "kdf_params", "user_key_epoch", "recovery_gen",
               "user_kem_pk",                            // X-Wing, 1216 B (D35)
               "user_ed25519_pk", "bundle_kek", "bundle_recovery", "mp_max_age_s",
               "head": "<AccountManifest b64>",
               "chain": ["<manifest b64>", …],          // every manifest with seq > account_after, ascending
               "chain_from_restore": false,              // see below
               "recovery": null },                       // or {recovery_id, state, started_at, not_before, claim_until,
                                                         //     node_name, device_name, platform} while pending/claimed (D34, §4.12)
  "vaults": [ { "vault_id", "role", "vault_key_epoch", "grant", "head_seq", "head_hash" } ],
  "events": [ { "id", "ts", "kind", "detail" } ],        // account_events after events_after
  "security_key_count": 2, "server_time": 0,
  "backup": { "last_ok_ms": 0, "last_encrypted_ms": 0 } } // D123: last good snapshot and encrypted copy, null = none
```

`bundle_kek` is the 105 B blob exactly as the client uploaded it (no server-side wrap, D32, crypto §2.6);
`bundle_recovery` is returned for the kit self-test (crypto §7.4). Both must hash to the head's
`bundle_*_hash`. A `web` session gets the same response (the viewer needs `bundle_kek` to decrypt);
`recovery` is shown by every client so the cancel banner appears everywhere.
`backup` (D123) holds the times `backup.sh` recorded (`pvault-admin backup record`: `server_meta`
`backup_last_ok_ms`, `backup_last_encrypted_ms`), so that a client can warn when backups stop: the
PC shows a notification and a line in the window once the last good one is over 36 h old. It is
optional: older servers don't send it and older clients ignore it.

If `account_after` is above the head, or `account_after_hash` doesn't match the stored manifest at that
seq, the server returns `chain` starting at the **latest kind 0x02 (restore) manifest** and sets
`chain_from_restore: true` (crypto §5.5); if there is none, it returns the chain from seq 1 and the client
fails closed (crypto §5.6).

`GET /v1/vaults/{vault_id}/items?since=<seq>&page=<cursor>` →
`{head_seq, head: "<VaultManifest b64>", items: [ItemRecord…], deleted: [item_id…], next_page?}`.
`since=0` is the full fetch (live items only; `deleted` is empty). Pages are ordered by
`(changed_seq, item_id)`, ≤ 500 records each, and a page also ends early once its records pass 16 MiB;
`next_page` is opaque and absent on the last page.
`since` older than tombstone retention (180 d) → **410 `cursor_expired`** → refetch with `since=0`; the
server tells by `vaults.tombstones_purged_seq` (the newest purged tombstone's `changed_seq`: a delta from
`since ≥` it is complete). A `since` above the head (a restored server) is also `410`.

`GET /v1/vaults/{vault_id}/manifests?after=<seq>&page=<cursor>` → `{manifests: [b64…], next_page?}`,
the stored manifests with seq > `after` up to the head, ascending (`[]` when `after ≥ head`), in pages of
≤ 100 manifests that also end early once they pass 16 MiB (a manifest lists every item, up to ~1.1 MiB
each). While `next_page` is present the client asks again with the **same `after`** and `page`
(opaque). If the manifest at `after + 1` was pruned → **410 `cursor_expired`**. A successful call
records `after` (never the page cursor) as the caller device's vault HWM. The read holds no write lock;
the HWM is recorded in its own short transaction afterwards.

**Client rules (normative).**

- **Every sync reads every vault's manifests from its HWM**: `manifests?after=<vault HWM seq>` for each
  vault in the verified head, even when `head_seq` didn't move. That call is how the server learns the
  HWM it must keep the chain from (retention below); a client that skips it can later meet a `410`
  inside its own 180-day window.
- **A device with no vault HWM** (fresh enrolment, recovery, a native re-enrolment, which is
  sign-out + enrol, D105 (g); a re-enrolment in the same browser profile carries its HWMs over,
  crypto §2.3) asks from the anchor its
  verified account chain gives it: the checkpoint of the **latest kind 0x02 (restore) manifest** in the
  chain if it lists the vault (the core makes that checkpoint the vault HWM, crypto §5.5), else the
  **newest checkpoint** for the vault (automatic re-anchor, crypto §5.6), else `after=0`. A pre-pass of
  the core's account-chain check over the served chain gives these; the full verification then decides.
- **Writers should refresh checkpoints** (crypto §5.1): any kind 0x00 account write sets each vault's
  checkpoint to the newest head the device has verified. Retention never prunes below a checkpoint, so a
  stale checkpoint only costs storage, but a fresh device verifies everything from it.

**Retention (CR-6, crypto §5.6).** Account manifests are kept forever. Vault manifests are deleted only
below the **lowest** of:

1. **the fresh-device anchor** of every account with a grant on the vault: the vault's checkpoint in the
   current account head, and the checkpoint of the latest restore manifest that lists the vault. A live
   vault some granted account's head doesn't list, or has no checkpoint for, is not pruned at all. (Review
   finding, Phase 2: the first implementation pruned below these, so after ~60 commits without a
   checkpoint refresh every freshly enrolled or recovered device got `410` / `chain_gap` forever.)
2. **the oldest vault HWM of any non-revoked device seen within the last 190 days**: per `(device,
   vault)` the server records the `after` of that device's last successful `manifests?after=` call
   (`device_vault_hwm`, data-model §5.2). "Seen" is the later of that call and the device's
   `last_seen_at` (any authenticated request), so a device that keeps syncing keeps pinning its last
   recorded HWM. 190 days is a margin over the device's own 180-day window (crypto §5.6).
3. **the last 50** manifests.

A deleted vault has only bounds 2 and 3. A device unseen for longer than 190 days no longer pins
history: on its return it may get `410`, and it re-anchors each vault through an account-chain
checkpoint (crypto §5.6), else fails closed.

**Client verification after each sync (crypto §5.1, TM-R4, TM-R5):**

1. `AccountManifest` chain from the HWM per **crypto §5.1 read rule 1**, including epoch keys and kind
   0x01 transitions (§5.4) and kind 0x02 restores (§5.5); the head's public keys and `bundle_*_hash`
   match the decrypted/served blobs; its `kdf_params` equals the record used to log in (TM-R3).
2. For each vault in `head`: the grant's SHA-256 equals `grant_hash` before `VaultKey` is used (crypto
   §3.3); `vaults[]` from the server lists exactly those vaults.
3. `VaultManifest`: fetch `manifests?after=HWM.seq`, verify per crypto §5.1 rule 2 (`signer_epoch`,
   checkpoints) up to `head`.
4. Apply items and tombstones. If `head_seq` moved during paging, repeat the delta from the first page's
   `head_seq` until a delta returns no change beyond the `head` it reports.
5. Every listed item present with the listed `revision` and `record_hash`; no unlisted item kept; then
   decrypt (overviews eagerly, details on demand, crypto §4.1). Then raise the HWMs.

Any failure → lock and alert (`rollback_detected`, `fork_detected`, `manifest_invalid` are client-side
conditions, not API codes).

**Chain unavailable** follows crypto §5.6: the account chain is never re-anchored; a vault chain
re-anchors automatically only through a checkpoint in the verified account chain; a manual vault
re-anchor needs `head.seq ≥ HWM.seq`, local `MP` re-entry, a YubiKey step-up (purpose `reanchor`) and a
warning, and is done from a native app (§4.16). The client then posts a `client-events` entry `reanchor {vault_id, from_seq, to_seq}` (§7.2),
which also becomes an account event so other devices alert on their next sync.

**Background sync of the daemon (D123).** Every 2 minutes while unlocked, and it must never make the
owner wait for a server that is away:

- First `GET /v1/meta`, for at most 4 s and without holding the vault. No answer: the sync has failed.
- Then the reads above, for at most 8 s (twice as long after each one that took too long, up to 32 s).
  A read that is cut short is dropped whole: nothing of it is verified, applied or remembered.
- After failures the next one waits 2, 4, 8, then 15 minutes. A success, an unlock, a sync or save the
  owner starts, or a server that answers again ends the pause.
- The daemon's status says when the last sync finished, since when syncs fail, and why: `unreachable`,
  `session`, `fork`, `restore_pending` or `refused`. The owner sees it in the tray and in one
  notification per outage (`docs/linux-tray.md`).

### 5.2a Restore from backup (DC-26, crypto §5.5)

After a real restore (array loss → last night's dump), the server's heads are **older than every
device's HWM**, and every client correctly refuses them. One mechanism: the owner appends a **kind 0x02
(restore) `AccountManifest`** through the ordinary `POST /v1/account/commit` (op `0x08`, §5.3).

```mermaid
sequenceDiagram
  participant O as Owner's native app (MP + YubiKey)
  participant S as Restored server
  participant D as Other devices
  Note over S: deploy restore script restores the DB, sets server_meta.restore_pending
  O->>S: GET /v1/meta → {restore_pending: {restored_at, backup_ts}}
  O->>S: MP login (§4.3), GET /v1/sync → head older than HWM
  Note over O: crypto §5.5 step 1: "server at change N from <date>, this device saw M"; type RESTORE; step-up `restore`
  O->>S: POST /v1/account/commit {base_seq, account_manifest (kind 0x02, abandoned_* = own HWM, checkpoints)} + device-op 0x08
  S-->>O: 200; restore_pending cleared
  D->>S: GET /v1/sync?account_after=M'&account_after_hash=H' → chain_from_restore
  Note over D: accept only per crypto §5.5 step 3 (known epoch key, abandoned_seq ≥ M'), reset HWMs, persistent alert
```

- Server rules for a kind 0x02 manifest in `account/commit`: `mp` session, step-up `restore`, and
  `server_meta.restore_pending` set (only the deploy restore script sets it; any other time → 403
  `forbidden`). Normal CAS on the restored head. Kind 0x00 commits are refused while `restore_pending` is
  set, so nothing is written on top of an unacknowledged restore.
- **What the server does when it first sees the flag** (at start-up, before it listens, and from a
  one-minute job; once per flag value, remembered as `server_meta.restore_handled`): it **ends every
  session** (`session_ended`, reason `revoked`: the restored database holds the sessions of the backup's
  moment, including ones ended or revoked after it), sets **`last_mp_login_at = NULL` on every device**
  (quick unlock needs a full MP login first, §4.6), **supersedes an open recovery**
  (`recovery_superseded`), and records an audit row and an account event `restore_pending
  {restored_at, backup_ts}` per account plus one high-priority Pushover alert. The acknowledgement (kind
  0x02 commit) clears both flags and supersedes a recovery opened meanwhile; audit + event
  `restore_acknowledged`, Pushover.
- **What it can't undo**: device revocations, security-key removals, master-password changes and kit
  regenerations made after the backup are gone from the restored database. The deploy restore script
  prints a review list (`pvault-admin restore review`: compared with the replaced database when it still
  exists, else every device and key with its times), and the owner repeats them after acknowledging.
- **Clients after accepting a restore (normative)**: read each vault's manifests **after the restore
  manifest's checkpoint** for that vault (the core resets the vault HWM to it) and fetch every item in
  full (`items?since=0`); a delta cursor above the restored head answers `410 cursor_expired`, which the
  client treats as "fetch everything".
- Residual (crypto §5.5): a backup older than the last user-key rotation, or older than an earlier
  restore, can't be restored past other devices' HWMs; those devices must "forget this server" and enrol
  again. The second case is the price of the restore-replay fix: each device remembers the newest
  restore it accepted and refuses any restore at or below its seq, so a malicious server can't serve an
  old restore chain again to roll the device back.
- The TM-R33 restore test includes a device whose HWM is newer than the backup.

### 5.3 Writes: `POST /v1/vaults/{vault_id}/commit` (optimistic concurrency)

```jsonc
{ "base_seq": 811,
  "manifest": "<VaultManifest seq 812, b64>",
  "puts": [ { "record": ItemRecord, "attachment_ids": ["<id>", …] } ],   // ≤ 200 per commit
  "deletes": ["<item_id>", …],
  "action_id": "<id>", "params_hash": "<b64, 32 B>" }   // optional, together (§19.1 row 26)
```

**Keyless `policy` claim** (orchestrator decision 2026-11-25, owner to confirm). `action_id` and
`params_hash` come together or not at all (else `400`), only on a commit that puts a `vault_settings`
item, in a vault the caller owns. Before step 2 the server claims the action (`ready`, kind `policy`,
this device the initiator, `now ≤ claim_until`: §19.2 "Finish"; errors as there) and compares the
**declared** `params_hash` with the one the action fixed: different → `409 action_params_mismatch`.
The action becomes `finished` in the commit's transaction. The server can't see the record (it is
ciphertext), so it checks only the declaration; the real check is the other devices' verification of
the record's `loosened_by_action` against the action's `summary.params_hash` (data-model §20.1). A
commit without `action_id` is accepted as before (the server can't tell whether it loosens anything).

Server checks, in one SQLite transaction (`BEGIN IMMEDIATE`):

1. Session may write: client role `native` or `extension` (§4.16; `web` → `403 native_app_required`),
   vault role `owner`/`write`, account `active` (a pending recovery doesn't block writes, §4.12).
2. `base_seq == vaults.head_seq`, else **409 `manifest_conflict`** `{head_seq}`.
3. Manifest: `vault_id` matches, `seq = base_seq + 1`, `prev_hash` = stored head hash, `vault_key_epoch`
   current, `signer_epoch` = the account's current `user_key_epoch`, signature (`verify_strict`) with that
   epoch's `user_ed25519_pk` (data-model `account_epoch_keys`). Else 422 `manifest_invalid`.
4. Each put: `vault_id` matches; new item → `revision = 1` and the id was never used (tombstone → 409
   `item_deleted`); existing → `revision = stored + 1` else **409 `item_conflict`**; part sizes within
   limits; `vault_key_epoch` current.
5. Each delete: a live item.
6. The manifest's item list equals (live items − deletes) ∪ puts, each with the resulting `revision` and
   the server-recomputed `record_hash`. Else 422 `manifest_invalid`.
7. `attachment_ids` of each put: **absent = the item's attachments stay as they are** (a rotation step,
   `rotate-keys` re-puts, an older client); **a list, `[]` included, = exactly these** after the commit:
   every id exists, belongs to this vault and item, state `complete`, `linked` or `orphan` (an orphan of
   the same item can be listed again while GC keeps it); the item's other `linked` ones → `orphan`. All
   attachments of deleted items → `orphan`. `null` is not a list (`400`). (Review finding, Phase 2: with
   "absent = `[]`" every put that didn't repeat the list orphaned the item's attachments and GC deleted
   them a day later.)
8. Write rows with `changed_seq = seq`, tombstones for deletes, the manifest row, `head_seq`.

Response `200 {head_seq, head_hash}`. Retried requests with the same `Idempotency-Key` return the same
response.

Error details (Phase 2): a manifest that isn't `head + 1` with the head's hash → `422`
(`details.reason = "not_next"`); every other `422 manifest_invalid` names the failed check in
`details.reason` (the core's code such as `bad_signature`, `stale_epoch`, `unknown_epoch`,
`wrong_chain`, or `item_list`, `vault_key_epoch`, `record_vault_key_epoch`, `kind`, `checkpoint`,
`grant_hash`, `vault_list`, `vault_settings`, a field name). Over 200 puts or a part over its limit →
`413 too_large`; a duplicate id in one commit, a record of another vault, or an attachment that is
missing, of another item or not `complete`/`linked` → `400`; a delete of an unknown id → `404`; a vault
whose role is `read` → `403 forbidden`. While `server_meta.restore_pending` is set every chain write
(vault commits, kind 0x00/0x01 account writes, password, kit, rotation) answers `403 forbidden`
(`details.reason = "restore_pending"`); only the kind 0x02 commit is accepted.

This one endpoint covers both things the rotation queue and import need (rotation-agent §1.5, §2.6):
**batch creation** (up to 200 puts per commit, each commit atomic; a large import is a sequence of
commits, resumable because item ids are client-generated and each chunk has its own `Idempotency-Key`,
§5.6) and **optimistic concurrency on item versions** (`revision` must be stored + 1, else
`409 item_conflict`; `base_seq` must equal the head, else `409 manifest_conflict`). There is no separate
create endpoint.

`POST /v1/account/commit {base_seq, account_manifest, vault_creates: [{vault_id, grant, vault_manifest,
puts}], vault_deletes: [vault_id]}` (device-op `0x08`) is the account-level twin (vault create/delete,
grant change, checkpoint refresh, restore §5.2a); the same CAS rule applies to the account chain. The
server checks the manifest's `kind` (0x00 here, 0x02 only under §5.2a; 0x01 only via `rotate-keys`),
that `bundle_*_hash` equal the stored blobs, and that each vault checkpoint names a stored vault
manifest `(seq, hash)`. A new vault's first commit must include its
`vault_settings` item.

Phase 2 details: the manifest's vault list must be exactly the live vaults minus `vault_deletes` plus
`vault_creates`, with unchanged `vault_key_epoch` and `grant_hash` for existing vaults (grant changes go
through `rotate-keys`); a checkpoint may also be left unchanged from the current head (it may name a
manifest pruned since). `kdf_params`, `user_kem_pk`, `recovery_gen` are unchanged. A vault id ever used
→ `422` (`vault_id_used`); deleting needs role `owner`; ≤ 16 creates and ≤ 16 deletes per commit and
≤ 200 puts across the creates (`413`). A deleted vault's items become tombstones (blobs cleared) and its
attachments `orphan`. Events `vault_created`, `vault_deleted`. **Restore (kind 0x02)**: the body adds
`auth_key` (required then, refused otherwise), `vault_creates`/`vault_deletes` must be empty, and every
checkpoint must equal the vault's current (restored) head; without `restore_pending` → `403 forbidden`
(`details.reason = "no_restore_pending"`). Success clears the flag; audit + event
`restore_acknowledged`, Pushover.

### 5.4 Delete, trash, purge

- Trash / restore / archive = an ordinary put (flags are in the overview, data-model §3).
- Purge = `deletes` in a commit; the item is absent from the next manifest (crypto §5.1). Tombstones are
  kept 180 days; their attachments are orphaned and deleted after 24 h.
- Item ids are never reused.

### 5.5 Conflict handling (in `pvault-core`)

On `manifest_conflict` / `item_conflict`: fetch the delta, verify (§5.2), then rebase each local edit
with a **three-way merge** (base = the revision the edit started from, held in RAM; D3: nothing on
disk):

| Field / case | Rule |
|---|---|
| Different fields changed on each side | merge both |
| `history` | union by `(password, retired_at)`, newest first, cap 100 |
| HOTP `counter` | `max` |
| `passkeys` / `passkey_secrets` | union by `credential_id` |
| A conflict copy of a login | holds no `passkeys` / `passkey_secrets` and no HOTP `otp` (seed); those stay only in the merged item (D112, data-model §21.6) |
| `tags` | union |
| Same field changed to different values | remote wins; the local version becomes a **conflict copy** (new item id, `conflict_of`, same folder), listed in a "Conflicts" view; a local `password` also goes to the item's `history` with reason `sync_conflict` |
| Remote deleted (purged), local edited | local edit becomes a new item (ids are not reused) |
| Remote trashed, local edited | keep the edit, keep it trashed, tell the user |
| `rotation_secret.candidate` differs | remote wins; the local candidate was never filled (a fill waits for the ack, §5.6), so it goes to history as `unused_candidate`, and the local rotation attempt **aborts** |
| A login's `icon` (data-model §2.4, §17) | one field, **never a conflict copy** (cosmetic): changed differently on both sides → remote wins, the local icon is dropped silently; removed on one side and changed on the other → the change wins |

Then sign a new manifest on the new head and retry, at most 3 times, then surface an error.

**Icon writes (data-model §17).** An icon write is an ordinary item commit (§5.3) and merges by the rows
above; the server learns nothing new (it sees an item revision, as for any edit). The extension writes
icons through the core in both modes: standalone through WASM (`VaultSession.setItemIcon`, rate limit
held in the WASM session), paired (D65) through the Linux daemon. **Planned (branch `icons-desktop`):**
the paired native-messaging kind `set_item_icon {item_id, page_url, png}` (`png` base64, the favicon
bytes the extension read for the tab's top-level `page_url` after a fill or save there). The daemon
bounds the message (the PNG at most 16 KiB before decoding), rate-limits per NM connection (one write
per item per minute, a small global cap, `pvault_core::icon::IconRateLimiter`), ignores it while locked,
never prompts (a D24 item needs no extra prompt: it only comes through the fill/save path), refuses
items the device can't write, and runs the same core checks (`Client::set_item_icon_prepare`: https,
host rule, item rules, PNG normalisation). Answers carry refusal codes only (`icon_*`, `read_only_item`,
`unknown_item`, `locked`); neither side logs hosts, URLs or titles.

**Merge inputs (from the Phase 1 model; normative for the Phase 2/3 merge).** The table above is the
policy; these are the rules any implementation of it needs:

1. **Unknown keys** (data-model §1.2 rule 1) merge like known fields, per key, at every map level: a key
   one side added is kept, and one changed on both sides follows the "same field" row. A merge never
   drops a key it doesn't know. A part this reader can't write (it needs a newer reader, or the item type
   is unknown) is never merged or re-encoded: there is no local edit to merge (it is read-only), and the
   result keeps the other side's record **ciphertext** byte for byte.
2. **List identities.** Lists merge per element, by this key: `custom_fields` by `id`; `attachments` by
   `attachment_id`; `passkeys` and `passkey_secrets` by `credential_id`; `history` by `(password,
   retired_at)`; `rotation_secret.attempts` by `attempt_id`; `tags` by their case-folded form
   (data-model §4.3); `vault_settings.never_save` by host (data-model §22.1); `allowed_frame_origins` by `(origin, top)`. `urls` has no element identity and
   merges as one field. An element changed differently on both sides follows the "same field" row.
   A login's `icon` is a map but merges as **one** field (never per key) and follows its own row above,
   not the "same field" row: it never makes a conflict copy (`pvault_core::client::merge`).
3. **Counters.** HOTP `counter` takes the maximum (a code must never be reused). `attempt_count` is the
   base plus both sides' increments. Mirror fields (`has_password`, `otp_kind`, `has_candidate`,
   `attachment_count`) are not merged: they are recomputed from the merged details.
4. **Never pick a winner by `updated_at`.** It is the writer's clock, shown to the user only. The winner
   is decided by the rules above (remote = what the server accepted first). The merged item's
   `updated_at` is the newer of the two, and `updated_by` (informational) goes with it: two devices always
   differ there, so it never counts as a conflict.
5. **Re-run the invariants** on the result before signing: the login mirrors and candidate rule
   (data-model §3.2), the passkey `credential_id` sets, the attachment count, the history cap of 100,
   tag normalisation and limits, one `vault_settings` item per vault, folder cycles. A result that
   breaks one is not committed: the local version becomes a conflict copy instead.

### 5.6 Batch import and rotation writes

- **Import** (rotation-agent §1), in a native app only (D38; the Linux desktop app first): the core builds all records, then commits in chunks of ≤ 200 puts, each
  with its own `Idempotency-Key` and manifest. Each chunk is atomic; the import as a whole is resumable
  because ids are client-generated and the importer's dedup key (`host`, `username`) skips rows that
  already landed. No CSV ever reaches the server. Client audit event `import_completed {count}` (§7.2).
- **Rotation** (rotation-agent §2.6, M14):

```mermaid
sequenceDiagram
  participant E as Extension or native app (core)
  participant S as Server
  participant W as Website
  E->>S: commit: item rev r+1 {rotation_secret.candidate, sub_step candidate_saved}
  S-->>E: 200 (or 409 → rebase; a differing remote candidate aborts)
  Note over E: no fill before this 200
  E->>W: fill old/new/confirm + submit (one step)
  E->>S: commit: rev r+2 {sub_step submitted} (retried until acked; failure keeps candidate_saved = "might be live")
  Note over E,W: outcome check, optional verify sign-in
  E->>S: commit: rev r+3 {password = candidate, old → history "rotated", candidate = null, state rotated}
```

Each step has its own `Idempotency-Key`. Revision CAS stops two devices saving different candidates
unnoticed (rotation-agent §2.6).

---

## 6. Attachments (crypto §6)

Upload happens **before** the item commit that references the attachment. Upload, complete and abort are
native-app only (D38); download is open to every role (§4.16).

| Step | Request | Server |
|---|---|---|
| Create | `POST /v1/vaults/{vault_id}/attachments {attachment_id, item_id, size}` (+ Idempotency-Key, required) | checks quota and the 256 MiB plaintext limit (≈ size of the STREAM blob); creates `uploading` row → **201** `{attachment_id, state, received, size}`; a repeat with the same id and the same `vault_id`/`item_id`/`size` returns **200** with the same shape and the current `received`, for resume |
| Upload parts | `PUT /v1/attachments/{id}/parts/{n}` body = bytes `[n·8 MiB, …)` of the blob, `n` from 0, in order, `Content-Type: application/octet-stream` | appends to `blobs/tmp/<id>.part`, updates `received` → `{received}`; a part ≠ expected `n` → 409 with `{received}` |
| Complete | `POST /v1/attachments/{id}/complete {blob_hash}` | received == size, its own SHA-256 == `blob_hash`, magic `PVA1` + `fmt` present → move to final path, state `complete` → `{state, blob_hash}`; repeating it with the same `blob_hash` returns the same answer |
| Link | the item commit lists the id in `attachment_ids` (§5.3) | state `linked` |
| Download | `GET /v1/attachments/{id}` (supports `Range` for resume) | streams the blob; client checks SHA-256 against `AttachmentRef.blob_hash` and STREAM authentication (crypto §6) |
| Abort | `DELETE /v1/attachments/{id}` | only for `uploading`/`complete` (unlinked) → 204 |

GC: `complete` and unlinked for 24 h, or `orphan` for 24 h → blob and row deleted. An `orphan` whose
item is still live (not deleted) is kept **7 days** instead, so a mistaken `attachment_ids` can be undone
(§5.3 step 7).

**Settled in Phase 2** (implementation: `crates/pvault-server/src/routes/misc/attachments.rs`):

- **Access.** Create, parts, complete and abort need an `owner`/`write` grant on the attachment's vault
  (`read` → 403 `forbidden`, `details.reason = "vault_role"`); a download needs any grant. An unknown
  id, an id in a vault the caller has no grant on, or a deleted vault → 404 `not_found`.
- **`size` is the blob length.** It must be the length of a canonical blob (`pvault_core::attachment::plaintext_len`
  is `Some`, so ≥ 40 B), else 400 `bad_request`; at most the blob of a 256 MiB file
  (268 501 016 B), else 413 `too_large` with `details.limit = "attachment"`. Quota: the sum of `size` over
  every attachment (any state) in the vaults owned by the vault's owner, plus the new one, ≤ 10 GiB, else
  413 `too_large` with `details.limit = "attachments_per_account"`. All checked before a row or a byte is
  written.
- **Parts.** Part `n` is exactly `min(8 MiB, size − n·8 MiB)` bytes: a declared `Content-Length` or body
  that is longer → 413 `too_large`, shorter → 400 `bad_request` (both with `details.expected`); a wrong
  or missing content type → 400. Part 0 must start with `PVA1` and `fmt = 0x01`, else 400. Part bytes
  count against the session's `AttachmentBytes` limit (§1.8) **before** they are written. The server
  writes a part as "truncate the upload file to `received`, append, fsync, then advance `received`", so
  a crash leaves only bytes the next attempt truncates.
- **New codes.** `409 upload_conflict` (`details: {state, received}`): a part ≠ the expected `n`, a part
  or `complete` on an attachment that isn't `uploading`, `complete` before `received == size`, or a
  concurrent request on the same attachment (`state`/`received` null; one request per attachment at a
  time). `409 attachment_exists`: create with an existing id but another `vault_id`/`item_id`/`size`.
  `409 attachment_linked` (`details.state`): abort of a `linked` or `orphan` attachment.
  `422 blob_invalid` (`details: {reason, received: 0}`, `reason` ∈ `hash`, `length`, `magic`,
  `missing`): `complete` found a mismatch; the upload is discarded and restarts at part 0.
  `416 range_not_satisfiable` (`details.size`, header `Content-Range: bytes */<size>`).
- **Download.** States `complete`, `linked`, `orphan` (an `uploading` id → 404).
  `Content-Type: application/octet-stream`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Accept-Ranges: bytes`, `ETag: "<base64url blob_hash>"`. One range per request (`bytes=a-b`, `a-`,
  `-n`) → 206 with `Content-Range`; several ranges or a malformed header → the whole blob (RFC 9110
  allows ignoring it); `If-Range` that isn't the ETag → the whole blob. The bytes sent also count against
  the session's `AttachmentBytes` limit (the §1.8 row doesn't say which direction; both count).
- **Idempotency.** Create requires `Idempotency-Key`; parts, complete and abort accept one (§1.6).
- **GC** (job every 10 min): additionally `uploading` with no create/part for 24 h
  (`attachments.updated_at`, data-model §5.2) → part file and row deleted; files under `blobs/` whose
  id has no row and that are older than 24 h (left by a crash) are swept: only the names the store
  creates (`tmp/<32 hex>.part`, `<2 hex>/<32 hex>`), never recursing and never entering a dot-entry such
  as the backup job's `.backup-staging`. Rows are deleted before their files.
- **Hashing** happens once at `complete` over the whole upload file (≤ 256 MiB), not incrementally per
  part: an in-memory hash state would not survive a restart between parts, and a resumable upload must.

---

## 7. HIBP proxy, audit log, health

### 7.1 HIBP proxy (D21, TM-R28)

`POST /v1/hibp/ranges {prefixes: ["21BD1", …]}` (session, native or extension; not `web`, §4.16) →
`{ranges: {"21BD1": "<upstream body>", …}}`.

- 1–64 prefixes per request, each exactly 5 upper-case hex chars.
- **Client rule (core), deterministic decoys (CR-9):** fresh random decoys would vanish when two batches
  are intersected, leaving the real prefixes. Instead:
  - `hibp_decoy_key` (32 B, random, created with the vault) lives in the **details** part of the
    personal vault's `vault_settings` item (data-model §2.9), so every device uses the same one.
  - Each real prefix `P` always travels with the same `k = 3` companions:
    `decoy_i(P) = first 5 hex of HMAC-SHA256(hibp_decoy_key, P ‖ u8 i)`, `i = 1..3`
    with the HMAC input prefixed by the domain tag `"pvault/v1/hibp-decoy"\0` (crypto §1.2).
  - Batches are padded up to the next multiple of 16 with members of a fixed per-vault pool
    (`pool_j = first 5 hex of HMAC(hibp_decoy_key, "pvault/v1/hibp-decoy"\0 ‖ "pool" ‖ u16 j)`, `j = 0..63`, taken in order), then
    shuffled. A real prefix, its companions and the pool recur together, so intersection can't separate
    them.
  - A real prefix and its 3 companions form a group that is never split across batches. The groups
    are assigned to batches in a random order, drawn anew for every check (Phase 6 review): packed in
    sorted order, each batch's real prefixes would sit in a narrow prefix range while its decoys span
    the whole space, and the server could strip the decoys.
  - Batches go on a timer, not per save/edit, never with item ids. A new candidate password (rotation-agent
    §2.6 step 2) is checked in the next timed batch, or immediately in a padded batch of 16.
- Server: per prefix, serve `hibp_cache` if younger than 7 days; else `GET
  https://api.pwnedpasswords.com/range/<prefix>` with `Add-Padding: true`, a generic `User-Agent`,
  5 s timeout, store, return the body unchanged (padding lines with count 0 included; the core ignores
  them).
- Never logged: prefixes do not appear in the access log, audit log or errors; the cache row has no
  requester or request time (data-model §5.2). The process sees which session asked; nothing persists it.
- Upstream failure for any prefix → 502 `upstream_unavailable` for the batch (the client retries later).
- **Settled in Phase 2** (`crates/pvault-server/src/routes/misc/hibp.rs`): a prefix sent twice in one
  request is fetched and returned once (`ranges` is a map); the request is counted against the
  per-session HIBP limit (§1.8) before validation; upstream misses are fetched in parallel (≤ 8 at a
  time) from `outbound.hibp_range_base` (config; tests point it at a local fake); the upstream body must
  be HTTP 200 and UTF-8 (it travels inside a JSON string), ≤ 1 MiB; `User-Agent: hibp-range-client`.
  Successful fetches of a failed batch are still cached. The server does **not** enforce the client's
  multiple-of-16 padding (§7.1 server rule is 1–64), since it can't tell decoys from real prefixes. The
  cache body is stored **uncompressed** (data-model §5.2 says zstd; see data-model §13). Rows older than
  7 days are deleted hourly. Release builds refuse a non-`https` upstream URL.

### 7.2 Audit log (TM-R13)

`GET /v1/audit?before=<id>&limit=<≤200>` (session, native apps only) → `{entries: [{id, ts, event, outcome, device_id,
node_name, webauthn_origin, detail}], next_before}`. Read-only; there is no delete endpoint.

Events and alerts:

| Event | Pushover |
|---|---|
| `signup` | yes |
| `login`, `login_failed`, `unlock`, `unlock_refused` | at 10 failures / 24 h |
| `device_enrolled`, `device_revoked`, `device_renamed` | enrol + revoke |
| `device_key_changed` (D74, §4.10a) | yes |
| `key_added`, `key_removed`, `key_renamed`, `webauthn_failed` | add + remove |
| `stepup` | no |
| `mp_changed`, `kdf_changed`, `policy_changed` | MP + KDF |
| `kit_regenerated` | yes |
| `recovery_started`, `recovery_failed`, `recovery_cancelled`, `recovery_finished` | yes, high priority (D34); a refused second start (`recovery_started`, outcome `denied`) in bands per open recovery: 1st, 10th, 50th, 100th, … in 24 h (§4.12, D105 (f)) |
| `recovery_expired`, recovery reminder 1 h before `not_before` | yes, normal |
| `restore_pending`, `restore_acknowledged` | yes |
| `backup_overdue` (Pushover only, no audit row; D123) | yes, high priority, at most once in 24 h |
| `gate_denied` (aggregated; unlisted owner nodes named, §1.2) | no |
| `rate_limited` | no |
| client events (below) | no |

`POST /v1/audit/client-events {events: [{kind, counts?}]}` (session, native or extension): coarse, item-free events the
server can't observe: `agent_session_started`, `agent_session_ended {fills, approvals, denials,
tainted}` (rotation-agent M9, only once an agent exists, D50; the detailed log is the encrypted `rotation_log` item), `export_performed`,
`import_completed {count}`, `reanchor {vault_id, from_seq, to_seq}` (§5.2), `kit_self_test {ok}`.
These are client-asserted: an `unlock` session (copied device key, CR-5) can inject them, so the audit
view labels them "reported by device". Unknown `kind` → 400.

Pushover: the server calls the Pushover API itself through `push_outbox` with credentials passed to the
container as a podman secret (`/run/secrets/pushover`, OPEN-API-6). Messages are fixed templates (event, device name,
`node_name`, time), never secrets. Every client-chosen name in them (device, node, key nickname) goes
through core's `clean_display_text` (D96: controls, bidi overrides and other invisible format
characters removed, a line break becomes a space), then is cut to 64 characters; an empty result
reads "(unnamed)" (D100 Q1).

**Settled in Phase 2** (`crates/pvault-server/src/routes/misc/audit.rs`, `push.rs`):

- `GET /v1/audit`: `limit` defaults to 50, must be 1–200; `before` ≥ 1; anything else (or an unknown
  query parameter) → 400. Rows of the caller's account only (gate denials have none), newest first.
  `next_before` = the last entry's `id` when the page is full, else `null`. `device_id` is base64url or
  `null`; `detail` is the stored JSON object.
- `POST /v1/audit/client-events`: 1–32 events; `counts` must hold exactly the kind's fields:
  `agent_session_ended {fills, approvals, denials, tainted}` (integers 0–10⁶),
  `import_completed {count}` (0–10⁶), `reanchor {vault_id, from_seq, to_seq}` (base64url vault id,
  integers ≥ 1, `from_seq < to_seq`), `kit_self_test {ok}` (boolean); `agent_session_started` and
  `export_performed` take no `counts` (or `{}`). Anything else → 400. Per §4.16 the extension may post
  only `agent_session_started` / `agent_session_ended`; any other kind from it → 403
  `native_app_required` (the whole batch is refused). Each event becomes one audit row with
  `event = kind`, `outcome = ok`, the session's account/device/session/node, and
  `detail = {source: "device", …counts}`; the `source` field is how the audit view tells "reported by
  device" rows apart. `reanchor` needs a grant on `vault_id` (else 404) and also writes an
  `account_events` row `reanchor {vault_id, from_seq, to_seq, device_id}` (§5.2). The server does
  **not** require or consume a `reanchor` step-up for it: there is no device-op for a re-anchor (core
  `StepUpPurpose::Reanchor`), the step-up is the client's own gate before re-anchoring (crypto §5.6), and
  the server "only records it" (§4.9 table). All events of a request are written in one transaction;
  `Idempotency-Key` is accepted.
- **Audit chain and retention** (review finding 9). A daily job checks the hash chain from the oldest
  remaining row and queues one high-priority Pushover alert (`audit log altered`, the first broken row's
  id) per break, then prunes rows older than 2 years **by id**: everything below the first row (in id
  order) still inside the window, so the remaining rows are one contiguous suffix even if the clock went
  back, and the newest row always stays. The chain alone can't show a truncated tail, a pruned prefix
  or a whole rewrite (anyone who can write the file can rehash it, concern 6); each nightly backup
  therefore records the chain head (`id`, row hash) in `backup.json`, outside the database, and the next
  backup checks that row is still there with the same hash and alerts otherwise
  (`deploy/backup.sh`, `pvault-admin audit check`).
- **Pushover sender** (OPEN-API-6, settled as recommended: direct call). A job drains `push_outbox` every
  30 s: up to 20 due rows (`sent_at IS NULL AND next_attempt_at <= now`, oldest first) are POSTed
  (`application/x-www-form-urlencoded`: `token`, `user`, `title` ≤ 250 chars, `message` ≤ 1024 chars,
  `priority`, `timestamp` = the row's `created_at`) to `outbound.pushover_url`. HTTP 200 with
  `"status": 1` → `sent_at`; anything else (network, 5xx, 429, and 4xx too, since the fix is usually new
  credentials) → `attempts + 1`, `next_attempt_at = now + 30 s · 2^(attempts−1)`, at most 1 h; rows are
  never dropped. Sent rows are deleted after 30 days. Credentials: the file named by
  `outbound.pushover_credentials`, deployed as the podman secret `/run/secrets/pushover`, a verbatim
  copy of the server's `/etc/pushover.env`. Parsed strictly: blank lines and `#` comment lines, plus exactly
  one `PUSHOVER_TOKEN=<v>` and one `PUSHOVER_USER=<v>` line (no spaces around `=`, no quotes or
  `export`, values 1–64 ASCII letters/digits; CRLF and a trailing newline are fine); any other line, key
  or a duplicate → the file is refused. It is read fresh for each run, kept in zeroizing memory and
  never logged; a missing, unreadable or refused file leaves the rows queued (logged without detail). Release builds refuse a non-`https` URL.
- **Templates**: `routes::misc::push::{Alert, enqueue_alert}` holds one fixed title + first line per
  pushing event of the table above (plus the §1.8 alert thresholds: `AuthKey` failures, device-signed
  `AuthKey` failures, WebAuthn failures, setup-token failure), then `Device: <name>`, `From:
  <node_name>`, `Time: YYYY-MM-DD HH:MM UTC`. Names are client-chosen, so control characters are dropped
  and each is cut to 64 characters. Recovery started/failed/cancelled/finished are priority 1 (D34),
  and `backup_overdue` too, everything else 0. Feature code queues alerts with `enqueue_alert` inside the
  event's own transaction.
- **Backup overdue** (D123; `routes::misc::backup`): an hourly job (first check one hour after a start)
  queues `backup_overdue` when the last good backup is over 36 h old, or when none was ever recorded and
  the database is over 36 h old; at most one in 24 h (`server_meta.backup_alerted_ms`). A run that failed
  is reported at once by the server's scripts (`PVAULT_NOTIFY`); this alert covers a backup that never ran.

### 7.3 Meta

`GET /v1/meta` (gate only) → `{server_version, api_versions: [1], min_client: {platform: semver},
rp_id, signup_open, restore_pending, server_time, limits: {…data-model §5.4}}`. `signup_open` is true only
while no account exists and a setup-token hash is stored (D41).

### 7.4 Health (for `the host health-check script`, TM-R33)

On `health.sock` only (§1.1: separate listener and router), no gate, no auth, no account data:

| Endpoint | 200 when | Otherwise |
|---|---|---|
| `GET /healthz` | process alive | — |
| `GET /readyz` | DB writable (`BEGIN IMMEDIATE; ROLLBACK`), blob dir writable, ≥ 1 GiB free on the array, shim answers for the server's own tailnet IP with `self: true` within 1 s | 503 `{failing: ["db", "blobs", "disk", "shim"]}` |

`the host health-check script` probes `curl --unix-socket /run/password-vault-health/health.sock http://x/readyz`
(it runs as root), the Caddy-admin check of §1.1, plus the
unit and Caddy as for other services. A gate test from outside (owner device → 200 on `/v1/meta`) belongs
in the deploy tests of TM-R10.

---

## 8. Endpoint table

Auth column: **G** = gate only; **S** = session; **S\*** = session, also allowed in `needs_security_keys`
or `recovery` as stated in §4.7; **AK** = `AuthKey` in body; **RK** = `RecoveryAuthKey`; **DL** =
device-login signature in body; **DO** = device-op signature headers; **SU(p)** = step-up with purpose
`p` (D42); **W** = satisfied WebAuthn ceremony; **mp** = session of kind `mp` (not `unlock`, §4.8a). Every
route is behind gate 2 (incl. `clients.conf`, §1.2a, D47) except the health socket.

Role column (§4.16, D38): **N** = native apps, **E** = extension, **V** = web viewer. For routes without
a session (sign-up, enrolment, recovery start) the role is that of the declared `device.platform`. A
caller outside the listed roles gets `403 native_app_required`.

| # | Method | Path | Auth | Role | Request | Response | TM-R |
|---|---|---|---|---|---|---|---|
| 1 | GET | `/v1/meta` | G | any | — | versions, `rp_id`, `signup_open`, `restore_pending`, limits | R10, R34 |
| 2 | POST | `/v1/signup/begin` | G + setup token (D41) | N | `setup_token, account_id, username, device, attest_challenge?` (row 71), `keyless?` (§19.1, D100 F2) | `signup_id, challenge, ceremony` (absent for `keyless: true`) | R14, R17 |
| 3 | POST | `/v1/signup/finish` | G + token + AK + DL + W×2 | N | §3 | `session` | R1, R5, R13, R16, R17 |
| 4 | GET | `/v1/ceremonies/{id}` | G (id) | any | — | `kind, device_name, platform, fingerprint, options, expires_at` | R14 |
| 5 | POST | `/v1/ceremonies/{id}` | G (id) + W | any | `credential` | `satisfied`, sign-up: `registered_count, next` | R14, R17 |
| 6 | POST | `/v1/prelogin` | G | any | `username` | `account_id, kdf_params` (decoy if unknown, crypto §2.4; `400` if not a valid username, §4.1) | R1, R14 |
| 7 | POST | `/v1/auth/challenge` | G (S for `op`) | any | `account_id, device_id, purpose` (`login`, `unlock`, `refresh`, `op`) | `challenge, expires_at, ceremony?` (web device, `login`) | R8 |
| 8 | POST | `/v1/auth/login` | G + AK + DL (+ W for V, every time, D43) | N E V | `account_id, device_id, challenge, auth_key, device_sig, boot_marker?, ceremony_id?` | `session` (`web` kind for V) | R2, R8, R14, R34 |
| 9 | POST | `/v1/auth/unlock` | G + DL | N | `account_id, device_id, challenge, device_sig, boot_marker` | `session` | R8, R18 |
| 10 | POST | `/v1/enrol/begin` | G + AK | N E V (itself) | `account_id, auth_key, device, attest_challenge?` (row 71) | `ceremony, challenge, fingerprint` | R14, R17 |
| 11 | POST | `/v1/enrol/finish` | G + DL + W | N E V (itself) | `ceremony_id, challenge, device_sig` | `session` | R8, R13 |
| 12 | GET | `/v1/session` | S\* | any | — | session kind, expiries, step-up state, account state, device, role (§4.10) | R8 |
| 13 | POST | `/v1/session/refresh` | S\* (expired TTL ok) + DL | any | `challenge, device_sig` | `session` (used challenge → 409 `already_processed`) | R8 |
| 14 | POST | `/v1/session/end` | S\* | any | `reason` (`lock`, `logout`) | 204 | R8, R19 |
| 15 | POST | `/v1/stepup/begin` | S (not `recovery`/`needs_security_keys`, §4.7); `mp` for `mp_change`, `restore` | N; E V: `recover_cancel` only | `purpose, target?, exclude_credential_id?` (§4.9) | `ceremony` | R17 |
| 16 | GET | `/v1/devices` | S | N | — | device list | R13 |
| 17 | PATCH | `/v1/devices/{id}` | S | N | `name` (1–64 chars) | device | R13 |
| 18 | POST | `/v1/devices/{id}/revoke` | S + DO(0x01) (+ SU(revoke) unless own device) | N; E V: own device only | `reason?` (≤ 64 chars, audit only); body may be empty | 204 | R8, R13 |
| 19 | GET | `/v1/security-keys` | S\* | N | — | key list | R17 |
| 20 | POST | `/v1/security-keys/begin` | S\* + AK + DO + SU(key_add)† | N | `auth_key` | `ceremony` (create) | R17 |
| 21 | POST | `/v1/security-keys/finish` | S\* + DO + W | N | `ceremony_id, nickname` | key | R13, R17 |
| 22 | PATCH | `/v1/security-keys/{cred}` | S | N | `nickname` | key | — |
| 23 | DELETE | `/v1/security-keys/{cred}` | S + AK + DO + SU(key_remove, other key) | N | `credential_id, auth_key` | `200 {event_id}` (the `key_remove` evidence event, §4.11, IP-9 weakness 3, D97) / 204 (no event) / 409 `min_security_keys` | R13, R17 |
| 24 | POST | `/v1/account/password` | mp + AK + DO + SU(mp_change) | N | `current_auth_key, kdf_params, auth_key, bundle_kek, account_manifest` | `head_seq` | R1, R13, R15 |
| 25 | POST | `/v1/account/recovery-kit` | S + AK + DO + SU(kit_regen) | N | `auth_key, recovery_auth_key, bundle_recovery, account_manifest` | `head_seq` | R13, R16 |
| 26 | POST | `/v1/account/policy` | mp + AK + DO + SU(policy) | N | `auth_key, mp_max_age_s` | policy | R18 |
| 27 | POST | `/v1/account/commit` | S + DO (kind 0x02: mp + AK + SU(restore), only while `restore_pending`) | N | `base_seq, account_manifest, vault_creates, vault_deletes, auth_key?` (kind 0x02 only) | `head_seq, head_hash` | R3, R4, R5, R33 |
| 28 | POST | `/v1/account/rotate-keys` | S + AK + DO + SU(rotate_keys) | N | §4.15 | `head_seq, head_hash, vaults[]` | R3, R5 |
| 29 | POST | `/v1/recover/start` | G + RK | N | `account_id, recovery_auth_key, device, recovery_id?, attest_challenge?` (row 71; start only) | start: 202 `{recovery_id, not_before, claim_until}`; claim: `session(recovery), bundle_recovery, chain, challenge` | R14, R16 |
| 30 | POST | `/v1/recover/finish` | S(recovery) + AK(new) + DL | N | §4.12 | `session`, `needs_security_keys` | R13, R16 |
| 31 | POST | `/v1/recover/{id}/cancel` | S (`mp`/`unlock`/`web`) + DO(0x0A) + SU(recover_cancel) | N E V | — (`target` = `recovery_id`) | 204 | R16 |
| 32 | GET | `/v1/sync` | S\* | any | `account_after, events_after` | account state, chain, vaults, events, `recovery` | R3, R4, R5 |
| 33 | GET | `/v1/vaults/{v}/items` | S\* | any | `since, page` | `head, items, deleted, next_page` | R4, R5, R35 |
| 34 | GET | `/v1/vaults/{v}/manifests` | S\* | any | `after, page` | `manifests, next_page` (≤ 100 / 16 MiB a page) | R4, R5 |
| 35 | POST | `/v1/vaults/{v}/commit` | S | N E | `base_seq, manifest, puts` (`attachment_ids` absent = unchanged), `deletes` | `head_seq, head_hash` | R4, R5, R29 |
| 36 | POST | `/v1/vaults/{v}/attachments` | S | N | `attachment_id, item_id, size` | `received` | — |
| 37 | PUT | `/v1/attachments/{id}/parts/{n}` | S | N | bytes | `received` | — |
| 38 | POST | `/v1/attachments/{id}/complete` | S | N | `blob_hash` | state | R5 |
| 39 | GET | `/v1/attachments/{id}` | S | any | `Range?` | bytes | — |
| 40 | DELETE | `/v1/attachments/{id}` | S | N | — | 204 | — |
| 41 | POST | `/v1/hibp/ranges` | S | N E | `prefixes` | `ranges` | R13, R28 |
| 42 | GET | `/v1/audit` | S | N | `before, limit` | entries | R13 |
| 43 | POST | `/v1/audit/client-events` | S | N E | `events` | 204 | R13, R29 |
| 44 | GET | `/healthz` (health.sock) | none | — | — | 200 | R33 |
| 45 | GET | `/readyz` (health.sock) | none | — | — | 200 / 503 | R33 |
| — | GET | `/`, `/assets/*`, `/ceremony`, `/bundle-manifest.json`, `/.well-known/apple-app-site-association` (§4.5a) | G | — | — | static | R6, R7, R12 |

† skipped while the account is `needs_security_keys`.

**45 endpoints** (43 API on `server.sock`, 2 on `health.sock`) plus the static files. Device-op codes
per crypto §8.1: revoke 0x01, key begin 0x02, key finish 0x03, key delete 0x04, password 0x05,
recovery-kit 0x06, policy 0x07, account commit 0x08, rotate-keys 0x09, recover cancel 0x0A.

---

## 9. OPEN items

| # | Question | Options | Recommendation |
|---|---|---|---|
| OPEN-API-1 | TM-R8 proof of possession | (a) 5-min tokens + signed refresh (this spec); (b) a `DeviceSignKP` signature on every request (needs a new crypto tag `pvault/v1/request` over method, path, time, body hash) | (a): simpler, no per-request signing in WASM/Swift/Kotlin; stolen token ≤ 5 min. Revisit if the review disagrees. |
| OPEN-API-2 | Web viewer session absolute lifetime | 12 h / 24 h / until the page reloads | 12 h; the page reload on lock already ends it in practice, and every new sign-in needs the YubiKey anyway (D43) |
| OPEN-API-3 | WebAuthn `userVerification` (TM OPEN-8, client-platforms B-5) | — | **Decided: `required` (D52).** |
| OPEN-API-4 | Server identity pin (TM-R34) | TLS SPKI pin; app-level server key; **Tailscale IP pin** | **Closed by review CR-7**: Tailscale IP pin for native clients + `ip` check in the extension (§2). An app-level key adds nothing against the server root; crypto's reserved `server-identity` tag can be dropped. |
| ~~OPEN-API-5~~ | Recovery cool-down | — | **Closed (D34)**: 24 h, cancellable from any enrolled device, Pushover at start (§4.12). |
| OPEN-API-6 | Pushover from the container vs. a host spool read by `notify-push.sh` | direct API call / spool dir | **Closed in Phase 2: direct call** with a podman secret (`/run/secrets/pushover`, §7.2); the container needs outbound HTTPS for HIBP anyway |
| OPEN-API-7 | Second user (D15) | owner-issued invitation (signed by `UserSignKP`) / a new setup token | Invitation; design in Phase 10 (sharing, D51) with data-model OPEN-DM-1 |
| ~~OPEN-API-8~~ | Registration attestation | — | **Closed (Phase 2):** `direct` + the YubiKey 5 Series AAGUID allowlist under the pinned Yubico roots (D58, no MDS at run time), BE-flag rejection, UV required; implemented with `webauthn-rs` 0.6.2 `start/finish_attested_passkey_registration` (D57, research/webauthn-spike.md) (§2) |
| ~~OPEN-API-10~~ | Vault-client node list | — | **Closed (D47)**: explicit StableID list `/etc/password-vault/clients.conf`, both layers (§1.2a). |
| ~~OPEN-API-11~~ | Step-up for destructive ops | — | **Closed (D42)**: YubiKey step-up (§4.9); self-revoke exempt. |
| ~~OPEN-API-12~~ | Daily desktop UI | — | **Closed (D38)**: native apps manage, the extension is the daily driver, the web app is a viewer (§4.16). |
| OPEN-API-14 | Phase 7 spike: does `webcredentials:…?mode=developer` validate against the tailnet-only host, and which `clientDataJSON.origin` does the native prompt send? | native (D29) / Safari-sheet fallback | Native; the handoff of §4.5 stays specified as the fallback. Not an owner question. |
| OPEN-API-13 | Restore (DC-26) | — | Closed: kind 0x02 manifest via `account/commit` (§5.2a, crypto §5.5) |
| OPEN-API-9 | Session bound to `node_stable_id` | yes / no | Yes (tailscale-gate). Costs a re-login when the same device changes node (rare: reinstall of Tailscale). |

## 10. Concerns for the owner

1. **Sign-up needs a root-read token** (D41). You'll paste the contents of
   `/etc/password-vault/setup-token` into the Linux desktop app once. After that, account creation is
   closed for good, and only an API change can reopen it.
2. **A locked phone can still open sessions** where the device key isn't biometric-bound (crypto §8.1/§8.2;
   D42 asks for binding where the platform allows it). A thief with the phone (or a copy of a Linux
   `device.key`) can get an `unlock` session and download ciphertext. Useless without `KEK`. With D42 it
   can't revoke your other devices, cancel a recovery or change policy (§4.8a). Revoke lost devices.
3. **The extension's server check is best effort.** Native apps pin the Tailscale IP; the extension can
   only notice after the fact that a response came from another IP (§2). A DNS + certificate attacker
   could receive one extension request before it locks.
4. **The web viewer asks for the YubiKey on every sign-in** (D43) and can only read and copy (D38). If
   you're somewhere with only a browser, you can look things up but not fix anything; cancelling a hostile
   recovery is the one exception.
5. **The server learns reboot times** of phones and laptops (`boot_marker`), every unlock time and tailnet
   node, attachment downloads, HIBP batch timing, device names and YubiKey nicknames. Accepted (D44).
6. **The audit log lives on the server.** Root on the server can rewrite it; its hash chain only catches
   careless truncation. Pushover alerts are the copy root can't recall.
7. **Conflict copies** may appear after two devices edit the same field before syncing (§5.5).
8. **A restore from backup needs you at a native app with MP + YubiKey** (§5.2a) before other devices
   accept the older state; until then they refuse it, by design.
9. **Each new vault device needs a root step** (D47: re-run the setup script with `--add-client`).
10. **The web viewer's role is enforced by the server, not by cryptography** (§4.16). A malicious hosted
    bundle that captured your MP could, with a second YubiKey touch it talks you into, enrol itself as an
    "iOS" device and get native rights. Signs: a second touch at web sign-in, and a "New device enrolled
    (ios)" Pushover. One touch per web sign-in is normal; a second one is not.
11. **Until Phase 7, account management needs a Linux machine** (D38, D51): sign-up, recovery and YubiKey
    changes run only in the Linux desktop app. If every Linux device is lost, recovery starts from a fresh
    Linux install (and waits 24 h, D34).
12. **A kit holder can restart a recovery after you cancel it** (D34). Each start pushes an alert and
    waits 24 h; regenerate the kit after the first cancel, which ends the possibility.
13. **A stolen database backup allows offline guessing of your MP** at one Argon2id per guess (D32).
    The ≥ 80-bit MP (D33) and `age`-encrypted off-box copies (TM-R33) are the defence.
14. **Whoever controls the image's `apple-app-site-association` decides which iOS apps may run
    YubiKey ceremonies for the vault** (§4.5a). It is baked into the signed image; keep it that way.

---

## 11. Review resolution

Reviews: [review/crypto-protocol.md](review/crypto-protocol.md) (CR-*), [review/deploy-clients.md](review/deploy-clients.md) (DC-*).

| Finding | Change in api.md |
|---|---|
| CR-1 / B7 | §1.10 bundle manifest per crypto §16 (`ReleaseSignKP`, `release_counter`, headers), a detector, never "verified", served headers must match. The B7 recommendation (extension page as daily UI) was replaced by the owner's D38: the web app is a read-only viewer and management moves to native apps (§4.16). |
| CR-4 | §2: `excludeCredentials` across the whole sign-up/recovery window; BE-flag credentials rejected; `direct` attestation + YubiKey AAGUID allowlist (OPEN-API-8 reversed); AAGUID/model shown in key list (§4.11). |
| CR-5 / B11 | §4.8a `unlock` sessions limited; §4.9 step-ups per crypto §8.2 for every destructive op (revoke, key add/remove, MP change, kit, policy, rotation, restore, recovery cancel), adopted by the owner (D42), self-revoke exempt; client events labelled "reported by device"; attachment byte cap. |
| CR-6 | §5.2 retention per crypto §5.6 (account chain forever, vault chains back to the oldest HWM of a non-revoked device seen within 180 days); chain-unavailable handling = crypto §5.6; manual re-anchor needs step-up `reanchor` and becomes an account event. |
| CR-7 | §2 server identity: native clients connect to `100.64.0.10` with SNI, never DNS; extension `ip` check; OPEN-API-4 closed. |
| CR-9 | §7.1 deterministic per-prefix decoys from `hibp_decoy_key`, fixed padding pool, tag `pvault/v1/hibp-decoy`. |
| CR-10 | §4.2 defers to crypto §8.1's single purposes table (incl. `op` 0x07) and adds TTLs only. |
| CR-11 | `enrol/finish` signs 32 zero bytes (crypto §8.1); `AuthKey` verified only at `begin`. |
| CR-12 | §1.5 device-op message per crypto §8.1 (`sign_alg`, `op_code`, `target` derived from the route); op codes listed under §8. |
| CR-14 | §1.6 session-creating endpoints never cached (`409 already_processed`); lookup after auth. |
| CR-18 / DC-3 | §1.8 blocks per `(account, node)`; account-wide only for alerts and device-signed failures; recovery per node; WebAuthn failures counted only on authenticated ceremonies. |
| CR-20 | `signup` session kind dropped (§2, §4.7); second `recover/start` re-verifies kit and device (§4.12); dummy Argon2id on unknown-account paths (§1.8); rotation `revision + 1` (§4.15). Decoy byte ranges and ECDSA details are crypto's. |
| CR-21 | §2 origin table: browser origins are real checks, raw-CTAP origin is a label; `pvault:linux` → `https://linux.pvault.invalid`; Phase 2 `webauthn-rs` spike. |
| CR-2, CR-3 | §4.15 rotation appends kind 0x01 + `signer_epoch` manifests and a new kit (crypto §5.4, §7.1); §5.3 server verifies vault manifests with the `signer_epoch` key; §4.12 recovery returns the chain, shows epoch/head; revoked devices get the chain via `401 device_revoked` + `Pvault-Account-Hwm`. |
| DC-1 | §1.1 Caddy admin API listed as a deploy precondition + healthcheck check; precondition met on the server 2026-11-12. |
| DC-2 / B16 | §1.2a explicit vault-client node list `/etc/password-vault/clients.conf` in both layers, adopted (D47). |
| DC-26 | §5.2a restore = kind 0x02 `AccountManifest` via `account/commit` (one mechanism, crypto §5.5), allowed only while `restore_pending` (set by the restore script); `/v1/sync` serves the chain from the restore manifest to devices whose HWM is above it. |
| DC-28 | §1.1 socket-directory table (tmpfiles-created setgid dirs, not `RuntimeDirectory=`, a deployment pitfall), separate health listener/router + 404 test, shim peer-uid check. |
| DC-31 | Covered by CR-7 (native clients connect by IP). |
| CR-8 | Kit self-test before sign-up, regeneration, rotation and recovery commits; `/v1/sync` returns `bundle_recovery`; server checks `bundle_*_hash` on account commits. |
| CR-26 | §4.9 export step-up stated as client policy. |
| Others (CR-13, -15, -16, -17, -19, -22–25; DC-4–25, -27, -29, -30, -32, -33) | Not in this file's scope (crypto, clients, matcher, deploy, rotation). |

**Sync pass with revised crypto.md (2026-11-12):** §8.1 purposes, op codes and `sign_alg` adopted; enrol
signs zeros; signup/recover finish carry `auth_key` in the signed body; `/v1/sync` returns
`bundle_recovery`, `user_kem_pk` (X-Wing), `chain_from_restore`; vault manifests verified by
`signer_epoch`; restore merged into `account/commit` (the separate `restore-ack` endpoint is gone);
retention per crypto §5.6; MP change now needs a step-up (crypto §8.2). No `SYNC:` notes remain.

---

## 12. Owner decisions applied (2026-11-12)

| D | Change in this file |
|---|---|
| D26 | §1.1: whois from the host shim (`pvault-whois`, own socket, member of `tailscale-api`), no tailscaled socket in the container; §1.2 checks `login`, `tagged=false`, `self=false`. |
| D27 | §1.1: Caddy → server over the unix socket stated as decided. |
| D29 | §2 origin table: iOS native prompt; §4.5 iOS row native via `webcredentials:…?mode=developer`, Safari-sheet handoff kept only as the fallback; new §4.5a: the server serves `/.well-known/apple-app-site-association` (static, behind both gates, `webcredentials` app ids only); static row in §8; OPEN-API-14 spike; concern 14. Android unchanged. |
| D32 | §3 `AuthHash` over `AuthKey`, `bundle_kek` stored as uploaded; §5.2 no server unwrap; concern 13. |
| D33 | §3, §4.12, §4.14: ≥ 80-bit MP rule. |
| D34 | §4.12 rewritten: state machine (start → pending 24 h → claim → finish; cancel/superseded/expired), 202 at start with nothing secret, Pushover at start + 1 h reminder, nothing locked except a second start; `409 recovery_pending` / `recovery_cancelled`; `account.recovery` in `/v1/sync`; OPEN-API-5 closed; concern 12. |
| D35 | §5.2 `user_kem_pk` X-Wing without fallback. |
| D38 | New §4.16 client roles (native / extension / web viewer) with a per-endpoint Role column in §8 and `403 native_app_required`; sign-up, recovery, kit, YubiKeys, devices, account ops, import and attachment upload native-only; platform ↔ origin binding at enrolment (§2); OPEN-API-12 closed; concerns 4, 10, 11. |
| D41 | §3 setup-token lock cited; `signup_open` meaning in §7.3. |
| D42 | §4.9 step-ups decided (self-revoke exempt, as crypto §8.2); §4.8a biometric binding where possible; OPEN-API-11 closed; concern 2. |
| D43 | §4.3/§4.7: web viewer = MP + YubiKey every sign-in, session kind `web`, no quick unlock, cookie only. |
| D44 | Concern 5 marked accepted. |
| D47 | §1.2/§1.2a: `clients.conf` (StableID list, `root:pvault` 0640) checked by Caddy and the server; OPEN-API-10 closed; concern 9. |
| D49 | none here (the item field `allowed_frame_origins` is in data-model §2.4). |
| D50 | §7.2 agent client events only once an agent exists. |
| D51 | Phase numbers: Linux raw CTAP Phase 3 (no longer "only if shipped"), extension 4, web viewer 5, iOS 7, Android 8, macOS/Windows 9, second user Phase 10; rotate-keys first in the Phase 3 desktop app. |
| D52 | §4.5 `userVerification: "required"`; OPEN-API-3 closed. |
| D54 | §4.9 self-revoke exemption confirmed. |
| D56 | §4.14: MP strength rule cites D56 (crypto §2.5). |

## 13. Phase 1 implementation feedback (2026-11-12)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §1.5, §4.9, §8 | Step-up record gains a **target**: `stepup/begin {purpose, target?, …}`, stored as `sessions.stepup_target`; required for `revoke`, `key_remove`, `recover_cancel`, absent otherwise; check order as the core's | `src/device/stepup.rs` (`StepUpRecord`, `check_step_up`) |
| §4.11 | `key_add` is consumed at `security-keys/begin`; `finish` (`0x03`) needs no step-up | `src/device/stepup.rs` (`required_step_up`) |
| §4.14 | MP strength rule cites D56 | `src/strength/mod.rs` |
| §5.2a | Restore residual extended: a backup older than an earlier restore needs re-enrolment (restore-replay fix) | `src/manifest/verify.rs` (`accept_restore_regression`) |
| §5.5 | Merge inputs: unknown keys, list identities, counters, no `updated_at` winner, invariants re-run; read-only parts keep their ciphertext | `src/model/item.rs` (`ReadOnly`), `src/model/ops.rs` |

## 14. Phase 2 implementation feedback (2026-11-13)

| § | Change | Code (`crates/pvault-server/` unless a path says otherwise) |
|---|---|---|
| §2 (Phase 2, signup_webauthn) | `webauthn-rs` 0.6.2 attested-passkey API (D57); options sent recorded; `hints` overridden; `details.reason` list; D58 allowlist (YubiKey 5 Series, three Yubico PKIs, MDS-sourced, checked in); rule 4 (serials) dropped as unworkable; rule 5 sign-counter CAS + `possible_clone`; spike resolved, D38 binding is the server's exact-string check; CR-21 rationale corrected | `crates/pvault-server/src/webauthn/` |
| §3 (Phase 2) | Setup-token format (base64url of 32 bytes, malformed = invalid); `signup/finish` carries `challenge`, `user_kem_pk`, `user_ed25519_pk`, `vault{vault_id, grant, vault_manifest, puts}`, `key_nicknames[]`; retry → 409 before the token check | `crates/pvault-server/src/routes/signup_webauthn/signup.rs` |
| §4.4, §4.5 (Phase 2) | Enrolment wire details; ceremony GET/POST behaviour; finish refuses a ceremony past its TTL even if satisfied in time | `…/signup_webauthn/enrol.rs`, `ceremony.rs` |
| §4.11 (Phase 2) | `mp` session for key changes; exclude list incl. open `key_add` ceremonies; DELETE body `{auth_key, credential_id?}`; registration UI notes (PIN, make-and-model prompt); raw-CTAP client duties | `…/signup_webauthn/keys.rs` |
| §9 | OPEN-API-8 closed | — |
| §4.1–§4.3, §4.6, §4.8–§4.10, §8 rows 6–9, 12–18 | Phase 2 (`auth` agent): server order and edge cases written into each section: username format `400` at pre-login; `auth/challenge` purposes (`login`, `unlock`, `refresh`, `op`); a used challenge on login/unlock/refresh → `409 already_processed`; device signature computed before the `AuthKey` for the device cap; quick unlock reveals nothing before the signature (role check after it); `stepup/begin` refuses `mp_change`/`restore` without an `mp` session; device name and revoke-reason limits; `GET /v1/session` shape; idempotency per route | `crates/pvault-server/src/routes/auth/` |
| §4.2, §4.9 | (Superseded at the merge, see the §4.2, §4.3, §4.9 row below.) The `auth` agent first created these ceremony rows with an empty `webauthn_state` behind a placeholder `routes/auth/ceremony.rs::start_assertion`, since removed | `src/routes/auth/` |
| §4.13–§4.15, §5.3 | The server checks a write the way a device at the server's head would: it builds a `VerifierState` (HWM = stored head, current epoch, `recovery_gen`, every `account_epoch_keys` row) and runs the core's `verify_account_chain` / `verify_vault_chain` on the one new manifest. A manifest that isn't `head + 1` with the head's hash is refused before the core runs, so nothing can fork the chain | `src/routes/sync/verify.rs` |
| §4.14 | KDF ceiling also enforced (`kdf_below_floor`, `details.reason = "kdf_above_ceiling"`); manifest on an older head → `409 manifest_conflict`; `kdf_changed` audit row when `m`/`t` change | `src/routes/sync/account.rs` |
| §4.15 | Policy lowers open `mp`/`unlock` sessions' absolute expiry; rotate-keys body, kinds 0x00/0x01 and their rules written out; 20 000 puts per vault in a rotation | `src/routes/sync/account.rs`, `src/routes/sync/commit.rs` |
| §5.2 | Items: tombstones only in deltas, 16 MiB page budget, `410` for `since` above the head or below `tombstones_purged_seq`; manifests: `410` when `after + 1` was pruned, `[]` at or above the head | `src/routes/sync/read.rs` |
| §5.2a, §5.3 | `restore_pending` blocks every chain write, not only kind 0x00 account commits (crypto §5.5: "nothing is written on top of an unacknowledged restore"); the restore commit carries `auth_key` and its checkpoints must be the restored heads | `src/routes/sync/commit.rs` |
| §5.3 | Account commit: exact vault list, grants unchanged outside `rotate-keys`, unchanged checkpoints accepted, vault ids never reused, per-commit caps; `details.reason` on every `422` | `src/routes/sync/commit.rs`, `src/routes/sync/vault_write.rs` |
| §4.12, §4.13, §4.15 | Superseding an open recovery also ends its `recovery` sessions; event `recovery_superseded` | `src/routes/recovery/lifecycle.rs` (`supersede_open`; sync's own copy removed at the merge) |
| §4.12 (Phase 2, server) | Recovery settled in code: inclusive claim window `not_before ≤ now ≤ claim_until`, finish also needs `now ≤ claim_until`; lazy expiry/supersession on every recovery request plus a 60-s job; refused second start audited + pushed (push banded per open recovery, D105 (f)); claim pushes and adds event `recovery_claimed`, ends the earlier recovery session, returns `head_seq`, `challenge_expires_at`, `claim_until`; `reason = "finished"` in `recovery_cancelled`; unknown `recovery_id` → 404; device-name bound and `device_id_in_use`; finish check order (state/manifest before the challenge burns), manifest rules, `enrolled_origin = "(recovery)"`, inferred `quick_unlock`; cancel needs `Idempotency-Key` and spends the step-up only when it cancels; event `recovery_superseded`; `supersede_open` / `sync_view` helpers for §4.13, §4.15 and §5.2 | `crates/pvault-server/src/routes/recovery/` |
| §1.7 | New codes for §6 (listed there): `409 upload_conflict`, `409 attachment_exists`, `409 attachment_linked`, `422 blob_invalid`, `416 range_not_satisfiable`; `413 too_large` gains `details.limit` on create. To add to the §1.7 table at merge | `src/routes/misc/attachments.rs` |
| §1.8 | `AttachmentBytes` counts upload **and** download bytes | `src/routes/misc/attachments.rs` |
| §1.10 | Static file mapping, exact CSP (TM-R6 + same-origin `style/img/font/manifest-src`), headers on every static response | `src/routes/misc/statics.rs` |
| §4.5a | AASA from `[apple]` config instead of an image file (SPEC-DEVIATION, TM-R49 property kept) | `src/config.rs` (`AppleAssociation`), `src/routes/misc/statics.rs` |
| §6 | Status codes and shapes, exact part lengths, canonical-size check, quota scope, crash-safe part writes, one request per attachment, upload GC after 24 h idle, hashing once at `complete` | `src/routes/misc/attachments.rs` |
| §7.1 | Dedup, parallel fetch, UTF-8/size checks, cache uncompressed, hourly pruning | `src/routes/misc/hibp.rs` |
| §7.2 | Audit paging rules, client-event schemas and roles, `reanchor` account event without a server-side step-up, Pushover sender (OPEN-API-6 closed: direct call) and templates | `src/routes/misc/audit.rs`, `src/routes/misc/push.rs` |
| §1.1 | The whois shim is Rust (D59), no longer "stdlib Python"; OPEN-API-6's credential is a podman secret | `crates/pvault-whois/`, `deploy/` |
| §1.7 | Table completed at the merge: `upload_conflict`, `attachment_exists`, `attachment_linked`, `range_not_satisfiable`, `blob_invalid`; `recovery_cancelled` also covers cancel and `reason = "finished"` | `src/routes/misc/attachments.rs`, `src/routes/recovery/` |
| §4.2, §4.3, §4.9 | Merge: the web-login and step-up ceremonies are started by `signup_webauthn::ceremony::{begin_web_login, begin_stepup}` (real assertion options in the `auth/challenge` and `stepup/begin` responses); `auth/login` consumes the web ceremony with `take_satisfied` after checking its binding. A web device whose account has no key gets no ceremony (its login answers `403 webauthn_required`) | `src/routes/auth/prelogin.rs`, `stepup.rs`, `login.rs` |
| §4.7 | needs_security_keys allowlist decided (see §4.7): recovery sessions bypass it; `GET /v1/devices` and the own-device revoke allowed; attachment download is a vault read; a recovery session whose row is no longer `claimed` counts as ended | `src/auth/session.rs`, `src/routes/auth/devices.rs` |
| §4.8 | `session::refresh` hands the refused challenge back: a used one is `409 already_processed` without a separate pre-read; only real failures count toward the device block | `src/auth/session.rs`, `src/routes/auth/session.rs` |
| §4.12 | `recover/finish` refuses while `restore_pending` (`403 forbidden`, `reason = "restore_pending"`) | `src/routes/recovery/handlers.rs` |
| §4.13, §4.15, §5.2 | One supersede implementation (`recovery::supersede_open`, same transaction as the kit / rotation write); `account.recovery` of `/v1/sync` is `recovery::sync_view` | `src/routes/sync/account.rs`, `commit.rs`, `read.rs` |
| §3 | The first vault is written by `sync::vault_write::apply` (the rows every later vault create writes); a sign-up put's `attachment_ids` must be empty | `src/routes/signup_webauthn/signup.rs` |
| §7.2 | Every Pushover goes through `misc::push::enqueue_alert[_note]` (fixed template + device, node, time, and one server-formatted line such as a time or a key nickname); new templates `recovery_start_refused`, `recovery_claimed`, `recovery_superseded`, `keys_rotated`, `possible_clone` | `src/routes/misc/push.rs` |
| §1.8, §4.3, §4.4, §4.6, §4.8, §4.12 | **Security fix** (review 2026-11-13, finding 1): session-less device-signature failures (`auth/login`, `auth/unlock`, `enrol/finish`, `signup/finish`) block only their `(device, node)` pair; session-bound ones (`session/refresh`, device-ops, `recover/finish`) count per session; a per-device count across nodes only alerts (new template "forged device signatures", 50 / 24 h, bands). Before, 10 garbage unlocks from any listed node blocked the device everywhere (login, refresh, revoke, recovery cancel) for 15 min with no alert | `src/auth/device_sig.rs`, `src/http/ratelimit.rs`, `src/routes/auth/login.rs`, `src/auth/session.rs`, `src/routes/recovery/handlers.rs`, `src/routes/signup_webauthn/{enrol,signup}.rs`, `src/routes/misc/push.rs` (template) |
| §1.8, §4.12 | **Security fix** (finding 2): `AuthKey` / `RecoveryAuthKey` limits reserve the attempt in the same write transaction as the block check, before Argon2id (40 concurrent wrong keys from one node: was 40 checks, now 5; recovery: 3); one Argon2id in flight per node; account-wide alerts fire at bands (10, 50, 100, …) with the count | `src/auth/authkey.rs`, `src/http/ratelimit.rs` (`check_and_reserve`, `unreserve`, `alert_due`), `src/routes/signup_webauthn/ceremony.rs` (WebAuthn alert bands) |
| §4.7 | **Fix** (finding 3): the web cookie is expired on `session/end` and on any session `401` except a refreshable expiry; `auth/challenge` ignores tokens for session-less purposes | `src/auth/session.rs` (`SessionRejection`, `expired_cookie`), `src/routes/auth/session.rs`, `src/routes/auth/prelogin.rs` |
| §1.1, §1.2 | **Fix** (finding 4): the whois shim reads the server's `Self.ID` on every lookup (concurrently with the whois call), so a `tailscale logout`/`up` can't leave a stale "self" id | `crates/pvault-whois/src/shim.rs` |
| §3, §4.5, §4.11 | **Fix** (finding 5): registration ceremonies name the key that answered (`registered` on ceremony GET/POST; `credential_fingerprint` in key objects; `security_keys[]` in the `signup/finish` response); clients compare before finishing; residual recorded (TM-R53) | `src/routes/signup_webauthn/{ceremony,keys,signup,wire}.rs` |
| §5.2a, §5.5 | End-to-end (`tests/e2e.rs`) restore path; the client rule it showed ("after a restore, read each vault's manifests after the restore checkpoint and fetch every item in full; `410` → full fetch") is now in the §5.2a body | `tests/e2e.rs` |
| §5.2 | Data review, finding 1 (HIGH): retention never prunes below the fresh-device anchor (head checkpoint and latest restore checkpoint of every granted account); a vault without a checkpoint is never pruned. Regression: `tests/sync.rs` `retention_keeps_the_chain_from_the_head_checkpoint`; e2e step 16 enrols a device after pruning and verifies it with core | `src/routes/sync/retention.rs`, `tests/e2e.rs` |
| §5.2 | Finding 4: `manifests` paged (`page`, `next_page`, 100 / 16 MiB), read outside the write lock, HWM in a separate short transaction (`after`, never the page cursor) | `src/routes/sync/read.rs` |
| §5.2 | Finding 5: the HWM pin also follows `devices.last_seen_at`; 190-day server window over the device's 180; "read manifests from the HWM on every sync" and the fresh-device anchor are normative client rules | `src/routes/sync/retention.rs` |
| §5.2a | Findings 2 and 8: the server's reaction to `restore_pending` (sessions ended, quick unlock off, recovery superseded, audit + event + Pushover, once per flag value; also at start-up), the acknowledgement supersedes an open recovery, the restore script's review list | `src/routes/sync/restore.rs`, `src/main.rs`, `crates/pvault-admin/`, `deploy/restore.sh` |
| §5.3, §6 | Finding 3: `attachment_ids` absent = unchanged, a list replaces; an orphan of the same item may be listed again; orphans of live items kept 7 days | `src/routes/sync/wire.rs`, `vault_write.rs`, `src/routes/misc/attachments.rs` |
| §7.2 | Finding 9: daily audit chain check with a once-per-break alert, pruning by id (contiguous suffix, newest row kept); backups record the chain head outside the DB and check it the next night | `src/routes/misc/audit.rs`, `src/db/audit.rs`, `crates/pvault-admin/`, `deploy/backup.sh` |
| §1.1 | D59: the deploy helpers are the Rust `pvault-admin` (fixed, named operations; no SQL argument), shipped in the image next to `pvault-whois`; `pvault-clients.py` and the scripts' Python removed. Container memory 1 GiB (rotate-keys bodies of 256 MiB); the runtime image has no `ca-certificates` (rustls with compiled-in webpki roots) | `crates/pvault-admin/`, `deploy/` |

## 15. Phase 3 implementation feedback (2026-11-15)

| § | Change | Code (`crates/pvault-core/src/client/` unless a path says otherwise) |
|---|---|---|
| §1.3–§1.7 | The client layer: typed wire structs, `Pvault-Client`, `Pvault-Csrf`, `Pvault-Account-Hwm` on every request, `Idempotency-Key` on every device-op route, commit and attachment create (one resend on a transport timeout with the same key and body); errors keep `code`, `retry_after_s` (body or `Retry-After`) and `details` | `http.rs`, `wire.rs`, `error.rs` |
| §4.5 | "Who answered a registration": the client compares the `POST` answer's `registered.credential_id` **and** a fresh `GET` of the ceremony with the id of its own credential; `signup/finish`'s `security_keys` must be exactly the keys the flow registered; `security-keys/finish` must name the same key | `ceremony.rs` (`register`), `setup.rs` (`signup_finish`), `account.rs` (`finish_key_add`) |
| §4.10, §4.11 | Rename: `Client::rename_device` (`PATCH /v1/devices/{id} {name}`) and `Client::rename_security_key` (`PATCH /v1/security-keys/{id} {nickname}`), no idempotency key (optional per §4.10). The daemon checks 1–64 characters, no control characters, before sending | `account.rs`; `crates/pvault-daemon/src/backend/account.rs` |
| §4.12 | Recovery start and claim take the kit's printed `recovery_gen` (crypto §7.2 shows it); the account id comes from `prelogin` of the account name. The claim verifies the chain from a fresh state and keeps that verifier state for the new device | `setup.rs` |
| §4.12 step 5 | **Not done yet:** a revoked device's continuity check of `details.chain` on `401 device_revoked` (`reason: recovery`) | — |
| §5.2 | A fresh unlock has no records in RAM: its first sync reads the vault manifests from the HWM but every item (`since=0`); a delta needs the records it applies to. Restore preparation reads `/v1/sync` from seq 1 (`account_after=0`): from the HWM the served chain can be empty when only vault commits were lost | `sync.rs` (`fetch`), `account.rs` (`prepare_restore`) |
| §5.2 step 4 | Implemented as: re-read the vault (at most 3 times) when the item pages report different `head_seq`s or the manifest chain doesn't end at the items' `head_seq`; otherwise verification decides | `sync.rs` |
| §5.5 | Merge implemented on the decrypted CBOR trees (so unknown keys merge per key at every level). Reading of the table: on a same-field conflict the item keeps the **merged** result (remote values on the conflicting fields, both sides' other changes) and the whole local version becomes the copy (`conflict_of`, same folder). An item that breaks an invariant after the merge, or one this reader can't write, keeps the remote record byte for byte and the local version becomes the copy. Retries: 1 + 3 | `merge.rs`, `items.rs` (`commit`) |
| §6 | Resume: a repeated create answers with `received`; the client sends only the missing parts (none when `received == size`) and repeats `complete` (idempotent for the same hash). Download resume with `Range` isn't used: the `Transport` returns whole bodies | `attachments.rs` |
| §4.4, §4.6 | **Server change (integration, 2026-11-15):** sign-up and enrolment set `devices.quick_unlock` like recovery already did: ios, android, and linux only with a P-256 `DeviceSignKP` (a TPM key, crypto §8.1); Ed25519 Linux devices still get `401 mp_required` (`not_supported`). One shared `db::devices::quick_unlock_for`. Needs the owner's redeploy | `crates/pvault-server/src/db/devices.rs`, `routes/signup_webauthn/{signup,enrol}.rs`, `routes/recovery/handlers.rs`; tested in `crates/pvault-daemon/tests/modules_e2e.rs` |
| §4.10 | Sign out this device: `logout` (self-revoke, device-op `0x01`, no step-up), then the local wipe (device state, quick-unlock blob, TPM key blob, Keyring index); the daemon reports `NoAccount`. A server that can't be reached doesn't stop the wipe. `RevokeDevice` with this device's own id does the same. The device list includes revoked devices (`revoked_ms`) | `crates/pvault-daemon/src/backend/account.rs` (`sign_out`), `daemon.rs` |
| §4.12 | Daemon recovery over IPC: `RecoveryBegin` → `RecoveryClaim` (head shown, CR-3) → `RecoverySetPassword` (D56, new kit) → `RecoveryConfirmKit` (self-test, `recover/finish`); `RecoveryAbandon`, `RecoveryStatus`, `CancelAccountRecovery` (enrolled device, step-up). The recovering device's state is in RAM only (its new `DeviceSignKP` has no `KEK` to be wrapped with yet): a daemon restart loses it, and the server row then stays `pending` until it expires or an enrolled device cancels it | `crates/pvault-daemon/src/backend/flows.rs` |
| §2 (CR-7, TM-R34) | **Server pin, Linux (P3A-1):** `HttpsTransport` connects only to the compiled-in `100.64.0.10:443` and `[fd7a:115c:a1e0::a]:443` (IPv4 first, IPv6 after 300 ms: shared-in nodes only reach the v6 address); hyper's resolver is replaced, so DNS is never asked and any other name is refused; SNI, certificate name and `Host` = `vault.example.com` (Web PKI, compiled-in roots). Check (3) is done as `SO_BINDTODEVICE tailscale0` on every socket instead of `ip route get`: the kernel can't route the SYN anywhere else (no check-then-connect gap), unprivileged since Linux 5.7, and a missing interface (Tailscale down or userspace mode) fails with `ENODEV`. `config.toml` can't name another https server in any build; the dev `unix:` server is accepted only in debug builds or with the `pvault-native/dev-server` feature, which `scripts/install-desktop-remote.sh` doesn't set | `crates/pvault-native/src/transport/https.rs`, `crates/pvault-native/src/config.rs` (`SERVER_ADDRS`, `TAILSCALE_INTERFACE`, `DEV_ENDPOINTS`) |
| §4.14 (P3A-6) | **Fixed in core:** once the server accepts an `MP` change, `Client::change_master_password` returns `Ok(MpChanged)`; a failed trailing sync is `MpChanged::sync_error` (`sync_pending()`), and `Err` means the change did not take effect. The daemon saves the device state on every `Ok`; its old workaround is gone | `crates/pvault-core/src/client/account.rs`, `crates/pvault-daemon/src/backend/account.rs` |
| §5.2a (P3A-9) | `RestoreAcknowledge` keeps no fields; the daemon asks the owner connection to type `RESTORE` through the new `PromptKind::ConfirmRestore` (with server/device seq and dates) before the step-up | `crates/pvault-daemon/src/backend/account.rs` |
| §4.5, §2 | Linux CTAP is libfido2 (`fido2-rs`), not the `authenticator` crate (client-platforms OPEN B-3). The client writes `clientDataJSON` in the WebAuthn order (`type`, `challenge`, `origin`, `crossOrigin: false`) with origin `https://linux.pvault.invalid`, asks for credProtect 3 whatever the options say and **refuses a registration whose authData doesn't return credProtect 3** (D52 "enforce"), `rk` omitted, UV by PIN (protocol 2 when offered, else 1); `clientExtensionResults` is `{}` | `crates/pvault-native/src/ctap/{mod,webauthn}.rs` |
| §2, §4.4, §4.6 | **Phase 9 (Windows), additive:** origin label `https://windows.pvault.invalid` for platform `windows` (core `WINDOWS_ORIGIN`, server `[webauthn] windows_origin`, default set, always appended to the allowed origins); `quick_unlock_for(windows, P-256)` = true like Linux (TPM device key through the Platform Crypto Provider). Needs the owner's redeploy before a Windows device signs in | `crates/pvault-core/src/client/device.rs`, `crates/pvault-server/src/{config.rs,webauthn/mod.rs,db/devices.rs}` |
| §4.5, §2, crypto §8.4 | **Phase 9 (Windows), security keys through `webauthn.dll`** (never raw HID: it needs admin since Windows 10 1903). Same wire result as Linux: our own `clientDataJSON` (WebAuthn order, origin `https://windows.pvault.invalid`, `crossOrigin: false`), which `webauthn.dll` hashes as given; `clientExtensionResults` `{}`. Registrations: UV **required**, cross-platform, `rk` not required, attestation **direct** (D58), COSE ES256 then EdDSA; credProtect 3 goes in as the `credProtect` *extension* with `bRequireCredProtect` = TRUE (webauthn.h has no credProtect field in the options; the extension needs API version 2, and below it every ceremony is refused), and the returned authData must still carry credProtect 3 (and agree with Windows' extension output). Assertions: UV required, credentials listed with `dwTransports = USB`. Before returning, the client checks `rpIdHash`, UP + UV, the answering credential and that the attestationObject's authData is the one checked. **The PIN never enters our process**: Windows' dialog asks the PIN and the touch, shows retries and picks among several keys, so the daemon asks no PIN and no retries on Windows (additive seam method `SecurityKeys::platform_collects_pin`, default false; Linux unchanged); P3B-3's "one wrong PIN per ceremony" is Windows' dialog's to keep (it lets the user retry). No hybrid switch before options version 8 (`PublicKeyCredentialHints`): a registration may offer a phone, which D58's AAGUID allowlist then refuses. **Approvals (crypto §8.4):** touch = UP-only assertion (UV discouraged) under `pvault-approval.invalid`, the client data bytes passed being `"pvault/v1/approval-touch"\0 ‖ challenge` itself (not JSON), so Windows' SHA-256 gives §8.4's `clientDataHash`; a key without an approval key answering "not found" → the PIN path. PIN path = UV assertion on a server credential over the same bytes, then a credProtect-2 (required), `rk` false, ES256, attestation none approval key, UV discouraged (Windows asks the PIN if the key needs it). **SPEC-DEVIATION:** `webauthn.dll` can't keep one device across the two dialogs, so the approval key is made on whichever key is touched in the second dialog, not provably "the same key". **So approval-key creation is off on Windows** (`MAKE_APPROVAL_KEYS = false` in `crates/pvault-winsvc/src/keys.rs`): every Windows approval is PIN + touch in Windows' dialog on one of the account's server credentials, which keeps §8.4's guarantee; turning it on (one touch afterwards, with this gap) is the owner's call. **Owner tests on Windows:** that `webauthn.dll` accepts non-JSON client data and the `.invalid` RP id; the dialog's placement for a windowless background process; arbitrary code guard in pvault-winsvc with `webauthn.dll` | `crates/pvault-win/src/webauthn/`, `crates/pvault-winsvc/src/keys.rs`, `crates/pvault-daemon/src/backend/{seams,ceremony}.rs` |

## 16. Phases 7–8 implementation feedback (2026-11-17)

| § | Change | Code |
|---|---|---|
| §2 (check (3), iOS/Android) | **Mobile "VPN active" check (review C3; iOS method decided by the orchestrator, 2026-11-17).** `Endpoint.production` takes the app's `RouteCheck` callback (no default: a production endpoint can't be made without it) and asks it **before every request**, not every connection (hyper reuses pooled connections without a new connect); a "no" fails the call with `Network` / `tailscale_not_connected` ("Tailscale isn't connected") before any byte is sent. The dev unix-socket transport has no check (tests only). **Android:** the active network's `NetworkCapabilities` has `TRANSPORT_VPN` (Tailscale is a `VpnService`; the system makes it the default network of every app it covers, so an app excluded in Tailscale's settings reads "no") **and** that network's `LinkProperties` route both pinned addresses, `100.64.0.10` and `fd7a:115c:a1e0::a`, into the VPN: the longest prefix covering each must be a unicast route (an `RTN_THROW` exclusion or no covering route = "no"). Both, because the transport may use either family on any connection and the check runs per request (review P78E-2, orchestrator 2026-11-17): Android makes any `VpnService` the default network whatever its routes, and sends destinations outside them to the underlying network, so `TRANSPORT_VPN` alone would also pass a DNS-only or split-route VPN that leaves the address on Wi-Fi / cellular. Tailscale routes `100.64.0.0/10` + `fd7a:115c:a1e0::/48` (and default routes with an exit node), so it passes. **iOS:** iOS has no API that says "a VPN is up": Tailscale is a split tunnel (`100.64.0.0/10` + its IPv6 prefix), so the device-wide `NWPathMonitor` path stays on Wi-Fi / cellular and `usesInterfaceType(.other)` is false with Tailscale up; utun / ipsec interfaces exist without any VPN, so listing interfaces (`availableInterfaces`, `getifaddrs`) gives false positives and relies on names Apple calls an implementation detail; Apple DTS says the question only makes sense per connection. So the app asks **each destination's** path: yes only if the paths to both pinned addresses, `100.64.0.10:443` and `[fd7a:115c:a1e0::a]:443`, are satisfied and `usesInterfaceType(.other)` (the tunnel), the same both-addresses rule as Android and for the same reason (review re-review of b18d865, orchestrator 2026-11-17). **Each check evaluates new paths** (review P78E-1): a new UDP `NWConnection` per address and request (UDP has no handshake: nothing is sent), the two evaluated concurrently, their first paths read within 0.5 s in all, then cancelled (measured on macOS with Tailscale up: median 0.2–0.5 ms per path; a few ms on iOS). The check blocks one of the library's runtime worker threads while it runs. A long-lived connection is not used: once ready, a flow stays on the interface it became ready on (a tunnel that appears later is only offered via `betterPathUpdateHandler`), and after a suspension its cached path is stale; a fresh evaluation is right in the app and the AutoFill extension alike, with no lifecycle hooks. Residuals: another VPN app that also routes the address (on Android: another full-tunnel VPN, i.e. a default route) reads as "yes" (the TLS pin to `vault.example.com` still applies, TM-R34); and **check-then-connect** (review P78E-4, accepted by the orchestrator 2026-11-17): the check is a yes/no before the request, and the socket hyper then opens (or reuses from its pool) is not bound to the VPN, so a VPN that drops in the milliseconds between the check and `connect()`, or under a pooled connection, can let that request out on Wi-Fi / cellular. Linux closes this with `SO_BINDTODEVICE` (§15, P3A-1); on mobile, binding the socket (Android `Network.bindSocket` / `android_setsocknetwork`, iOS `IP_BOUND_IF` / `IPV6_BOUND_IF`) stays an open owner item | `crates/pvault-ffi/src/transport.rs` (`RouteCheck`, `RouteChecked`), `apps/android/.../platform/VpnRouteCheck.kt` (`VpnRouteDecision`), `apps/ios/VaultKit/Platform/TailnetRoute.swift` (`NWConnectionPathSource`) |
| §4.5, §1.4, §1.10 | **The `/ceremony` page** (orchestrator, 2026-11-17; fills a gap: §4.5 said the page redirects after posting, not when). The page reads the id from the fragment only (`#id=`, 16 bytes; anything else → "link broken", no request), `GET`s the ceremony and shows kind/purpose, device name, platform, device fingerprint and expiry **before** anything happens; a **"Use security key" button** starts `navigator.credentials.create`/`get` (the user compares the fingerprint first, and Safari in the iOS fallback needs a user gesture for WebAuthn). After a successful `POST`: **registrations** (`key_add`, `signup_register`) show `registered.credential_fingerprint` + `model` and wait for a tap on **"Back to the app"**, with no automatic redirect, so the user can read them and compare them in the app (TM-R53, "Who answered a registration"); **assertions** (`enrol`, `stepup`, `login`) navigate to `pvault-auth://ceremony-done?id=<id>` at once, with the same button as a fallback (a Custom Tab may block a navigation to an external scheme without a gesture). A refused answer (`422 webauthn_failed`) shows `details.reason` in words and keeps the button (the ceremony stays open, §2); `404`/`410`/`400` say "start again in the app". Requests carry `Pvault-Client: web/<workspace version>` (the page is part of the web bundle) and, on the `POST`, `Pvault-Csrf: 1`; `credentials: "omit"`, no storage, no logging. Options go through `PublicKeyCredential.parse{Creation,Request}OptionsFromJSON` and the answer through `toJSON()` where the browser has them, else the page's own equivalent. Built reproducibly into `ceremony.html` + `assets/ceremony.<hash>.{js,css}` (SRI on both) and copied into the image's `/usr/share/pvault/web` by a pinned Node build stage; no `index.html`, no `bundle-manifest.json` | `web/ceremony/` (`src/logic.ts` `afterSuccess`), `deploy/Containerfile`, `crates/pvault-server/tests/misc_static.rs` (`serves_the_built_ceremony_page`), e2e `web/ceremony/e2e/` with `crates/pvault-native/examples/ceremony-harness.rs` |

## 17. Phase 4 / D65 implementation feedback (2026-11-18)

| § | Change | Code |
|---|---|---|
| §4.5 (Extension row), §2 | **The extension's `handoff_url` fallback is dropped** (project lead, 2026-11-18). The row said that if the RP-ID claim fails the extension opens `handoff_url` in a web tab, but §2's platform ↔ origin binding (D38) accepts an `extension` device's ceremonies only from the pinned `chrome-extension://<id>` origin (`webauthn::check_origin` → `Origins::for_platform`), while the `/ceremony` page answers from `https://vault.example.com`: every such answer would be refused `wrong_origin`, and allowing it would let hosted web code enrol as the extension, the thing D38 prevents. The row contradicted §2/D38 and was resolved in favour of the decision. The RP-ID claim is measured working in Chromium 156 and 159 (Phase 4); a paired extension (D65) runs no WebAuthn at all. If the browser does refuse the claim (`SecurityError`), the setup page says to set up from the desktop app or pair with it. The extension's only allowed step-up, `recover_cancel` (§4.16), stays **not built** (deferred) | `extension/src/pages/setup.ts`, `extension/src/shared/dom.ts` (`securityKeyErrorText`) |

## 18. Pastes (D72, 2026-11-22)

Per-user paste store (D72): text, images and files sent between the account's own devices, with
server-enforced expiry and one-time pastes, delivered in real time over a WebSocket. Crypto: crypto.md
§23; storage: data-model.md §18; client behaviour: [paste.md](paste.md). Pastes live **outside** the
vault model: no manifests, no commits, no tombstones, not part of `GET /v1/sync`.

### 18.1 Access

- Every paste route needs a session of kind `mp`, `unlock` or `web` (not `recovery`, not while the
  account is `needs_security_keys`), the usual gate 2, `Pvault-Csrf` on non-GET requests, and is open to
  **all three client roles** (N, E, V): D72 P6 gives the web viewer the full paste module, a narrow
  exception to D38 that covers the paste store only, never items.
- A paste belongs to the **account** of the session (D72 P2): no route takes another account's paste,
  and an unknown id or another account's id answers the same `404 not_found`.
  Exception, accepted (orchestrator 2026-11-22, D72): a create reusing an id that exists in another
  account answers `409 upload_conflict` (ids are global keys), a 1-bit existence oracle on a 128-bit
  random id, which matters only with several accounts.
- A paired extension (D65) has no session; the daemon calls these routes for it (paste.md §8.4).

### 18.2 Paste header (wire)

```jsonc
{ "paste_id": "<b64 16>", "sender_device_id": "<b64 16>", "target_device_id": "<b64 16>" | null,
  "paste_root_epoch": 1, "client_created_at": 0, "created_at": 0,   // ms; created_at = server, at completion
  "expires_at": 0 | null,                                           // null = never expires (D72 P8)
  "burn": false, "pinned": false,
  "record_size": 0, "blob_size": 0 | null,                         // bytes; blob_size null = no file
  "taken": false }                                                  // one-time paste already taken (only in take answers)
```

`record` = base64url of the paste record (crypto §23.3: `fmt ‖ wrapped_paste_key ‖ body`).

### 18.3 Paste-root grant

| Request | Server |
|---|---|
| `GET /v1/paste-root` (orchestrator 2026-11-22, D72) | `{user_key_epoch, paste_root_epoch, grant, sig}` or `404 not_found` when none exists yet |
| `PUT /v1/paste-root {user_key_epoch, paste_root_epoch, grant, sig}` (`Idempotency-Key` required) | Checks lengths (1168 / 64 B), `user_key_epoch` = the account's current one, and `paste_root_epoch ≥ 1`. Accepted when: no grant exists (create, normally at epoch 1; a device with an HWM creates at its HWM + 1, any epoch ≤ 65 536 and never `u32::MAX` is accepted, orchestrator 2026-11-22, D72); or same `paste_root_epoch` and a higher `user_key_epoch` (re-grant at user key rotation); or `paste_root_epoch` > stored (reset: in the same transaction every paste of the account and its blob is deleted; any higher epoch, so a device whose HWM is above a restored server's epoch can reset past it, the client choosing max(stored, its HWM) + 1; a new epoch above stored + 65 536 or equal to `u32::MAX` → `400 bad_request` with `details.reason = "paste_root_epoch"`, so the epoch can't be pinned at its maximum; orchestrator 2026-11-22, D72). Otherwise `409 paste_root_exists` with the stored `{user_key_epoch, paste_root_epoch}`. Answers `204`. Audit `paste_root_set {paste_root_epoch, user_key_epoch, reset}` |

The server can't check the signature's meaning (it stores whatever passes the shape checks); clients
verify it (crypto §23.2). The user-key rotation endpoint (`POST /v1/account/rotate-keys`, §4.15; the field is covered by its device-op signature over the body) accepts an
optional `paste_root {user_key_epoch, paste_root_epoch, grant, sig}` and stores it in the same
transaction, so a rotation never leaves the grant on the old key. **Rule** (orchestrator 2026-11-22, D72): the server stores
the field only if it is well formed, its `paste_root_epoch` equals the stored one, the rotation is a user-key
transition, and its `user_key_epoch` is the new epoch (above the stored grant's); otherwise it ignores the field and the rotation completes
anyway. The answer carries `paste_root_stored: true|false` (absent when no field was sent). A malformed
field never fails the rotation. The client re-fetches and verifies the grant right before it builds
the rotation, leaves the field out on any error of that step, and on `paste_root_stored: false` tells
the user that pastes need a reset (the newer root, sealed to the old user key, can no longer be opened).

### 18.4 Endpoints

| Step | Request | Server |
|---|---|---|
| Create | `POST /v1/pastes {paste_id, paste_root_epoch, target_device_id?, client_created_at, expires_at?, burn, pinned, record, blob_size?}` (`Idempotency-Key` required; body ≤ 2 MiB) | Checks: `paste_root_epoch` = the stored grant's (`409 paste_root_epoch` otherwise); `sender_device_id` is the session's device (not a field); `target_device_id`, if set, is a non-revoked device of the account; `client_created_at` within ±24 h of server time; `expires_at` ≥ now + 60 s and ≤ now + the install policy's `paste.max_lifetime` (Strict: 366 days), or absent/null (never) **only when `paste.max_lifetime = "never"`**: with a finite cap a never-expiring paste is refused with `400 bad_request {reason: "paste_lifetime_cap", max_lifetime_s}` (D90); a finite value out of bounds stays `400 bad_request {reason: "expires_at"}`; record length 1 + 72 + ≥ 296 B and ≤ 1 MiB + 1 KiB; `blob_size`, if set, the length of a canonical STREAM blob of a file ≤ the configured `max_file_bytes` (data-model §18.3, default 100 MiB plaintext); account limits (live count, bytes). A paste without a blob is **complete** at once (`seq` bumped, nudge sent) → `201 {header}`; with a blob it is `uploading` and invisible until `complete` → `201 {header, received: 0}`. A repeat with the same id and identical fields answers `200` with the current state (resume) |
| Upload parts | `PUT /v1/pastes/{id}/parts/{n}` (8 MiB parts, `application/octet-stream`) | Exactly the attachment rules of §6 "Settled in Phase 2" (part sizes, order, `PVA1` + fmt in part 0, truncate-append-fsync, byte limit per session); only the sender's session may upload |
| Complete | `POST /v1/pastes/{id}/complete {blob_hash}` | As §6 complete; then the paste becomes complete, `created_at` is set, `seq` bumped, nudge sent → `{header}` |
| List | `GET /v1/pastes` | `{seq, pastes: [header…]}`: every complete, unexpired paste of the account, pinned first, then newest `created_at` first. Headers only, no records. ≤ the live-count limit, so no paging |
| Get | `GET /v1/pastes/{id}` | `{header, record}` for a complete, unexpired, non-one-time paste; a one-time paste answers `409 paste_one_time` (use take) |
| Take | `POST /v1/pastes/{id}/take` | One-time pastes only (`409 paste_not_one_time` otherwise): in one transaction returns `{header (taken: true), record}` and deletes the row, so a second take answers `404`. A one-time file's blob stays downloadable **by the taking session only** for 10 min, then the GC deletes it. Audit `paste_taken` |
| Download | `GET /v1/pastes/{id}/blob` | As the attachment download (§6): `Range`, `ETag`, `no-store`, `nosniff`, `application/octet-stream`; counts against the session's attachment-byte limit. A one-time paste's blob only after take, by that session |
| Update | `PATCH /v1/pastes/{id} {pinned?, expires_at?}` | Any device of the account. `expires_at: null` = never expires (refused under a finite `paste.max_lifetime` exactly as at create, D90); otherwise the §18.4 create bounds. A paste that never expired before a finite cap was set reports `expires_at = created_at + cap` once the paste GC has run (D90 addendum, data-model §18.2). `seq` bumped, nudge sent → `{header}` |
| Delete | `DELETE /v1/pastes/{id}` | Any device of the account; row and blob deleted, `seq` bumped, nudge sent → `204` |

`GET /v1/meta` gains `paste_max_file_bytes` (the configured limit, data-model §18.3) so clients refuse a
too-large file before encrypting it, and `paste_max_lifetime_s` (D90: install-policy option 30,
`paste.max_lifetime` in seconds; `null` = `never`). A client offers "never" (and "Keep forever")
only when it is `null`, and no finite choice longer than it; a field missing (a server before D90)
reads as `null`: such a server accepts "never".

`seq` is the account's paste sequence (data-model §18.2). It grows on every change a list would show:
completion, update, delete, take, and expiry by the GC.

Errors added to §1.7: `409 paste_root_exists`, `409 paste_root_epoch`, `409 paste_one_time`,
`409 paste_not_one_time`, `413 too_large` with `details.limit` ∈ `paste_record`, `paste_file`,
`paste_count`, `paste_bytes`; the upload codes of §6 (`upload_conflict`, `blob_invalid`,
`range_not_satisfiable`) apply unchanged.

### 18.5 Real-time delivery: `GET /v1/ws` (WebSocket, D72 P3; auth, origin, limits and the vault nudge: orchestrator 2026-11-22, D72)

One WebSocket per unlocked client, **nudges only**: no paste content, ids, sizes or devices ever travel
on it. Caddy proxies the upgrade over `server.sock` like any request.

**Handshake.**

1. `GET /v1/ws?n=<nonce>` with `Upgrade: websocket` (RFC 6455). `n` is optional, ≤ 32 base64url chars, and
   ignored by the server; the extension uses it to find this request in `webRequest` (§18.6).
2. Gate 2 runs on the upgrade request as on every request.
3. `Origin` must be absent (native clients), `https://vault.example.com` (web viewer), or the
   extension's pinned `chrome-extension://<id>`; anything else → `403 csrf` before the upgrade. This
   replaces `Pvault-Csrf`, which a browser can't set on a WebSocket, and stops cross-site WebSocket
   hijacking of the web cookie.
   `Pvault-Client` may be absent on this path only (a browser can't set it on a WebSocket); when sent it
   is checked as usual (orchestrator to confirm, choice of phase 1b).
4. Authentication:
   - **Web viewer:** the `__Host-pvault` cookie on the upgrade request; it must name a live `web`
     session, else `401` before the upgrade.
   - **Bearer clients** (native, extension): no token in the URL or headers (a browser can't set them,
     and URLs end up in logs). The upgrade succeeds without one; the client's **first message** must be
     `{"t":"auth","token":"pvs1…"}` within **10 s**, else close `4408`. The extension sends it only after
     the IP verdict for the handshake is `ok` (§18.6).
5. The server answers a valid auth with `{"t":"ready","seq":<paste seq>,"token_expires_at":<ms>}` (for
   the web viewer right after the upgrade). Before `ready` nothing else is sent.

**Messages.** JSON text frames; client → server at most 1 KiB, anything else → close `1009`/`1003`.

| Direction | Message | Meaning |
|---|---|---|
| C → S | `{"t":"auth","token":…}` | First authentication, and again after **every** token refresh (§4.8) |
| S → C | `{"t":"ready","seq":N,"token_expires_at":ms}` | Authenticated (also after each re-auth) |
| S → C | `{"t":"paste","seq":N}` | The account's paste list changed; the client calls `GET /v1/pastes` if `N` is above what it has |
| S → C | `{"t":"vault"}` | A commit landed on one of the account's vaults; the client may sync now instead of waiting for its poll (paste.md §3). Not sent to the committing session's own sockets (it already has the state; phase 3 review fix, 2026-11-23) |
| S → C | `{"t":"alive"}` | Every 30 s on every authenticated socket, no content: lets clients that can't see WebSocket pings (browsers) keep their 90 s dead-socket deadline without reconnecting (orchestrator 2026-11-23, D72) |

**Session binding (normative).** The socket is bound to the session and node it authenticated with.
The server ends it with a close code when any of these holds, checked before every send and at least
every **30 s**:

- the session ended, was revoked, the device was revoked, the account left `active` → `4403`;
- gate 2 no longer passes for the socket's peer IP (whois re-check, the 10 s positive cache of §1.2
  applies; a node removed from `clients.conf` is cut off within 40 s) → `4403`;
- the presented token's TTL passed and no newer token **of the same session** was presented → `4401`.
  A re-auth with a token of another session, another device or another node → `4403`. The web viewer
  can't present a refreshed cookie on an open socket, so it reconnects after each refresh.

**Availability vs denial** (phase 1 review fix, orchestrator 2026-11-22, D72): when the re-check can't
be made (whois unavailable or timed out, database read failed) the server closes with `1013` (try
again later), never `4403`; clients treat `1013` like a network drop and reconnect with back-off.

**Liveness and limits.** The server sends a WebSocket ping every 30 s and closes after 75 s without a
pong. At most **2** sockets per session (a third closes the oldest, `4409`) and **16** per account;
**10** handshakes per minute per session (`429` before the upgrade). Phase 1 review fixes (orchestrator
2026-11-22, D72): **30** requests per minute per node on `GET /v1/ws` (`429`, failed bearer auths count
too), at most **64** bearer sockets waiting for their `auth` server-wide (`503 unavailable` above that),
at most one re-auth per 5 s, each counted against the session's request budget (`4429` above it), and
small frame buffers (4 KiB). An unfinished upload's parts and completion are accepted only from the
session that created it. Close codes: `1013` try again later (above), `4401` token expired
(refresh and reconnect or re-auth), `4403` not allowed any more (sign in), `4408` no auth in time,
`4409` replaced, `4429` rate limited.

**Audit.** No row per connect (they happen every few minutes); a gate or session refusal of an upgrade
is audited like any refused request.

### 18.5a Device names for pastes: `GET /v1/paste-devices` (orchestrator 2026-11-23, D72 P6)

So that every paste client can offer "Send to <device>" and name senders (lan-paste had per-device
sends; D72 P6 "full paste module"). Session as §18.1, **all roles** (N, E, V), normal rate limits.
Answers `{devices: [{device_id, name, platform}]}`: the **non-revoked** devices of the caller's own
account only, and nothing else (no last-seen times, keys, enrolment or revocation data, nodes).
`GET /v1/devices` stays native-only (§4.16). A paired extension gets the same list from the daemon
(native-messaging `paste_devices`). What a tampered web viewer learns from it: device names and
platforms, already plaintext on the server (D44).

### 18.6 Server identity on the socket

- **Native clients** open the socket to `100.64.0.10:443` with SNI `vault.example.com`, exactly as
  their HTTPS requests (§2, CR-7).
- **Extension:** with the host permission `wss://vault.example.com/*` (same host as its API
  permission; orchestrator 2026-11-23, D72), `webRequest` reports WebSocket handshakes (`types: ["websocket"]`, `wss://` URL
  pattern) with the server `ip` in `onResponseStarted`/`onCompleted`. The offscreen document opens
  `wss://vault.example.com/v1/ws?n=<fresh nonce>`; the service worker maps the handshake's requestId to
  that nonce from the URL and gives the verdict as for `fetch` (`Pvault-Req-Nonce` can't be set on a
  WebSocket). The token is sent only after an `ok` verdict; any other verdict closes the socket, and a
  mismatch locks and alerts as today. If the browser reports no `ip` for WebSocket handshakes the
  extension doesn't use the socket and falls back to polling `GET /v1/pastes` every 15 s while unlocked
  (paste.md §3).
- **Web viewer:** none beyond Web PKI, as for its requests.

### 18.7 Rate limits (added to §1.8)

| Scope | Free | Then |
|---|---|---|
| Paste creates per session | 60 / min | 429 |
| WebSocket handshakes per session | 10 / min | 429 |
| Paste blob bytes (up and down) | counted in "Attachment bytes per session" (2 GiB / h) | 429 |

### 18.8 Audit (added to §7.2; orchestrator 2026-11-22, D72)

`paste_root_set`, `paste_reset` (the deleted count), `paste_taken`. Creates, reads, updates and deletes
are **not** audited per paste (volume; they carry no account-control risk), and no audit row ever holds
a paste id together with a size.

### 18.9 What the server learns (D72 P9, accepted as listed)

Per paste: sender device, target device, sender's creation time and its own times, `expires_at` and
every change of it, `pinned` and every change of it, the one-time flag, the root epoch, body size in
256 B buckets, blob size (64 KiB granularity plus the exact last chunk), whether it is a file, which
device listed, fetched, took or downloaded it and when. Per account: the paste-root grant, its epochs
and resets, and which devices hold a socket at any moment (so which are unlocked and online now).
Never: content, file names, MIME types, titles, page URLs, sources, the Secret flag.

### 18.10 Endpoint table rows (added to §8)

| # | Method | Path | Auth | Role | Request | Response | TM-R |
|---|---|---|---|---|---|---|---|
| 46 | GET | `/v1/paste-root` | S | N E V | — | grant or 404 | R55 |
| 47 | PUT | `/v1/paste-root` | S | N E V | `user_key_epoch, paste_root_epoch, grant, sig` | 204 | R55 |
| 48 | POST | `/v1/pastes` | S | N E V | header fields, `record`, `blob_size?` | header | R55 |
| 49 | PUT | `/v1/pastes/{id}/parts/{n}` | S | N E V | bytes | `{received}` | R55 |
| 50 | POST | `/v1/pastes/{id}/complete` | S | N E V | `blob_hash` | header | R55 |
| 51 | GET | `/v1/pastes` | S | N E V | — | `{seq, pastes}` | R55 |
| 52 | GET | `/v1/pastes/{id}` | S | N E V | — | header, record | R55 |
| 53 | POST | `/v1/pastes/{id}/take` | S | N E V | — | header, record | R55 |
| 54 | GET | `/v1/pastes/{id}/blob` | S | N E V | `Range?` | bytes | R55 |
| 55 | PATCH | `/v1/pastes/{id}` | S | N E V | `pinned?, expires_at?` | header | R55 |
| 56 | DELETE | `/v1/pastes/{id}` | S | N E V | — | 204 | R55 |
| 57 | GET | `/v1/ws` (WebSocket) | S (cookie or first message) | N E V | — | nudges | R55 |
| 58 | GET | `/v1/paste-devices` | S | N E V | — | `{devices}` (§18.5a) | R55 |
| 59 | POST | `/v1/devices/{id}/key` | S + D(0x0B) + step-up | N | required | device object (§4.10a, D74) | TM-R48 |

With these, **59 endpoints** (57 API on `server.sock`, 2 on `health.sock`). Keyless mode and attestation (§19.2–§19.3)
add rows 60–69: **69 endpoints**.

## 19. Keyless mode (D76, owner 2026-11-25; crypto §26)

Status: **spec, not built**. Applies only to accounts with no security key on a server whose policy
allows them (`min_security_keys = 0`, install-policy §3.1). Keyed accounts are unchanged.

### 19.1 What changes per existing endpoint

| Endpoint (§8 row) | Keyed account (today) | Keyless account |
|---|---|---|
| `signup/begin` (2) | returns the first `signup_register` ceremony | with `keyless: true` (D100 F2, §3 "Keyless sign-up"): checks that a keyless account may be made (`409 min_security_keys`, `409 client_policy`, `403 hardware_key_required`), starts no ceremony and answers without `ceremony` (no FIDO metadata needed) |
| `signup/finish` (3) | W × `min_security_keys` | W × 0 allowed when `min_security_keys = 0` and the sign-up began with `keyless: true` (row 2; the form is bound there, a keyed sign-up never finishes keyless); then `device.sign_alg` must be 2 on a native platform (`403 hardware_key_required`) and the body carries `approval_key` (crypto §26.5) |
| `auth/challenge` `login` for a web device (7) | returns a `login` ceremony | returns only the challenge (no ceremony, nothing created) |
| `auth/login` (8), web device | `ceremony_id` | **first call** without `approval_id`: the usual §4.3 checks (`AuthKey`, device signature) run first; then `202 {approval}` (crypto §26.4); the challenge becomes `reserved` for the approval with the approval's expiry (no session). **Second call** with `approval_id`, the same challenge, `AuthKey` and a fresh device signature, all verified again: the approval must be `approved` and bound to this device and challenge (else `403 approval_required`); then the challenge is consumed and the session created. A reserved challenge used for anything else → `invalid_credentials` |
| `enrol/begin` (10) | `ceremony` | `approval` (as above, kind `enrol`), only from an allowed network source (crypto §26.4, D86: `clients.conf` / non-empty `gate.sources`, else `403 source_not_allowed`); the `enrol` challenge is `reserved` with the approval's 10 min expiry (not 5 min); a native platform with `sign_alg = 1` → `403 hardware_key_required` |
| `enrol/finish` (11) | `ceremony_id` | `approval_id`; native devices add `approval_key` + `approval_key_sig` + `approval_key_device_sig` (crypto §26.5: both keys sign the `approval-key` message) and `attestation` (crypto §26.11, required on keyless accounts; also on `signup/finish`, `recover/finish`, rows 59 and 66) |
| `stepup/begin` (15) | step-up | `409 keyless_account` (`details.use = "delayed_action"`): no keys to step up with |
| `devices/{id}/revoke` (18), another device | SU(revoke) | `AK` added to the body; **starts** a delayed action `revoke` (§19.2) |
| `security-keys/begin` + `finish` (20, 21) | SU(key_add) | `AK` + `mp`; `finish` **starts** `key_add` (credential verified by §20, stored inactive); its `summary` carries `public_key_sha256` (base64url SHA-256 of the key's uncompressed SEC1 point; absent for a non-ES256 key), which a device compares with the signed key list's entry before trusting it (D88, orchestrator decision (C) 2026-11-26). **Mode binding (D105 (a), audit run 2):** `begin` records on the ceremony which mode it was decided under; `finish` completes it only under that mode, checked inside its write transaction: a keyless-begun ceremony on an account that is keyed by then (another `key_add` applied) answers `403 forbidden {reason: "keyed_account", use: "stepup"}`, a keyed-begun one on a keyless account `409 keyless_account`, and nothing is stored. An applied `key_add` also ends the account's open `key_add` ceremonies (§19.2) |
| `security-keys/{cred}` DELETE (23) | SU(key_remove, other key) | n/a (no keys). On a keyed account, deleting the **last** key with an SU made **by that key** is the downgrade (crypto §26.6), allowed only if `min_security_keys = 0`, the build said so in `client_policy` (below), every native device has `sign_alg = 2`, and the caller has an approval key: else `409 min_security_keys` / `409 approval_key_required` / `409 software_key_devices`. A downgrade answers **`200 {event_id}`** (the evidence event of §19.5) instead of `204` |
| `account/password` (24) | SU(mp_change) | first call **starts** `mp_change`; the finishing call carries `action_id` |
| `account/recovery-kit` (25) | SU(kit_regen) | start / finish with `action_id` |
| `account/policy` (26) | SU(policy); the answer adds `event_id` (§19.5). With `params_hash` in the body (base64url, 32 B) the device-op target is that hash and the step-up must have been made for it (`stepup/begin` target); the evidence event stores it as its `target`, so it proves that record only (IP-4, orchestrator decision 2026-11-25) | body `{auth_key, mp_max_age_s?, action_delay_s?}`: raising `action_delay_s` or lowering `mp_max_age_s` applies at once (`200`); lowering the delay (`delay_lower`) or raising the MP age (`policy`) starts a delayed action (`202`). Both forms need an approver device (`sign_alg = 2`, attested, not under revocation, as §19.2 "Start"): a sign-in-only device gets `403 attestation_required` and a frozen one `403 device_under_revocation` for the immediate change too (D105 (e), audit run 2). **Or** `{auth_key, params_hash}` (alone; base64url of 32 B, data-model §20.1): starts the `policy` **claim** action for a loosened signed `account_policy` record, `202 {action}` with `summary.params_hash` (same key and encoding); it is finished by the §5.3 commit that writes the `vault_settings` item with `action_id` + `params_hash` (orchestrator decision 2026-11-25, owner to confirm) |
| `account/commit` kind 0x02 (27) | SU(restore) | start = `{auth_key}` alone on `account/commit` (as rows 24/25; only while `restore_pending` is set, else `403 no_restore_pending`; no open recovery, else `409 recovery_pending`); finish = the restore body plus `action_id` (IP-2, gap 1, orchestrator decision 2026-11-25, owner to confirm) |
| `account/rotate-keys` (28) | SU(rotate_keys) | start / finish |
| `recover/finish` (30) | → `needs_security_keys` | may leave the account `active` and keyless when the body says `keyless: true` (server allows it, `sign_alg = 2`, `approval_key` present); else as today |
| `recover/{id}/cancel` (31) | SU(recover_cancel), any role | decided by the recovery row's `cancellable`, fixed at `recover/start` from the account's mode then; keyless → **refused**: `409 recovery_not_cancellable` (owner D83: on a keyless account the kit wins, crypto §26.3.2). While a recovery is open, `kit_regen` and `rotate_keys` can't start or finish (`409 recovery_pending`) |
| `devices/{id}/key` (59, D74) | SU(device_key) | **No keyless form (D101):** a keyless account has no `device_key` action; row 59 on it answers `400 bad_request {reason: "unsupported_kind"}`, and a device that needs a new device key **re-enrols** (sign out, then enrol again with an approval, crypto §26.4); an Android device without an attested key rotates through row 69 instead (D92 Q-A) |
| manual re-anchor (§5.2) | SU(reanchor) | start / finish (`reanchor`) through row 67 |

**`client_policy` header.** Every request from a client built with `PVAULT_POLICY_ALLOW_KEYLESS = no`
carries `Pvault-Client-Policy: keyless=0`. The server refuses to make an account keyless (sign-up with 0
keys, keyless recovery, downgrade) on such a request (`409 client_policy`): a client that can't follow
keyless mode never creates it. It is a courtesy check (a client can omit the header); the client's own
refusal is the rule (install-policy §1).

**Approval signature transport.** Requests that need an approval-key signature carry it like the
device-op signature (§1.5): header `Pvault-Approval-Sig: <b64>` over the `device-approval` message
(crypto §26.5) built from the same `op` challenge and body hash. A missing signature where `AK` is not
offered → `401 approval_required`.

**Responses.** A start answers **`202 {action}`** with the action object (§19.2). A finish answers as
the keyed operation does. With a delay of 0 (owner, D89 item 4) a **claim** kind's start still
answers `202 {action}`, already in state `ready` (`not_before` = the start, `claim_until` = start +
the 72 h claim window), and the client finishes it at once with the usual finishing request; an
**auto** kind is applied in the starting request (the server answers `202 {action}` with state
`applied`).

**Errors (new codes for §1.7):** `keyless_account` 409, `hardware_key_required` 403,
`approval_required` 401, `approval_denied` 403, `approval_expired` 410, `approval_code_invalid` 422,
`action_pending` 409 (`details.action_id`), `action_not_ready` 409 (`details.not_before`),
`action_cancelled` 409 (`details.reason` ∈ `cancelled`, `superseded`, `expired`, `finished`),
`action_params_mismatch` 409 (§5.3: the declared `params_hash` isn't the action's),
`attestation_required` 403, `attestation_invalid` 422, `source_not_allowed` 403, `not_senior` 403, `device_under_revocation` 403, `recovery_not_cancellable` 409, `approval_key_required` 409, `software_key_devices` 409, `client_policy` 409,
`feature_disabled` 403.

### 19.2 Delayed actions

```jsonc
"action": { "action_id": "<id>", "kind": "revoke", "target": "<b64>|null",
            "state": "pending" | "ready" | "applied" | "finished" | "cancelled" | "superseded" | "expired",
            "started_at": 0, "not_before": 0, "claim_until": 0 | null,
            "started_by": {"device_id": "<id>", "name": "…", "platform": "…"},
            "summary": { … per kind, the keys below … },
            "ended_at": 0 | null, "ended_by_device": "<id>|null",
            "end_reason": null | "applied" | "finished" | "cancelled" | "key_added" | "superseded"
                          | "target_gone" | "expired" | "frozen" }
```

`summary` keys per kind (D100 F5; a client reads these names and shows `?` for a missing one; other
keys may be present and are ignored for display): `revoke` `{device_id, target_name, platform}`
(`target_name` = the device being removed); `approval_key` `{approval_pk, target_name,
attestation_format?, attestation_record?}` (`target_name` = the device registering the key);
`key_add` `{credential_fingerprint, model, nickname, aaguid, target_name, public_key_sha256?}`
(`target_name` = the key's nickname; clients show `model` and `credential_fingerprint`);
`delay_lower` `{action_delay_s, previous}`; `policy` `{mp_max_age_s, previous}` or, for the claim
form, `{params_hash}`; `reanchor` `{vault_id}`; the other claim kinds `{}`. `target_name` is always
the name of what the action targets (a device or a key), so the per-kind text is "remove device
<target_name>", "register an approval key for <target_name>".

`end_reason` (D89, so clients can say why an action ended; unknown words are shown as the state):
`cancelled` = a device cancelled it (`ended_by_device`); `key_added` = state `cancelled` because a
`key_add` was applied (crypto §26.3, D89 item 3); `superseded` = a recovery, an `MP` change, a key
rotation, a senior start or a revoke of its initiator; `target_gone` = state `superseded`, its target
device was revoked or vanished; `expired` = not claimed by `claim_until`; `frozen` = state `expired`
while its initiator was under revocation by a senior device and so couldn't finish it (crypto §26.3,
D89 item 2); `applied` / `finished` = it took effect.

| # | Method | Path | Auth | Role | Request | Response |
|---|---|---|---|---|---|---|
| 60 | GET | `/v1/actions` | S | N E V | `?open=1` | `[action]` (also in `GET /v1/sync` as `account.actions`) |
| 61 | POST | `/v1/actions/{id}/cancel` | S + DO(0x0D) + (approval sig or AK) | N (hardware, seniority) | `{}` | 204 |

- **Start** happens through the operation's own endpoint (§19.1). Server order: session → role
  (native) → `mp` session → the device is `sign_alg = 2` (`403 hardware_key_required`) and attested,
  not sign-in only (crypto §26.11, D84: `403 attestation_required`) → not under revocation (`403 device_under_revocation`) → DO → `AK`
  (counts as an `AuthKey` failure, §1.8) → the operation's own checks as of now → open-action limits
  (`409 action_pending`) → row, alert (high priority), account event `action_started`, audit, WebSocket
  nudge `actions`. **The mode is decided in the transaction that writes the row** (IP-9 review M1,
  D94): the start settles the account first (a due `key_add` applies there) and refuses on an account
  that is keyed by then with `403 forbidden {reason: "keyed_account", use: "stepup"}` (no row); the
  device checks (not revoked, attested, not under revocation) are repeated after that settle. The
  keyed forms do the reverse check: a keyed step finding the account keyless answers `409
  keyless_account {use: "delayed_action"}`. `device_key` actions are not started (row 59 has no
  keyless form, D101: the device re-enrols): `400 bad_request {reason: "unsupported_kind"}`.
- **Finish** (claim kinds): the same endpoint, body as the keyed operation plus `action_id`; the row
  must be `ready`, this device the initiator, `now ≤ claim_until`, the kind match the route, and this
  device not under revocation by a senior device (`403 device_under_revocation`, D89 item 2; the row
  stays `ready` and expires at `claim_until` with `end_reason = frozen`); then
  the keyed operation's transaction runs with "step-up satisfied" replaced by "action ready", and the
  row becomes `finished` in it. Before `not_before` → `409 action_not_ready`. On an account that is
  keyed by then the claim is refused with `409 action_cancelled {reason: "superseded"}` (IP-9 review
  M1; the `key_add` that made it keyed cancelled it anyway).
- **Auto kinds** are applied by the server's job (every 60 s, and lazily on any request of the
  account), with the operation's effects, audit `action_applied`, event, normal push. Applying a
  `key_add` also cancels every other open action of the account except a device `revoke`
  (`end_reason = key_added`, audit and event `action_cancelled` each, one high-priority push, event
  `actions_cancelled_key_added` "Password Vault: account changes cancelled", whose text lists them;
  D89 item 3 and addendum, crypto §26.3). A `key_add` whose initiator is under revocation by a senior
  device stays `pending` past `not_before` until that revoke ends: superseded with the revoked
  device's actions when it applies, applied at the next settle when it is cancelled (crypto §26.3
  "A frozen initiator's key add waits"). Due actions are settled before claim-window expiries, so a
  revoke applied in the same pass ends the revoked device's claims `superseded`, not `frozen`. An auto
  action other than a device `revoke` that is found open on a keyed account when due ends
  `superseded` (`end_reason = superseded`) without effect (IP-9 review M1). A `device_key` action
  (none is started, see Start) also ends `superseded` without effect: its apply would not do the
  §4.10a swap (IP-9 review INFO). Applying a `key_add` also voids the account's open approvals
  (§19.3, IP-9 review M3) and ends its open `key_add` ceremonies (they expire at once; D105 (a)).
- **Cancel**: `POST /v1/actions/{id}/cancel`, `Idempotency-Key` required. Order: session → native role
  → `sign_alg = 2`, attested (D84) → not under revocation (`403 device_under_revocation`) → DO(0x0D, `target` = `action_id`) → approval signature or `AK` → seniority
  (crypto §26.3.2: the initiator, or a device enrolled strictly before it, also when the action
  targets the cancelling device, D89 item 1; else `403 not_senior`) → row `pending`/`ready` (`409 action_cancelled`
  otherwise, no side effects) → `cancelled`, `ended_by_device`, high-priority push "Account change
  cancelled by <device>", event, audit. The device checks (not revoked, attested, not under
  revocation, the same approval key the signature was checked with) are repeated inside the write
  transaction, after the lazy settle (orchestrator, D89 round 2). The UI then suggests what the alert implies: revoke the
  initiating device, change the `MP` (itself delayed), or add a security key.
- **Reminder** push 1 h before `not_before`, once, only while `pending` (`delayed_actions.reminder_sent_at`);
  with a delay under 1 h it is queued at the first settle after the start. Its text, "Password Vault:
  account change soon", names the kind, the target's name and the real time: "It takes effect at
  <UTC time> unless cancelled." (D100 F6).
- **Rate limits** (§1.8): action starts per **device** 20 / 24 h (`429`), with an account-wide alert band
  only (never a block, CR-18): starts per account alert at 10 / 24 h, then 50, 100, … (§1.8 "Alert
  bands"), counted in the start's write transaction whatever the device; the band alert is the
  high-priority, always-on push `action_flood` "Password Vault: many account changes started" with the
  count (D97 follow-up). Cancels per session as other device-ops. A senior device's start
  supersedes a junior one's open action on the same `(kind, target)` (crypto §26.3).

### 19.3 Approvals (new devices, web sign-ins)

```jsonc
"approval": { "approval_id": "<id>", "kind": "enrol" | "web_login",
              "device": {"name": "…", "platform": "…", "fingerprint": "1a2b 3c4d 5e6f 7a8b"},
              "peer": "<node name or source address>", "created_at": 0, "expires_at": 0,
              "state": "waiting" | "approved" | "denied" | "expired" | "used",
              // approver views only (row 62 and the sync view), IP-9 weakness 4 (D97):
              "viewer_peer": "<the listing device's own node name and address>",
              "same_peer": true | false, "peer_known": true | false }
```

**Peer comparison against live phishing relays** (IP-9 weakness 4, D97; crypto §26.4). A phishing
page that relays the owner's master password to the server makes the server create an approval from
the **relay's** node, and the code typed on the owner's device is the one the page shows. The list
(row 62) and the sync view's `approvals` (§19.2) therefore add, per approval, what the server saw
for the request compared with the request that lists it: `viewer_peer` (the approver's own peer,
same format as `peer`), `same_peer` (the approval was created from the same node, gate `tailscale`,
or address, gate `none`, as the listing request: the `peer_key` of data-model §20.5) and
`peer_known` (another live, not revoked device of the account was enrolled from or last seen on
that node: `devices.enrolled_node` / `last_seen_node`). The approval screen shows `peer` and
`viewer_peer` together and, unless `same_peer` or `peer_known` is true, the warning
`APPROVAL_PEER_WARNING` (pvault-core) in the danger style; a server that sends neither flag counts as
"unknown". Nothing is refused on these flags: a new device on a new node is the normal case of an
enrolment, and the typed code with the device fingerprint stays the check (who can approve what is
unchanged). The creator's own `{approval}` (row 3, §19.1) is unchanged.

| # | Method | Path | Auth | Role | Request | Response |
|---|---|---|---|---|---|---|
| 62 | GET | `/v1/approvals` | S | N (hardware) | — | waiting approvals (never `code`) |
| 63 | POST | `/v1/approvals/{id}/approve` | S + DO(0x0C) + (approval sig or AK) | N (hardware) | `{code}` | 204 |
| 64 | POST | `/v1/approvals/{id}/deny` | S + DO(0x0E) | N (hardware) | `{}` | 204 |
| 65 | GET | `/v1/approvals/{id}/state` | G (id + the challenge it was issued with, header `Pvault-Approval-Challenge`) | the requesting device | — | `{state}` (polled by the new side every 2 s, or a WebSocket once it has a session) |

- The approval row is created by `enrol/begin` or the web's first `auth/login` (§19.1), both only after a
  verified `AuthKey`, bound to
  `(account, device_id, sign_pk, challenge)`. TTL 10 min. The code is returned once, to the creator.
- **Approve** order: session → native, `sign_alg = 2`, attested (not sign-in only, D84) → not under revocation (`403 device_under_revocation`, crypto §26.3.2) → DO(0x0C, `target` = `approval_id`) →
  approval signature or `AK` → the account is still keyless (`410 approval_expired {reason:
  "key_added"}`, and the approval becomes `expired`; IP-9 review M3, D94) → state `waiting` (`410
  approval_expired` / `403 approval_denied`) →
  constant-time code check: wrong → `422 approval_code_invalid`, the approval's count + 1 (third wrong
  code → `denied`, push), the session's device-op failure count + 1 → right: `approved`,
  `approved_by`, audit `approval_granted`, nudge. The device checks (not revoked, attested, not
  under revocation, the same approval key the signature was checked with) and the mode are repeated
  inside the write transaction after the lazy settle, as for cancel (IP-9 review L1).
- **Deny**: any attested native device not under revocation, no factor beyond the session (a click may deny); `denied`, push
  "Sign-in denied on <device>", audit. A device under revocation can't (crypto §26.3.2).
- **Use**: `enrol/finish` or `auth/login` with `approval_id`; the approval must be `approved`, bound
  to the same device, `sign_pk` and challenge, unexpired, and the account still keyless (settled
  first; else `410 approval_expired {reason: "key_added"}`); it becomes `used` in the session-creating
  transaction. **Approvals are void once the account is keyed** (IP-9 review M3, D94): applying a
  `key_add` sets the account's `waiting` and `approved` approvals `expired`; a keyed sign-in or
  enrolment needs a security key.
- **Rate limits**: approvals created per `(account, peer)` 5 / 15 min (`429`); per account only an
  **alert** band (10 / 24 h, then 50, 100, …, §1.8), never a block (CR-18, TM-R52: an account-wide
  block would let anyone past the gate stop the owner's enrolments); the band alert is the
  high-priority push `approval_flood` "Password Vault: many device approvals requested" with the
  count (IP-9 review L5). Creation needs a verified
  `AuthKey`, so a flood also costs Argon2id under the `AuthKey` limits; every creation pushes (normal). Wrong codes count as WebAuthn failures do
  (§1.8 row, `(account, peer)`), on the approving session.

Endpoint rows 60–69 (rows 66–69 below) are added to §8. Device-op codes (crypto §8.1, extended):
approve 0x0C, action cancel 0x0D, approval deny 0x0E, approval key 0x0F, re-anchor 0x10, attest 0x11. New
step-up purpose `approval_key` (§4.9 table; migration adds it to `ceremonies.purpose`).

| # | Method | Path | Auth | Role | Request | Response |
|---|---|---|---|---|---|---|
| 66 | POST | `/v1/devices/{id}/approval-key` | S(mp) + AK + DO(0x0F); keyed: SU(**approval_key**), a new step-up purpose (target = own device id) so a `device_key` touch can't be spent here; keyless: delayed `approval_key` | N (own device) | `{approval_pk, approval_key_sig, approval_key_device_sig, auth_key, attestation?}` | 202 / device. D92 Q-A: the new approval key's evidence carries this request's `op` challenge; an Android `attestation` carries the approval key's chain only when the device is already attested (its `DeviceSignKP` is not registered here, so no device chain is asked for); an unattested Android device attests first through row 69. On keyed accounts too the device's key must be hardware-declared P-256 (`403 hardware_key_required` otherwise, as on keyless accounts; IP-9 review L3, D94). The mode (keyed: step-up; keyless: delayed action) is decided again inside the write transaction after the lazy settle; if it changed since the request was routed: `403 forbidden {reason: "keyed_account", use: "stepup"}` or `409 keyless_account {use: "delayed_action"}` (IP-9 review M1) |
| 68 | POST | `/v1/attestation/tpm/begin` | G + context: an unused or reserved `enrol`/`signup`/`recover` challenge of this device, or an unused `op` challenge of this device, which counts **only** with a session of that device in the same request (D90; without one it is refused like an unknown context, `401 signature_invalid`) | N (linux, windows) | `{account_id, device_id, context_challenge, ek_cert, ek_pub, ak_public}` | `{attestation_id, credential_blob, encrypted_secret, attestation_challenge, expires_at}` (crypto §26.11; 5 min; the AK's public area is checked here; the context isn't consumed here). **Framing (D100 F4):** `credential_blob` and `encrypted_secret` are base64url of the marshalled `TPM2B_ID_OBJECT` and `TPM2B_ENCRYPTED_SECRET` exactly as TCG `TPM2_MakeCredential` produces them (a big-endian 2-byte size, then the contents). The client unmarshals each once, refuses one whose size prefix isn't the remaining length, and passes the contents to `TPM2_ActivateCredential` |
| 69 | POST | `/v1/devices/{id}/attest` (also turns a sign-in-only device into an approver, D84) | S(mp) + AK + DO(0x11) | N (own device) | `{auth_key, attestation, device_key?}` | device (`attested`), with the keyless facts `attested`, `attestation_format`, `attestation_revocation`, `ek_allowlisted`, `approval_key` (whether the server holds an approval key for it) and, when it holds one, `approval_pk_sha256`: base64url SHA-256 of that key's 65-byte public key (D99; row 66's device reply carries the same fields), so a device can tell whether its stored approval key is the registered one (crypto §26.5.1). **Keyed accounts**: a swap (`device_key` present) also needs SU(**device_key**) for this device, as row 59, checked and spent in the write transaction; without it `403 stepup_required {purpose: "device_key"}` and the key stays (IP-9 review L8, D94; keyless accounts swap with `AuthKey` and the evidence, as before). D92 Q-A, Android: evidence is always for a key **made with this request's `op` challenge**. An Android device whose `DeviceSignKP` has no such chain sends `device_key {sign_alg: 2, sign_pk, key_sig}`: a fresh P-256 key made with the challenge, `key_sig` its `device-key-change` signature (crypto §25, as row 59), and the current key's device-op signature over the whole body is the handover. Refused (`400 bad_request`, `details.field = "device_key"`) on another platform, another algorithm or an already attested device. The whole row, with or without `device_key`, refuses a device frozen by a senior device's open revoke with `403 device_under_revocation` (crypto §26.3.2: a frozen device starts and finishes nothing; D93). A client whose request got no HTTP answer treats the old key in `GET /v1/devices` as final only once the request's `op` challenge window (60 s, plus a margin) has passed; until then both keys are kept (IP-6 review M2). In one transaction: the evidence is verified for the new key, then the §4.10a swap (other sessions ended, ceremonies dropped, audit `device_key_changed`, account event, Pushover "… key replaced by an attested key"), the device's approval key is dropped (register a fresh one, row 66) and the device is `attested`. Without `device_key` an Android chain must still carry this request's challenge, so only a key made for this request can be attested. D90: with TPM evidence, the activation's context is **re-checked at finish**: it must still be an unused `op` challenge of this account and device (its own 60 s TTL isn't applied again; the activation's 5 min bound it), and it is burnt in the same transaction, so a context serves one attestation; otherwise `422 attestation_invalid {reason: "tpm_context"}`. Row 66 with TPM evidence does the same. The context is a separate `op` challenge, never the request's own `DO` challenge |
| 67 | POST | `/v1/account/reanchor` | S(mp) + AK + DO(0x10, `target` = `vault_id`) | N | `{auth_key, vault_id, action_id?}` | keyless only: 202 `{action}` at start; `200` at finish = the re-anchor is recorded for that vault, as the keyed `reanchor` step-up is (§5.2) |
| 71 | POST | `/v1/attestation/challenge` | G; throttled as `enrol/begin` (per node, §1.8) | N | `{account_id, device_id, purpose: "enrol" \| "signup" \| "recover"}` | `{challenge, expires_at}` (32 B base64url, 10 min, single use) |

**Row 71: the challenge before the keys (D92 Q-A; IP-6 round 2, choice made, to confirm).** An Android
key's attestation is fixed when the key is generated (`setAttestationChallenge`), so a device that
attests at enrolment, sign-up or recovery needs the request's challenge **before** it makes
`DeviceSignKP` and `ApprovalSignKP`. Row 71 gives it, as an additive step in front of the unchanged
flows:
- The server stores `(challenge, account_id, device_id, purpose)` and learns nothing else; nothing about
  the account is checked or revealed (an unknown account gets a challenge as well, which no flow will
  take). Expired rows are swept with the other challenges.
- `signup/begin`, `enrol/begin` and `recover/start` (start, not the claim) take it as
  `attest_challenge`. It must exist, be unused, unexpired and of the same account, device and purpose;
  it is spent either way, in a transaction of its own that commits before the flow's (so a request that
  fails later, or a mismatch, still burns it; IP-6 review L2). A mismatch is `400 bad_request`,
  `details.field = "attest_challenge"`; it comes after the request's authentication (`AuthKey`, setup
  token) and reveals nothing about the account, since a challenge for an unknown account passes this
  check as well.
- `signup/begin` and `enrol/begin` then use it as the flow's challenge (returned as `challenge`, with
  the flow's usual TTL from now), so the evidence at `signup/finish` / `enrol/finish` verifies under
  crypto §26.11 check 5 unchanged. A keyless `enrol/begin` reserves it for the approval as before.
- `recover/start` keeps it on the recovery (`recoveries.attest_challenge`): the device and its key are
  fixed at the start, but the `recover` challenge only comes with the claim, 24 h later. At
  `recover/finish` the `DeviceSignKP` chain is checked against the kept value and the
  `ApprovalSignKP` chain (made after the claim) against the claim's challenge.
- Clients that don't attest (extension, web, current desktop) never call row 71 and send no
  `attest_challenge`; their flows are unchanged.
- A keyed `enrol/finish` (ceremony) also records optional `attestation` and approval-key fields when
  sent (crypto §26.11: optional on keyed accounts), checked as on a keyless account. An approval key
  needs a hardware-declared device key (`sign_alg` P-256): with a software key it is
  `403 hardware_key_required` (D93, IP-6 review L3).
- Android phones enrolled before this (Phase 8, test phones) re-enrol, or attest through row 69 with
  `device_key`.

### 19.4 What the server learns

Approval starts and results (device names, platforms, peers, times), delayed-action kinds, targets and
timing, which devices approve and cancel. Nothing secret: codes are stored hashed and expire in 10 min.

### 19.5 Evidence events (orchestrator decisions 2026-11-25, owner to confirm)

A keyless downgrade (row 23, last key), a keyed key removal (row 23, `key_remove`; IP-9 weakness 3,
D97) and a keyed `policy` step-up write (row 26) record an **evidence event**: the step-up WebAuthn assertion that authorised it, stored verbatim when the
step-up was verified, with the nonce its challenge was derived from (crypto §8.2). The answer of those
requests carries its `event_id` (16 B, base64url), which a signed `account_policy` record cites in
`loosened_by_action`, or for a removal in the key entry's `removed_evidence` (data-model §20.1). A bound key add (§4.11) records a `key_add` event: the
`key_add` step-up assertion, its nonce, `target` = the new credential id, and in `assertion` also
`registration: {client_data_json, attestation_object}` as the registration sent them; its `event_id`
is the new entry's `evidence` in the signed key list (migration 0013). Other devices verify the assertion locally against the key
they already know; the server only stores and returns it.

| # | Method | Path | Auth | Role | Request | Response |
|---|---|---|---|---|---|---|
| 70 | GET | `/v1/account/events/{event_id}` | S (own account) | N (as `GET /v1/audit`) | — | `{event_id, kind: "keyless_downgrade" \| "policy_step_up" \| "key_add" \| "key_remove", target, at, device_id, purpose, nonce, assertion: {credential_id, authenticator_data, client_data_json, signature, registration?: {client_data_json, attestation_object}}}` (all bytes base64url); unknown, another account's or pruned → `404 not_found` |
| 70a | GET | `/v1/account/events?kind=&target=` | S (own account) | N | `kind` = `key_remove` \| `keyless_downgrade`, `target` = a credential id (base64url, 1–1023 B) | `{event_ids: [...]}`: the account's events of that kind for that credential, newest first, at most 16 (D97 review F2); a client refuses a longer list (D101, review L2). Another `kind` or a bad `target` → `400 bad_request` (`details.field`) |

- Kept **180 days** (the re-anchor window; nothing else sets a retention for this evidence), pruned by
  the daily audit maintenance job.
- **Finding a removal's event** (row 70a, D97 review F2): a native device whose backfill finds a key
  gone from the server's list while its vetted key list still holds it active looks up the key's
  `key_remove` events, verifies each (row 70, data-model §20.1) and writes the first that verifies as
  the entry's `removed_evidence`. So a removal made by a client that doesn't write the key list (the
  apps) is proven to the other devices too, instead of alerting "removed without proof". The ids are
  server data like everything here: nothing is trusted that doesn't verify.
- A step-up record that came from no ceremony (none exists in production) records no event and the
  answer has no `event_id`.

**Derived step-up challenges.** Every step-up ceremony (`stepup/begin`, all purposes) issues
`challenge = SHA-256("pvault/v1/stepup-challenge"\0 ‖ nonce (32) ‖ purpose name (u32 len ‖ UTF-8) ‖
target (u32 len ‖ bytes) ‖ account_id ‖ device_id)` (crypto §8.2) instead of a plain random one; the
32-byte nonce is stored with the ceremony and then with the step-up record. Server-side verification
is unchanged: (session, purpose, target), single use. Clients recompute the challenge from
`ceremony.stepup_nonce` before the touch and refuse a mismatch (§4.9, IP-9 weakness 1, D97; this
replaces "keyed clients only pass the challenge through").

**Events are bound to their change** (IP-9 weakness 2, D97). Every event carries the `target` of
the change it authorised, and a device accepts it only for that change (data-model §20.1): a
`policy_step_up` only for the record whose `params_hash` is its target, a `keyless_downgrade` only for
the record that removes its target key, a `key_remove` only for the removal of its target key, a
`key_add` only for the entry of its target key. An event without a target proves nothing.

## 20. Accepted authenticators via FIDO MDS3 (D77, owner 2026-11-25)

Status: **spec, not built**. Replaces §2 rule 3's pinned YubiKey allowlist as the default
(`webauthn.authenticators = "mds_l1"`, install-policy §3.1 option 2). Sources: research report of
2026-11-25 (`docs/spec/research/fido-mds3.md`), FIDO MDS v3.1 PS 2025-05-21 and Metadata Statement
v3.1 PS 2025-05-21, WebAuthn L3 (W3C Recommendation 2026-08-25), `webauthn-rs` 0.6.2 sources.

### 20.1 Criteria

A registration (`signup_register`, `key_add`, keyless `key_add`) is accepted only if **all** hold, else
`422 webauthn_failed` with the `details.reason` shown:

| # | Check | Reason |
|---|---|---|
| 1 | The attestation format is `packed` or `tpm` and the statement verifies; the attestation chain ends in one of the `attestationRootCertificates` of the MDS entry **for the credential's AAGUID** (the crate's AAGUID-to-CA binding, `AttestationUntrustedAaguid`); not `self`/`none` (the crate refuses them when a CA list is set) | `not_allowed_authenticator` |
| 2 | The entry is FIDO certified **L1 or higher**: its status reports contain `FIDO_CERTIFIED_L1`, `L1plus`, `L2`, `L2plus`, `L3` or `L3plus` (`mds_l2`: `L2` or higher). The legacy bare `FIDO_CERTIFIED` does **not** count (MDS v3.1: L1 "is the more strict successor"; 1 of 372 FIDO2 entries on 2026-11-25 has only it) | `not_certified` |
| 3 | **No** report in the entry's history is `USER_VERIFICATION_BYPASS`, `ATTESTATION_KEY_COMPROMISE`, `USER_KEY_REMOTE_COMPROMISE`, `USER_KEY_PHYSICAL_COMPROMISE` or `REVOKED`, whatever its date or `authenticatorVersion` (the server can't learn the key's firmware version from the attestation, so a later `UPDATE_AVAILABLE` doesn't clear it; 1 of 372 entries is affected today) | `compromised_model` |
| 4 | UV-capable: some combination in `userVerificationDetails` contains a method other than `none` and `presence_internal`, **and** `authenticatorGetInfo.options` has `clientPin` or `uv` present (presence, not value: a factory-new key reports `clientPin: false`); and the ceremony's UV flag is set (D52, unchanged) | `uv_missing` |
| 5 | Not backup-eligible: `multiDeviceCredentialSupport` absent or `unsupported`; and the response's BE flag 0 (the crate's `reject_synchronised_authenticators`, unchanged) | `synced_credential` |
| 6 | Hardware: `keyProtection` contains `hardware` or `secure_element` (excludes software authenticators, 24 entries today) | `not_allowed_authenticator` |
| 7 | `authenticators = "yubikey"` only: the AAGUID is in D58's allowlist as well | `not_allowed_authenticator` |

On 2026-11-25's BLOB (`no` 303) rules 1–6 accept **256** FIDO2 models with `mds_l1` and **110** with
`mds_l2` (measured by the implementation on 2026-11-25 with rule 4 as written: `authenticatorGetInfo`
must exist and list `clientPin` or `uv`; an earlier estimate said 268 / 111); every YubiKey 5 entry outside the "Preview" builds passes both (they list `FIDO_CERTIFIED_L1`
or `L2`). The stored key row records the AAGUID, the MDS description (the `model` of §4.11), the
highest certification level and the BLOB `no` it was checked against.

**Stricter options** (install-policy §3.1): `mds_l2`; `yubikey` (MDS rules plus D58's AAGUID list).
**Looser options:** none (owner 2026-11-25: no "any key, no attestation" mode).

### 20.2 Fetching, verifying, caching

- **Source.** `webauthn.mds_url`, default `https://mds.fidoalliance.org/` (`mds3.fidoalliance.org`
  redirects there). Fetched by the server over the existing outbound path (like HIBP and Pushover),
  following one redirect only over HTTPS and only to the configured URL's own host or to
  `mds.fidoalliance.org` (IP-9 review M2, D94; anything else is a fetch failure), conditional on the
  stored ETag, every `webauthn.mds_refresh` (default 24 h; FIDO suggests about
  monthly, a daily conditional GET costs nothing when unchanged), and at start when the cache is older
  than that.
- **Verification** (MDS v3.1 §3.2), all before anything is used; a failure keeps the previous BLOB and
  alerts once per day:
  1. JWS `alg` from a fixed allowlist (**RS256, ES256, ES384**) that must match the leaf
     certificate's key type (RSA / P-256 / P-384); `none`, `HS*`, `PS*` and anything else are refused;
     only `x5c` is used (`jwk`, `jku` and `x5u` are never read); the signature is verified over the exact
     `header.payload` bytes as received (base64url without padding) and the payload is parsed only
     after that (orchestrator decision 2026-11-25, owner to confirm);
  2. the chain ends at a compiled-in root: **GlobalSign Root R46** (the root FIDO documents), or
     **GlobalSign Root CA - R3** via the cross-certificate (both accepted, as `fido-mds` does); roots
     are pinned by SHA-256 of their DER in `crates/pvault-server/src/webauthn/mds_roots/`;
     **the signer is pinned too** (IP-9 review M2, D94): the leaf's subject has a common name and
     every common name is `mds.fidoalliance.org` (case-insensitive), and its `subjectAltName` lists the
     DNS name `mds.fidoalliance.org`; any other leaf (another customer's certificate from the same
     GlobalSign CAs) is refused (`signer`) before the payload is read. The issuing intermediate is not
     pinned: it is year-named ("GlobalSign GCC R46 EV TLS CA 2025") and changes when GlobalSign rolls
     it, so the chain to the pinned roots, the CRLs and the leaf name are what bind the BLOB to FIDO;
  3. **revocation**: every certificate of the signing chain is checked against its CRL (the
     distribution points in the certificates, fetched over http, signature-verified, cached until
     their `nextUpdate`); a revoked certificate rejects the BLOB; an unreachable CRL keeps the previous
     BLOB and alerts after 7 days without a valid CRL. None of the crates in use checks CRLs (research
     §5), so the server does it, with `x509-cert`/`der` and the verification code of `crypto-glue`
     (the crate `webauthn-rs-core` verifies attestation chains with; no new primitive);
  4. `no` **strictly greater** than the cached `no` (equal = unchanged, lower = rollback, refused with
     an alert); `nextUpdate` recorded. The comparison is made again inside the write transaction that
     stores the BLOB (another writer, the job or `pvault-admin mds import`/`fetch`, may have stored a
     newer one since; IP-9 review L6). With the signer pinned (step 2), only FIDO's own key can raise
     the cached `no`: a BLOB with a forged huge `no` signed by any other certificate is refused before
     its `no` is looked at, so it can't lock out the genuine BLOBs that follow.
- **Parsing.** Not `fido_mds::FidoMds` (research §5: it drops reports with the same `effectiveDate`,
  matches `gte` against any historical report, has no `FIPS140_*` statuses and no `#[serde(other)]`,
  so a FIPS status could fail the whole BLOB). The server verifies the JWS itself with `crypto-glue`'s
  X.509 and RS256/ES256/ES384 verification (already in the tree through `webauthn-rs-core`;
  `compact_jwt` is not in the dependency tree; orchestrator decision 2026-11-25, owner to confirm) and
  parses the payload into its own `serde` structs for the fields
  §20.1 needs, with unknown `status` strings kept as `Other(String)` (never a parse failure) and the
  status reports kept as a list in BLOB order. The CA list is built with
  `webauthn_attestation_ca::AttestationCaListBuilder::insert_device_der(der, aaguid, desc, alt_desc)`
  from the accepted entries only. `deny.toml`'s D57 exception covers these crates (same tree).
- **Cache.** The verified BLOB (raw JWT, ~11 MB), its `no`, `nextUpdate`, ETag and fetch time in
  data-model §20.4; the derived CA list in memory, rebuilt on each new BLOB.
- **Stale data** (never a fallback to built-in data). Past `nextUpdate` + 30 days the server keeps using the cached BLOB (registrations
  stay possible) and alerts weekly "FIDO metadata is stale: new compromise reports aren't being seen".
- **No bundled snapshot** (owner, D86). Builds and images, public or private, contain no MDS data.
  Every server downloads the BLOB itself at install (`setup.sh` runs `pvault-admin mds fetch`, with
  the verification above) and keeps it fresh as described.
- **Licence** (owner, D86). Every BLOB carries FIDO's legal header ("Retrieval and use of this BLOB
  indicates acceptance of the appropriate agreement…", https://fidoalliance.org/metadata/metadata-legal-terms/).
  The installer shows the terms and the admin must accept them (`[policy.webauthn] mds_terms_accepted
  = true`) before any download. The owner accepts them for their own server.
- **No MDS data on a server** (no internet at install, terms not accepted, or no verified BLOB yet).
  The admin must choose explicitly in the installer (`[policy.webauthn] without_mds`); nothing is
  assumed:
  - `yubikey`: registrations use D58's pinned Yubico roots and AAGUID list (the `yubikey` option of
    §20.1 without the MDS rules; the list is in the source code, not MDS data);
  - `refuse`: every security-key registration answers `503 mds_unavailable` until a verified BLOB is
    present.

  A `server.toml` **without** a `[policy]` table (legacy, written before install policies) behaves as
  `yubikey` and never fetches by itself (fetching needs the terms accepted at install). A `[policy]`
  table with neither `without_mds` nor a verified BLOB **fails the start** with "choose
  without_mds" (orchestrator decision Q5, 2026-11-25, owner to confirm).

  Keyless accounts don't depend on MDS (they have no keys) and are unaffected. A BLOB can be brought
  in later with `pvault-admin mds import FILE` (same verification, CRLs supplied with `--crl FILE…`).
  Once a verified BLOB exists, `without_mds` no longer applies.

### 20.3 Existing keys and later status changes

- **Existing YubiKey-only accounts**: nothing changes for them. Their credentials stay valid and keep
  working; §20.1 applies at **registration** only. The D58 allowlist stays in the code as the
  `yubikey` option. Their stored rows get `model`, level and `mds_no` filled from the first verified
  BLOB (a migration fills what it can; nothing is refused).
- **A registered key's model gets a compromise or `REVOKED` report later** (Q5): the server checks every
  registered credential's AAGUID against each new BLOB. A hit sets `webauthn_credentials.mds_flag`,
  pushes at high priority "Security key <nickname> (<model>): FIDO reports <status>. Replace it.",
  and every native client shows a banner on the key list. By default the key keeps working (blocking
  could lock out an account with one or two keys); with `webauthn.mds_block_compromised_existing =
  true` assertions by a flagged key are refused (`not_allowed_authenticator`) **except** step-ups with
  purpose `key_add` or `key_remove` (for any key, so an account whose keys are all of the flagged model,
  the usual two-of-the-same case, can still add a replacement and then remove the flagged ones;
  §4.11's "another key" rule is unchanged). Web sign-in with a flagged key is refused in that mode, so
  the installer warns that blocking needs a second, different-model key or a native app at hand. (Owner, D83 Q5; the switch is
  `[policy.webauthn] mds_block_compromised_existing` in `server.toml`, default `false`.)
- **The installer's choice of `yubikey`/`mds_l2` later**: tightening applies to new registrations;
  existing keys that don't meet it are flagged (`keys_below_authenticator_policy`, banner), not refused.

### 20.4 Wire changes

- `GET /v1/security-keys` items gain `cert_level` (`L1` … `L3plus`), `mds_no`, `flag` (`null` or the
  status string), and `public_key`: the credential's COSE_Key (CTAP2 canonical CBOR), base64url (owner
  2026-11-25, signed key list). Clients use it only to compare with their signed `security_keys` map
  and in the one-time backfill, never as a trust anchor.
- `GET /v1/meta` `policy.authenticators` (install-policy §4) and `mds: {no, next_update, stale: bool}`.
- §2 rule 3 is superseded where it says "Yubico's attestation roots pinned … no FIDO MDS dependency":
  the D58 roots remain only for `yubikey`.

## 21. Gate modes and the server pin (D78, owner 2026-11-25)

Status: **spec, not built**. The server becomes VPN-agnostic. Gate 2's Tailscale whois becomes the
optional `tailscale` gate mode (the default, unchanged behaviour); `none` leaves network admission to
the admin. The pin in clients becomes optional. Install-policy §3.11.

### 21.1 `gate.mode`

| | `tailscale` (default) | `none` |
|---|---|---|
| Gate 1 (proxy allowlist) | Caddy `remote_ip` from `clients.conf` (§1.2a) | optional: the admin's proxy rules; `setup.sh` can render `remote_ip` from `gate.sources` |
| Gate 2 (server) | whois via `pvault-whois`, login ∈ `gate.tailscale.logins`, untagged, not self, `node_stable_id` ∈ `clients.conf` (§1.2) | the request came through the trusted proxy socket (below) **and**, if `gate.sources` is non-empty, the peer address is inside one of its CIDRs; else `403 gate_denied` |
| Peer identity (`peer_key`) for sessions, rate limits, audit | `node_stable_id` (+ `node_name`) | the peer address: IPv4 exact, IPv6 its /64 (rate limits and `prefix` binding) |
| `pvault-whois` and group `tailscale-api` | required | not installed (`setup.sh` removes the unit on a switch, keeps the user) |
| `/readyz` | asks the shim about `self_ip` | no whois check |

**Rebinding (owner: "session and rate-limit binding moves from the Tailscale node to device id /
source IP").**

- **Sessions** stay bound to their device by construction (5-minute tokens refreshed only with the
  device's signature, §4.8). The node binding of §4.7 becomes `sessions.peer_binding`: `node`
  (`tailscale`, unchanged), `exact`, `prefix` (default for `none`: IPv4 /32, IPv6 /64), or `off` ⚠. A
  request from another peer → `401 session_node_mismatch` (unchanged code, renamed meaning "peer"), and
  the client signs in again (quick unlock on native, which needs no MP). `prefix` is the default
  because mobile clients on a VPN keep their tunnel address but clients reaching the server any other
  way change address with the network. Owner confirmed (D86).
- **Rate limits** (§1.8): every "per node" key becomes "per peer" (`peer_key`). Unchanged principle:
  unauthenticated failures block per `(account, peer)`, never account-wide (CR-18). With `none` and no
  `gate.sources`, an attacker can rotate addresses: the per-account **alert** counts still fire, the
  Argon2id cap (4 concurrent, 1 per peer) still holds, and the installer warns (⚠) that the
  per-`(account, peer)` blocks are only as good as the peer address.
- **`clients.conf`** is the device list of the `tailscale` gate only. With `none` there is no device
  list at the network layer: **device enrolment** (MP + key or approval) is the only device
  authorisation, as it already is the vault's own. `setup.sh --add-client` refuses with gate `none` and
  points to `gate.sources`.
- **Audit and alerts** name the peer address (and the node name with `tailscale`).

### 21.2 Trusting the reverse proxy

The server trusts a peer address only in `X-Pvault-Peer` (exactly one, a bare IPv4 or IPv6), and only
on a connection to `server.sock` whose peer uid/gid (`SO_PEERCRED`) is the configured proxy group
(`listen.caddy_gid`, today Caddy's): unchanged from §1.1/§1.2. `X-Forwarded-For`, `Forwarded` and
`X-Real-IP` are ignored for identity in every mode. With `tailscale` the address must be in the tailnet
ranges; with `none` any address is accepted (the admin's proxy decides). The proxy **must** set (not
append) the header from the connection's own remote address; a proxy behind another proxy must have
the outer one's address configured as trusted in the **proxy**, never in the server. `setup.sh`
renders the Caddy snippet for both modes (`header_up X-Pvault-Peer {http.request.remote.host}`);
other proxies are documented (`docs/SELF-HOSTING.md`), with nginx's `proxy_set_header X-Pvault-Peer
$remote_addr;` and a unix-socket upstream. Caddy's admin API precondition (§1.1, TM-R38) holds in
every mode.

### 21.3 The server pin (TM-R34 revised)

The profile's `PVAULT_SERVER_IPV4` / `PVAULT_SERVER_IPV6` (§2 "Values come from the build-time
deployment profile") become optional:

| Profile | Native clients connect to | Identity check | Route check (`PVAULT_ROUTE_CHECK`) |
|---|---|---|---|
| one or both addresses set (default) | only those addresses, SNI/`Host` = the host name, DNS never asked (unchanged) | Web PKI for the host name + the address | `tailscale` (unchanged: Linux `SO_BINDTODEVICE tailscale0`, mobile VPN-route checks of §16); `vpn:<iface>` = bind / check that interface (Linux `SO_BINDTODEVICE <iface>`, e.g. `wg0`; mobile: the same VPN checks, which are interface-agnostic); `none` |
| both empty ⚠ | the host name through the OS resolver | Web PKI only (normal TLS) | `none` only (there is no address to check a route for) |

- Still compiled in, never runtime-configurable, failing closed (TM-R34's invariant): what becomes
  optional is **whether** addresses are pinned, not **who** decides.
- Profile rules (orchestrator decision 2026-11-25, IP-1 Q4, owner to confirm):
  - `PVAULT_SERVER_HOST` stays required; `PVAULT_SERVER_IPV4` and `PVAULT_SERVER_IPV6` are each
    optional.
  - The Tailscale-range check applies only with `PVAULT_ROUTE_CHECK = tailscale` (the default).
  - `vpn:<interface>` accepts any unicast address; the interface name is 1–15 characters of
    `[A-Za-z0-9_.-]`.
  - With no address the build fails unless `PVAULT_ROUTE_CHECK = none` is written out.
  - On Windows, `vpn:<interface>` binds the socket's source address to that adapter's first
    non-link-local address per family (as `tailscale` does with the Tailscale adapter).
- The **extension's** `ip` check (§2) runs only when addresses are pinned; otherwise it relies on Web
  PKI and says so in its about page.
- The installer warns when the profile has no addresses: "a DNS or certificate attacker (for example
  whoever holds your DNS provider's API token) can receive your clients' sign-ins and `AuthKey`s".
- Recommended alternatives documented in `docs/SELF-HOSTING.md`: pin a WireGuard address
  (`vpn:wg0`), or keep Tailscale.

### 21.4 Docs layout

`docs/SELF-HOSTING.md` §4 becomes "Network access", with: the gate modes (this section); `examples/`
under `docs/self-hosting/`: **`tailscale.md`** (today's §4 text moved: socket group, ACL, client
devices, `clients.conf`), **`wireguard.md`** (a WireGuard interface on the server, peers per device,
Caddy bound to the WireGuard address, `gate.mode = "none"` with `gate.sources` = the WireGuard
subnet, `PVAULT_SERVER_IPV4` = the server's WireGuard address, `PVAULT_ROUTE_CHECK = vpn:wg0`), and a
short "other VPNs / LAN only" page (`none` + sources; the warnings). Each example ends with the
`setup.sh --verify` checks for its mode.

### 21.5 Installer warning texts for `gate.mode = "none"`

- "The server will accept requests from any address your proxy forwards. Make sure only your VPN or
  LAN can reach it; the vault's own sign-in and device enrolment are then the only protection."
- With empty `gate.sources`: "Rate-limit blocks follow the source address; an attacker who can change
  addresses gets more guesses before the alerts (the master password's 80 bits are the defence)."

## 22. Merge rows and IPC for the authenticator and passkeys (Phase AP, D111, owner 2026-12-18)

Additions to §5.5:

| Field / case | Rule |
|---|---|
| A `passkeys`/`passkey_secrets` element deleted on one side, changed (label, `last_used_at`) on the other | the delete wins on both lists |
| `PasskeySecret.last_used_at` | `max` |
| `PasskeyRef.label` changed on both sides | the newer side's label (overview `updated_at`, remote on a tie), no conflict copy (D111 follow-up, owner 2026-12-19) |
| `details.otp` changed on both sides with a different `secret` (one side replaced the code, the other stepped the old HOTP counter) | the `otp` is one field: the "same field" row (remote wins; the conflict copy holds no HOTP `otp`, D112); `counter` takes `max` only when both sides hold the same `secret` (AP final review L6, 2026-12-19) |
| Any conflict copy of a login with passkeys or an HOTP `otp` | the copy has no `passkeys`, no `passkey_secrets`, no HOTP `otp` / `otp_kind`; a TOTP `otp` stays (D112, owner 2026-12-19; `merge_item`) |

Daemon IPC (`pvault-native` `ipc/proto.rs`, additive, owner connection only, never the tray
panel except `OtpList` without HOTP):

- `RevealField` / `CopyField` of the built-in `otp` → `bad_request` (codes only, D112): refused before
  the D24 prompt and, for a non-owner connection, without the TM-R40 touch (nothing is released). The
  FFI `reveal_field` refuses `otp` the same way (`bad_request`); the CLI's `get` / `copy` refuse it with
  a usage error naming `pvault otp`.

- `OtpList` → `[{vault, item, title, issuer, label, kind, digits, period, sensitive, code?,
  remaining?}]`: TOTP codes for every non-sensitive, non-archived, non-trashed login with `otp`; HOTP
  and D24 items without `code`. An item that doesn't decrypt is left out, not an error.
- `OtpHotpNext {item}` → the code: increments the stored `counter` (the next counter to use) in an item
  write and, once that write is committed, returns the code for the counter **before** the increment
  (the value the write used up). After a concurrent change it steps again from the merged counter (at
  most 3 attempts, so up to 3 counter values can be used for one code). Replaces the `NotImplemented`
  in `backend/items.rs`.
- `OtpAdd {item?, uri}`: adds/replaces an item's `otp` from an `otpauth://` URI (the desktop decoded the
  QR, TM-R63); replace asks for confirmation in the UI. Shape `OtpAdd {item?, vault?, uri}`: without
  `item` it makes a new login in `vault`, titled issuer, else label, else "Untitled"; without both
  it is refused `BadRequest` `vault_choice_required` (`vault` is ignored with `item`). Replies
  `ItemSaved`.
- `MigrationPreview {vault, payloads: [string]}` (vault required) / `MigrationApply {plan_id, choices}`:
  data-model §21.4. Refusal reasons in the preview are the core's codes (`md5`, `unknown_algorithm`,
  `unknown_digits`, `unknown_type`, `secret_length`, `bad_counter`, `duplicate_in_import`);
  `qr_too_complex` is the desktop's decode refusal and never reaches the daemon. `MigrationApply`
  replies `ImportApplied {created, updated, skipped}` when everything was written (conflict copies
  count as `created`). If a later commit chunk fails after earlier ones were written, the reply is an
  **error** (never `ImportApplied`) with the cause's code and `server_code`, message
  `migration_partial: created=N updated=N conflict_copies=N skipped=N; …` naming what was written.
- `PasskeyList {item}` → `[{credential_id_b64, rp_id, user_name, user_display_name?, label?, created_at,
  last_used_at?}]` (no key material); `PasskeyRename {item, credential_id, label}`;
  `PasskeyDelete {item, credential_id}` (after the UI's confirmation and D66 verification). Rename and
  delete reply `ItemSaved`. `PasskeyList` needs no re-auth (metadata only).

Web viewer (WASM `WebSession`): `otpList()` (TOTP only, read-only) and `passkeys(itemId)` (list only).
