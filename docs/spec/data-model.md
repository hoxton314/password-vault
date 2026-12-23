# Data model

Status: **Phase 0 draft, revised for owner decisions D26–D56**, 2026-11-12, then aligned with the Phase 1 core (§12). Owner of this file: the data-model/API spec writer.
Depends on [crypto.md](crypto.md) (authoritative for keys, the item record, AD, manifests, attachments),
[threat-model.md](threat-model.md) (`TM-R*`), [url-matching.md](url-matching.md) (URL entries),
[rotation-agent.md](rotation-agent.md) (rotation block). Endpoints and flows: [api.md](api.md).
Shared names as in [README.md](README.md).

Contents: 1 Encoding · 2 Item types · 3 Flags and the rotation block · 4 Vaults, folders, tags ·
5 Server schema · 6 What the server learns · 7 On-device storage · 8 OPEN · 9 Concerns · 10 Review resolution ·
11 Owner decisions applied · 12–16 implementation feedback · 17 Item icons.

---

## 1. Plaintext encoding

### 1.1 Choice: CBOR (RFC 8949) via `ciborium`

The plaintext inside each part (crypto §4.2 `payload`) is one CBOR map.

| | CBOR (`ciborium` 0.2, Apache-2.0) | JSON (`serde_json`) |
|---|---|---|
| Binary fields (passkey private keys, `AttachmentKey`, OTP secrets, SSH keys, credential ids) | native byte strings | base64 inside strings; easy to mix up encodings |
| Size inside 256 B padding buckets | smaller | ~1.3× on binary fields |
| Numbers | exact integer types | float/int ambiguity across JS/Swift/Kotlin |
| Schema notation | CDDL (RFC 8610), used below | ad hoc |
| Debuggability | needs a tool (`cbor2diag`) | readable |
| Who parses it | **only `pvault-core`** (all bindings go through it), so the tooling cost is paid once | |

Decision: **CBOR**. The wire (API) stays JSON with base64url binary (crypto §1.1); only the encrypted
payload is CBOR.

Rules:

- Map keys are short **text** strings (readable in test vectors), never integers.
- Encoding need not be canonical: hashes and signatures are computed over ciphertext (crypto §5), not
  over the plaintext. Writers emit fields in struct order; readers accept any valid CBOR map order.
- Readers **must** reject: malformed CBOR and trailing bytes, nesting deeper than 32 levels (the
  outermost map is level 1), any single part whose `len` (crypto §4.2) exceeds the payload limits in
  §5.4, duplicate map keys at any level, any CBOR tag, and simple values other than `false`, `true` and
  `null` (floats are allowed). Decoding never panics.
- Strings are UTF-8. Timestamps are `uint` milliseconds since the Unix epoch, UTC (`ms` below). Ids are
  16-byte `bstr` (§1.3).
- **NFC applies to display text only.** The core NFC-normalises on write: titles, tags, notes,
  secure-note bodies, custom-field labels and attachment names. Values typed into other systems are
  written byte for byte, never normalised: passwords, usernames, OTP and card data, custom-field values,
  URLs, and every other secret. NFC could change what is filled into a site (a password set on a site
  with a decomposed character must stay decomposed). (The `MP` is a separate case: it is NFC-normalised
  before hashing, crypto §2.2, and never stored.)

### 1.2 Versioning and forward compatibility

Every part map has:

| Key | Type | Meaning |
|---|---|---|
| `v` | uint | Schema version of this part. v1 = `1`. |
| `min_reader` | uint, optional | Lowest reader schema version that may **use** this item. Absent = `v`. |

Rules (normative, enforced in `pvault-core`):

1. **Unknown keys are preserved.** The core decodes into typed structs plus an `extra` map of unknown
   keys and writes `extra` back unchanged on every edit. A client never drops a field it doesn't know.
   This applies at every nesting level that is a map (item, URL entry, custom field, history entry …).
2. **Unknown enum values** (e.g. a new URL match mode, a new history reason) are kept verbatim and treated
   as the most restrictive meaning: an unknown match mode is **inert** (never matches, never a sibling,
   url-matching §3); an unknown OTP algorithm hides the code; an unknown history reason shows as "other".
3. **`min_reader` > the reader's version** → the item is shown read-only with "Update Password Vault to
   edit", is **never offered for autofill or passkey assertions**, and is never deleted by sync logic.
   Writers set `min_reader` only when an older reader could misbehave in a security-relevant way
   (e.g. a new field that narrows where a password may be filled).
4. **Unknown `item_type`** → listed as "Unsupported item", read-only, never filled, never deleted except by
   an explicit user action.
5. A schema change that older readers can safely ignore bumps nothing but adds keys. A change that needs
   `min_reader` bumps `v`. The record-level `fmt` byte (crypto §1) is unrelated and stays `0x01`.
6. **Field limits are checked on decode only for parts with `v ≤ 1`** (this reader's version): title
   length, tag count and length, history and attempt caps, custom-field id uniqueness. A newer part may
   have relaxed them, and it is read-only anyway (rule 3). Writers always enforce them. `v = 0` is
   refused. The structural rules of §1.1 (CBOR validity, depth, payload size, duplicate keys) apply to
   every part.
7. **Parts that need a newer reader stay read-only, byte for byte.** The core refuses to encode a part
   whose effective `min_reader` is above its version, or of an unknown `item_type` (`read_only`). Sync
   merges (api.md §5.5) keep such a record's ciphertext unchanged. An operation that must re-encrypt
   every item (a full vault key rotation, crypto §9) re-encrypts the decrypted payload bytes as they are,
   without decoding them through the model.

### 1.3 Ids and times

- All ids (`account_id`, `vault_id`, `item_id`, `device_id`, `attachment_id`, folder ids, custom-field
  ids, `attempt_id`) are **UUIDv4** (RFC 9562 §5.4) from the OS CSPRNG (`uuid` crate, `v4` + `getrandom`):
  122 random bits, 16 bytes. Not v7: v7 leaks creation time to the server.
- Client-generated, except `session_id`, ceremony ids and audit ids (server-generated, §5).
- On the wire: base64url without padding (22 chars).

---

## 2. Item types

### 2.1 Registry (`item_type`, u16, visible to the server, crypto §4.4 / OPEN-5)

| Value | Type | Notes |
|---|---|---|
| `0x0001` | `login` | Passwords, URLs, TOTP/HOTP, passkeys (design brief: passkeys and OTP live in a login) |
| `0x0002` | `secure_note` | |
| `0x0003` | `card` | |
| `0x0004` | `identity` | |
| `0x0005` | `ssh_key` | Served by the Linux ssh-agent (TM-R22) |
| `0x0006` | `keyring_secret` | One Secret Service item, served by the Linux daemon from the "Keyring" vault (D8, §2.10). Added in Phase 3 |
| `0x0007` | `form_recipe` | A form saved from a page, tied to a host or reusable (D71, D118, D122, §22.2) |
| `0x0100` | `folder` | Folder names are metadata, so folders are encrypted items (§4.2) |
| `0x0101` | `vault_settings` | One per vault: vault name, trash retention, rotation-queue settings (§4.1) |
| `0x0102` | `rotation_log` | One per agent session: the encrypted M9 audit log (rotation-agent §4.5 M9). Reserved until an agent is built (D50) |
| `0x8000`–`0xFFFF` | reserved | Experimental; never shipped in a release |

### 2.2 Notation

CDDL. `? key` = optional. Every type below is the content of **one part**; the common fields of §2.3
are merged into each overview/details map. `ms = uint`, `id = bstr .size 16`.

### 2.3 Fields common to every item

```cddl
CommonOverview = (
  v: uint, ? min_reader: uint,
  title: tstr,                       ; ≤ 256 chars
  ? folder_id: id,                   ; §4.2
  ? tags: [* tstr],                  ; §4.3
  ? favourite: bool,                 ; default false
  ? sensitive: bool,                 ; D24, default false (§3)
  ? archived_at: ms,                 ; present = archived (§3)
  ? trashed_at: ms,                  ; present = in trash (§3)
  created_at: ms, updated_at: ms,    ; client clock, shown to the user
  ? updated_by: id,                  ; device_id, informational
  ? conflict_of: id,                 ; set on a sync conflict copy (api.md §5.5)
  ? attachment_count: uint,
)
CommonDetails = (
  v: uint, ? min_reader: uint,
  ? notes: tstr,                     ; plain text, never rendered as HTML (TM-R6)
  ? custom_fields: [* CustomField],
  ? attachments: [* AttachmentRef],
)
CustomField = {
  id: id, label: tstr,
  kind: "text" / "hidden" / "url" / "email" / "phone" / "date" / "number",
  value: tstr,
}                                    ; "hidden" = masked by default; all kinds live in details
AttachmentRef = {                    ; crypto §6
  attachment_id: id, name: tstr, mime: tstr,
  size: uint,                        ; plaintext bytes
  chunk_size: uint,                  ; 65536 in v1
  blob_hash: bstr .size 32,          ; SHA-256 of the whole blob
  key: bstr .size 32,                ; AttachmentKey
  added_at: ms,
}
```

### 2.4 `login` (0x0001)

| Field | Part | Why there |
|---|---|---|
| `urls` (list of `UrlEntry`) | overview | matcher, autofill, sibling hint, D20 index |
| `username` | overview | list, search, autofill picker, D20 |
| `has_password`, `password_updated_at` | overview | list badge; password age in health |
| `otp_kind` (`"totp"`/`"hotp"`/absent) | overview | "fill code after login" without decrypting details |
| `passkeys` (public part: `PasskeyRef`) | overview | passkey discovery (`allowCredentials`, iOS identity store) |
| `rotation` (`RotationOverview`) | overview | queue listing and ordering (§3.2) |
| `allowed_frame_origins` (list of `AllowedFrameOrigin`) | overview | the matcher decides fill vs copy-only in cross-origin frames without decrypting details (D49) |
| `field_corrections` (list of `FieldCorrection`) | overview | match results carry them to the classifier without decrypting details (form-fill §10, F2) |
| `source` | overview | import provenance (rotation-agent §1.5) |
| `icon` (`ItemIcon`, §17) | overview | lists show it without decrypting details; never written to disk outside the item |
| `password` | details | secret |
| `otp` (`Otp`) | details | seed is a secret |
| `passkey_secrets` | details | private keys |
| `history` | details | old passwords are secrets |
| `rotation_secret` (`RotationDetails`) | details | candidate password, attempts |

```cddl
LoginOverview = { CommonOverview,
  ? urls: [* UrlEntry],
  ? username: tstr,
  has_password: bool,
  ? password_updated_at: ms,
  ? otp_kind: "totp" / "hotp",
  ? passkeys: [* PasskeyRef],
  ? rotation: RotationOverview,
  ? source: { kind: "edge" / "apple" / "bitwarden" / "onepassword" / "keepass" / "firefox" / tstr, imported_at: ms },
  ? allowed_frame_origins: [* AllowedFrameOrigin],  ; D49, url-matching §3 / §7.1; absent or empty = copy-only in every cross-origin frame
  ? icon: ItemIcon,                  ; §17: the site's favicon, cosmetic
  ? field_corrections: [* FieldCorrection],  ; form-fill §10 (F2): "teach this field", ≤ 32
}
LoginDetails = { CommonDetails,
  ? password: tstr,
  ? otp: Otp,
  ? passkey_secrets: [* PasskeySecret],
  ? history: [* HistoryEntry],
  ? rotation_secret: RotationDetails,
}

; url-matching.md §3, encoded as a tagged map
UrlEntry = WebEntry / AndroidAppEntry
WebEntry = { k: "web", value: tstr,
             mode: "host" / "host+port" / "domain" / "prefix" / "regex" / "never" / tstr }   ; default "host" (D7)
AndroidAppEntry = { k: "android_app", package: tstr, ? cert_sha256: [* bstr .size 32] }

; §17: the stored format of pvault_core::icon (writers enforce it; a reader shows anything else as no icon and keeps it verbatim)
ItemIcon = {
  png: bstr .size (0..12288),        ; a PNG: IHDR 64×64, bit depth 8, colour type 6 (RGBA), no ancillary chunks, not animated
                                     ; (legacy, written before 2026-11-19 and still read: IHDR 32×32, at most 4096 bytes)
  host: tstr,                        ; 1–255 bytes: the page host it came from (url-matching §4 form); display and refresh only
  captured_at: ms,                   ; device clock; refreshed after 30 days
}

; D49, url-matching §3 (authoritative): fill allowed into this exact frame origin when the top-level page is under `top`
AllowedFrameOrigin = {
  origin: tstr,                      ; serialized origin "scheme://host[:port]" (WHATWG), stored after url-matching §4 normalisation
  top: tstr,                         ; registrable domain of the top-level page (exact host if it has none)
}                                    ; a malformed element is kept, shown with an error, and inert (never allows a fill)

; form-fill §10 (F2). Which page field gets which of this item's values on one host; never a value
FieldCorrection = {
  id: id,                            ; list identity (api.md §5.5 merge)
  host: tstr,                        ; 1–255 bytes, url-matching §4 host of the frame it was taught in; applies only there
  field: FieldAnchor,
  kind: "username" / "current_password" / "new_password" / "otp" / "ignore" / tstr,  ; unknown = inert
  created_at: ms,
}
FieldAnchor = {                      ; form-fill §10.1; also F5 recipes (D71)
  label: tstr,                       ; ≤ 128 chars, normalised visible label (or placeholder); "" = none
  ordinal: uint,                     ; 0–199, among the visible candidate fields of its group
  count: uint,                       ; 1–200
  input_type: tstr,                  ; ≤ 32
  intent: tstr,                      ; form-fill §5 intent when taught; unknown kept
  ? name: tstr, ? id: tstr,          ; ≤ 128 each; tie-breakers only
}                                    ; a malformed element is kept verbatim and inert

Otp = {
  kind: "totp" / "hotp",
  secret: bstr,                      ; decoded base32 from otpauth://; 10–256 bytes (shorter seeds refused)
  alg: "sha1" / "sha256" / "sha512", ; default sha1
  digits: 6 / 7 / 8,                 ; default 6
  ? period: uint,                    ; TOTP, seconds, default 30; 1–3600
  ? counter: uint,                   ; HOTP; merged by max() on conflict (api.md §5.5)
  ? issuer: tstr, ? label: tstr,
}                                    ; an otpauth:// URI with `encoder=` (Steam Guard's alphabet) is refused: the codes would be wrong

PasskeyRef = {                       ; overview: what discovery and the iOS store need, no key material
  credential_id: bstr, rp_id: tstr,
  user_handle: bstr, user_name: tstr, ? user_display_name: tstr,
  created_at: ms,
}
PasskeySecret = {                    ; details
  credential_id: bstr,               ; joins to PasskeyRef
  alg: int,                          ; COSE: -7 ES256 (default), -8 EdDSA
  private_key: bstr,                 ; PKCS#8 DER
  sign_count: uint,                  ; always 0 (synced credential; no write per assertion)
  backup_eligible: true, backup_state: true,
  ? last_used_at: ms,
}

HistoryEntry = {
  password: tstr,
  retired_at: ms,
  reason: "edited" / "rotated" / "unused_candidate" / "rejected_candidate"
        / "unresolved_candidate" / "imported_conflict" / "sync_conflict" / tstr,
  ? via: "manual" / "agent" / "import",
}
```

Rules:

- `history` is newest first, capped at **100** entries per item (oldest dropped). Every write that changes
  `password` pushes the old value with a reason; the core does this, not the UI.
- `PasskeyRef` and `PasskeySecret` lists must have the same `credential_id` set; a mismatch makes the
  passkey unusable (shown as an error), never silently fixed.
- `username` and `urls` are the only login fields the D20 platform stores may copy (§7); on iOS, passkey
  identities also copy `PasskeyRef`'s `credential_id`, `user_handle`, `rp_id` and `user_name` (D45).
- `allowed_frame_origins` (D49) only **widens** where a password may be filled. A reader that doesn't know it
  treats every cross-origin frame as copy-only, which is safe, so it needs no `min_reader` (§1.2 rule 3).
  An element is added only from the native item editor (D38) or from an extension confirm sheet naming
  both the frame origin and the top domain (url-matching §7.1); a page can't add one, and the web viewer
  never writes it.
- `field_corrections` (F2, form-fill §10) only choose which of the item's values goes into which field
  on the taught host; they never widen where the item may fill (D7, D49 unchanged) and never put the
  password into a field that isn't `type=password`. A reader that doesn't know them falls back to the
  classifier, which is safe, so no `min_reader`. Written by the extension's teach flow under the core's
  write rules (https frame, item matches the frame, writable, ≤ 32 per item, rate-limited); native
  editors may remove them; the web viewer never writes them. Not a D20 field. Merge: list by `id`
  (api.md §5.5); re-teaching a field replaces its element in place, keeping the `id` (one element
  edited), otherwise elements are only added or removed. The teach path keeps the list at ≤ 32; a
  merge may exceed it and the encoder accepts that (no conflict copy). Readers skip any element they
  can't use, one at a time (unknown anchor keys ignored); a malformed element is kept verbatim and
  inert.
- `icon` (§17, 2026-11-18) is the site's favicon, **cosmetic only**: never used for matching, ranking or
  any decision. Format: `png` is a fresh PNG that `pvault-core` (`icon::normalize_png`) wrote from an
  untrusted favicon (PNG input only, ≤ 32 KiB, ≤ 128×128, no APNG, scaled smoothly (area filter down,
  bilinear up, never nearest neighbour) and re-encoded to exactly **64×64** 8-bit RGBA with no
  ancillary chunks, ≤ 12 KiB, never fully transparent; 32×32 ≤ 4 KiB before 2026-11-19, see below);
  `host` is the page host it came from; `captured_at` its capture time. Readers check the stored bytes
  again (`icon::decode_stored`: ≤ 12 KiB 64×64 RGBA, or a **legacy** ≤ 4 KiB 32×32 RGBA icon written
  before 2026-11-19, decodes) and hand clients RGBA pixels at the stored size; clients never parse
  PNG and draw them at the tile's size in physical pixels with smooth scaling. A legacy 32×32 icon is
  shown (no data loss) but counts as stale: the next matching fill replaces it, whatever its age. An `icon` of
  another shape or over the limits is shown as **no icon**, never fails the item, and is written back
  byte for byte (§1.2 rule 1); a writer refuses to encode a malformed one (rule 6). **Who writes it:**
  only the extension, on a fill or save it already does, top-level frame only, from the browser's own
  favicon cache (no network request), when the page is `https` and its host (url-matching §4) equals
  the host of one of the item's `web` entries in mode `host`, `host+port`, `domain` or `prefix` (so a
  `domain` entry can't take a sibling site's icon; `regex`, `never` and unknown modes give none); only
  when the item has no icon, a legacy 32×32 one or one at least 30 days old and the new bytes differ; not for trashed,
  archived, read-only (`min_reader`) items or vaults the account can't write; at most one write per item
  per minute and 20 per 10 minutes per extension instance or native-messaging connection. An icon write
  leaves `updated_at` / `updated_by` alone. Native editors offer "Remove icon" (no custom icon); the web
  viewer never writes it. **Security surfaces never show it** (save/update prompts, fill
  confirmations, the in-page dropdown and inline UI, approvals, pairing, rotation fill, D24 re-auth, the
  keyring request overlay, passkey sheets, unlock prompts, notification bars); lists and the item view
  header may, always next to the title and the mono host text. It is **not a D20 field** (no platform
  index copies it) and is **never cached on disk** (§7). Old readers ignore the key, so it needs no
  `min_reader`. Merge: one field that never makes a conflict copy (api.md §5.5).

### 2.5 `secure_note` (0x0002)

| Overview | Details |
|---|---|
| common only (title) | `body: tstr` (Markdown source, displayed as text or a strict Markdown subset rendered to DOM nodes, never `innerHTML`) |

### 2.6 `card` (0x0003)

| Overview | Details |
|---|---|
| `brand` (`"visa"`/`"mastercard"`/`"amex"`/…/tstr), `last4: tstr`, `? cardholder: tstr`, `? exp_month: 1..12`, `? exp_year: uint` | `number: tstr`, `? cvv: tstr`, `? pin: tstr`, `? valid_from: tstr`, common details |

`last4` and expiry sit in the overview for the list ("Visa •• 4242, 08/28") and the "expires soon" health
line. Cards are filled and saved per form-fill.md §12 (F4; D69, D70): never the card's `pin` or `valid_from`.

### 2.7 `identity` (0x0004)

| Overview | Details |
|---|---|
| `? display_name: tstr`, `? email: tstr`, `? site: tstr` (D122: exact host, url-matching §4; absent = fills everywhere) | `? honorific`, `? given_name`, `? middle_name`, `? family_name`, `? birth_date: tstr` (ISO 8601), `? emails: [* tstr]`, `? phones: [* tstr]`, `? address: {line1, ? line2, city, ? region, postal_code, country (ISO 3166-1 alpha-2)}`, `? company`, `? national_id`, `? passport_no`, `? licence_no`, common details |

An identity is the user's **form fill template** (D122, form-fill §16): its `custom_fields` (§2.3) are the
template's own fields, matched to a page by their label. `site` is additive: a client that doesn't know it keeps it
(§1.2) and offers the identity everywhere.

### 2.8 `ssh_key` (0x0005)

| Overview | Details |
|---|---|
| `key_type: tstr` (`"ssh-ed25519"`, `"ecdsa-sha2-nistp256"`, `"ssh-rsa"`, `"sk-ssh-ed25519@openssh.com"`, …), `public_key: tstr` (OpenSSH one-line), `fingerprint: tstr` (`SHA256:…`), `? comment: tstr`, `agent: AgentPolicy` | `private_key: bstr` (OpenSSH private-key file bytes, unencrypted inside the vault), `? passphrase: tstr` (only if the stored key is itself encrypted), common details |

```cddl
AgentPolicy = {
  expose: bool,                         ; default true: listed by the ssh-agent
  confirm: "each_use" / "per_session",  ; default "each_use" (TM-R22)
  allow_forwarded: bool,                ; default false: refuse session-bind'd forwarded use (TM-R22)
}
```

The policy is in the overview so the daemon can answer `REQUEST_IDENTITIES` and decide whether to prompt
without decrypting private keys.

### 2.9 Internal types

| Type | Overview | Details |
|---|---|---|
| `folder` (0x0100) | `name` (as `title`), `? parent_id: id`, `? sort: int` | empty common details |
| `vault_settings` (0x0101) | `title` = vault name, `? keyring: {device: id} / "shared"` (D73, §19.1), `? icon: tstr`, `trash_retention_days: uint` (default 30, range 1–365), `? rotation: {daily_goal: uint, ? agent_categories: [* tstr]}` (rotation-agent §2.8; `agent_categories` is **deferred**, used only if agent mode is built, rotation-agent §4, D50), `? account_policy_hint` (mirror of the server-side D22 values for display, §5.2), `? theme: tstr` (personal vault only: the account's UI theme, below), `? never_save: [* tstr]` (personal vault only, §22.1) | `? hibp_decoy_key: bstr .size 32` (personal vault only; deterministic HIBP decoys, api.md §7.1, CR-9), common details |
| `rotation_log` (0x0102) | `started_at`, `ended_at`, `item_count`, `outcome_counts: {* tstr => uint}` | `entries: [* {ts, handle, item_id, action, frame_origin, approval, result, taint: [* tstr]}]` (rotation-agent §4.5 M9; deferred, D50) |

Exactly one `vault_settings` item per vault; it is created with the vault and is never trashed. A second
one (a client bug or a merge) is resolved by keeping the one with the lowest `item_id` and trashing the
other; a conflict copy (`conflict_of` set) or a trashed item is never the one kept (Phase 6 security
review 1).

`theme` (owner request 2026-11-18) is the account's UI theme, so every device of the account draws the
same one: `"graphite"`, `"signal"` or `"kreatura"` (the three built-in token sets, `design/themes.json`;
`"kreatura"` added 2026-11-25, owner request). Absent or any
other value means `"graphite"`; an unknown value is kept verbatim (§1.2 rule 1) and shown as the
default, so the value only ever chooses between built-in token sets and never changes layout or
wording; a value that isn't text is kept too and also shown as the default (it never fails the decode).
Native apps and the extension write it (`Client::set_theme`, online only, D3); the web viewer only
reads it (api.md §4.16). It merges like any other key (api.md §5.5): two devices changing it at the same
time keep the first written value, and the second device's edit becomes the usual `vault_settings`
conflict copy, trashed as above. A
device may cache the last synced value as non-secret device-local metadata (D20) for screens shown
before an unlock; a cached value is parsed the same way and decides nothing but the token set.
**The theme only changes when a real value is known** (owner report 2026-11-19, orchestrator rule):
while locked, unlocking or syncing, and while the client has no personal vault or `vault_settings`
item yet (before the first sync: `Client::theme_known` is `None`), a client keeps the last known theme
(its cache) and never draws the default for a moment. A status or event that carries no theme also
keeps it. Only a settings item's value (absent there = `"graphite"`) or an explicit change replaces it.

`hibp_decoy_key` is **set once; never changed by a merge** (Phase 6 security review 1): once one side
of a merge has a key, the remote (first-written) key wins, a local change or removal of an existing key
is dropped, the field never causes a conflict, and a conflict copy of the item carries the same key.
Two devices adding a key at the same time end up with one; a second key would let the canonical item
switch to it and expose every real prefix (api.md §7.1).

### 2.10 `keyring_secret` (0x0006)

| Overview | Details |
|---|---|
| `attributes: {* tstr => tstr}` (Secret Service lookup attributes, case-sensitive name → value) | `secret: bstr` (any bytes, not only UTF-8), `? content_type: tstr` (default `"text/plain"`), common details |

One item of the freedesktop Secret Service (D8). The Linux daemon serves its device's own Keyring vault
plus the shared Keyring vault over `org.freedesktop.secrets` (TM-R21 as changed by D73, §19; before D73:
the one vault named "Keyring"). Mapping to the Secret Service item:

- `Label` is the common `title` (NFC on write, ≤ 256 chars, like every title).
- `Created` / `Modified` are the common `created_at` / `updated_at` (ms; D-Bus shows seconds). The caller
  sets them: the gnome-keyring import keeps the source item's times.
- `Attributes` are in the overview, so lookups (`SearchItems`) need no details decryption. They are
  metadata, not secrets (site, username, application ids: D20). They are written byte for byte (no
  NFC, other programs match on them exactly), sorted by name in byte order. A reader accepts any order.
- The secret and its content type are in the details. A writer omits `content_type` when it is
  `"text/plain"`; a reader takes an absent `content_type` as `"text/plain"`.

Limits (rule 6 of §1.2: checked on decode for `v ≤ 1`, always on write): at most **64** attributes (a
libsecret schema allows 32), names ≤ **256** chars, values ≤ **1024** chars, `content_type` ≤ **256**
chars. Empty names and values are allowed. The secret is bounded only by the details payload limit (§5.4).

A `keyring_secret` is never filled into web forms or apps (it has no URL; `fill_eligible` is false) and
is not part of the vault-health password reports.

---

## 3. Flags and the rotation block

### 3.1 Flags (all in the overview, all encrypted; the server sees none of them)

| Flag | Encoding | Semantics |
|---|---|---|
| `favourite` | `bool` | Sort/filter only. |
| `sensitive` (D24) | `bool` | A **UI policy enforced by the core and the daemon, not a separate key** (D36): the core returns `details` only with a fresh re-auth proof (crypto §10, TM-R37) and zeroizes them after use. Copy, reveal, fill and export all count as use. The overview is not gated. |
| `archived_at` | `ms` | Hidden from the main list; **never offered for autofill or passkeys**; excluded from health counts (rotation-agent §3.1 `account_closed`, §3.2). Search finds it with a filter. Reversible ("Unarchive", D123), except for a closed account: that one comes back only by a re-flag (rotation-agent §2.3). |
| `trashed_at` | `ms` | In trash: hidden, never filled, excluded from health. Restore = remove the key. **Purge**: when `now > trashed_at + trash_retention_days`, any unlocked client of the vault deletes the item in a normal commit (api.md §5). The daemon does it (D123): after a background sync, at most once an hour, at most 100 items per vault in one commit, only in vaults it may write. If the vault moved meanwhile it looks again, so an item restored on another device stays. Nothing is deleted while a restore from a backup waits for the owner, or when the computer's clock and the server's are more than 1 hour apart. The server cannot purge (it can't read the flag); a vault no client opens is never purged. Trashing an item does not delete its attachments; purging does. |
| `needs_rotation` | `rotation.needs_rotation` | Queue membership (rotation-agent §2.1). |

`archived_at` and `trashed_at` may both be set; trash wins for display.

### 3.2 Rotation block (rotation-agent §2.8, split across the two parts)

The block proposed in rotation-agent §2.8 is kept field for field, but split so the queue can be listed
from overviews alone and the candidate (a secret) is only in details.

```cddl
RotationOverview = {
  needs_rotation: bool,
  reasons: [* ("imported" / "reused" / "weak" / "breached" / "manual" / "agent_exposure" / tstr)],   ; "agent_exposure" reserved (D50)
  state: "pending" / "in_progress" / "rotated" / "skipped" / "site_broken" / "account_closed" / tstr,
  ? sub_step: "locating" / "signing_in" / "candidate_saved" / "submitted" / "verifying",
  has_candidate: bool,                    ; mirror of RotationDetails.candidate != null
  ? category_override: tstr,
  ? pinned: bool,
  ? change_url: tstr,
  ? generator_policy: GeneratorPolicy,    ; rotation-agent §2.5 resolution step 1 (below)
  ? snooze_until: ms,                     ; absent = none; "never" = 2^63-1
  ? retry_after: ms,
  attempt_count: uint,
  ? closed_reason: "closed" / "abandoned",
  ? last_rotated_at: ms,
  ? subtasks: { totp_seed_exposed: bool, notes_review: bool },
}
RotationDetails = {
  ? candidate: { password: tstr, generated_at: ms, attempt_id: id, origin: tstr },
  ? attempts: [* { attempt_id: id, started_at: ms, ? ended_at: ms,
                   outcome: tstr, via: "manual" / "agent",      ; "agent" reserved until agent mode exists (D50)
                   ? found_by: "learned" / "quirks" / "well_known" / "heuristics" / "by_hand" / tstr,
                   ? locating_ms: uint,                          ; time spent finding the change page (rotation-agent §2.4, D50 measurement)
                   ? note: tstr }],                              ; newest first, cap 50
}
```

```cddl
GeneratorPolicy = {                 ; the per-item override; mirrors the generator's PasswordRules
  ? required: [* CharSet],          ; at most 8; the password needs at least one character of each
  ? allowed: CharSet,               ; further characters it may use
  ? min_length: uint,
  ? max_length: uint,
  ? max_consecutive: uint,          ; ≥ 1: no run of one repeated character longer than this
  * tstr => any,                    ; unknown keys kept (§1.2 rule 1)
}
CharSet = tstr                      ; the characters themselves, e.g. "ABCDEFGHIJKLMNOPQRSTUVWXYZ-_";
                                    ; printable ASCII 0x21–0x7E, order and repeats don't matter;
                                    ; space and anything else is dropped (the generator never emits it)
```

`GeneratorPolicy` rules (the generator's own rules, rotation-agent §2.5): the character pool is
`allowed` plus every `required` set. With neither key, the default classes apply and only the lengths
come from the override. An override's lengths are authoritative (no page or quirks limits are added),
but the generator floor still holds: never under 12 characters or 64 bits, never over 128 characters.
An override that can't be met above the floor, or leaves an empty required set or a pool of fewer than
2 characters, makes the generator stop and ask the user. A map that doesn't follow this schema is
ignored as an override (the next source applies) and shown as invalid in the editor. In Phase 1 the
model keeps the map as decoded; the conversion to the generator's rules lands with the queue (Phase 6).

Invariants (core-enforced): `has_candidate` equals `candidate != null`; `sub_step ∈ {candidate_saved,
submitted, verifying}` ⇒ `has_candidate`; `has_candidate` ⇒ `state = in_progress` (Phase 6 security
review 1: a two-device merge that would keep one side's candidate and the other side's `pending` /
`rotated` breaks it, so the remote record is kept and the local version becomes the conflict copy;
`skip` and `account_closed` move a stray candidate left by an older merge to history as
`unused_candidate`); a candidate is removed only by moving it to `history` (reasons
`unused_candidate`, `rejected_candidate`, `unresolved_candidate`) or by promoting it to `password`
(old password → history `rotated`). Saving a candidate is an ordinary item commit that **must** be
acknowledged before any fill (api.md §5.6, rotation-agent M14).

---

## 4. Vaults, folders, tags

### 4.1 Vaults

- One personal vault per account, created at sign-up (`personal`), plus, on accounts with a Linux
  desktop, the daemons' **Keyring vaults** (D8/D63/D64/D73: one per Linux device plus one shared,
  marked by the `vault_settings` `keyring` key, §19; before D73 one vault titled exactly "Keyring",
  core `KEYRING_VAULT_NAME`, now the `Legacy` role). Server-side,
  each vault: a `vaults` row, one `vault_grants` row per member (§5.2), a `VaultManifest` chain, and
  the vault's items.
- **Which vault is the personal vault** (holds the `theme` and the `hibp_decoy_key`, default vault of
  the Phase 6 views; `Client::personal_vault_id`; orchestrator 2026-11-18, owner bug; owner to
  confirm). Among the owned vaults: the one that already holds an `hibp_decoy_key`, the Keyring vault
  included (lowest id; CR-9's one key per account outranks the name); else the only one that isn't the
  Keyring vault; else `vault_choice_required` (`no_owned_vault` when none is left). A decoy key is
  never created while another owned vault holds one (`hibp_decoy_key_elsewhere`, fail closed; residual:
  two devices whose views of the vaults differ before their sync could each create one in a different
  vault, which merge can't join). A new
  item's default vault when none is named (logins: extension, CLI, desktop; passkeys) is the only
  writable vault other than the Keyring vault (core `default_vault_candidates`); the Keyring vault
  stays selectable by name. The Keyring title sits in an AEAD-encrypted item covered by the vault
  manifest, so the server can't forge or change it; any writer of the vault can (today only the
  account's devices; with sharing, OPEN-DM-1, a co-writer too), and the account head doesn't sign it
  (residual: like every vault name).
- Everything human-readable about the vault (name, icon, retention, queue settings) is in its
  `vault_settings` item, so it is encrypted and covered by the manifest. No new crypto construction.
- **Members (D15)**: `vault_grants` holds one HPKE X-Wing grant (D35) per member with a `role` (`owner`, `write`,
  `read`). v1 has exactly one row (`owner`). Roles are enforced by the server for writes and are not
  cryptographic (any member holding `VaultKey` can decrypt everything). See OPEN-DM-1 for what sharing
  still needs.
- Account-wide settings (D22 lock policy shown to all devices, the UI `theme`) live in the personal vault's
  `vault_settings`; the server keeps the enforced copy of the D22 MP-age limit (§5.2 `accounts`).

### 4.2 Folders

A folder is an item of type `folder`. An item belongs to at most one folder (`folder_id`). Folders nest
through `parent_id`; cycles are broken by the core (a folder in a cycle is shown at the top level).
Deleting a folder moves its items to "no folder"; it never deletes them. Folders are per vault.

### 4.3 Tags

`tags` is a list of free strings in the overview: NFC, trimmed, 1–64 chars (Unicode scalar values),
compared case-insensitively, deduplicated by the core (the first spelling is kept, empty tags are
dropped), max 32 per item. There is no tag table; the tag list is computed client-side.

**Comparison key.** NFC, then each scalar upper-cased and then lower-cased (`lower(upper(c))`), then NFC
again. This agrees with Unicode default case folding on the cases that matter for tags (ß/SS,
ς/σ/Σ, ſ, the Kelvin sign, ligatures); std Rust has no folding table and no crate in the dependency set
provides one. Where the two differ, two tags full folding would equate are both kept, which loses
nothing. A later switch to full folding (e.g. the `caseless` crate) only merges more duplicates.

---

## 5. Server-side storage (SQLite)

### 5.1 General

- One SQLite file `<array>/password-vault/pvault.db`, WAL mode, `foreign_keys=ON`, `STRICT` tables,
  `secure_delete=ON` (overwrites freed pages; cheap at this size). Attachment blobs are files under
  `<array>/password-vault/blobs/` (§5.3). Schema migrations are numbered and one-way, recorded in
  `server_meta.schema_version`.
- Column legend: **P** = plaintext the server understands; **C** = ciphertext or wrapped key (opaque);
  **H** = hash/verifier; **S** = signed client data the server can verify but not forge.
- Ids are `BLOB` of 16 bytes; times are `INTEGER` ms since epoch (server clock).

### 5.2 Tables

**`server_meta`** — key/value

| Column | Type | Class | Notes |
|---|---|---|---|
| `key` | TEXT PK | P | `schema_version`, `decoy_secret` (32 B, HMAC key for pre-login decoys under tag `pvault/v1/prelogin-decoy`, crypto §1.2, §2.4), `setup_token_hash` (SHA-256 of the one-time sign-up token, D41; the token itself is only in the root-only file `/etc/password-vault/setup-token`; the hash is deleted at sign-up), `signup_closed` (`1` after the first account, D41; never reset by the API), `restore_pending` (`{restored_at, backup_ts}`, set only by the deploy restore script, cleared by the kind 0x02 `account/commit`, api.md §5.2a, DC-26), `restore_handled` (the `restore_pending` value whose server-side effects already ran: sessions ended, quick unlock off, open recovery superseded, alert; deleted with it), `audit_chain_alerted` (id of the broken audit row already alerted on), `backup_last_ok_ms` and `backup_last_encrypted_ms` (when `backup.sh` last made a snapshot that passed its checks, and one that also got its encrypted copy: decimal ms, written by `pvault-admin backup record`, D123), `backup_alerted_ms` (when the server last alerted about an overdue backup) |
| `value` | BLOB | P/H | |

**`accounts`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `account_id` | BLOB PK | P | client-generated |
| `username` | TEXT UNIQUE | P | lower-case NFC, `[a-z0-9._-]{3,64}` |
| `created_at` | INTEGER | P | |
| `kdf_params` | BLOB(29) | P, S | crypto §2.2 canonical bytes; also inside the signed `AccountManifest` |
| `auth_hash` | TEXT | H | PHC string, Argon2id over `AuthKey` with a server salt (crypto §2.4). No pepper (D32) |
| `recovery_auth_hash` | TEXT | H | PHC string (crypto §7.1) |
| `recovery_gen` | INTEGER | P, S | |
| `user_key_epoch` | INTEGER | P, S | |
| `user_kem_pk` | BLOB(1216) | P, S | X-Wing public key (crypto §3.3, D35) |
| `user_ed25519_pk` | BLOB(32) | P, S | The server verifies manifest signatures with it (api.md §5.3) |
| `bundle_kek` | BLOB(105) | C | `UserKeyBundle` wrapped by `KEK` (crypto §3.2), stored and served exactly as the client uploaded it. No server-side wrap (D32) |
| `bundle_recovery` | BLOB(105) | C | |
| `state` | TEXT | P | `active`, `needs_security_keys` (after a finished recovery until ≥ 2 keys). A pending recovery (D34) is **not** an account state: the account keeps working normally (crypto §7.5); it is a `recoveries` row |
| `mp_max_age_s` | INTEGER | P | D22 "MP again after N days", default 1 209 600 (14 d), range 1 h – 30 d |
| `mp_changed_at`, `kit_generated_at` | INTEGER | P | |

**`webauthn_credentials`** (YubiKeys, D5a/D18)

| Column | Type | Class | Notes |
|---|---|---|---|
| `credential_id` | BLOB PK | P | |
| `account_id` | BLOB FK | P | index |
| `credential` | BLOB | P | `webauthn-rs` 0.6.2 **`AttestedPasskey`** as JSON (~1.4 KB: COSE public key, counter, BE/BS flags, registration UV policy, attestation, transports). Opaque and versioned by the crate (it has migrated its format before): test stored rows at every `webauthn-rs` upgrade |
| `aaguid`, `model` | BLOB(16), TEXT | P | from verified `direct` attestation against the pinned YubiKey 5 Series allowlist (api.md §2 rule 3, CR-4, D58); `model` = the MDS description |
| `attestation_serial` | BLOB NULL | P | information only, NULL today. Attestation certificates are per batch, so a serial can't tell two keys apart and is **never** used for uniqueness (api.md §2 rule 4); no index |
| `sign_count` | INTEGER | P | The server's copy of the sign counter, starts at 0; raised by a compare-and-set in the transaction that satisfies an assertion; no change with a new counter > 0 → `possible_clone` (api.md §2 rule 5). Migration 0002 |
| `nickname` | TEXT | P | user label ("YubiKey blue"); plaintext so the server can name it in alerts |
| `created_at`, `last_used_at` | INTEGER | P | |
| `created_origin` | TEXT | P | WebAuthn origin of the registration ceremony (raw-CTAP origins are client-asserted labels, CR-21) |

Rows with the BE (backup-eligible) flag are never created: the server rejects such registrations
(api.md §2).

Invariant enforced in the same transaction as every delete: `COUNT(*) ≥ 2` per account, except while
`accounts.state = needs_security_keys` (TM-R17, D18).

**`devices`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `device_id` | BLOB PK | P | client-generated |
| `account_id` | BLOB FK | P | index |
| `name` | TEXT | P | user-visible ("Pixel 9", "the desktop Edge") |
| `platform` | TEXT | P | `linux`, `cli`, `ios`, `android`, `macos`, `windows` (native, D38), `extension`, `web` (viewer, D38/D43). Fixed at enrolment and bound to the WebAuthn origin there (api.md §4.16); decides the client role of every session of the device |
| `sign_alg` | INTEGER | P | crypto §8.1: `1` Ed25519, `2` ECDSA P-256 (P1363, low-S); bound into every device signature |
| `sign_pk` | BLOB | P | `DeviceSignKP` public key. Replaced in place by a D74 key upgrade (api.md §4.10a), together with `sign_alg` and `quick_unlock` |
| `quick_unlock` | INTEGER | P | 1 if the platform has a `DeviceUnlockKey` path (ios, android, linux with TPM) |
| `enrolled_at` | INTEGER | P | |
| `enrolled_with_credential` | BLOB NULL | P | YubiKey used at enrolment |
| `enrolled_node` | TEXT | P | Tailscale `node_stable_id` at enrolment |
| `last_seen_at`, `last_seen_node` | INTEGER, TEXT | P | updated at most once a minute |
| `last_mp_login_at` | INTEGER NULL | P | last `AuthKey` proof from this device; NULL after MP change on another device |
| `boot_marker` | BLOB(16) NULL | P | from the last MP login (api.md §4.6); reboot times visible to the server, accepted (D44) |
| `revoked_at`, `revoked_by`, `revoke_reason` | INTEGER, BLOB, TEXT NULL | P | `revoke_reason` ∈ `user`, `recovery`, `self` |
| `enrolled_origin` | TEXT | P | WebAuthn origin of the enrolment ceremony; must fit `platform` (api.md §4.16) |

**`ceremonies`** (pending enrolments, step-ups, sign-up key registrations; the handoff id, api.md §4.4)

| Column | Type | Class | Notes |
|---|---|---|---|
| `ceremony_id` | BLOB PK | P | 16 B server RNG; single use |
| `account_id` | BLOB NULL | P | NULL during sign-up before the account row exists |
| `kind` | TEXT | P | `signup_register`, `enrol`, `login`, `stepup`, `key_add` |
| `purpose` | TEXT NULL | P | step-up purpose (`approval_key` since D76, `key_add`, `key_remove`, `kit_regen`, `rotate_keys`, `revoke`, `recover_cancel`, `policy`, `mp_change`, `restore`, `reanchor`, `export`; api.md §4.9, crypto §8.2, D42; `device_key` added by migration 0008, D74) |
| `window_id` | BLOB NULL | P | groups the registrations of one sign-up or one post-recovery window, so `excludeCredentials` covers credentials registered earlier in it (CR-4) |
| `authenticated` | INTEGER | P | 1 if created after a valid `AuthKey`, session or setup token; WebAuthn failures count toward rate limits only when 1 (CR-18) |
| `device_id`, `device_name`, `platform`, `sign_alg`, `sign_pk` | | P | the device the ceremony is bound to |
| `session_id` | BLOB NULL | P | for step-up: the session that may consume the result |
| `exclude_credential` | BLOB NULL | P | for `key_remove`: the key being removed may not satisfy the step-up |
| `stepup_target` | BLOB NULL | P | for step-up: the `target` from `stepup/begin`, copied to `sessions.stepup_target` when the assertion verifies |
| `webauthn_state` | BLOB | P | `webauthn-rs` `AttestedPasskeyRegistration` (registrations; ~40 KB, it embeds the whole CA list) or `AttestedPasskeyAuthentication` (assertions; ~1.4 KB per allowed key), JSON, server-side only. Empty for a `login`/`stepup` row inserted without state: `GET /v1/ceremonies/{id}` starts it once |
| `options` | TEXT NULL | P | the WebAuthn options JSON sent at begin, served again by `GET /v1/ceremonies/{id}` to the handoff page. Not secret. Migration 0002 |
| `satisfied_at`, `satisfied_credential`, `satisfied_origin` | | P | set when the assertion/attestation verified |
| `attestation_result` | BLOB NULL | P | for `key_add`/`signup_register`: the verified new credential, committed at finish: JSON `{passkey (AttestedPasskey), aaguid, model, origin}` |
| `created_at`, `expires_at`, `consumed_at` | INTEGER | P | TTL 5 min; rows deleted 24 h after expiry |
| `created_node` | TEXT | P | whois node that created it |
| `begun_keyless` | INTEGER NULL | P | `key_add` only: 1 if `security-keys/begin` ran under keyless rules (no step-up), 0 if keyed; `finish` refuses a ceremony whose value is not the account's mode then (api.md §19.1 rows 20–21, D105 (a)). NULL for other kinds. Migration 0017 |

**`signups`** (state between `signup/begin` and `signup/finish`, api.md §3; schema 0001)

`signup_id` PK (16 B server RNG; also the `window_id` of the sign-up's `signup_register` ceremonies),
`account_id`, `username` (normalised), the first device (`device_id`, `device_name`, `platform`,
`sign_alg`, `sign_pk`), `created_at`, `expires_at` (= the `signup` challenge's 15 min), `consumed_at`
(set by `signup/finish`; a retry then gets `409 already_processed`), `created_node`, `keyless` (0/1,
schema 0016, D100 F2: `begin` had `keyless: true`; `finish` accepts only the form fixed here). Nothing secret: the
setup token is only compared, never stored. Rows are deleted a day after expiry. All P.

**`challenges`** (`DeviceSignKP` challenges, crypto §8.1)

| Column | Type | Class | Notes |
|---|---|---|---|
| `challenge` | BLOB(32) PK | P | server RNG |
| `account_id`, `device_id` | BLOB | P | |
| `purpose` | INTEGER | P | crypto §8.1 code: `0x01` login, `0x02` unlock, `0x03` refresh, `0x04` enrol, `0x05` signup, `0x06` recover, `0x07` op (CR-10) |
| `expires_at`, `used_at` | INTEGER | P | single use; TTL per purpose: 60 s (`login`, `unlock`, `op`), 10 min (`refresh` / `next_challenge`), 5 min (`enrol`), 15 min (`signup`), 30 min (`recover`) |

**`sessions`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `session_id` | BLOB PK | P | |
| `token_hash` | BLOB(32) UNIQUE | H | SHA-256 of the 32 B token secret; the token itself is never stored |
| `account_id`, `device_id` | BLOB | P | index on both |
| `kind` | TEXT | P | `mp`, `unlock`, `recovery`, `web` (no `signup` kind, CR-20). `unlock` sessions are restricted (api.md §4.8a); `web` = a web-viewer session (MP + YubiKey every time, D43), read-only by role (api.md §4.16) |
| `node_stable_id` | TEXT | P | bound at creation (tailscale-gate §2.1) |
| `created_at`, `last_used_at` | INTEGER | P | |
| `token_expires_at` | INTEGER | P | short (5 min); extended by signed refresh |
| `absolute_expires_at` | INTEGER | P | ≤ `last_mp_login_at + mp_max_age_s`; `web`: created + 12 h |
| `stepup_at`, `stepup_purpose`, `stepup_credential` | | P | last server-verified YubiKey step-up |
| `stepup_target` | BLOB NULL | P | the device-op `target` the step-up was made for (api.md §4.9): the device id for `revoke`, the credential id for `key_remove`, the `recovery_id` for `recover_cancel`; NULL for every other purpose. The operation must name exactly this target (crypto §8.2) |
| `ended_at`, `end_reason` | | P | `lock`, `logout`, `revoked`, `mp_changed`, `recovery`, `expired` |

**`vaults`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `vault_id` | BLOB PK | P | |
| `created_by` | BLOB FK | P | account |
| `created_at`, `deleted_at` | INTEGER | P | |
| `vault_key_epoch` | INTEGER | P, S | |
| `head_seq` | INTEGER | P | current `VaultManifest` seq; also the delta-sync cursor |
| `tombstones_purged_seq` | INTEGER | P | newest `changed_seq` among tombstones the retention job deleted (default 0); a delta from `since` below it is incomplete → `410 cursor_expired` (api.md §5.2). Migration 0004 |

**`vault_grants`** (members)

| Column | Type | Class | Notes |
|---|---|---|---|
| `vault_id`, `account_id` | BLOB, PK together | P | |
| `role` | TEXT | P | `owner` / `write` / `read` |
| `vault_key_epoch` | INTEGER | P | |
| `grant` | BLOB(1168) | C | HPKE X-Wing grant (crypto §3.3, D35); hash listed in the member's `AccountManifest` |
| `created_at` | INTEGER | P | |

**`items`** (crypto §4.1 record, one row per live item plus tombstones)

| Column | Type | Class | Notes |
|---|---|---|---|
| `vault_id`, `item_id` | BLOB, PK together | P | |
| `item_type` | INTEGER | P | §2.1 |
| `revision` | INTEGER | P, S | client-set, +1 per edit |
| `vault_key_epoch` | INTEGER | P | |
| `wrapped_item_key` | BLOB(72) | C | |
| `overview` | BLOB | C | |
| `details` | BLOB | C | |
| `record_hash` | BLOB(32) | H, S | crypto §5.1; recomputed by the server on write |
| `changed_seq` | INTEGER | P | `VaultManifest.seq` of the commit that last changed (or deleted) the row; index `(vault_id, changed_seq)` |
| `created_at`, `updated_at` | INTEGER | P | server clock |
| `updated_by_device` | BLOB | P | |
| `deleted_at` | INTEGER NULL | P | tombstone: blobs cleared to NULL, row kept 180 days for delta sync |

**`account_manifests`** / **`vault_manifests`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `account_id` or `vault_id` | BLOB | P | PK with `seq` |
| `seq` | INTEGER | P, S | |
| `kind` | INTEGER | P, S | account manifests only: `0x00` normal, `0x01` key transition, `0x02` restore (crypto §5.1) |
| `user_key_epoch` / `signer_epoch` | INTEGER | P, S | account: the manifest's epoch; vault: `signer_epoch` (crypto §5.1) |
| `manifest` | BLOB | S | full signed bytes: body + `sig` (+ `sig_prev` for kind 0x01); account manifests carry the 1216 B `user_kem_pk`, both bundle hashes, `abandoned_*`, and per-vault checkpoints (~1.5 KB + 92 B per vault entry: `vault_id` 16 + `vault_key_epoch` 4 + `grant_hash` 32 + `checkpoint_seq` 8 + `checkpoint_hash` 32, crypto §5.1) |
| `hash` | BLOB(32) | H | SHA-256 of `manifest` (= next `prev_hash`, HWM and checkpoint hash) |
| `writer_device_id`, `created_at` | | P | |

Retention (crypto §5.6, CR-6, api.md §5.2): account manifests **forever**. A daily job
(`sync-retention`) deletes vault manifests with `seq < min(anchor, pin, head_seq − 49)`:

- **anchor**: for every account with a grant on the vault, its current head's checkpoint for the vault
  and the checkpoint of its latest kind 0x02 manifest that lists the vault (where a device with no vault
  HWM starts, crypto §5.6/§5.7). A live vault that some granted head doesn't list or has no checkpoint
  for is not pruned at all; a deleted vault has no anchor bound;
- **pin**: the lowest `device_vault_hwm.after_seq` of a **non-revoked** device seen within the last
  **190 days**, "seen" being the later of the row's `seen_at` and `devices.last_seen_at` (ten days over
  the device's own 180-day window).

It also deletes tombstones older than 180 days and the `device_vault_hwm` rows that pin nothing (device
revoked or gone, or neither the row nor the device seen for 190 days). A device unseen for longer no
longer pins history; when it returns it re-anchors each vault through an account-chain checkpoint
(crypto §5.6), else fails closed.

**`account_epoch_keys`**

`account_id` + `user_key_epoch` PK, `user_ed25519_pk` BLOB(32), `created_seq` (the account manifest that
introduced it). Lets the server verify vault manifests by `signer_epoch` and kind 0x01 `sig_prev` on
commit (api.md §5.3; a robustness check, the clients' own `epoch_keys` are what count). All P.

**`attachments`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `attachment_id` | BLOB PK | P | client-generated |
| `vault_id`, `item_id` | BLOB | P | item the upload was declared for (crypto §6 AD binds it too) |
| `size` | INTEGER | P | ciphertext bytes, declared then verified |
| `blob_hash` | BLOB(32) | H | SHA-256 of the blob, computed by the server while receiving |
| `state` | TEXT | P | `uploading`, `complete`, `linked`, `orphan` |
| `received` | INTEGER | P | bytes received so far (resume) |
| `created_at`, `completed_at`, `linked_at`, `orphaned_at` | INTEGER | P | |

`linked` = referenced by a live item (the commit's `attachment_ids`, api.md §5.3; an absent
`attachment_ids` leaves the item's attachments as they are). `complete` but unlinked for 24 h, or orphaned
for 24 h when the item was deleted/purged → blob deleted; an orphan whose item is still live (the
reference was dropped by an explicit list) is kept 7 days and may be listed again.

**`audit_log`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | P | |
| `ts` | INTEGER | P | |
| `account_id`, `device_id`, `session_id` | BLOB NULL | P | |
| `event` | TEXT | P | api.md §7.2 list |
| `outcome` | TEXT | P | `ok`, `fail`, `denied` |
| `node_stable_id`, `node_name` | TEXT NULL | P | from whois |
| `webauthn_origin`, `credential_id` | NULL | P | for ceremonies |
| `detail` | TEXT (JSON) | P | non-secret fields only; never `AuthKey`, tokens, bodies, HIBP prefixes, ciphertext (TM-R13) |
| `prev_hash` | BLOB(32) | H | SHA-256 chain over the previous row: detects an edited, inserted or deleted row in the middle; not a truncated tail, a pruned prefix or a whole rewrite (those: the backup anchor below) |

Kept 2 years, pruned **by id** (everything below the first row still inside the window; the newest row
always stays), so the remaining rows are one contiguous suffix of the chain. A daily job verifies the
chain and alerts once per break; each nightly backup records the head (`id`, row hash) in its
`backup.json` and checks the previous night's anchor (api.md §7.2). Gate denials are aggregated (one row per node per 10 min) so a flood can't grow the table.

**`account_events`** (notifications every device sees at its next sync; TM-R16)

| Column | Type | Class | Notes |
|---|---|---|---|
| `id` | INTEGER PK | P | cursor |
| `account_id`, `ts`, `kind`, `detail` | | P | `kind` ⊂ audit events: `device_enrolled`, `device_revoked`, `key_added`, `key_removed`, `mp_changed`, `kit_regenerated`, `recovery_started`, `recovery_finished`, `recovery_cancelled`, `recovery_expired`; from the sync routes also `mp_changed` (`{seq, kdf_changed}`), `kit_regenerated`, `policy_changed`, `keys_rotated`, `vault_created`, `vault_deleted`, `restore_pending` (`{restored_at, backup_ts}`, when the server first sees the flag), `restore_acknowledged`, `recovery_superseded`. `recovery_started` carries `{recovery_id, not_before, node_name, device_name}` so every device can show the cancel banner (D34) |

**`recoveries`** (kit recovery with a 24 h cool-down, D34, crypto §7.5, api.md §4.12)

| Column | Type | Class | Notes |
|---|---|---|---|
| `recovery_id` | BLOB PK | P | 16 B server RNG |
| `account_id` | BLOB FK | P | partial unique index: at most one row per account in `pending` or `claimed` |
| `state` | TEXT | P | `pending` → `claimed` → `finished`; or `cancelled`, `superseded`, `expired` (api.md §4.12) |
| `started_at`, `not_before`, `claim_until` | INTEGER | P | `not_before = started_at + 24 h`; `claim_until = not_before + 72 h` |
| `recovery_gen` | INTEGER | P | the account's `recovery_gen` at start; a change (kit regenerated, keys rotated) supersedes the row |
| `device_id`, `device_name`, `platform`, `sign_alg`, `sign_pk` | | P | the recovering device; the claim must present the same `device_id` + `sign_pk` |
| `started_node`, `started_node_name` | TEXT | P | whois of the first `recover/start` |
| `claimed_at`, `finished_at` | INTEGER NULL | P | |
| `ended_at`, `ended_by_device`, `end_reason` | NULL | P | `end_reason` ∈ `cancelled`, `superseded`, `expired` |

`reminder_sent_at` (INTEGER NULL, P, migration 5): when the 1-h Pushover reminder before `not_before`
went out (api.md §4.12), so it is sent once.

Nothing secret is stored: `RecoveryAuthKey` is verified and forgotten at each `recover/start`. Ended rows
are kept 2 years, like the audit log.

**`hibp_cache`** (D21, TM-R28)

| Column | Type | Class | Notes |
|---|---|---|---|
| `prefix` | TEXT PK | P | 5 upper-case hex chars |
| `body` | BLOB | P | upstream response (padded), zstd-compressed |
| `fetched_at` | INTEGER | P | TTL 7 days |

No account, session or time-of-request column; the cache must not record who asked.

**`rate_limits`** (TM-R14; persisted so a restart doesn't reset them)

| Column | Type | Class | Notes |
|---|---|---|---|
| `key` | TEXT PK | P | block keys are per `(account, node)` or per node, never per account alone (CR-18, DC-3): e.g. `login:<acct>:<node>`, `webauthn:<acct>:<node>`, `recover:node:<node>`, `setup:node:<node>`, `devsig:<device>:<node>` (session-less device signatures), `devsig:sess:<session>` (signatures inside a session); account- or device-wide keys (`alert:login:<acct>`, `alert:devsig:<device>`; `alert:recovery_refused:<recovery_id>` for refused second starts of one open recovery, D105 (f)) only count for alerts (api.md §1.8, review 2026-11-13) |
| `failures` | INTEGER | P | in the current window |
| `window_start`, `blocked_until` | INTEGER | P | |

**`idempotency`** (safe retries of writes, api.md §1.6)

`key` (TEXT, client `Idempotency-Key`) + `account_id` PK, `request_hash` BLOB(32), `status` INTEGER,
`response` BLOB, `created_at`. Kept 24 h. Only endpoints whose responses carry no token, challenge,
bundle or other credential are cached; session-creating endpoints are excluded and answer a retry with
`409 already_processed` (CR-14). Responses are therefore plain status/heads.

**`push_outbox`**

`id` PK, `created_at`, `priority`, `title`, `message`, `sent_at`, `attempts`. Pushover alerts (TM-R13);
text is fixed templates with device names, never secrets.

**`device_vault_hwm`** (retention for chain checks, CR-6)

`device_id` + `vault_id` PK, `after_seq` INTEGER (the `after` of that device's last successful
`manifests?after=` call; never a page cursor), `seen_at`. It pins vault manifests while the device is
non-revoked and seen within the last 190 days (the later of `seen_at` and `devices.last_seen_at`; see
Retention above, crypto §5.6, api.md §5.2). All P.

**Not in the database:** the vault-client node list (D47), `/etc/password-vault/clients.conf`
(`root:pvault` 0640, one `<StableID> <name>` line per node, read at start and on `SIGHUP`, api.md §1.2a,
DC-2), and the sign-up token file `/etc/password-vault/setup-token` (root 0600, D41). The server can't
change either.

### 5.3 Blobs on disk

`blobs/<first 2 hex of attachment_id>/<attachment_id hex>` (final) and `blobs/tmp/<id>.part` (uploading).
Mode 600, owned by the server uid. Contents are the crypto §6 STREAM blob, byte for byte.

### 5.4 Limits

| Thing | Limit | Reason |
|---|---|---|
| `overview` part | 64 KiB ciphertext = **65 276 B** CBOR payload | lists decrypt every overview |
| `details` part | 1 MiB ciphertext = **1 048 316 B** CBOR payload | notes, history, passkeys |
| Items per vault | 20 000 | manifest ≈ 1.1 MB at the limit (crypto §5.1) |
| Attachment | 256 MiB plaintext per file | OPEN-DM-4 |
| Attachments per account | 10 GiB | the array is large; this stops runaway uploads |

The payload limits follow from the part layout (crypto §4.1, §4.2): ciphertext = nonce (24) ‖
AEAD(`len` u32 ‖ payload ‖ padding to a multiple of 256) ‖ tag (16). The largest padded plaintext that
fits is `⌊(limit − 40) / 256⌋ × 256`, and the payload is 4 bytes less: 65 280 − 4 = 65 276 and
1 048 320 − 4 = 1 048 316. Writers refuse a larger payload; readers refuse a `len` above it (§1.1).

### 5.5 Indexes

`accounts(username)`; `webauthn_credentials(account_id)`; `devices(account_id)`; `sessions(token_hash)`,
`sessions(account_id, device_id)`; `items(vault_id, changed_seq)`; `attachments(vault_id, item_id)`,
`attachments(state, completed_at)`; `audit_log(account_id, ts)`; `account_events(account_id, id)`;
`ceremonies(expires_at)`, `ceremonies(window_id)`; `challenges(expires_at)`; `recoveries(account_id, state)`;
`device_vault_hwm(vault_id, after_seq)`.

---

## 6. What the server learns

| It learns | From | Avoidable? |
|---|---|---|
| Username, account/vault/item/device/attachment ids | tables | No (needed to route) |
| `item_type` of every item | record | Yes, crypto OPEN-5 (kept visible) |
| Item count per vault, part sizes in 256 B buckets, attachment sizes (64 KiB granularity + exact tail) | records, blobs | Partly (padding OPEN, TM OPEN-7) |
| Which item each attachment belongs to | upload path, commit `attachment_ids` | No, without breaking GC |
| When each item was created/changed, by which device, and how often (revision) | `items`, manifests | No |
| When each device signs in, unlocks, refreshes, from which tailnet node; when devices reboot (`boot_marker` changes) | `devices`, `sessions`, audit | Accepted (D44) |
| Which attachment is downloaded, when | attachment GET | No (TM-R35 exception) |
| HIBP 5-hex prefixes incl. decoys, not tied to account in storage; the live process sees the session | proxy | Partly (TM-R28) |
| Device names, platforms, YubiKey nicknames | tables | Accepted (D44): kept plain for alerts and the device list before unlock |
| `AuthKey` at every MP login, `RecoveryAuthKey` during recovery | requests | No (D19, crypto C2) |
| KDF params, public keys, `recovery_gen`, epochs, bundle hashes, restore/transition events | accounts, manifests | No (by design) |
| A recovery in progress: when, from which node and device | `recoveries` | No (D34 needs it) |

It never learns: titles, URLs, usernames, flags, folders, tags, any secret, rotation state, vault names,
item icons (§17: inside the encrypted overview; an icon write is an ordinary revision, so the server sees
only that the item changed, as for every edit, and roughly 1–4 KiB more overview, in 256 B buckets).
The owner accepted this list as it stands (D44).

**What a stolen database or backup allows (D32).** With no server pepper, a copy of `pvault.db` holds
`AuthHash`, `kdf_params` and `bundle_kek`, so whoever has it can guess `MP` offline at one client
Argon2id per guess (trial-unwrap of `bundle_kek`, crypto §2.5). Mitigations: the client-enforced ≥ 80-bit
`MP` (D33) and `age`-encrypted off-box backup copies (TM-R33). With the recovery kit, the same copy
decrypts everything at once (crypto §7.3).

---

## 7. On-device storage per platform

Allowed by D3 (key material, no vault secrets), D20 (site + username for platform autofill indexes),
D31 (remembered `KdfParams` + `HWM` persist on every device), D45 (iOS identity store incl. passkey ids)
and D30 (`chrome.storage.session` counts as RAM). Anything not in this table is
**not** written to disk. "Account record" = `{account_id, username, device_id, server URL, enrolment
time}`. "Verifier state" = remembered `KdfParams` (29 B incl. salt, TM-R1) + `HWM` for the account chain
and each vault chain (`seq`, 32 B hash) + `epoch_keys` (`user_key_epoch → user_ed25519_pk`, never
shrunk) + the transition checkpoints and the newest account-chain checkpoint per vault + the highest verified `paste_root_epoch` (crypto §23.5 check 6, orchestrator 2026-11-22, D72) + `last_restore`
(seq and hash of the newest restore manifest verified, crypto §5.5 step 3) + the highest web-bundle
`release_counter` seen (crypto §16; extension and native clients only).
Keyed per crypto §2.3/§5.1 by **`(server_origin, username)`**, holding the remembered `account_id`; an
`account_id` change is refused (CR-13).

| Platform | Location | Stored |
|---|---|---|
| **All** | (compiled in, not stored) | KDF floor/ceiling, web-bundle manifest public key (TM-R7), server identity = Tailscale IP `100.64.0.10` + host name (TM-R34, api.md §2, CR-7); optional since D78, and the client policy anchors since D75 (§20.6) |
| **iOS / iPadOS** | Secure Enclave, shared access group (app + AutoFill extension), `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, access control `.privateKeyUsage` + `.biometryCurrentSet` (D42) | `DeviceSignKP` (ECDSA P-256, non-exportable, crypto §8.1) |
| | Keychain, same group, `…WhenPasscodeSetThisDeviceOnly` | local blob `stored` (crypto §8.3): `local_blob ‖ platform_wrap(LocalWrapKey) ‖ boot_id ‖ not_after` |
| | Secure Enclave | `DeviceUnlockKey` (non-exportable) |
| | App-group container file (`NSFileProtectionCompleteUntilFirstUserAuthentication`) | account record, verifier state, device-local settings (lock timers, D22); during a recovery cool-down `recovery_id` + `not_before` only (never the kit, crypto §7.5) |
| | `ASCredentialIdentityStore` (D20, D45) | per login with a `host` URL entry: `ASPasswordCredentialIdentity(serviceIdentifier = host (.domain), user = username, recordIdentifier = item_id base64url)`; per passkey: `ASPasskeyCredentialIdentity(relyingPartyIdentifier, userName, credentialID, userHandle, recordIdentifier)`. Registered only per url-matching §7.3: **never** D24 (sensitive) items, `http` entries, entries on non-unique hosts, or `domain`, `prefix` and `regex` entries; archived and trashed items neither. Rebuilt after each sync; cleared on logout/revoke. Passkey credential ids and user handles allowed (D45). Subject to D40: if the Phase 7 test shows iOS offering identities more broadly than D7, the app stops registering them. |
| **Android** | Keystore EC key (StrongBox/TEE, `setUserAuthenticationRequired(true)` with `setUserAuthenticationParameters(T, AUTH_BIOMETRIC_STRONG)`, D42; non-exportable) | `DeviceSignKP` (ECDSA P-256, crypto §8.1) |
| | App-private files | account record; verifier state; settings |
| | Keystore (StrongBox/TEE) | `DeviceUnlockKey` (user-auth bound) |
| | App-private file | local blob `stored` |
| | (inline suggestions) | **nothing persisted in v1**: suggestions are built from the unlocked session at fill time; when locked, a single "Unlock Password Vault" dataset is offered (OPEN-DM-6) |
| **macOS / Windows desktop** | specified in Phase 9 (D51) | same rule as Linux: device key in the platform's hardware store where present, account record + verifier state in the app's data dir |
| **Linux daemon / CLI** | `~/.local/share/pvault/` (0700) | TPM-resident P-256 `DeviceSignKP` blob (usable only by this TPM), or without TPM `device.key` (0600) = Ed25519 seed **wrapped by `KEK`** (crypto §8.1); during a D74 key upgrade only, `device-key.upgrade` (0600: the new TPM blob and public key, crypto §25); `quick-unlock.server-refused` (`SHA-256(sign_pk)` of a key the server refused quick unlock for); `state.json`: account record, verifier state, settings; during a recovery cool-down `recovery_id` + `not_before` only; if the owner turned it on, the rescue copy (`rescue.md` §7): `rescue-copy.age` (ciphertext inside `age`), `rescue-copy.conf` (its public keys, tagged under the `KEK`), `rescue-copy.identity` (which YubiKey, no secret) |
| | `$XDG_RUNTIME_DIR/pvault/` (tmpfs) | local blob `stored` (TPM path only) |
| **Web viewer** (D38) | IndexedDB (origin `https://vault.example.com`) | `DeviceSignKP` as a **non-extractable** WebCrypto `CryptoKey`, plus, during an enrolment only, the `pending` key it registers (removed when the enrolment finishes or fails); account record; verifier state; settings; `paste_settings` `{notifications, autoCopy, defaultLifetime}` (paste.md §9, non-secret; parsed strictly, malformed = defaults; orchestrator 2026-11-25, D72), never a paste; `theme`, the account's UI theme as last synced (§2.9, not a secret; `/ceremony` on the same origin reads only this key, read-only). No local blob (no quick unlock: MP + YubiKey at every sign-in, D43), no session token (the token is an HttpOnly cookie, api.md §1.5), no Cache Storage / service worker |
| | `sessionStorage` | one non-secret reason code (why the page last locked or reloaded), carried across that one reload and removed when read |
| **Extension** | IndexedDB (extension origin) | `DeviceSignKP` non-extractable `CryptoKey` |
| | `chrome.storage.local` | account record, verifier state, settings (no item data); `pv_theme`, the account's UI theme as last read (§2.9, not a secret; pages also keep a copy in the extension origin's `localStorage` for the first paint; cleared when no account is left on the browser). Agent-session preferences only if agent mode is ever built (deferred, D50) |
| | `chrome.storage.session` (memory only, counts as RAM per D30), `setAccessLevel(TRUSTED_CONTEXTS)` | **session token only**; key material stays in the offscreen document's WASM instance (crypto §11, CR-17/DC-23). Lock = `storage.session.clear()` + close the offscreen document |

Item icons (§17) are never written to disk outside the encrypted item, on any device: no icon or
site cache in any of the stores above. The desktop app (and every other client) keeps decoded icons in
RAM only, keyed by item and icon hash (`icon::icon_hash`), rebuilt after unlock and dropped on lock.

Logout ("forget this device") deletes everything in the table for that account, revokes the device
(api.md §4.10) and clears the iOS identity store. That includes the verifier state: the device's
rollback memory is reset, and its next enrolment starts as a fresh device (crypto §5.3); the
confirmation says so (D105 (g)). Lock deletes nothing on disk (there are no secrets on
disk to delete) and drops RAM state.

---

## 8. OPEN items

| # | Question | Options | Recommendation |
|---|---|---|---|
| OPEN-DM-1 | What sharing (D15) still needs | (a) member list inside `VaultManifest`, signed by the owner; (b) server-only `vault_grants` | (a): today a malicious server could add a `vault_grants` row; harmless while every client ignores grants not in its own `AccountManifest`, but a second member's client needs a signed member list. Decide in Phase 10 (sharing, D51) together with TM-R3's out-of-band key verification. |
| OPEN-DM-2 | Plaintext encoding | CBOR / JSON | CBOR (§1.1) |
| OPEN-DM-3 | Card and identity autofill in web forms | v1 / later | **Closed by D68–D70 (owner, 2026-11-19)**: fill planned in form-fill phases F3 (identities) and F4 (cards); copy only until then |
| OPEN-DM-4 | Attachment size limit | 64 MiB / 256 MiB / 1 GiB | 256 MiB; attachments decrypt into RAM (crypto §6, D3), so very large files hurt phones |
| ~~OPEN-DM-5~~ | `boot_marker` to the server | — | **Closed (D44)**: sent; reboot times visible to the server, accepted. Policy, not security, on a rooted device (crypto §8.3). |
| OPEN-DM-6 | Android locked-state suggestions | none / persisted host+username index (D20) | None in v1; revisit in Phase 8 |
| OPEN-DM-7 | History cap | 100 / unlimited / by age | 100 per item, newest first |
| OPEN-DM-8 | Tombstone retention (180 d) vs. a device offline longer | longer retention / full resync | Full resync on `410 cursor_expired` (api.md §5.2); 180 d is ample |
| ~~OPEN-DM-9~~ | where the vault-client node list lives | — | **Closed (D47)**: root-owned `/etc/password-vault/clients.conf` (§5.2 "Not in the database"); the server can't widen its own gate |

## 9. Concerns for the owner

1. **Trash retention is client-enforced.** The server can't see `trashed_at`, so trashed items are only
   purged when some client unlocks the vault after the retention period. Nothing is lost by this; a
   trashed item just lives longer if you don't sign in.
2. ~~The iOS identity store holds more than site + username for passkeys.~~ Allowed by D45, subject to
   the D40 test in Phase 7.
3. **Device names and YubiKey nicknames are plaintext on the server** (accepted, D44), so alerts and the
   device list can name them. Don't put anything sensitive in them.
4. **Conflict copies** (api.md §5.5) can duplicate an item when two devices edit the same field offline
   from each other. Rare with one user and online-only clients, but visible.
5. **A stolen backup allows offline guessing of your master password** (D32), one Argon2id per guess.
   The ≥ 80-bit master password (D33) is what makes that impractical; keep the off-box copies
   `age`-encrypted (TM-R33).

---

## 10. Review resolution

Reviews: [review/crypto-protocol.md](review/crypto-protocol.md) (CR-*), [review/deploy-clients.md](review/deploy-clients.md) (DC-*).

| Finding | Change in data-model.md |
|---|---|
| CR-4 | `webauthn_credentials`: `aaguid`, `model`, `attestation_serial`; BE-flag credentials never stored. `ceremonies.window_id` for cross-ceremony `excludeCredentials`. |
| CR-5 / B11 | `ceremonies.purpose` = crypto §8.2's step-up list (`revoke`, `mp_change`, `restore`, `reanchor`, …); `sessions.kind` notes the `unlock` restriction; hardware P-256 device keys in §7. Step-up adopted by the owner (D42). |
| CR-6 | Account manifests forever; `device_vault_hwm`; vault manifests back to the oldest HWM of a non-revoked device seen within 180 days (crypto §5.6). |
| CR-7 | §7 "All" row: server identity = Tailscale IP + host name, compiled in. |
| CR-9 | `vault_settings` details: `hibp_decoy_key`. |
| CR-10 | `challenges.purpose` = crypto §8.1 enum + `op`, TTL per purpose. |
| CR-13 | Verifier state keyed by `(server_origin, username)` per crypto §2.3, incl. `epoch_keys`; `account_id` change refused. |
| CR-14 | `idempotency` caches no session-creating responses; text corrected. |
| CR-17 / DC-23 | Extension `storage.session` holds the token only, trusted contexts only, cleared on lock. |
| CR-18 / DC-3 | `rate_limits` keys per `(account, node)` or node; `ceremonies.authenticated`. |
| CR-20 | `self_grant` dropped (superseded by X-Wing, crypto §3.3); `signup` session kind removed; `next_challenge` TTL in `challenges`. |
| DC-2 / B16 | Node list kept outside the DB, root-owned `/etc/password-vault/clients.conf` (D47; OPEN-DM-9 closed). |
| DC-26 | `server_meta.restore_pending`, cleared by the kind 0x02 account commit; `account_manifests.kind`. |
| Others | Not in this file's scope. |

**Sync pass with revised crypto.md (2026-11-12):** `user_kem_pk` (1216 B) and 1168 B grants (X-Wing);
`self_grant` dropped; (the `bundle_kek_at_rest` + peppered `auth_hash` of this pass were removed again by
D32); `sign_alg` and
challenge `purpose` as crypto §8.1 codes; manifest tables gain `kind` / `signer_epoch`; new
`account_epoch_keys`; retention per crypto §5.6; hardware device keys and KEK-wrapped Linux key in §7;
extension `storage.session` = token only. No `SYNC:` notes remain.

---

## 11. Owner decisions applied (2026-11-12)

| D | Change in this file |
|---|---|
| D29 | none here; iOS `DeviceSignKP` storage unchanged (development-signed builds change only how the app is installed, api.md §2) |
| D30 | §7 extension row: `chrome.storage.session` counts as RAM. |
| D31 | §7 intro: remembered `KdfParams` + `HWM` persist on every device (was "pending confirmation"). |
| D32 | `accounts.auth_hash` = Argon2id over `AuthKey`, no pepper; `bundle_kek_at_rest` replaced by `bundle_kek` (105 B, stored as uploaded); §6 states what a stolen DB/backup allows and the D33/TM-R33 mitigations; concern 5. |
| D33 | §6 and concern 5 cite the ≥ 80-bit MP rule. |
| D34 | `recoveries` table rewritten as a state machine (`pending`/`claimed`/`finished`/`cancelled`/`superseded`/`expired`, 24 h `not_before`, 72 h claim window); `accounts.state` no longer has `recovery_pending`; `recovery_expired` event; §7 lists `recovery_id` + `not_before` as the only persisted recovery state. |
| D35 | `user_kem_pk` and `vault_grants.grant` are X-Wing, fallback sizes removed. |
| D36 | §3.1 `sensitive` = UI policy enforced by core and daemon. |
| D38 | `devices.platform` adds `macos`, `windows`; client role per platform; `web` session kind for the viewer; §7 "Web viewer" row; `allowed_frame_origins` written only by the native editor or the extension's confirm sheet. |
| D40 / D45 | §2.4 rule and §7 iOS row: passkey credential id + user handle allowed in the identity store, subject to the Phase 7 test; concern 2 closed. |
| D41 | `server_meta.setup_token_hash` / `signup_closed`; token file listed under "Not in the database". |
| D42 | `ceremonies.purpose` cites D42. |
| D43 | `sessions.kind = web`; web viewer has no quick unlock. |
| D44 | §6 rows for boot times, device names and nicknames marked accepted; OPEN-DM-5 closed; concern 3. |
| D47 | `clients.toml` → `/etc/password-vault/clients.conf` (StableID list); OPEN-DM-9 closed. |
| D49 | New `allowed_frame_origins: [* AllowedFrameOrigin {origin, top}]` in `LoginOverview` (overview part; name and shape from url-matching §3, malformed elements kept and inert). |
| D50 | `rotation_log` type, `via: "agent"`, `agent_exposure` and `vault_settings.rotation.agent_categories` reserved/deferred until an agent is built; `RotationDetails.attempts` gains `found_by` and `locating_ms` (rotation-agent §2.4, §2.8); extension `storage.local` no longer holds agent-session preferences; outcome/health references now rotation-agent §3.1/§3.2. |
| D51 | Sharing is Phase 10 (OPEN-DM-1); macOS/Windows storage specified in Phase 9. |

## 12. Phase 1 implementation feedback (2026-11-12)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §1.1 | Reader rejections listed in full (tags, simple values, trailing bytes, depth from level 1) | `src/model/mod.rs`, `src/model/cbor.rs` |
| §1.1 | NFC on write applies to display text only, never to secrets, usernames or URLs | `src/model/common.rs` (`nfc`) |
| §1.2 | Rule 6: field limits checked on decode only for `v ≤ 1`; `v = 0` refused | `src/model/item.rs` (`PartVersion`) |
| §1.2 | Rule 7: parts needing a newer reader and unknown types are never re-encoded; merges keep their ciphertext | `src/model/item.rs` (`ModelError::ReadOnly`) |
| §2.4 | `Otp`: seed 10–256 B, period 1–3600 s, `encoder=` (Steam) refused | `src/otp/mod.rs`, `src/otp/uri.rs` |
| §3.2 | `generator_policy` schema defined (`GeneratorPolicy`, `CharSet`) and its rules | `src/generator/policy.rs` (`PasswordRules`, `resolve_policy`), `src/model/rotation.rs` |
| §4.3 | Tag comparison key = NFC, `lower(upper(c))`, NFC; first spelling kept | `src/model/common.rs` (`casefold_tag`, `normalise_tags`) |
| §5.2 | `sessions.stepup_target` and `ceremonies.stepup_target` (new columns) | `src/device/stepup.rs` (`StepUpRecord.target`) |
| §5.4 | Payload limits 65 276 B (overview) and 1 048 316 B (details), derived from the ciphertext limits | `src/model/mod.rs` (`MAX_OVERVIEW_PAYLOAD`, `MAX_DETAILS_PAYLOAD`) |
| §7 | Verifier state also holds the checkpoints and `last_restore` (restore-replay fix, crypto §5.5) | `src/manifest/state.rs` (`VerifierState`) |

## 13. Phase 2 implementation feedback (2026-11-13)

| § | Change | Code (`crates/pvault-server/` unless a path says otherwise) |
|---|---|---|
| §5.2 (Phase 2, signup_webauthn) | `webauthn_credentials`: `credential` = `AttestedPasskey` JSON, `attestation_serial` information only (index dropped), new `sign_count`; `ceremonies`: state types, new `options` column, `attestation_result` content; `signups` described | `crates/pvault-server/src/db/schema/0002_signup_webauthn.sql`, `src/routes/signup_webauthn/store.rs` |
| §5.5 | Indexes `sessions(device_id)` and `ceremonies(device_id)` (device revoke ends a device's sessions and drops its ceremonies, api.md §4.10); migration 3. Device names: 1–64 characters, trimmed, no control characters (Phase 2, `auth` agent) | `crates/pvault-server/src/db/schema/0003_auth.sql`, `src/routes/auth/devices.rs` |
| §5.2 `vaults` | New column `tombstones_purged_seq` (migration 0004) so a delta older than the purged tombstones answers `410` | `src/db/schema/0004_sync.sql`, `src/routes/sync/retention.rs` |
| §5.2 retention | The daily job written out (bound `min(pinning after_seq, head_seq − 49)`; pins only from non-revoked devices seen within 180 days; tombstones deleted after 180 days; stale `device_vault_hwm` rows dropped). A tombstone row deleted after 180 days frees its id in the server's view; client ids are random UUIDs, so reuse is not expected | `src/routes/sync/retention.rs` |
| §5.2 `account_events` | Sync kinds added: `mp_changed`, `kit_regenerated`, `policy_changed`, `keys_rotated`, `vault_created`, `vault_deleted`, `restore_acknowledged`, `recovery_superseded` | `src/routes/sync/common.rs` |
| §5.2 `items` | A deleted vault's live items become tombstones (blobs cleared) in the delete's transaction | `src/routes/sync/store.rs` (`delete_vault`) |
| §5.5 | Indexes `vault_grants(account_id)`, `account_manifests(account_id, kind, seq)` (latest restore lookup), partial `items(deleted_at)` (tombstone purge) | `src/db/schema/0004_sync.sql` |
| §5.2 (Phase 2, server) | `recoveries.reminder_sent_at` (migration 5) and a partial index on open rows by `claim_until`; `account_events.kind` gains `recovery_claimed` and `recovery_superseded`; audit events `recovery_claimed`, `recovery_superseded`; a device created by a recovery has `enrolled_origin = "(recovery)"` | `crates/pvault-server/src/db/schema/0005_recovery.sql`, `crates/pvault-server/src/routes/recovery/` |
| §5.2 `attachments` | New column `updated_at` (last create/part): an `uploading` row idle for 24 h is garbage-collected (api.md §6). Index `(state, updated_at)` | `src/db/schema/0006_misc.sql` |
| §5.2 `push_outbox` | New column `next_attempt_at` (retry back-off of the Pushover sender, api.md §7.2), default 0. Index `(sent_at, next_attempt_at)`. Sent rows are deleted after 30 days | `src/db/schema/0006_misc.sql`, `src/routes/misc/push.rs` |
| §5.2 `hibp_cache` | `body` stored **uncompressed** for now (SPEC-DEVIATION: zstd would be a second new dependency; a padded range is ~35 KB and the table is pruned to 7 days, so a single user's cache stays small). Index on `fetched_at` for pruning | `src/db/schema/0006_misc.sql`, `src/routes/misc/hibp.rs` |
| §5.2 `account_events` | `kind` also takes `reanchor` (api.md §5.2 says a manual re-anchor becomes an account event): `{vault_id, from_seq, to_seq, device_id}` | `src/routes/misc/audit.rs` |
| §5.3 | The GC also sweeps files under `blobs/` with no row, older than 24 h (crash leftovers) | `src/routes/misc/attachments.rs` |
| §5.4 | "Attachments per account" = the sum of `size` (blob bytes, every state) over the vaults the account owns | `src/routes/misc/attachments.rs` |
| §5.2 retention | Data review (findings 1, 5): the bound also takes the fresh-device anchor (head checkpoint and latest restore checkpoint of every granted account; no checkpoint → no pruning), pins follow `devices.last_seen_at`, and the window is 190 days. Supersedes the row above | `src/routes/sync/retention.rs` |
| §5.2 `server_meta` | Keys `restore_handled` and `audit_chain_alerted` (no migration: key/value rows) | `src/routes/sync/restore.rs`, `src/routes/misc/audit.rs` |
| §5.2 `attachments` | Orphans of live items kept 7 days and re-linkable; `attachment_ids` absent = unchanged (finding 3) | `src/routes/misc/attachments.rs`, `src/routes/sync/vault_write.rs` |
| §5.2 `audit_log` | Pruned by id, verified daily, anchored in each backup's `backup.json` (finding 9) | `src/routes/misc/audit.rs`, `crates/pvault-admin/`, `deploy/backup.sh` |

## 14. Phase 3 implementation feedback (2026-11-15)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §2.1, §2.10 | New item type `keyring_secret` = `0x0006` for the Secret Service (D8): attributes in the overview, secret + content type in the details, limits 64 attributes / 256-char names / 1024-char values / 256-char content type. Golden payloads `keyring_secret_*` and `neg_keyring_*` from `gen_golden.py` | `src/model/kinds.rs` (`KeyringSecretOverview`, `KeyringSecretDetails`), `src/model/mod.rs` (`ItemType::KeyringSecret`, `MAX_KEYRING_*`), `tests/data/model/` |
| §2.8 `ssh_key` | The ssh-agent serves Ed25519, ECDSA (P-256/384/521) and RSA of at least 2048 bits (`rsa-sha2-256` / `rsa-sha2-512`, blinded; never SHA-1). `sk-*` keys stay valid data but are not served (they need the token), nor are shorter RSA keys | `crates/pvault-daemon/src/ssh_agent/keys.rs` |
| §2.8 `AgentPolicy.confirm` | `per_session` is implemented as "once per unlock" (owner, 2026-11-15): one approval per key per unlock; the decrypted key is kept until the next lock, then wiped | `crates/pvault-daemon/src/ssh_agent/mod.rs` |

## 15. Phase 4 implementation feedback (2026-11-17)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §2.4 `PasskeyRef`/`PasskeySecret` (owner to confirm) | **Where a new passkey goes.** Into the login (writable vault, offered for passkeys) that already has a passkey with the same `rp_id` **and** `user_handle` ("same account"), added next to it: an older credential is never overwritten (the RP may still know it; the owner deletes it in the editor). Otherwise a new login: title = the core's `title` parameter, trimmed and cut to the title bound, else the RP ID; `rp.name` is never used (page-controlled text, review P4C concern C2). Per client: the extension (standalone WASM, and paired through the desktop daemon) and Android pass none (title = the RP ID); iOS passes what the owner typed in its title field (prefilled empty, the RP ID as placeholder; empty = the RP ID), cleaned by the FFI. `username` = `user.name`, one `host` URL entry (D7) for the calling frame's origin (extension) or `https://<rp_id>/` (mobile default), in the named vault or the account's only writable vault, not counting the daemon's Keyring vault (D63/D64; orchestrator 2026-11-18, owner bug: the Keyring vault made every unnamed create `vault_choice_required`; owner to confirm; it can still be named) (else `vault_choice_required`, review P4B-5). Adding to a sensitive login needs the re-auth (D24); in the extension every create and assertion asks for the `MP` anyway (TM-R26 per-use UV, C2), which covers it. New credentials: ES256 only, 32-byte random credential id, AAGUID zero, fmt `none`, BE = BS = 1, sign count 0, PKCS#8 private key; EdDSA (`alg -8`) entries are kept but can't assert yet (`passkey_bad_key`). Assertions write nothing (`last_used_at` stays unset) | `src/passkey/mod.rs`, `src/client/passkeys.rs` (`passkey_create`, `passkey_assert`, `passkey_refs`, `all_passkey_refs`, `passkey_account`, `passkey_excluded`, `passkey_vault`) |

## 16. Theming (2026-11-18)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §2.9 `vault_settings.theme`, §4.1 | **Account UI theme** (owner request 2026-11-18, orchestrator OK): optional `theme` in the personal vault's `vault_settings` overview, `"graphite"` (default), `"signal"` or `"kreatura"` (2026-11-25); unknown kept verbatim and shown as the default; ordinary §5.5 merge; web viewer read-only; devices may cache it unencrypted for pre-unlock screens | `src/theme.rs` (`Theme::parse`), `src/model/kinds.rs` (`VaultSettingsOverview::theme`), `src/client/theme.rs` (`theme`, `theme_value`, `theme_known`, `set_theme`) |

## 17. Item icons (2026-11-18)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §2.4 `icon`, §6, §7 | **Item icons** (owner-approved proposal, orchestrator 2026-11-18): optional `icon: ItemIcon {png, host, captured_at}` in the login overview; stored format 32×32 8-bit RGBA PNG ≤ 4 KiB re-encoded by the core from an untrusted PNG (≤ 16 KiB, ≤ 64×64, PNG only, no APNG, decoder memory capped at 64 KiB, text and ICC chunks never inflated); written only by the extension's fill/save path under the host rule, the 30-day refresh rule and a rate limit (1 per item per minute, 20 per 10 minutes, per extension instance / NM connection); removable in native editors; an invalid stored icon is shown as none and kept verbatim; never on security surfaces; not a D20 field; never on disk outside the item (RAM caches only); merges as one field without a conflict copy (api.md §5.5). List rows carry an icon key (hex SHA-256), and clients fetch decoded RGBA per item | `src/icon/` (`normalize_png`, `decode_stored`, `icon_hash`, `page_host`, `icon_wanted`, `IconRateLimiter`), `src/model/login.rs` (`ItemIcon`, `StoredIcon`, `LoginOverview::icon`), `src/client/icon.rs` (`item_icon_wanted`, `set_item_icon(_prepare)`, `commit_item_icon`, `remove_item_icon`, `item_icon_pixels`), `src/client/merge.rs`, `src/matcher/view.rs` (`icon_key`) |
| §17 (desktop, Linux daemon, 2026-11-19) | **Daemon and desktop clients.** IPC: `ItemSummary.icon` (the key: hex SHA-256 of the stored icon, or `app:` + 16 hex for a Linux keyring item that names an app), `Request::ItemIcons {items}` (≤ 100; 32×32 RGBA pixels: stored icon, else the Linux app icon; allowed for the window, picker, CLI and tray panel, no approval) and `Request::RemoveItemIcon` (the editor's "Remove icon", an ordinary edit). Paired native messaging (D65): `set_item_icon {vault_id, item_id, page_url, png}` (base64url, size checked before decoding, the core's checks, per-connection `IconRateLimiter` checked before decoding, ignored while locked, never prompts, refusals logged by code only) and `item_icons {items}` (≤ 50, stored icons only). RAM only: the daemon's decoded pixels (by item id and icon hash, ≤ 2,000) and app lookups live in the unlocked vault and go at lock and sign-out; clients keep pixels by (item, key) in RAM. **Linux app icons for keyring items** are looked up locally each unlock (`.desktop` entries + icon themes, PNG only, through `normalize_png` + `decode_stored`), never stored or synced; not built on Windows. Shown in lists and the item view header only | `crates/pvault-native/src/ipc/proto.rs`; `crates/pvault-daemon/src/{app_icons.rs, backend/icons.rs, backend/vault.rs, nm/mod.rs}`; `crates/pvault-ui/src/item_icon.rs`; `crates/pvault-desktop/src/screens/items/`; `crates/pvault-picker/src/item_icons.rs` |
| §2.4 `icon`, §17 (icons-sharp, owner 2026-11-19: "icons are pixelated" on a 4K HiDPI screen, 32 px too small → 64) | **Stored size 64×64.** `normalize_png` takes ≤ 32 KiB, ≤ 128×128 input (decoder memory ≤ 128 KiB), scales with `icon::resample` (area / box filter down, bilinear up, alpha-weighted, aspect kept; never nearest neighbour) to exactly 64×64 RGBA, stored ≤ 12 KiB. `decode_stored` also accepts the **legacy** 32×32 ≤ 4 KiB icons written before (no data loss); `icon_stale` / `icon_wanted` treat a legacy icon as stale, so the next matching fill replaces it whatever its age (`stored_is_current`). Merge, host rule and rate limit unchanged. Clients get RGBA at the stored size and draw it at the tile's size in **physical pixels** with smooth scaling: Rust clients through `icon::resample` (no per-client scaler), JS / Swift / Kotlin through the platform's high-quality scaling. **Linux app icons** go through a separate bounded local decoder, `icon::decode_local_png` (PNG only, ≤ 256 KiB, ≤ 256×256, decoder memory ≤ 1 MiB, no APNG), never through the stored-icon normaliser: the largest PNG of the theme (256, 128, 96, 64, 48, 32 px, then `scalable`, then `pixmaps`), kept in RAM at up to 128 px. IPC `ItemIconView` gains `width` / `height` (each 1–128, `rgba` exactly `w × h × 4`, checked when read), `ItemIcons` batches ≤ 40; NM `item_icons` ≤ 40 items, each `{vault_id, item_id, width, height, rgba}`; NM `set_item_icon` `png` ≤ 32 KiB decoded | `src/icon/{mod.rs, resample.rs}` (`ICON_SIZE`, `LEGACY_ICON_SIZE`, `resample`, `decode_local_png`, `stored_is_current`, `IconPixels::from_rgba`); `crates/pvault-native/src/ipc/proto.rs`; `crates/pvault-daemon/src/{app_icons.rs, backend/icons.rs, nm/mod.rs}`; `crates/pvault-ui/src/item_icon.rs` |
| §17 (icons-display-fix, owner 2026-11-19: "icon works in details but not in the list") | **Extension popup match rows show the icon.** The match list (`matches_json`) still carries no icon key, since it also feeds the in-page UI, a security surface that never shows one. The popup asks `vault.itemIcons` (NM `item_icons` paired, WASM standalone, ≤ 40 per request) by (vault id, item id) for its match rows and keeps the answer in page memory per item until the popup closes or locks. Sibling rows (TM-R25), search results not saved for the page, confirmation sheets and all in-page UI keep the letter tile. No core, NM or WASM change | `extension/src/popup/matches.ts` (`matchRowIconKey`, `matchRow`) |

## 18. Pastes (D72, 2026-11-22)

Per-user paste store. Crypto: crypto.md §23; wire: api.md §18; clients: [paste.md](paste.md). Pastes
are **not items**: no `item_type`, no vault, no manifest entry, no history, no tombstone.

### 18.1 Paste body (plaintext CBOR, encrypted under `PasteKey`)

```cddl
PasteBody = {
  v: uint, ? min_reader: uint,              ; §1.2 rules (v = 1)
  kind: "text" / "file",
  ? text: tstr,                             ; kind "text"; NFC not applied (sent as typed/copied)
  ? file: PasteFile,                        ; kind "file" (images are files with an image MIME type)
  secret: bool,                             ; D72 P5: masked, 30 s clear, never previewed
  ? source: "typed" / "clipboard" / "clipboard_sync" / "share" / "page" / "item",
  ? page_url: tstr,                         ; "send this tab" (≤ 8 KiB); shown as text, opened only on click
  ? title: tstr,                            ; optional label, ≤ 256 chars
}
PasteFile = {
  name: tstr,                               ; ≤ 255 chars, path separators and leading dots stripped on save
  mime: tstr,                               ; ≤ 255 chars, as sent; a hint for previews, never trusted
  size: uint,                               ; plaintext bytes
  chunk_size: uint,                         ; 65536
  blob_hash: bstr .size 32,                 ; SHA-256 of the blob (crypto §23.4)
  key: bstr .size 32,                       ; FileKey
  ? width: uint, ? height: uint,            ; images, informational
}
```

Rules: exactly one of `text` / `file`, matching `kind`; `text` ≤ the details payload limit (§5.4) minus
the other fields; unknown keys kept and ignored (§1.2). A reader refuses a body that breaks these rules
(shown as "unreadable paste", never partially).

### 18.2 Server tables

**`accounts`** gains (migration):

| Column | Type | Class | Notes |
|---|---|---|---|
| `paste_root_grant` | BLOB NULL | C | 1168 B HPKE grant (crypto §23.2) |
| `paste_root_sig` | BLOB NULL | P | 64 B Ed25519 |
| `paste_root_epoch`, `paste_root_user_epoch` | INTEGER NULL | P | |
| `paste_seq` | INTEGER | P | default 0; the account's paste sequence (api §18.4) |

**`pastes`**

| Column | Type | Class | Notes |
|---|---|---|---|
| `paste_id` | BLOB PK | P | client-generated, 16 B |
| `account_id` | BLOB | P | FK `accounts` (cascade) |
| `sender_device_id` | BLOB | P | the creating session's device |
| `sender_session_id` | BLOB | P | the creating session; only it may send parts and complete an unfinished upload (phase 1 review fix) |
| `target_device_id` | BLOB NULL | P | |
| `paste_root_epoch` | INTEGER | P | |
| `client_created_at` | INTEGER | P | sender clock (in the AD) |
| `created_at` | INTEGER NULL | P | server time at completion; NULL while uploading |
| `expires_at` | INTEGER NULL | P | NULL = never |
| `burn`, `pinned` | INTEGER | P | 0/1 |
| `record` | BLOB | C | crypto §23.3 |
| `blob_size`, `blob_hash`, `received` | INTEGER/BLOB NULL | P/H | as `attachments` |
| `state` | TEXT | P | `uploading`, `complete`, `taken` (a one-time file between take and blob deletion) |
| `taken_session_id`, `taken_at` | BLOB/INTEGER NULL | P | only for `taken` |
| `updated_at` | INTEGER | P | last create/part/update (GC of stale uploads) |

Indexes: `pastes(account_id, state, pinned, created_at)`, `pastes(expires_at)`, `pastes(state, updated_at)`.
Blobs: `paste-blobs/<first 2 hex>/<paste_id hex>` and `paste-blobs/tmp/<id>.part`, same modes and sweep
rules as `blobs/` (§5.3, api §6).

**GC** (every 60 s, and once at start-up): with a finite `paste.max_lifetime` (install-policy option
30), complete pastes with `expires_at` NULL (kept "forever" before the cap was set) first get
`expires_at = created_at + cap`, `paste_seq` bumped so clients see it (D90 addendum); then complete
pastes with `expires_at ≤ now` → row and blob deleted, `paste_seq`
bumped; `taken` rows 10 min after `taken_at` → row and blob deleted; `uploading` with `updated_at`
older than 1 h → deleted. Rows are deleted before their files. `secure_delete=ON` (§5.1) overwrites the
freed pages.

### 18.3 Limits (orchestrator 2026-11-22, D72; configurable in `/etc/password-vault/server.toml` `[paste]`)

| Thing | Default | Allowed range | Reason |
|---|---|---|---|
| `max_file_bytes` (plaintext per file) | **100 MiB** (D72 P7) | 1 MiB – 256 MiB | files decrypt into RAM (D3); 256 MiB is the attachment ceiling (OPEN-DM-4) |
| Text / record | 1 MiB record (details-part limit) | fixed | |
| `account_bytes` (sum of record and blob sizes, any state) | **10 GiB** | 1 – 100 GiB | separate from the 10 GiB attachment quota; with never-expiring pastes allowed (P8) the store can grow, the array is large |
| `max_live` (pastes per account, any state) | **5 000** | 100 – 50 000 | keeps the header list ≤ ~1.5 MB and the client's RAM list small |
| Lifetime | default 7 days on the client (P8); server accepts 60 s – 366 days or never | | |

### 18.4 Backups (orchestrator 2026-11-22, D72)

Pastes are durable data once "never expire" and pins exist (D72 P8), so the paste columns, the `pastes`
table and `paste-blobs/` are **in** the nightly backup and its `age`-encrypted off-box copies, like the
rest of `pvault.db` and `blobs/`. Consequence, accepted: a deleted, expired or taken paste can survive
in backups for the backup retention (7 nightly snapshots, and the one from before the last upgrade, which
`setup.sh --rollback` needs, until the next upgrade) and, after a restore, a taken one-time paste
reappears. The server deletes every paste whose `expires_at` has passed (rows and blobs) in its
start-up step, before it accepts a request, on every start, so a restored database never serves an
expired paste (choice of phase 1b, orchestrator to confirm: `restore.sh` may only use `pvault-admin`).

### 18.5 What the server learns, on-device storage

- Server: api.md §18.9 (added to §6's list; accepted by D72 P9).
- Devices: **nothing on disk** for pastes. Decrypted bodies, files and previews are RAM only and are
  dropped on lock; the paste-root key is RAM only. Device-local **settings** (non-secret, D20/D31
  class) are persisted like the other settings: notifications on/off, auto-copy on/off, clipboard sync
  on/off and its lifetime, the default lifetime and target (paste.md §9). A file reaches disk only
  through an explicit "Save as…" (crypto §6 export rule) or the platform's share sheet chosen by the
  user.

## 19. One Keyring vault per Linux device (D73, 2026-11-24)

D73 replaces the single account-wide Keyring vault (§2.10, §4.1) with one vault per Linux device plus
one shared vault. No server, crypto or API change: everything below lives in the encrypted
`vault_settings` item and in the daemon.

### 19.1 The `keyring` field

`vault_settings` overview (§2.9) gains one optional key:

```cddl
? keyring: { device: id } / "shared"   ; D73: whose Keyring vault this is
```

- `{device: id}`: the Keyring vault **of that device** (its `device_id`, 16 bytes). Its Secret Service
  writes here.
- `"shared"`: the **shared** Keyring vault: read by every Linux device's Secret Service, written only
  by an explicit move (§19.5).
- A value of any other shape is kept verbatim (§1.2 rule 1) and makes the vault a Keyring vault of no
  device: never exposed, never a default vault.

**Set once; never changed by a merge** (like `hibp_decoy_key`): once one side of a merge has a value,
the remote (first-written) value wins, a local change or removal is dropped, and the key never causes a
conflict; a conflict copy carries the same value. Clients never write it after the vault exists, except
the one-time claim (§19.4), which sets it where it was absent.

The binding is the **device id**. The title is display only: the daemon names its own vault
`"Keyring – <device name>"` (U+2013, the device's name from its device state) and the shared one
`"Keyring – shared"` (orchestrator 2026-11-24: never exactly `"Keyring"`, the title clients from
before D73 look for, so an old build can't adopt the shared vault). Like every vault name the field sits in the AEAD-encrypted settings item covered by the
vault manifest: the server can't forge or move it; any device of the account can write it (as today
for any item; with sharing, OPEN-DM-1, a co-writer too).

### 19.2 Roles

Core `Client::keyring_role(vault)` classifies an **owned** vault (role `owner`; any other vault is never
a Keyring vault):

| Role | Rule |
|---|---|
| `Device(id)` | `keyring = {device: id}` |
| `Shared` | `keyring = "shared"` |
| `Other` | `keyring` holds anything else |
| `Legacy` | no `keyring` key and the title is exactly `"Keyring"` (§4.1 before D73: the vault the desktop used) |
| none | anything else |

`is_keyring_vault` (§4.1) is true for **every** role: no Keyring vault is ever a new item's default
vault or the personal vault by its name alone. A vault with a `keyring` key counts whatever its title,
so a renamed one stays excluded (new builds only: a client built before D73 knows only the title
`"Keyring"`).

For device D the daemon uses:

- **own vault**: the `Device(D)` vault (the lowest vault id if several);
- **shared vault**: the `Shared` vault (the lowest vault id if several);
- **exposed** over `org.freedesktop.secrets` (TM-R21): own + shared, nothing else. Another device's
  vault, a `Legacy` vault and an `Other` vault are never exposed.

### 19.3 Reads, writes and clashes (Secret Service)

- **List and search** (collection `Items`, `SearchItems`, the locked index, the D63 snapshot) see the
  own items and the shared items. **Clash** = the same attribute map, compared exactly (names and
  values byte for byte; the label is ignored). On a clash the **own item wins**: the shared one is
  left out everywhere (list, search, `GetSecret`, the locked index and the D63 snapshot), so one
  device's own "Chromium Safe Storage" hides a shared one with the same attributes.
- **Create** (`CreateItem`, the import) writes to the own vault, creating it if missing (§19.4 for the
  one exception).
- **Update of an own item**: in place, as before.
- **Update of a shared item** (`SetSecret`, the `Label` / `Attributes` setters, `CreateItem` with
  `replace`): **copy-on-write**: the updated item is written as a new item in the own vault (label,
  attributes, secret and content type from the shared item with the change applied; `created_at` kept)
  and the shared item is left unchanged. With unchanged attributes the copy hides the shared item (the
  clash rule); after an attribute change both are visible (they no longer clash). The copy has a new
  D-Bus id; the connections that held grants on the shared item get the same grants on the copy, and
  `CreateItem(replace)` returns the copy's path.
- **Delete of a shared item** over D-Bus: refused with `org.freedesktop.DBus.Error.NotSupported`.
  Moving or trashing a shared item is an owner action in the app or the CLI.
- Every keyring write sets `updated_by` (§2.3) to the writing device, so later items show where they
  came from (items written before D73 have none).

### 19.4 Creating the own vault, and the claim of the legacy vault

The daemon creates its own vault (`keyring = {device: D}`, title `"Keyring – <name>"`) when it first
needs to write one (an app's create, a copy-on-write, an import, a generation record, §19.6; a
record goes to the legacy vault instead while one is unclaimed). **While a
`Legacy` vault exists, no daemon creates an own vault**: the write fails (`keyring_unclaimed`: "the old
Keyring vault isn't claimed yet; run `pvault keyring claim` on the device it belongs to") and the
daemon logs a warning at every unlock and reports it in the session status
(`SessionStatus::keyring_claim_pending`: `pvault status` prints it, the window marks the keyring's
footer dot and Settings → Background services; orchestrator 2026-11-24). Otherwise the first device to write would get a vault next to
the legacy one and the claim would leave it with two (vaults can't be deleted from a client today).

**Claim** (`pvault keyring claim`, IPC `KeyringClaim`): one-time, explicit, run on the device the legacy
vault belongs to (the desktop). It needs the owner connection and a D46 touch. It refuses if this device
already has an own vault or no `Legacy` vault exists. Before asking, it lists every `keyring_secret`
item in the legacy vault by **label only** (never a secret), with its created/modified times and, when
`updated_by` is set, the device that last wrote it. It says plainly that items written before D73
carry no device, so it **can't tell** which device imported them (the import keeps the source
item's times, so the dates don't tell either); to find another device's items, compare with that
device's `pvault keyring import --dry-run`, which lists its gnome-keyring labels. The claim then sets
`keyring = {device: D}` and the title `"Keyring – <name>"` in one settings edit. No item is moved.
Items that belong elsewhere are moved (§19.5) or trashed by the owner afterwards.

### 19.5 Moving items between Keyring vaults

`pvault keyring move <item> --to shared|own|<device>` (IPC `KeyringMove`); `pvault keyring share
<item>` and `unshare <item>` are short for `--to shared` and `--to own`. `<device>` is another device's
name or id; its Keyring vault must exist (only that device's daemon creates it). Owner connection +
D46 touch. A move **copies** the item (label, attributes, secret, content type, times) into the target
vault and **trashes** the source item (restorable from the trash for `trash_retention_days`). The copy
has a new item id, so a D63-remembered app is asked again once for it. The shared vault is created
(`keyring = "shared"`, title `"Keyring – shared"`) by the first move into it. Only `keyring_secret` items move;
daemon records (§19.6) never do. The desktop app offers the same as an item action on keyring items.

### 19.6 Daemon generation records

The daemon's per-device generation records (D63 remembered apps, D64 quick unlock, the lock settings,
D72 paste settings; secure notes titled with the device id) are **written to the own vault**; while
the device has none and an unclaimed legacy vault exists, **into that legacy vault** (orchestrator
2026-11-24), so settings keep working before the claim (Secret Service items still wait for it). To read,
the daemon takes this device's **highest** record from **every** Keyring vault it can read (own, legacy,
shared, other devices'), so a record written to the legacy vault before D73 still guards against a
rolled-back file. Records stay hidden from every IPC client in every Keyring vault. D63's
`keyring-apps.bin` and the Secret Service's `keyring-index` are device-local files and don't change
(the index's public ids are keyed hashes of item ids, unique across vaults).

### 19.7 Device rename and revoke

- **Rename**: at each unlock the daemon renames its own vault to `"Keyring – <current name>"` if the
  title differs. Other devices' vaults are left to their daemons.
- **Revoke**: nothing automatic. The revoked device's vault and items stay; no Secret Service exposes
  them; the app and `pvault vaults` show its Keyring role, and the owner may move its items to the
  shared vault or trash them.

### 19.8 Import

`pvault keyring import` writes into the own vault (§19.4 rule while a legacy vault exists), so a new
device never clashes with another device's items. Conflicts (§2.10 identity: same label and
attributes, different secret) can only come from the device's own earlier items.

## 20. Install policy, keyless mode, MDS, gate modes (D75–D78, owner 2026-11-25)

Status: **spec, not built**. Design: install-policy.md, crypto §26, api.md §19–§21.

### 20.1 Account policy in the personal vault (signed, install-policy §5)

`vault_settings` (0x0101) of the **personal vault** gains, in its overview part:

```cddl
? account_policy: {
    v: 1,
    ? security_mode: "keyed" / "keyless",     ; written only by crypto §26.6's transitions
    ? mode_since_ms: uint,                    ; when that transition was applied on the server
    ? mp_min_bits: uint .ge 80,               ; raise-only (D79)
    ? mp_max_age_s: uint, ? idle_lock_s: uint, ? clipboard_clear_s: uint, ? mobile_bg_lock_s: uint,
    ? pin_min: uint, ? pin_tries: uint,
    ? approval: "touch" / "touch_or_biometric",
    ? quick_unlock: "all" / "mobile_only" / "none",
    ? keyring_until_reboot: "forbid", ? persistent_quick_unlock: "forbid", ? ssh_session_confirm: "forbid",
    ? features_off: [* ("ssh_agent" / "passkeys" / "fill_cards_ids" / "paste")],
    ? revision: uint,                         ; 1 for the first record, +1 per write (IP-1 Q3)
    ? prev_hash: bstr .size 32,               ; record hash of the predecessor (IP-1 Q3)
    ? loosened_by_action: bstr .size 16,      ; keyless: the `action_id` of the finished `policy` action whose params hash = SHA-256 of this record's
                                              ; canonical CBOR without this key (`params_hash` below); keyed: the `event_id` of the `policy_step_up` account event; security_mode changes:
                                              ; the `key_add` action id or the downgrade event id
  }
```

**Revision chain** (orchestrator decision 2026-11-25, IP-1 Q3, owner to confirm). The **record
hash** is SHA-256 of the record's canonical CBOR (below). Each write sets `revision` = the stored
record's + 1 and `prev_hash` = its record hash. The device remembers the last record it accepted
(revision, record hash and the values it applied) in its device state next to the HWMs (§7: the
same class of non-secret data as the remembered `KdfParams`; D3 is about secrets). A new record:
- with a revision below the remembered one is refused (rollback), and one with the same revision but
  another hash too (fork); without a `revision` it is refused;
- at exactly the remembered revision + 1 must carry `prev_hash` = the remembered hash;
- for every field looser than the **remembered values** must carry valid `loosened_by_action`
  evidence (install-policy §5), which also covers revision gaps;
- with no remembered record (a fresh device) is compared with the compiled anchors only.

A refusal keeps the remembered (or anchor) values and raises the client's alert. No server table and
no API change. A device that is re-enrolled in the same browser profile (extension, web viewer)
carries the remembered record over, as it does the HWMs. Native clients have no such re-enrolment
(D105 (g), audit run 2): there a re-enrolment is sign-out + enrol (D101), the sign-out deletes this
state with the rest (§7), and the device starts as a fresh device (crypto §5.3, C6).

**`params_hash`** (orchestrator decision 2026-11-25, IP-1 Q2, owner to confirm): the hash a keyless
`policy` action fixes at start is SHA-256 of the canonical CBOR (RFC 8949 §4.2.1 core deterministic
encoding: map keys sorted bytewise by their encoding, shortest heads, definite lengths) of the
`account_policy` map **with the `loosened_by_action` key removed** (the record can't contain its own
action id before the action exists). The action stores it (`delayed_actions.params` →
`summary.params_hash`, api §19.2). The client that writes the record declares the same hash with
`action_id` on the commit (api §5.3); the server compares only that declaration, since it never sees
the record. Every other device recomputes the hash of the record it decrypted and accepts the
loosening only if it equals the cited action's `summary.params_hash` and that action is `finished`
(orchestrator decision 2026-11-25, owner to confirm).

**`security_keys`** (owner decision D88, 2026-11-25): the signed key list, **inside** the
`account_policy` map so it shares the revision chain, the remembered record and its rollback
protection. An array of maps sorted by credential id:
`{id: bytes, pk: bytes (the credential's COSE public key, ES256), aaguid: bytes (16), added_at: uint
(ms), added_by: bytes (16, the device that wrote it), removed_at?: uint (ms), evidence?: bytes (16),
removed_evidence?: bytes (16)}`.
`evidence` (orchestrator decision 2026-11-26, owner to confirm): the bound key add's `key_add` evidence
event (api §19.5), or on a keyless account the applied `key_add` action; absent for sign-up keys and
for keys added with nothing to vouch for them (the first key after a recovery).
- The registering native device writes the entry in the same flow that adds the key (sign-up,
  `key_add` keyed or keyless) from its own registration's attested credential data.
- Removal (a key removed, the downgrade's last key, every key at a recovery) marks `removed_at`;
  the entry stays, so old evidence events can still be verified. `removed_evidence` (IP-9 weakness 3,
  D97): the `event_id` the server answered the removal with (api §4.11): a `key_remove` evidence event
  for exactly this credential id, or for the last key the downgrade event. It is part of the entry
  and so of the record hash and `params_hash`.
- **Key-list changes and the loosening check** (IP-9 weakness 3, D97; replaces "keys are no policy
  field"). Adding a key (with or without `evidence`) and touch-confirming one is never a loosening.
  Against the remembered record:
  - marking an active key removed is the loosening `security_keys` (key removed). It is proven when
    the entry's `removed_evidence` names an evidence event that the device verifies (pvault-core
    `policy::keys::removal_evidence`): purpose `key_remove`, target = this credential id, made by a
    native device of the account, with an assertion that verifies (crypto §8.2) under a key the device
    trusts and that is active in its remembered record; for a `key_remove` event that key must be
    **another** key, for the downgrade event the removed key itself (it removed itself). The
    downgrade's last key may also be proven by the record's `loosened_by_action` naming that downgrade
    event with this credential id as target. A removal without such proof is **kept** (the key is gone
    on the server, possibly lost or compromised; restoring it to the trusted list would trust it more,
    not less), and the client raises the alert "security key removed without proof"; the device's
    own writes that mark keys removed without a server event (the recovery, a backfill that finds a
    key gone) are accepted on that device;
  - dropping an entry, un-removing one, or changing an entry's `id`, `pk`, `aaguid`, `added_at`,
    `added_by`, `evidence`, or an already removed entry's `removed_at` / `removed_evidence` is the
    loosening `security_keys` (key list rewritten), which no evidence proves: the device keeps the
    remembered entries (a dropped one comes back marked removed), alerts, and a device's own write
    with it is refused before it is sent.
- A device trusts a key's public key **only** from the record it has vetted and remembers, and only
  if it registered or touch-confirmed the key itself or the entry's `evidence` chains back to a key it
  already trusts (crypto §8.2 chain of trust; kept in the device-local `trusted-keys.json`). A key
  proven by such a chain is saved as trusted when it is proven, even if the record that lists it is
  then refused for another reason: the chain itself shows the owner's touch vouched for it. The
  applied keyless `key_add` action counts as evidence only while the vetted record says `keyless`. It checks
  an evidence event (a keyless downgrade, a keyed `policy` step-up; api §19.4, crypto §8.2) against
  that key and accepts the event as `loosened_by_action` evidence only if the assertion verifies for
  the purpose and target the event's kind implies.
- **Evidence is bound to the change it justifies** (IP-9 weakness 2, D97). An event cited as
  `loosened_by_action` must match the change in the record, not only its kind: a `policy_step_up`
  event's `target` must equal this record's `params_hash` (so it can't be replayed for another
  record), and a `keyless_downgrade` event cited for `security_mode` → `keyless` must name as
  `target` a key that is active in the remembered record and marked removed in this one (so an old
  downgrade can't be replayed after a later upgrade). The record must also be the keyless state
  the downgrade leaves (D97 review F1): no key in it is active, and every other key it newly marks
  removed (active in the remembered record, or not listed there: added and removed in revisions the
  device skipped) has its own verified `removed_evidence`. Otherwise a downgrade event (kept 180 d)
  could be replayed to a device that skipped revisions over a later re-keying. The same rule applies
  when the downgrade event is cited to prove its last key's removal. The downgrading device writes
  the downgrade event both as `loosened_by_action` and as the last key's `removed_evidence` (D97
  review F4); a verified downgrade event in that entry proves `security_mode` → `keyless` under the
  same binding, so a device that skipped the downgrade record still vets a later record that cites
  something else in `loosened_by_action`. An event without a target proves nothing.
  Removal evidence (above) is bound to its credential id the same way.
  The downgrading device's **own** write is not refused when another key it marks removed has no
  verified evidence (D101, review M1): like any own write's unproven removal, it is written, and the
  other devices, which can't prove that removal, keep `security_mode` as remembered and alert.
  A device whose remembered record is **older than the record before** the keyless switch (the
  switching record's `revision` is more than one above the remembered one; the device can't tell
  which keys the skipped records held) accepts the switch only if `GET /v1/security-keys` lists no
  key at that vetting; a listed key or a failed request keeps `security_mode` as remembered, with
  the alert (D101, review M2).
- **Backfill** (accounts with keys and no list, the owner's included): a native device takes the
  server's key list (`GET /v1/security-keys` → `public_key`), proves each missing key with one
  assertion over a local challenge that must verify under that public key (one touch per key), and
  then writes the entries. An entry still active in the list whose key the server no longer lists is
  marked removed; its `removed_evidence` is the key's `key_remove` event that the device finds (api
  row 70a) and verifies as above, so the other devices don't alert (D97 review F2). Without one it is
  marked removed without proof. An entry already marked removed when the device writes (e.g. by
  another device meanwhile) keeps its `removed_at` and `removed_evidence` (D101, review L1). Until
  then the clients show "Confirm your security keys (one touch each)" and an event's evidence
  can't be checked, so a looser record stays "not confirmed".

It is authenticated like every item (vault manifest under `UserSignKP`, TM-R5), so the server can't
forge or roll it back unnoticed. Clients apply `strictest(compiled anchor, this record, server value)`
(install-policy §1). The existing `account_policy_hint` (a display mirror of D22) stays and is not
authoritative. Unknown keys are kept and ignored (§1.2 rule 7).

**`accounts`** gains:

| Column | Type | Class | Notes |
|---|---|---|---|
| `action_delay_s` | INTEGER | P | keyless delay (crypto §26.3.1); default from `keyless.delay_default`; range `[keyless.delay_min, 1 209 600]`; ignored while the account has keys |
| `mode` | TEXT | P | derived and stored for queries: `keyed` (≥ 1 active key) or `keyless`; changed only in the transactions of crypto §26.6 |
| `below_key_count` | INTEGER | P | 1 when the account has fewer keys than `min_security_keys` (install-policy §3.1) |
| `keys_below_authenticator_policy` | INTEGER | P | 1 when a registered key doesn't meet a later-tightened `webauthn.authenticators` (api §20.3) |

`state` keeps `active` / `needs_security_keys`; a keyless recovery finishes `active` (api §19.1).

**`devices`** gains:

| Column | Type | Class | Notes |
|---|---|---|---|
| `approval_alg` | INTEGER NULL | P | `2` (P-256) when the device has an `ApprovalSignKP` (crypto §26.5) |
| `approval_pk` | BLOB NULL | P | 65 B SEC1; replaced only by an `approval_key` action / D74-style step-up |
| `peer_last` | TEXT NULL | P | last peer (node StableID or address, §20.5) |
| `attested`, `attestation_format`, `attested_at`, `attestation_digest` | | P | platform key attestation (crypto §26.11): required for approvers on keyless accounts (D84: unattested iOS free builds and pre-spike Windows are sign-in only), optional on keyed |
| `attestation_revocation` | TEXT NULL | P | `checked` / `unchecked` for TPM chains (D87: no revocation source answered at enrolment) |
| `ek_allowlisted` | INTEGER | P | 1 when a TPM's EK had no certificate and passed through `tpm-ek-allow.conf` (D84) |
| `app_attest_key_id`, `app_attest_pk`, `app_attest_counter` | | P | iOS App Attest key id, its public key (verifies later assertions) and the assertion counter |

`enrolled_at` (existing) is the seniority key of crypto §26.3.2; a D74 key upgrade keeps it.

### 20.2 `delayed_actions` (crypto §26.3, api §19.2)

| Column | Type | Class | Notes |
|---|---|---|---|
| `action_id` | BLOB PK | P | 16 B server RNG |
| `account_id` | BLOB FK | P | index |
| `kind` | TEXT | P | CHECK in `mp_change`, `kit_regen`, `rotate_keys`, `restore`, `reanchor`, `revoke`, `key_add`, `device_key`, `approval_key`, `delay_lower`, `policy` |
| `target` | BLOB NULL | P | device id / credential id / NULL, as the device-op `target` |
| `params` | BLOB NULL | P | CBOR of what is fixed at start (crypto §26.3): new delay, new MP age, the inactive credential (`AttestedPasskey` JSON + AAGUID + model), the new device or approval public key and its proof, the hash of a loosened policy record. No secrets |
| `state` | TEXT | P | `pending`, `ready`, `applied`, `finished`, `cancelled`, `superseded`, `expired` |
| `started_at`, `not_before`, `claim_until` | INTEGER | P | `claim_until` NULL for auto kinds |
| `started_by_device`, `started_by_session` | BLOB | P | |
| `started_peer` | TEXT | P | |
| `reminder_sent_at` | INTEGER NULL | P | |
| `ended_at`, `ended_by_device`, `end_reason` | | P | `end_reason` (TEXT, no CHECK) as api §19.2's wire word: `applied`, `finished`, `cancelled`, `key_added` (D89), `superseded`, `target_gone`, `expired`, `frozen` (D89) |

Partial unique expression index on `(account_id, kind, COALESCE(target, x''))` where `state IN
('pending','ready')` (SQLite treats NULLs as distinct, so a plain index wouldn't enforce one open
`mp_change`). Closed rows
are kept 2 years (as `recoveries`), then purged. In the nightly backup like every table.

### 20.3 `approvals` (crypto §26.4, api §19.3)

| Column | Type | Class | Notes |
|---|---|---|---|
| `approval_id` | BLOB PK | P | 16 B server RNG |
| `account_id` | BLOB FK | P | |
| `kind` | TEXT | P | `enrol`, `web_login` |
| `device_id`, `sign_alg`, `sign_pk`, `device_name`, `platform` | | P | of the requesting device |
| `challenge` | BLOB(32) | P | the `enrol`/`login` challenge it is bound to |
| `code_hash` | BLOB(32) | H | `SHA-256(approval_id ‖ code)`; the code itself is never stored |
| `wrong_codes` | INTEGER | P | 3 → `denied` |
| `state` | TEXT | P | `waiting`, `approved`, `denied`, `expired`, `used` |
| `created_at`, `expires_at` | INTEGER | P | TTL 10 min |
| `created_peer` | TEXT | P | |
| `decided_by_device`, `decided_at` | | P | |

Rows older than 24 h are deleted (they matter only while open; the audit log keeps the history).

`challenges` gains the state `reserved` and a nullable `approval_id`: a challenge bound to an approval
lives as long as the approval and can only be consumed by its finishing call (crypto §26.4).

### 20.4 Security keys and FIDO metadata (api §20)

**`ceremonies.purpose`** gains `approval_key` (api §19 row 66; a table rebuild for the CHECK list, as
migration 0008 did for `device_key`).

**`recoveries`** gains `cancellable` INTEGER (crypto §26.3.2): 1 if the account was keyed at
`recover/start`, 0 if keyless; never changed afterwards.

**`attestation_sessions`** (api row 68): `attestation_id` PK, account, device id, context challenge,
AK public area, hash of the expected activation secret, attestation challenge, `expires_at` (5 min),
used flag.

**`webauthn_credentials`** gains: `cert_level` TEXT NULL (`L1` … `L3plus`), `mds_no` INTEGER NULL (the
BLOB `no` it was checked against), `mds_flag` TEXT NULL (a later compromise/`REVOKED` status, api
§20.3), `active` INTEGER (0 for a keyless `key_add` that is still pending; every existing row 1).

**`mds_cache`** (singleton row, server-managed):

| Column | Type | Class | Notes |
|---|---|---|---|
| `no` | INTEGER | P | BLOB serial; must grow |
| `next_update` | TEXT | P | from the BLOB |
| `etag` | TEXT NULL | P | |
| `fetched_at`, `verified_at` | INTEGER | P | |
| `source` | TEXT | P | `fetched`, `imported` (no bundled snapshot, D86) |
| `blob` | BLOB | P | the raw JWT (~11 MB), re-verified at every load |
| `crls` | BLOB NULL | P | CBOR of the CRLs used, with their `nextUpdate` |

### 20.5 Peer key (gate modes, api §21)

`sessions.node_stable_id` is renamed `peer_key` (TEXT): the node StableID with `gate.mode =
"tailscale"`, else the peer address normalised per `sessions.peer_binding` (`exact`: the address;
`prefix`: IPv4 address, IPv6 /64 as `2001:db8:1:2::/64`; `off`: the empty string). `rate_limits` keys,
`ceremonies.created_node`, `devices.enrolled_node`/`last_seen_node`, `recoveries` node columns and
the audit log's node field hold the same kind of value. Migration: copy, no rewrite (existing values
are StableIDs). Audit rows also keep `node_name` when the gate knows one.

### 20.5a Evidence events and derived step-up challenges (orchestrator decisions 2026-11-25, owner to confirm)

Migration 0012. `ceremonies.stepup_nonce` and `sessions.stepup_nonce` (BLOB 32, NULL): the nonce a
step-up challenge was derived from (crypto §8.2); `sessions.stepup_assertion` (TEXT JSON, NULL): the
verified assertion `{credential_id, authenticator_data, client_data_json, signature}`, cleared with the
step-up record.

`evidence_events` (api §19.5):

| Column | Type | Class | Notes |
|---|---|---|---|
| `event_id` | BLOB 16 PK | P | what `loosened_by_action` cites (§20.1) |
| `account_id` | BLOB | P | |
| `kind` | TEXT | P | `keyless_downgrade` / `policy_step_up` / `key_add` (migration 0013) / `key_remove` (migration 0015, IP-9 weakness 3, D97) |
| `target` | BLOB NULL | P | the removed credential id (downgrade, `key_remove`), the record's `params_hash` (`policy_step_up`), the new credential id (`key_add`) |
| `at` | INTEGER | P | ms; rows older than 180 days are pruned daily |
| `device_id` | BLOB NULL | P | the device that made the step-up |
| `purpose` | TEXT | P | step-up purpose name |
| `nonce` | BLOB NULL | P | 32 B |
| `assertion` | TEXT | P | JSON as above, verbatim |

### 20.5b Attestation challenges (D92 Q-A, api §19.3 row 71)

Migration 0014. `attest_challenges`: a challenge issued before a device makes its keys, taken (single
use) by `signup/begin`, `enrol/begin` or `recover/start`.

| Column | Type | Class | Notes |
|---|---|---|---|
| `challenge` | BLOB 32 PK | P | |
| `account_id` | BLOB 16 | P | as the request named it; not checked against `accounts` |
| `device_id` | BLOB 16 | P | the device about to be created |
| `purpose` | INTEGER | P | `challenges.purpose` codes: 4 `enrol`, 5 `signup`, 6 `recover` |
| `expires_at` | INTEGER | P | ms, 10 min; swept with `challenges` |
| `used_at` | INTEGER NULL | P | set when a flow takes it |

`recoveries.attest_challenge` (BLOB 32 NULL): the row-71 challenge `recover/start` took; the device
key's Android chain is checked against it at `recover/finish`.

### 20.6 On-device storage (§7 additions)

| Platform | Location | Stored |
|---|---|---|
| **All** | compiled in | the client policy anchors (`CompiledPolicy`, install-policy §8); the server pin **if** the profile has addresses, and the route-check mode (api §21.3) |
| Linux | `~/.local/share/pvault/approval-key.tpm` (0600) | the `ApprovalSignKP` TPM key blob (usable only by this TPM with the PIN); public key in the device state |
| Windows | PCP key container (per user) | `ApprovalSignKP` with its PIN |
| iOS / iPadOS | Secure Enclave, same group, `…WhenPasscodeSetThisDeviceOnly` | `ApprovalSignKP` (per-use biometry/passcode) |
| Android | Keystore (StrongBox if present) | `ApprovalSignKP` (per-use auth, timeout 0) |
| All native | device-local settings | open approvals and actions are **not** stored; they come from the server each time |

## 21. Authenticator and in-app passkeys (Phase AP, D111, owner 2026-12-18)

> Agreed by the owner 2026-12-18 (D111, `docs/AP-GAP-AUDIT.md` AP-D1…D8). Choices C1–C9 there are
> accepted for the build, to confirm.

### 21.1 `PasskeyRef.label` (rename)

```
PasskeyRef = {
  credential_id: bstr, rp_id: tstr,
  user_handle: bstr, user_name: tstr, ? user_display_name: tstr,
  created_at: ms,
  ? label: tstr,                     ; the owner's own name for this passkey, ≤ 128 chars
}
```

- "Rename" in the desktop app sets `label`; it **never** changes `user_name` / `user_display_name`, which
  are the relying party's values (the iOS identity store, Android Credential Manager and the extension's
  account chooser keep showing them; D45 rule unchanged). Empty string = remove the label. Control
  characters and line breaks are dropped before the length check (review F9, 2026-12-19).
- Lives in the overview (no secret; the list needs it without decrypting details). An older reader keeps
  it as an unknown key (§1.2 rule 1), so no format version bump.
- Merge (api.md §5.5): part of the `passkeys` element; a rename on both sides: **the newer label wins,
  no conflict copy** (a label holds no secret, and a copy would duplicate the passkey's private key).
  "Newer" is the §5.5 `updated_at` order: the side whose overview `updated_at` is larger, the remote
  side on a tie (D111 follow-up, owner 2026-12-19). A rename on one side and a delete on the other: the
  delete wins (see 21.3).

### 21.2 `PasskeySecret.last_used_at`

The field exists (§2.4) but was never written (`passkey/mod.rs` created it as `None`). From AP-2
(D111, AP-D3): after a successful assertion the asserting client writes `last_used_at`, rounded down to
the UTC day, **at most once per passkey per day** (no write if the stored day is today), as an ordinary
item commit. The server thereby sees an item revision near sign-in days, at most one per passkey per day
(threat-model TM-R66). Merge: `max` (like HOTP `counter`), never a conflict copy. The write
(`Client::passkey_record_use`) asks for no D24 re-auth: the assertion it records already passed that
gate.

### 21.3 Passkey delete

- Deleting a passkey removes the `PasskeyRef` **and** the `PasskeySecret` with that `credential_id` in one
  item write (the §2.4 set rule holds after the write). It is not undoable: the private key is not kept
  in `history` or anywhere else. The relying party still lists the credential until the owner removes it
  there; the UI says so.
- Merge (api.md §5.5): with the three-way merge a delete on one side and no change on the other removes
  the element; a delete on one side and an edit (rename, `last_used_at`) of the same element on the
  other: **the delete wins** for both lists (a resurrected key the owner deleted is the worse failure).
  This needs the common base revision: a merge without one (§5.5 "this device has nothing") can't tell
  a delete from an add, so there a deleted passkey can come back.
- Only the desktop app (D38 management client) deletes in AP; the web viewer and the extension don't (D111, AP-D2). A delete asks for confirmation and the D66 user verification.

### 21.4 `otpauth-migration://` import

- Payload: `otpauth-migration://offline?data=<base64 of a protobuf MigrationPayload>` (Google
  Authenticator export). Fields read: `otp_parameters[]` {`secret` bytes, `name`, `issuer`,
  `algorithm` (SHA1/SHA256/SHA512/MD5), `digits` (SIX/EIGHT), `type` (HOTP/TOTP), `counter`},
  `version`, `batch_size`, `batch_index`, `batch_id`.
- Each entry is mapped to an `Otp` (§2.4) with the same limits as `otpauth://` (seed 10–256 B, digits
  6/7/8, default period 30). Refused per entry with a reason code, never silently changed: `MD5`,
  unknown or unspecified algorithm/digits/type, a seed shorter than 10 or longer than 256 B
  (`secret_length`), a negative HOTP counter; a seed that came earlier in the same import
  (`duplicate_in_import`) is imported once. The export has no `period`: 30 s is assumed (the format has
  no field for it).
- A multi-QR export (`batch_size` > 1) is collected by `batch_id` until all `batch_index` values are seen;
  a partial set can still be imported after a warning listing the missing parts.
- Entries go through a planner of their own, `pvault_core::import::migration` (next to the CSV
  planner `import::plan`, whose rows carry a password), as a preview before anything is written:
  - an entry whose seed is already in any login of the vault: "already present", skipped;
  - else, matching logins: title or a URL host matches the issuer, case-folded; a host matches as a
    whole, by its registrable domain, or by the registrable domain's first label (`GitHub` ~
    `github.com`). A login whose username is set and differs from the entry's account name is not a
    match (review F3);
  - "add to an existing login": a matching login with no `otp`, not already taken by an earlier entry,
    preferring the one whose username equals the account name;
  - "conflict": only matching logins with another `otp` (never overwritten; the owner chooses skip or a
    new login);
  - else "new login" (title = issuer, else account name, else "Untitled"), also when every matching
    login is taken by earlier entries.
  Rows are shown with issuer and account name only, never the seed.
- A new login gets `source: {kind: "import", imported_at}` (`SourceKind::Import`); there is no `via`
  (that is a history field) and no rotation queueing (no password was imported).

### 21.5 What this doesn't change

`Otp` (§2.4) is unchanged: HOTP stepping writes `counter` as today's merge rule expects (`max`). No new
item type, no server table, nothing new the server learns (§6) except the revision timing of 21.2.

### 21.6 Conflict copies (D112, owner 2026-12-19)

A conflict copy (api.md §5.5, the local version of a login under a new id with `conflict_of`) never
carries:

- `passkeys` / `passkey_secrets`: the copy has none (two items holding one private key would be two
  places to delete it from, and a resurrected copy of a key the owner deleted on the other device);
- an HOTP `otp` (its seed, and with it the counter): the copy has no `otp` and no `otp_kind`. Two items
  stepping one counter would reuse codes. A TOTP `otp` is kept in the copy.

These stay only in the merged item. Everything else of the copy is unchanged (password, notes, custom
fields, …). Consequence: when the merge keeps no merged item (the remote part can't be written by this
reader, or the result breaks an invariant, api.md §5.5 rule 5), a passkey or HOTP seed that existed only
in the local version is not kept anywhere.

## 22. Never-save list and form recipes (D115, D118, owner 2026-12-22)

### 22.1 `vault_settings.never_save`

Optional overview key of the **personal** vault's `vault_settings` (§2.9): `? never_save: [* tstr]`, hosts as
url-matching §4 normalises them, each at most once, sorted, ≤ 500 entries, ≤ 253 characters each.

- Written online by `Client::set_never_save(url, on)`; the 501st host is refused (`too_many`).
- A value that isn't a list, or an entry that isn't text, never fails the decode: it is kept and read as absent.
- Merge (api.md §5.5): **by element** against the base: hosts added on either side are kept, hosts removed on either side are
  removed. It never causes a conflict copy.
- The server sees only that the settings item changed. The list is browsing metadata, so it lives in the encrypted
  item and not in the browser's storage.

### 22.2 `form_recipe` (0x0007)

Since D122 this is only how a form saved from a page is stored; the user sees it on the "Form fill" list with the
identities (form-fill §16).

| Overview | Details |
|---|---|
| `title`, `? site: tstr` (exact host, url-matching §4; absent = a reusable profile), `field_count: uint` | `fields: [1*64 RecipeField]`, common details |

```cddl
RecipeField = { id: bstr .size 16, field: FieldAnchor, value: RecipeValue }
RecipeValue = { text: tstr }                                  ; ≤ 2,048 characters
            / { link: { vault_id: id, item_id: id, field: tstr } }
```

- `link.field` is an identity `id_type` of form-fill §11.2 other than `national_id`, `passport_no`, `licence_no`, or
  `username` for a login. Any other word is kept and never resolved.
- The values are in the details because a literal may be personal. Unknown keys and values are kept (§1.2).
- Merge: `fields` by `id`, as `field_corrections`; `field_count` is recomputed.
- A client that doesn't know type `0x0007` keeps the item untouched (§1.2) and shows it as "made by a newer version".
