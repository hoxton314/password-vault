# Import, rotation queue and (later) agent mode

Status: **Phase 0 draft, revised 2026-11-12 for the owner's decisions D26–D55, then aligned with the
Phase 1 core (§9).** Owner of this file: the
rotation-agent spec writer.
Covers D12 (import + rotation), as refined by D28, D38, D46, D48, D50 and D51, with D3, D7, D11, D20,
D21, D24/D36 and D49 as constraints. Other specs (`crypto.md`, `threat-model.md`, `data-model.md`,
`api.md`, `url-matching.md`) are authoritative for their own topics. Where this document needs something
from them it says so as **Needs from …**.

What gets built, and when (D50, D51):

| Part | Where it runs | Phase |
|---|---|---|
| Import parsers (CSV exports: Edge, Apple Passwords and the programs of §1.3a) | `pvault-core` | **1** (core deliverable, PLAN §6) |
| Import UI | Native app: the Linux desktop app first (D38) | 3 (desktop), used in 6 |
| Rotation queue: ordering, change-page discovery, generator, candidate save, fill, outcomes | Core; queue views in the desktop app and the extension; fills by the extension in the owner's own browser | **6** |
| Health report link | Core; desktop app and extension | 6 |
| **Agent mode** (a Claude agent finds change-password pages) | Separate OS user `pvagent` on the desktop | **Deferred.** Built only if finding change-password pages proves to be the slow part (D50). §4. |

Phase numbers follow D51: 1 core, 2 server, 3 Linux desktop, 4 extension, 5 web viewer, **6 rotation
queue + health**, 7 iOS, 8 Android, 9 macOS/Windows desktop, 10 sharing.

Contents:

1. Import
2. Rotation queue (no agent)
3. Outcomes and the link to vault health
4. Agent mode, later (deferred)
5. OPEN items
6. Concerns for the owner
7. Review resolution
8. Owner decisions applied (2026-11-12)

---

## 1. Import

### 1.1 Where it runs (D38)

- Import runs in a **native app**: the Linux desktop app (iced window, Phase 3) first; the iOS, Android
  and macOS/Windows apps may add it later with the same core code. The **web viewer never imports**
  (D38: read and copy only), and the **extension does not import** (it is the daily driver for fills and
  save prompts).
- Parsing **must** happen client-side, in `pvault-core` (a Phase 1 core deliverable; the desktop app calls it natively). The CSV is
  read through the native file dialog (xdg-desktop-portal FileChooser on Linux); the bytes go straight
  into the core.
- The CSV file **must never** be uploaded, copied into the app's own directories, cached, written to any
  log, crash report or temp file, or kept after import. The core **must** zeroize its copy of the bytes
  and every parsed secret it no longer needs (`zeroize` crate); in native Rust this is reliable in a way
  the old WASM/JS design could not be. Swap and core dumps remain the threat model's concern.
- Only encrypted items leave the device, through the normal item-create API (**Needs from `api.md`:** a
  batch create that is atomic or resumable, so a 400-item import isn't half-done after a network drop).
- Parser: the `csv` crate (MIT/Unlicense, GPL-compatible), RFC 4180 mode, header row required.
- **Repository rule** (CLAUDE.md): exported CSVs are never committed, attached to issues, or kept as test
  fixtures. Parser tests use synthetic CSVs written for the purpose, with made-up hosts and passwords.

### 1.2 Microsoft Edge format

Edge (Chromium) exports from *Settings → Passwords → … → Export passwords* to
`Microsoft Edge Passwords.csv` (default folder: Downloads). Export it from Edge on the same Linux machine
that runs the import (the desktop), so the file never crosses machines.

| Column | Meaning | Notes |
|---|---|---|
| `name` | Display name, usually the host (`login.example.com`) | Not trusted as a URL. |
| `url` | Origin or full URL of the form | Can be `android://<hash>@<package>/` for credentials saved from Android apps through sync. |
| `username` | Username | May be empty (password-only logins). |
| `password` | Password | Empty rows are possible; see below. |
| `note` | Free-text note | Added in newer Chromium builds. Older exports have only the first four columns. |

Quirks the parser **must** handle:

- Header names are matched **case-insensitively and by name, not position**. `note` is optional.
- One row per (origin, username). The same password on several sites produces several rows.
- `android://` URLs become an Android app identifier on the item (`url-matching.md` defines the form),
  not a web URL. If that spec has no app form yet, keep the raw value and flag the row.
- Rows with an empty password are not imported as logins. They are listed in the result as
  "no password in export" (likely passkey-only or federated sign-in).

### 1.3 Apple Passwords format

The Passwords app on macOS (Sequoia and later; Safari before that) exports with *File → Export All
Passwords to File…*. Until the macOS desktop app exists (Phase 9), the file has to be moved from the Mac
to the Linux machine; §1.6 says how.

| Column | Meaning | Notes |
|---|---|---|
| `Title` | Display name, often `host (username)` | Keep as the item title, but strip a trailing ` (username)` when it equals the username. |
| `URL` | Website | Usually `https://host/`. Can be empty. |
| `Username` | Username | May be empty. |
| `Password` | Password | Empty for passkey-only accounts (passkeys are **not** in the CSV). |
| `Notes` | Free text | Often multi-line; quoted with embedded newlines. |
| `OTPAuth` | `otpauth://totp/...` URI | Usually empty. When present it is a full TOTP seed. |

Quirks the parser **must** handle:

- Multi-line quoted fields, doubled quotes, commas inside fields.
- `OTPAuth` is parsed by the core's TOTP module (RFC 6238 / Key URI format). The fields that change the
  codes are strict: the seed must decode to **10–256 bytes** (80 bits is the shortest seed in real use;
  RFC 4226 asks for 128), `digits` 6–8, `period` 1–3600 s, and a URI with `encoder=` (Steam Guard's
  alphabet, `encoder=steam`) is refused, because the core would show wrong codes. A value that doesn't
  parse is **not** dropped silently and **not** put into notes in clear: it is stored in a hidden custom
  field marked "unparsed OTP" and listed as a problem.
- Accounts with an empty password and a title or URL are listed as "passkey or no password — re-create
  the passkey in Password Vault".
- An Apple item with several websites appears as several rows with the same title, username and
  password. Merging is handled by the dedup rules in §1.5.

`OPEN-1` below covers what still needs checking against a real (synthetic-data) export, as an input to the Phase 1 core importer.

### 1.3a Bitwarden, 1Password, KeePass and Firefox formats (D117)

The user picks a file; the format comes from the header, as for the other two (§1.4). All are the
program's own **unencrypted CSV** export. Column names are matched case-insensitively and by name.

| Program | Header that identifies it | `source.kind` |
|---|---|---|
| Bitwarden (individual vault) | `type`, `name`, `login_uri`, `login_username`, `login_password` | `bitwarden` |
| 1Password 8 | `Title`, `Url`, `Username`, `Password`, `OTPAuth`, and `Favorite` or `Archived` or `Tags` | `onepassword` |
| KeePassXC | `Group`, `Title`, `Username`, `Password`, `URL` | `keepass` |
| KeePass 2 (KeePass CSV 1.x) | `Account`, `Login Name`, `Password`, `Web Site` | `keepass` |
| Firefox | `url`, `username`, `password`, and `httpRealm` or `formActionOrigin` or `guid` | `firefox` |

Column mapping: title, URL, username, password, notes and OTP go where the Edge/Apple columns go.
The rules that differ:

- **Bitwarden:** only rows with `type` = `login` are logins; `note`, `card` and `identity` rows are listed as
  "not a login" and not imported. `login_uri` may hold several URIs separated by commas: a comma splits
  only where a new `scheme://` or `androidapp://` follows, so a comma inside a URL survives. Every URI
  becomes a URL of the one item. `androidapp://<package>` is an Android app without a signing
  certificate: kept as a problem on the row, never matched. A URI without a scheme gets `https://`.
  `fields` (custom fields, `name: value` per line) are stored as **hidden** custom fields, because the export
  doesn't say which were hidden.
- **1Password:** `Archived` = `true` rows are imported as archived. `Tags` (separated by `;` or `,`) become tags.
- **KeePassXC:** `Group` becomes a tag, without the root group ("Root/Mail" → "Mail"). Rows of the recycle
  bin (`Recycle Bin` as a path part) are listed as skipped.
- **Firefox:** has no title; the host is the title. `httpRealm` rows (HTTP authentication) are imported as
  ordinary logins with that origin. The internal `chrome://FirefoxAccounts` row is skipped.
- **OTP:** `login_totp`, `OTPAuth` and KeePassXC's `TOTP` accept an `otpauth://` URI, or (Bitwarden) a bare
  Base32 seed = SHA-1, 6 digits, 30 s. The strict rules of §1.3 apply; `steam://` is refused like
  `encoder=steam`: a hidden "unparsed OTP" field and a problem on the row.
- **KeePass 2** writes `\"` for a quote and `\\` for a backslash inside a field, not RFC 4180's doubled
  quote: its files are read with those escapes. The file has no group column and holds the recycle bin's
  entries unmarked, so they can't be recognised; the import screen says so.
- **Not imported, reported as ignored columns:** Bitwarden's `folder`, `favorite`, `reprompt`, `archivedDate`
  and `collections`; 1Password's `Favorite`; KeePassXC's `Icon`, `Created`; Firefox's `formActionOrigin`,
  `guid` and the other times. Firefox's `httpRealm` and `timePasswordChanged` and KeePassXC's
  `Last Modified` are read only for the dates rule of §1.5.
- A row without a password is listed, not imported (§1.3).

Header sets that fit two formats: the more specific one wins (a 1Password file also has Apple's six
columns; the extra column decides). If neither is more specific, the file is refused as an unknown format. Everything else (§1.4–§1.6: encodings, dedup, the rotation queue,
deleting the file) is the same for every format.

*Choices:* logins only (cards, notes and identities of these programs are listed as
skipped, not lost silently); JSON, `.1pux` and `.kdbx` files are not read. From the implementation: the
ignored columns above; the client picks the program only for its export instructions and the header decides
the format (`pvault import` also takes a fixed format, and then refuses another one); at most 64 URLs and 32
tags of 64 characters per login, anything beyond is flagged on the row; custom fields count as "notes present"
for the extra rotation sub-task (§1.5); tags and custom fields are added to a vault item that a row matches,
but an archived row never archives that item, and merged rows are archived only if all of them are.

**Dates (D121).** Firefox (`timePasswordChanged`) and KeePassXC (`Last Modified`) say when a login
changed, so §1.5's "keep the newer one" applies to them. KeePassXC's date is the entry's, not the
password's: an edit of the notes moves it too, which is why the older password is kept in the history.

KeePassXC writes the recycle bin's name in the program's language, so a bin with another name than
`Recycle Bin` isn't recognised.

Headers checked 2026-12-22 against the programs' sources: Bitwarden `bitwarden-csv-export-type.ts` and
`base-vault-export.service.ts` (bitwarden/clients), KeePassXC `src/format/CsvExporter.cpp`, KeePass 2.62
`KeePassCsv1.cs`, Firefox `LoginExport.sys.mjs`. 1Password's help page names the fields only; its literal
header is from a sample export in a third-party repository (twofas/2fas-pass-ios).

### 1.4 Encoding and file handling (both formats)

- Accept UTF-8 with or without a BOM. Strip the BOM.
- Accept CRLF, LF and lone CR line endings.
- If the bytes are not valid UTF-8, stop and say so. Offer "decode as Windows-1250" (common for Polish
  text on Windows) with a preview of the affected titles. Never guess silently.
- Size limit 20 MiB and 50,000 rows; above that, refuse with a message.
- Format detection by header set: `{name,url,username,password[,note]}` → Edge;
  `{Title,URL,Username,Password,Notes,OTPAuth}` → Apple. A different header set → "unknown format,"
  with a column-mapping screen (**should**, not required for v1).
- Unknown extra columns are reported and ignored. They are never imported as plain notes.

### 1.5 Mapping, dedup and conflicts

Each row becomes a **login** item:

- `url` → the item's first URL with match rule **exact host** (D7), normalised by the core matcher.
  Imported `www.` hosts show as a sibling on the bare host until the owner taps "Also use on this host"
  (D39). **Userinfo is removed** before the value is stored (`https://user:pw@host/x` → `https://host/x`):
  the URL lands in the overview, which is shown and searched. The row is flagged ("a user name or
  password was in this URL and was removed"), because that password was in the plaintext file too.
- `title` → Apple `Title`, else Edge `name`, else the host.
- `note`/`Notes` → the item note.
- `OTPAuth` → the item's TOTP.
- `source` metadata: `{kind: "edge"|"apple"|"bitwarden"|"onepassword"|"keepass"|"firefox", imported_at}`. No file name (it can contain personal info).
- `needs_rotation = true`, reason `imported` (D12). **Every imported item, without exception**: the CSV
  was plaintext, so every password in it is treated as leaked.
- If notes or OTP were present: an extra rotation sub-task (§2.7), because those were in the plaintext
  file too.

Identity key for dedup: `(host as normalised by the core, username)`. Usernames compare after trimming
whitespace; case-insensitive only when the username looks like an email address, case-sensitive
otherwise. Passwords compare with a constant-time equality in the core.

| Situation | Rule |
|---|---|
| Same key, same password, in the file | Merge into one item. Union the notes (separated, deduplicated). |
| Same username + password, different hosts with the **same registrable domain** | Merge into one item with several URLs, each exact-host (this is what Apple's multi-site entries look like). |
| Same username + password, different registrable domains | Separate items. Mark them as a reuse group (shared with the health report). |
| Same key, different password, in the file | If the source has dates (Firefox, KeePassXC): keep the newest password; the older ones go to the item's history (`imported_conflict`), their rows are flagged, notes and OTP are merged. Not when a login of the key has no date, two are equally new, or the older one also has a site or Firefox realm the newest lacks. Those, and every source without dates: import both and flag "conflict in export". |
| Same key exists in the vault, same password | Skip as duplicate. Still set `needs_rotation` on the existing item. |
| Same key exists in the vault, different password | Conflict. User picks per row or in bulk: **keep vault, add imported to history** (default), replace (vault value goes to history), or keep both as separate items. With *keep vault* the file's URLs are **not** added to the vault item unless the user also ticks "add this row's URLs" (per row or in bulk): they came with a different password, and adding them would let the vault's password be offered on sites it may never have been used on. *Replace* adds them (the file's credential becomes the item's); *keep both* leaves the vault item alone. Notes and OTP are merged as for a duplicate. |
| Edge and Apple both imported | Same rules. Order of imports doesn't matter. |
| Row without URL and without title | Imported with title "Untitled", flagged. |
| Row with invalid URL | Imported with no URL (so it is never offered for autofill), flagged. Without a title it is named after the URL's scheme and host (never its user name, password, path or query), so two such logins (`ftp://…`, Firefox's `moz-proxy://…`) can be told apart and aren't merged. |

The preview screen shows counts per outcome and, per row, host, username and "password present", never
the password. Nothing is uploaded until the user confirms.

### 1.6 After import: getting rid of the file

- The result screen **must** tell the user to delete the CSV, where it is likely to be (`~/Downloads`),
  that emptying the trash matters, and that a synced folder (OneDrive, iCloud Drive, Syncthing, the
  the server `Main` share) means a copy is elsewhere too.
- The desktop app **should** offer "Delete the file now" when the file dialog gave it a path it may
  remove. It unlinks the file and says plainly that this is **not** a secure erase (SSD, btrfs snapshots
  and backups may keep the bytes).
- **Moving an Apple export to the Linux machine** (until Phase 9): copy it directly over the tailnet
  (`scp` to the desktop) or on a USB stick, never through a synced folder, chat, email or the server share;
  delete it on both ends at once. **Don't export on the Mac**: its CI runner is instance-wide
  and runs CI jobs as `alice` (threat-model C5, accepted risk), so any job running at that moment could read a file in
  `alice`'s home. Use another Mac signed in to the same Apple account, or stop the runner for the
  export (concern 3).
- The result screen **should** also tell the user to delete the passwords from the source (Edge's
  built-in manager, which syncs them to the Microsoft account; Apple Passwords / iCloud Keychain) once
  they've checked the import, and to turn off Edge's own password saving. Otherwise the leaked copies
  stay where they were, and Edge keeps offering its own fills next to ours.

---

## 2. Rotation queue (no agent)

### 2.0 The flow (D50)

The rotation queue is built in Phase 6 **without any agent**. The owner does each change in their own
browser, with the extension doing the typing:

| Step | What happens | Who / where |
|---|---|---|
| 1. Import | CSV → items, every one `needs_rotation`, reason `imported` (§1). | Desktop app |
| 2. Queue | Flagged items, ordered by risk (§2.2). The owner pins root accounts, sets category overrides, snoozes or marks closed in bulk. | Desktop app (triage); extension side panel (walk it one by one) |
| 3. Open the site | "Start" on an item opens the change-password page (§2.4) in a tab of the owner's Edge, with the extension's rotation panel beside it. From the desktop app this goes over the daemon's native-messaging channel (TM-R42) to the extension. | Extension, owner's browser |
| 4. Sign in if needed | Ordinary autofill of the current password (and TOTP), with its usual rules. | Extension |
| 5. Generate + save | The core generates the new password under the site's policy (§2.5) and the extension saves it to the server as a **candidate** before anything is typed (§2.6). | Extension + core |
| 6. Change | One click in the rotation panel ("Fill and submit") fills current, new and confirm fields and submits, in one step (§2.9). | Extension, owner's browser |
| 7. Verify | Optional: sign out and in again with the candidate, by ordinary autofill. | Extension |
| 8. Mark done | Confirm → the candidate becomes the password, the old one moves to history, the item leaves the queue (§2.6 step 6). Or skip / site broken / account closed (§3.1). | Extension or desktop app |

The extension writes the rotation fields and the new password through the core, as it does for its own
save/update prompts (D38). Queue logic, ordering, the generator and the state machine are in the core, so
both surfaces show the same queue.

No secret is ever shown to anything but the owner, and nothing outside the owner's browser types one.

### 2.1 What is in the queue

Every item with `needs_rotation = true`. Reasons (one or more): `imported`, `reused`, `weak`,
`breached` (HIBP, D21), `manual`. The health report (§3.2) can add items with the last four. The reason
`agent_exposure` exists only for agent mode (§4.6).

### 2.2 Ordering

The queue is sorted by a **priority score** computed locally in the core. No site name, URL or
username is sent anywhere to compute it.

**Category** is inferred in this order (first hit wins), and the user can override it per item:

1. User override stored on the item.
2. A **bundled category table** in `pvault-core`, keyed by registrable domain (via the Public Suffix
   List the matcher already embeds). Shipped with each release, never fetched at runtime. Generic and
   hand-curated, because the repo is public (D17): major email providers, identity providers (Google,
   Microsoft, Apple, GitHub as IdP, Okta-style hosts), large banks and payment providers, mobile carriers,
   government portals. The owner's own banks etc. are pinned or overridden per item.
3. **Host-label keywords**: labels like `bank`, `banking`, `pay`, `card`, `credit`, `invest`, `bitcoin`
   → finance; `mail`, `webmail` → email; `login`, `sso`, `auth`, `id`, `account(s)` together with an IdP
   domain → identity.
4. **TLD/suffix hints**: `gov`, `gov.pl`, `gov.uk`, … → government.
5. Otherwise `other`.

| Tier | Category | Why first |
|---|---|---|
| 0 | `pinned` (user marks "root" accounts: primary email, the Tailscale identity provider account, Cloudflare, domain registrar, router) | These gate everything else, including this service. The bootstrap credentials of D37 are among them: after rotating one, update its copy in the Google and Apple password managers too (the card says so). |
| 1 | `email`, `identity` | They can reset other accounts. |
| 2 | `finance` | Direct monetary loss. |
| 3 | `carrier`, `government`, `health` | SIM swap, identity theft. |
| 4 | `developer`, `shopping`, `social` | Code, stored cards, impersonation. |
| 5 | `other` | Long tail. |

Within a tier, sort by:

1. **Recovery-address boost.** If an item's username is an email address whose domain belongs to an
   `email` item in the vault, that email item moves to tier 0 (it is the recovery address for others).
2. `breached` before not breached (HIBP count from the server proxy, D21).
3. Size of the reuse group, largest first. Rotating one member of a group doesn't fix the others; the
   UI shows the group and offers to queue the rest next.
4. Has a stored card or TOTP.
5. Alphabetical by host (stable).

The order is computed, not stored. Only overrides and pins are stored.

### 2.3 Per-item state machine

```
                ┌───────────── snooze ends / retry_after reached ──────────────┐
                ▼                                                              │
           ┌─────────┐  start   ┌─────────────┐ confirmed  ┌─────────┐         │
  flag ──▶ │ pending │ ───────▶ │ in_progress │ ─────────▶ │ rotated │         │
           └─────────┘          └─────────────┘            └─────────┘         │
                ▲   ▲                │   │   │                                  │
                │   │ abandon attempt│   │   └──────────▶ site_broken ─────────┤
                │   └────────────────┘   │                                      │
                │                        ├──────────────▶ skipped ─────────────┘
                │                        └──────────────▶ account_closed (terminal)
                └── re-flag (health report, manual) from rotated or account_closed
```

`in_progress` has sub-steps, stored so a crash or a closed tab resumes in the right place:

| Sub-step | Meaning |
|---|---|
| `locating` | Finding the change-password page (§2.4). |
| `signing_in` | Logging in with the current password (or TOTP). |
| `candidate_saved` | A new password was generated and **saved to the server** (§2.6). Nothing submitted yet. |
| `submitted` | The change form was submitted with the candidate. Outcome unknown. |
| `verifying` | Checking that the candidate works (§2.6, step 5). |

Transitions and retries:

| From | To | When | Data recorded |
|---|---|---|---|
| `pending` | `in_progress` | The owner starts the item. | `attempt_id`, start time, `via: manual`. |
| `in_progress` | `pending` | Attempt abandoned **before** `submitted`. | Attempt logged as abandoned. A saved candidate goes to history as `unused_candidate`. |
| `in_progress` (`submitted`/`verifying`) | — | Can't go back to `pending` silently: the user must resolve the candidate (§2.6). | |
| `in_progress` | `rotated` | User confirms the candidate works. | Old password → history; `last_rotated_at`. |
| `in_progress` | `skipped` | User chooses "skip". | `snooze_until`: 1 day / 7 days / 30 days / never. |
| `in_progress` | `site_broken` | Page missing, errors, captcha loop. | `retry_after` = now + 7 days; `attempts += 1`. |
| `site_broken` | `pending` | `retry_after` passes and `attempts < 3`. | |
| `site_broken` | stays | `attempts ≥ 3`. | Shown in a "needs you" list; only manual retry. |
| `pending`, `skipped`, `site_broken`, `in_progress` | `rotated` | The owner changed the password outside the flow: an edit, or "update password" in the browser (D123). Imports and merges don't count. | As a confirmed change, attempt `via: manual`. If the new password is the candidate, that is the confirmation; another candidate goes to history as `unused_candidate`. At `submitted`/`verifying` with another password nothing changes: the candidate must be resolved. |
| `skipped` | `pending` | `snooze_until` passes (not for "never"). | |
| `in_progress` | `account_closed` | User confirms the account was closed or abandoned. | Sub-reason `closed` or `abandoned`; item archived (§3.1). |
| `rotated` / `account_closed` | `pending` | Re-flagged (health report or manual). | New reason. The only way back from `account_closed`; it un-archives the item. |

### 2.4 Change-password page discovery

Order, first hit wins:

1. **Learned URL** stored on the item (`rotation.change_url`), set by the user on an earlier attempt.
2. **Bundled quirks list**: `quirks/change-password-URLs.json` from `apple/password-manager-resources`
   (MIT, GPL-compatible), vendored into the core at build time. Not fetched at runtime.
3. **`/.well-known/change-password`** per the W3C *A Well-Known URL for Changing Passwords* draft:
   - Open `https://<host>/.well-known/change-password` in the tab. A server that supports it redirects
     to its real page.
   - Reliability check, as the spec recommends: before trusting it, the extension fetches
     `https://<host>/.well-known/resource-that-should-not-exist-whose-status-code-should-not-be-200`
     (credentials omitted). If that returns 2xx, the server answers 200 to everything, so a 200 from the
     change-password path proves nothing. Treat that host as "no well-known support".
   - The fetch is made from the **owner's browser**, never from the server: the server must not learn the
     list of sites, and sites must not see the server IP.
4. **Heuristics**, with no network calls beyond the site itself: try the registrable domain's root if
   the item host is a subdomain; then show the owner a checklist of where to look: "account",
   "security", "settings", "profile", "password".
5. Give up → offer `site_broken` or "do it by hand" (open the site; the rotation panel stays available).

When the owner reaches the change page by steps 3–5 and the rotation succeeds, the panel **should** offer
to store the tab's URL as the learned URL.

**Measure this step** (D50): the rotation panel records, per attempt, which step found the page
(learned / quirks / well-known / heuristics / by hand) and roughly how long `locating` took. These go
into the attempt record (encrypted, §2.8) and a summary in the health view. They are the evidence for
whether agent mode (§4) is worth building.

### 2.5 Generator policy per site

Resolution order:

1. Per-item override (`rotation.generator_policy`, schema in data-model §3.2), editable in the item. Its
   lengths are authoritative: page and quirks limits aren't added to it.
2. HTML attributes on the detected new-password field: `passwordrules` (Apple's syntax), `maxlength`,
   `minlength`. These come from the page, so they are **clamped** (the floor below). A malformed
   `passwordrules` is skipped and the UI says so; `minlength`/`maxlength` still apply. The HTML `pattern`
   attribute is **ignored until Phase 6**: it is an arbitrary regex, and turning it into a character
   policy is queue work.
3. Bundled `quirks/password-rules.json` from the same Apple repository (same `passwordrules` syntax).
4. Default: 24 characters, upper + lower + digits + symbols from a conservative set
   (`-_.!@#$%^&*+=?`), at least one of each class.

**Floor, for every source** (including the item override): the core never generates fewer than 12
characters or fewer than 64 bits of entropy, and never more than 128 characters. Within the limits it
starts at 24 characters and lengthens until the entropy reaches 64 bits. If the rules can't be met
above the floor (or leave an empty required set, or a pool of fewer than 2 characters), it stops and
asks the user: pick a preset, or type a password by hand. The generator never emits a space; a page's
or quirk's `unicode` class is generated as printable ASCII.

On a site rejection ("password must not contain …"), the user picks a stricter preset (alphanumeric
only, max 16, …) and the choice is saved as the item override. The generator and the `passwordrules`
parser live in the core.

**Passphrases** (the `MP` generator, and a site that takes one): EFF long list, words **distinct** within
a phrase (a repeated word is drawn again), so the entropy is log2(7776 · 7775 · …); default 7 words,
lower case, **space** as the default separator (the easiest to type on a phone; `-`, `.` and `_` are the
alternatives).

### 2.6 Saving the new password before submitting

This is the crash-safety rule: **the candidate must be stored on the server before it is ever typed into
a site** (M14). Online-only (D3) means "stored" is the server, not local disk.

1. **Generate** the candidate in the core under the policy from §2.5.
2. **Breach check**: the candidate's SHA-1 prefix goes through the server's HIBP proxy as usual (D21); a
   hit (vanishingly unlikely for random output) means generate again.
3. **Save**: update the item with `rotation.candidate = {password, generated_at, attempt_id, origin}`
   and sub-step `candidate_saved`, encrypted like the rest of the item. The fill **must not** proceed
   until the server acknowledges this version. If the write fails (offline, conflict), stop: nothing has
   been sent to the site, so nothing is lost. (**Needs from `api.md`:** optimistic concurrency on item
   versions, so two devices can't each save a different candidate unnoticed.)
4. **Fill and submit** in the owner's browser (§2.9). Set sub-step `submitted`, saved the same way. A
   crash between the fill and this write leaves the item at `candidate_saved`, which is treated exactly
   like `submitted`: the candidate might be live. The extension looks at the result page (success text,
   an error near the field, or navigation away) and shows a *suggestion*; the owner decides.
5. **Verify** (recommended, and offered for every item): sign out and sign in with the candidate. The
   extension fills the candidate with ordinary autofill (`which: candidate`).
6. **Confirm**: one atomic item update:
   - `history.push({password: old, retired_at: now, reason: "rotated"})`,
   - `password = candidate`, `candidate = null`,
   - state `rotated`, `needs_rotation = false`, `last_rotated_at = now`.
7. **Site rejected the candidate** (clear error, still on the form): the candidate goes to history as
   `rejected_candidate`, and a retry generates a new one (back to step 1). It is kept rather than
   dropped, because "rejected" is a guess.
8. **Unknown outcome** (crash, tab closed, page unclear): the item shows an *Unconfirmed password change*
   banner. Until resolved, autofill on that site offers **both** the current password and the candidate,
   labelled. The owner resolves by trying one; the one that works becomes current, the other goes to
   history (`unresolved_candidate`). A candidate is **never** discarded automatically.

While an item is `in_progress`, the extension's ordinary "Update password?" prompt is suppressed for
that item's host, so it doesn't race the rotation flow. (Goon, D123: from the moment
a candidate exists or the change runs in a tab. Before that the owner may as well change the password by
hand, and that change has to be saved.)

### 2.7 Extra sub-tasks for imported items

- **TOTP seed was in the CSV** → after the password, prompt to re-enrol 2FA on the site (new seed,
  scanned into the item). The item stays flagged `totp_seed_exposed` until done or dismissed.
- **Notes were in the CSV** → prompt to review the note: recovery codes, PINs or security answers in it
  are leaked too and should be regenerated.

These are checklist items on the rotation card, not separate queue states.

### 2.8 Where queue state lives

> **Authoritative layout:** `data-model.md` §3.2 splits this block across the item's overview part (queue
> fields, `has_candidate`, `attempt_count`) and details part (the candidate and the attempts). The field
> list below is the design intent; data-model.md wins on layout.

Queue state is **vault data**: it reveals which sites the user has, so it is encrypted like everything
else, and the server sees only ciphertext.

```
rotation: {
  needs_rotation: bool,
  reasons: ["imported" | "reused" | "weak" | "breached" | "manual" | "agent_exposure"],
  state: "pending" | "in_progress" | "rotated" | "skipped" | "site_broken" | "account_closed",
  sub_step: "locating" | "signing_in" | "candidate_saved" | "submitted" | "verifying" | null,
  candidate: { password, generated_at, attempt_id, origin } | null,
  category_override: string | null,
  pinned: bool,
  change_url: string | null,
  generator_policy: { ... } | null,      # schema: data-model §3.2 GeneratorPolicy
  snooze_until: timestamp | null,
  retry_after: timestamp | null,
  attempts: [ { attempt_id, started_at, ended_at, outcome, via: "manual" | "agent",
                found_by: "learned" | "quirks" | "well_known" | "heuristics" | "by_hand" | null,
                locating_ms: int | null, note } ],
  closed_reason: "closed" | "abandoned" | null,
  last_rotated_at: timestamp | null,
  subtasks: { totp_seed_exposed: bool, notes_review: bool }
}
```

`via: "agent"` and the reason `agent_exposure` are reserved for §4 and unused until agent mode exists.
`found_by` and `locating_ms` are new (the D50 measurement, §2.4).

Per-user queue settings (daily goal) live in the vault's encrypted settings record. Progress ("37 of
412") is computed client-side.

### 2.9 Fill rules in the rotation flow

These apply to every rotation fill. A fill the owner starts is ordinary autofill and needs no fingerprint or YubiKey touch (D53). Their `M` numbers are kept from the agent design (§4.5) because other
specs cite them.

| ID | Rule |
|---|---|
| M1 | **Fill and submit atomically** in one content-script task. |
| M2 | **Origin check by the core matcher before every fill**, using the browser-reported frame origin. Fills are addressed by **`documentId`**, and the content script re-checks its own `location.origin` against the origin carried in the message before writing (DC-8). **Cross-origin frames: copy-only by default; fill only into a frame origin the owner listed on the item** (D49, DC-13). A change page on another host than the item's needs a URL the owner adds to the item. |
| M4 | **New password typed only by the extension**: generated in the core, never on the clipboard, not displayed during the change (the owner can reveal it afterwards like any password, subject to D24/D36). |
| M5 | **Field-type rules**: secrets only into visible, enabled `input[type=password]`; a type change after the fill clears the field and flags the attempt for a fresh rotation. |
| M6 | **Clear after submit**; offer to close the tab when the outcome is recorded. |
| M14 | **Candidate saved before submit** (§2.6). |

The "Fill and submit" control is in the extension's own side panel, never drawn inside the page (DC-7).
In the manual flow there is **no extra touch per fill**: the click is the owner's own action in their own
browser, like ordinary autofill (D53). D46's fingerprint/YubiKey touch applies to approvals that something
else asks for: keyring and ssh-agent clients, and agent mode (§4). Revealing the current password of a
sensitive entry still follows D24/D36.

---

## 3. Outcomes and the link to vault health

### 3.1 Outcomes

| Outcome | Meaning | Effect on the item |
|---|---|---|
| `rotated` | Candidate confirmed working (§2.6). | Password replaced, old → history (`reason: rotated`), `needs_rotation = false`, leaked/reused warnings cleared for this item. |
| `skipped` | Not now. | Snoozed (1 / 7 / 30 days / never). Stays flagged. "Never" keeps the leaked warning permanently, so it shows in health. |
| `account_closed` (`closed`) | User deleted the account on the site. | Item **archived**, not deleted: password kept in history in case the account is revived or the site keeps data. Not offered for autofill. Excluded from health counts. |
| `account_closed` (`abandoned`) | Can't or won't close, won't use again. | Archived like `closed`, but kept in health as "abandoned with a leaked password" (low priority), since the account still exists. The UI suggests at least changing the password to a random one before abandoning. |
| `site_broken` | Couldn't rotate (site error, no change page, captcha loop). | `retry_after` 7 days, max 3 automatic retries (§2.3). |

`rotated` and `account_closed` are recorded only by the owner.

### 3.2 Link to vault health (D11)

- The health report's **leaked**, **reused**, **weak** and **breached** lists each have "Add to rotation
  queue". Adding sets `needs_rotation` with that reason.
- Imported items show in health as **leaked (imported)** until rotated.
- `rotated` clears the item from leaked/reused/weak (re-evaluated by the core after the change); a reuse
  group shrinks by one, and the remaining members get a "your group partner was rotated, rotate this
  too" hint.
- Health shows rotation progress: rotated / remaining / snoozed / broken / closed, plus a daily goal
  (design brief: "pleasant to do 20 a day"), and the discovery summary from §2.4 (how many pages each
  step found, median time spent locating).

---

## 4. Agent mode, later (deferred)

> **Not built in Phase 6.** Per D50, agent mode is added only if the §2.4 measurements show that finding
> change-password pages is the slow part of rotation. Nothing in §1–§3 depends on it. This section fixes
> the constraints it must meet if it is built (D28, D46, D48), so the queue doesn't paint it into a
> corner. It would come after Phase 6; it needs the Linux daemon (Phase 3) and the extension (Phase 4).

### 4.1 Posture: handoff mode (D28)

- The agent **navigates and stops**. It browses in its own browser, finds the change-password page and
  the path to it, and proposes the URL. It then hands off.
- The **owner fills with a touch**: the change runs in the owner's browser through the §2 flow, and each
  fill needs a fingerprint or YubiKey touch (D46).
- The agent **never shares a page with a filled secret**: no password, candidate or TOTP code is ever
  typed into a browser the agent controls. There is no "agent sign-in" option; if a change page is only
  reachable signed in, the agent hands off the best URL it has (e.g. the account-settings page) and the
  owner signs in with ordinary autofill.
- **Unattended agent mode is ruled out.**

### 4.2 Isolation (D48)

Claude Code has a shell, so anything running as the same uid as the owner's browser can inject keys,
capture the screen, rewrite the extension or its native-messaging manifest, and read the profile (DC-4,
DC-5). Browser-level controls don't stop that. So:

- The agent runs as a **separate OS user, `pvagent`**, on the desktop, with its own home, its own Claude Code
  login and its own Edge profile (`--user-data-dir` in `pvagent`'s home) with the browser-automation
  extension. That profile **never** holds a Password Vault extension or session.
- `pvagent` is not in `wheel`/`sudo` and has no access to the owner's Wayland socket, XWayland, D-Bus
  session bus, PipeWire or home. Its browser is shown through a **nested compositor** (e.g. `cage`), so it
  is a client of that compositor, not of the owner's Hyprland.
- **Egress block for the vault host (must)**: an nftables rule (`meta skuid pvagent`) drops `pvagent`'s
  traffic to `vault.example.com`, plus a managed Edge policy blocking that host in its profile. The
  D47 device list can't separate users on one device: `pvagent` on the desktop reaches the vault from the desktop's
  tailnet IP, which is on the list. The uid-level rule is the only gate.
- The **owner's** profile (`alice`) holds the unlocked vault extension; no automation extension is
  installed in it, and Edge `ExtensionSettings` `runtime_blocked_hosts` keeps other extensions off the
  vault host (DC-11).

What the agent can and cannot do under this design:

| The agent can | The agent cannot |
|---|---|
| Browse any site in its own browser, **signed out**. | Read the owner's browser, DOM, screen, clipboard, files or process memory (different uid). |
| Read public help pages, try `/.well-known/change-password`, find the account-settings path. | Approve anything: approvals need a fingerprint or YubiKey touch in the owner's session (D46). |
| Ask the owner's extension, over the paired channel, to open a URL for an in-scope item in the owner's browser and start the §2 flow there. | Choose the origin a secret is filled into: the core checks it in the owner's browser (M2). |
| Learn results as enums (filled, denied, origin mismatch, outcome). | Receive a password, candidate, TOTP seed or code, length or hash, through any tool or any page. |
| Learn per-session handles, hosts, categories and masked usernames for in-scope items. | Patch the vault extension, its native-messaging manifest or the relay (owned by `alice` or root). |
| Write text (`reason`, `steps`, `evidence`, proposed URL) that the owner sees as quoted untrusted text (M15). | See items outside the session scope, export, reveal or edit items. |

The owner's own session is still exposed to **other** code running as `alice` (the remote-agent daemon on the desktop, npm
scripts). That is the threat model's same-uid problem (DC-4), mitigated by D46.

### 4.3 Roles and actions

| Party | Runs as | Does |
|---|---|---|
| Agent (Claude Code + a browser-automation MCP) | `pvagent`, own profile | Navigates, reads public pages, proposes change URLs, reports what it saw. |
| `pvault agent-mcp` (MCP shim, CLI subcommand) | `pvagent` | Speaks MCP on stdio and the Noise channel to the extension. Holds the agent's pairing key. No vault data. |
| Relay | `alice` | Forwards opaque encrypted frames between `/run/pvault-agent/agent.sock` and the extension. The Phase 3 daemon's native-messaging host can play this role; it holds no keys either way. |
| Extension + core (owner's profile) | `alice` | Session control, handles, origin check, the whole §2 flow, audit log. Takes the agent's word for nothing. |
| Owner | — | Pairs once; starts and scopes each session; touches to approve each fill; records outcomes. |

Item references are **opaque per-session handles** (`pvr_` + 26 base32 characters, 128 random bits),
mapped to item ids only in the owner's extension and invalid after the session. The agent sees: handle,
host, learned change URL, category, tier, queue position, state, sub-step, attempt count, `has_totp`,
`has_candidate`, and a **masked** username (`j•••@e•••.com`; full only if the owner turns it on for the
session). Never: title, notes, other URLs, custom fields, history, or any secret.

MCP tools (each is one request on the paired channel; "touch" = D46 approval):

| Tool | Input | Output | Approval |
|---|---|---|---|
| `pv_session_start` | `{reason ≤ 200}` | `{session: "pending_user", code}` | Owner confirms code and scope, with a touch. |
| `pv_session_status` | `{}` | `{state, scope_size, remaining, expires_at, limits}` | no |
| `pv_queue_next` / `pv_queue_list` | `{}` / `{limit ≤ 50}` | item metadata as above, or `{done: true}` | no |
| `pv_begin` | `{item_ref}` | `{state, change_url_candidates: [url…]}` (learned, quirks, well-known; not fetched) | no |
| `pv_check_well_known` | `{item_ref}` | `{supported, resolved_url?}` (run by the owner's extension) | no |
| `pv_propose_change_url` | `{item_ref, url, steps? ≤ 300}` | `{pending_user: true}` | Owner accepts or edits it. |
| `pv_handoff_change` | `{item_ref, url}` | `{fill: FillResult, outcome: "rotated" \| "skipped" \| "site_broken" \| "account_closed" \| "undecided"}` | **Touch.** Blocks until the owner records an outcome or 15 min pass. |
| `pv_report_outcome` | `{item_ref, outcome: "skipped" \| "site_broken", evidence? ≤ 300}` | `{recorded, state}` | no (reversible). |
| `pv_session_end` | `{}` | `{ended, summary}` | no |

`pv_handoff_change` runs the §2.0 steps 3–8 in the owner's browser: open the URL in the owner's window,
origin check (M2; mismatch returns `origin_mismatch` without asking), show the approval (host, real
origin, masked username, fields, the agent's `steps` as quoted text), and on a touch generate → save
candidate → fill and submit → clear. `FillResult.result` is one of `filled_and_submitted`,
`denied_by_user`, `origin_mismatch`, `no_fields_found`, `field_type_rejected`, `needs_user`,
`candidate_save_failed`, `rate_limited`, `session_inactive`, `tainted`.

Deliberately absent: any tool that fills into the agent's browser (current password, new password or TOTP
code: D28), reveals, copies, exports, searches the vault, lists items outside scope, edits items, or
changes settings.

### 4.4 Channel and pairing (D48)

```
pvagent session                                       owner (alice) session
Claude Code ─stdio(MCP)─▶ pvault agent-mcp ─┐
                                            │ unix socket /run/pvault-agent/agent.sock
                                            │ (dir root:pvagent-sock 0750, socket 0660)
                                            └──▶ relay ◀─native messaging─ extension (owner profile)
             └──────────── Noise KK, end to end between agent-mcp and the extension's core ───────────┘
```

- **Noise `KK`**, `Noise_KK_25519_ChaChaPoly_BLAKE2s`, via the `snow` crate (Apache-2.0/MIT), in
  `agent-mcp` and the core. Mutual authentication with pinned static keys, forward secrecy. `crypto.md`
  pins the crate.
- **Agent static key**: X25519, generated by `pvault agent-mcp pair`, stored in `pvagent`'s home
  (`~/.config/pvault-agent/key`, 0600).
- **Extension static key**: X25519, generated by the core at pairing, stored **inside the vault** as an
  encrypted settings record, so it exists only while unlocked (D3).
- **Pairing, once**: `agent-mcp pair` prints its key fingerprint; the extension shows both fingerprints;
  the owner compares and touches the YubiKey to accept. The first handshake is `XX`, bound by the
  confirmed fingerprints; every session after uses a fresh `KK`. Any frame that fails to decrypt ends
  the session. Unpair from the extension's settings at any time.
- The relay accepts **one** client per session, checks `SO_PEERCRED` uid = `pvagent` (and refuses to start
  a session if the peer is `alice`), and ends the session when the client disconnects. A swapped
  manifest or relay can only drop traffic.
- Session start: `agent-mcp` derives an 8-character code from the handshake hash and shows it in its
  terminal; the owner's extension shows the same code, the scope controls and the agent's `reason` as
  quoted text placed apart from the code; the owner checks, sets scope and touches. The vault must
  already be unlocked.

Session defaults: next 10 items in tiers 3–5 (explicit selection, a category, or N ≤ 50); 60 min (15 min
– 4 h); username masked; **touch per fill** (D46). A session ends on Stop (persistent banner), timeout,
vault lock, `pv_session_end`, client disconnect, a decrypt failure, browser restart, or 3 denials in a
row. One session at a time.

### 4.5 Mitigations

M1, M2, M4, M5, M6 and M14 are the §2.9 fill rules and apply unchanged. Added for agent mode:

| ID | Mitigation | Against | Enforceable? |
|---|---|---|---|
| M0 | Separate OS user `pvagent`, own profile, nested compositor, vault-host egress block (§4.2, D48). | Agent reading or driving the owner's session; tampering with our code | **Yes**, by the uid boundary, if the desktop setup is right. **Without M0, agent mode is not offered.** |
| M3 | **Touch per approval** (D46): fingerprint (fprintd) or YubiKey user presence, through the Phase 3 daemon, which draws the prompt itself. For the YubiKey, the challenge is a hash of `(session, item_ref, action, origin, attempt_id)`, so a touch approves exactly the fill on screen. One pending approval at a time; no "approve all". Hyprland `ecosystem:enforce_permissions` on, so other `alice` processes can't capture or fake the prompt. | Self-approval, key injection | **Yes** against injection; not against a reflex touch. |
| M7 | Vault host never in the agent's browser (policy + egress, §4.2); `runtime_blocked_hosts` in the owner's profile; export needs MP + YubiKey. | Agent reaching the vault UI | **Yes** with root-owned policy. |
| M8 | Rate limits: one pending approval; max 3 handoffs per item per session; max 40 per hour; a denial pauses 30 s; 3 denials in a row end the session. | Approval fatigue | **Yes.** |
| M9 | Encrypted audit log per session (`rotation_log`, data-model.md), plus coarse session events in the server audit log. | all (detection) | **Yes.** |
| M10 | Debugger-attachment check on the owner's rotation tab, as a taint signal. | Other `alice` code | Partly; only if OPEN-8 keeps the permission. |
| M11 | Deny page-scripting tools to the agent in its Claude Code config. | Agent being steered against the owner's other accounts in its own browser | No; not load-bearing under M0. **May.** |
| M12 | Default scope excludes tiers 0–2. | Third-party exposure | **Yes** (no handles issued). |
| M13 | Noise `KK` paired channel, untrusted relay, `SO_PEERCRED` check (§4.4). | Impersonated peer | **Yes.** |
| M15 | Agent text (`reason`, `steps`, `evidence`, URLs) shown as quoted, labelled, truncated plain text, away from the code and the approval; proposed URLs shown parsed, host in bold. | Social engineering, look-alike URLs | **Yes** for rendering. |

### 4.6 Taint

An attempt in agent mode is **tainted** when, between fill and tab close, a filled field's type changed
away from `password`, a debugger attached to the owner's rotation tab (M10), the owner left the tab open
without clearing, or the owner reports it. It finishes normally; the item is re-flagged `agent_exposure`
(its own line in health) and the card offers a fresh rotation by hand.

### 4.7 What remains, plainly

- **New passwords:** with M0, M2 and M3 in place the agent has no path to a new password, even if
  hijacked: it never shares a page with one, can't read the owner's uid, can't approve, can't pick the
  origin. Without M0, agent mode must not be used.
- **Current passwords:** never given to the agent (D28).
- **Other code running as `alice`** is outside agent mode (DC-4, DC-12); D46 limits it to what it can
  do without a touch.
- **Third-party exposure:** the model provider learns the in-scope site list, masked usernames and the
  signed-out pages the agent visits.
- **The Team org may block Claude in Chrome** (concern 5), as it blocks Remote Control. `pvagent` also needs its
  own Claude login in that org. Check this before any work on agent mode (OPEN-3).

### 4.8 the desktop setup (only if agent mode is built)

A rerunnable root script for the desktop in `deploy/`:

- `useradd -m pvagent`, not in `wheel`; group `pvagent-sock`; `/run/pvault-agent` via
  `systemd-tmpfiles`.
- Checks: `alice`'s home and `$XDG_RUNTIME_DIR` are 0700; XWayland needs an auth cookie `pvagent` can't
  read; `kernel.yama.ptrace_scope` ≥ 1.
- A launcher that starts the nested compositor as `pvagent`, with Edge on a `pvagent`-owned profile, the
  automation extension, and a managed policy blocking `vault.example.com`.
- The nftables egress rule for `pvagent` (§4.2).
- Hyprland `ecosystem:enforce_permissions` (already required by D46 for the daemon's approvals).

---

## 5. OPEN items

Phase 1 (core importer; inputs to the parsers, with synthetic exports of both formats as the Phase 1
acceptance test):

- **OPEN-1: Apple export details.** Verify with a synthetic export: (a) whether headers are localised on
  a Polish-language Mac; (b) whether shared-group passwords and passkey-only accounts appear;
  (c) whether iOS/iPadOS 26 can write a CSV or only does the FIDO Credential Exchange (CXP) transfer.
  *Recommendation:* export on a Mac that is not the CI runner (§1.6), copy directly to the desktop, import in
  the desktop app, delete on both ends.
- **OPEN-2: Edge export details.** Confirm the current Edge on Linux writes `note` and how it writes
  `android://` rows. *Recommendation:* header-by-name parsing makes both safe either way.

Phase 6 (the queue):

- **OPEN-6: Category table contents.** Ships in the public repo, so it must be generic.
  *Recommendation:* a generic list plus per-item overrides and pins for anything personal.
- **OPEN-7: Archiving vs deleting** closed accounts. *Recommendation:* archive; `data-model.md` holds the
  flag.

Agent mode (only if it is built, D50):

- **OPEN-3: Claude in Chrome under `pvagent`.** Does it run on Edge, inside a nested compositor, under a
  second OS user with its own Claude login in the Team org (concern 5)? *Recommendation:* a short spike before
  any agent work; if it fails, agent mode is not built.
- **OPEN-5: Workstation.** Agent mode runs on the desktop (Arch, Hyprland, Edge) only, never on the server, the
  Mac mini or any machine without M0.
- **OPEN-8: `debugger` permission** for M10. *Recommendation:* leave it out; under M0 it adds little.
- **OPEN-9: `pvagent` setup details.** The user name is decided (D48). Still open: nested compositor
  (`cage` vs a headless browser) and whether `pvagent` needs anything beyond plain internet egress.
  *Recommendation:* `cage`, no tailnet access beyond what the egress rule leaves.

Resolved by the owner and removed: OPEN-4 (touch per approval, D46; mechanism through the Phase 3
daemon, M3) and OPEN-10 (agent sign-in: ruled out by D28).

Needs from other specs: batch/resumable item create and optimistic concurrency (`api.md`); the
`rotation` block with the new `found_by`/`locating_ms` attempt fields, `archived` flag and history
reasons (`data-model.md`); frame-origin rules matching M2/D49 (`url-matching.md`); export requiring a
YubiKey touch (`api.md`). For agent mode only: the encrypted settings record for the pairing key and the
`rotation_log` record (`data-model.md`), an audit event type for agent sessions (`api.md`), `snow`
pinned in `crypto.md`.

---

## 6. Concerns for the owner

1. **The CSV leaked more than passwords**: TOTP seeds and notes, and the source stores (Edge's manager
   synced to the Microsoft account, iCloud Keychain) still hold every old password until you delete them.
2. **No touch per fill in the manual queue (decided, D53).** A rotation fill you start in your own
   browser is ordinary autofill. D46's touch applies to approvals something else requests: keyring and
   ssh-agent clients, and the agent.
3. **Apple export and the Mac.** Until the macOS app (Phase 9), the Apple CSV must travel from a Mac
   to the desktop. The Mac runs coworkers' CI jobs as `alice` (threat-model C5, accepted), so a CSV in its home
   directory is readable by any job running at that moment. Export on another Mac, or stop the runner
   during the export and delete the file straight after the copy.
4. **Online-only during rotation.** A candidate must reach the server before it is typed (§2.6). If
   the server is down, rotation waits.
5. **Agent mode, if ever built, depends on the desktop setup** (M0, D48) and on the Team org allowing
   Claude in Chrome (see §4.7). Without M0 it must not be used. The §2.4 measurements are what should decide
   whether to build it.

---

## 7. Review resolution

Findings from `review/deploy-clients.md` that touch this document.

| Finding | Change |
|---|---|
| DC-4 (approvals injectable on Hyprland) | Owner decided D46: every agent-mode approval needs a fingerprint or YubiKey touch (M3, through the Phase 3 daemon), bound to the fill by its challenge where the factor allows; Hyprland `enforce_permissions` on. The tier-based alternative is gone. The manual queue has no approval step (§2.9, D53). |
| DC-5 (agent has a shell) | Superseded by D50 and D28/D48: the Phase 6 queue has no agent. If agent mode is built, it runs as `pvagent` with its own profile and nested compositor (M0), only scouts, and hands off; the change runs in the owner's browser. Agent sign-in (current password typed into the agent's browser) was **removed** (D28: the agent never shares a page with a filled secret). |
| DC-6 (native messaging doesn't authenticate the peer) | Agent mode: M13, Noise `KK` end to end (D48). The extension ↔ daemon channel used by the manual queue is TM-R42's. |
| DC-7 (in-page UI clickjacking) | The rotation controls are in the extension's side panel, never in the page; agent-mode approvals in the daemon's prompt. |
| DC-8 (fill delivered to another document) | M2: fills addressed by `documentId`; the content script re-checks its own origin. |
| DC-11 (other extensions read the vault host) | M7: `runtime_blocked_hosts` in the owner's profile; vault host blocked in the agent's profile and by the egress rule (now a must, because D47's device list can't separate users on the desktop). |
| DC-12 (extension files writable by the same uid) | Agent: covered by M0. Distribution: threat model (TM-R31). |
| DC-13 (cross-origin frames) | M2 per D49: copy-only by default, fill only into a frame origin listed on the item. |
| DC-27 (relay clients, agent-supplied text) | Agent mode: one relay client per session, ended on disconnect; M15 for agent text. |
| TM-R29 vs M7 (raised in DC-5) | Separate OS user and separate profile (D48); threat-model.md TM-R29/TM-R41 agree. |

Nothing was rejected.

---

## 8. Owner decisions applied (2026-11-12)

| D | What changed here |
|---|---|
| D28 | Agent mode is handoff only: the agent navigates and stops, the owner fills with a touch. Agent sign-in (`pv_agent_signin`, the keyless receiver build, `agent_saw_current`) removed; unattended mode stays ruled out. |
| D38 | Import moved from the web app to the native Linux desktop app (native file dialog, Rust zeroize, delete-file button); the web viewer and the extension don't import. The queue is triaged in the desktop app and walked in the extension, which does the fills. |
| D39 | Imported `www.` hosts appear as siblings until "Also use on this host" (§1.5). |
| D46 | Agent-mode approvals: touch per approval (fingerprint or YubiKey) through the Phase 3 daemon, Hyprland `enforce_permissions`; OPEN-4 and the tier-based option removed. Manual flow: no touch (D53, §2.9). |
| D47 | The `pvagent` egress block became a must, since the device list can't separate users on the desktop. |
| D48 | `pvagent` user, own profile, Noise `KK` channel kept as the agent design; OPEN-9 narrowed (name decided). |
| D49 | M2: cross-origin frames copy-only by default, fill only into a listed frame origin. |
| D50 | Restructured: the agent-free rotation queue (import → queue → generator → open site → change via the extension → save + history → mark done) is the main body; agent mode moved to a deferred §4. Added the discovery measurement (`found_by`, `locating_ms`) that decides whether the agent gets built. |
| D51 | Phase numbers: import parsers Phase 1 (core; OPEN-1/OPEN-2 are their inputs), rotation queue Phase 6, Linux desktop Phase 3 (daemon, fprintd), extension Phase 4; agent mode after Phase 6 if at all. "Phase 5 agent" and the "Phase 6 daemon" references removed. |
| D37 | Rotating a bootstrap credential reminds the owner to update its copy in the Google and Apple password managers (§2.2 tier 0). |
| D12 (unchanged) | Edge + Apple CSV import kept; every imported entry is treated as leaked and queued. Exported CSVs are never committed or kept (§1.1, §1.6). |
| D53 | §2.9: a rotation fill the owner starts is ordinary autofill, with no fingerprint/YubiKey touch (owner decision). |

## 9. Phase 1 implementation feedback (2026-11-12)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §1.3 | `OTPAuth`: seed 10–256 B, digits 6–8, period 1–3600 s; `encoder=` (Steam) refused, kept as "unparsed OTP" | `src/otp/mod.rs` (`MIN_SECRET_LEN`), `src/otp/uri.rs` |
| §2.5 | The 12-character / 64-bit floor (and the 128-character cap) applies to every source, item overrides included; overrides' lengths are authoritative | `src/generator/policy.rs` (`resolve_policy`, `finish`) |
| §2.5 | HTML `pattern` ignored until Phase 6; a malformed `passwordrules` is skipped and reported | `src/generator/policy.rs` (`PageHints`, `page_rules_ignored`) |
| §2.5 | Passphrases: distinct EFF words, space as the default separator | `src/generator/mod.rs` (`generate_passphrase`, `Separator`) |
| §2.8 | `generator_policy` schema now defined in data-model §3.2 | `src/model/rotation.rs` |
| §1.4 | Parsing uses `csv-core` (the `csv` crate's engine) into one wiped buffer, because `csv::Reader`'s internal buffers can't be wiped; a truncated quoted cell is refused; files ≤ 20 MiB / 50 000 rows; Windows-1250 only when the user picks it | `src/import/reader.rs`, `src/import/cp1250.rs` |
| §1.2 / §1.3 | Header detection case-insensitive and order-free; Edge `note` optional, Apple needs all six columns; mixed or repeated known columns refused; `UnknownFormat` reports only the column count | `src/import/reader.rs` |
| §1.5 | Dedup key = matcher-normalised host (+ effective port on port-strict hosts), Android package, else title; e-mail-like usernames lower-cased; reuse groups need equal username and password; merged items capped at 64 URLs / 32 KiB; conflict default `KeepVault`; empty-password rows not imported (UI says whether OTP or notes were lost); cell limits username 4 KiB, password 64 KiB, notes 256 KiB, OTP 64 KiB | `src/import/plan.rs`, `src/import/apply.rs` |
| §1.5 | **Security fix** (review 2026-11-12): *keep vault* no longer adds the file's URLs to the vault item; `PlanEntry::Conflict::add_urls` (default `false`, bulk `set_conflict_url_merge`) makes it an explicit choice | `src/import/plan.rs`, `src/import/apply.rs` (`apply_to_existing`) |
| §1.5 | **Security fix** (review 2026-11-12): userinfo is stripped from URL cells before storing; row flag `UrlUserinfoRemoved` | `src/import/plan.rs`, `src/matcher/normalise.rs` (`strip_stored_userinfo`) |
| §1.2 | Chromium's `android://<hash>@pkg` hash is assumed to be SHA-512 and is dropped (entry flagged unpinned). **Unverified**: check against a real synthetic Edge export (OPEN-2) | `src/import/plan.rs` |

## 10. Phase 6 implementation feedback (2026-11-18)

| § | Change | Code (`crates/pvault-core/`) |
|---|---|---|
| §2.3 / §2.6 | `candidate_saved` (owner decision 2026-11-18): an explicit abandon / skip / account closed in the same flow moves the candidate to history as `unused_candidate`. An item found at `candidate_saved` when opened later (crash, closed tab) gets the step-8 treatment (banner, autofill offers both), and abandon / skip / close is offered only as "the new password was never submitted"; same transition, the candidate still goes to history. `submitted` / `verifying` must be resolved first | `src/rotation/transition.rs` (`must_resolve_before_leaving`, `unconfirmed_change`, `abandon`, `skip`, `account_closed`) |
| §2.3 | Re-flagging an `account_closed` item also clears `closed_reason` and **un-archives** it (an archived item is not listed in the queue). Choice made, owner to confirm | `src/rotation/transition.rs` (`flag`) |
| §2.0 / §2.3 | Skip and account closed also work from `pending`, `skipped` and `site_broken` (bulk triage, §2.0 step 2), not only from `in_progress`. Choice made, owner to confirm | `src/rotation/transition.rs` (`skip`, `account_closed`) |
| §2.4 / §2.5 | Quirks lookup (both files): exact item host, then each parent domain down to the registrable domain; the most specific key wins. A quirk change URL on another host is only navigated to and never widens where fills may go (M2). Choice made, owner to confirm | `src/rotation/data.rs` (`lookup_keys`, `quirk_change_url`) |
| §2.5 | HTML `pattern` still ignored: the spec gives no rule for turning it into a character policy. Not built | `src/rotation/policy.rs` |
| §2.5 | `passwordrules` parser: `]` as the last character of a custom class (`[-…]]`, Apple's syntax) is accepted; 45 vendored quirks (google.com, live.com, …) parsed only after this fix. Five quirks with non-ASCII characters in a class (`§`, `ä`, `’`, `£`) are still refused and fall back to the next source | `src/generator/policy.rs` (`class_end`), `src/rotation/data.rs` (test) |
| §2.2 | Tie-breaker 4 uses TOTP only: the data model has no link between a card item and a site, so "has a stored card" is not built | `src/rotation/queue.rs` |
| §2.2 | Category table (OPEN-6) in `src/rotation/data/categories.txt`, keyed by registrable domain; an item with several hosts takes the most critical category; the recovery-address boost matches another live login's username domain against an `email` item's URL registrable domains and its own username domain | `src/rotation/category.rs`, `src/rotation/queue.rs` |
| §2.3 | `attempt_count` counts `site_broken` outcomes (the "attempts += 1" row), not starts; after a rejected candidate the sub-step is `signing_in`; `account_closed` sets `needs_rotation = false` and keeps the reasons | `src/rotation/transition.rs` |
| api.md §7.1 (CR-9) | Security review 1, 2026-11-18 (HIGH): real prefixes were packed into batches in sorted order, so each batch's real prefixes sat in a narrow range next to decoys spread over the whole space. The groups (a real prefix + its 3 companions) are now assigned to batches in a random order drawn anew for every check; groups stay whole, padding unchanged. Spec: `docs/spec/api.md` §7.1 | `src/health/hibp.rs` (`plan_batches`) |
| data-model §3.2 | Security review 1, 2026-11-18 (MEDIUM): new invariant `has_candidate ⇒ state = in_progress` (`candidate_outside_in_progress`). A merge that would keep one device's candidate and the other's `pending` / `rotated` is invalid, so the remote record is kept and the local version becomes the conflict copy. `skip` / `account_closed` retire a stray candidate (from an older merge) to history as `unused_candidate` from any state they accept; other transitions refuse such an item. Spec: `docs/spec/data-model.md` §3.2 | `src/model/ops.rs` (`check_login_invariants`), `src/rotation/transition.rs` (`leave`, `skip`, `account_closed`), `src/client/merge.rs` |
| data-model §2.9 | Security review 1, 2026-11-18 (MEDIUM): `hibp_decoy_key` is set once; never changed by a merge (remote/first-written key wins, no conflict from this field, a conflict copy carries the same key). Conflict copies and trashed items are never the canonical `vault_settings` (`canonical_vault_settings` now takes the common overviews and agrees with the client's lookup). Spec: `docs/spec/data-model.md` §2.9 | `src/client/merge.rs` (`set_once_decoy_key`), `src/model/ops.rs` (`canonical_vault_settings`), `src/client/hibp.rs` |
| api.md §7.1 / PLAN §4 | Security review 1, 2026-11-18 (LOW): real HIBP prefixes held in planning working sets and in `HibpCheck` / `CandidateCheck` batches are zeroized on drop (copies the caller makes are not; those prefixes go on the wire). `zxcvbn`'s match strings (password fragments) are freed unwiped for every login password the health pass rates: documented as an accepted limit. No spec text changed | `src/health/hibp.rs`, `src/strength/mod.rs` (`estimate_password_bits`) |
| crypto §10 (D24) | Security review 2, 2026-11-18 (MEDIUM, M-1): an outcome that makes the candidate the password of a D24 sensitive login (`rotated` / `Confirm`, `resolve` / `ResolveUnconfirmed` with `works: candidate`) needs the re-auth first, like `update_password` / `UpdateItem`: the daemon's master-password prompt for the paired extension (`confirm_sensitive`, refused → `reauth_required`), the item's re-auth grant in the WASM session (`reauth_required`), the desktop's D24 re-auth (`Vault::gate`) for `RotationAction`. Nothing changes when it is refused | `crates/pvault-daemon/src/nm/rotation.rs` (`rotation_outcome`), `crates/pvault-daemon/src/backend/rotation.rs` (`changes_password`, `handle`), `crates/pvault-wasm/src/client/session/rotation.rs` (`rotation_outcome`) |
| §2.6 step 4 / §10 (Q7) | Security review 2, 2026-11-18 (MEDIUM, M-2): the attempts "started here" (PHASE6-IPC §4) are **per unlock and per connection**. The daemon keeps each attempt id with the IPC connection that started it (the paired extension's NM connection for `rotation_start` / `rotation_generate`, the desktop owner connection for `Start` / `RotationGenerate`) in the unlock's RAM; a lock clears the set and a connection's attempts go when it closes, so a `candidate_saved` item left by a crashed browser shows as unconfirmed. An attempt the desktop started and the extension fills stays "started here" while the desktop connection is open (intended). The WASM session's set already went with the session (per unlock; the session is the extension's only connection) | `crates/pvault-daemon/src/backend/rotation.rs` (`Started`), `crates/pvault-daemon/src/backend/health.rs` (`RotRam`), `crates/pvault-daemon/src/daemon.rs` (`Backend::on_disconnect_unlocked`), `crates/pvault-wasm/src/client/session/rotation.rs` (`Ram::started`, doc) |
| §2.9 / M2 | Security review 2, 2026-11-18 (MEDIUM, M-3): `rotation_fill_values` never fills a sibling, whatever `allow_sibling` says (parity with the WASM `rotationFillValues`; another host needs a URL the owner adds). `fill_values` with `which: "candidate"` keeps the ordinary sibling rule | `crates/pvault-daemon/src/nm/rotation.rs` (`fill_checks`) |
| PLAN §4 (HIBP driver) | Security review 2, 2026-11-18 (LOW, L-1): the daemon's HIBP driver no longer holds the vault client lock across a range request (it stalled every request and made `Vault::wipe` skip `forget_secrets`). New additive core helper `Client::hibp_request` builds an owned `HibpRequest` (transport handle + request with the session token, wiped on drop) that is sent without the client; a result that arrives after a lock is ignored. Planning (`ensure_hibp_decoy_key`, a commit) still holds the lock (documented) | `src/client/hibp.rs` (`HibpRequest`, `hibp_request`), `src/client/http.rs` (`detached_request`), `crates/pvault-daemon/src/backend/health.rs` (`plan`, `send`) |
| PLAN §4 (HIBP pacing) | Security review 2, 2026-11-18 (LOW, L-2): the 3 s gap between requests holds across checks: `HealthCheckNow` right after a check (or after a hard failure) waits for it; planning sends nothing and isn't delayed | `crates/pvault-daemon/src/backend/health.rs` (`HibpState`) |
| PLAN §4 (HIBP driver) | Security review 2, 2026-11-18 (LOW, L-3): `Daemon::tick` subscribes to the lock epoch before it reads the vault, so a lock in between cancels the HIBP step | `crates/pvault-daemon/src/daemon.rs` (`tick`) |
| §2.6 | Security review 2, 2026-11-18 (LOW, L-4): `rotation_current` / `rotationCurrent` offer only a fill match of the tab (not a `copy_only` frame, not a sibling) | `crates/pvault-daemon/src/nm/rotation.rs` (`on_page`), `crates/pvault-wasm/src/client/session/rotation.rs` (`rotation_current`) |
| §2.0 step 2 | Security review 2, 2026-11-18 (LOW, L-5): `RotationBulk` / `HealthAddToQueue` take the client lock per item, not across all ≤ 500 commits | `crates/pvault-daemon/src/backend/rotation.rs` (`bulk`) |
| §2.5 / §2.6 steps 2–3 | Q8, owner 2026-11-18: a candidate **typed by hand** when the generator can't meet a site's rules. Typed in the desktop window or the extension side panel, never in the page. Same path as a generated candidate: the state check (`in_progress` at `locating` / `signing_in`, no candidate), the HIBP check in its own padded batch of 16 (a hit is refused with `candidate_breached`, no override; an HIBP failure fails closed), then `rotation_save_candidate`, acknowledged before the result. No generator floor; the result carries `length`, `entropy_bits` (core's strength estimate) and `weak` (< 60 bits) for the UI's warning, never the password. A D24 sensitive login needs the re-auth first. Interfaces: desktop `RotationSaveTypedCandidate`, NM `rotation_save_typed` (page check of `rotation_generate`), WASM `rotationSaveTyped`; result shape PHASE6-IPC §6.3 + `weak`, `policy_source: "typed"` | `src/client/rotation_generate.rs` (`rotation_save_typed`, `TypedCandidate`, `check_candidate`), `src/rotation/view.rs` (`typed_json`), `crates/pvault-daemon/src/backend/rotation.rs`, `crates/pvault-daemon/src/nm/rotation.rs`, `crates/pvault-wasm/src/client/session/rotation.rs` |
| §2.9 M1 / DC-7 | Extension review 2026-11-18 (`docs/spec/review/phase6-extension.md`), lead decision 1 (P6E-2): "Fill and submit" refuses the whole fill when the form's submit target (the submit button's `formaction`, else the form's `action`, both resolved) isn't the filled document's origin, or (lead follow-up, same day) when the submit targets another browsing context (`formtarget`, else `target`, else `<base target>`; only empty / `_self`, or `_top` / `_parent` in a top-level document, pass). Nothing is written into the fields, nothing is recorded as submitted; the panel says "This form sends your password to another site; change it by hand" | `extension/src/content/rotation.ts` (`fillAndSubmit`), `extension/src/content/rotation-form.ts` (`submitTarget`, `urlOnOrigin`, `submitsInPlace`) |
| §2.9 M1 | Lead decision 2 (P6E-4): the submit goes only through a real submit control (`button[type=submit]`, a `button` with no type, `input[type=submit]`) of the fields' own form. Without one (no `<form>`, or no such control) nothing is filled and the panel says "Submit button not found: change it by hand"; the extension never clicks another button | `extension/src/content/rotation-form.ts` (`submitterFor`) |
| §2.9 M5 | Lead decision 3 (P6E-5): "flags the attempt for a fresh rotation" = after a type change (after the fill, or during the submit itself) the extension clears the field and records `rotation_outcome {outcome: "abandon", reason: "type_changed"}` (the candidate goes to history as `unused_candidate`, rule 4; `reason` is informational, the vault ignores it for `abandon`), then starts a new attempt so the next Generate makes a fresh candidate. Nothing is recorded as submitted. A type change during the submit may mean the form was sent with the candidate: the panel says so (check the site; the candidate is in history) | `extension/src/background/rotation.ts` (`fillSubmit`, `retire`), `extension/src/content/rotation.ts` (`watchTypes`) |
| §2.9 M4 | Lead decision 4 (P6E-6): the candidate is **fill-only**. `vault.copyCandidate` and the popup's candidate copy are removed; the "New (unconfirmed)" row's quick view offers no password copy. M4 as written holds without an amendment | `extension/src/background/fill.ts`, `extension/src/popup/{matches,item}.ts`, `extension/src/shared/messages.ts` |
| §2.6 (P6E-3) | After the values are written, the extension only says what it knows: the form's own validation stopped it (not sent), or the page took the submit event first (it can't tell whether it was sent). It never says "nothing was submitted" once a value is in the page. Both keep the attempt at `candidate_saved` (no `rotation_submitted`) | `extension/src/content/rotation.ts`, `extension/src/sidepanel/text.ts` |
| §2.5 (presets) | Lead decision 5: `rotation_set_generator_policy` is also accepted for the desktop's recorded open target (the item `rotation_current` offers the connection first), not only for an attempt this connection started; `not_started_here` otherwise. The extension's "At most 16 characters" preset is PHASE6-IPC §3's `{"max_length": 16}`. The desktop's `RotationAction::SetGeneratorPolicy` runs the same core `policy_from_json` as the NM / WASM kind (unknown keys refused at decode, `GeneratorPolicyView` has `deny_unknown_fields`; unbuildable maps → `ErrorCode::Rotation` `invalid_generator_policy`) | `crates/pvault-daemon/src/nm/rotation.rs` (`set_policy`), `crates/pvault-daemon/src/backend/rotation.rs` (`apply`), `crates/pvault-native/src/ipc/rotation.rs`, `extension/src/shared/rotation-presets.ts` |
