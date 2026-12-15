# Research: lan-paste (2026-11-22)

Input for internal development note. Analysis of the owner's earlier project
lan-paste (an earlier LAN clipboard app) at `d7d2d94` (2026-10-04, 17 commits,
MIT), read from a fresh clone. The copy deployed on the server (`/opt/lan-paste`, unit `lan-paste`) was
looked at read-only (unit file, listening socket, nftables rule); nothing there was changed.

## 1. What it is

"Universal Clipboard for everything": one central server on the homelab stores **clips** (text, images,
any file). Devices push and pull over REST, and get new clips in real time over a WebSocket. A
background daemon on desktops syncs the system clipboard **both ways** automatically.

## 2. Architecture

```
Web UI (React PWA) ──┐
CLI (push/pull)    ──┤──▶ Server: Express 4 + express-ws + better-sqlite3 ◀── iOS Shortcuts (HTTP)
Daemon (watch)     ──┘    one process, serves the API, the WebSocket and the built web UI
```

Yarn-workspaces monorepo, TypeScript (strict, ESM), Node 22 (runs on Node 20 here):

| Package | Contents |
|---|---|
| `shared` | Types, constants, SHA-256 helper, optional E2E crypto (`@noble/ciphers` AES-256-GCM + `@noble/hashes` PBKDF2) |
| `server` | Express app (`createApp`), SQLite with numbered migrations (`PRAGMA user_version`), WebSocket hub, blob storage, minute-ly cleanup |
| `cli` | `lan-paste` command (commander) + the `watch` clipboard daemon |
| `web` | React 19 + Vite 6 + Tailwind v4 PWA with a Web Share Target service worker |

### Storage

- SQLite, WAL. Table `clips` (`id` nanoid, `type` text/image/file, `content` for text inline, `filename`,
  `filepath`, `mime_type`, `size_bytes`, `hash` = SHA-256 of the pushed bytes, `device_id`,
  `device_name`, `created_at`, `expires_at`, `pinned`, `burn_after_read`, `encrypted`,
  `target_device_id`), table `devices` (`id`, `name`, `platform`, `last_seen`), and an FTS5 table
  `clips_fts` (content + filename, diacritic-insensitive, kept in sync by triggers; encrypted and one-time
  contents are not indexed, but filenames of one-time clips are).
- Images and files on disk under `storage/{images,files}/YYYY/MM/<id>.<ext>`. Uploads are buffered in
  RAM by multer before being written.
- No `secure_delete`; deleted rows stay in free pages and the WAL until overwritten.

### Transport and real time

- REST, JSON for text, multipart for files. Defaults bind **`0.0.0.0:3456`**, plain HTTP.
- `cors()` with no options, i.e. `Access-Control-Allow-Origin: *` for every route.
- WebSocket `/ws`: the client sends `identify {device_id, device_name, platform}`; the server broadcasts
  `new_clip` (with the full clip, content included) to every connection **except the sender's device**,
  plus `clip_updated`, `clip_deleted`, `devices_changed`; 30 s ping/pong, client reconnect with
  exponential back-off (1 s → 30 s). Online status = "has an identified open socket".
- No push to closed apps: the PWA and the iOS Shortcuts only see clips when opened.

### Limits and lifetime

- Text ≤ 1 MiB (encrypted ≈ 1.4 MiB), files ≤ `LAN_PASTE_MAX_CLIP_SIZE_MB` (10 MB), JSON body 10 MB.
- Retention: unpinned clips older than `LAN_PASTE_RETENTION_DAYS` (7) are deleted by a job that runs
  every minute; per-clip `expires_in` up to 30 days; every read also filters expired rows, so expiry is
  exact even between cleanup runs.
- Dedup: same hash from the same device within 5 s returns the existing clip.
- History list ≤ 200 per page, cursor (`before`) or offset, filters type/device/pinned, FTS search.

## 3. Features (complete list)

| Feature | How |
|---|---|
| Text clips | JSON push; stdin, argument, clipboard, textarea, global Ctrl+V in the web UI, drag-and-drop text |
| Images | png/jpeg/gif/webp/svg stored as `image` (inline viewable, lightbox, copy as PNG via `ClipboardItem`) |
| Any file | everything else stored as `file`, download only |
| Bidirectional clipboard sync | `lan-paste watch`: Wayland `wl-paste --watch`, X11/macOS/Windows 1 s polling; pull via WebSocket, writes text or image to the clipboard |
| Loop prevention | server excludes the sender from broadcasts; 2 s cool-down after a pull; ring of the last 8 plaintext hashes (incl. read-back after platforms re-encode) |
| Offline catch-up | daemon stores `last_seen_at` in `~/.local/share/lan-paste/state-<id>.json`; on reconnect applies `GET /latest` if newer; first run only records |
| Pin | keeps a clip forever (and clears its expiry); pinned clips list first |
| Expiry | per clip `expires_in` (30 s … 30 d) |
| One-time ("burn after read") | content withheld from lists and broadcasts; `POST /reveal` (text) or the file download returns it once and deletes it, in one transaction |
| Send to one device | `target_device_id`: only that device's daemon auto-applies it (the clip is still broadcast to and listed for everyone) |
| Device list | name, platform, last seen, online dot; name and id self-chosen by each client |
| Search | FTS5 prefix search over text and filenames, infinite scroll |
| Optional E2E | shared passphrase on every device → PBKDF2-SHA256 (210 000 rounds, **fixed salt** `lan-paste/e2e/v1`) → AES-256-GCM; envelope `"LP1" ‖ key_id (4 B = SHA-256(key)[0..4]) ‖ iv (12) ‖ ct+tag`; mixed plaintext/encrypted history |
| Optional API key | one shared key, `Authorization: Bearer` or `?api_key=` (WebSocket, image URLs); constant-time compare |
| Previews | syntax highlighting (highlight.js, lazy), clickable links, long-text collapse, image thumbnails |
| PWA | installable, offline shell, Web Share Target (`/share` POST stashed in Cache Storage, then pushed by the app) |
| iOS Shortcuts | documented Share-Sheet push, widget/Siri pull, history picker (plain HTTP JSON) |
| CLI | `push` (`-c`, `-ci`, `-f`, `--expire`, `--once`, `--to`, `--encrypt`), `pull` (`-c`, `-o`), `get`, `history` (`--search`, `--type`, `--pinned`), `pin`/`unpin`, `delete`, `devices`, `config init/show/set` |
| Ops | Dockerfile + compose, systemd units (server system/user, watcher user), `update.sh`, CI (typecheck, vitest, build, docker build) |

## 4. UX flows

1. **Desktop → anything**: copy as usual; the daemon pushes within ~150 ms (Wayland) or ≤ 1 s (polling).
   Every other device running the daemon has it on its clipboard a moment later. Zero clicks.
2. **Phone → PC**: Share Sheet → "Push to LAN Paste" Shortcut, or open the PWA and paste/type/share.
   The PC's daemon puts it on the clipboard.
3. **PC → phone**: copy on the PC; on the phone run "Pull from LAN Paste" (widget, Siri, Back Tap), or
   open the PWA and tap a card to copy.
4. **Secret once**: `push --once`; the receiver taps Reveal (or downloads the file) and it is gone.
5. **Find an old clip**: web UI search or `history --search`.

## 5. Security model as built

The design rests on "Tailscale is the security boundary"; the API key and E2E are optional extras.

### 5.1 As deployed on the server (2026-11-22)

- Unit `/etc/systemd/system/lan-paste.service` sets only `NODE_ENV=production`: **no API key, no E2E
  on the server side** (E2E is a client choice), defaults `0.0.0.0:3456`, retention 7 days, 10 MB.
  Runs **as root** (no `User=`, no sandboxing; the repo's own hardened unit is not used).
- `/etc/nftables.conf` accepts `192.168.1.0/24 → tcp 3456`, and the whole of `tailscale0`.
- So the full history (text, images, files, filenames, device names) is readable, writable and
  deletable by: every device on the home LAN (guests, IoT, TVs), every tailnet peer the ACL lets reach
  the server on any port (Bob's `dst: *`), and any local process on the server or container with host
  networking.

### 5.2 Weaknesses (concrete)

| # | Weakness | Consequence |
|---|---|---|
| W1 | **No authentication by default**, and none on the server deployment | Anyone on the LAN can `curl http://192.0.2.64:3456/api/clips?limit=200` and page through 7 days of history, download every file, delete clips, push clips |
| W2 | **`Access-Control-Allow-Origin: *`** on the whole API | Any web page open in a browser on a LAN device can read the history with `fetch()`, and push or delete (JSON POSTs pass the preflight because every origin is allowed). Recent Chrome asks before a public page may reach a private address (Local Network Access); other browsers and older versions don't. The API key would stop this only if set |
| W3 | **Clipboard injection**: the daemon auto-applies any incoming text/image clip, plaintext or not, even with E2E on | Anyone who can reach the API (W1/W2) can replace the clipboard of every desktop running `watch` (swap an IBAN, a crypto address, or a shell command the user is about to paste into a terminal) |
| W4 | **The daemon pushes everything copied**, with no regard for "sensitive" hints (`x-kde-passwordManagerHint`, which Password Vault sets, TM-R24) | A password copied from Password Vault (or any manager) on a desktop running `watch` lands in plaintext on the server for 7 days, in the FTS index, and on every other device's clipboard. This defeats TM-R24 and the vault's 30 s clipboard clear |
| W5 | Device identity is self-asserted (`device_id`/`device_name` in each request) | Anyone can push as "the desktop"; targeting and "exclude own clips" are cooperative, not enforced. `target_device_id` only filters `/latest`; the clip is still broadcast and listed to all |
| W6 | E2E design: shared passphrase, **fixed global salt**, passphrase stored in plaintext in `localStorage` and in `config.toml` (0600) | One passphrase for every device; precomputation across installs; anyone with brief access to a browser profile has the key. PBKDF2 at 210 k is weak against GPUs for human passphrases |
| W7 | E2E has **no associated data** and encrypts only the body | The server can swap ciphertexts between clips or devices undetected; filename, MIME type, exact size, device and timing stay plaintext; a mixed history accepts plaintext clips alongside encrypted ones (W3) |
| W8 | Plain HTTP on the LAN | Contents in the clear on the home Wi-Fi when used over the LAN IP (Tailscale covers only tailnet paths). The PWA's secure-context features (Share Target, async clipboard) don't work over plain HTTP either |
| W9 | Deletion isn't secure: no `secure_delete`, WAL, file unlink only; the data dir is world-readable | "Burned" and expired clips remain recoverable from the disk for a while. On the server the DB is `/opt/lan-paste/data/lan-paste.db` (mode 644, dir 755: any local user, e.g. `claude`, can read it), and the weekly appstate tarball archives `/opt/lan-paste` whole (4 kept on the second disk), so up to a month of clips sits in those archives |
| W10 | Runs as root on the server | A bug in Express/multer/better-sqlite3 handling a crafted upload is root on the NAS |
| W11 | Burn-after-read and expiry are server promises | Fine for an honest server; ciphertext/plaintext copies in backups survive |
| W12 | Uploaded files are served from the app's own origin | Mitigated: `Content-Security-Policy: default-src 'none'; sandbox` + `nosniff` on blobs, encrypted blobs as octet-stream |

What it does well and is worth keeping as UX: zero-click flow, share-target and Shortcut entry points,
one-time clips, targeting, catch-up after offline, the three-layer loop prevention, exact expiry on read,
and the "never render uploaded content on our origin" rule.

## 6. Notes for a follow-up outside this proposal

W1–W4 and W10 are live on the server today. Independent of any vault feature, cheap mitigations would be an
API key, a non-root user with the repo's hardened unit, restricting CORS to its own origin, and not
running `watch` on a computer that copies from a password manager. Whether to harden or retire lan-paste
once the vault's paste ships is the owner's call (decision P10 in the proposal).
