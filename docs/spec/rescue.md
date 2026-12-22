# Rescue reader (D119)

Opens the owner's account from a **copy** while the server, the tailnet or DNS is away: a server backup, or
the copy that a PC keeps by itself (§7). The reader is `pvault rescue`; the later phases are at the end. It
changes D37 ("no offline CLI backup reader") and narrows D3 (online only): normal use stays online only. The
PC's copy is not an offline cache: no client reads it in normal use, and opening it takes a YubiKey or the
offline `age` key.

## 1. What it is

- **Read-only.** It lists items, shows and copies fields, and computes time-based one-time codes. It has no
  transport, no device key and nothing to write with. Changes wait until the server is back.
- **In memory only.** The archive is decrypted, unpacked and opened in the process's memory. Nothing is
  written to disk.
- **No passkey use, no counter-based codes** (HOTP): a code's counter must be saved before the code is
  shown, and a copy can't be written. **Codes, never seeds** (D112, TM-R61). Attachments are listed, not
  opened (they are separate files in a server archive, and not in a PC's own copy at all).

## 2. What opens a copy

| Situation | Copy | Decrypts the archive | Opens the vault |
|---|---|---|---|
| Everyday outage | the PC's own copy (§7) | a YubiKey as an `age` recipient, or the offline `age` key | `MP` |
| Disaster | any archive | the offline `age` key | recovery kit (or `MP`) |

The `MP` and the kit are those **of the moment of the backup**: after an `MP` change or a new kit, an older
copy still opens with the old one. That is not new (crypto §7, D32: whoever has a copy and the old secret
could always do this); it is one more reason to delete old copies after an `MP` was exposed.

## 3. Reading a copy

`crates/pvault-rescue`. Input is told apart by its first bytes: an `age` file, a `.tar.zst`, a snapshot
directory, `pvault.db`, or a PC's own copy (§7.1). What `age` decrypts is told apart the same way.

1. **`age`**: the installed `age` program decrypts to a pipe. It finds its plugins (`age-plugin-yubikey`) and
   asks for a passphrase, PIN or touch on the terminal by itself. Its exit status counts whenever the archive
   ends before the database was complete. A PC's own copy is read to its end, and `age` must succeed.
2. **Archive**: only the top-level `pvault.db` and `backup.json` are read; reading stops after the database.
   The database is capped at 1 GiB, `backup.json` at 64 KiB. An archive that ends inside the database is
   refused.
3. **Database**: opened by SQLite from memory, read-only, with the defensive flag on and the schema
   untrusted. Each table that is read must be an ordinary table with stored columns: no view, virtual table or
   generated column. A `pvault.db` with a `-wal` file next to it (taken from a server that stopped, not a
   backup) opens with a warning: the changes in that file are not read.

**Nothing in a copy is trusted.** `age` encrypts to a public recipient, so it says nothing about who made the
archive.

## 4. Opening and checking

In the core (`pvault_core::client::rescue`), with the same functions as a client's first sync:

1. The stored `KdfParams` pass the pre-login checks (crypto §2.4) before Argon2id runs.
2. The `KEK` or the `RecoveryWrapKey` opens the user key bundle.
3. `verify_sync` checks the whole account chain, the head against that bundle, every grant, every vault chain
   and every item record against its manifest. Vault chains start where a new device's would (§5.5, §5.6).
4. All or nothing: one record that doesn't match refuses the copy.

A PC's own copy (§7) has only the newest manifest of the account and of each vault. For it `verify_heads` takes the
place of `verify_sync` in step 3: the same checks of the account head, the bundle, the grants and the items; every
manifest signed by the key in the bundle and of the current epoch; no vault head older than the checkpoint in the
account head. Not shown by such a copy: that a head descends from that checkpoint, which keys and epochs came
before, and what earlier manifests pinned (after a server restore, a vault head from before it could pass if the
file were put together by somebody who has the old one). Which of the two applies is decided by the format of the
file. A server backup without its chains is refused, but somebody who can replace the file can also choose its
format, so the reader says which kind it opened.

**What this can't show:** a device remembers the newest state it has seen; the reader has no such memory.
An old copy, or an old copy passed off as the newest, verifies. The reader therefore always shows when the
copy says it was made (not signed), the newest signed time in it, and that a newer copy may exist.

## 5. The session (`pvault rescue`)

`pvault rescue [PATH] [--identity FILE] [--kit] [--user NAME]`, without the daemon. Without `PATH` it opens
this PC's own copy, with the YubiKey identity stored next to it if `--identity` isn't given. Commands: `ls`,
`trash`, `show`, `copy`, `code`, `reveal`, `help`, `quit`. There is no one-shot form and no `--json`, so no value can
be asked for from a script.

- The `MP` or kit is typed without echo, three tries.
- `copy` uses the clipboard rules of `pvault copy` (marked sensitive, cleared after 30 s).
- `reveal` and `code` write to the controlling terminal, never to stdout; control, bidi and format characters
  are escaped. If `reveal` was used, the screen and its scrollback are cleared at the end, also on Ctrl-C, a
  terminate signal or a closed terminal.
- **Sensitive items (D24)** ask for the `MP` again on every use, three tries, as crypto §10. In a session opened
  with the kit the `MP` may be what is lost, so the kit typed again counts too.
- The session ends after five minutes without input at any prompt (Unix; on Windows it doesn't end by itself).
- No core dumps, and on Linux the process is not dumpable (no ptrace by other programs of the user).

## 6. Risks accepted

- A copy on the PC plus its `age` identity and the `MP` give the whole vault without the server's checks
  (device keys, revocation, rate limits). A copy never had those: see TM-R33 and D32. The `age` layer is what
  makes a stolen copy useless.
- **The PC's own copy** is one more place with the vault's ciphertext. It never exists there without the `age`
  layer, and the PC keeps nothing that opens it.
- A program already running as the owner can read the terminal and the clipboard during a session, as with
  `pvault get --reveal`.

## 7. The PC's own copy (phase 2)

The daemon keeps **one** encrypted copy of its own account, `~/.local/share/pvault/rescue-copy.age` (0600),
while the vault is unlocked (Windows: `rescue-copy.age` in `%LOCALAPPDATA%\PasswordVault\data`, with the ACL of the
daemon's other files). It holds what is needed in an outage: the present state of every item, no history and no
attachments. The server's nightly backups don't change: they are the copies for a disaster, with both. Off by
default; Linux and Windows.

### 7.1 Format

`age` around `"pvault rescue copy\n"` and CBOR `{version: 1, made_at_ms, snapshot}`. The snapshot is one account:
`KdfParams`, both bundles, the grants, the item records, and **one manifest each** for the account and every
vault, the newest. Everything in it is ciphertext, signed, or known to the server. Earlier manifests, deleted
items' old versions and attachments are not in it. (An item's own list of previous passwords is: it is part of
the item's encrypted details, which can't be taken apart without the item's key and a new signature.) A newer
version, an unknown field, more than one manifest or trailing bytes are refused. At most 256 MiB. Nothing in it
is trusted (§4).

### 7.2 Making it

1. The core takes the account as this device has it unlocked: the heads and records of the last sync, which were
   checked against this device's HWMs, and its own writes since. It asks the server for nothing, so a copy can be
   made during an outage too, and an old state served for the copy alone can't get into it.
2. It opens the result once, with the reader's own code and this unlock's keys.
3. The installed `age` program encrypts it, through pipes. Plaintext CBOR never reaches a disk. `age` is
   started by its full path and only from folders that an administrator writes to: `/usr/bin` or
   `/usr/local/bin`; on Windows `Program Files\age` or `Program Files\WinGet\Links`, as the system names them, not
   the environment. There a moved file keeps its old permissions and a link can lead out, so the `age` programs in
   the folder must be in `Program Files` after links are followed, and must refuse this user's writes; otherwise
   the folder isn't used. Its environment holds just those folders as `PATH` (and `SystemRoot` on Windows). It must exit
   with success within 60 s.
4. The new file replaces the old one atomically. There is never a second one.

**When** (owner, 2026-12-22: "najwyżej raz na godzinę"): in the background after an unlocked request or on the
daemon's timer, if a head changed and the last copy is at least an hour old, or if the copy is 24 hours old. The
hour counts across unlocks. If the file is missing or isn't the one written last (its content is compared once
per unlock), a new one is made at once. `now` doesn't wait. After a failure five minutes pass, doubled each time up
to four hours; the next unlock tries at once. A lock stops a copy that is being made; the next unlock makes it.

A new `MP` or kit counts as a change like any other: until the next copy, the old one opens with the old `MP` or
kit.

### 7.3 What opens it

`age` recipients (public keys): a YubiKey's, the offline backup key's, or several. One of them is enough, together
with the `MP` or the kit of that moment. `age` doesn't mix post-quantum and other recipients in one file, so
they must be of one kind; the daemon says so before it asks for anything. The YubiKey is set up by the owner
with `age-plugin-yubikey` (`docs/SELF-HOSTING.md` §9).

- **Turning it on and changing the recipients asks for the `MP`,** from any connection, and the prompt shows
  each key, also those that will no longer open it. Whoever can add a recipient gets every item's ciphertext
  and can guess the `MP` offline.
- The first copy must succeed; otherwise nothing changes.
- The settings are in `rescue-copy.conf`: recipients, and the heads, hash and time of the last copy, with an
  HMAC under the `KEK` as the other settings of the daemon. Settings that don't verify, or a copy without
  settings, are not used: no new copy is written, the state is "needs turning on", and the owner is told.
- An `MP` change on this PC signs the settings again. After one on another device they no longer verify, and
  the copy must be turned on again.
- `rescue-copy.identity` holds the YubiKey's identity lines from the plugin (which key and slot; no secret),
  so that `pvault rescue` finds the key. Only `AGE-PLUGIN-YUBIKEY-…` lines are taken; a file with a secret key
  is refused.

### 7.4 Commands and messages

`pvault rescue-copy` (`status`, `on [--yubikey FILE] [--recipient AGE1…]`, `off`, `now`). `off` deletes the copy,
the identity and the settings, and so does signing this device out: the copy belongs to this device's
account. Status, `now` and `off` don't ask for the `MP`.

A desktop notification, at most one per unlock and without vault contents: the copy must be turned on again, or
a try failed and the last good copy is three days old or older (or there is none). On Windows it is a balloon from
the tray icon; `PVAULT_TRAY=off` turns it off with the tray.

### 7.5 Risks accepted

- Other code of the same user can delete the copy together with its settings (it then looks like it was never
  turned on), or put back older settings that the owner once confirmed under the same `MP` (for example with a
  key that was removed since). It can't add a key of its own. If a removed key may be in wrong hands, change
  the `MP` too.
- `age` and its plugin see the CBOR, that is ciphertext the server has as well, never an item's plaintext.
- The PC's copy is up to an hour behind this PC, and has nothing that another device wrote after this PC's last
  unlocked sync.

## 8. Later phases

3. A read-only screen in the desktop app, and a reminder to practise. A phone later.
