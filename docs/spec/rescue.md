# Rescue reader (D119)

Opens the owner's account from a **server backup** while the server, the tailnet or DNS is away. Phase 1
is `pvault rescue`; the later phases are at the end. It changes D37 ("no offline CLI backup reader") and
narrows D3 (online only): normal use stays online only, and there is still no offline cache in any client.

## 1. What it is

- **Read-only.** It lists items, shows and copies fields, and computes time-based one-time codes. It has no
  transport, no device key and nothing to write with. Changes wait until the server is back.
- **In memory only.** The archive is decrypted, unpacked and opened in the process's memory. Nothing is
  written to disk.
- **No passkey use, no counter-based codes** (HOTP): a code's counter must be saved before the code is
  shown, and a copy can't be written. **Codes, never seeds** (D112, TM-R61). Attachments are listed, not
  opened (they are separate files in the archive).

## 2. What opens a copy

| Situation | Copy | Decrypts the archive | Opens the vault |
|---|---|---|---|
| Everyday outage | the encrypted archive on the PC | a YubiKey as an `age` recipient (phase 2 sets it up), or the offline `age` key | `MP` |
| Disaster | any archive | the offline `age` key | recovery kit (or `MP`) |

The `MP` and the kit are those **of the moment of the backup**: after an `MP` change or a new kit, an older
copy still opens with the old one. That is not new (crypto §7, D32: whoever has a copy and the old secret
could always do this); it is one more reason to delete old copies after an `MP` was exposed.

## 3. Reading a copy

`crates/pvault-rescue`. Input is told apart by its first bytes: an `age` file, a `.tar.zst`, a snapshot
directory, or `pvault.db`.

1. **`age`**: the installed `age` program decrypts to a pipe. It finds its plugins (`age-plugin-yubikey`) and
   asks for a passphrase, PIN or touch on the terminal by itself. Its exit status counts whenever the archive
   ends before the database was complete.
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

**What this can't show:** a device remembers the newest state it has seen; the reader has no such memory.
An old copy, or an old copy passed off as the newest, verifies. The reader therefore always shows when the
copy says it was made (not signed), the newest signed time in it, and that a newer copy may exist.

## 5. The session (`pvault rescue`)

`pvault rescue PATH [--identity FILE] [--kit] [--user NAME]`, without the daemon. Commands: `ls`, `trash`,
`show`, `copy`, `code`, `reveal`, `help`, `quit`. There is no one-shot form and no `--json`, so no value can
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
- A program already running as the owner can read the terminal and the clipboard during a session, as with
  `pvault get --reveal`.

## 7. Later phases

2. The PC keeps an encrypted copy up to date by itself, with a YubiKey among the `age` recipients.
3. A read-only screen in the desktop app, and a reminder to practise. A phone later.
