# Switching a Linux computer from gnome-keyring to pvault (Secret Service, D8, D73)

The pvault daemon implements the freedesktop Secret Service (`org.freedesktop.secrets`) over
**this device's own Keyring vault** ("Keyring – <device name>") plus the **shared** Keyring vault
("Keyring – shared", items the owner moved there on purpose). No other vault is exposed (TM-R21 as changed
by D73, data-model §19). This page is the owner's runbook: copy everything out of gnome-keyring,
switch, test, and roll back if needed. Sections 0–6 were written for the desktop; **§7 covers the D73
upgrade (the desktop's one-time claim) and a second computer** (the laptop). Everything runs as
`alice`; root steps are in scripts you run with `sudo`.

Code: `crates/pvault-daemon/src/secret_service/` (service + `keyring_import.rs`); tests in
`crates/pvault-daemon/tests/secret_service*.rs`.

## How the desktop starts gnome-keyring today (read-only check, 2026-11-15)

| Path | State on the desktop | What we do |
|---|---|---|
| `gnome-keyring-daemon.socket` + `.service` (user units, package `gnome-keyring` 51.1) | socket **enabled**; the service runs `--components=pkcs11,secrets` and owns the bus name | mask both |
| D-Bus activation `/usr/share/dbus-1/services/org.freedesktop.secrets.service` (`--start --components=secrets`) | a second instance was activated this way (`dbus-:1.2-org.freedesktop.secrets@0.service`) | shadow it with a file in `~/.local/share/dbus-1/services/` (that directory wins) |
| D-Bus activation `org.freedesktop.impl.portal.Secret.service` (gnome-keyring's Flatpak portal backend) | not running | shadow it too, or a Flatpak app would start gnome-keyring again |
| XDG autostart `/etc/xdg/autostart/gnome-keyring-{secrets,pkcs11}.desktop` | `OnlyShowIn=GNOME;Unity;MATE;Cinnamon`, units `inactive` on Hyprland | hide them anyway (cheap) |
| PAM `pam_gnome_keyring` | only in `/etc/pam.d/sddm*`; **not** in `greetd`, `login`, `system-login` or `hyprlock` | nothing |

Collections there now: `Default Keyring` (10 items, unlocked) and gnome-keyring's in-memory
`session` collection (empty). The bus is dbus-broker.

## 0. Before you start

- pvault-daemon runs (`systemctl --user status pvault-daemon`), the account exists and the vault is
  **unlocked**. While gnome-keyring owns the name, the daemon logs
  `org.freedesktop.secrets is already owned by pid … (gnome-keyring-d …)` and runs without the
  Secret Service. That is the state the import needs.
- Close Edge/Chromium (they hold their Safe Storage key in memory; nothing should write new keyring
  items during the switch).
- Keep a copy of gnome-keyring's files (they stay encrypted with your login password):

  ```sh
  cp -a ~/.local/share/keyrings ~/.local/share/keyrings.bak-$(date +%F)
  ```

## 1. Look before copying (dry run)

```sh
pvault keyring import --dry-run
```

(CLI name to be confirmed by the CLI agent; it sends IPC `Request::KeyringImport { dry_run: true }`.)
It lists each collection, its item count and item labels, and fetches no secret. Expect
`Default Keyring` with 10 items, and `session` marked "skipped".

Check that the browsers' keys are there, without printing any secret (the `grep` drops the
`secret = …` lines `secret-tool search` would print):

```sh
secret-tool search --all xdg:schema chrome_libsecret_os_crypt_password_v2 2>&1 | grep -E '^(label|attribute\.)'
secret-tool search --all xdg:schema chrome_libsecret_os_crypt_password 2>&1 | grep -E '^(label|attribute\.)'
```

Edge's item is labelled **"Chromium Safe Storage"** (`application = chromium`), the same as Chromium's:
the Edge binary contains no other "Safe Storage" label (checked on the desktop 2026-11-16 with `strings`; the desktop
has no Chromium profile, so that item is Edge's). Edge's `Cookies`/`Login Data` values start with `v11`
when it uses the keyring (`v10` = the built-in fixed key, no keyring). If
neither search finds Edge, Edge is not using the keyring at all (`edge://version` → command line:
look for `--password-store=basic`), and the switch can't break it.

## 2. Import

```sh
pvault keyring import
```

The daemon first checks who owns `org.freedesktop.secrets`: the exe of that process must be
`gnome-keyring-daemon` (otherwise the import refuses), and it then reads from that one D-Bus
connection only. A real import (not `--dry-run`) needs a **YubiKey touch**; the prompt names the
source process (path and pid). Check it: any program running as you could stop gnome-keyring and
take the name to plant items (P3B-18). The exe check is a hint for the same reason; the touch and
your look at the prompt are the check.

If a collection is locked, gnome-keyring shows its own password dialog. The report counts
`created`, `updated`, `unchanged`, `duplicates`, `conflicts`, `failed`; **`conflicts` and `failed`
must both be 0**. Labels, attributes, content types and created/modified times are kept. Running it
again is safe: identical items are counted `unchanged`. An item the vault already has (same label
and attributes) is **never overwritten**: if its secret differs, it is counted in **`conflicts`**
(not in `failed`), left as it is in the vault, and listed by label under a `WARNING:` line;
`pvault keyring import` then exits with code 8. `failed` counts items that couldn't be written at
all (the daemon's log has the reason: `journalctl --user -u pvault-daemon | grep 'keyring import'`).
(`updated` stays 0.)

**If `conflicts` > 0, stop the switch here** and leave gnome-keyring running. A conflict on a
browser's or app's "Safe Storage" key (Chrome, Chromium/Edge, Claude, Electron apps) usually means
the vault already holds **another computer's** key under the same label: each machine's key
encrypts that machine's local cookies and saved logins, so switching would hand the browser the
wrong key and lose its local data. Decide per item in the app which copy is right before going on.

Then check this device's Keyring vault ("Keyring – <device name>") in the pvault app: 10 items on
The desktop, including the Safe Storage one(s).

## 3. Switch gnome-keyring's secrets component off

```sh
# The systemd units (socket-activated daemon with pkcs11 + secrets):
systemctl --user mask --now gnome-keyring-daemon.socket gnome-keyring-daemon.service

# Any D-Bus-activated instance and leftovers (comm is cut to 15 chars):
systemctl --user stop 'dbus-*org.freedesktop.secrets*.service' 2>/dev/null
pkill -u "$USER" -x gnome-keyring-d

# D-Bus activation of org.freedesktop.secrets now starts pvault-daemon's unit instead:
mkdir -p ~/.local/share/dbus-1/services
cat > ~/.local/share/dbus-1/services/org.freedesktop.secrets.service <<'EOF'
[D-BUS Service]
Name=org.freedesktop.secrets
Exec=/bin/false
SystemdService=pvault-daemon.service
EOF
# gnome-keyring's Flatpak portal backend must not start it again:
cat > ~/.local/share/dbus-1/services/org.freedesktop.impl.portal.Secret.service <<'EOF'
[D-BUS Service]
Name=org.freedesktop.impl.portal.Secret
Exec=/bin/false
EOF
busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig

# XDG autostart (inactive on Hyprland today; hidden so a future session manager doesn't run it):
mkdir -p ~/.config/autostart
for f in gnome-keyring-secrets gnome-keyring-pkcs11; do
  printf '[Desktop Entry]\nHidden=true\n' > ~/.config/autostart/$f.desktop
done
```

Masking also stops gnome-keyring's PKCS#11 certificate store; nothing on the desktop is known to use it.
Flatpak apps lose the Secret portal (pvault does not implement the portal backend yet).

## 4. Start the Secret Service

```sh
systemctl --user restart pvault-daemon
busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='   # Comm=pvault-daemon
```

Unlock the vault in the app once. That also writes `~/.local/share/pvault/keyring-index`
(item ids + attribute hashes, no secrets): after every later reboot, apps that ask before you
unlock find their items as *locked* and **wait** instead of getting "not found". When one starts
waiting (Nemo mounting an SMB share, Edge at login), the daemon's **approval prompt** opens and
asks for your quick-unlock PIN (or the master password when the PIN isn't accepted now, D61); the
waiting apps then go on to their touch prompt in the same window. Only if that prompt can't open
does the daemon open the vault window on its unlock screen with a notification instead. Details in
"How it behaves".

## 5. Test

```sh
printf %s 'synthetic-switch-test' | secret-tool store --label='pvault switch test' pvault-test switch
#   → the approval overlay opens over this terminal; touch: "create “pvault switch test”" (D46).
#     This approval covers that one secret-tool run.
secret-tool lookup pvault-test switch >/dev/null && echo found
#   → touch again: "read “pvault switch test”". Every secret-tool run is a new D-Bus connection,
#     so every run asks. Nothing is approved "for secret-tool" (P3B-4).

# Waiting while locked:
pvault lock
secret-tool lookup pvault-test switch >/dev/null && echo found   # blocks, prints nothing…
#   …the approval prompt asks "Unlock to answer secret-tool": type the PIN (Enter), then touch
#   the key in the same window → "found"

# Clean up in the app: delete the item "pvault switch test" from the Keyring vault.
# (`secret-tool clear` deletes only items its own run may read, so a fresh run deletes nothing.)
```

A search while locked only waits for items the index knows; a lookup for something that was never
stored answers "not found" at once.

Then start Edge (with the vault unlocked the first time): saved passwords must still be there and
signed-in sites still signed in. **If Edge shows no passwords or signs you out, close it at once and
roll back** (step 6) before it writes anything with a new key.

## 5a. Optional: keep the keyring open until reboot (D63)

Off by default. With it on, the keyring behaves like gnome-keyring's login keyring: after the
first unlock of a boot it stays available to apps until you reboot, and an app you approved once
gets its items without a touch from then on, also after reboots.

Turn it on in the vault window's Settings ("Keep the keyring open until reboot"; it asks for the
master password, because it weakens the lock policy). Turning it off takes effect at once. The same
over IPC: `SetSettings { keyring_until_reboot: Some(true) }` (the master password prompt goes to
the connection that asks). Settings also lists the **remembered apps** (program, items, first
approved, last used) and removes one (`ListRememberedApps`, `ForgetRememberedApp`).

```sh
# With the switch on:
printf %s 'synthetic-switch-test' | secret-tool store --label='pvault switch test' pvault-test switch
#   → touch, as before. The prompt ends with "this app is remembered for them".
secret-tool lookup pvault-test switch >/dev/null && echo found   # no touch: remembered
loginctl lock-session                                            # the vault locks…
secret-tool lookup pvault-test switch >/dev/null && echo found   # …the keyring answers, no touch
pvault lock                                                      # an explicit lock closes it
```

Signing out of the desktop closes the keyring too (the next desktop login needs one unlock), and
the Keyring vault gets one secure note per device that records the remembered-apps file's
generation (see "How it behaves").

`secret-tool` is a real binary in `/usr/bin`, so it can be remembered. A Python script (`keyring`,
`secretstorage`) can't: the interpreter's exe covers every script (see "How it behaves").

## 6. Roll back

```sh
systemctl --user stop pvault-daemon         # frees org.freedesktop.secrets
rm -f ~/.local/share/dbus-1/services/org.freedesktop.secrets.service \
      ~/.local/share/dbus-1/services/org.freedesktop.impl.portal.Secret.service \
      ~/.config/autostart/gnome-keyring-secrets.desktop ~/.config/autostart/gnome-keyring-pkcs11.desktop
busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
systemctl --user unmask gnome-keyring-daemon.socket gnome-keyring-daemon.service
systemctl --user start gnome-keyring-daemon.socket gnome-keyring-daemon.service
busctl --user status org.freedesktop.secrets | grep -E '^Comm='   # gnome-keyring-d
systemctl --user start pvault-daemon        # runs on, without the Secret Service
```

gnome-keyring's files were never touched, so it comes back as it was. Items created in pvault after
the switch are not in gnome-keyring. If the files were damaged anyway, restore
`~/.local/share/keyrings.bak-<date>`.

## 7. D73: one Keyring vault per device (upgrade, the desktop claim, second computer)

Since D73 (2026-11-24) each Linux computer's Secret Service writes to its own vault, and reads its
own vault plus the shared one. The vault the desktop has used so far (titled exactly "Keyring") is the
**legacy** vault: no Secret Service serves it, and no computer creates its own vault, until it is
**claimed** once, on the desktop. Until then the daemon's own settings records (lock, paste, quick
unlock) are kept in that old vault, so settings keep working; only keyring items wait.

### 7.1 Order (do it in one sitting)

1. **Update every installed client first**: the desktop and the laptop (daemon, CLI, app), the Edge
   extension, the web viewer (server redeploy), and Android/iOS/Windows if installed. A client
   built before D73 knows the Keyring vault only by the title "Keyring": it would take
   "Keyring – the desktop" for an ordinary vault (offered as a default for new logins, and with no
   decoy key in the personal vault it would ask which vault is personal).
2. **on the desktop, right after the update, claim the old vault.** Until then the desktop's Secret Service
   serves **no items** (browsers there can't read their Safe Storage key), and the daemon logs
   `the old Keyring vault isn't claimed yet` at each unlock; `pvault status` and the window (the
keyring dot in the footer, Settings → Background services) say so too.

   ```sh
   pvault keyring claim --dry-run     # lists the old vault's items by label; changes nothing
   pvault keyring claim               # asks, then the master password (or --pin), then a touch
   pvault vaults                      # KEYRING column: "own" next to "Keyring – the desktop"
   ```

   The listing can't tell which computer imported an item: items written before D73 record no
   device (the WRITTEN BY column shows "?"), and an import keeps gnome-keyring's dates. On
   2026-11-24 the laptop's `keyring import` added 7 items (and found 1 unchanged, 3 conflicts) to
   this vault. If they're still there, find them by comparing with the laptop's own list
   (`pvault keyring import --dry-run` on the laptop, §7.2), then per item:
   - it's the laptop's: `pvault keyring move "<label or id>" --to <the laptop's device name>`
     (once the laptop has its own vault, after its import in §7.2), or just
     `pvault rm "<label or id>"`: the laptop's import copies it again from gnome-keyring;
   - both computers need the same value (rare: an app token you want everywhere):
     `pvault keyring share "<label or id>"`;
   - it's the desktop's: leave it.

   Never share a browser's or Electron app's "… Safe Storage" key: it is per machine.
3. **On the laptop**: §7.2.

### 7.2 A second computer (the laptop: CachyOS, SDDM autologin)

Do §0–§5 on it, with these differences:

- **§2 Import** goes into the laptop's own vault ("Keyring – <its name>", created by the import),
  so the desktop's items never conflict. `conflicts` must be 0, as always; `pvault keyring import` exits
  with code 8 otherwise. If it says `the old Keyring vault isn't claimed yet`, do §7.1 step 2 on
  the desktop first.
- **§3 Switch off**: the same user-level steps (mask the units, the D-Bus service overrides, hidden
  autostart entries). The D-Bus override is what matters most: it makes activation of
  `org.freedesktop.secrets` start pvault-daemon instead of gnome-keyring. In addition, SDDM's PAM
  stack starts gnome-keyring at login: `/etc/pam.d/sddm-autologin` (and `/etc/pam.d/sddm` for a
  password login) have `-session optional pam_gnome_keyring.so auto_start`, which runs
  `gnome-keyring-daemon --daemonize --login` even with the user units masked. That daemon stays
  off the bus unless something starts it within 120 s, but then it waits in the name's queue and
  takes `org.freedesktop.secrets` over whenever pvault-daemon stops. Turn those lines off (root,
  rerunnable, keeps a backup, prints its rollback; the files are in sddm's `backup=()`, so pacman
  keeps the edit and writes a `.pacnew` if upstream changes them):

  ```sh
  bash scripts/gnome-keyring-pam-off.sh --check    # state, no root
  sudo bash scripts/gnome-keyring-pam-off.sh       # comment the pam_gnome_keyring lines out
  # undo: sudo bash scripts/gnome-keyring-pam-off.sh --revert
  ```

  On autologin there is no password, so those lines never unlocked anything there; nothing else
  needs them once gnome-keyring is off. If the laptop runs **KDE Plasma**, also check that KWallet
  doesn't own the name (`pam_kwallet5` lines, `ksecretd`): the script leaves them alone and says so.
- **Check after the next login** (log out and in, or reboot):

  ```sh
  busctl --user status org.freedesktop.secrets | grep -E '^(PID|Comm)='   # pvault-daemon
  busctl --user call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus \
      ListQueuedOwners s org.freedesktop.secrets                           # one owner, no standby
  pgrep -a gnome-keyring                                                    # nothing
  ```

- **§6 Roll back** is the same, plus `sudo bash scripts/gnome-keyring-pam-off.sh --revert`.

### 7.3 Items and vaults afterwards

- `pvault vaults` shows each Keyring vault's role: `own`, `shared`, `device:<id>` (another
  computer's), `legacy` (not claimed yet).
- An app that changes a **shared** item over D-Bus doesn't change it for every computer: the change
  becomes this computer's own item (which then hides the shared one); an app can't delete a shared
  item. Move or trash shared items in the app (item ⋯ menu: "Move to shared Keyring" / "Move to
  this device's Keyring") or with `pvault keyring share|unshare|move`. A move copies the item and
  trashes the old copy (restorable); a remembered app (§5a) asks once more for the moved item.
- Renaming a computer renames its Keyring vault at its next unlock. A revoked computer's vault
  stays as it is and is served by nobody; move its items or trash them.
- D63's remembered apps and the locked index (`keyring-index`) are per computer as before.

## How it behaves (for reference)

- **Keyring until reboot (D63, off by default, 2026-11-17).** With the switch on (step 5a):
  - **What stays open:** only the Keyring vault, for the Secret Service. The idle lock, the screen
    lock (hyprlock), suspend and the MP age still lock the vault window, the other vaults and the
    ssh-agent exactly as before; the keyring keeps answering. The tray and the window say
    "Locked · keyring open". **Lock now** (tray, window, `pvault lock`) closes it too; so do
    signing this device out of pvault, **signing out of the desktop** (logind: when the last of
    your graphical sessions ends or goes to "closing"; the desktop has linger on, so the daemon itself
    keeps running), and stopping or restarting the daemon. An ssh or tty session doesn't count as a
    desktop. After a reboot nothing is open until you unlock
    once (in the window, or in the D61 unlock prompt: the same path).
  - **Remembered apps:** an app you approve with a touch is remembered for the items and the kind
    of access you approved (read, replace, delete); items it creates are its own (read, change,
    delete). From then on it gets them without a touch, also after a reboot, while the switch is on.
    It still asks for an item it hasn't had, for a create, and after its exe changed (an update:
    the exe's SHA-256 is part of who it is). Removing it in Settings makes it ask again, at once:
    also its connections that are open now (a running browser) lose what they were given. With the
    switch off the list is kept but not used, and nothing new is added.
  - **Never remembered:** interpreters, emulators and loaders (`python3`, `node`, `bash`, `perl`,
    `ruby`, `lua`, `java`, `R`, `julia`, `guile`, `wine`, `qemu-*`, `ld-linux*.so*`, …: one list,
    `INTERPRETERS` in `crates/pvault-daemon/src/secret_service/caller.rs`, matched on the name's
    leading letters so version and architecture suffixes don't hide one), programs you can rewrite
    or that live in your home directory (also a Flatpak installed per user, under
    `~/.local/share/flatpak`), replaced exes and processes the daemon can't identify. A Flatpak is
    remembered by its app id **and** its exe path and hash (the id alone can be faked). They keep the rules below: one touch per connection, valid while the
    keyring is open. The prompt says "this app can't be remembered" and why.
  - **While the vault is locked the keyring is read-only:** reads are served from a copy of the
    Keyring vault the daemon kept; a store, replace or delete (and any approval: the touch needs the
    unlocked vault) waits for you to unlock, with the usual nudge. Changes made on other devices
    show after the next unlock.
  - **What it costs:** the Keyring's secrets stay in the daemon's memory from the first unlock until
    reboot, and any program running as you can pose as a remembered app (DC-19): the remembered
    apps' items are then one D-Bus call away, as with gnome-keyring. The rest of the vault keeps
    D22's locking. The list of remembered apps is stored in `~/.local/share/pvault/keyring-apps.bin`,
    sealed under a key from your master password's `KEK`, so another program can't add an app or
    turn the switch on by editing it; deleting or damaging it turns the switch off and forgets every
    app. Changing the master password on another device does the same on this one (turn it on again).
    Putting back an **older copy** of the file doesn't work either: each change that matters (the
    switch, an app added or removed, items added) moves a generation number in the file, and the
    newest one is recorded in the Keyring vault itself, as a secure note "pvault: remembered keyring
    apps, device …" (one per device; leave it alone). A file older than that record turns the switch
    off and forgets every app. That note syncs like any item, so it is signed and versioned by the
    server. It is daemon-internal (review 6): no client sees it in item lists or can open, change,
    trash or delete it, or create a look-alike; and a changed file with no record turns the switch
    off (fail closed), so removing the record some other way doesn't reopen a rollback.
- **Quick unlock after a reboot (2026-11-17):** the TPM + PIN record is bound to the boot, so the
  first unlock after a reboot always takes the master password. Quick unlock stays turned on
  (`~/.local/share/pvault/quick-unlock.enabled`), so that unlock (the window, the floating prompt
  or the tray panel) shows an optional "Quick-unlock PIN (no master password until reboot)" field
  under the master password; with it, the daemon seals a new record for this boot at once, and
  later unlocks this boot (also after `systemctl --user restart pvault-daemon`) take the PIN. If
  you skip it, Settings and the tray panel say "Quick unlock is off until you enter your PIN" with
  "Set PIN for this boot" (the PIN only: the master password was typed for this unlock).
- **PIN after a restart (D64, 2026-11-17, per device, off by default):** Settings → Quick unlock →
  "Require the master password after a restart". Turned off (it asks for the master password),
  the next master-password unlock with the PIN seals a record in `~/.local/share/pvault/` that
  survives reboots: after a restart the floating prompt, the window and the tray panel ask for the
  PIN only (Ctrl+M for the master password), until the master password is due (14 days), 5 wrong
  PINs, a master-password change, a sign-out, or turning the setting back on. Only for a computer
  that can't be stolen: a thief of the switched-off computer can try PINs, limited by the TPM's
  lockout. On the desktop the TPM is shared with Windows, which may have set its lockout to about 32
  tries, then 1 per 10 minutes, so pick a longer PIN.
- **While the vault is locked (unlock from the prompt, D61, 2026-11-16):** an app that starts
  waiting (a Secret Service `Prompt()`, the moment gnome-keyring would show its unlock dialog; or
  an ssh-agent request, which waits up to 30 s) opens the approval prompt (below) with "Unlock to
  answer *app*": the quick-unlock PIN when it is accepted now, else the master password (Ctrl+M
  switches, as in the window). Enter unlocks the whole vault, the same as the app, and approves
  nothing: the app's touch prompt comes next in the same window. A wrong PIN shows there and
  counts towards the same 5 as in the window. One unlock prompt at a time: apps that start
  waiting meanwhile show as "N apps waiting". Deny/Esc closes it without unlocking; the apps keep
  waiting, and the same app doesn't bring it back for 5 s (60 s after a second Esc, not again
  until the next unlock after a third; another app may). The prompt ignores keys for the first
  0.6 s after it appears, so typing meant for another window doesn't become a PIN attempt. After an unlock
  there, the vault window asks "Confirm it's you" (PIN or master password) before it shows the
  vault. **Only if the prompt can't open** (no Wayland session in the daemon's environment, it
  failed to start or crashed) does the daemon fall back to the unlock nudge, which is to:
  - open or focus the vault window on its unlock screen, **once per lock period** (later requests
    don't steal focus again);
  - show one notification ("Password Vault is locked" / "*app* is waiting for the keyring. Unlock
    to continue."), updated to "*app* and N more apps …" when other apps start waiting, and
    closed when the vault unlocks. Clicking it (or its **Unlock** button, if the notification
    server shows actions; mako does) opens the window again.

  *app* is the caller's program name (exe, script or Flatpak id), cleaned; never an item name.
  The prompt and the vault window are the only places that take the master password or PIN;
  after the unlock, each waiting app still needs its YubiKey touch. Lock it again and the next waiting app nudges again. Off
  with `PVAULT_UNLOCK_NUDGE=off` in the daemon's environment (`systemctl --user edit
  pvault-daemon`, like `PVAULT_TRAY`): callers then wait silently. Without a Wayland session in
  the daemon's environment the window can't open; without a notification server there is no
  notification (both logged once: `journalctl --user -u pvault-daemon | grep 'unlock nudge'`).
- **A save or delete that fails (D123):** most apps don't say that their secret wasn't stored, so the
  daemon does, in a notification: "Couldn't save '*label*' for *app*: the server can't be reached. Try
  again when it is back." Also when no approval was needed. The app gets an error, or a dismissed prompt.
- **Where the approval appears:** in a small dialog, **a floating window centred on the active
  monitor** (the one with keyboard focus), above other windows including a fullscreen one, not in
  the vault window. It is a normal window (app id `<app id>.prompt`, the app id being the profile's `PVAULT_APP_ID`, title "Password Vault
  — approval"): drag it by its header strip or with the compositor's move binding. Hyprland floats
  and centres it by itself (it has a fixed size), so no window rule is needed. The daemon starts it
  (`pvault-picker --prompt-overlay`) when the approval opens and closes it shortly after; the vault
  window doesn't need to be open, only the vault unlocked. If the key wants its PIN, the dialog asks
  for it (the field has the focus), then shows the approval again: touch the key. A click never
  approves; Deny, Esc or closing the window (Super+Q) refuses. Only if the dialog can't open
  (the daemon has no Wayland session, or the overlay crashed) does the approval show in the vault
  window, with a line saying why; with neither, the app's request is refused.
- **If you don't touch in time:** the approval shows again with a fresh countdown (and the PIN
  again, if the key asks for it), and the app keeps waiting. It ends only when you touch (the app
  gets what it asked for), press Deny or Esc, type a wrong PIN, the app gives up or quits, the vault
  locks, or the idle-lock time (15 min by default) has passed in total. Until then, other apps'
  requests wait behind it. Before 2026-11-16 one timed-out approval refused the request, and Edge
  answered by throwing away every saved sign-in (it couldn't decrypt its cookies without the Safe
  Storage key). ssh-agent signatures still time out once: ssh has its own timeouts.
- **Approval (D46, TM-R40):** a YubiKey touch, and a yes covers **one D-Bus connection** only
  (P3B-4), until it closes, the app calls `Lock`, or the vault locks. It covers exactly what the
  prompt said (P3B-5):
  - **read** the items named (or "every item in the keyring", for an `Unlock` of the collection);
  - **create** one new item: the connection may then change that item, nothing else, and not read
    it;
  - **replace the secret of** the item named (`CreateItem` with `replace` on an existing item,
    libsecret's store path);
  - **delete** the item named.

  **Fingerprint instead of the touch (D114, `docs/spec/fingerprint.md`):** only in a build whose policy
  says `PVAULT_POLICY_APPROVAL=touch_or_biometric` (the default is `touch`), only on an account with a
  security key, and only while `fprintd` has a reader and a finger enrolled for you. The prompt then
  says that the reader works, also with no key plugged in. A match covers what a touch would cover.
  Anyone whose finger is enrolled for your Linux user can approve this way.

  An app whose request waited for the unlock gets its answer right after the touch: before
  2026-11-16 the daemon's own reaction to that unlock could withdraw the fresh approval a moment
  later, so the app's next call failed with `IsLocked` (seen as `secret-tool lookup` failing about
  1 run in 4 in the tests, where the approval is instant). With a real touch it needed the daemon
  to be busy for the whole touch, so it was unlikely on the desktop; it would have looked like an app's
  first read right after unlock + touch failing anyway.

  A long-running app (Edge, Chromium) keeps its connection, so it asks once per unlock. A
  short-lived tool (`secret-tool`, a script) asks on every run.
- **One touch per app (D62, 2026-11-17):** requests from the **same app** (the same pid and exe,
  which is what the prompt names; any of its D-Bus connections) that wait at the same time share
  **one prompt and one touch**. The first request waits about 0.3 s so requests made together start
  together; the prompt sums them up ("read 3 items: “A”, “B”, “C”; create “D”", at most 8 labels,
  then "+N more"). A request that arrives while the prompt is open updates it **in place**; the
  touch covers it only if the overlay confirmed showing it at least a second before the touch
  completed (an older overlay that doesn't update in place never confirms, so the touch covers
  only what it showed). Anything the touch didn't cover gets the follow-on below or a prompt of its
  own. Deny, Esc, a timeout or a lock refuses the whole batch. Requests from different apps never
  merge. Each yes is still recorded per connection, for exactly what that connection asked.
- **Follow-on (D62):** for **10 s** after a touch approved an app's requests, the same connection
  may make more requests of the same kinds (read, replace, delete; never a create, never after the
  vault locks) **without another touch**. Each one is logged (`journalctl --user -u pvault-daemon |
  grep follow-on`: app, access kind and count; no item names, no values). Using the window doesn't
  extend it. This is what makes twig's two reads one second apart one touch; it also means such a
  connection can read items the prompt never listed during those 10 s. Unless D63's switch is on,
  nothing is remembered per program:
  the exe, script, unit and Flatpak id in the prompt are hints, cleaned of control and bidi
  characters, and flagged "unverified" for interpreters and binaries you can write.
- **What a touch gives away.** Any program running as you can run, inject into or pose as any app
  (DC-4, DC-19), and that includes remote coding agents on the desktop (C3). So **after you touch, that one
  connection can do what the prompt said, whoever is really behind it**. Read the prompt; touch only
  when you just did something that needs it.
- **Read-only metadata:** while unlocked, any of your programs can list item labels and attributes
  without a touch (as with gnome-keyring); secrets and changes need the touch.
- **Changing an existing item:** `SetSecret` and the `Label`/`Attributes` setters work only for an
  item this connection may change (it created it, or a "replace" was approved); `Unlock` approves
  reading only. Otherwise they answer `IsLocked` (a spec deviation; libsecret stores through
  `CreateItem(replace = true)`, which asks).
- **`secret-tool clear` / `secret_password_clear`** delete only items the calling connection sees
  unlocked (libsecret searches without unlocking first). A fresh `secret-tool` run sees nothing
  unlocked, so its `clear` deletes nothing. A delete through `Item.Delete` asks its own approval.
- **`CreateItem` with `replace`** replaces an item that has every attribute of the request, extra
  attributes on the stored item allowed (gnome-keyring's rule). Items imported from gnome-keyring carry
  `xdg:schema=org.freedesktop.Secret.Generic`, which clients like `gh` (go-keyring) don't send; before
  2026-11-16 this needed an exact match and `gh` created a second copy. An exact match wins, then the
  newest; a request without attributes never replaces.
- **`Lock`** from an app withdraws that connection's approvals only; it doesn't lock the vault.
- **Locked index** (`~/.local/share/pvault/keyring-index` + `keyring-index.key`, both 0600): public
  item ids and attribute hashes keyed with a random per-install key (P3B-13), so locked searches
  answer "locked". It holds no labels, secrets or server-side item ids.
- **Sessions:** `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7`, the encrypted one that
  libsecret, Python `secretstorage` and `oo7` ask for first (done as gnome-keyring does it:
  `crates/pvault-daemon/src/secret_service/dh.rs`). Before 2026-11-16 only `plain` existed and DH
  answered `NotSupported`; libsecret 0.21.8's sync fallback then reads a NULL `GError`, so
  gvfsd-smb (opening `smb://` in Nemo) dumped core. On a same-machine bus DH hides nothing from a
  program that can read the bus or either process; it is there for compatibility. A session is
  usable only by the connection that opened it, and its key is wiped when it closes.
- **One collection:** `CreateCollection` with an alias other than `default`/`login` is refused.

## Running the tests with libsecret

`secret-tool` isn't installed on the server; no root is needed to run it from the Debian package:

```sh
mkdir -p /tmp/st && cd /tmp/st && apt-get download libsecret-tools libsecret-1-0 \
  && for d in *.deb; do dpkg-deb -x "$d" root; done
LD_LIBRARY_PATH=/tmp/st/root/usr/lib/x86_64-linux-gnu SECRET_TOOL=/tmp/st/root/usr/bin/secret-tool \
  cargo test -p pvault-daemon --test secret_service
```

Without `SECRET_TOOL` the libsecret tests skip; without `dbus-daemon` every Secret Service test skips.
`secret_tool_store_lookup_search_clear_and_wait` also checks that `secret-tool` used the DH session,
and `tests/secret_service_dh.rs` runs gvfsd-smb's lookup (sync libsecret, NULL `GError`) through Python
`ctypes`. Trixie's libsecret is 0.21.7, which doesn't have the crash; for 0.21.8 (the desktop's version) take
the sid packages from `http://deb.debian.org/debian/pool/main/libs/libsecret/`
(`libsecret-1-0_0.21.8.2-2_amd64.deb`, `libsecret-tools_0.21.8.2-2_amd64.deb`), unpack them the same
way and run `--test secret_service_dh` with that `LD_LIBRARY_PATH`/`SECRET_TOOL`. They run on trixie's
libgcrypt 1.11 despite the declared 1.12 dependency.

on the desktop after a DH change: open `smb://192.0.2.64/main/` in Nemo. gvfsd-smb must not dump core
(`coredumpctl list gvfsd-smb`), the approval overlay asks for a touch, and the share mounts.
