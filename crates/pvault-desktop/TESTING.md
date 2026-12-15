# pvault-desktop — owner checklist for the desktop

The server has no display, so everything here was tested there as unit tests on the state/update
functions (`cargo test -p pvault-desktop`) plus one test against a real IPC server on a temp socket.
What a person must check at the desktop (Hyprland 0.57, Wayland, RTX 4090) is below. Each step says what
to do and what you should see. Note anything that differs, with a screenshot if it is visual.

## 0. Install

On the server, as alice:

```sh
cd ~/password-vault && scripts/install-desktop-remote.sh          # builds daemon, CLI, desktop; copies to the desktop
```

on the desktop:

```sh
pvault-desktop --version                                  # prints "pvault-desktop 0.0.0"
systemctl --user status pvault-daemon                     # the window needs the daemon
```

Until the daemon's flows are wired (the daemon wave), most buttons answer **"Not available yet: …"**
in a red banner. That is expected; parts A–C below work now, parts D–J once the daemon is wired.

## A. Window, theme, GPU

1. Start `pvault-desktop` from a terminal. **Expect:** a dark window (near-black blue-grey), no white
   flash, title "Password Vault". No errors in the terminal (`PVAULT_LOG=debug pvault-desktop` for more).
2. If the window doesn't open or is black: run `ICED_BACKEND=tiny-skia pvault-desktop` (software
   renderer). Report which one works.
3. Resize to about 800 × 600 and to full screen. **Expect:** nothing overlaps; long text wraps.
4. Text: UI in the system sans, secrets/fingerprints in the system monospace. Check in a recovery kit
   (part F) that `0` vs `O` and `1` vs `I` are unmistakable (digits are blue). We bundle no font yet.

## B. Daemon connection

1. `systemctl --user stop pvault-daemon`, start the window. **Expect:** "pvault-daemon isn't
   reachable", the reason, the two commands, "Retrying every 2 s".
2. `systemctl --user start pvault-daemon`. **Expect:** within ~2 s the welcome screen (no account) or
   the unlock screen.
3. With the window open, stop the daemon again. **Expect:** back to the connect screen within ~10 s
   (status poll). Start it: back again by itself. "Retry now" reconnects at once.

## C. Keyboard

1. Tab / Shift+Tab move focus between fields and buttons. **Expect:** the focused field has a 2 px cyan
   ring; you never need the mouse on the unlock and sign-up screens.
2. Enter submits the form you're in (unlock, each wizard step, PIN prompt).
3. Unlocked: Ctrl+1…5 switch Items / Security keys / Devices / Recovery / Settings (tooltips on the
   sidebar show them). Ctrl+L locks. Esc closes a prompt (= Cancel / Abort), else the open
   rename/remove question.
4. Hyprland: check none of these is swallowed by your Hyprland binds.

## D. Clipboard (the part most likely to need fixes, PLAN §4)

Works without the daemon:

```sh
pvault-desktop --clipboard-test 30
```

1. While it waits: `wl-paste --list-types` **lists `x-kde-passwordManagerHint`**; `wl-paste` prints
   `pvault-clipboard-test-<pid>`; paste into a text field works (Ctrl+V in a browser and in a terminal).
2. If you run a clipboard manager (cliphist / clipman / copyq): it **does not** store the value
   (cliphist: `cliphist list | head`). Tell me which manager you use.
3. After 30 s: **"Cleared after 30 s"**, and `wl-paste` prints nothing / "No selection".
4. Run it again and copy something else (any text) within 30 s. **Expect:** "Not cleared: the
   clipboard holds something else", and your text is still there.
5. No private clipboard (OC-6): `WAYLAND_DISPLAY= pvault-desktop` (XWayland/X11), copy an item's
   password. **Expect:** a red toast "Couldn't copy: this desktop has no private clipboard …
   Nothing was copied.", no "Copied" footer, and the clipboard keeps what it held before. There is
   no fallback to the plain toolkit clipboard any more.
6. Locking the vault (Ctrl+L) with a copied value still on the clipboard clears it at once.

## E. Unlock

1. Locked after a daemon restart: only the master password field; caption "needed after a restart and
   every 14 days". Wrong MP → "Wrong master password.", field emptied and focused.
2. With quick unlock enrolled and not expired: the PIN field comes first, "Use the master password"
   switches. If the daemon says the MP is required, the window switches to the MP by itself.
3. Unlocked: the sidebar shows "Locks in …" counting down and "Master password due in …".

## F. Sign-up (first-run) — **only against a throwaway server, never the live one**

Use a local dev server (`scripts/dev-server.sh` on the server; needs a desktop-reachable setup, ask the
orchestrator) until the announced real sign-up.

1. Welcome → Create account. Server is shown read-only. Paste the setup token (masked), username, MP.
2. Type a weak MP (`correct horse battery`): the meter shows **"Too weak · about N bits of the 80
   needed"** in amber with a `!`; Continue stays disabled. Type 7 random words: **"Strong enough"** in
   green with `✓`. Confirm field mismatch shows "× The two entries differ."
3. Continue → "0 of 2 keys". Add key → PIN prompt (modal, masked, attempts left if the key says) →
   "Touch your security key" → **"Is this the key you touched?" with model and fingerprint**. Check the
   model is your YubiKey's. Press **Abort** once: the key is not added. Add both keys for real; the
   list shows label, model, fingerprint for each.
4. Continue → the recovery kit in 14 groups, the red/amber warning that it is the most powerful
   secret. Write it down by hand.
5. Optional print: "Write printable page" (default path in `/run/user/1000/`). Open in browser →
   **light A4 page**, kit + QR + account/server/date, no title in the tab. Print preview only (don't
   print to PDF). Then "Delete the file": the file is gone (`ls /run/user/1000/page-*`).
6. Tick "I wrote the kit down" → Continue. The kit is no longer on screen. Type it back from paper
   with one deliberate typo in group 5: **"Typo in group 5?"** (local check, nothing sent). Fix it →
   Check → Create account → unlocked, Items screen, toast "Account created".

## G. Enrol this device

On a second device/profile with no account: Welcome → Add this device. Username, device name
(defaults to the hostname), MP → "Waiting for the key…" → PIN + touch prompts → unlocked.

## H. Security keys and devices

1. Security keys: list with model, fingerprint, added/used dates. Rename (inline, Enter saves).
   Add key → step-up touch of a registered key, then the new key (PIN, touch, fingerprint confirm).
   With exactly two keys, **Remove is disabled**; with three, Remove asks first, then a step-up touch
   with *another* key.
2. Devices: this device marked "(this device)" with a cyan border; revoked devices show "revoked".
   Revoke another → confirmation → step-up touch → list reloads, amber hint about changing the MP.
   "Sign this device out…" → confirmation → welcome screen (no step-up, D54).

## I. Recovery (throwaway server)

1. New device: Welcome → Recover. Account name, kit generation, device name, kit. A typo → local hint.
   Start → toast "Recovery started", countdown to the claim time.
2. On an enrolled device: a red banner over every screen "A recovery of this account is in progress";
   Recovery screen → Cancel recovery… → confirm → step-up touch → "No recovery in progress" + amber
   advice to regenerate the kit.
3. After the cool-down (server time; on a dev server it may be shortened): claim with the kit → the
   served head (change #, date, device, epoch) → "It looks right" → new MP with meter → new kit →
   self-test → Security keys screen with "0 of 2 keys".

## J. Restore acknowledgement (throwaway server)

After a restore on the dev server: unlocking lands on "Server restored" with server change N vs this
device's M and the backup time. The button stays disabled until you type `RESTORE` exactly; then a
step-up touch; then Items.

## K. Settings

Idle lock 1–1440 min, MP 1–14 days, clipboard 5–600 s, the two toggles. Out-of-range values show an
error and aren't sent. Save → toast; the sidebar countdown follows the new idle time.

Quick unlock (same screen): type a PIN of 6+ characters twice → "Turn on" → toast "Quick unlock is
on"; lock (Ctrl+L) → the unlock screen offers the PIN. "Turn off" → only the master password. A 5-char
PIN or two different PINs show an error and aren't sent. "Daemon modules" shows Secret Service and
ssh-agent as Running, Off, or "Unavailable: <why>" (e.g. while gnome-keyring still owns the name).

Enrol (part G): while it waits for the key touch, the screen shows "This device's key" with a
fingerprint `1a2b 3c4d …`. Check it matches what an enrolled device lists for the new device.

## L. Items (use a throwaway server or a test vault; synthetic data only)

Layout: filters (vaults, views with counts, types, tools) · list with search · panel.

1. Ctrl+1 opens Items with the cursor in the search field. Type part of a title, username, URL or tag:
   the list filters as you type and the first hit opens on the right. Esc clears the search.
   **Expect:** no flicker, rows about 34 px, badges (★, 2FA, rotate, sensitive, conflict copy).
2. ↑ ↓ move through the list while the search field has focus; the panel follows.
3. Copy: Ctrl+Shift+C password, Ctrl+Shift+U username, Ctrl+Shift+O one-time code. **Expect:** a
   toast "… copied. Clears in 30 s"; after 30 s the clipboard is empty (if still ours). Check none of
   these is a Hyprland bind.
4. Detail: "Reveal" shows a password in monospace with digits blue and symbols pink; "Hide" masks it.
   "Show code" shows the TOTP with a seconds counter and a shrinking bar; at 0 a new code appears
   without a click (not for sensitive items).
5. Sensitive item (edit → toggle "Sensitive"): Reveal / Copy / Show code each bring the shell's
   re-authentication prompt first; Cancel there leaves no red error.
6. New: the "New…" picker (or Ctrl+N for a login). Make one of each: login, secure note, card,
   identity, ssh key (paste a throwaway `ssh-keygen -t ed25519 -f /tmp/k` key). Empty fields are not
   saved. Ctrl+S saves, Esc cancels. Until the daemon handles card/identity/ssh, those answer
   "can't be created here yet" — note it, that's expected.
7. Login URLs: type `https://www.example.com/login`. **Expect:** a preview: ✓ offered on
   www.example.com, ✗ not on example.com / other subdomains, ✗ http://. Switch the rule to "whole
   domain": the subdomain lines turn ✓. "Also use on this host" adds `https://example.com` once
   (D39). A bad regex shows "Never offered: this entry is invalid".
8. Edit an existing login without touching the password: Save. **Expect:** no reveal prompt, the
   password is unchanged afterwards (Reveal it). "Replace" + "Generate…" + "Use this" changes it, and
   the old one shows in "Password history" with reason "edited"; its Reveal/Copy work.
9. Edit the same item on two devices (or CLI `pvault edit` in between): the second save shows the
   "changed on another device" banner and Save is disabled. Cancel and edit again.
10. Custom fields: "Add custom field…" → Hidden text; it needs a label. ✕ removes a field.
11. Trash: Delete key (or the button) moves to trash; "Trash" view lists it; Restore brings it back;
    "Delete forever…" asks first, then it is gone.
12. Attachments: "Add file…" → type a full path (`~/` works) → a progress bar for a big file
    (try 50 MB). "Save as…" → `~/Downloads/<name>`: **expect** `ls -l` shows `-rw-------`, and an
    existing file is not replaced. "Remove" asks first.
13. Generator (Ctrl+G): toggle passphrase, move the slider, digits/symbols. Each change makes a new
    value; the line under it says "Strong · about N bits". Copy clears after 30 s.
14. Import: "Import CSV…" → Edge, the vault, the path of a **synthetic** CSV with a duplicate and a
    conflicting row → Preview. **Expect:** counts line, rows with "password present" (never a
    password), conflicts with the choice menu and "Also add this row's websites". Import → result,
    the red "delete the CSV" reminder, "Delete the file now" (then `ls` shows it gone). Close jumps to
    "Needs rotation".
15. Compare devices: shows "Account #N 1a2b …" and one line per vault. On a second device after
    "Sync now" on both, the lines must be identical at the same #.
16. Conflict copy (make one by editing offline-ish on two devices): the row shows "conflict copy";
    the detail has a banner with "Open original".
17. Keyring secrets ("Keyring secret" type filter): viewable, copyable, trashable; Edit is disabled
    with an explanation.

## M. Install policy and keyless mode (IP-4; throwaway server only)

With the owner's Strict build (`PVAULT_POLICY_ALLOW_KEYLESS = no`):

1. Sign-up, enrolment and the recovery self-test. **Expect:** no "without security keys" choice,
   no PIN field for approvals anywhere. Settings → Security → Account: "Account policy · Show…", and
   no "PIN for approvals" row (unless this device already has an approval key).
2. Security keys: each key shows "· FIDO L1 · MDS N" when the daemon knows them. A key whose model
   FIDO reported later has a red "Replace this key." banner. No "Make account keyless".
3. Account policy: "Show…" lists each option with "This app · record · now · at most/at least".
   A looser value than the record isn't saved ("…: at most …"); "Loosening isn't available yet;
   you can only tighten" while the daemon says so. A switched-off feature can't be switched back on.
4. A server whose policy hash differs from this build's: a blue notice with "Dismiss"; it stays
   away until the window restarts.

With a build that allows keyless mode, against a server with `min_security_keys = 0`:

5. Sign-up → "Sign up without security keys", the PIN twice → the kit steps follow, no key
   step ("2 / 4 Recovery kit"). Settings → Quick unlock is on with that same PIN (D90, one PIN).
6. Enrol a second device: it shows the code large (`ABCD-EFGH`), its fingerprint and "Expires in …";
   set its PIN. On the first device a banner "1 sign-in waiting for approval" → Review →
   the card with device name, platform, fingerprint (mono), network address, the fixed warning.
   Approve stays off until all 8 characters are typed; Approve → the PIN prompt. The new device
   finishes by itself within ~2 s. Try once with a wrong code ("That code didn't match…") and once
   with Deny (the new device says "denied").
7. Devices → revoke the second device: "Removal requested … takes effect at … unless cancelled", and
   on both devices a banner with the countdown; Cancel only on the device allowed to (not on the
   target). Cancel → the PIN prompt → "Device removal cancelled".
8. Settings → Security → Rotate account keys / Full compromise response: the dialog ends on "Account
   change requested … takes effect at …". After the delay the banner shows Finish → the toast says to
   run the flow again, which then finishes it.
9. Security keys → Add key: the same "requested" banner; after the delay the account is keyed again.
10. One PIN (D90): Settings → Quick unlock → Change PIN… asks the current PIN and the new one twice;
    afterwards both quick unlock and an approval take only the new one. Turn quick unlock off, then
    on: one PIN field, and only the device's PIN is accepted. A wrong PIN changes nothing. On a
    device set up before D90 with two different PINs, the dialog also asks the old quick-unlock PIN.

## Known limits (tell me if they bother you)

- Times are shown in UTC (no time-zone database in the binary).
- iced keeps its own copy of whatever is typed in a field; we wipe ours, not iced's.
- No bundled font: digit/letter colouring carries the 0/O, 1/I distinction.
- No QR on screen (only on the printed page), to keep phone cameras away from it.
- Files (attachments, import) are picked by typing a path: no file dialog yet (it would pull in GTK or
  the xdg portal stack).
- One-time codes, old passwords and generated values clear after a fixed 30 s; field copies follow
  the daemon's clipboard setting.
