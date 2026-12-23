# Tray icon and launcher entry (Linux)

What the owner gets on the desktop (Hyprland, Quickshell bar, Walker):

- A **tray icon** in the Quickshell bar, drawn by `pvault-daemon` (it always runs; the window
  doesn't). Left click opens the **quick-use panel** under the icon (a code, a password, a fresh
  password); right click keeps the menu (Open Password Vault, Lock now, …).
- **Password Vault in Walker** (and any XDG launcher), from `<app id>.desktop`.
- **One window**: starting `pvault-desktop` a second time (Walker, the tray, a terminal) focuses
  the open window and exits.
- **D67, launches go through the daemon**: the daemon starts every window itself on a socket pair
  it serves as the owner connection (`--daemon-fd 0`, the window's stdin), so a vault unlocked in
  the tray panel or the unlock prompt is open in the window too, with no second PIN. Started by
  hand (Walker, a terminal), `pvault-desktop` asks the daemon to start its window
  (`OpenWindow`) and exits; with no daemon, or an older one, it opens itself (`--direct` forces
  that).

## The tray

The daemon registers a [StatusNotifierItem](https://www.freedesktop.org/wiki/Specifications/StatusNotifierItem/)
with `org.kde.StatusNotifierWatcher` on the session bus (Quickshell owns it on the desktop). No XEmbed.
Code: `crates/pvault-daemon/src/tray/`, on the daemon's own zbus 6 (`ksni` would have pulled in a
second zbus major).

| Icon | When |
|---|---|
| grey (`#A3ADBB`), handle up | locked, unlocking, or not set up |
| cyan (`#3FC6D6`), handle turned right | unlocked |
| amber (`#E8A93C`), dot top-right | the last server request could not connect (time-out, refused, broken) |

"Server unreachable" comes from the daemon's own requests (sync every 2 minutes while unlocked,
unlock attempts); the tray sends nothing itself. While locked nothing is sent, so the icon keeps the
last outcome until the next unlock attempt.

While syncs fail (D123), the icon is the "unreachable" one and the status line says since when and why:
"Not syncing since 14:05: the server can't be reached". One notification per outage, "Passwords aren't
syncing", says the same: at once when only the owner can fix it (sign in again, a restore to confirm, data
that doesn't match), after 15 minutes when the server is only away or answers with errors. It closes when
syncs work again. Code: `sync_notice.rs`.

Left click: the quick-use panel ("Quick-use panel" below). Middle click: open or focus the
window.

Menu (right click): a greyed status line (`Locked`, `Unlocked`, `… · server unreachable`, `Not syncing since …`), **Open
Password Vault**, **Quick picker** (starts `pvault-picker`), **Lock now** (only while unlocked; the
same as `pvault lock`). The tooltip says "Password Vault" and the status line. Nothing in the tray
names an item, a secret or the account.

The icons are the key mark from the design (system C v2, 2026-11-16; path sources in `design/mark/`,
assets in `crates/pvault-desktop/assets/icons/`): locked = outline key in grey, unlocked = solid key in
white, unreachable = outline key with a red square in the bottom-right corner. The tray offers them by name (`<app id>-tray-{locked,unlocked,unreachable}`,
installed into `~/.local/share/icons/hicolor/scalable/status/`) and as pixels (`IconPixmap`, drawn
in `tray/icons.rs` from the same path data), so a host that can't find the themed icon still shows
one.

Re-registration: the daemon watches `NameOwnerChanged` for the watcher. When Quickshell restarts
(config reload, crash), the icon comes back by itself. With no tray host at all, the daemon logs
one line ("no tray host … yet") and waits.

### Open or focus

The window holds an exclusive lock on `$XDG_RUNTIME_DIR/pvault/desktop.lock` and writes its pid
there (`pvault_native::desktop`).

- **Lock free** → the daemon starts `pvault-desktop` from its own directory (`/opt/pvault/bin/`, root-owned;
  refused if it isn't, audit run 1; never `$PATH`), with its session environment, through `systemd-run --user --scope`: the window gets its
  own scope and survives a restart of `pvault-daemon` (its owner connection doesn't: after a daemon
  restart it reconnects as an ordinary connection, "Confirm it's you" as before, until reopened).
  D67: its stdin is the daemon's end of a socket pair (`--daemon-fd 0`), the owner connection.
- **Lock held** → the daemon asks Hyprland `dispatch focuswindow pid:<pid>` (or by app id when the
  pid is missing). If that fails it starts `pvault-desktop` anyway, which focuses the open window
  through the same lock and exits.

The window's Wayland app id is the **app id of the deployment profile** (`PVAULT_APP_ID`,
docs/SELF-HOSTING.md §3; `org.example.pvault` without one; written `<app id>` in this document), compiled in
through `pvault_native::desktop::APP_ID`: the same string is the `.desktop` file name, its
`StartupWMClass` and `Icon`, and the prefix of the tray icon names, so the launcher icon, Hyprland's
`class` and the focus all match. In the tree the `.desktop` file and the icons are templates with
neutral names (`crates/pvault-desktop/assets/`: `app.desktop.in`, `app.svg`, `app-tray-<state>.svg`);
the install script gives them their names. `cargo run -q -p pvault-core --example app-id` prints the
id a build gets.

Any program on the session bus can click the tray (open, panel, picker, lock). None of these
releases a secret; the window, the panel and the picker still need the unlock and the touches
they always need.

## Quick-use panel (left click)

Design board 07b ("Linux · Tray quick-use panel"). Code: `crates/pvault-daemon/src/panel.rs`
(launch, placement, the daemon's clipboard), `crates/pvault-picker/src/panel/` (the UI).

**Launch.** On `Activate(x, y)` the daemon starts `pvault-picker --tray-panel` from its own
directory with one end of a socket pair on stdin (like the prompt window). A second click while it
is open closes it. A click within 0.4 s of the panel closing itself (clicking the icon moved the
focus away first) doesn't reopen it.

**Placement.** A layer-shell surface on the `top` layer, anchored top-right on the output under
the click, flush under the bar (the bar's exclusive zone moves it down), its right edge in line
with the icon (`--output DP-3 --margin-right N`; the click is taken as the centre of a 16 px icon).
Quickshell 0.3.2's tray (the desktop's `bar/Tray.qml`) calls `modelData.activate()`, whose QML API
takes no coordinates, so the daemon expects `Activate(0, 0)` (not observed on the bus yet). For
`0, 0` it asks Hyprland for the cursor position (`j/cursorpos`), which
at click time is on the icon, and `j/monitors` for the output (logical coordinates, so DP-1's 1.5
scale is handled). Without Hyprland it falls back to the compositor's active output, 6 px from
its right edge.

**Closing.** Esc, a click outside, a second click on the icon, or Open app. Keyboard
interactivity is *on demand*: Hyprland gives the panel the keyboard when it maps (the cursor is
in search), and a click on another window moves the focus away, which iced_layershell reports as
`Unfocused` (`wl_keyboard.leave`). Under Hyprland's `follow_mouse = 1` (the default, the desktop's
setting) the pointer merely crossing a window does the same (`mouseMoveUnified` refocuses any
window under the pointer unless an *exclusive* layer surface holds the keyboard), and the client
gets the identical `leave`, so the two can't be told apart. The panel therefore closes only
once, after a focus loss, the pointer has been outside it for 0.4 s, never in its first 0.5 s, and not while its own copy waits for a key touch (the prompt window may take the
focus). It sits flush under the bar (the design draws a 6 px gap): a gap lies over the windows
below (`gaps_out` 2 px), and crossing it from the icon to the panel focused that window, which
closed the panel (owner report 2026-11-17). The pointer back on the panel cancels a pending close: Hyprland gives
an on-demand layer surface the keyboard back on any motion over it under follow-mouse, but
iced_layershell 0.19.1 reports no `Focused` for a second `wl_keyboard.enter` on the same surface
(layershellev's `update_current_surface` returns early), so the panel watches its own pointer
enter/leave instead (second owner report, same day). *Exclusive* interactivity would stop that but would
also keep a click elsewhere from moving the focus, so the panel could never close on one.

**Size.** 360 × 600 px in every view and state; the surface never asks for another size. What
comes and goes (codes, rows, pastes, the strips, the clipboard countdown, notes, prompts) scrolls
in the middle or takes its room. (It used to follow its content, so it grew and shrank with no
input: the countdown ending, a paste arriving, an approval waiting elsewhere. Owner report
2026-12-11; internal development note.)

**What it shows.**
- Unlocked, two tabs like the extension popup's: **Logins | Pastes** under the header
  ("Unlocked · locks in N min" + Lock). Ctrl+1 / Ctrl+2 pick one, Ctrl+Tab (or Ctrl+Shift+Tab)
  switches; a click on the tab too. Each switch is a view change (the 0.6 s key guard below). The
  "waiting for a touch", "Copies ask for a key touch" and "Set PIN" strips, the status lines and
  the footer (Generate, Open app) are on both tabs; Back from Generate, Confirm or Set PIN returns
  to the tab it came from; an unlock opens on Logins.
- Logins (Home): search (names, users and URLs: the picker's matching);
  "<app> is waiting for a touch" + Show when the prompt window has an approval waiting; up to 3
  one-time codes; the 5 most recently changed items (or the search results). Keys: ↑↓, Enter
  copies the password, Ctrl+B the username, Ctrl+T the code, → peeks, Ctrl+G generator, Ctrl+O
  opens the app.
- Pastes: "Send clipboard" with Keep (Default, 10m … ∞, only what the server's cap allows), then
  the newest 5 pastes (pinned first): a text's first line, a file's name, "Secret paste" (never
  more), "One-time paste from X"; under it pinned, sender, age and time left. Copy on each text
  or image (a waiting one-time paste: Copy takes it); files have none (saved in the app). Keys:
  ↑↓ select, Enter copies the selected paste, Ctrl+G, Ctrl+O. Reveal, Show all, Open link, pin,
  expiry, delete, typed text, files and the paste settings stay in the app (TM-R54's paste
  allow-list, paste.md §8.3). The paste service's state (starting, server unreachable, needs a
  reset, rollback) shows instead of the list.
- Peek: username, password (masked; "Password copied" after Enter), code with its ring, website
  (Ctrl+O copies it: the app has no open-URL path yet). No reveal.
- Generate: Random / Passphrase, length or words, digits and symbols, bits; Ctrl+G again, Enter
  copies (the panel copies its own value, cleared after 30 s like the CLI's).
- Keys and typing are ignored for 0.6 s after the panel opens or changes view (Esc still closes),
  so keys meant for another window can't copy or become a PIN attempt.
- Codes of sensitive items are not shown on their own (a lock instead): Ctrl+T copies one after
  the master password.
- Locked: "Locked · <reason>", the connection, the quick-unlock PIN (or the master password;
  Ctrl+M), Enter unlocks and the panel opens on Home. Server unreachable: the field is off with
  "Try again".
- Quick unlock after a reboot: when quick unlock is on but has no PIN for this boot, the master
  password field has an optional "Quick-unlock PIN (no master password until reboot)" under it
  (Tab moves there). Skipped, Home shows "Quick unlock is off until you enter your PIN · Set PIN",
  which asks for the PIN only.

**Security** (threat model TM-R54): the panel never gets a password, nor a paste's content (only
summaries; Copy on the Pastes tab is `PasteCopy`, the daemon writes the clipboard under the same
touch gate as item copies). Enter, Ctrl+B and Ctrl+T ask
the daemon to copy (`wl-copy --sensitive` from `/usr/bin` or `/bin`, cleared after the clipboard policy's time, 30 s by default, if the clipboard still holds it, and at once when the vault locks);
only "copied" comes back. Codes are shown, generator values are its own. Copies need no key touch
while someone typed the PIN or master password since the last lock (in the window, the CLI or the
panel). After the prompt window unlocked the vault (D61) nobody has: each copy then asks for a
touch in the prompt window, or "Confirm it's you" in the panel (PIN or master password) covers
the rest of the lock period. Sensitive items ask for the master password again, in the panel.
The panel never becomes the owner: the vault window still confirms itself after a D61 unlock.

### Turning it off

```sh
systemctl --user edit pvault-daemon
#   [Service]
#   Environment=PVAULT_TRAY=off
systemctl --user restart pvault-daemon
```

(`off`, `0`, `false` or `no`.) The window, the picker and everything else work the same without it.

### When an app waits for the locked vault

The same launcher opens the window when an app starts waiting for the locked vault (Secret Service
or ssh-agent), once per lock period, together with a notification; see "How it behaves" in
`docs/linux-keyring-switch.md`. That works with the tray off; `PVAULT_UNLOCK_NUDGE=off` turns it
off.

## Walker / elephant

Walker lists apps through elephant's `desktopapplications` provider. Checked in elephant 2.22.1's
source (the desktop has `elephant-bin` and `elephant-desktopapplications-bin` 2.22.1, `walker` 2.17.2):

- It reads `.desktop` files from the XDG application dirs, including
  `~/.local/share/applications`, and **watches them with inotify**: a new or changed file shows up
  without restarting elephant or Walker. Nothing in Walker's or elephant's config needs changing.
- `Exec` is run through `sh -c` with elephant's launch prefix. Elephant runs as a systemd user unit
  on the desktop, so it auto-detects `systemd-run --user --scope` (no uwsm/app2unit there): Walker-started
  apps get their own scope too.
- Elephant's own `window_integration` (focus an open window instead of launching; off by default)
  is not needed: `pvault-desktop` does that itself.

`/opt/pvault/bin` is not on the desktop's login `PATH`, so the install script writes absolute paths into
`Exec`/`TryExec`. The entry also has two actions (Quick picker, Lock now); elephant shows them only
with `show_actions = true` in its `desktopapplications.toml`.

## Install

`scripts/install-desktop-remote.sh` (whenever it builds `pvault-desktop`):

- `~/.local/share/applications/<app id>.desktop` (with `/opt/pvault/bin` and the app id filled in,
  renamed into place so elephant never reads half a file), then `update-desktop-database`.
- `~/.local/share/icons/hicolor/scalable/apps/<app id>.svg` and the three tray icons in
  `…/scalable/status/`. `gtk-update-icon-cache` runs only if that dir already has a cache (a new
  one would go stale when other apps add icons, and hide them).
- The daemon picks the tray up at its next restart (`--start`, or
  `systemctl --user restart pvault-daemon`).

## Troubleshooting

| Symptom | Check |
|---|---|
| No icon in the bar | `journalctl --user -u pvault-daemon \| grep tray`. "no tray host … yet": Quickshell's tray isn't running, the icon appears when it starts. "tray off": `PVAULT_TRAY` or no session bus. `busctl --user list \| grep StatusNotifier` shows the watcher and `org.kde.StatusNotifierItem-<pid>-1`. |
| Icon is a blank square | The host didn't find the themed icon and ignored the pixmap: check `~/.local/share/icons/hicolor/scalable/status/<app id>-tray-*.svg` exist; restart Quickshell. |
| Left click shows nothing | `journalctl --user -u pvault-daemon \| grep "tray panel"`: "not started" says why (no `WAYLAND_DISPLAY`, binary missing). The panel needs `pvault-picker` next to the daemon. |
| Panel on the wrong monitor or not under the icon | The daemon needs `HYPRLAND_INSTANCE_SIGNATURE` (same as the focus); without it the panel goes to the active output's top-right. |
| Click does nothing | The daemon reads the session's variables from the user manager at each click: `systemctl --user show-environment \| grep -E 'WAYLAND_DISPLAY\|HYPRLAND_INSTANCE_SIGNATURE'`; if missing, `systemctl --user import-environment` (Hyprland autostart does it); no daemon restart needed. The journal says "tray: started", "graphical session variables", or why not. |
| A second window opens instead of focusing | `ls -l $XDG_RUNTIME_DIR/pvault/desktop.lock` (the first window holds it); `hyprctl clients \| grep -A3 pvault` should show `class: <app id>`. |
| Not in Walker | `ls ~/.local/share/applications/<app id>.desktop`; `journalctl --user -u elephant \| grep -i pvault` (a parse error is logged there); the `Exec` path must exist (`TryExec`). |
| Window gone after a daemon restart | It was started without `systemd-run` (missing on the PATH-free lookup in `/usr/bin`, `/bin`): install `systemd` tools, or start the window from Walker. |
