# Paste on Linux (D72)

Pastes move text, images and files between your own devices, end-to-end encrypted. On Linux the
daemon does all of it: it holds the paste socket and the list (in RAM, dropped when the vault locks),
shows notifications, and runs auto-copy and clipboard sync. The CLI, the window, the tray panel and
the paired browser extension all go through the daemon. Spec: `docs/spec/paste.md`.

## Hotkey: send the clipboard (P12)

Bind `pvault paste send --clipboard` in Hyprland. The daemon reads the clipboard (text, else a PNG),
sends it with your default lifetime and target, and shows a short toast ("Sent to all devices"). The
toast never shows the content. With the classic Hyprland config:

```
bind = SUPER SHIFT, V, exec, pvault paste send --clipboard
```

With the Lua config (Hyprland 0.57, as on the desktop), add the same key and command to the dotfiles' bind
list in its own syntax. Use the full path to `pvault` if it isn't on the session's `PATH`.

A text that equals a vault secret is marked Secret automatically (one-time, 10 minutes). A password
the vault doesn't hold, or one inside a longer text, isn't detected. Use `--secret` for those.

## The CLI

```
pvault paste send [TEXT|-] [--file PATH] [--clipboard] [--to DEVICE] [--expire 10m|1h|1d|7d|30d|never]
                  [--once] [--secret] [--pin] [--title T]
pvault paste ls [--all]          # newest 20; Secret pastes show as ••••••
pvault paste show ID [--reveal]  # a Secret paste only with --reveal
pvault paste copy ID             # Secret copies are cleared after 30 s
pvault paste take ID             # a one-time paste: gone from your other devices
pvault paste save ID PATH
pvault paste pin|unpin|keep ID
pvault paste expire ID 1h
pvault paste rm ID…
pvault paste sync on|off|pause 1h
```

`ID` is the paste id or a unique start of it (4 or more characters). A Secret paste's content goes
to a `pvault` run only after the YubiKey touch (it isn't the connection that unlocked).

## Settings (per device, all off by default)

| Setting | What it does |
|---|---|
| Notifications | A notification for a paste from another device that is for all devices or for this one: "Paste from the desktop · text, 1.2 KB", "Secret paste from …", "One-time paste from …". Never the content, a file name, a title or a link. Actions: Copy, Open. None for pastes that arrived while the vault was locked. |
| Auto-copy | A text or image paste that arrives while the vault is unlocked goes onto the clipboard (marked sensitive; Secret ones cleared after 30 s). Never files, never what arrived while locked, and a one-time paste only when it was sent to this device. |
| Clipboard sync | Everything you copy on this computer while the vault is unlocked is sent, encrypted, to your devices and kept for the sync lifetime (default 7 days). Copies made by Password Vault, copies marked by a password manager, and texts that match a vault secret are sent as Secret pastes that live 2 minutes. Never while locked, never what was copied while locked. At most 30 sends a minute; images up to 25 MiB. |

Turning auto-copy or clipboard sync on from anything but the window that unlocked the vault asks for
the master password. `pvault paste sync pause 1h` pauses sync (it never outlives the daemon);
`pvault paste sync off` turns it off. The settings are stored in `~/.local/share/pvault/paste-settings`,
tagged under the unlock key: an edited file reads as the defaults.

## When pastes stop

- **"Pastes need a reset"**: the account's paste key is sealed to an older account key. Pastes stay
  off until you reset them in the window (this deletes every paste on the server).
- **Rollback alert**: the server served an older paste key than this device saw. You get the same
  alert as for a vault rollback, but the vault stays unlocked; pastes stay off until a reset.
