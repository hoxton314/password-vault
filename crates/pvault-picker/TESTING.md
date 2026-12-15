# Testing the hotkey fill and the native-messaging host on the desktop

The server has no display, so these steps need the owner at the desktop. Background and config:
`docs/linux-fill.md`. Use a **synthetic** test item ("Fill test", username `fill-user`, password
`Zażółć-gęślą-1!` plus a TOTP seed), never a real login.

## 0. Build and install (on the server, as alice)

The server needs `pkg-config` and `libxkbcommon-dev` to build the picker (add them to
`~/the build-deps script` and run it once with sudo). Then:

```sh
scripts/install-desktop-remote.sh     # builds and copies pvault-daemon, pvault, pvault-picker, pvault-nm-host
ssh desktop systemctl --user restart pvault-daemon
```

The daemon must be built with the fill wiring (see "Wiring" in `docs/linux-fill.md`). Check its
environment has the session variables:

```sh
ssh desktop 'systemctl --user show-environment | grep -cE "^(WAYLAND_DISPLAY|HYPRLAND_INSTANCE_SIGNATURE)="'   # 2
```

## 1. Hyprland config

Add the bind and the permission rules from `docs/linux-fill.md` to the dotfiles, then **restart
Hyprland** (log out and back in; permission rules are not reloaded live).

Check: `hyprctl getoption ecosystem:enforce_permissions` → `int: 1`.

## 2. Picker basics (vault unlocked in pvault-desktop)

1. Open a terminal with `cat > /dev/null` running (so typed text is harmless and invisible), focus it.
2. Press **Super+Ctrl+P**. Expected: an overlay near the top centre, "Type into: com.mitchellh.ghostty
   — …", the search field focused, favourites first.
3. Type `fill`. Expected: "Fill test · fill-user" on top. Arrow keys / Tab move; Esc closes.
4. Close it with Esc. Expected: nothing typed; `pvault`/daemon log shows `fill_cancel`.

## 3. Typing (each needs a YubiKey touch by default)

Use a text editor (e.g. `gnome-text-editor` or a VS Code scratch file) as the target, so the result
is visible; delete it afterwards.

| Do | Expected |
|---|---|
| Super+Ctrl+P, `fill`, **Enter** | The picker shows "Touch your security key to type username and password of “Fill test” into …". Touch → `fill-user`, a Tab, `Zażółć-gęślą-1!` typed. **No Enter.** |
| …, **Ctrl+P** | Only the password, Polish letters correct (your keyboard layout doesn't matter). |
| …, **Ctrl+U** | Only `fill-user`. |
| …, **Ctrl+T** | The current 6-digit code (compare with `pvault otp "Fill test"`). |
| …, **Ctrl+P**, then don't touch the key | After the daemon's timeout: an error in the picker, nothing typed. |
| …, **Ctrl+C** | "Copied. The clipboard clears in 30 s." Paste works; after 30 s the clipboard is empty. `cliphist list` (if used) doesn't show it. |
| Lock the vault (`pvault lock`), Super+Ctrl+P | "The vault is locked. Open Password Vault to unlock it." No master-password field. |

## 4. Target checks (TM-R46)

1. Focus the editor, Super+Ctrl+P, pick with Ctrl+P, and **before touching the key** click another
   window (or, from a terminal: `sleep 3; hyprctl dispatch focuswindow class:kitty` started before the
   hotkey). Touch. Expected: "the window to type into is no longer active; nothing more was typed",
   nothing typed anywhere.
2. Close the target window while the touch prompt is up. Expected: same error.
3. `hyprctl devices | grep -A2 virtual` while a fill is typing (`Ctrl+P` on a long value) shows
   `hl-virtual-keyboard-pvault-daemon`.

## 5. Permission rules

1. `wtype hello` in a terminal (with the deny rule in place). Expected: nothing typed (wtype's device
   `hl-virtual-keyboard-wtype` is denied).
2. Temporarily rename the allow rule's name (e.g. `pvault-daemonX`), restart Hyprland, try a fill.
   Expected: the daemon reports success but nothing appears (denied keyboards fail silently). Put the
   rule back.

## 6. Native-messaging host (no extension yet)

The host can be driven by hand. A synthetic extension id is enough for this test:

```sh
mkdir -p ~/.config/pvault
printf 'allowed_extension_ids = ["%s"]\n' abcdefghijklmnopabcdefghijklmnop > ~/.config/pvault/native-messaging.toml
python3 - <<'EOF'
import json, os, struct, subprocess
p = subprocess.Popen(["/opt/pvault/bin/pvault-nm-host",
                      "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"],
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
def send(m):
    b = json.dumps(m).encode(); p.stdin.write(struct.pack("=I", len(b)) + b); p.stdin.flush()
def recv():
    n = struct.unpack("=I", p.stdout.read(4))[0]; return json.loads(p.stdout.read(n))
send({"type": "hello", "id": 1, "protocol": 1}); print(recv())
send({"type": "status", "id": 2}); print(recv())
input("Lock the screen (Super+L or loginctl lock-session), unlock it, then press Enter…")
print(recv())          # expect {"type":"event","event":"locked","reason":"screen_locked"}
send({"type": "fill", "id": 3}); print(recv())   # not_implemented
EOF
rm ~/.config/pvault/native-messaging.toml
```

Expected: `welcome` with the current state, `status`, the `locked` event right after the screen
locks (TM-R47), and `not_implemented` for `fill`. With the config file removed, the host answers
`origin_not_allowed` and exits.

## 7. The approval overlay (`pvault-picker --prompt-overlay`)

The daemon starts it for every approval of the Secret Service, the ssh-agent and secret releases
to other programs. Vault unlocked; synthetic items only. Watch `journalctl --user -u pvault-daemon -f`
(the line `prompt overlay program=…/pvault-picker` at start; a `prompt overlay off: …` warning
means the daemon has no Wayland session).

| Do | Expected |
|---|---|
| In a terminal: `printf x \| secret-tool store --label='overlay test' pvault-test overlay` | A floating dialog window **centred on the monitor you're using** (not in the vault window), focused: "Touch your security key to allow keyring access", the app (`secret-tool`), the scope sentence, Deny, a countdown. `hyprctl -j clients` lists it with class `<app id>.prompt` (the app id is the profile's `PVAULT_APP_ID`, default `org.example.pvault`), `"floating": true`. The vault window (if open) shows nothing. Clicking anywhere on it doesn't approve. |
| Drag it by its header strip, and with Super+drag | It moves; it can't be resized. |
| Super+Q (or your close binding) on it | `secret-tool` fails (denied), the dialog closes. |
| First approval with a key: the PIN | The dialog switches to "Security key PIN" with the field focused (type at once, no click); after the PIN, the approval again; touch → `secret-tool` returns. |
| Same, but press **Esc** / **Deny** | `secret-tool` fails; the overlay disappears. |
| **Close pvault-desktop**, then `secret-tool lookup pvault-test overlay` | Still works: overlay, touch, value printed. |
| Make a window fullscreen, keep the focus there, then trigger an approval (e.g. from another monitor's terminal with `sleep 3; secret-tool lookup pvault-test overlay`, then focus the fullscreen window) | The dialog shows on the **focused** monitor, centred, above the fullscreen window, with the focus. (Exception: a game holding a pointer lock keeps the focus; the dialog still shows on top.) |
| `ssh -T git@github.com` (key in the vault) | The dialog, centred on the active monitor: "Touch your security key to allow an SSH signature". |
| `pvault get "Fill test" --reveal` from a plain terminal (not the window that unlocked) | The terminal prints its prompt and the dialog shows "release a secret"; touch → value. |
| `pvault lock` while an overlay is up | It disappears at once; the waiting app gets refused. |
| `systemctl --user unset-environment WAYLAND_DISPLAY`, unlock in the window, `secret-tool lookup pvault-test overlay` | The approval shows **in the vault window** with "Shown here because the prompt overlay couldn't open: …no Wayland session yet…". Afterwards `systemctl --user import-environment WAYLAND_DISPLAY`: the next approval opens the prompt window again, with no daemon restart. |

Clean up: delete "overlay test" from the Keyring vault in the app.
