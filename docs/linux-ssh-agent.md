# Linux ssh-agent

The daemon serves the vault's `ssh_key` items as an ssh-agent (D11, TM-R22). Code:
`crates/pvault-daemon/src/ssh_agent/`. Tests: `crates/pvault-daemon/tests/ssh_agent.rs` (real
`ssh-add`, `ssh-keygen -Y sign`, and `ssh` against a throwaway `sshd`).

## What it does

- Socket: `$XDG_RUNTIME_DIR/pvault/ssh-agent.sock`, mode 0600 in a 0700 directory. Only our own uid
  may connect (`SO_PEERCRED`). Messages over 256 KiB, or of length 0, close the connection.
- Limits (P3B-16): at most 64 connections at once and 8 per peer process; a connection that sends
  nothing for 5 minutes is closed, and a message body must arrive within 10 s of its length. ssh
  opens a fresh connection per login or forwarded request, so this doesn't affect it. Any program
  running as you can still open many connections from many processes and stall the agent: that is
  a local denial of service only (it could also just kill the daemon).
- Lists the exposed keys (`agent.expose`) and signs with them. Keys: Ed25519 and ECDSA
  (P-256/384/521), and RSA from 2048 bits (signed with SHA-256 or SHA-512, never SHA-1). `sk-*` keys
  are not served (data-model §14).
- The stored key may have its own passphrase (`openssh-key-v1` with bcrypt-pbkdf + aes256-ctr); the
  item's `passphrase` decrypts it.
- Refuses adding, removing and locking keys: keys come from the vault only.
- Says why it refused (D123): `ssh` itself only says "agent refused operation", so the daemon shows a
  notification with the reason (nobody approved it in time, the key isn't allowed on a forwarded
  connection, a key can't be used). Not for your own Deny; the same line at most every 2 minutes.
- Every signature needs an approval with a YubiKey touch (D46). In a build whose policy says
  `PVAULT_POLICY_APPROVAL=touch_or_biometric` (the default is `touch`), an account with a security key
  can use a fingerprint through `fprintd` instead (D114, `docs/spec/fingerprint.md`); the prompt says
  so when the reader works. Per key (`agent.confirm`):
  - `each_use` (default): approve every signature. The private key is decrypted for one signature
    and wiped at once.
  - `per_session` ("once per unlock"): approve once; the decrypted key stays in memory until the
    vault locks.
- While the vault is locked, a request waits up to 30 s for an unlock. The agent never asks for an
  unlock itself (TM-R21). After 30 s: an empty key list, or a failed signature.

## Where the prompt appears

In a small dialog, **a floating window centred on the active monitor** (the one with keyboard
focus), above other windows including a fullscreen one, not in the vault window. It is a normal,
draggable window (app id `<app id>.prompt`, the app id being the profile's `PVAULT_APP_ID`); Hyprland floats and centres it by itself. The
daemon starts it (`pvault-picker --prompt-overlay`) for the approval and closes it shortly after;
the vault window doesn't have to be open, only the vault unlocked. If the YubiKey wants its PIN,
the dialog asks for it (the field has the focus), then shows the approval again: touch the key. A
click never approves; Deny, Esc or closing the window (Super+Q) refuses. If the dialog can't open (no Wayland session in the daemon's
environment, or it crashed), the approval shows in the vault window with a line saying why; with
neither, the signature is refused.

## What the prompt shows (TM-R22)

- The key's name and `SHA256:` fingerprint.
- The requesting process: executable, command line and parent (from `/proc`). Any program running
  as you can fake this; the YubiKey touch is the real check (TM-R40).
- What the signature is for:
  - **Login**: the server, then the user. OpenSSH 8.9+ binds each agent connection to the session
    (`session-bind@openssh.com`), so the agent knows the server's host key. The prompt reads e.g.
    `log in to the host with key SHA256:… (~/.ssh/known_hosts says "github.com") as user "git"`.
    - **The host key fingerprint is the trustworthy part.** The names are what the known_hosts
      files say about that key (P3B-10): any program running as you can edit
      `~/.ssh/known_hosts` and give GitHub's key the name of a harmless host. Names from
      `/etc/ssh/ssh_known_hosts` (root-owned) are shown apart, as "system known_hosts says …", and
      the prompt notes when the two files disagree. If a fingerprint you know matters, check it.
    - Hashed entries show as "hashed known_hosts entry".
    - The user name is the requester's text: it comes last, in quotes, with `"` and `\` escaped
      and runs of spaces collapsed, so it can't close the quote and spell a fake destination
      (P3B-9).
    - A login on an unbound connection is refused (older or non-OpenSSH clients).
  - **SSH signature** (`ssh-keygen -Y sign`, git commit signing): the namespace, e.g. `git`.
  - Anything else is refused.
- Text from the requester (user name, namespace, command line) is cleaned of control, bidi and
  format characters, and the user name and namespace are quoted and escaped, but it is still the
  requester's text.
- Approvals are serialised with the Secret Service and fill: one touch prompt at a time
  (`bridge::approval_gate`, P3B-8).

## Agent forwarding

`ssh -A` lets the remote host use your keys while you are connected. A forwarded request is refused
unless the key has `agent.allow_forwarded` (default off). When allowed, the prompt says the request
came through a forwarded agent and names the host it was forwarded to.

## Pointing ssh at it (the desktop)

Checked 2026-11-15 (read-only): the desktop runs no ssh-agent. `SSH_AUTH_SOCK` is unset in Hyprland's
environment and in the systemd user manager; `gcr-ssh-agent` and `ssh-agent.socket` are disabled;
`~/.ssh/config` has no `IdentityAgent`; ssh uses key files in `~/.ssh` directly (8 Ed25519, 2 RSA).
`known_hosts` is not hashed, so prompts can name hosts. Greetd starts Hyprland directly (no uwsm), so
`environment.d` does not reach Hyprland's apps. Set it in three places:

1. `~/.ssh/config`, at the end:
   ```
   Host *
       IdentityAgent ${XDG_RUNTIME_DIR}/pvault/ssh-agent.sock
   ```
   This covers `ssh`, `scp` and git over ssh, whatever the environment.
2. Hyprland's config (the dotfiles' Lua config, or `env =` in hyprland.conf):
   `SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/pvault/ssh-agent.sock`. Needed by `ssh-add` and
   `ssh-keygen -Y sign` (git commit signing), which only read `SSH_AUTH_SOCK`.
3. `~/.config/environment.d/50-pvault-ssh.conf` with
   `SSH_AUTH_SOCK=${XDG_RUNTIME_DIR}/pvault/ssh-agent.sock`, for systemd user services.

Then import each key into a `ssh_key` item and delete the file. Remote coding agents on the desktop run as alice and will reach the agent too;
each signature still needs your touch.
