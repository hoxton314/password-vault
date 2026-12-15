# Phase 9 security reviews: the Windows desktop app

Two fresh, read-only reviewers, 2026-11-17, worktrees at `65e1ac0` (`phase9-windows`). They read the
code, not summaries. Reviewer A: the local attack surface (named-pipe IPC, hardening, session window,
`--stop`, autostart, window launch, clipboard, kit file, console, native-messaging registration, the
Windows HTTPS transport) and whether the shared-crate changes alter Linux. Reviewer B: device keys,
quick unlock and ceremonies (PCP TPM keys, DPAPI, `webauthn.dll`, the new daemon seams, the core/server
Windows origin). Attackers considered: another local user; same-user code at medium, low integrity
and in an AppContainer; someone with the user's Windows login but not the master password; a
squatting process before the daemon starts.

Neither found a Critical or High issue. Every finding below was fixed in `c9609a1` unless marked.
Nothing here has run on Windows yet: Win32 behaviour is argued from code and Microsoft's docs, and
the "needs a Windows run" list is in internal development note.

## Reviewer A (local surfaces)

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| P9A-1 | Medium | One failed private copy set `toolkit_only` for the rest of the window's life; every later password went through iced's clipboard (plain `CF_UNICODETEXT`, no history/cloud exclusion). Proof test `p9a_one_failure_does_not_downgrade_later_copies`. | Windows never falls back for a secret: 4 tries over ~3 s, then a Danger toast and nothing copied; not sticky (`NoFallback`, `crates/pvault-desktop/src/clipboard.rs`). **The same sticky downgrade exists on Linux** (to the clipboard path without the clipboard-manager hint); left unchanged for the Linux owners, reported to the project orchestrator. |
| P9A-2 | Medium | The pipe client checked only the server's user SID. Low-IL or sandboxed code of the same user that creates `\\.\pipe\pvault-<SID>-daemon` first (logon race, after `--stop`, after a crash) would be accepted and could collect the master password. | `crates/pvault-win/src/peer.rs` + `token.rs`: the server must have integrity ≥ min(ours, medium), not be an AppContainer, not have a restricted token, and, in the installed layout, be exactly the `pvault-winsvc.exe` next to the client. winsvc reports a squatted name (log + tray balloon, exit 3). Whether low-IL code can create the name at all needs a Windows run. |
| P9A-3 | Low | The CLI's `--kit-file` and saved attachments inherited the folder ACL (other local accounts could read a kit written to `C:\Temp`). | Both use `pvault_win::private_file::create_new` (protected DACL, the user's SID only). |
| P9A-4 | Low | Only winsvc hardened itself: the desktop (master password, revealed secrets) used default WER and the default DLL search order. | `harden_process(false)` first in desktop, CLI and nm-host. |
| P9A-5 | Info | The `--socket` override accepted UNC pipe names (SMB/NTLM to another host). | `peer::is_local_pipe_name` requires `\\.\pipe\`. |
| P9A-6 | Info | `--stop`'s named event is opened if it already exists, and the session window takes `WM_CLOSE` from any equal-integrity process. | Not changed: both only stop the daemon, which locks first (fails safe, DoS only). |
| P9A-7 | Info | `boot_id()` fell back to all zeros if `getrandom` failed. | Start is refused instead. |

## Reviewer B (keys, unlock, ceremonies)

| ID | Sev | Finding | Resolution |
|---|---|---|---|
| P9B-1 | Medium | The quick-unlock record (`%LOCALAPPDATA%\PasswordVault\run\`) and its PCP key survived logoff and reboot (Linux keeps the record on tmpfs). Someone with the user's Windows login could take the record and guess the PIN against the TPM directly, outside the daemon's 5-strike rule. | Deleted, with the PCP key, synchronously at logoff / end of session (`parts::forget_quick_unlock`); stale records are still deleted at start. A power cut leaves them until the next start. crypto.md §20 row. |
| P9B-2 | Medium | D60's "32 tries then one per 2 h" doesn't hold on Windows: Windows provisions the TPM to forget one failure every 10 minutes, and keeps the owner auth that lets an administrator reset the lockout. A 4-digit PIN falls in weeks. | **Windows quick-unlock PIN ≥ 6 characters** (SPEC-DEVIATION, owner to confirm; Linux keeps D60's 4). Docs corrected. Note for Linux: the desktop's fTPM is also provisioned by its Windows install, so the Linux 2 h figure should be re-measured (`tpm2_getcap properties-variable`). |
| P9B-3 | Low | When the daemon gave up (deny, timeout, requester gone), Windows' WebAuthn dialog stayed open; a later touch was thrown away but the user couldn't tell which request the dialog belonged to. | New `SecurityKeys::cancel()` (default no-op) driven by a `CancelOnDrop` guard in `backend/ceremony.rs`; Windows calls `WebAuthNCancelCurrentOperation` on the ceremony's cancellation id. |
| P9B-4 | Info | A full-size reference was formed over a possibly smaller-version `webauthn.dll` result; the DPAPI doc line suggested it for keys at rest. | Version-checked unaligned field reads; DPAPI documented as never for `KEK` or keys at rest (D3, crypto §8.3), still unused. |

Reviewer B also confirmed: PCP keys are per-user, non-exportable and silent; a swapped signing key or
reference file is caught (name bound to the device id, public key compared, signature verified);
every server ceremony requires UV (D52), credProtect 3 is required and re-checked in authData, direct
attestation (D58); `clientDataJSON` is byte-identical to Linux apart from the label; with
approval-key creation off, every Windows approval is a UV assertion on one of the account's own
credentials, which is a correct D46 approval; `platform_collects_pin` only skips the daemon's own
PIN prompt (Windows' secure dialog takes the PIN); Linux paths are unchanged when the new seams are
at their defaults; the Windows origin label gives a client nothing a `linux` client doesn't have.
