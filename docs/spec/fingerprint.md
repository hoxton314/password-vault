# Fingerprint on Linux (fprintd)

Status: **agreed** (D114, owner 2026-12-22). Implements the fprintd half of D46 / TM-R40 and option 11
of `install-policy.md`; changes D66 for paired passkeys. Linux only. Lines marked *choice* are points
the decision left open, settled here and confirmed by the owner (2026-12-22).

## 1. When a fingerprint counts

A fingerprint is accepted only when **all** hold, checked for every prompt:

1. the account is **keyed** (it has at least one security key). On a keyless account the PIN through the
   TPM is the factor, and fprintd is never enough (install-policy option 11);
2. the effective `approval` (option 11: compiled profile, account policy, server) is
   `touch_or_biometric`. *Choice:* the same option gates the passkey use (§3), so one switch says
   whether this installation trusts fprintd at all;
3. fprintd is on the **system** bus, has a default reader, and has a finger enrolled for this user.

Where any fails, the prompt is exactly the one without fingerprints. Nothing is remembered, and no
fingerprint data reaches the daemon: fprintd answers match or no match.

## 2. Approvals (D46)

Everything that waits for a key touch (Secret Service, ssh-agent, secret release to a non-owner
connection, hotkey fill, D116 copies) waits for a touch **or** a match. The first one wins and the other
is cancelled. A Paste release counts as such a release. *Choice:* pairing a browser stays touch-only: it gives
lasting access, not one use. A match:

- counts only for a prompt that is **on screen**: the reader starts once the overlay or the owner's
  window confirmed showing that prompt (`PromptShown`; the connection that asks for the secret can't), and
  0.6 s later, so a finger left over from the prompt before isn't an answer. A prompt queued behind
  another one never has the reader, whatever happens to the one in front;
- approves only the prompt that was open when the verification **started**; content that grew meanwhile
  (D62 batches) is covered as for a touch: what the UI had confirmed showing at the moment of the match;
- makes no approval key and changes no counter;
- needs no security key plugged in. The "insert your security key" state offers the reader too.

## 3. Passkeys, paired (changes D66)

`verify_user` for a passkey accepts a match beside the quick-unlock PIN: the prompt shows the PIN field
and, when §1 holds, says that the fingerprint reader works too. A match sets UV. It doesn't touch the PIN
record or its wrong-PIN count. The other uses of `verify_user` (ID numbers, form-fill §11.3; card
numbers, §12.5) keep the PIN: *choice*, D114 names passkeys only. A D24 item still asks for the MP.

## 4. Talking to fprintd

- `net.reactivated.Fprint` on the system bus: `Manager.GetDefaultDevice`, `Device.ListEnrolledFingers("")`,
  `Claim("")`, `VerifyStart("any")`, the `VerifyStatus(s, b)` signal, `VerifyStop`, `Release`. The empty user
  name is the caller; the daemon never names another user.
- **Who answers:** before the claim the daemon resolves the name's unique owner and requires that its
  Unix user is **0** (`GetConnectionUnixUser`). Every call goes to that unique name, and only
  `VerifyStatus` signals sent by it on the claimed device's path count. The session bus is never used,
  so a same-uid process can't answer.
- Results: `verify-match` with `done` = match. `verify-no-match` = a failed try; **3** failed tries end the
  fingerprint for this prompt (the key and the PIN stay). `verify-retry-scan`, `verify-swipe-too-short`,
  `verify-finger-not-centered`, `verify-remove-and-retry` = scan again, not a try. Anything else
  (`verify-disconnected`, `verify-unknown-error`, unknown words, the service going away) ends it for this
  prompt. Nothing but `verify-match` approves.
- The device is claimed only while a prompt that may use it is open, and always released (also on
  cancel, lock and timeout). `AlreadyInUse` (a login or `sudo` is using it): the prompt goes on without it.
- fprintd's calls are bounded by the prompt's own timeout; a hanging fprintd never delays the touch or
  the PIN.

## 5. What it is worth (threat model)

- A same-uid process can't inject a match: it can't own the system-bus name, and one claim exists at a
  time, so a finger given to another program's prompt isn't counted here. It can still put up its own
  prompt and ask for a finger for its own claim, as with a key touch.
- **Weaker than a key:** anyone whose finger is enrolled for this Linux user approves. Enrolling needs
  the login password (polkit `net.reactivated.fprint.device.enroll`), so the login password becomes
  worth an approval; a key touch isn't reachable that way. fprintd says nothing about spoof
  resistance. This is why Strict (`touch`) stays the default.
- Root can fake it; root is outside TM-R40 already.
