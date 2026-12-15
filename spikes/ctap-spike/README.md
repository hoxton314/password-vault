# ctap-spike: raw CTAP2 to the owner's YubiKeys (client-platforms OPEN B-3)

Throwaway crate (outside the workspace, own `Cargo.lock`). It runs the Linux client's WebAuthn steps
over raw CTAP2 with two libraries and checks each answer with a **local** `webauthn-rs` 0.6.2 relying
party configured like `pvault-server` (never the live server):

- RP ID `vault.example.com`, allowed origins `https://vault.example.com` + `https://linux.pvault.invalid`;
- attested-passkey API: UV required (D52), `direct` attestation, BE refused by the crate;
- trust = the server's own `crates/pvault-server/src/webauthn/yubikey.rs` (compiled in via `#[path]`)
  and its eight pinned DER roots (D58), then the D38 exact-origin check.

The client writes `clientDataJSON` itself (`{type, challenge, origin: "https://linux.pvault.invalid",
crossOrigin: false}`) and sends only its hash. Registration asks for credProtect 3 with
`enforceCredentialProtectionPolicy`, `rk = false` (nothing stays on the key) and UV through the PIN.
The PIN is read from the terminal without echo and never printed.

```
ctap-spike info     [--lib authenticator|libfido2]
ctap-spike register --lib L [--cred-protect 1|2|3] [--out FILE]   # PIN + touch
ctap-spike assert   --lib L <cred file>                            # PIN + touch
ctap-spike touch    --lib L <cred file>                            # touch only (D46 candidate)
  --device /dev/hidrawN  (libfido2; needed with two keys)   --timeout S  (authenticator; default 30)
```

The cred file holds the public credential only (webauthn-rs `AttestedPasskey` JSON). `assert`
updates its counter.

## Build

Features `authenticator` (default) and `libfido2`. The server needs `pkg-config libudev-dev
libfido2-dev libclang-dev` (`~/the build-deps script`). The desktop needs `libfido2` at run time
for a build with the `libfido2` feature (`sudo pacman -S libfido2`).

```
cd spikes/ctap-spike
CARGO_TARGET_DIR=$PVAULT_TARGET_ROOT/ctap-spike/target cargo build --release --locked --features libfido2
scp $CARGO_TARGET_DIR/release/ctap-spike the desktop:pvault-spike/
```

The 2026-11-15 binaries were built before the owner had run the deps script, with no root: the
Debian packages `libfido2-dev`, `libclang1-19`, `libllvm19`, `libclang-common-19-dev` fetched with
`apt-get download` and unpacked (`dpkg-deb -x`) into a scratch dir, a stand-in `pkg-config` script
answering for `libudev`/`libfido2` (linking the installed `libudev.so.1` / `libfido2.so.1`), and
`LIBCLANG_PATH`, `BINDGEN_EXTRA_CLANG_ARGS=-isystem …/clang/19/include`, `OPENSSL_{LIB,INCLUDE}_DIR`.
The result links the same sonames a normal build does (`libfido2.so.1`, `libcrypto.so.3`,
`libudev.so.1`, glibc ≥ 2.34). On the desktop: `ctap-spike` has both backends and needs `libfido2`
installed; `ctap-spike-rs` is the authenticator-only build and runs today.

## Library facts (source review, 2026-11-15)

| | `authenticator` 0.5.0 (Mozilla) | libfido2 1.15/1.16 via `fido2-rs` 0.6.0 + `libfido2-sys` 0.5.1 |
|---|---|---|
| Licence | MPL-2.0 (also `runloop` MPL-2.0) | libfido2 BSD-2-Clause; bindings MIT; OpenSSL Apache-2.0 |
| Last release | 0.5.0, 2025-10-22 | fido2-rs 0.6.0 2026-09-07 (7k downloads); libfido2 maintained by Yubico |
| Linux linking | `libudev` 0.2 → `libudev-sys` (pkg-config, dynamic `libudev.so.1`) | dynamic `libfido2.so.1` (+ OpenSSL, libcbor, libudev); build: pkg-config + **bindgen/libclang** |
| Crates added (normal deps) | ~44, ~25 of them a **second version** of RustCrypto crates `webauthn-rs` already uses (p256 0.13, aes 0.8, sha2 0.10, digest 0.10, …) plus `serde_cbor` (unmaintained, RUSTSEC-2021-0127), `bitflags` 1, `base64` 0.21, `rand` 0.8 | ~11, no duplicates; build deps bindgen/clang-sys/regex |
| Raw clientDataJSON / custom origin | yes: caller passes `client_data_hash`; `origin` field unused for CTAP2 | yes: `set_client_data_hash` |
| credProtect | yes (`credential_protection_policy` + `enforce_…`) | yes (`set_protection`) |
| UV via PIN | yes, PIN asked through a status channel (`PinRequired(Sender<Pin>)`), retried on `InvalidPin(sender, retries)` | yes, PIN passed as an argument; caller re-calls after `FIDO_ERR_PIN_INVALID` |
| PIN hygiene | `Pin` is a plain `String`, `Clone`, not zeroized | `fido2-rs` copies the PIN into a `CString` (not zeroized); libfido2 itself wipes its copies |
| Raw authData | **not kept**: authData and the COSE key are re-encoded from parsed structs; unknown extensions are dropped. Signatures verify only if the round trip is byte-exact | kept (`fido_cred_authdata_raw`, assertion authData as received); attStmt raw CBOR |
| Device list / choose a key | none public (HID `Device` is private); several keys → all blink, the touched one wins | `fido_dev_info_manifest` list, open by path |
| getInfo | via `manage()` interactive mode (parsed `AuthenticatorInfo`) | `fido_dev_get_cbor_info` |
| getPinRetries | not in the public API (only inside `InvalidPin(retries)`) | `fido_dev_get_retry_count` |
| Timeout / cancel | own timeout argument; timeout and "no device" both end as `U2FToken(NotAllowed)` | blocking call, no timeout setter in fido2-rs (the key's own ~30 s `USER_ACTION_TIMEOUT`); `DeviceCancel` |

`ctap-hid-fido2` 3.6.1 (MIT): it hashes the bytes passed as "challenge" itself, so passing the whole
clientDataJSON as the challenge works; has credProtect and PIN; pulls `hidapi` (C, libudev) and both
`ring` and `aws-lc-rs`. Not implemented here: kept as the second fallback.

## Results

### the desktop, key A (`info`, authenticator backend, over ssh, no touch) — 2026-11-15

- AAGUID `2fc0579f-8113-47ea-b116-bb5a8db9202a` = **YubiKey 5 Series with NFC**, MDS firmware 5.4.2,
  on the D58 list (root: Yubico U2F Root CA Serial 457200631).
- getInfo `firmwareVersion` 328707 = **5.4.3**; versions U2F_V2, FIDO_2_0, FIDO_2_1_PRE (no FIDO_2_1).
- extensions `credProtect`, `hmac-secret`; options `rk`, `up`, `clientPin = true` (PIN set),
  `credentialMgmtPreview`; **no `uv`, no `pinUvAuthToken`** (CTAP 2.0 getPinToken path), no `alwaysUv`.
- PIN protocols 2, 1; algorithms ES256, EdDSA; maxCredCountInList 8, maxCredIdLength 128,
  minPINLength 4, transports nfc, usb.

### Ceremonies (owner, at the desktop, 2026-11-15)

Decision: **libfido2 via `fido2-rs`** (client-platforms OPEN B-3 closed); the product code is in
`crates/pvault-native/src/ctap/`.

| | authenticator | libfido2 |
|---|---|---|
| register (key A, key B) | OK; webauthn-rs VERIFIED (UV, BE refused, attestation chain to Yubico U2F Root CA Serial 457200631, AAGUID on the D58 list), credProtect returned 3 | same |
| assert with PIN | OK, VERIFIED, `user_verified=true`, counter grows | same |
| cross-library (assert a credential made by the other library) | OK | OK |
| touch only, credProtect-3 credential | refused: `NoCredentials` | refused: `FIDO_ERR_NO_CREDENTIALS` |
| touch only, credProtect-2 credential (in allowList) | **signs** with UP only | **signs** with UP only |
| one wrong PIN, then the right one | `InvalidPin, retries=7`, then OK | `FIDO_ERR_PIN_INVALID`, retries 7, then OK |
| right PIN, no touch | `KeepaliveCancel` (class Other) | `FIDO_ERR_ACTION_TIMEOUT` |
| unplug while blinking | `IO error 5` (class Other) | `FIDO_ERR_RX` |
| two keys plugged, credential on the other key | `SelectDeviceNotice` (both blink), the touched key answers `NoCredentials` | needs a device path; on the wrong one `FIDO_ERR_NO_CREDENTIALS` |

Key B (`/dev/hidraw0`, pid 0406 "YubiKey FIDO+CCID") is firmware **5.2.7** with **PIN protocol 1 only**;
key A is 5.4.3 with protocols 2 and 1. Both: FIDO_2_0 + FIDO_2_1_PRE, `clientPin` set, no built-in UV,
8 PIN retries, credProtect + hmac-secret, ES256 + EdDSA, maxCredCountInList 8.

Consequences in the product: D46 approvals use a local credProtect-2 **approval key** per security key
(crypto.md §8.4), made after the first PIN approval; with several keys plugged in, the client picks
the touched key before any PIN is sent (touch-to-select is emulated, fido2-rs lacks
`fido_dev_get_touch_begin`). Product hardware check: `cargo run -p pvault-daemon --example ctap-check
--features ctap -- info|run|select`.

## Owner command sequence (the desktop)

All output is non-secret; the PIN prompt does not echo. `tee` keeps a log we can read over ssh.

```
cd ~/pvault-spike
L=log.txt
# key A only
./ctap-spike info 2>&1 | tee -a $L
for lib in authenticator libfido2; do
  ./ctap-spike register --lib $lib --out A-$lib.json 2>&1 | tee -a $L   # PIN, touch
  ./ctap-spike assert   --lib $lib A-$lib.json      2>&1 | tee -a $L   # PIN, touch
  ./ctap-spike touch    --lib $lib A-$lib.json      2>&1 | tee -a $L   # touch only
done
./ctap-spike assert --lib libfido2 A-authenticator.json 2>&1 | tee -a $L   # cross-library
./ctap-spike register --lib libfido2 --cred-protect 2 --out A-cp2.json 2>&1 | tee -a $L
./ctap-spike touch --lib libfido2 A-cp2.json 2>&1 | tee -a $L
./ctap-spike touch --lib authenticator A-cp2.json 2>&1 | tee -a $L
# error surfaces, once per library
./ctap-spike assert --lib authenticator A-authenticator.json 2>&1 | tee -a $L   # 1 wrong PIN, then the right one
./ctap-spike assert --lib libfido2 A-libfido2.json 2>&1 | tee -a $L             # 1 wrong PIN, then the right one
./ctap-spike assert --lib authenticator A-authenticator.json 2>&1 | tee -a $L   # right PIN, do NOT touch (wait)
./ctap-spike assert --lib libfido2 A-libfido2.json 2>&1 | tee -a $L             # right PIN, do NOT touch (wait)
./ctap-spike assert --lib authenticator A-authenticator.json 2>&1 | tee -a $L   # right PIN, UNPLUG while blinking
./ctap-spike assert --lib libfido2 A-libfido2.json 2>&1 | tee -a $L             # right PIN, UNPLUG while blinking
# key B only: same first block with B- file names
# both keys plugged
./ctap-spike info 2>&1 | tee -a $L                                   # authenticator: touch one key to pick it
./ctap-spike assert --lib authenticator A-authenticator.json 2>&1 | tee -a $L
./ctap-spike assert --lib libfido2 --device /dev/hidrawN A-libfido2.json 2>&1 | tee -a $L  # N from info
```

Until `sudo pacman -S libfido2` is done, only the authenticator lines work, with `./ctap-spike-rs`.

Not tested on purpose: "PIN blocked" (8 wrong PINs, then only a reset, which wipes every FIDO
credential on the key) and "PIN not set" (needs a reset). Their surfaces come from the source:
authenticator `PinError::PinBlocked` / `PinError::PinNotSet` (also as status `PinUvError(...)`),
libfido2 `FIDO_ERR_PIN_BLOCKED` (0x32) / `FIDO_ERR_PIN_NOT_SET` (0x35).
