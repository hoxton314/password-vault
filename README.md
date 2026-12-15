# Password Vault

A self-hosted, zero-knowledge password manager. Your server stores only ciphertext. Every client decrypts
locally, and all of them share one Rust core.

- **One core** (`crates/pvault-core`) holds the cryptography, the vault model, URL matching, TOTP,
  form-fill classification, Paste and vault health. The server, the desktop apps, the browser extension
  (through WASM) and the iOS and Android apps (through UniFFI) all use it.
- **Server:** a single Rust binary (axum + SQLite). It is meant to sit behind your own TLS reverse proxy,
  reachable only over a private network.
- **Clients:**
  - a Linux desktop app with a background daemon, tray, quick picker, Secret Service keyring and SSH agent;
  - a Windows build of the desktop app;
  - an Edge/Chromium extension;
  - a read-only web viewer;
  - native iOS/iPadOS and Android apps.

Licensed under the [GNU GPL v3.0 or later](LICENSE).

> **Status.** This is the source tree **before the first tagged release**: `v0.1.0` will follow the
> maintainer's remaining checks. There is nothing to download yet; self-hosters build from source.
> The first release covers the **Linux desktop app**, the **browser extension** and the **server**.
> The **Android**, **iOS** and **Windows** clients are in the tree but **experimental**. Read
> [Status](#status) before you rely on it.
>
> **No independent human cryptographer has reviewed this project yet.** The security review so far
> consists of two AI-assisted audits. See [Security review](#security-review): if you are a security
> expert, your review of the design and the code is wanted.

## Screenshots

Every client follows the account's theme: **Graphite** (the default), **Signal** or **Kreatura**. You
choose it once, in the desktop app, the extension or a phone app, and the other surfaces follow.

### Browser extension: popup

Real captures from the extension's Playwright suite, using a synthetic vault.

| Graphite | Signal | Kreatura |
|:---:|:---:|:---:|
| ![Extension popup, Graphite](docs/screenshots/extension-popup-graphite.png) | ![Extension popup, Signal](docs/screenshots/extension-popup-signal.png) | ![Extension popup, Kreatura](docs/screenshots/extension-popup-kreatura.png) |

### Browser extension: in-page suggestions on a login form

Real captures from a synthetic test page.

| Graphite | Signal | Kreatura |
|:---:|:---:|:---:|
| ![In-page suggestions, Graphite](docs/screenshots/extension-inline-graphite.png) | ![In-page suggestions, Signal](docs/screenshots/extension-inline-signal.png) | ![In-page suggestions, Kreatura](docs/screenshots/extension-inline-kreatura.png) |

### Web viewer

Real captures of the read-only web viewer, signed in to a synthetic account.

**Graphite**

![Web viewer, Graphite](docs/screenshots/viewer-list-graphite.png)

<details>
<summary><b>Signal</b> and <b>Kreatura</b></summary>

![Web viewer, Signal](docs/screenshots/viewer-list-signal.png)

![Web viewer, Kreatura](docs/screenshots/viewer-list-kreatura.png)

</details>

### Security-key ceremony page

The page where a phone app hands the security-key step over to the browser. Real captures:

| Graphite | Signal | Kreatura |
|:---:|:---:|:---:|
| ![Ceremony page, Graphite](docs/screenshots/ceremony-graphite.png) | ![Ceremony page, Signal](docs/screenshots/ceremony-signal.png) | ![Ceremony page, Kreatura](docs/screenshots/ceremony-kreatura.png) |

### Desktop, iPhone and Android (design mockups)

> These images are **design mockups**, rendered from the design boards the apps were built from. They are
> **not** captures of the running apps: the desktop app needs a real session and display, and the mobile
> apps have had no device runs yet. The apps follow these designs, but details differ.

**Desktop app: items**

| Graphite | Signal | Kreatura |
|:---:|:---:|:---:|
| ![Desktop items mockup, Graphite](docs/screenshots/mock-desktop-items-graphite.png) | ![Desktop items mockup, Signal](docs/screenshots/mock-desktop-items-signal.png) | ![Desktop items mockup, Kreatura](docs/screenshots/mock-desktop-items-kreatura.png) |

**Desktop: quick picker, which types into the focused window**

| Graphite | Signal | Kreatura |
|:---:|:---:|:---:|
| ![Quick picker mockup, Graphite](docs/screenshots/mock-desktop-picker-graphite.png) | ![Quick picker mockup, Signal](docs/screenshots/mock-desktop-picker-signal.png) | ![Quick picker mockup, Kreatura](docs/screenshots/mock-desktop-picker-kreatura.png) |

**iPhone and Android**

| | Graphite | Signal | Kreatura |
|---|:---:|:---:|:---:|
| iPhone | ![iPhone mockup, Graphite](docs/screenshots/mock-iphone-graphite.png) | ![iPhone mockup, Signal](docs/screenshots/mock-iphone-signal.png) | ![iPhone mockup, Kreatura](docs/screenshots/mock-iphone-kreatura.png) |
| Android | ![Android mockup, Graphite](docs/screenshots/mock-android-graphite.png) | ![Android mockup, Signal](docs/screenshots/mock-android-signal.png) | ![Android mockup, Kreatura](docs/screenshots/mock-android-kreatura.png) |

## Features

**Vault**
- Item types: logins, secure notes, payment cards, identities, SSH keys and keyring secrets.
- Encrypted attachments.
- One-time codes: TOTP (SHA-1/256/512, 6 or 8 digits, custom period) and HOTP. The Android app can scan
  QR codes.
- Password generator.
- Import from Edge CSV and Apple Passwords CSV, and from an existing Secret Service keyring.
- Item icons. The extension captures site icons from the browser's own cache and stores them encrypted
  in the item, so the server never fetches them.

**Filling**
- **Form fill that reads the visible labels.** The extension classifies fields by what the page actually
  shows, not just by `name`/`autocomplete` attributes. It fills only visible fields and guards against
  clickjacking.
- You can teach it a field it got wrong.
- It fills identities and addresses, and payment cards. Every card fill asks you to confirm.
- Each item URL has a match mode: exact host, host + port, registrable domain, URL prefix, regular
  expression, or never.
- Save and update prompts in the browser.
- **Passkeys:** in the extension, as an iOS AutoFill credential provider, and as an Android Credential
  Manager provider.
- **Linux quick picker:** a hotkey opens a search window that types the username, password or code into
  the focused app through a Wayland virtual keyboard. It currently targets Hyprland.
- **Android** AutofillService with inline suggestions. **iOS** AutoFill for passwords, passkeys and
  one-time codes.

**Desktop integration (Linux)**
- The daemon implements the freedesktop **Secret Service** API, so it can replace gnome-keyring for
  applications that store secrets. Each device gets its own keyring vault, plus a shared one.
- **SSH agent.** Each use of a key needs approval: a fingerprint or a security-key touch.
- Tray icon with a quick-use panel.
- Quick-unlock PIN sealed in the TPM.

**Hygiene**
- **Rotation queue and vault health:**
  - reports on reused and weak passwords;
  - checks for known breaches through a k-anonymity proxy on your own server, so only a hash prefix
    leaves the client.

  Available in the desktop app and the extension.
- Vault key rotation: light, full, or full including attachments, plus a "full compromise" response.

**Paste**
- An end-to-end encrypted clipboard for text, images and files, shared across your own devices and
  delivered live over a WebSocket.
- Pastes marked Secret stay masked until you reveal them.
- Pastes expire after 7 days by default.
- Files can be up to 100 MiB by default.
- Available in the Linux daemon, CLI and desktop app, the extension, and the web viewer.

**Devices and keys**
- Each device has its own key, kept in hardware where available: Secure Enclave, Android Keystore, or a
  TPM on Linux and Windows. An Ed25519 software key is the fallback, and `pvault device upgrade-key`
  moves a device onto its TPM later.
- **Security keys** (FIDO2/WebAuthn) are a second factor in three places: enrolling a device,
  step-up actions, and every web viewer sign-in.
  - User verification (PIN) is required.
  - At least two keys are registered.
  - Allowed models come from an AAGUID allowlist, currently the YubiKey 5 series.
- **Recovery kit:** a printable random recovery key, as text and QR. Recovery has a 24-hour waiting
  period that any enrolled device can cancel.

**Themes:** Graphite, Signal and Kreatura, stored on the account and followed by every client.

There is deliberately **no offline mode**. Secrets live only in memory while the vault is unlocked, and
unlocking needs the server.

## Security model

Full details: [docs/spec/crypto.md](docs/spec/crypto.md) and
[docs/spec/threat-model.md](docs/spec/threat-model.md).

**The server cannot see:**
- item contents, titles, usernames or URLs;
- attachment and paste contents;
- your master password, or any key that decrypts the vault.

**The server can see** (metadata):
- item and vault ids, item types and revisions;
- sizes, which are padded to 256-byte buckets;
- timestamps, and which device uploaded what;
- device names and security-key nicknames;
- breach-check hash prefixes;
- paste metadata, and which devices are online.

**Primitives.** There is no home-made cryptography. Everything uses published constructions, implemented
by RustCrypto-family crates, in one fixed suite with no algorithm negotiation.

| Purpose | Construction |
|---|---|
| Master password → master key | Argon2id (64 MiB, t=3, p=1 by default; clients accept nothing weaker) |
| Key separation | HKDF-SHA256 (master key → authentication key + key-encryption key) |
| Item encryption and key wrapping | XChaCha20-Poly1305 |
| Attachments and paste files | STREAM construction over XChaCha20-Poly1305 |
| Vault-key grants | HPKE (RFC 9180) with X-Wing (ML-KEM-768 + X25519), a post-quantum hybrid |
| Signed manifests | Ed25519 (strict verification) |
| Hardware device keys | ECDSA P-256 |

- **Authentication** uses a key derived from the master password, never the password itself. The server
  stores only an Argon2id hash of that key. The spec compares this design with OPAQUE.
- **Per-item keys:** every item has its own key, wrapped by the vault key.
- **Bound ciphertext:** the associated data ties each ciphertext to its ids, type and revision.
- **Rollback detection:** signed manifests and per-device high-water marks let clients notice a server
  that serves stale data.

**Known limits:**
- **No server-side pepper.** Someone who steals a server backup can guess master passwords offline, at one
  Argon2id per guess. Two things mitigate this:
  - a required master-password strength of at least 80 bits;
  - `age` encryption of every backup copy that leaves the server.
- **The web viewer trusts the server for its code**, so it can't protect you from a malicious server. The
  native apps and the extension don't share this weakness.
- **Pre-1.0 PQ crates.** The `x-wing` and `ml-kem` crates are pre-1.0 and unaudited. X-Wing is a hybrid,
  so it is at least as strong as X25519.
- **No independent human review.** See [Security review](#security-review).

## Security review

What has been done, and what has not:

- **Two AI-assisted security audits** of the code and the design have been run on this project. Their
  confirmed findings were fixed. The second audit confirmed nine findings (one medium, eight low), all
  fixed, each with a regression test; it listed five more items as needing validation outside the
  source code, and two reported items were rejected.
- **No independent human cryptographer or security professional has reviewed the design or the code.**
  An AI-assisted audit is not a substitute for that. Treat the project accordingly, and decide for
  yourself what you store in it.
- The reviews that were made during development are kept in [`docs/spec/review/`](docs/spec/review/).

**If you are a security expert, please review it.** The places to start:

- the threat model: [docs/spec/threat-model.md](docs/spec/threat-model.md);
- the cryptographic design: [docs/spec/crypto.md](docs/spec/crypto.md);
- the API and the data model: [docs/spec/api.md](docs/spec/api.md),
  [docs/spec/data-model.md](docs/spec/data-model.md);
- the rest of the specification: [`docs/spec/`](docs/spec/README.md);
- the code that implements it: `crates/pvault-core` (all cryptography, matching and vault logic live
  there; the clients don't reimplement it) and `crates/pvault-server`.

Design criticism is as welcome as bug reports. Report a vulnerability privately, as described in
[SECURITY.md](SECURITY.md); for everything else, open an issue.

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    D["Desktop app + daemon<br/>(Linux, Windows)"]
    E["Browser extension<br/>(core as WASM)"]
    W["Web viewer<br/>(read-only, WASM)"]
    M["iOS / Android apps<br/>(core via UniFFI)"]
  end
  C(["pvault-core<br/>crypto, vault model, matching"])
  D --- C
  E --- C
  W --- C
  M --- C
  D & E & W & M -- "HTTPS over a private network<br/>(ciphertext only)" --> P["Your TLS reverse proxy"]
  P -- unix socket --> S["pvault-server<br/>(axum + SQLite)"]
  E <-. "native messaging<br/>(optional pairing)" .-> D
```

| Path | What |
|---|---|
| `crates/pvault-core` | Cryptography, vault model, URL matching, TOTP, importers, form-fill classifier, Paste, rotation and health, API client |
| `crates/pvault-server` | API server; also serves the web viewer and the ceremony page |
| `crates/pvault-cli` | The `pvault` command-line client (talks to the daemon) |
| `crates/pvault-daemon` | Linux session daemon: Secret Service, SSH agent, tray, fill, native messaging, Paste |
| `crates/pvault-desktop` | Desktop app window (iced) |
| `crates/pvault-ui` | Shared iced design system: tokens, fonts, the three themes |
| `crates/pvault-picker` | Hotkey quick picker and approval prompt windows |
| `crates/pvault-native` | Native client plumbing: HTTPS transport, IPC, TPM, CTAP; test harnesses |
| `crates/pvault-nm-host` | Native-messaging bridge between the extension and the daemon |
| `crates/pvault-wasm` | WASM bindings for the extension and the web viewer |
| `crates/pvault-ffi` | UniFFI bindings for Swift and Kotlin |
| `crates/pvault-win`, `crates/pvault-winsvc` | Windows platform code and background process |
| `crates/pvault-admin`, `crates/pvault-whois` | Host-side helpers for deployment and the network identity check |
| `extension/` | Edge/Chromium extension (Manifest V3, TypeScript) |
| `web/viewer`, `web/ceremony` | Read-only web viewer; security-key ceremony page for the mobile apps |
| `web/shared` | Design tokens, fonts and build helpers shared by the web pages |
| `apps/ios`, `apps/android` | SwiftUI app with AutoFill extension; Kotlin/Compose app |
| `deploy/` | Container image, setup, backup, restore and verification scripts |
| `docs/` | Plan and decisions, self-hosting guide, platform notes; specifications in [`docs/spec/`](docs/spec/README.md) |
| `design/` | Theme definitions (`themes.json`, `tokens.css`) and the mark |

## Building from source

You need Rust **1.100.0**, which `rust-toolchain.toml` selects for you, and Node.js 20 for the web
parts.

On Debian or Ubuntu, the workspace needs these system packages: `pkg-config`, `libxkbcommon-dev`,
`libfido2-dev`, `libclang-dev` and `libssl-dev`. The tests also need `dbus-daemon`.

```sh
# Rust workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Security-key (CTAP) code paths
cargo test -p pvault-native -p pvault-daemon --features pvault-native/ctap,pvault-daemon/ctap --locked

# Core and WASM bindings for the browser
cargo build -p pvault-core -p pvault-wasm --target wasm32-unknown-unknown --locked

# Dependency licences and advisories (needs cargo-deny)
cargo deny --locked check
```

**Browser extension** (see [extension/README.md](extension/README.md)):

```sh
cd extension
npm ci --ignore-scripts
npm run lint && npm run test:unit
./build.sh dev            # or: ./build.sh prod (reproducible)

# End-to-end tests: Playwright + Chromium against a real local server
cargo build -p pvault-native --features transport --example ext-harness --locked
PVAULT_E2E_WASM=1 npm run test:e2e
```

**Web viewer** (`web/ceremony` works the same way, with its own `ceremony-harness` example):

```sh
web/viewer/build-wasm.sh
cd web/viewer
npm ci --ignore-scripts
npm run lint && npm run test:unit && npm run build
cargo build -p pvault-native --features transport --example web-harness --locked
npm run test:e2e
```

**Android** (needs JDK 21 and `cargo-ndk`):

```sh
cd apps/android
./gradlew --no-daemon :app:testDebugUnitTest :app:assembleDebug :app:lintDebug
```

**iOS** (macOS with Xcode and XcodeGen):
1. Run `apps/ios/scripts/build-rust.sh --sim-only`.
2. Run `xcodegen generate`.
3. Build and test the `PasswordVault` scheme with `xcodebuild` against an iOS Simulator.

**Windows:** run `scripts/windows-package.sh [--release|--tests]`. It cross-compiles from Linux with an
llvm-mingw (gnullvm) toolchain.

For a manual test pass of the desktop app on a real screen, see
[crates/pvault-desktop/TESTING.md](crates/pvault-desktop/TESTING.md).

## Self-hosting

**Full guide: [docs/SELF-HOSTING.md](docs/SELF-HOSTING.md)** (requirements, Tailscale and reverse-proxy
setup, install, sign-up, configuration, backups, restore, upgrades, monitoring, troubleshooting,
hardening). The operator's short reference is [deploy/README.md](deploy/README.md).

In short: the server runs in a rootful podman container as an unprivileged user, with a read-only
filesystem, no Linux capabilities and no TCP port. It listens only on unix sockets: one for the API,
which your TLS reverse proxy (Caddy) forwards to, and one for health checks. It is meant to be
**reachable only over a private network**, and access passes two independent gates:

1. **The reverse proxy** lets in only an allowlist of your client devices' network addresses.
2. **The server**, on every request, asks a small host-side helper (`pvault-whois`) which network
   identity is connecting, and admits only your listed devices.

Tailscale is the default for that second gate (and the clients pin the server's Tailscale addresses).
Other setups are described in [docs/self-hosting/](docs/self-hosting/).

- **Sign-up:** a one-time setup token allows the first account; sign-up then closes.
- **Backups:** a nightly snapshot of the database and the blobs; every copy that leaves the server is
  encrypted with [`age`](https://age-encryption.org).
- **Restore:** the server goes into a "restore pending" state; every session ends, and a native client
  must confirm the restore with the master password and a security key.

> **The deployment profile.** The clients have the server built in, on purpose: you can't point a
> client at another server at run time. Its host name, its two Tailscale addresses and the app id come
> from one file at build time, `deploy/profile.env` (template `deploy/profile.env.example`), which the
> server setup reads too. Builds without it are pinned to placeholders and reach no server. To run your
> own instance, write your profile and build your own clients
> ([guide, section 3](docs/SELF-HOSTING.md#3-the-deployment-profile)).
>
> The design targets **one user per server**. Sharing between users is planned but not built.

## Status

**Before the first tagged release.** `v0.1.0` (sources only) will follow the maintainer's remaining
checks. There are no packages or binaries to download: self-hosters build the server and the clients
from source (see [Building from source](#building-from-source) and [Self-hosting](#self-hosting)).

**In the first release:** the Linux desktop app, the browser extension and the server.

| Surface | State |
|---|---|
| Core, server | First release |
| Linux desktop app, daemon, CLI, Secret Service, SSH agent | First release |
| Linux quick picker | First release. Currently needs Hyprland |
| Edge/Chromium extension | First release. Built from source; not yet packaged for distribution (CRX, store, system-wide native-host install) |
| Web viewer and ceremony page | Part of the server; built, with end-to-end tests |
| Paste | Built for the core, server, Linux, extension and web viewer |

**Experimental** (in the tree, built and tested as far as the table says, not part of the first release):

| Surface | State |
|---|---|
| Windows desktop app | **Experimental.** Built by cross-compiling. Not yet run on Windows. No Secret Service, SSH agent or hotkey fill on Windows |
| iOS/iPadOS app | **Experimental.** Built and tested in the simulator before the second security audit; its changes after that audit (recovery head view, confirmed forget dialogs, key-gone screen) were written without access to a Mac and have not been compiled or run. Not installable yet: AutoFill and associated domains need a paid Apple Developer team |
| Android app | **Experimental.** Built, with unit tests. Not yet run on a real phone. Missing so far: sign-up, recovery, CSV import and the autofill save flow. Browser autofill and passkeys stay off until a trusted-browser list is set up. Paste is not built |

**Not built:** Safari, Firefox and macOS clients; sharing between users; a user-facing vault export.

**Roadmap:**
- First real-device runs of the Windows, iOS and Android apps.
- Paste on Android.
- Extension packaging.
- Later: Firefox and Chrome packaging, and sharing between users.

The full plan and its history are in [docs/PLAN.md](docs/PLAN.md).

## Contributing

Issues and pull requests are welcome. Security problems go through [SECURITY.md](SECURITY.md), not
through public issues. Notes for contributors and coding agents are in [CLAUDE.md](CLAUDE.md). Before
you open a pull request:

- run `cargo fmt`, `cargo clippy -- -D warnings` and the test suites that cover your change;
- for TypeScript changes, run `npm run lint` and the unit tests;
- for any change to cryptography, the wire format or the API, update the spec in
  [`docs/spec/`](docs/spec/README.md) and reference the spec section.

New cryptographic constructions or algorithm choices are out of scope unless the spec changes first.

## License

Password Vault is free software, licensed under the
[GNU General Public License v3.0 or later](LICENSE).
