# Self-hosting Password Vault

This guide is for a Linux administrator setting up their own Password Vault server and building
clients for it. It describes what the code in this repository does today. The operator's short
reference is [deploy/README.md](../deploy/README.md); the design is in [docs/PLAN.md](PLAN.md) §5 and
[docs/spec/](spec/README.md).

> **Status.** The server and the Linux desktop client are in daily use on one installation. The
> project is early, has had no external security audit, and targets **one user per server**. Read the
> README (internal development note) first.

Contents:

1. [How a deployment looks](#1-how-a-deployment-looks)
2. [Requirements](#2-requirements)
3. [The deployment profile (build-time server pin)](#3-the-deployment-profile)
4. [Network access](#4-network-access) ([Tailscale](self-hosting/tailscale.md),
   [WireGuard](self-hosting/wireguard.md), [other VPNs or a LAN](self-hosting/other.md))
5. [Reverse proxy (Caddy or nginx)](#5-reverse-proxy)
6. [Install the server](#6-install-the-server)
7. [Sign up and add devices](#7-sign-up-and-add-devices)
8. [Configuration reference](#8-configuration-reference)
9. [Backups](#9-backups)
10. [Restore](#10-restore)
11. [Upgrades and rollback](#11-upgrades-and-rollback)
12. [Health checks, monitoring and notifications](#12-health-checks-monitoring-and-notifications)
13. [Clients](#13-clients)
14. [Troubleshooting](#14-troubleshooting)
15. [Uninstall](#15-uninstall)
16. [Hardening checklist](#16-hardening-checklist)

## 1. How a deployment looks

With gate `tailscale` (the default; [section 4](#4-network-access) for gate `none`, which has no
shim and no device list, only gate 1 from `gate.sources` and the server's own source check):

```
client device ──WireGuard (Tailscale)──► Caddy on the server's tailnet IP :443
                                           gate 1: remote_ip ∈ the listed client devices' IPs
                                           sets X-Pvault-Peer = the connecting IP
                                           reverse_proxy unix//run/password-vault/server.sock
                                        ─► pvault-server (podman container, uid pvault, read-only,
                                           no capabilities, no TCP port)
                                           gate 2: for every request, asks pvault-whois who that
                                           IP is (Tailscale node + login) and checks it against
                                           clients.conf and the owner login
                                        ◄─► pvault-whois (native systemd service, uid pvault-whois)
                                           ─► tailscaled's LocalAPI socket (whois, status)
root monitoring ─► /run/password-vault-health/health.sock   /healthz, /readyz
```

- **The server stores only ciphertext.** All crypto happens in the clients (see the
  security model (internal development note)).
- **No TCP port.** The server listens on two unix sockets: `server.sock` for the API (only Caddy's
  group may connect) and `health.sock` (root only). The shim listens on `whois.sock` (only the
  server's uid may connect). Each side checks the other's uid with `SO_PEERCRED`.
- **Two independent gates.** Gate 1 is Caddy's `remote_ip` allowlist, built from the explicit list
  of client devices in `/etc/password-vault/clients.conf`. Gate 2 is in the server: every request's
  peer IP is looked up through Tailscale's identity API, and only a device that is in
  `clients.conf`, belongs to the configured owner login, is not tagged, and is not the server itself
  is let in. Either gate alone fails closed.
- **Clients pin the server.** Native clients connect only to the server addresses that were
  compiled into them, with the configured host name for TLS; they never ask DNS
  ([section 3](#3-the-deployment-profile); the pin is optional, with a warning).
- **An install policy** (presets and single values, install-policy.md) sets the security trade-offs
  of the server (`policy.toml`) and of the client builds (the profile); [section 6](#6-install-the-server).
- **Data layout** (under the data root you choose):

  | Path | What |
  |---|---|
  | `password-vault/pvault.db` | SQLite database (ciphertext, metadata) |
  | `password-vault/blobs/` | encrypted attachments |
  | `password-vault/paste-blobs/` | encrypted Paste files |
  | `password-vault-backups/snapshots/` | nightly snapshots (plaintext copies of the above, root-only) |
  | `password-vault-backups/age/` | age-encrypted archives of the snapshots |

## 2. Requirements

**Server host**

- Linux with systemd. The scripts are written for and tested on **Debian 13 (trixie)**. The
  `pvault-whois` and `pvault-admin` binaries are copied out of a Debian 13 container image and run
  natively, so the host needs a compatible glibc (Debian 13 or a distribution at least as new).
- **Rootful podman** (`podman build` / `podman run` as root). The server runs with
  `--userns=host`: the uid checks across the sockets need one uid space. Rootless podman or a user
  namespace breaks them (the server and the shim then refuse to work: fail closed).
- A VPN or LAN that only your devices reach ([section 4](#4-network-access)): **Tailscale**
  (`tailscaled`, logged in, with the LocalAPI socket restricted to a group) for gate `tailscale`,
  or WireGuard / another VPN / a LAN for gate `none`.
- **Caddy** (user and primary group `caddy`, admin API **not** on TCP) or **nginx** as the TLS
  reverse proxy ([section 5](#5-reverse-proxy)).
- Packages: `podman curl rsync zstd git systemd flock sha256sum` (`util-linux`, `coreutils`),
  `tailscale` with gate `tailscale`, and `age` (setup installs it with apt if missing). `rsync`
  must be 3.4.1 or newer.
- About 2 GB free for the image build (toolchain + release build), plus room for data and backups
  (`/readyz` fails below 1 GiB free on the data filesystem).
- A DNS name for the server (`vault.example.com` in this guide) and a way to get a TLS certificate
  for it on a host that is not reachable from the internet (in practice: an ACME DNS challenge).

**Build machine for clients** (can be the server or another machine)

- Rust from `rust-toolchain.toml` (rustup installs it), Node.js 20 for the extension and web parts.
- See the README's Building from source (internal development note) for system packages and
  per-platform requirements.
- Building the clients on the server host means that a compromised server host could alter the
  clients it builds. If you do not trust the server to that degree, build on another machine.

## 3. The deployment profile

Every client has the server's identity compiled in, on purpose (api.md §2, threat model TM-R34): a
client can never be pointed at another server at run time, and native clients never consult DNS.
Those values come from one file, the **deployment profile**:

```sh
cp deploy/profile.env.example deploy/profile.env     # gitignored
$EDITOR deploy/profile.env
```

| Key | Meaning |
|---|---|
| `PVAULT_SERVER_HOST` | The server's DNS name: TLS certificate name, SNI, `Host` header and WebAuthn RP ID. |
| `PVAULT_SERVER_IPV4` | Optional (api.md §21.3; required with gate `tailscale`). The server's pinned IPv4 address: with Tailscale `tailscale ip -4` (in 100.64.0.0/10), with WireGuard its `wg0` address. |
| `PVAULT_SERVER_IPV6` | Optional. The pinned IPv6 address (`tailscale ip -6`; in fd7a:115c:a1e0::/48). Shared-in Tailscale devices can see the server under another IPv4, never another IPv6. |
| `PVAULT_ROUTE_CHECK` | How clients check the route to a pinned address: `tailscale` (default), `vpn:<interface>` (e.g. `vpn:wg0`), or `none`. Must be written as `none` when no address is pinned. |
| `PVAULT_APP_ID` | Reverse-DNS app id (default `org.example.pvault`): the Android `applicationId`, the iOS bundle-id prefix, the browser native-messaging host name, and on the desktop the window's app id (Wayland `app_id` / X11 class; the prompt window is `<app id>.prompt`), the names of the installed `.desktop` file and icons (`<app id>.desktop`, `<app id>.svg`, `<app id>-tray-<state>.svg`), the notification icon names and the Windows assembly identity (`<app id>.<binary>`). Changing it later means reinstalling: the old `.desktop` file, icons and native-messaging manifest stay behind under the old name. `cargo run -q -p pvault-core --example app-id` prints the id a build gets. |
| `PVAULT_EXTENSION_KEYS` | Optional. The directory with the browser extension's two public keys, `extension-pub.b64` (prod build) and `extension-dev-pub.b64` (dev build), each one line of base64 DER. Absolute, or relative to the checkout; default `extension/keys/`. A key fixes its build's extension id, and every place that needs a key or an id reads it from here: the manifest `key` (`extension/build.mjs`), the server's `[webauthn] extension_origin` (`deploy/setup.sh`, prod key) and the e2e tests. `node scripts/lib/extension-keys.mjs` prints the two ids and the files they come from. The public source tree carries shared placeholder keys there (nobody holds their private halves; an unpacked extension needs none), so every build from it has the same two ids: to get ids of your own, generate two key pairs, keep the public halves in a directory outside the checkout and name it here. Changing the prod key changes the extension's id: rerun `deploy/setup.sh`, reinstall the native-messaging host and enrol the extension again. |
| `PVAULT_POLICY_*` | The client trust anchors of the install policy (install-policy.md §3, kind C; Strict when absent). Written as a managed block by `setup.sh --interactive` / `--policy`. |

With both addresses empty, clients use DNS and normal TLS for the host name; `setup.sh` warns that a
DNS or certificate attacker (for example whoever holds your DNS provider's API token) could then
receive your clients' sign-ins (TM-R34).

Where it is read from, in this order: environment variables of the same names; the file named by
`PVAULT_PROFILE`; `deploy/profile.env` in the checkout. You can keep the file outside the checkout
and export `PVAULT_PROFILE=/path/to/profile.env` in your shell profile.

Who reads it: `crates/pvault-core/build.rs` (all Rust clients, the WASM core and the FFI library for
the phone apps), `extension/build.mjs`, the Android Gradle build, `apps/ios/scripts/build-rust.sh`
(for Xcode), and `deploy/setup.sh` (the server's `rp_id`, `web_origin`, own IP and
`extension_origin`).

Without a profile, builds use **placeholders** (`vault.example.com`, `100.64.0.10`,
`fd7a:115c:a1e0::a`, `org.example.pvault`) and print a warning: such clients reach no server.
`extension/build.sh prod` refuses to build with placeholders unless you pass `--allow-placeholder`
(for test builds), and `deploy/setup.sh` always refuses them.

Because the values are compiled in, **changing the server's addresses, its name or a
`PVAULT_POLICY_*` value means rebuilding and reinstalling every client.** Tailscale keeps a node's addresses across restarts and
re-logins of the same node; keep the server's node key expiry off so it never has to re-register.

In CI (`.github/workflows/`), the profile comes from repository **variables** (not secrets; the
values aren't secret): `PVAULT_SERVER_HOST`, `PVAULT_SERVER_IPV4`, `PVAULT_SERVER_IPV6`,
`PVAULT_APP_ID`. With none set, CI builds and tests with the placeholders.

## 4. Network access

The server is VPN-agnostic (api.md §21, D78). How a request gets in is the **gate mode**, part of the
install policy (`/etc/password-vault/policy.toml`, `[gate] mode`; [section 6](#6-install-the-server)):

| | `tailscale` (default) | `none` |
|---|---|---|
| Gate 1 (the proxy's allowlist) | the IPs of the devices in `clients.conf` | `gate.sources` (CIDRs), or none |
| Gate 2 (the server) | Tailscale identity of every request: listed node, owner login, untagged, not the server | the request came through the proxy socket and, with `gate.sources`, from inside one of them |
| Sessions and rate limits bound to | the Tailscale node | the peer address (`sessions.peer_binding`, default `prefix`) |
| Installed | `pvault-whois` shim, `clients.conf`, group `tailscale-api` | neither (a switch removes the shim's unit, keeps the user) |
| Device list at the network layer | `setup.sh --add-client` / `--remove-client` | none: devices enrol in the app |
| Installer warning | none | ⚠ "The server will accept requests from any address your proxy forwards…" |

Independently, the **server pin** in the profile ([section 3](#3-the-deployment-profile)) is
optional: with `PVAULT_SERVER_IPV4` / `PVAULT_SERVER_IPV6` set, native clients connect only there
(route check `tailscale`, `vpn:<interface>` or `none`); with both empty they use DNS and normal TLS,
and the installer warns (⚠, TM-R34). Pinning an address on your VPN is the recommended choice.

Pick one of the worked examples; each ends with the `setup.sh --verify` checks for its mode:

- **[Tailscale](self-hosting/tailscale.md)**: the default and the strongest setup (an identity check
  per request). The socket group, the ACL, client devices and `clients.conf`.
- **[WireGuard](self-hosting/wireguard.md)**: a `wg0` interface, gate `none` with `gate.sources` =
  the WireGuard subnet, the clients pinned to the server's WireGuard address with
  `PVAULT_ROUTE_CHECK=vpn:wg0`.
- **[Other VPNs or a LAN only](self-hosting/other.md)**: gate `none` with sources, what the warnings
  mean, pinned or not.

## 5. Reverse proxy

`setup.sh` renders the vault's gate for **Caddy** (the default) or **nginx** (`PVAULT_PROXY=nginx` in
`host.env`, below). The proxy's group (`PVAULT_PROXY_GROUP`, default `caddy` or `www-data`) is the
only one the server accepts on `server.sock`; nobody else may be in it.

### 5.1 Caddy

`setup.sh` checks three things before it does anything:

1. **The admin API is not on TCP.** Stock Caddy serves an unauthenticated admin API on
   `127.0.0.1:2019`; any local process could replace the config and remove gate 1. Put this in the
   Caddyfile's global block and give Caddy a runtime directory:

   ```caddyfile
   {
       admin unix//run/caddy/admin.sock|0600
   }
   ```

   ```sh
   sudo install -d /etc/systemd/system/caddy.service.d
   printf '[Service]\nRuntimeDirectory=caddy\n' | sudo tee /etc/systemd/system/caddy.service.d/20-admin-socket.conf
   sudo systemctl daemon-reload && sudo systemctl restart caddy
   curl -s http://127.0.0.1:2019/ && echo "STILL OPEN"     # must fail to connect
   ```

   (`admin off` also passes the check, but then nothing can reload Caddy's config without a restart.)
2. **Group `caddy` exists and has no members.** `server.sock` accepts only Caddy's primary group.
3. **Caddy binds the VPN addresses only** (tailnet or WireGuard, [section 4](#4-network-access)), so
   nothing outside the VPN reaches it. Caddy then can only start once the VPN has assigned them; on
   boot, order it after tailscaled (or `wg-quick@wg0`) or make it retry. (Only 1 is checked by the
   script; 3 is yours.)

**The site block.** `setup.sh` writes gate 1 (the address allowlist and the proxy to the socket) to
`/etc/caddy/password-vault-gate.caddy` on every run and reloads Caddy. Your Caddyfile imports it in a
site block you own:

```caddyfile
vault.example.com {
    bind 100.64.0.10 fd7a:115c:a1e0::a
    tls {
        # The host is tailnet-only, so use an ACME DNS challenge (a Caddy build with your DNS
        # provider's module), or any other way you get a certificate for this name.
        dns <provider> {env.DNS_API_TOKEN}
    }
    import /etc/caddy/password-vault-gate.caddy
}
```

The generated file looks like this (do not edit it; re-run `setup.sh`):

```caddyfile
    @clients remote_ip 100.64.0.21 fd7a:115c:a1e0::21
    handle @clients {
        request_body {
            max_size 256MiB
        }
        reverse_proxy unix//run/password-vault/server.sock {
            header_up X-Pvault-Peer {http.request.remote.host}
        }
    }
    handle {
        respond "Forbidden" 403
    }
```

With gate `none` the matcher is `remote_ip` from `gate.sources`, or, with no sources, there is no
matcher and every request that reaches the site goes to the server.

`header_up` **sets** `X-Pvault-Peer` (it replaces anything the client sent); the server trusts that
header only from a connection by Caddy's group on `server.sock`. Keep the gate in the vault's own
site block: Caddy routes by `Host`, so a gate elsewhere could be bypassed with another SNI.

**DNS.** Create `A vault.example.com → <server tailnet IPv4>` and `AAAA → <IPv6>` (publishing
tailnet addresses in public DNS is harmless; they are only reachable on the tailnet). Native clients
don't use DNS; browsers (the extension and the web viewer) do.

Alternatively, `PVAULT_VHOST_LIB` in `deploy/host.env` can name a shell library that manages whole
site blocks and DNS records itself (see `deploy/host.env.example`); then no import is needed.

### 5.2 nginx

With `PVAULT_PROXY=nginx` in `host.env`, `setup.sh` writes the gate as a snippet,
`/etc/nginx/snippets/password-vault-gate.conf` (`PVAULT_NGINX_GATE_FILE`), and reloads nginx after
`nginx -t` once a server block includes it. The proxy group defaults to `www-data` (nginx's worker
user on Debian; set `PVAULT_PROXY_GROUP` / `PVAULT_PROXY_USER` otherwise). The group must have no
members. Your server block:

```nginx
server {
    listen 10.8.0.1:443 ssl;            # the VPN address only
    server_name vault.example.com;
    ssl_certificate     /etc/ssl/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/vault.example.com/privkey.pem;
    include /etc/nginx/snippets/password-vault-gate.conf;
}
```

The generated snippet (do not edit it) for gate `none` with `gate.sources = ["10.8.0.21/32", "10.8.0.22/32"]`:

```nginx
client_max_body_size 256m;
location = /v1/ws {
    allow 10.8.0.21/32;
    allow 10.8.0.22/32;
    deny all;
    proxy_pass http://unix:/run/password-vault/server.sock:;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Pvault-Peer $remote_addr;
    proxy_read_timeout 1h;
}
location / {
    allow 10.8.0.21/32;
    allow 10.8.0.22/32;
    deny all;
    proxy_pass http://unix:/run/password-vault/server.sock:;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Connection "";
    proxy_set_header X-Pvault-Peer $remote_addr;
}
```

`proxy_set_header` replaces any `X-Pvault-Peer` the client sent. With gate `tailscale` the `allow`
lines are the listed devices' IPs (an empty list renders `return 403;`); with gate `none` and no
sources there are none. If another proxy sits in front of nginx, configure the outer one as trusted
in nginx (`set_real_ip_from`), never in the server (api.md §21.2). Other proxies work the same way:
set (not append) `X-Pvault-Peer` from the connection's address, and connect to `server.sock` as the
proxy group.

## 6. Install the server

1. **Check out** the commit you want to run (CI green) as a normal user, e.g. in
   `~/password-vault`. The image is built from that commit (`git archive`), never from uncommitted
   files.
2. **Profile and host settings:**

   ```sh
   cp deploy/profile.env.example deploy/profile.env   # section 3
   cp deploy/host.env.example deploy/host.env
   $EDITOR deploy/host.env
   ```

   With gate `tailscale`, `host.env` needs `PVAULT_OWNER_LOGIN` (your Tailscale login as
   `tailscale status --json` shows it). Usually also `PVAULT_DATA_ROOT` (default
   `/srv/password-vault-data`; create it), `PVAULT_REQUIRE_MOUNT=1` if it is a separate disk, and
   `PVAULT_PROXY=nginx` if you use nginx. The other keys are optional integrations, documented in
   the example file. Keep the files elsewhere with `PVAULT_PROFILE` / `PVAULT_HOST_ENV`; `sudo`
   drops your environment, so then run `sudo env PVAULT_PROFILE=… PVAULT_HOST_ENV=… bash deploy/setup.sh …`.
3. **Preview** (optional, unprivileged): `bash deploy/setup.sh --dry-run /tmp/pv-dry` renders every
   generated file (units, `server.toml`, the gate, and with `--interactive` / `--policy` also
   `policy.toml` and a patched copy of the profile) and validates them.
4. **Users (gate `tailscale` only):** `sudo bash deploy/setup.sh` creates the users `pvault` and
   `pvault-whois`, then stops (exit 3) because `pvault-whois` isn't in `tailscale-api` yet: add it
   ([Tailscale](self-hosting/tailscale.md#the-tailscaled-socket-group)). Do this before step 5, so
   that the policy run below goes through in one go. With gate `none` there is no such step.
5. **Install policy and install** (install-policy.md): `sudo bash deploy/setup.sh --interactive`
   asks, in order: a preset (**strict**, today's behaviour and the default; **balanced**;
   **relaxed**), optionally single values, the network ([section 4](#4-network-access)), and the
   FIDO metadata step below. It then shows a warning summary and asks for confirmation: each ⚠⚠
   (in red) on its own with `relaxed` or `loosen`, then `yes` for the whole policy. Only then does
   it write anything: `/etc/password-vault/policy.toml` (the server part, checked by the server's
   own parser first) and the `PVAULT_POLICY_*` block of your profile (the client part; a
   `profile.env.bak-<stamp>` copy first; printed to paste when the profile lives on another
   machine). The same run then installs everything (each run is a full, idempotent install; the
   first one builds the image, which takes several minutes). If it stops after your confirmation
   but before `policy.toml` is written (a missing package, the data root not mounted), your answers
   are kept in `/var/lib/password-vault-deploy/pending-policy.toml` (root 0600) and the run prints
   the `sudo bash deploy/setup.sh --policy …` command that resumes with them.

   The same from a file: `--policy FILE`, with `--accept-loosening` for ⚠ and
   `--accept-loosening=all` for ⚠⚠ (otherwise exit 4, nothing written); the file's format is in
   [deploy/README.md](../deploy/README.md). `--policy-show` prints the effective policy and its
   warnings without changing anything. Without a `policy.toml` the server keeps its built-in
   behaviour (Strict, gate `tailscale`, the YubiKey list). Later runs keep `policy.toml` as it is
   (after an edit by hand they show what changed and its warnings); run `--interactive` again to
   change it. **After a change of the client part, rebuild and reinstall every client**
   ([section 13](#13-clients)): the values are compiled in. With gate `tailscale`, add your client
   devices with `--add-client` ([Tailscale](self-hosting/tailscale.md#client-devices-and-clientsconf)).

   **FIDO metadata (D86).** The server can check security keys against the FIDO Alliance Metadata
   Service. Nothing is bundled: the server downloads the metadata itself, and only after you accept
   FIDO's [Metadata Legal Terms](https://fidoalliance.org/metadata/metadata-legal-terms/) (type
   `accept`; in a file `mds_terms_accepted = true`). `setup.sh` then makes the first download with
   `pvault-admin mds fetch` once the server runs; the server refreshes it afterwards. Until verified
   metadata is present you choose what security-key registrations do (`without_mds`): `yubikey`
   (the YubiKey 5 list in the source code) or `refuse`. There is no default; a fresh install always
   needs the choice.
6. **Reverse proxy:** add the site block or server block from [section 5](#5-reverse-proxy) if
   `setup.sh` told you the import is missing, then reload the proxy.
7. **Backup key:** [section 9](#9-backups).
8. **Check:** `sudo bash deploy/setup.sh --verify` (root-side: socket owners and modes, health,
   gate refusals; the checks per mode are listed at the end of each page of section 4) and
   `bash deploy/verify.sh` (unprivileged). From an admitted device,
   `https://vault.example.com/v1/meta` answers 200 with `"signup_open": true`.

What `setup.sh` installs, and its rollback, are listed in [deploy/README.md](../deploy/README.md)
and printed at the end of every run.

## 7. Sign up and add devices

**The setup token.** Sign-up is open only to the holder of a one-time token. `setup.sh` generates
it into `/etc/password-vault/setup-token` (root 0600) and gives the server only its SHA-256; it is
never printed or logged. Read it only when you sign up:

```sh
sudo cat /etc/password-vault/setup-token
```

Sign up from the Linux desktop app (or `pvault signup --setup-token-file …` with the CLI). Sign-up
needs as many **security keys** with a PIN (user verification) as `accounts.min_security_keys` says
(two with Strict); the server accepts keys by FIDO metadata (`webauthn.authenticators`) or, without
it, as `without_mds` says (the YubiKey 5 series, or none). After sign-up the
server forgets the token hash and closes sign-up for good; the next `setup.sh` run deletes the file.
`--rotate-setup-token` makes a new one, before sign-up only.

You get a **recovery kit** (a printed recovery key) at sign-up. Keep it offline, with the backup
key from section 9.

**More devices.** For each new device: with gate `tailscale` add it to the gate
(`sudo bash deploy/setup.sh --add-client <name>`; with gate `none`, give it access to your VPN or
LAN), install the client, then enrol it from the client (master password + a security key). The gate
is only network admission; enrolment is the vault's own device authorisation. Remove a device with
`--remove-client` (gate `tailscale`) or from your VPN, and revoke it in the app.

## 8. Configuration reference

**Server: `/etc/password-vault/server.toml`.** `setup.sh` rewrites it on every run from the profile
and `host.env`; unknown keys are refused (`crates/pvault-server/src/config.rs`).

| Section / key | Set from | Meaning |
|---|---|---|
| `[paths] db`, `blobs`, `clients_conf`, `paste_blobs` | fixed (inside the container: `/data/…`) | Data locations. |
| `[listen] server_socket`, `health_socket`, `caddy_gid` | fixed / `PVAULT_PROXY_GROUP` (default `caddy`) | The two sockets; the proxy group's gid. |
| `[whois] socket`, `shim_uid`, `self_ip`, `timeout_ms` | fixed / `pvault-whois` uid / profile IPv4 | Gate `tailscale` only. The shim; `/readyz` asks it about `self_ip`. Timeout default 1000 ms. |
| `[server] rp_id` | profile host | WebAuthn RP ID. Required. |
| `[server] owner_login` | `PVAULT_OWNER_LOGIN` | The Tailscale login gate 2 lets in when `gate.tailscale.logins` is empty. Required with gate `tailscale`; left out when unset. |
| `[server] setup_token_sha256` | generated | Until sign-up only. |
| `[server] min_free_bytes`, `log_filter` | defaults (1 GiB, `info`) | `/readyz` threshold; log level. |
| `[webauthn] web_origin` | `https://` + profile host | Required. |
| `[webauthn] extension_origin` | the pinned extension id | Accepted only for extension devices. |
| `[webauthn] linux_origin`, `windows_origin` | defaults | Label origins of the desktop apps. |
| `[outbound] pushover_credentials` | if a Pushover file exists | Alerts ([section 12](#12-health-checks-monitoring-and-notifications)). |
| `[outbound] hibp_range_base`, `pushover_url`, `static_dir` | defaults | Breach-check upstream, Pushover API, the web app in the image. |
| `[apple] team_id`, `bundle_id` | `setup.sh --apple TEAM BUNDLE` (kept on later runs) | The iOS app's `apple-app-site-association` entry. |
| `[paste] max_file_bytes`, `account_bytes`, `max_live` | defaults (100 MiB, 10 GiB, 5000) | Paste limits. |
| `[min_client]` | not set | Minimum client version per platform. |
| `[policy]` and its tables | `/etc/password-vault/policy.toml` (when it exists) | The install policy's server part, same shape (install-policy.md §3, §4). |
| `[policy.attestation] android_package`, `android_cert_sha256`, `apple_development` | `policy.toml` (`--interactive`, single values, or `--policy`) | Platform attestation for keyless approvers (crypto §26.11): the Android app's package name and its release signing certificates' SHA-256 (a list), and whether App Attest's development environment is accepted (default false). The Apple app identity comes from `[apple]`. |

To change a default that `setup.sh` doesn't expose, change `render_server_toml` in `setup.sh` (the
file is regenerated on every run).

**Install policy: `/etc/password-vault/policy.toml`** (root:pvault 0640). Written by
`setup.sh --interactive` / `--policy` ([section 6](#6-install-the-server)) with every value resolved,
the preset name (`custom` once a value differs from it) and `client_anchor_sha256`, the SHA-256 of
the client part as the clients compute it (`pvault-admin policy anchor profile.env` prints it). Kept across runs; `setup.sh` checks it with
`pvault-admin policy check` and renders it into `server.toml`. The client part is the
`PVAULT_POLICY_*` block of the deployment profile (`deploy/profile.env.example` lists the keys).
`paste.max_lifetime` is the longest lifetime a paste may have, or `never`; with a finite value a
paste that never expires is refused (D90).

**Host: `deploy/host.env`** (see `deploy/host.env.example`): data root, mount requirement, an
optional second backup disk, the group that may read encrypted backups, an alert command, the
container time zone, extra groups the server uid must never be in, the Caddy gate file or a vhost
helper library, and optional hooks into an existing health-check script and host archive script.

**Clients: `~/.config/pvault/config.toml`** (Linux; `crates/pvault-native/src/config.rs`): lock
policy (`[lock] idle_minutes`, `mp_max_age_days`, `on_screen_lock`, `on_suspend`,
`clipboard_clear_seconds`; the file may only tighten the defaults). The server is not configurable.

## 9. Backups

`password-vault-backup.timer` runs nightly at 03:10 (`Persistent=true`), and `setup.sh` takes one
before every upgrade.

| Copy | Where | Encrypted | Kept |
|---|---|---|---|
| snapshot | `<data root>/password-vault-backups/snapshots/pvault-<stamp>/` (root 0700) | no | 7 |
| archive | `<data root>/password-vault-backups/age/pvault-<stamp>.tar.zst.age` (0640, group `PVAULT_OFFBOX_GROUP`) | age | 7 |
| latest | `…/age/latest.tar.zst.age` (hard link) | age | 1 |
| checksums | `…/age/SHA256SUMS` (append-only) | — | all |
| second disk (optional) | `PVAULT_SECOND_COPY_DIR` | age | 3 |

- The database copy is SQLite `VACUUM INTO` run as `pvault` (consistent while the server runs,
  then `integrity_check`); root never opens the live database. Blobs are copied with rsync
  `--link-dest`, so unchanged files cost nothing.
- Snapshots are plaintext on purpose: they sit on the same disk, with the same root-only access, as
  the live database. **Every copy that leaves the data root is `age`-encrypted.** There is no
  server-side pepper (D32), so an unencrypted copy would allow offline master-password guessing.
- Each snapshot records the audit log's head; the next backup checks the chain and alerts if a row
  was rewritten or the log truncated.
- The server's user owns the data directory, so the root scripts never act through an entry in it:
  `setup.sh` and the backup **refuse** a `blobs/` or `paste-blobs/` that is a symlink (or not a
  directory) and stop with a message. That does not happen in normal operation; if you did not
  put it there yourself, treat the server as compromised.
- The second disk is checked just before the copy. When it is missing or full, the backup itself is
  still made and only that copy is reported as failed.
- Before it starts, the backup checks that there is room for it (1 GiB must stay free).

**When a backup fails** you hear about it in two ways; set up both
([section 12](#12-health-checks-monitoring-and-notifications)):

- At once, through `PVAULT_NOTIFY`: one message for every run that didn't fully succeed, also when it was
  killed or couldn't start. `setup.sh` sends a test message when the command is new, and says so at the
  end when none is set.
- From the server itself, through Pushover: when the last good backup is over 36 hours old, once a day
  until there is a new one. This also covers a timer that never ran.

| Exit | Meaning |
|---|---|
| 0 | everything was made |
| 1 | failed; if the snapshot was already made, it is kept |
| 3 | snapshot made, no encrypted copy: no backup key (below) |
| 4 | the backup is good, but the second disk's copy failed or its time couldn't be saved in the database |

**The backup key** (do this once, on an offline machine if you can):

```sh
age-keygen -o pvault-backup.key          # keep this file offline, with the recovery kit
grep '^# public key:' pvault-backup.key  # age1…
sudo tee /etc/password-vault/backup-age-recipients <<< 'age1…'   # one recipient per line
sudo systemctl start password-vault-backup.service
```

A second, separately stored recipient is a good idea. Without a recipients file the backup still
makes the snapshot but **refuses** every encrypted copy (exit 3), and the health check reports it.

**Off-box copies.** Pull `<data root>/password-vault-backups/age/` to another machine as a user in
`PVAULT_OFFBOX_GROUP` (e.g. rsync over ssh). `latest.tar.zst.age` is there for a host-wide archive.

**Test restores.** Regularly decrypt the newest archive on another machine:
`age -d -i pvault-backup.key pvault-<stamp>.tar.zst.age | zstd -d | tar -x`, then
`pvault-admin db check pvault.db`.

**Reading a copy while the server is away.** On any computer with the `pvault` program and `age`, without
the daemon or the server:

```sh
pvault rescue pvault-<stamp>.tar.zst.age --identity pvault-backup.key         # master password
pvault rescue pvault-<stamp>.tar.zst.age --identity pvault-backup.key --kit   # recovery kit
```

It starts a small read-only prompt (`ls`, `show`, `copy`, `code`, `reveal`, `quit`), keeps everything in
memory and changes nothing. The master password or kit is the one that was valid when the copy was made.

**A copy your PC keeps by itself (Linux, Windows).** The daemon can keep one encrypted copy of your account, at
most an hour behind your changes, so there is a fresh one when the server is away. It holds your items as they
are now, without history or attachments, and doesn't replace the backups above. A YubiKey opens it, or the offline backup key; the master password (or the kit) is needed as
well. The backup key's file is never needed on the PC to write a copy, only its public key.

Once, on Linux, with the YubiKey plugged in (Arch package names; `age` must be in `/usr/bin` or
`/usr/local/bin`):

```sh
sudo pacman -S age age-plugin-yubikey pcsclite
sudo systemctl enable --now pcscd.socket
age-plugin-yubikey                                    # makes a key on the YubiKey: choose a PIN and touch policy
age-plugin-yubikey --identity > yubikey-identity.txt  # which YubiKey and slot; not a secret
pvault rescue-copy on --yubikey yubikey-identity.txt  # asks for the master password
pvault rescue                                         # try it now: PIN, touch, master password
```

On Windows, install [`age`](https://github.com/FiloSottile/age/releases) and
[`age-plugin-yubikey`](https://github.com/str4d/age-plugin-yubikey/releases) for all users: as administrator, copy
`age.exe`, `age-keygen.exe` and `age-plugin-yubikey.exe` into `C:\Program Files\age`. Copy, don't move: a moved file
keeps the permissions of the folder it came from, and then it isn't used. (`age` from
`winget install --scope machine FiloSottile.age` works too. A copy installed for your user only isn't used, because
any program of yours could replace it.) Then, in a terminal of your own:

```powershell
& "$env:ProgramFiles\age\age-plugin-yubikey.exe"
& "$env:ProgramFiles\age\age-plugin-yubikey.exe" --identity | Out-File -Encoding ascii yubikey-identity.txt
& "$env:LOCALAPPDATA\Programs\PasswordVault\pvault.exe" rescue-copy on --yubikey yubikey-identity.txt
& "$env:LOCALAPPDATA\Programs\PasswordVault\pvault.exe" rescue
```

- Repeat `age-plugin-yubikey` with your second YubiKey and put both identities in the file: either one then
  opens the copy.
- Add the offline backup key with `--recipient age1…` (its public key). `age` can't mix post-quantum keys
  (`age1pq1…`, `age1tagpq1…`) with others (`age1…`, `age1tag1…`, `age1yubikey1…`) in one file. Recent versions of
  both programs make post-quantum keys by default, older ones don't. `on` tells you if yours don't match; then
  leave the backup key out, or make a second one of the matching kind.
- `pvault rescue-copy` shows the state, `now` writes a copy at once, `off` deletes it. Signing the device out
  deletes it too.
- After you change the master password on another device, turn it on again; the PC reminds you.

Try `pvault rescue` once before you need it.

## 10. Restore

```sh
sudo bash deploy/restore.sh <data root>/password-vault-backups/snapshots/pvault-<stamp>
sudo bash deploy/restore.sh /path/pvault-<stamp>.tar.zst.age --identity /media/usb/pvault-backup.key
```

- It refuses a backup with symlinks or special files, and an encrypted archive whose SHA-256 is in
  no `SHA256SUMS` this server wrote (age has no sender authentication). `--accept-unknown-archive`
  accepts your own off-box copy after the data root is lost.
- It stops the server, **moves** the current data aside to `<data root>/password-vault.replaced-<stamp>`
  (never deletes it), installs the backup, marks the database `restore_pending`, prints a **review
  list**, starts the server and waits for `/readyz`.
- `restore_pending`: the server ends every session, turns quick unlock off, supersedes an open
  recovery and alerts. It refuses changes until you acknowledge the restore from a native app
  (master password + security key).
- The review list names what the restored database forgot (device revocations, security-key
  changes, a master-password change, a kit regeneration since the backup). Repeat each one, then
  delete the `.replaced-*` directory.
- `--no-restore-pending` is only for undoing an upgrade from the snapshot taken seconds before it,
  when no client has written since. `setup.sh --rollback` does that for you, and checks it first.

## 11. Upgrades and rollback

1. Check out the new commit (CI green).
2. `sudo bash deploy/setup.sh`. It builds `localhost/password-vault:<sha>`, takes a pre-upgrade
   backup (database migrations are one-way), records the previous image, restarts and waits for
   `/readyz`. It keeps the current and the previous image.
3. `bash deploy/verify.sh`.

**Rollback:** `sudo bash deploy/setup.sh --rollback` undoes the last upgrade. It stops the server, puts
back the previous image with its units and `server.toml`, starts it, waits for `/readyz` and prints
what it did. Your data:

- If both versions use the same database format, the data isn't touched.
- If the newer version changed the database, the older one can't open it, so the snapshot from just
  before the upgrade is put back. The current data is moved aside, not deleted.
- If something was changed since the upgrade (an entry saved, a device added, a paste, …), going back
  would lose it. The command then lists the changes, starts the server again as it was and stops.
  `--rollback --discard-changes` goes back anyway; it is then a normal restore, which you confirm from a
  native app ([section 10](#10-restore)).

It goes back one version. A second `--rollback` says there is nothing to go back to; running
`setup.sh` without it upgrades again. The snapshot is one of the 7 that are kept: after 7 more backups
a rollback that needs it is refused and changes nothing. If a rollback stops half-way, run it again.
`setup.sh --image <previous sha>` is refused and points here.

Use `--rebuild` to rebuild an existing tag (e.g. after a base-image change).

Clients check their version against the server (`[min_client]`); rebuild and reinstall them after
upgrades that need it.

## 12. Health checks, monitoring and notifications

- `GET /healthz` and `GET /readyz` on the root-only `health.sock`:

  ```sh
  sudo curl -s --unix-socket /run/password-vault-health/health.sock http://localhost/readyz
  ```

  `/readyz` is 200 when the database and blob directory are writable, at least 1 GiB is free, and
  the shim answers for the server's own tailnet IP as `self` (which proves the shim → tailscaled
  path; gate `tailscale` only). Otherwise 503 with `{"failing": [...]}`.
- What to alert on (the managed health-check block `setup.sh` can insert into an existing script,
  `PVAULT_HEALTHCHECK`, does exactly this): either unit down; `/healthz` not answering; `/readyz`
  not 200 (no answer within 5 s gets one retry with 30 s first: its fsync probe can stall while
  a large backup writes to the same disks); Caddy's admin API answering on `127.0.0.1:2019` (with
  Caddy); `pvault-whois` missing
  from `tailscale-api` (gate `tailscale`); `pvault` in `tailscale-api` or the proxy group; members
  in the proxy group; no snapshot or no encrypted backup in the last 26 hours.
- **Notifications (optional): Pushover.** The server sends alerts about security events (device and
  security-key changes, recovery, restore, audit-chain breaks) and when the last good backup is over 36
  hours old through Pushover. Create a Pushover application used only by the vault
  and put its credentials in `/etc/pushover-password-vault.env` (root 0600):
  `PUSHOVER_TOKEN=…` and `PUSHOVER_USER=…` lines. `setup.sh` hands it to the container as a podman
  secret. Without it, alerts stay queued in the database. `PVAULT_NOTIFY` in `host.env` names a
  separate command for the scripts' own alerts (failed backup, failed upgrade, audit-chain check during
  backup), called as `<command> "<title>" "<message>" <priority>` (0 normal, 1 high). Set it: without it
  a failed backup can't tell you by itself.
- Logs: `sudo journalctl -u container-password-vault -u pvault-whois -u password-vault-backup`.

## 13. Clients

Every client must be built with your deployment profile (section 3). Build instructions are in the
README's Building from source (internal development note).

- **Linux desktop** (daemon, CLI, desktop app, quick picker, native-messaging host): release-build
  with the profile, install the binaries into a root-owned prefix (`/opt/pvault/bin`; the daemon
  refuses helper binaries it doesn't trust), and run the daemon as a systemd user unit.
  `scripts/install-desktop-remote.sh` does this from a build host to a desktop over ssh
  (`--host <ssh host>`), then prints the root step to run on the desktop. Details:
  [docs/linux-tray.md](linux-tray.md), [docs/linux-fill.md](linux-fill.md),
  [docs/linux-ssh-agent.md](linux-ssh-agent.md), [docs/linux-keyring-switch.md](linux-keyring-switch.md)
  and [crates/pvault-desktop/TESTING.md](../crates/pvault-desktop/TESTING.md). TPM quick unlock needs
  your user in group `tss`.
- **Browser extension** (Edge/Chromium): `extension/build.sh prod` with the profile; load
  `extension/dist/prod` unpacked, and install the native-messaging host with
  `PVAULT_EXTENSION_ID` set to the extension's id (the install script does;
  `PVAULT_EXTENSION_ID=$(node scripts/lib/extension-keys.mjs prod)` is the id of the build from your
  keys). See [extension/README.md](../extension/README.md).
- **Windows**: `scripts/windows-package.sh` cross-compiles a zip with an installer script; see
  `scripts/windows/README-windows.txt`. Not yet run on real Windows.
- **Android**: [apps/android/README.md](../apps/android/README.md). Built and unit-tested, not yet
  run on a phone.
- **iOS / iPadOS**: [apps/ios/README.md](../apps/ios/README.md). Needs a paid Apple Developer team
  for AutoFill and the associated domain; then `sudo bash deploy/setup.sh --apple <TEAM_ID> <bundle id>`
  on the server.
- **Web viewer**: served by the server itself at `https://vault.example.com/` (read-only quick
  lookup, a security key at every sign-in). It trusts the server for its code.

## 14. Troubleshooting

| Symptom | Check |
|---|---|
| `setup.sh` exits 3 after creating users | `pvault-whois` isn't in `tailscale-api` yet ([Tailscale](self-hosting/tailscale.md#the-tailscaled-socket-group)). |
| "Caddy's admin API answers on 127.0.0.1:2019" | Move it to a unix socket (section 5). |
| "/run/tailscale is root:root 755, want root:tailscale-api 750" | The tailscaled drop-in is missing or tailscaled wasn't restarted ([Tailscale](self-hosting/tailscale.md#the-tailscaled-socket-group)). |
| "group caddy has members" | Remove them: `server.sock` trusts that whole group. |
| `/readyz` 503 `{"failing":["shim"]}` | `systemctl status pvault-whois`; `id pvault-whois` (still in `tailscale-api`?); `tailscale status` (logged in?). |
| `/readyz` 503 `disk` | Less than 1 GiB free on the data filesystem. |
| `setup.sh` exits 4 | The policy has loosenings (⚠ / ⚠⚠) that weren't accepted: read the summary, then `--accept-loosening` (⚠) or `--accept-loosening=all` (⚠⚠), or confirm interactively. Nothing was written. |
| `setup.sh` exits 2 naming `without_mds` | No verified FIDO metadata yet: choose `yubikey` or `refuse` (`--interactive`, or `[server.webauthn] without_mds` in the file). The server won't start without the choice. |
| "the FIDO metadata download failed" | The server has no internet access, or FIDO's service is down. Registrations follow `without_mds` until it works; the server retries itself. |
| "pins no address: write PVAULT_ROUTE_CHECK=none" | api.md §21.3: without pinned addresses the profile must say `PVAULT_ROUTE_CHECK=none` (the client builds refuse it otherwise). |
| `--add-client` refused with gate `none` | There is no device list at the network layer; admit networks with `gate.sources` (`--interactive`). |
| Every device gets 403 | The device isn't in `clients.conf` (`--add-client`), Caddy wasn't reloaded, or the site block doesn't import the gate file. |
| A listed device gets 403 from the server (not Caddy) | Gate 2: the device's login isn't `PVAULT_OWNER_LOGIN`, it became tagged or shared, or its StableID changed (re-added to the tailnet): `--remove-client` and `--add-client` it again. |
| Clients say Tailscale is not connected | Tailscale off on the device, or its VPN doesn't route both pinned addresses. |
| TLS errors in clients | The certificate isn't for the profile's host, or the client was built with another profile (placeholder builds print a warning when built). |
| `extension/build.sh prod` refuses | No deployment profile (section 3). |
| "Password Vault: backup failed" or "backup incomplete" | The message says what; `sudo journalctl -u password-vault-backup` has the rest. Exit codes: section 9. |
| "Password Vault: backup overdue" | No good backup for 36 hours: `systemctl list-timers password-vault-backup.timer`, then `sudo systemctl start password-vault-backup.service` and its log. |
| Backup exits 3 | No `/etc/password-vault/backup-age-recipients` (section 9). |
| Backup exits 4 | The backup is good; the second disk is missing or full (section 9). |
| Upgrade not ready | `sudo journalctl -u container-password-vault -n 50`; roll back with `sudo bash deploy/setup.sh --rollback` (section 11). |

## 15. Uninstall

`setup.sh` prints the exact commands at the end of every run. In short (data, config and backups
stay until you delete them):

```sh
sudo systemctl disable --now container-password-vault.service pvault-whois.service password-vault-backup.timer
sudo rm -f /etc/systemd/system/{container-password-vault,pvault-whois,password-vault-backup,password-vault-backup-failed}.service \
  /etc/systemd/system/password-vault-backup.timer /etc/tmpfiles.d/password-vault.conf \
  /usr/local/libexec/pvault-whois /usr/local/libexec/pvault-admin /usr/local/sbin/password-vault-backup.sh
sudo systemctl daemon-reload
# Caddy: remove the site block and /etc/caddy/password-vault-gate.caddy, then reload.
# nginx: remove the include line and /etc/nginx/snippets/password-vault-gate.conf, then reload.
# The rest is for gate tailscale only:
sudo gpasswd -d pvault-whois tailscale-api
sudo podman secret rm pvault-pushover; sudo userdel pvault-whois; sudo userdel pvault   # optional
```

## 16. Hardening checklist

- [ ] The server is reachable only over your VPN or LAN: the proxy binds those addresses, no port
      forwards, nothing on the WAN.
- [ ] The install policy is what you meant: `sudo bash deploy/setup.sh --policy-show` lists every
      value that differs from Strict and every warning; the clients were rebuilt after its last
      change of the client part.
- [ ] The profile pins the server's address (no TM-R34 warning), with a route check.
- [ ] The proxy's admin API, if it has one, is a unix socket (or off); the proxy group has no members.
- Gate `tailscale`:
  - [ ] Tailnet ACL grants `tcp:443` on the server's IPv4 **and** IPv6 only to whom it should.
  - [ ] Server node key expiry off; Tailscale updates on.
  - [ ] tailscaled's socket directory is `root:tailscale-api 0750`; `pvault-whois` is a member,
        `pvault` is not.
  - [ ] `clients.conf` lists only devices you trust with the vault; no CI runners, no devices
        running third-party code, never the server itself.
  - [ ] `PVAULT_OWNER_LOGIN` is your own login, and only your devices are under it.
- Gate `none`:
  - [ ] `gate.sources` lists only your VPN's or LAN's ranges; only devices you trust are on them.
- [ ] Backup recipients set; the age identity and the recovery kit are offline; restores tested.
- [ ] Off-box copies are pulled regularly and are encrypted.
- [ ] Health checks alert you (section 12); Pushover uses an application of its own.
- [ ] The setup token was read only at sign-up and is gone afterwards.
- [ ] Clients were built with your profile, from a commit you reviewed or trust; the extension's
      prod build is reproducible (`extension/build.sh prod` twice gives identical files).
- [ ] The image is pinned to a commit (`setup.sh --verify` checks it); upgrade deliberately.
- [ ] The web viewer is used only where you have no native client (it trusts the server's code).
