# Research: the Tailscale access gate (D16, D23, D26, D27, D47)

Phase 0, wave 1. Scope: what a process holding tailscaled's LocalAPI socket can do, how the server can run
its per-request `whois` check (D23) safely, how it learns the client IP, and how that fits the existing
Caddy `remote_ip` allowlist on the server. Decisions D16 and D23 stand. The owner has since decided the
plumbing: a host-side whois shim (D26), Caddy → server over a unix socket (D27), and an explicit list of
vault-client devices checked by both layers (D47). This document now describes that design; the option
comparison in §2 is kept as the rationale.

Everything here was checked on 2026-11-12 against the server as it runs today, and against the tailscale source
at tag **v1.104.5** (the version installed on the server, `tailscale version` = 1.104.5) and Caddy **v2.11.3**
(the custom `/usr/local/bin/caddy`). Source links below are pinned to those tags.

## Summary

- "Read-only mount of the socket" does **not** make the LocalAPI read-only. A read-only bind mount stops
  nothing: `connect()` on a unix socket ignores the mount's `ro` flag (verified below). What tailscaled
  grants depends **only on the uid of the connecting process** (`SO_PEERCRED`).
- uid 0 gets full write access: log out, change prefs, configure Serve/Funnel, fetch certs, read and write
  Taildrop files, shut the daemon down. A rootful podman container whose process runs as uid 0 without a
  user namespace **is** uid 0 to tailscaled. One missing `--user` flag turns "whois access" into full
  control of the server's tailnet node.
- A non-root uid gets "read" access, which is still a lot: the whole peer list, `whois` of anyone, Serve
  config, and two handlers with **no permission check at all** (`ping`, `dial`: open TCP connections into
  the tailnet as the server).
- **Design (D26): option (b)**, a small host-side shim (static non-root user `pvault-whois`) that only
  answers `whois` for a validated tailnet IP and exposes its own unix socket to the container. The
  container never sees tailscaled's socket. Since 2026-11-12 tailscaled's socket is group-gated
  (`tailscale-api`), so `pvault-whois` must be a member of that group (§1.1).
- **Design (D27):** Caddy reaches the server over a **unix socket**, so the forwarded client IP can only
  come from Caddy. There is no TCP listener.
- **Design (D47):** "any node of the owner's login" is too wide. Both layers check an explicit
  **vault-client node list** of StableIDs in `/etc/password-vault/clients.conf` (§4.5).
- **Fixed on the server (2026-11-12):** the server's own tailnet IP was in the `owner_ips` allowlists and
  `whois(100.64.0.10)` returns the owner's login, so any local process passed both layers. `the host vhost helper`
  now excludes Self, and the vault's list and the server's `self == false` check exclude it too (§4.3).
- **Precondition met (2026-11-12):** Caddy's admin API, which used to be unauthenticated on
  `127.0.0.1:2019`, is now a caddy-only unix socket. The deploy script still checks it (§3.1).

## 1. What the LocalAPI socket allows

### 1.1 The socket on the server

State on 2026-11-12, after `~/the tailscaled socket-group drop-in` (checked read-only with `stat`
and `getent`):

```
drwxr-x--- root tailscale-api  /run/tailscale                    (0750; /var/run is a symlink to /run)
srw-rw---- root tailscale-api  /run/tailscale/tailscaled.sock    (0660)
tailscale-api:x:977:alice,statuspanel,the desktop
```

tailscaled itself always creates the socket 0666. The drop-in `tailscaled.service.d/20-socket-group.conf`
sets `RuntimeDirectoryMode=0750` and fixes group and mode in `ExecStartPost=` lines. systemd re-chowns a
unit's `RuntimeDirectory=` to the unit's user before **every** command it spawns, so the `chgrp` of the
directory must be the **last** `ExecStartPost=` line (deployment note). Until it runs, the directory is
`root:root 0750`, which fails closed.

So only root and members of `tailscale-api` can connect. **`pvault-whois` must be added to `MEMBERS` in
`the tailscaled socket-group drop-in`** (re-run the script, then restart the shim); the vault's deploy script
checks membership and refuses otherwise. The vault container's uid must never be a member.

Historical: until 2026-11-12 the socket was `root:root 0666`, so every local uid (including `claude` and
every service user) could connect and use the unchecked endpoints of §1.4. Statements below about "any
non-root uid" describe what tailscaled grants **once a process can connect**; today that means members of
`tailscale-api`.

tailscaled runs as root. There is no `OperatorUser` set (`tailscale debug prefs` omits the field, which
is `json:",omitempty"`).

### 1.2 How tailscaled decides permissions (Linux)

tailscaled reads the peer's credentials from the socket (`SO_PEERCRED`) and sets three flags on the LocalAPI
handler ([ipn/ipnserver/server.go](https://github.com/tailscale/tailscale/blob/v1.104.5/ipn/ipnserver/server.go),
`serveHTTP` → `actor.Permissions`, `actor.CanFetchCerts`):

- `PermitRead` is always true for a unix-socket peer.
- `PermitWrite = !IsReadonlyConn(...)` ([ipn/ipnauth/ipnauth.go](https://github.com/tailscale/tailscale/blob/v1.104.5/ipn/ipnauth/ipnauth.go)).
  Write is granted when the peer uid is:
  1. `0` (root), or
  2. the same non-root uid tailscaled runs as (not the case here: it runs as root), or
  3. the configured `--operator` user (`tailscale set --operator=<user>`; none on the server), or
  4. a "local admin". On Linux `isLocalAdmin` always returns an error ("no system admin group found"),
     so membership of `sudo` does **not** grant write. (It only does on macOS `admin` / QNAP.)
  Anything else, including an unknown or unmappable uid, is read-only.
- `PermitCert` is true when the peer uid equals `TS_PERMIT_CERT_UID` (not set here). It allows only the
  `cert/` endpoint (this is how Caddy's `get_certificate tailscale` normally gets certs without root).

Note the "read-only" comment in the source itself: *"Read-only also means it's not allowed to access
sensitive information, which admittedly doesn't follow from the name. Consider this 'IsUnprivileged'."*

Every LocalAPI request must also carry `Host: local-tailscaled.sock` (or no Host) and **no** `Origin` or
`Referer` header, or it gets 403 (`Handler.ServeHTTP` in
[ipn/localapi/localapi.go](https://github.com/tailscale/tailscale/blob/v1.104.5/ipn/localapi/localapi.go)).
That blocks browsers, not local processes.

**Containers.** The kernel translates `SO_PEERCRED` into the reader's user namespace. With rootful podman
and no `--userns`, container uid 0 is host uid 0, so the container is root to tailscaled. With
`--user 1000` it is uid 1000 (alice): read-only. With `--userns=auto` its uid 0 maps to a high host uid:
read-only.

### 1.3 "Read-only mount" of a unix socket: verified, it does nothing

Claim: `connect()` to a unix socket path ignores the mount's read-only flag. Kernel reasoning:
`unix_find_bsd()` ([net/unix/af_unix.c](https://github.com/torvalds/linux/blob/v6.12/net/unix/af_unix.c))
checks `path_permission(&path, MAY_WRITE)`, which is the inode's mode bits. The read-only check in
`sb_permission()` ([fs/namei.c](https://github.com/torvalds/linux/blob/v6.12/fs/namei.c)) returns `EROFS`
only for regular files, directories and symlinks, never for sockets, and `connect()` never calls
`mnt_want_write()`.

Test run on the server (6.12, as alice, in an unprivileged user + mount namespace, with a throw-away socket,
not tailscaled's):

```
$ unshare -rm sh -c 'mount --bind test.sock ro/test.sock && mount -o remount,bind,ro ro/test.sock \
    && grep ro/test.sock /proc/self/mountinfo && python3 cli.py ro/test.sock'
.../ro/test.sock ro,nosuid,nodev
connected, got: hello-from-server
```

The mount is `ro`, the client connects and talks to the server. `podman run -v sock:sock:ro` is the same
thing. **The only real controls are the uid the client runs as and the socket's file mode.**

### 1.4 Endpoints by permission level (v1.104.5)

Built from the handler table in `ipn/localapi/*.go` and the `localapi.Register` calls in `feature/*`. Each
handler checks `h.PermitRead` / `h.PermitWrite` itself; there is no central gate.

**No permission check at all (any process that can connect, i.e. root or a `tailscale-api` member):**

| Endpoint | What it does |
|---|---|
| `POST ping` | Disco / TSMP / ICMP ping to any tailnet IP from the server's node. |
| `POST dial` (`ts-dial` upgrade) | **Opens a TCP connection to any tailnet address as the server** (this is how `tailscale nc` works unprivileged). Lateral movement to anything the ACL lets the server reach: HA, the Mac, the desktop's sshd, the remote-agent daemon on the desktop. |
| `PUT drive/fileserver-address`, `drive/shares` | Taildrive. Only active with the `drive:share` node attribute, which the server does not have. |
| a few debug/introspection GETs (`debug-bus-graph`, `debug-bus-queues`, `tka/log`, `update/progress`, `debug-peer-relay-sessions`) | Internal state. |

**Read (any non-root uid that can connect):**

| Endpoint | Exposure |
|---|---|
| `whois` | Identity of any tailnet IP (the one we need). |
| `status` | Every peer: hostnames, tailnet IPs, OS, public endpoints, last seen, user logins, including the coworkers' and Bob's devices. |
| `watch-ipn-bus` | Live netmap and state changes (private keys are always redacted in this version). |
| `prefs` (GET) | Exit-node, routes, flags. |
| `serve-config` (GET), `cert-domains`, `dns-config`, `file-targets`, `tka/status`, `policy/`, `query-feature`, `debug-peer-endpoint-changes`, `debug-rejects`, `check-*` | Config and diagnostics. |
| `POST bugreport` | Writes a marker and **flushes local logs to Tailscale's log service**. |

**Write (root / operator only):**

| Endpoint | Danger |
|---|---|
| `prefs` (PATCH), `start`, `check-prefs`, `set-dns`, `set-use-exit-node-enabled` | Change routes, exit node, shields-up, accept-DNS (trap #2!), even set an operator. |
| `logout`, `login-interactive`, `reset-auth`, `set-expiry-sooner`, `shutdown`, `reload-config`, `profiles/` | Kill all HTTPS ingress (trap #7), switch accounts. |
| `serve-config` (POST) | Serve/**Funnel**: publish any local port to the internet if the tailnet allows Funnel. Breaks "nothing on WAN". |
| `cert/` (also `PermitCert`) | Fetch TLS certs + private keys for the node's ts.net name. |
| `files/`, `file-put/` | Read/delete received Taildrop files, send files to peers. |
| `id-token` | Mint an OIDC ID token for the node (workload identity to cloud providers). |
| `tka/*` | Tailnet lock operations. |
| `debug`, `debug-*`, `component-debug-logging`, `goroutines`, `pprof`, `metrics`, `logtap`, `debug-capture`, `dev-set-state-store`, `debug-rotate-disco-key` | Packet capture of tailnet traffic, state-store writes, log taps. |
| `update/install`, `alpha-set-device-attrs`, `disconnect-control`, `set-udp-gro-forwarding`, `dns-query`, `dns-osconfig` | Self-update, control-plane attributes, etc. |

Conclusion: giving the vault container the tailscaled socket gives it, at best, a full map of the tailnet
plus an unauthenticated tailnet dialer as the server; at worst (uid 0) full control of the node.

## 2. Options for the per-request whois (D23) — decided: (b) (D26)

The owner chose the host-side shim (D26). The table is kept as the reason for that choice.

| | (a) Mount tailscaled socket into container | (b) Host-side whois shim | (c) Caddy does whois | (d) `tsnet` in the server |
|---|---|---|---|---|
| What the container can reach | Everything in §1.4 for its uid; full write if uid 0 | One question: "who is IP X?" | Nothing Tailscale | Its own node |
| Failure if misconfigured | `--user` dropped → **root on tailnet node** | Shim bug → still read-only (shim runs non-root) | — | — |
| Independent second layer (D23) | Yes | Yes | **No**: both layers in Caddy | Yes |
| New moving parts | None | ~100-line stdlib service + unit | Custom Caddy rebuild with `caddy-tailscale` | Go-only library; server is Rust |
| Fits the server conventions | Yes | Yes (the desktop / webapp1 pattern) | Partly (custom binary already) | No (bypasses Caddy, new node, new cert path) |

**(a) Mount the socket.** Rejected (D26). `--user <non-root>` keeps it read-only, but the read surface is
large (`status`, `dial`, `ping`, `bugreport`), "read-only" hangs on one flag in the unit, and since
2026-11-12 the container uid would also have to join `tailscale-api`.

**(b) Host-side shim (the design, D26).** A small service on the host (Rust since D59, originally planned as Python like `pcpower` and
`webapp1`), static system user `pvault-whois` (non-root, so tailscaled itself gives it read-only access
whatever the shim's bugs), `ProtectSystem=strict`, `RestrictAddressFamilies=AF_UNIX`, `IPAddressDeny=any`.
It reaches tailscaled's socket through supplementary group **`tailscale-api`** (§1.1; the unit may also
set `SupplementaryGroups=tailscale-api`, but the deploy script adds the user to the group via the lockdown
script so the two stay in one place). It listens on `/run/pvault-whois/whois.sock` (mode 0660, group
`pvault` through a setgid directory, §3.2) and serves exactly one route:

- `GET /whois?addr=<ip>`: `addr` must parse as a bare IP inside `100.64.0.0/10` or `fd7a:115c:a1e0::/48`;
  anything else → 400. The shim forwards `GET /localapi/v0/whois?addr=<ip>` to tailscaled with
  `Host: local-tailscaled.sock`, 1 s timeout, and returns a **reduced** JSON:
  `{"login": "...", "node_stable_id": "...", "node_name": "...", "tagged": bool, "sharee": bool, "self": bool}`,
  or 404 when tailscaled has no match. `self` is true when the node is the server's own (StableID read from
  `status?peers=false` at start-up).
- No other path, no other method. The container never sees tailscaled's socket, so neither `dial` nor any
  write endpoint is reachable from it.
- **Peer check (TM-R11, defence in depth):** on every accepted connection the shim reads `SO_PEERCRED`
  and closes the connection unless the peer uid is the vault server's uid (`pvault`, from the shim's
  config). The socket mode already limits who can connect; this check also holds if the group or mode is
  ever wrong. It mirrors the server's check of the shim's uid (§2.1).

**(c) Caddy does it.** Rejected (D26). Two ways:
- [`tailscale/caddy-tailscale`](https://github.com/tailscale/caddy-tailscale) has a `tailscale_auth`
  directive. Without a tsnet listener it talks to the **local tailscaled** (`new(local.Client)`), calls
  `WhoIs(r.RemoteAddr)`, rejects tagged nodes and sets `{http.auth.user.id}` = LoginName. Caddy runs as
  user `caddy` → read-only, which is enough. The custom Caddy on the server currently has `dns.providers.cloudflare`
  and the stock `tls.get_certificate.tailscale`, **not** `tailscale_auth`; it would need an `xcaddy` rebuild
  with both modules, and the plugin is labelled experimental and pulls in all of tsnet.
- `forward_auth` to a helper like tailscale's own
  [`cmd/nginx-auth`](https://github.com/tailscale/tailscale/tree/v1.104.5/cmd/nginx-auth) (reads
  `Remote-Addr`/`Remote-Port` headers, returns `Tailscale-User` etc.). Works with stock Caddy.

Either makes the identity check dynamic (no re-run when a device is added), but it moves the second layer
into Caddy too, so a single Caddy/Caddyfile mistake removes both layers. That is not what D23 asks for.
Useful as a replacement for the static allowlist (see §4), not for the server-side check.

**(d) `tsnet` inside the server.** Rejected (D26). The server becomes its own tailnet node (e.g. `pvault`), gets whois
from its own embedded client, and ACLs can limit that node to the owner at the network layer (coworkers'
`tcp:443` grant is scoped to `100.64.0.10`, so it would not reach a new node). Strongest network
isolation, but: `tsnet` is Go, the server is Rust (only `libtailscale` C bindings, immature Rust
wrappers); it bypasses the Caddy/Cloudflare-TLS pattern; the container holds a node key and its own state;
another device to manage in the admin console. Not recommended now; worth a note if the server is ever
moved off the server.

### 2.1 whois request and response

Request (over the shim, or directly for reference):

```
GET /localapi/v0/whois?addr=100.101.102.103 HTTP/1.1
Host: local-tailscaled.sock
```

`addr` may be `ip` or `ip:port`; optional `proto=tcp|udp`. Port matters only for traffic tailscaled
proxies itself (netstack); for kernel-mode traffic to Caddy the IP alone is enough.

Responses (`serveWhoIsWithBackend`):
- 200, JSON `apitype.WhoIsResponse`:
  - `Node` (`tailcfg.Node`): `ID`, `StableID`, `Name` (FQDN), `User` (user ID), `Addresses`, `Tags`
    (omitted when empty), `Hostinfo` (`Hostname`, `OS`, `ShareeNode`, ...), `MachineAuthorized`,
    `ComputedName`, `Key`, `Endpoints`, `CapMap`, ...
  - `UserProfile`: `ID`, `LoginName`, `DisplayName`, `ProfilePicURL`.
  - `CapMap`: app capabilities granted from that node to this one by ACL grants (`null` today).
- 404 `no match for IP:port` (unknown IP), 400 bad `addr`, 403 permission denied.

Checked on the server: `tailscale whois --json` returns exactly this shape. For a tagged node, `UserProfile`
is the synthetic `tagged-devices` profile, so a LoginName check also rejects tags, but check `Tags` too.

**The server's rule (normative for `api.md`):** allow the request only if all of these hold:
1. the shim returned 200 within 1 s (any error, timeout or 404 → **deny**, fail closed);
2. `node_stable_id` is in the vault-client node list (§4.5, D47), exact string compare;
3. `login == "alice@example.com"` (exact, case-sensitive; redundant with 2, kept as a cross-check);
4. `tagged == false`;
5. `self == false` (see §4.3).

The shim's answer is only trusted after the server has checked, with `SO_PEERCRED` on the shim socket,
that the peer uid is the shim's static uid (§3.2, DC-28). The check is mutual: the shim answers only a
peer whose uid is `pvault` (§2(b), TM-R11).

It should record `node_stable_id` and `node_name` in the audit log for sign-ins and enrolments, and may bind
a session to the `node_stable_id` it was created from (a session cookie replayed from another node is then
rejected). `OPEN:` session-to-node binding; recommendation: yes, for sessions, not for the account.

**Caching.** whois is an in-memory netmap lookup in tailscaled plus one unix-socket round trip
(sub-millisecond). Recommendation: **no cache**, or a positive cache of at most 10 s keyed by IP and no
negative cache. A removed device or a reassigned IP should stop working within seconds, and the vault's
request rate does not justify more.

**Optional, stronger policy source:** Tailscale ACL grants can attach an application capability
(`"app": {"example.com/cap/pvault": [{}]}`) to the owner's devices only; it then shows up in
`WhoIsResponse.CapMap`. The server could require it in addition to the login. Cost: an ACL edit (owner
step) and one more thing to keep in sync. `OPEN:`, recommendation: not now.

## 3. How the server learns the client IP

- Caddy's `reverse_proxy` (v2.11.3, `addForwardedHeaders` in
  [reverseproxy.go](https://github.com/caddyserver/caddy/blob/v2.11.3/modules/caddyhttp/reverseproxy/reverseproxy.go))
  strips any incoming `X-Forwarded-For`/`-Proto`/`-Host` unless the peer is in `trusted_proxies`, then
  sets `X-Forwarded-For` to the immediate peer IP. The server's Caddyfile has **no** `trusted_proxies`, so the
  server gets exactly one IP, the real tailnet peer. Docs:
  [reverse_proxy defaults](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#defaults),
  [trusted_proxies](https://caddyserver.com/docs/caddyfile/options#trusted-proxies).
- Caddy's `remote_ip` matcher (layer 1) also uses the immediate peer, not headers.
- To not depend on that default staying untouched, the vhost **should** set its own header explicitly:
  `header_up X-Pvault-Peer {http.request.remote.host}`. `header_up` overwrites whatever the client sent.
  The server reads only that header and ignores `X-Forwarded-*` for identity.

**Spoofing risk, and why the listener is a unix socket (D27).** The header is only trustworthy if nothing
but Caddy can reach the server's listener. A TCP port such as the earlier `127.0.0.1:3460` would not do:
with rootful podman port publishing, a connection from the host's loopback arrives in the container from
the bridge gateway, which is the same source any host process gets when it connects to the container's
bridge IP directly. The server could not tell Caddy from the `claude` user or a host-network container, and
any of them could send a forged `X-Pvault-Peer: <owner's phone IP>`. So **Caddy → server is a unix socket**
(D27), as `pc.example.com` already does (`reverse_proxy unix//run/the desktop/the desktop.sock`): a socket directory bind-mounted
into the container, socket mode 0660 with group `caddy`, no published TCP port. Then only root and Caddy
can reach the server, and the header is trustworthy by construction. The container can keep bridge
networking for outbound HTTPS (HIBP proxy, D21) without listening on it.

### 3.1 Precondition: Caddy's admin API must be locked (DC-1, owner C6) — met 2026-11-12

"Only Caddy can reach `server.sock`, so `X-Pvault-Peer` is trustworthy" holds only while nobody but root
can **configure** Caddy. Until 2026-11-12 the Caddyfile had no `admin` directive, so Caddy's admin API
listened on `127.0.0.1:2019` without authentication (verified by the review: GET 200 as alice). Any local
uid, and any `--network host` container, could `POST /load` or `PATCH /config/...` and:
- add a route that proxies to `server.sock` with `header_up X-Pvault-Peer <an allowlisted IP>`: layer 1
  is not on that route, and layer 2 believes the forged peer;
- replace the vault vhost with its own page on the real hostname and certificate (phishing the master
  password);
- read TLS keys under `/var/lib/caddy`.

So **both layers fall to a writable admin API.**

**Status: done.** `~/the Caddy admin-socket setup` (applied 2026-11-12) set the global option
`admin unix//run/caddy/admin.sock|0600` and a drop-in `20-admin-socket.conf` (`RuntimeDirectory=caddy`):
`/run/caddy` is `caddy:caddy 0750`, the socket `caddy:caddy 0600`. `systemctl reload caddy` still works,
because `caddy reload` reads the admin address from the Caddyfile. Checked read-only on 2026-11-12:
`curl http://127.0.0.1:2019/` fails to connect.

What the vault still does, because the precondition must stay true:
- the deploy script refuses to install the vault vhost if `curl -s http://127.0.0.1:2019/config/`
  answers or the Caddyfile's global block has no `admin unix//…` line;
- `the host health-check script` alerts if `127.0.0.1:2019` ever answers again (probe as an unprivileged user).

### 3.2 Socket ownership and modes (DC-28)

Whoever creates a socket's directory first can plant a fake socket (Caddy would proxy to it; the server
would trust a fake shim). So every socket directory is created by systemd with a fixed owner, group and
mode before the service starts, never by the service or by hand. **`api.md` §1.1 is authoritative**
for the paths, owners and modes; this section matches it.

**Why plain `RuntimeDirectory=` is not enough here.** systemd creates a `RuntimeDirectory=` owned by the
unit's `User=`/`Group=` and re-chowns it to them before **every** command it spawns (`ExecStartPre`,
`ExecStart`, each `ExecStartPost`). The rootful podman unit runs as root, so its runtime
directory would be `root:root`: uid `pvault` inside the container could not even create its socket there.
And a socket gets the creating process's primary group (`pvault`), not `caddy`, unless the directory is
**setgid**.

**Mechanism (normative):**

- The directories are declared in `/etc/tmpfiles.d/password-vault.conf`, installed by the deploy script,
  **not** as `RuntimeDirectory=` of these units:

  ```
  d /run/password-vault         2750 pvault       caddy  -
  d /run/password-vault-health  0700 pvault       pvault -
  d /run/pvault-whois           2750 pvault-whois pvault -
  ```

  `systemd-tmpfiles-setup.service` creates them early at boot, before any service user runs, and `d`
  re-applies owner and mode when a directory already exists. Each unit also runs
  `ExecStartPre=+/usr/bin/systemd-tmpfiles --create /etc/tmpfiles.d/password-vault.conf`, so a
  directory that was removed or changed is fixed before every start. No `RuntimeDirectory=` in these
  units, so systemd never re-chowns them.
- The **setgid** bit (2750) makes a socket created inside inherit the directory's group: `server.sock`
  gets `caddy`, `whois.sock` gets `pvault`. Each process sets its socket mode itself (umask 0117 or an
  explicit `chmod` right after `bind()`, before `listen()`: 0660 for `server.sock` and `whois.sock`,
  0600 for `health.sock`).
- Fallback only (api.md §1.1): a chown/chgrp in the **last** `ExecStartPost=` line, as the tailscaled
  drop-in does. That doesn't fit the
  container unit, because the server has to create its socket during `ExecStart`, before the
  `ExecStartPost` lines run.
- Checks: the server refuses to start if a socket directory is not owned and moded as in the table, and
  unlinks a stale socket only if it owns it. The deploy test checks `stat` of every row below.

| Socket | Directory (tmpfiles.d) | Socket owner / mode | Who connects | Check |
|---|---|---|---|---|
| `/run/password-vault/server.sock` | `pvault:caddy` **2750** | `pvault:caddy` 0660 (group from setgid) | Caddy only | Caddy side: none possible; relies on dir ownership + §3.1 |
| `/run/password-vault-health/health.sock` | `pvault:pvault` 0700 | `pvault` 0600 | root (`the host health-check script`) | Own directory and own router (api.md §1.1): only `/healthz`, `/readyz`; test that `/v1/meta` → 404 there |
| `/run/pvault-whois/whois.sock` | `pvault-whois:pvault` **2750** | `pvault-whois:pvault` 0660 (group from setgid) | the vault server only | Mutual `SO_PEERCRED`: the server checks peer uid == `pvault-whois`, the shim checks peer uid == `pvault` |
| `/run/tailscale/tailscaled.sock` (existing) | `root:tailscale-api` 0750 (`RuntimeDirectory=` + last `ExecStartPost=` chgrp, drop-in `20-socket-group.conf`) | `root:tailscale-api` 0660 | root, `tailscale-api` members, incl. `pvault-whois` | §1.1; deploy script checks `pvault-whois` ∈ `tailscale-api` and that `pvault` is not |
| `/run/caddy/admin.sock` (existing) | `caddy:caddy` 0750 (`RuntimeDirectory=caddy`, drop-in `20-admin-socket.conf`; the unit runs as `caddy`, so the re-chown is harmless) | `caddy:caddy` 0600 | root, Caddy | §3.1 |

`pvault` is the container's dedicated non-root uid (mapped with `--user`); `pvault-whois` is the shim's
static user. Neither is in group `users` or `pcpower`. `pvault-whois` is in `tailscale-api`; `pvault` is
not. Group `pvault` contains only the container uid. Neither directory needs the other user in its
group: Caddy needs only group `caddy` on `/run/password-vault` (so the directory group must be `caddy`,
not `pvault`), and the container uid only group `pvault` on `/run/pvault-whois`.

## 4. The Caddy `remote_ip` allowlist

### 4.1 How the host vhost helper builds it

`owner_ips()` in `~/the host vhost helper` runs `tailscale status --json` at setup time and prints every
`TailscaleIPs` entry (v4 and v6) of every peer whose `UserID` equals `Self.UserID` (Self itself excluded
since 2026-11-12, §4.3).
`user_ips <login>...` adds peers whose user's `LoginName` is in the list. The setup script then writes
`@owner remote_ip <ips...>` + `handle @owner { reverse_proxy ... }` + `handle { respond 403 }` into a
managed block (`ensure_vhost`). The vault does **not** use `owner_ips()`: its list comes from
`clients.conf` (§4.5, D47).

Limitation: the list is a snapshot. A new owner device is refused (fail closed) until the script is re-run;
a removed device stays allowed until the next re-run.

### 4.2 Is the allowlist redundant once the server does whois?

No; keep it (D23 decided both, and this research supports it):
- It is an **independent data source** (a status snapshot) enforced by a **different process** (Caddy).
  A bug in the server's whois code, the shim, or tailscaled does not open the vault on its own.
- It keeps the coworkers (`tcp:443` to every vhost) away from all of the server's pre-login surface:
  sign-in, WebAuthn challenge endpoints, rate limiters, any parser bug.
- The re-run cost is small: new devices are rare and the failure mode is fail-closed.

If the re-run ever becomes a nuisance, replace the static list with Caddy `forward_auth` to the same shim
(`/caddy-check`, dynamic) and keep the server's own check. That keeps two enforcement points but they then
share the shim and tailscaled as one data source. `OPEN:`, recommendation: keep the static list for now.

### 4.3 the server itself passed both layers — fixed 2026-11-12

Finding (historical): `owner_ips()` included `Self`, so `100.64.0.10` (and its v6) is in both existing allowlists (checked:
present in both `@owner` lines). A process on the server that connects to `https://<vault>.example.com`, which
resolves to `100.64.0.10`, gets that same address as its source (`ip route get 100.64.0.10` → `dev lo
src 100.64.0.10`). And `whois(100.64.0.10)` returns the server node with the **owner's** `UserProfile`
(checked: same user ID as `Self.UserID`, no tags). So the `claude` agent user, every host-network
container (ci-runner, homepage, monitoring-agent), and any other local account passed layer 1 and
layer 2. Bridge containers come from `10.88.0.0/16` and are refused.

The vault still needs master password + YubiKey (D-series), so this is not a bypass of the vault, but it
does break D16 ("only the owner's Tailscale devices"). The vault's setup script **must** exclude Self's
addresses from its allowlist, and the server **must** reject `self == true` from the shim.

**Status: done** (owner C1). `owner_ips()` and `user_ips()` in `~/the host vhost helper` exclude Self,
and `wait_https_gated` expects 403 from the server itself. With the explicit node list of §4.5 the vault does
not use `owner_ips()` at all, and its deploy script refuses a listed node that is Self, so Self is
excluded by construction; the server's `self == false` check stays as a second guard.

### 4.4 Shared-in users (coworkers) and whois

`the host notes` says outbound-shared users don't appear in `tailscale status`. In the **JSON**
they do: on 2026-11-12 `tailscale status --json` had 4 peers belonging to the coworkers' logins, all
`InNetworkMap: true`, one online, and their logins in the `User` map. (They are absent from the plain-text
`tailscale status` output, which is presumably what the note was based on.) tailscaled must hold those
peers in its netmap to accept their packets, so `whois` resolves them to their own `LoginName`
(e.g. `carol@example.com`) with `Hostinfo.ShareeNode = true` (per `nginx-auth`'s handling). The server's
exact-login rule rejects them. If tailscaled ever has no match, whois returns 404 and the rule fails
closed; either way they are denied.

### 4.5 Vault-client node list (DC-2) — decided (D47)

Every node logged in as the owner is not a vault client. The review counted 10 such nodes, including the
Mac mini (runs coworker CI jobs as `alice`), a smart-home hub (third-party add-ons, kernel-mode Tailscale),
the KVM appliance (vendor firmware), the unmanaged Windows install, and desktop (the remote-agent daemon, reachable by
Bob's devices with a password). Any of them would pass a login-based gate.

**The design (D47):**
- One root-owned file, `/etc/password-vault/clients.conf` (root:pvault 0640), one line per vault client:
  `<StableID> <name>`, e.g. `nXXXXXXXXXXCNTRL iphone`. Chosen by the owner: phone, iPad, the laptop,
  desktop, Android. It is not in the vault DB and the server cannot write it.
- **Layer 1:** the deploy script reads the file, looks each StableID up in `tailscale status --json`, and
  writes `@clients remote_ip <their TailscaleIPs>` into the vhost. It refuses (and names the node) if a
  listed node is Self, is tagged, is not owned by `alice@example.com`, advertises routes, is an
  exit node, or is missing from the netmap.
- **Layer 2:** the server reads the same file at start-up (read-only bind mount; reload on SIGHUP or
  restart) and requires `node_stable_id ∈ list` (§2.1). The IP list in Caddy and the StableID list in the
  server come from the same file but are checked by different processes against different data (setup-time
  snapshot vs live netmap), so a reassigned IP fails layer 2 and a mis-written Caddy line fails layer 1.
- **Adding a device:** install Tailscale on it, find its StableID (`tailscale status --json`, or the admin
  console), add the line, run `sudo bash deploy/<gate script>` (rewrites the vhost, restarts the
  container or sends SIGHUP). Then enrol it in the vault as usual (WebAuthn etc.); the gate is only
  network admission. Removing a device: delete the line, re-run. Until the re-run a new device gets 403
  (fail closed).
- Optional extra (not default): an ACL app capability granted to those device names only, checked from
  `CapMap` (§2.1). Needs an ACL edit per device, so it duplicates the file; recommendation: not now.

This narrows D16's wording ("the owner's Tailscale devices") to "the owner's listed vault-client devices"
(D47).

## 5. The design

0. **Preconditions** (both met on the server since 2026-11-12; the deploy script still checks them): Caddy's
   admin API is a caddy-only 0600 unix socket (§3.1); tailscaled's socket is `root:tailscale-api` 0660 in a
   0750 directory, with `pvault-whois` a member of `tailscale-api` and the container uid not (§1.1).
1. Container: `container-password-vault`, rootful podman, `--user pvault` (dedicated non-root uid) and
   **no** tailscaled socket. No published TCP port; listens on `/run/password-vault/server.sock` and
   `/run/password-vault-health/health.sock`, directories from tmpfiles.d with the owners, setgid bits and
   modes of §3.2 (D27).
2. Caddy vhost via `ensure_vhost`: `@clients remote_ip <IPs of the listed StableIDs>` (§4.5, D47, not
   `owner_ips()`); `reverse_proxy unix//run/password-vault/server.sock { header_up X-Pvault-Peer
   {http.request.remote.host} }`; everything else 403. Re-run after changing the list.
3. Host shim `pvault-whois` (D26, D59: Rust, crate `crates/pvault-whois`, static user in group `tailscale-api`, sandboxed):
   `/run/pvault-whois/whois.sock`, one route `GET /whois?addr=<tailnet ip>`, reduced JSON, rejects
   non-tailnet input, flags `self`, and answers only a peer whose `SO_PEERCRED` uid is `pvault`.
4. Server: on every request, take `X-Pvault-Peer`, ask the shim (after checking its `SO_PEERCRED` uid),
   require `node_stable_id ∈ clients.conf`, `login == alice@example.com`, `!tagged`, `!self`; deny
   on any error or timeout; no cache (or ≤10 s positive cache). Log `node_stable_id` in the audit log.
5. Health check: `curl --unix-socket /run/password-vault-health/health.sock http://x/readyz` (separate
   router, api.md §1.1). `/readyz` already covers the shim: the server asks it about the server's own tailnet IP
   and fails with `shim` if there is no answer within 1 s (api.md §7.4), so the healthcheck never connects to
   the shim itself and the shim's `pvault`-only peer check stays strict. Also "admin API on
   127.0.0.1:2019 does not answer".
6. All of the above is root setup: a rerunnable `deploy/` script the owner runs with `sudo bash`.

## OPEN items

- `OPEN:` bind sessions to the whois `node_stable_id`. Recommendation: yes.
- `OPEN:` add an ACL app capability (`CapMap`) as an extra condition. Recommendation: not now.
- `OPEN:` dynamic Caddy layer via `forward_auth` instead of the static list. Recommendation: not now
  (and it would not fit the explicit node list anyway).

Settled since the review: Caddy → server is a unix socket (D27); the shim is Rust (D26 amended by D59); the
gate list is `clients.conf` (D47); the Caddy admin API precondition is met (§3.1). The loopback-port
source-IP question is moot with no TCP listener.

## Concerns for the owner

1. **The shim's group membership is one more thing to keep in sync.** `pvault-whois` reaches tailscaled
   only through group `tailscale-api`, which is managed by `MEMBERS` in
   `~/the tailscaled socket-group drop-in`, outside this repo. If the lockdown script is re-run
   without it, the shim gets EACCES and the gate fails closed (vault unreachable, not open). The vault's
   deploy script and `the host health-check script` should check membership and the shim's health so this shows up
   as an alert rather than a mystery 403.
2. **Remaining same-class exposure outside the vault's list.** Members of `tailscale-api` (alice,
   statuspanel, the desktop, and now `pvault-whois`) can still use the unchecked `dial`/`ping` endpoints (§1.4).
   That is upstream behaviour; the group keeps it small.
3. The note in `the host notes` about coworkers in `tailscale status` was corrected on
   2026-11-12 (they appear in the JSON, §4.4). No action for this design.

Resolved since the review: the `:ro` socket mount (D26 replaces it with the shim), the server in its own
allowlist (fixed in `the host vhost helper`, §4.3), the 0666 tailscaled socket (group-gated, §1.1), the Caddy admin
API (unix socket, §3.1), and D16's wording (D47).

## Review resolution

| Finding | Change in this document |
|---|---|
| DC-1 (critical) | §3.1: both layers fall to a writable Caddy admin API; a locked admin endpoint is a **precondition**. **Met 2026-11-12** (`admin unix//run/caddy/admin.sock\|0600`); the deploy script and `the host health-check script` keep checking it. |
| DC-2 (high) / B16 | §4.5: explicit vault-client StableID list in `/etc/password-vault/clients.conf`; layer 1 `remote_ip` built from it, layer 2 checks whois `node_stable_id` against it. **Decided by the owner (D47).** |
| DC-24 | No change: concerns the Actions cache server, not the gate. |
| DC-28 (low) | §3.2: systemd-created dirs with fixed owner/mode. After the spec review: tmpfiles.d with **setgid** dirs (2750) instead of `RuntimeDirectory=` (which a root unit re-chowns to root before every Exec line, trap #27), so sockets inherit `caddy` / `pvault`; `health.sock` in its own dir `/run/password-vault-health` (api.md §1.1); **mutual** `SO_PEERCRED` checks between server and shim (TM-R11). |
| C1 | §4.3: **fixed** in `the host vhost helper` (Self excluded); the vault does not use `owner_ips()` and refuses Self in `clients.conf`. |
| A1 / A2 | Shim and unix socket are the design (D26, D27); options (a), (c), (d) and the TCP listener removed as alternatives. |

## Owner decisions applied (2026-11-12)

- **D26** — the host-side whois shim (`pvault-whois`, static non-root user, own socket) is the design, not
  a recommendation; options (a), (c), (d) marked rejected. New fact: the shim must be in group
  `tailscale-api` (§1.1, §3.2, §5).
- **D27** — Caddy → server is a unix socket; the `127.0.0.1:3460` OPEN and the loopback source-IP check
  removed (§3, OPEN items).
- **D47** — `clients.conf` explicit device list checked by Caddy and the server is decided (§4.5, §2.1, §5);
  `OPEN (owner B16)` removed.
- Non-D facts (2026-11-12): tailscaled socket group-gated (§1.1, "every local uid" now historical); Caddy
  admin API precondition met (§3.1); the server-in-own-allowlist fixed (§4.3).
- **Spec review fixes (2026-11-12):** §3.2 socket directories now come from tmpfiles.d as setgid dirs
  (`RuntimeDirectory=` in a root unit can't give `pvault:caddy`); `health.sock` moved to
  `/run/password-vault-health/` (api.md §1.1); the shim checks the server's uid with `SO_PEERCRED`
  (TM-R11), alongside the server checking the shim.
