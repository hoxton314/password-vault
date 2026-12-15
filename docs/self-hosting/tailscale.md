# Network access with Tailscale (gate `tailscale`)

The default gate mode ([SELF-HOSTING.md §4](../SELF-HOSTING.md#4-network-access), api.md §21.1).
The server's gate 2 asks tailscaled's LocalAPI which node and which login an IP belongs to, and the
clients pin the server's Tailscale addresses. `policy.toml`: `[gate] mode = "tailscale"` (also what
the server does without a `policy.toml`).

**Why the identity gate exists.** Gate 1 (the proxy's IP allowlist) is a static snapshot; gate 2
checks the live identity of every request: the exact Tailscale node (StableID) is one you listed, it
belongs to the owner's login, it is not tagged and not the server itself. A device you didn't list, a
device of another user shared into your tailnet, a tagged CI or server node, or a process on the
server itself (whose requests arrive from the server's own tailnet IP) gets 403 even if it can reach
the port. The threat model behind it is in [threat-model.md](../spec/threat-model.md) (X3, X4, X18,
X19) and [research/tailscale-gate.md](../spec/research/tailscale-gate.md).

## Profile and host settings

```sh
# deploy/profile.env
PVAULT_SERVER_HOST=vault.example.com
PVAULT_SERVER_IPV4=100.64.0.10          # tailscale ip -4 on the server (required with this gate)
PVAULT_SERVER_IPV6=fd7a:115c:a1e0::a    # tailscale ip -6
# PVAULT_ROUTE_CHECK=tailscale          # the default with pinned addresses

# deploy/host.env
PVAULT_OWNER_LOGIN=alice@example.com    # the login that owns your vault-client devices
```

`[gate.tailscale] logins` in `policy.toml` may list up to 16 logins; empty means
`PVAULT_OWNER_LOGIN`.

## Server node

- Log the server in to your tailnet and turn **key expiry off** for it in the admin console.
- Don't use the server as a subnet router or exit node for client traffic you rely on.
- Don't enable tailnet DNS on the server if your tailnet DNS runs on the server itself (a
  circular dependency at boot).

## The tailscaled socket group

By default tailscaled's LocalAPI socket (`/run/tailscale/tailscaled.sock`) is world-writable, so any
local user could query the peer map or open connections as the server. The vault requires it to be
restricted to a group, `tailscale-api`, with the shim's user in it:

```sh
sudo groupadd --system tailscale-api
sudo install -d /etc/systemd/system/tailscaled.service.d
sudo tee /etc/systemd/system/tailscaled.service.d/20-socket-group.conf <<'EOF'
# LocalAPI access = root + group tailscale-api. tailscaled makes the socket 0666 but leaves an
# existing parent directory alone, so gate the directory. systemd re-chowns RuntimeDirectory to
# root:root before every command of the unit, so the directory chgrp must be the LAST ExecStartPost.
[Service]
RuntimeDirectoryMode=0750
ExecStartPost=-/bin/chgrp tailscale-api /run/tailscale/tailscaled.sock
ExecStartPost=-/bin/chmod 0660 /run/tailscale/tailscaled.sock
ExecStartPost=-/bin/chgrp tailscale-api /run/tailscale
EOF
sudo systemctl daemon-reload && sudo systemctl restart tailscaled   # brief tailnet interruption
stat -c '%U:%G %a' /run/tailscale                                   # root:tailscale-api 750
```

Add `pvault-whois` to the group after `setup.sh` has created the user (it stops and tells you):
`sudo gpasswd -a pvault-whois tailscale-api`. Other users that need the `tailscale` CLI (your admin
user) can join the group too; the server's uid `pvault` must not.

## Tailscale ACL

The firewall usually trusts the whole `tailscale0` interface, so who may reach the server's `:443`
is decided by your tailnet ACL. Grant `tcp:443` on the server's **IPv4 and IPv6** addresses only to
the users and devices that should reach any HTTPS service there. The vault's own gates still apply
on top. A grant to the IPv4 address alone does not cover the IPv6 one.

## Client devices and `clients.conf`

Each client device must be a Tailscale node of the owner's login (not shared-in, not tagged, not
advertising routes or an exit node), and Tailscale must be connected whenever the app is used:
native clients only connect through the tailnet route (on Linux they bind to `tailscale0`; the
phone apps check that the VPN routes both pinned addresses before sending anything).

The devices are listed in `/etc/password-vault/clients.conf`, through `setup.sh` only:

```sh
sudo bash deploy/setup.sh --add-client laptop        # Tailscale name or StableID
sudo bash deploy/setup.sh --remove-client laptop
```

Each device is checked against the live netmap and refused if it is the server itself, tagged, not
the owner's, shared-in, advertising routes, or an exit node. List only devices you trust with the
vault: a device that runs other people's code (a CI runner, a home-automation box with third-party
add-ons) would pass a login-only check, which is why the list is explicit. The proxy's allowlist
(gate 1) is rendered from the same list on every run.

## Checks

`sudo bash deploy/setup.sh --verify` checks, for this mode:

- `server.sock` (`pvault:caddy 660`), `health.sock` (`pvault:pvault 600`) and `whois.sock`
  (`pvault-whois:pvault 660`); your own user can connect to none of them.
- `/healthz` and `/readyz` are 200 (`/readyz` asks the shim about the server's own address).
- `server.sock` without `X-Pvault-Peer`, and with the server's own address as the peer: 403.
- The proxy's user can't talk to `whois.sock`; the shim refuses root; `pvault-whois` is in
  `tailscale-api` and `pvault` is not.
- `https://vault.example.com/v1/meta` from the server: 403 (gate 1), also with a forged
  `X-Pvault-Peer`.

`bash deploy/verify.sh` (unprivileged) adds the shim's sandbox settings and that the server's own
tailnet addresses are not in the gate's allowlist. From a listed device,
`https://vault.example.com/v1/meta` answers 200.
