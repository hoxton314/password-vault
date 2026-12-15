# Network access with WireGuard (gate `none`)

An example of [SELF-HOSTING.md §4](../SELF-HOSTING.md#4-network-access) without Tailscale: a
WireGuard interface on the server, one peer per client device, the reverse proxy bound to the
server's WireGuard address, and the clients pinned to that address over `wg0` (api.md §21).

With gate `none` the server has no identity gate at the network layer: who may reach it is decided
by your WireGuard peers and `gate.sources`. Device enrolment (master password plus a security key or
an approval) is the vault's own device authorisation, as it is in every mode.

## WireGuard on the server

A sketch with placeholder addresses (the WireGuard subnet `10.8.0.0/24`, the server `10.8.0.1`):

```ini
# /etc/wireguard/wg0.conf (root 0600)
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <the server's private key>

[Peer]   # laptop
PublicKey = <the laptop's public key>
AllowedIPs = 10.8.0.21/32

[Peer]   # phone
PublicKey = <the phone's public key>
AllowedIPs = 10.8.0.22/32
```

`sudo systemctl enable --now wg-quick@wg0`. Each device gets a matching configuration whose
`AllowedIPs` includes `10.8.0.1/32`. Open UDP 51820 in the firewall for the peers' networks.

**Binding is not enough.** Binding the proxy to `10.8.0.1` (below) chooses the destination
address, not the interface: Linux accepts packets for any local address on any interface (the
"weak host" model), so a machine on your LAN that routes `10.8.0.1` to the server reaches `:443`
without WireGuard. Add a firewall rule that drops `:443` arriving on anything but `wg0`, e.g. with
nftables:

```sh
sudo nft add rule inet filter input iifname != "wg0" ip daddr 10.8.0.1 tcp dport 443 drop
```

(or the same in your firewall's own configuration; make it persistent). WireGuard itself makes sure
a packet from `10.8.0.21` on `wg0` came from the peer that holds that key.

## Profile

```sh
# deploy/profile.env
PVAULT_SERVER_HOST=vault.example.com
PVAULT_SERVER_IPV4=10.8.0.1          # the server's WireGuard address: clients connect only there
PVAULT_ROUTE_CHECK=vpn:wg0           # Linux binds to wg0; the phone apps check the VPN route
```

Leave `PVAULT_SERVER_IPV6` empty unless the tunnel carries IPv6 too. `PVAULT_OWNER_LOGIN` in
`host.env` is not needed.

## Install policy

```sh
sudo bash deploy/setup.sh --interactive     # gate mode: none; sources: 10.8.0.21/32 10.8.0.22/32
```

or the same from a file (`sudo bash deploy/setup.sh --policy wg.toml --accept-loosening`):

```toml
preset = "strict"
[server.gate]
mode = "none"
sources = ["10.8.0.21/32", "10.8.0.22/32"]   # one entry per peer; the proxy renders it as its allowlist
[server.webauthn]
without_mds = "yubikey"         # or "refuse"; see SELF-HOSTING.md §6
```

List each peer's address (`/32`, or `/128` for an IPv6 tunnel address), never the whole subnet:
`10.8.0.0/24` would include `10.8.0.1`, the server itself, so any process on the server would pass the
source check (the installer warns, ⚠). Add a peer's address when you add the peer
(`setup.sh --interactive` again, or edit `policy.toml` and run `setup.sh`).

`sessions.peer_binding` follows to `prefix` (a session stays on the address it was opened from;
IPv6 by its /64). The installer shows the gate-none warning (⚠) and asks you to confirm it.
`setup.sh` then leaves out the whois shim, `clients.conf` and the `tailscale-api` checks; with
gate `tailscale` installed before, it stops and removes the shim's unit (the user stays).

## Reverse proxy

Bind the vault's site to the WireGuard address only:

```caddyfile
vault.example.com {
    bind 10.8.0.1
    tls {
        dns <provider> {env.DNS_API_TOKEN}
    }
    import /etc/caddy/password-vault-gate.caddy
}
```

The rendered gate file has `@clients remote_ip 10.8.0.21/32 10.8.0.22/32` in front of the proxy to `server.sock`.
For nginx (`PVAULT_PROXY=nginx` in `host.env`) the server block `listen 10.8.0.1:443 ssl;` includes
`/etc/nginx/snippets/password-vault-gate.conf`, which has `allow 10.8.0.21/32; allow 10.8.0.22/32; deny all;`.

**DNS.** `A vault.example.com → 10.8.0.1` for the browsers (the extension and the web viewer); native
clients don't ask DNS.

## Checks

`sudo bash deploy/setup.sh --verify` checks, for this mode:

- `server.sock` (`pvault:<proxy group> 660`) and `health.sock` (`pvault:pvault 600`); your own user
  can connect to neither. No `whois.sock` and no `pvault-whois` service.
- `/healthz` and `/readyz` are 200.
- `server.sock` without `X-Pvault-Peer`: 403.
- `/etc/password-vault/policy.toml` is `root:pvault 0640` and `server.toml` has its `[policy]`.
- `https://vault.example.com/v1/meta` from the server itself: shown; expect 403, since
  `gate.sources` lists the peers only and not `10.8.0.1`.

From a WireGuard peer, `https://vault.example.com/v1/meta` answers 200; from anywhere else the
connection fails (the proxy listens only on `10.8.0.1` and the firewall drops `:443` off `wg0`) or
gets 403.
