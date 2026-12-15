# Other VPNs, or a LAN only (gate `none`)

Any network that you control can carry the vault's traffic: another VPN, a LAN behind a firewall,
a reverse proxy on the edge of your home network. Set the gate mode to `none`
([SELF-HOSTING.md §4](../SELF-HOSTING.md#4-network-access), api.md §21) and decide what reaches the
proxy yourself. [wireguard.md](wireguard.md) is a worked example of the same mode.

## What gate `none` means

- **Network admission is your job.** The server accepts every request your proxy forwards to
  `server.sock` (with `gate.sources`, only those from the listed CIDRs). The vault's own sign-in and
  device enrolment are then the only protection. The installer says so (⚠):

  > The server will accept requests from any address your proxy forwards. Make sure only your VPN
  > or LAN can reach it; the vault's own sign-in and device enrolment are then the only protection.

- **`gate.sources`** (CIDRs, e.g. `["192.168.50.0/24", "fd00:50::/64"]`) is checked twice: the proxy
  allowlist that `setup.sh` renders, and the server itself. List your client devices' addresses,
  not a range that includes the server's own address (the installer warns, ⚠: any process on the
  server would pass). Leave it empty only when something else restricts the sources; then (and for
  a list that admits every address, such as `0.0.0.0/0` or `::/0`) the installer adds (⚠):

  > Rate-limit blocks follow the source address; an attacker who can change addresses gets more
  > guesses before the alerts (the master password's 80 bits are the defence).

  Such a list together with `accounts.min_security_keys = 0` is refused (a keyless account open to
  any source).

- **Sessions and rate limits follow the peer address** (`X-Pvault-Peer`, set by the proxy from the
  connection): `sessions.peer_binding = "prefix"` by default (IPv4 exact, IPv6 /64), `exact`, or
  `off` (⚠).

- **No device list at the network layer.** `--add-client` / `--remove-client` are refused; devices
  enrol in the app.

## The profile: pinned or not

| Profile | Clients connect to | Installer |
|---|---|---|
| `PVAULT_SERVER_IPV4` / `_IPV6` = the server's address on your network, `PVAULT_ROUTE_CHECK=vpn:<interface>` | only that address, through that interface | no warning |
| the same with `PVAULT_ROUTE_CHECK=none` | only that address, over any route | ⚠ (route not checked) |
| no address, `PVAULT_ROUTE_CHECK=none` (required then) | the host name through DNS, normal TLS | ⚠ (TM-R34) |

Without a pinned address the installer warns:

> A DNS or certificate attacker (for example whoever holds your DNS provider's API token) can
> receive your clients' sign-ins and AuthKeys.

Pinning a stable address on your VPN or LAN is the better choice wherever you can.

## Install

```sh
sudo bash deploy/setup.sh --interactive     # gate mode: none, then your sources
```

Bind the proxy to the server's address on that network only (Caddy `bind`, nginx `listen`), and
add a firewall rule that drops `:443` arriving on other interfaces (binding picks the address, not
the interface; see [wireguard.md](wireguard.md#wireguard-on-the-server)), and
import or include the rendered gate file as in [SELF-HOSTING.md §5](../SELF-HOSTING.md#5-reverse-proxy).
A proxy in front of that proxy must be configured as trusted **in the proxy** (so the inner one
sets `X-Pvault-Peer` to the real client address), never in the server (api.md §21.2).

## Checks

`sudo bash deploy/setup.sh --verify` checks, for this mode:

- `server.sock` (`pvault:<proxy group> 660`) and `health.sock` (`pvault:pvault 600`); your own user
  can connect to neither; no whois shim runs.
- `/healthz` and `/readyz` are 200; `server.sock` without `X-Pvault-Peer` is 403.
- `policy.toml` is `root:pvault 0640` and `server.toml` has its `[policy]`.
- `https://vault.example.com/v1/meta` from the server is shown for information (with an empty
  `gate.sources` there is no address check to verify).

Then check from outside what you rely on: from a device that should not reach the vault, the
connection must fail or get 403.
