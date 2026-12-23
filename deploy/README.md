# deploy — operator runbook

Short reference for running the password-vault server. The full guide (requirements, architecture,
first install, reverse proxy, backups, troubleshooting, hardening) is
[docs/SELF-HOSTING.md](../docs/SELF-HOSTING.md). Design: [PLAN §5](../docs/PLAN.md),
[api.md §1.1–§1.2a, §7.4](../docs/spec/api.md), [tailscale-gate](../docs/spec/research/tailscale-gate.md).
Every root step is a script here that you run with `sudo bash`; each one prints its own rollback.

| File | Runs as | What |
|---|---|---|
| `setup.sh` | root | Install / refresh everything, idempotent. `--interactive`, `--policy FILE [--accept-loosening[=all]]`, `--policy-show`, `--add-client`, `--remove-client`, `--rotate-setup-token`, `--image REV`, `--rollback [--discard-changes]`, `--rebuild`, `--verify`, `--apple TEAM BUNDLE`; `--dry-run DIR` unprivileged. Prints its rollback. |
| `lib/policy.sh` | (sourced) | The install policy (install-policy.md §3–§6): the key table, presets, the TOML reader, checks, rendering, the anchor hash, the interactive questions. |
| `policy-warnings.txt` | — | The warning texts and their conditions (⚠⚠ / ⚠ / notes). |
| `tests/policy-test.sh` | unprivileged | Dry-run tests of the policy and the gate rendering (`PVAULT_ADMIN=… bash deploy/tests/policy-test.sh`). |
| `tests/data-dir-symlink-test.sh` | unprivileged | Regression test (audit run 2, TM-R33): a symlink planted as `blobs/` or `paste-blobs/` in the data dir is refused by `setup.sh` and `backup.sh` and never followed (`bash deploy/tests/data-dir-symlink-test.sh`; temp dir, stubs, no build needed). |
| `tests/backup-rollback-test.sh` | unprivileged | One alert per failed backup, a missing second disk, a full disk, and upgrade → `--rollback` with a stand-in server (`bash deploy/tests/backup-rollback-test.sh`; temp dir, stubs, no build needed). |
| `backup.sh` | root (timer) | Nightly backup; every failure sends one alert (`PVAULT_NOTIFY`). Installed as `/usr/local/sbin/password-vault-backup.sh` from the deployed commit's `git archive` tree. |
| `restore.sh` | root | Restore a snapshot or an encrypted copy; sets `restore_pending`; prints the review list. |
| `verify.sh` | unprivileged | Read-only checks, no sudo. |
| `Containerfile` | (build) | The server image; also carries the `pvault-whois` and `pvault-admin` binaries. |
| `profile.env.example` | — | Template of `profile.env`: the server's host name, its pinned addresses (optional) and the client trust anchors `PVAULT_POLICY_*` (clients are built with it too). |
| `host.env.example` | — | Template of `host.env`: data directory, owner login (gate tailscale), reverse proxy (Caddy or nginx), optional integrations. |

`profile.env` and `host.env` are gitignored; `PVAULT_PROFILE` / `PVAULT_HOST_ENV` can point at copies
kept outside the checkout (`sudo` drops the environment, so pass them as
`sudo env PVAULT_PROFILE=… PVAULT_HOST_ENV=… bash deploy/setup.sh`).

**`pvault-admin`** (`crates/pvault-admin`, D59) is the scripts' one helper, copied out of the image to
`/usr/local/libexec/pvault-admin` (root 0755) like the shim, so it always matches the server. It has
fixed, named operations only and never takes SQL: `clients check|resolve|remove|self-ips`,
`db query <db> signup-closed|schema-version`, `db check`, `db backup`, `backup info`, `backup record`,
`audit check`, `restore mark-pending`, `restore review`, `restore changes`, `token new|hash`, `policy check`, `mds fetch|import|status`.
Database operations run as `pvault` (`runuser`), never as root.

**Install policy** ([install-policy.md](../docs/spec/install-policy.md)). `/etc/password-vault/policy.toml`
(root:pvault 0640) holds the server part; `setup.sh` renders it into `server.toml` as `[policy]`. The
client part is the `PVAULT_POLICY_*` block of the deployment profile. Without a `policy.toml` the
server keeps its built-in behaviour. `--interactive` and `--policy FILE` write both: first a warning
summary, then the confirmation: interactively each ⚠⚠ on its own with `relaxed` or `loosen`, then
`yes`; with a file `--accept-loosening` (⚠) / `--accept-loosening=all` (⚠⚠). Without it the run stops
(exit 4 with a file) and writes nothing. If a run stops after the confirmation but before
`policy.toml` is written (a missing precondition, the `tailscale-api` step), the answers are saved
in `/var/lib/password-vault-deploy/pending-policy.toml` (root 0600) and the run prints the
`setup.sh --policy …` command that resumes; a run that writes the policy deletes the file. A plain
rerun keeps `policy.toml` as it is; after an edit by hand it shows what changed and the warnings
(install-policy §6.3: no `--accept-loosening` needed). An input file looks like:

```toml
preset = "balanced"            # strict (default) / balanced / relaxed
[server.gate]
mode = "none"                  # tailscale (default) / none (docs/self-hosting/)
sources = ["10.8.0.21/32", "10.8.0.22/32"]   # your client devices, not the server
[server.webauthn]
mds_terms_accepted = true      # you accept FIDO's Metadata Legal Terms
without_mds = "yubikey"        # yubikey / refuse: required until FIDO metadata is present
[client]
PVAULT_POLICY_IDLE_LOCK = "10m"
```

## How it fits together (gate tailscale)

```
client ─WireGuard─► Caddy <tailnet IP>:443   gate 1: remote_ip ∈ IPs of clients.conf nodes
                     header_up X-Pvault-Peer {remote.host}  (set, never appended)
                     reverse_proxy unix//run/password-vault/server.sock
                  ─► container-password-vault (podman, --userns=host --user pvault, read-only, no caps,
                     no TCP port)   gate 2: whois via /run/pvault-whois/whois.sock + clients.conf
                  ◄─► pvault-whois.service (native, user pvault-whois ∈ tailscale-api, sandboxed)
                     ─► /run/tailscale/tailscaled.sock (LocalAPI)
monitoring (root) ─► /run/password-vault-health/health.sock  /healthz, /readyz
```

With gate `none` there is no shim and no `clients.conf`: gate 1 is `remote_ip` / `allow` from
`gate.sources` (or nothing when that is empty), and the server rate-limits and binds sessions by the
`X-Pvault-Peer` address (api.md §21).

## Common tasks

| Task | Command |
|---|---|
| First install / refresh | `sudo bash deploy/setup.sh` |
| Preview generated files | `bash deploy/setup.sh --dry-run /tmp/pv-dry` (with `--interactive` or `--policy FILE`: also `policy.toml` and the patched `profile.env`) |
| Choose / change the install policy | `sudo bash deploy/setup.sh --interactive`, or `--policy FILE [--accept-loosening[=all]]` |
| Show the effective policy and its warnings | `sudo bash deploy/setup.sh --policy-show` (Strict when none is installed; `--policy-show --policy FILE` for a file, `--policy-show --dry-run DIR` for `DIR/policy.toml`); changes nothing |
| Add / remove a client device (gate tailscale) | `sudo bash deploy/setup.sh --add-client <tailscale name or StableID>` / `--remove-client <…>` |
| Read the sign-up token | `sudo cat /etc/password-vault/setup-token` (never printed by the scripts) |
| New sign-up token (before sign-up only) | `sudo bash deploy/setup.sh --rotate-setup-token` |
| Upgrade | check out the new commit, `sudo bash deploy/setup.sh` (pre-upgrade backup, `/readyz` wait) |
| Deploy a specific commit | `sudo bash deploy/setup.sh --image <sha>` |
| Undo the last upgrade | `sudo bash deploy/setup.sh --rollback` |
| Rebuild an existing tag | `sudo bash deploy/setup.sh --rebuild` |
| Root-side checks | `sudo bash deploy/setup.sh --verify` |
| Unprivileged checks | `bash deploy/verify.sh` |
| Run a backup now | `sudo systemctl start password-vault-backup.service` |
| Restore a snapshot | `sudo bash deploy/restore.sh <data root>/password-vault-backups/snapshots/pvault-<stamp>` |
| Restore an encrypted copy | `sudo bash deploy/restore.sh pvault-<stamp>.tar.zst.age --identity <age identity file>` |
| Health | `sudo curl -s --unix-socket /run/password-vault-health/health.sock http://localhost/readyz` |
| Logs | `sudo journalctl -u container-password-vault -u pvault-whois -u password-vault-backup` |

`--rollback` also puts the data from before the upgrade back when the newer version changed the
database. If clients changed something since, it lists that and stops; `--discard-changes` goes back
anyway. See the guide's "Upgrades and rollback".

## Files on the server that `setup.sh` writes or changes

| Path | How |
|---|---|
| users/groups `pvault`, `pvault-whois` | `useradd --system --user-group` |
| `/etc/tmpfiles.d/password-vault.conf` | written |
| `/etc/password-vault/` (`root:pvault 0750`): `server.toml`, `policy.toml` (0640, `--interactive` / `--policy` only), `clients.conf` (0640, gate tailscale), `setup-token` (root 0600), `deploy.env` (0644) | written; `backup-age-recipients` is yours |
| the deployment profile | its `PVAULT_POLICY_*` block (`--interactive` / `--policy` only; `profile.env.bak-<stamp>` first; printed to paste when the file isn't writable there) |
| FIDO metadata in the database | first download with `pvault-admin mds fetch`, only after the terms are accepted in `policy.toml` |
| `<data root>/password-vault/` (`pvault 0700`), `<data root>/password-vault-backups/` | created |
| `/etc/systemd/system/{container-password-vault,pvault-whois,password-vault-backup,password-vault-backup-failed}.service`, `password-vault-backup.timer` | written |
| `/usr/local/libexec/pvault-whois`, `/usr/local/libexec/pvault-admin` | copied out of the image, root 0755 |
| `/usr/local/sbin/password-vault-backup.sh` | installed from the commit's `git archive` tree, root 0755 |
| `/run/password-vault-deploy/` | root 0700, the backup/restore lock, `backup-alerted` (the failed run that already sent its alert) |
| `/etc/caddy/password-vault-gate.caddy` (`PVAULT_CADDY_GATE_FILE`) | gate 1, rewritten on every run; Caddy reloaded once your site block imports it |
| `/etc/nginx/snippets/password-vault-gate.conf` (`PVAULT_NGINX_GATE_FILE`, `PVAULT_PROXY=nginx`) | the same for nginx; reloaded after `nginx -t` once a server block includes it |
| optional hooks from `host.env` | a vhost helper's site block and DNS records, a health-check block, a host archive script's tar line (each with a `.bak.<stamp>` backup) |
| podman | images `localhost/password-vault:<sha>`, secret `pvault-pushover` (if a Pushover credentials file exists) |
| `/var/lib/password-vault-deploy/` | what `--rollback` goes back to: `previous-image`, `previous-schema`, `pre-upgrade-snapshot` (a path), `previous-files/` (units, `server.toml`, shim); `notify-tested`; `pending-policy.toml` (root 0600) while confirmed install-policy answers wait to be written |
| package `age` | `apt-get install` if missing |

Not changed by `setup.sh`: tailscaled's socket group (`tailscale-api`) and its members, your Caddyfile
(except reloading it), DNS records (unless a vhost helper does it).
