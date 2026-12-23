#!/bin/bash
# password-vault server deployment: rootful podman container + nightly backups behind a reverse proxy
# (Caddy, or nginx) and, with gate mode `tailscale` (the default), the whois shim, so that only listed
# Tailscale client devices get in. Self-hosting guide: docs/SELF-HOSTING.md; operator runbook:
# deploy/README.md. Design: docs/PLAN.md §5, docs/spec/api.md §1.1-§1.2a, §7.4, §20-§21,
# docs/spec/install-policy.md, docs/spec/research/tailscale-gate.md.
#
#   sudo bash deploy/setup.sh                       install / refresh everything (idempotent)
#   sudo bash deploy/setup.sh --interactive         choose the install policy (presets, single values,
#                                                   network, FIDO metadata terms), then install
#   sudo bash deploy/setup.sh --policy FILE         the same from a file; loosenings need
#                         [--accept-loosening[=all]]  --accept-loosening (⚠) or =all (⚠⚠), else exit 4
#   bash deploy/setup.sh --policy-show [--policy FILE | --dry-run DIR]  the effective policy and its
#                                                   warnings (Strict when none is installed); no changes
#   sudo bash deploy/setup.sh --add-client NAME     add a vault-client node (gate tailscale; name or StableID)
#   sudo bash deploy/setup.sh --remove-client NAME  remove one
#   sudo bash deploy/setup.sh --rotate-setup-token  new one-time sign-up token (only before sign-up)
#   sudo bash deploy/setup.sh --image REV           deploy this commit instead of HEAD
#   sudo bash deploy/setup.sh --rollback            undo the last upgrade: the version before it and, when the
#                         [--discard-changes]       upgrade changed the database, the data from before it. Refused
#                                                   if clients changed something since, unless --discard-changes
#   sudo bash deploy/setup.sh --rebuild             rebuild the image even if the tag exists
#   sudo bash deploy/setup.sh --verify              checks only, changes nothing
#   sudo bash deploy/setup.sh --apple TEAM BUNDLE   iOS app's AASA entry (api.md §4.5a); kept on later runs
#   bash deploy/setup.sh --dry-run DIR [--interactive | --policy FILE]   as the repo owner: render every
#                                                   generated file into DIR (DIR/policy.toml = the current policy)
#
# Configuration (both files gitignored, see the *.example next to them):
#   deploy/profile.env   the deployment profile: the server's host name, its pinned addresses (optional,
#                        api.md §21.3) and the client trust anchors (PVAULT_POLICY_*, install-policy.md
#                        §3). The clients are built with the same file (api.md §2). Required; the
#                        placeholder values are refused. PVAULT_PROFILE names another file.
#   deploy/host.env      this host: data directory, the owner's Tailscale login, the reverse proxy,
#                        optional integrations (a second backup disk, a Caddy/DNS helper, a health-check
#                        script, a host archive script, a notification command). PVAULT_HOST_ENV
#                        names another file.
#   /etc/password-vault/policy.toml  the install policy's server part (root:pvault 0640, kept across
#                        runs; written by --interactive / --policy). Without it, server.toml has no
#                        [policy] table and the server behaves as before install policies (Strict,
#                        D58's YubiKey list).
#
# Pieces (all rewritten on every run from this script; edit here, not on the box):
#   users pvault (server uid) + pvault-whois (shim uid); with gate tailscale pvault-whois must be in
#     the group that may use tailscaled's LocalAPI socket (tailscale-api; see
#     docs/self-hosting/tailscale.md; this script only checks)
#   /etc/tmpfiles.d/password-vault.conf    the socket dirs (setgid, api.md §1.1; whois only with gate tailscale)
#   /etc/password-vault/                   server.toml, policy.toml, clients.conf, setup-token,
#                                          backup-age-recipients, deploy.env (paths for the backup script)
#   the deployment profile                 its PVAULT_POLICY_* lines (--interactive / --policy only; a
#                                          backup profile.env.bak-<stamp> first), or printed to paste
#   <data root>/password-vault/            pvault.db + blobs/ + paste-blobs/ (pvault 0700)
#   localhost/password-vault:<sha>         image built from `git archive <sha>` (deploy/Containerfile)
#   container-password-vault.service       rootful podman, --user pvault, --userns=host, no TCP port
#   pvault-whois.service                   native shim, copied out of the same image, sandboxed (gate
#                                          tailscale; removed again on a switch to gate none)
#   /usr/local/libexec/pvault-admin        deploy helper (D59: Rust, fixed named operations, no SQL
#                                          argument), copied out of the same image
#   password-vault-backup.{service,timer}  nightly 03:10, /usr/local/sbin/password-vault-backup.sh,
#                                          installed from the same `git archive` tree as the image;
#                                          password-vault-backup-failed.service alerts when it was killed
#                                          or couldn't start (D123)
#   FIDO metadata                          with the terms accepted in policy.toml, the first BLOB is
#                                          downloaded with `pvault-admin mds fetch` (api.md §20.2, D86)
#   proxy gate                             the gate-1 part of the vhost (gate tailscale: remote_ip from
#                                          clients.conf, never the server itself; gate none: from
#                                          gate.sources, or none): a Caddy file the vhost imports, a site
#                                          block through PVAULT_VHOST_LIB, or an nginx snippet
#                                          (PVAULT_PROXY=nginx, host.env)
#   optional host hooks (host.env)         a health-check block, two arguments on a host archive script
#
# Why a container and not a native service:
#   The gate needs (a) the server's uid in SO_PEERCRED to equal `pvault` as the shim sees it, (b) the
#   shim's uid as the server sees it to equal `pvault-whois`, (c) sockets in host dirs that Caddy and
#   the shim can reach, with numeric owners the server checks with stat(). Rootful podman with
#   --userns=host keeps one uid space, so all three hold exactly as for a native process: SO_PEERCRED
#   and stat() report host uids. Directories (not sockets) are bind-mounted, so a re-created socket
#   is visible on the host. Tested 2026-11-13 (rootless keep-id stand-in): the container bound both
#   sockets in bind-mounted setgid dirs, the real shim answered it over SO_PEERCRED, /readyz was 200,
#   /v1/meta on health.sock was 404, and a forged X-Pvault-Peer of the server itself got 403.
#   What could break it is a user namespace (--userns=auto, rootless): uids shift, and the server
#   then refuses to start (dir owner check) and the shim refuses the server (fail closed). So the unit
#   pins --userns=host explicitly. With that, the container adds --read-only, --cap-drop=ALL, a pinned
#   image built from a named commit, and keeps PLAN §5's design. The shim stays native (D26): it needs
#   the LocalAPI group, which a container must never get.
set -euo pipefail

REPO=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)

# kv <file> <KEY>: the value of KEY=value in a plain KEY=value file (no quotes, no spaces, no shell).
# The files are read, never sourced. Prints nothing if the key or the file is missing.
kv() {
  [ -r "$1" ] || return 0
  sed -n -E "s/^[[:space:]]*$2=([A-Za-z0-9_.,:@\/+-]*)[[:space:]]*\$/\1/p" "$1" | tail -n 1
}
# setting <KEY> <file> [default]: the environment wins, then the file, then the default.
setting() { local v=${!1:-}; [ -n "$v" ] || v=$(kv "$2" "$1"); printf '%s' "${v:-${3:-}}"; }

PROFILE=${PVAULT_PROFILE:-$REPO/deploy/profile.env}
HOST_ENV=${PVAULT_HOST_ENV:-$REPO/deploy/host.env}
FQDN=$(setting PVAULT_SERVER_HOST "$PROFILE")
TSIP=$(setting PVAULT_SERVER_IPV4 "$PROFILE")
TSIP6=$(setting PVAULT_SERVER_IPV6 "$PROFILE")
ROUTE_CHECK=$(setting PVAULT_ROUTE_CHECK "$PROFILE")
# The placeholder profile (deploy/profile.env.example) builds clients that can reach no server; a
# server set up with it would never be reachable by them either. The addresses are optional (api.md
# §21.3); gate tailscale needs the IPv4 one (checked below, once the gate mode is known).
if [ -z "$FQDN" ]; then
  echo "!! no deployment profile: copy deploy/profile.env.example to $PROFILE and fill in your values" >&2; exit 2
fi
if [[ $FQDN == *example.com ]] || [ "$TSIP" = 100.64.0.10 ] || [ "$TSIP6" = fd7a:115c:a1e0::a ]; then
  echo "!! $PROFILE still has placeholder values (vault.example.com / 100.64.0.10 / fd7a:115c:a1e0::a)" >&2; exit 2
fi
# The profile rules of api.md §21.3 (the client builds refuse a profile that breaks them).
case ${ROUTE_CHECK:-tailscale} in
  tailscale|none) ;;
  vpn:*) [[ ${ROUTE_CHECK#vpn:} =~ ^[A-Za-z0-9_.-]{1,15}$ ]] \
           || { echo "!! PVAULT_ROUTE_CHECK in $PROFILE: vpn:<interface>, 1-15 of A-Z a-z 0-9 _ . - (got '$ROUTE_CHECK')" >&2; exit 2; } ;;
  *) echo "!! PVAULT_ROUTE_CHECK in $PROFILE: tailscale, vpn:<interface> or none (got '$ROUTE_CHECK')" >&2; exit 2 ;;
esac
if [ -z "$TSIP$TSIP6" ] && [ "$ROUTE_CHECK" != none ]; then
  echo "!! $PROFILE pins no address: write PVAULT_ROUTE_CHECK=none there (api.md §21.3; client builds require it)" >&2; exit 2
fi
OWNER_LOGIN=$(setting PVAULT_OWNER_LOGIN "$HOST_ENV")
# The reverse proxy (api.md §21.2): caddy (default) or nginx, and the group whose connections to
# server.sock the server trusts (listen.caddy_gid). PROXY_USER is the proxy's user (for --verify).
PROXY=$(setting PVAULT_PROXY "$HOST_ENV" caddy)
case $PROXY in
  caddy) PROXY_GROUP=$(setting PVAULT_PROXY_GROUP "$HOST_ENV" caddy) ;;
  nginx) PROXY_GROUP=$(setting PVAULT_PROXY_GROUP "$HOST_ENV" www-data) ;;
  *) echo "!! PVAULT_PROXY in $HOST_ENV: caddy or nginx (got '$PROXY')" >&2; exit 2 ;;
esac
PROXY_USER=$(setting PVAULT_PROXY_USER "$HOST_ENV" "$PROXY_GROUP")
NGINX_GATE_FILE=$(setting PVAULT_NGINX_GATE_FILE "$HOST_ENV" /etc/nginx/snippets/password-vault-gate.conf)
# The browser extension's pinned id (Phase 4), derived from the prod public key the extension build
# takes its manifest `key` from: extension-pub.b64 in the profile's PVAULT_EXTENSION_KEYS directory
# (absolute, or relative to the checkout), default extension/keys/. The id is the first 32 hex digits
# of SHA-256 of the DER key, written a-p (scripts/lib/extension-keys.mjs does the same for the builds).
# Its pages' WebAuthn origin is accepted only for `extension` devices (api.md §2, D38).
EXTENSION_KEYS=$(setting PVAULT_EXTENSION_KEYS "$PROFILE" extension/keys)
[[ $EXTENSION_KEYS == /* ]] || EXTENSION_KEYS=$REPO/$EXTENSION_KEYS
EXTENSION_KEY=$EXTENSION_KEYS/extension-pub.b64
[ -r "$EXTENSION_KEY" ] || { echo "!! the extension's prod public key $EXTENSION_KEY is missing (PVAULT_EXTENSION_KEYS in $PROFILE, default extension/keys)" >&2; exit 2; }
EXTENSION_ID=$(tr -d ' \t\r\n' < "$EXTENSION_KEY" | base64 -d 2>/dev/null | sha256sum | cut -c1-32 | tr 0-9a-f a-p) || EXTENSION_ID=
# An empty or non-base64 file would still hash to something: the key must be DER (a SEQUENCE).
if [[ ! $EXTENSION_ID =~ ^[a-p]{32}$ ]] || [ "$(tr -d ' \t\r\n' < "$EXTENSION_KEY" | base64 -d 2>/dev/null | head -c 1 | od -An -tx1 | tr -d ' ')" != 30 ]; then
  echo "!! $EXTENSION_KEY is not a base64 DER public key" >&2; exit 2
fi
# Where the data, the snapshots and the encrypted backups live (one filesystem).
ARRAY=$(setting PVAULT_DATA_ROOT "$HOST_ENV" /srv/password-vault-data)
# 1: the data root must be a mount point (refuse to write into an empty directory under it).
REQUIRE_MOUNT=$(setting PVAULT_REQUIRE_MOUNT "$HOST_ENV" 0)
# Optional second disk for the newest encrypted backups, and its mount point (for the unit).
SECOND_COPY_DIR=$(setting PVAULT_SECOND_COPY_DIR "$HOST_ENV")
SECOND_COPY_MOUNT=$(setting PVAULT_SECOND_COPY_MOUNT "$HOST_ENV")
# Group that may read the encrypted backups (e.g. the user a desktop pull logs in as).
OFFBOX_GROUP=$(setting PVAULT_OFFBOX_GROUP "$HOST_ENV" root)
# Optional: a command `<cmd> "<title>" "<message>" <priority>` for alerts of this script and the backup.
NOTIFY_CMD=$(setting PVAULT_NOTIFY "$HOST_ENV")
CONTAINER_TZ=$(setting PVAULT_TZ "$HOST_ENV" "$(cat /etc/timezone 2>/dev/null || echo UTC)")
DOC_URL=$(setting PVAULT_DOC_URL "$HOST_ENV" "file://$REPO/docs/spec/research/tailscale-gate.md")
# Groups the server uid must not be in, on top of the fixed list (comma-separated).
EXTRA_FORBIDDEN_GROUPS=$(setting PVAULT_EXTRA_FORBIDDEN_GROUPS "$HOST_ENV")
# Optional helper library providing ensure_dns / ensure_vhost / wait_https_gated (writes the whole
# site block and DNS records). Without it this script writes only the gate to CADDY_GATE_FILE, which
# your own site block imports (docs/SELF-HOSTING.md, "Reverse proxy").
VHOST_LIB=$(setting PVAULT_VHOST_LIB "$HOST_ENV")
CADDY_GATE_FILE=$(setting PVAULT_CADDY_GATE_FILE "$HOST_ENV" /etc/caddy/password-vault-gate.caddy)
# Optional host hooks: a health-check script to add a managed block to (it must have an `add`
# function and a "# --- diff against previous state" line), the unit that runs it and its state
# file; a host archive script whose first `tar -c` line gets the encrypted backup and the setup-token
# exclude; the script that manages the LocalAPI group (named in messages only).
HEALTHCHECK=$(setting PVAULT_HEALTHCHECK "$HOST_ENV")
HEALTHCHECK_UNIT=$(setting PVAULT_HEALTHCHECK_UNIT "$HOST_ENV")
HEALTHCHECK_STATE=$(setting PVAULT_HEALTHCHECK_STATE "$HOST_ENV")
APPSTATE=$(setting PVAULT_APPSTATE "$HOST_ENV")
LOCKDOWN=$(setting PVAULT_TS_GROUP_SCRIPT "$HOST_ENV")
DATA=$ARRAY/password-vault
BACKUPS=$ARRAY/password-vault-backups
ETC=/etc/password-vault
CONF=$ETC/server.toml
CLIENTS=$ETC/clients.conf
TOKEN_FILE=$ETC/setup-token
RECIPIENTS=$ETC/backup-age-recipients
DEPLOY_ENV=$ETC/deploy.env
TMPFILES=/etc/tmpfiles.d/password-vault.conf
UNIT_DIR=/etc/systemd/system
UNIT=container-password-vault.service
WHOIS_UNIT=pvault-whois.service
BACKUP_NAME=password-vault-backup
WHOIS_BIN=/usr/local/libexec/pvault-whois
BACKUP_BIN=/usr/local/sbin/password-vault-backup.sh
CADDYFILE=/etc/caddy/Caddyfile
IMG=localhost/password-vault
STATE_DIR=/var/lib/password-vault-deploy
LOCK=/run/password-vault-deploy/lock   # held by backup.sh and restore.sh
SERVER_DIR=/run/password-vault
HEALTH_DIR=/run/password-vault-health
WHOIS_DIR=/run/pvault-whois
HEALTH_SOCK=$HEALTH_DIR/health.sock
# Pushover (optional): the vault's own application, root 0600 (PUSHOVER_TOKEN=… of an application made
# only for the vault, PUSHOVER_USER=…). Outside /etc/password-vault, which is mounted into the
# container. PVAULT_PUSHOVER_ENV may name a host-wide file used when the vault's own one is missing;
# the vault's own file is better (audit run 1, hardening): a compromised server then can't spoof the
# host's other alerts or use up that application's quota.
PUSHOVER_ENV_OWN=/etc/pushover-password-vault.env
PUSHOVER_ENV=$(setting PVAULT_PUSHOVER_ENV "$HOST_ENV" "$PUSHOVER_ENV_OWN")
ADMIN_BIN=/usr/local/libexec/pvault-admin
STAMP=$(date +%Y%m%d-%H%M%S)
CTX=""   # the `git archive` tree of the deployed commit (image(); removed on exit)

POLICY_FILE=$ETC/policy.toml
WARNINGS_FILE=$REPO/deploy/policy-warnings.txt

usage() { sed -n '8,26p' "$0" >&2; exit 2; }
say() { printf '\n== %s\n' "$*"; }
die() { echo "!! $*" >&2; exit 1; }

MODE=install; ADD=""; REMOVE=""; ROTATE=0; REV=HEAD; REBUILD=0; OUT=""; APPLE_TEAM=""; APPLE_BUNDLE=""
ROLLBACK=0; DISCARD=0
ROLL_TMP=""
ROLLING=0   # rollback(): 1 while it has the server stopped and nothing changed, 2 while half changed
INTERACTIVE=0; POLICY_IN=""; SHOW=0; ACCEPT=0
nargs=$#
while [ $# -gt 0 ]; do
  case "$1" in
    --add-client) ADD=${2:?--add-client needs a name}; shift 2 ;;
    --remove-client) REMOVE=${2:?--remove-client needs a name}; shift 2 ;;
    --rotate-setup-token) ROTATE=1; shift ;;
    --image) REV=${2:?--image needs a commit}; shift 2 ;;
    --rebuild) REBUILD=1; shift ;;
    --verify) MODE=verify; shift ;;
    --rollback) ROLLBACK=1; shift ;;
    --discard-changes) DISCARD=1; shift ;;
    --dry-run) MODE=dry; OUT=${2:?--dry-run needs a directory}; shift 2 ;;
    --apple) APPLE_TEAM=${2:?--apple needs TEAM_ID BUNDLE_ID}; APPLE_BUNDLE=${3:?--apple needs TEAM_ID BUNDLE_ID}; shift 3 ;;
    --interactive) INTERACTIVE=1; shift ;;
    --policy) POLICY_IN=${2:?--policy needs a file}; shift 2 ;;
    --policy-show) SHOW=1; shift ;;
    --accept-loosening) ACCEPT=1; shift ;;
    --accept-loosening=all) ACCEPT=2; shift ;;
    -h|--help) usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done
[ "$INTERACTIVE" = 0 ] || [ -z "$POLICY_IN" ] || { echo "--interactive and --policy exclude each other" >&2; exit 2; }
[ "$SHOW" = 0 ] || [ "$INTERACTIVE" = 0 ] || { echo "--policy-show changes nothing; it doesn't ask either" >&2; exit 2; }
[ -z "$POLICY_IN" ] || [ -r "$POLICY_IN" ] || { echo "--policy: $POLICY_IN is not readable" >&2; exit 2; }
[ "$DISCARD" = 0 ] || [ "$ROLLBACK" = 1 ] || { echo "--discard-changes goes with --rollback" >&2; exit 2; }
if [ "$ROLLBACK" = 1 ]; then
  [ "$nargs" = $((ROLLBACK + DISCARD)) ] || { echo "--rollback goes alone (or with --discard-changes)" >&2; exit 2; }
  MODE=rollback
fi
if [ "$SHOW" = 1 ] && { [ "$MODE" = verify ] || [ -n "$ADD$REMOVE$APPLE_TEAM" ] || [ "$ROTATE$REBUILD" != 00 ]; }; then
  echo "--policy-show goes alone (or with --policy FILE, or --dry-run DIR for DIR/policy.toml)" >&2; exit 2
fi

# ------------------------------------------------------------------------------------------------
# The install policy (docs/spec/install-policy.md §6). Decided before anything is changed: the
# questions, the warning summary and the confirmation come first; the server's own checker
# (`pvault-admin policy check`) runs before policy.toml is written.
# ------------------------------------------------------------------------------------------------
# shellcheck source=SCRIPTDIR/lib/policy.sh
. "$REPO/deploy/lib/policy.sh"

POLICY_ACTIVE=0    # 1: server.toml gets a [policy] table (a policy.toml exists or is being written)
POLICY_NEW=0       # 1: policy.toml and the profile's PVAULT_POLICY_* lines are (re)written from P
HAS_BLOB=0         # 1: the server's database holds verified FIDO metadata
GATE_MODE=tailscale
OLD_CLIENT=""; OLD_SERVER=""; NEW_POLICY_TOML=""; NEW_PROFILE=""
W2=(); W1=(); WI=()

# The policy.toml a run starts from: the installed one, or DIR/policy.toml with --dry-run DIR.
installed_policy() { if [ "$MODE" = dry ]; then echo "$OUT/policy.toml"; else echo "$POLICY_FILE"; fi; }

# mds_blob: 1 if the live database holds verified FIDO metadata (pvault-admin mds status, as pvault).
mds_blob() {
  if [ "$MODE" = dry ] || [ "$(id -u)" -ne 0 ] || [ ! -f "$DATA/pvault.db" ] || [ ! -x "$ADMIN_BIN" ]; then
    echo 0; return 0
  fi
  local s
  s=$(cd / && /usr/sbin/runuser -u pvault -- "$ADMIN_BIN" mds status "$DATA/pvault.db" 2>/dev/null | head -n 1) || true
  if [[ $s =~ ^no\ [0-9]+$ ]]; then echo 1; else echo 0; fi
}

# server_lines: the server part as comparable "key=value" lines (for the "changed" notice).
server_lines() {
  local k
  for k in $(pol_server_keys); do echo "$k=$(pol_norm "$k" "${P[$k]}")"; done
  for k in "${!P[@]}"; do [[ $k != alerts.events.* ]] || echo "$k=${P[$k]}"; done | sort
}

# policy_checker FILE: `pvault-admin policy check` (the server's parser) on a policy.toml. Exit 0 when
# it passes or isn't available (dry run without PVAULT_ADMIN: said so); dies with its message.
policy_checker() {
  local bin=$ADMIN_BIN out
  [ "$MODE" = install ] || bin=${PVAULT_ADMIN:-}
  if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    echo "  (policy.toml not checked with pvault-admin: set PVAULT_ADMIN=…/target/release/pvault-admin)"
    return 0
  fi
  out=$("$bin" policy check "$1" 2>&1) || die "the server's checker refuses the policy: $out"
  echo "  OK pvault-admin policy check"
}

policy_phase() {
  local inst kept_profile
  # The helper that computes client_anchor_sha256 with pvault-core (lib/policy.sh pol_anchor_sha256),
  # the same one policy_checker uses; missing = the bash fallback.
  POL_ADMIN=$ADMIN_BIN
  [ "$MODE" = install ] || POL_ADMIN=${PVAULT_ADMIN:-}
  inst=$(installed_policy)
  PROF[PVAULT_SERVER_HOST]=$FQDN; PROF[PVAULT_SERVER_IPV4]=$TSIP; PROF[PVAULT_SERVER_IPV6]=$TSIP6
  if [ -n "$TSIP$TSIP6" ]; then PROF[PVAULT_ROUTE_CHECK]=${ROUTE_CHECK:-tailscale}; else PROF[PVAULT_ROUTE_CHECK]=${ROUTE_CHECK:-none}; fi
  if [ "$POLICY_IN" = "" ] && [ "$INTERACTIVE" = 0 ] && [ "$SHOW" = 0 ] && [ ! -e "$inst" ]; then
    [ ! -e "$PENDING_FILE" ] || echo "  note: $PENDING_FILE holds install-policy answers that were never written; resume with: sudo bash $REPO/deploy/setup.sh --policy $PENDING_FILE (it says if --accept-loosening is needed)"
    return 0     # no install policy: server.toml as before (no [policy] table)
  fi
  [ ! -e "$inst" ] || [ -r "$inst" ] || die "$inst is not readable (run with sudo)"
  # The profile's managed block must be whole before anything reads or rewrites it.
  pol_profile_markers "$PROFILE" || { echo "!! $POL_ERR" >&2; exit 2; }
  if [ "$MODE" = dry ]; then pol_profile_markers "$OUT/profile.env" || { echo "!! $POL_ERR" >&2; exit 2; }; fi
  # The current state: the installed server part and the profile's client part.
  pol_preset strict
  if [ -e "$inst" ]; then
    pol_load_installed "$inst" || die "$POL_ERR (fix it, or rewrite it with --interactive / --policy)"
    POLICY_ACTIVE=1
    OLD_SERVER=$(server_lines)
  fi
  # A dry run's "current" client part is DIR/profile.env when an earlier dry run wrote one.
  local prof_src=$PROFILE
  if [ "$MODE" = dry ] && [ -f "$OUT/profile.env" ]; then prof_src=$OUT/profile.env; fi
  pol_load_profile "$prof_src" || die "$POL_ERR"
  OLD_CLIENT=$(pol_canonical_lines)
  kept_profile=$OLD_CLIENT
  if grep -q '^PVAULT_POLICY_' < <(env); then
    echo "  note: PVAULT_POLICY_* environment variables override the profile in client builds; this script reads and writes the file only" >&2
  fi
  HAS_BLOB=$(mds_blob)

  if [ -n "$POLICY_IN" ]; then
    pol_load_input "$POLICY_IN" || { echo "!! $POL_ERR" >&2; exit 2; }
    POLICY_NEW=1
  elif [ "$INTERACTIVE" = 1 ]; then
    if [ -e "$inst" ]; then pol_interactive "$inst" "$HAS_BLOB"; else pol_interactive "" "$HAS_BLOB"; fi
    POLICY_NEW=1
  fi
  POLICY_ACTIVE=1
  pol_cross || { echo "!! $POL_ERR" >&2; exit 2; }
  local mds_note=""
  if ! pol_need_without_mds "$HAS_BLOB"; then
    [ "$SHOW" = 1 ] || { echo "!! $POL_ERR" >&2; exit 2; }
    mds_note=$POL_ERR
  fi
  GATE_MODE=${P[gate.mode]}
  pol_warnings "$WARNINGS_FILE"

  if [ "$SHOW" = 1 ]; then
    if [ ! -e "$inst" ] && [ -z "$POLICY_IN" ]; then
      echo "No [policy] installed: $inst does not exist, so server.toml has no [policy] table and the"
      echo "server keeps its built-in behaviour (Strict, gate tailscale, the YubiKey list). Shown: Strict."
      echo
    fi
    pol_show
    echo
    pol_summary
    [ -z "$mds_note" ] || echo "  note: writing this policy needs $mds_note"
    if [ "$POLICY_NEW" = 0 ] && [ -n "${P[client_anchor_sha256]:-}" ] && [ "${P[client_anchor_sha256]}" != "$(pol_anchor_sha256)" ]; then
      echo "  note: $inst records another client_anchor_sha256 than the profile's PVAULT_POLICY_* lines give"
    fi
    exit 0
  fi
  if [ "$POLICY_NEW" = 0 ]; then
    # A rerun with an installed policy.toml: rendered as it is (the admin's source of truth). An
    # edit by hand (install-policy §6.3) needs no --accept-loosening, but is never silent.
    local conf_now=$CONF old_sec new_sec
    [ "$MODE" != dry ] || conf_now=$OUT/server.toml
    new_sec=$(pol_server_section "$inst" | sed -n '/^\[policy\]$/,$p')
    old_sec=""
    [ ! -r "$conf_now" ] || old_sec=$(sed -n '/^\[policy\]$/,$p' "$conf_now")
    if [ "$new_sec" != "$old_sec" ]; then
      if [ -n "$old_sec" ]; then
        say "install policy: $inst changed since server.toml was rendered"
        diff <(printf '%s\n' "$old_sec") <(printf '%s\n' "$new_sec") | sed -n 's/^</  was:/p; s/^>/  now:/p' || true
      else
        say "install policy: $inst is not in server.toml yet"
      fi
      pol_summary
    fi
    if [ -n "${P[client_anchor_sha256]:-}" ] && [ "${P[client_anchor_sha256]}" != "$(pol_anchor_sha256)" ]; then
      echo "  note: $inst records another client_anchor_sha256 than the profile's PVAULT_POLICY_* lines give; run --interactive (or --policy) to record the profile's anchors"
    fi
    return 0
  fi

  say "install policy: warning summary"
  pol_summary
  if [ "$INTERACTIVE" = 1 ]; then
    pol_confirm || { echo "!! not confirmed: nothing written" >&2; exit 1; }
  else
    if [ "${#W2[@]}" -gt 0 ] && [ "$ACCEPT" -lt 2 ]; then
      echo "!! ${#W2[@]} ⚠⚠ loosening(s): pass --accept-loosening=all to write this policy (nothing written)" >&2; exit 4
    fi
    if [ "${#W1[@]}" -gt 0 ] && [ "$ACCEPT" -lt 1 ]; then
      echo "!! ${#W1[@]} ⚠ loosening(s): pass --accept-loosening to write this policy (nothing written)" >&2; exit 4
    fi
  fi
  NEW_POLICY_TOML=$(pol_render_toml)
  NEW_PROFILE=$(pol_patch_profile "$PROFILE")
  [ "$kept_profile" = "$(pol_canonical_lines)" ] || CLIENT_CHANGED_KEYS=$(pol_diff_client "$OLD_CLIENT")
  # Confirmed but not written yet: an exit before write_policy saves the answers (on_exit).
  POLICY_PENDING=1
  return 0
}
CLIENT_CHANGED_KEYS=""
POLICY_PENDING=0

# Where the answers of a run that stopped before writing policy.toml are kept (root 0600), and the
# command that resumes it. A run that writes the policy deletes the file.
PENDING_FILE=$STATE_DIR/pending-policy.toml
[ "$MODE" != dry ] || PENDING_FILE=$OUT/pending-policy.toml
# shellcheck disable=SC2329  # called from on_exit (the EXIT trap)
save_pending() {
  local accept="" cmd
  [ "${#W1[@]}" -eq 0 ] || accept=" --accept-loosening"
  [ "${#W2[@]}" -eq 0 ] || accept=" --accept-loosening=all"
  if [ "$MODE" = dry ]; then
    cmd="bash $REPO/deploy/setup.sh --dry-run $OUT --policy $PENDING_FILE$accept"
  else
    cmd="sudo bash $REPO/deploy/setup.sh --policy $PENDING_FILE$accept"
  fi
  if (umask 077; mkdir -p "$(dirname "$PENDING_FILE")" && pol_render_input > "$PENDING_FILE.tmp" \
        && chmod 0600 "$PENDING_FILE.tmp" && mv -f "$PENDING_FILE.tmp" "$PENDING_FILE") 2>/dev/null; then
    echo "!! stopped before the install policy was written; your answers are saved in $PENDING_FILE." >&2
    echo "   Fix what stopped the run, then resume with:" >&2
    echo "     $cmd" >&2
  else
    rm -f "$PENDING_FILE.tmp" 2>/dev/null || true
    echo "!! stopped before the install policy was written, and the answers could not be saved to $PENDING_FILE" >&2
    echo "   (not root?); run setup.sh --interactive again." >&2
  fi
}
# shellcheck disable=SC2329  # the EXIT trap
on_exit() {
  [ -z "${CTX:-}" ] || rm -rf "$CTX"
  if [ "$POLICY_PENDING" = 1 ]; then POLICY_PENDING=0; save_pending; fi
  [ -z "$ROLL_TMP" ] || rm -rf "$ROLL_TMP"
  if [ "$ROLLING" = 1 ]; then
    systemctl start --no-block "$UNIT" || true
    echo "!! not rolled back; nothing was changed and the server was started again as it was." >&2
  fi
  [ "$ROLLING" != 2 ] || echo "!! the rollback did not finish. Fix the cause and run it again: sudo bash $REPO/deploy/setup.sh --rollback" >&2
}
trap on_exit EXIT
# done_pending: the policy is written; saved answers are no longer needed.
done_pending() { POLICY_PENDING=0; rm -f "$PENDING_FILE"; }

# write_policy DIR_OR_ETC: policy.toml (checked first) and the profile's client part.
write_policy() {
  local dest=$1 tmp
  tmp=$(mktemp)
  printf '%s\n' "$NEW_POLICY_TOML" > "$tmp"
  policy_checker "$tmp"
  if [ "$MODE" = dry ]; then
    mv -f "$tmp" "$dest"; echo "  wrote $dest"
  else
    put "$dest" 0640 root:pvault < "$tmp" || echo "  $dest unchanged"
    rm -f "$tmp"
  fi
}

# write_profile: the profile with the new PVAULT_POLICY_* block (a backup first), or the lines to
# paste when the profile isn't here or isn't writable (it lives on a build machine).
write_profile() {
  local tmp
  if [ "$MODE" = dry ]; then
    printf '%s\n' "$NEW_PROFILE" > "$OUT/profile.env"
    echo "  wrote $OUT/profile.env (the profile with its PVAULT_POLICY_* lines; $PROFILE is unchanged)"
    return 0
  fi
  if [ -f "$PROFILE" ] && [ -w "$PROFILE" ] && [ -w "$(dirname "$PROFILE")" ]; then
    if printf '%s\n' "$NEW_PROFILE" | cmp -s - "$PROFILE"; then
      echo "  $PROFILE: PVAULT_POLICY_* lines unchanged"; return 0
    fi
    cp -a "$PROFILE" "$PROFILE.bak-$STAMP"
    tmp=$(mktemp "$PROFILE.new.XXXXXX")
    printf '%s\n' "$NEW_PROFILE" > "$tmp"
    chown --reference="$PROFILE" "$tmp"; chmod --reference="$PROFILE" "$tmp"
    mv -f "$tmp" "$PROFILE"
    echo "  wrote $PROFILE (backup $PROFILE.bak-$STAMP)"
  else
    echo "  !! $PROFILE isn't writable here: put these lines into the profile your clients are built with"
    echo "     (replacing any PVAULT_POLICY_* lines there):"
    pol_profile_block | sed 's/^/       /'
  fi
}

policy_phase
[ "$SHOW" = 0 ] || exit 0   # --policy-show never goes further, whatever the state
# What server.toml's [policy] is rendered from: the installed policy.toml (or DIR/policy.toml), which
# a new policy is written to first.
POLICY_SRC=$(installed_policy)
# Gate-dependent requirements (api.md §21.1): gate tailscale needs the whois self address and the
# owner's login; gate none has no device list at the network layer.
if [ "$GATE_MODE" = tailscale ]; then
  [ -n "$TSIP" ] || { echo "!! gate tailscale needs PVAULT_SERVER_IPV4 (the server's tailnet IPv4) in $PROFILE" >&2; exit 2; }
  [ -n "$OWNER_LOGIN" ] || { echo "!! PVAULT_OWNER_LOGIN (your Tailscale login) is not set in $HOST_ENV" >&2; exit 2; }
else
  if [ -n "$ADD$REMOVE" ]; then
    echo "!! --add-client / --remove-client: gate none has no device list at the network layer (api.md §21.1);" \
         "admit sources with gate.sources in $POLICY_FILE (setup.sh --interactive), devices enrol in the app" >&2
    exit 2
  fi
fi
# Gate 1's address list: the listed clients' IPs (tailscale, filled in by config()), or gate.sources.
GATE1_OPEN=0; CLIENT_IPS=""
if [ "$GATE_MODE" = none ]; then
  CLIENT_IPS=${P[gate.sources]}
  [ -n "$CLIENT_IPS" ] || GATE1_OPEN=1
fi

# The iOS app's apple-app-site-association entry (api.md §4.5a, TM-R49): `[apple]` in server.toml,
# checked here as pvault-server's AppleAssociation::validate does (it refuses to start otherwise).
# Without --apple, the values already in $CONF are kept, so a later run doesn't drop the section.
apple_valid() {
  [[ $1 =~ ^[A-Z0-9]{10}$ ]] || { echo "apple team_id: 10 of A-Z, 0-9 (got '$1')" >&2; return 1; }
  [[ $2 =~ ^[A-Za-z0-9.-]{3,155}$ && $2 == *.* && $2 != .* && $2 != *. && $2 != *..* ]] \
    || { echo "apple bundle_id: reverse DNS of A-Z, a-z, 0-9, '-', '.' (got '$2')" >&2; return 1; }
}
# Prints "<team_id> <bundle_id>" from the [apple] section of a server.toml, if it has one.
apple_from_conf() {
  awk '
    /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); next }
    sec == "[apple]" && match($0, /^[[:space:]]*team_id[[:space:]]*=[[:space:]]*"[^"]*"/) {
      v = substr($0, RSTART, RLENGTH); sub(/^[^"]*"/, "", v); sub(/"$/, "", v); t = v }
    sec == "[apple]" && match($0, /^[[:space:]]*bundle_id[[:space:]]*=[[:space:]]*"[^"]*"/) {
      v = substr($0, RSTART, RLENGTH); sub(/^[^"]*"/, "", v); sub(/"$/, "", v); b = v }
    END { if (t != "" && b != "") print t, b }
  ' "$1"
}
# Sets APPLE_TEAM / APPLE_BUNDLE: from --apple, else from the current $CONF (when readable).
resolve_apple() {
  if [ -n "$APPLE_TEAM" ]; then
    echo "  [apple] from --apple: $APPLE_TEAM.$APPLE_BUNDLE"
  elif [ -r "$CONF" ]; then
    local cur
    cur=$(apple_from_conf "$CONF")
    if [ -n "$cur" ]; then
      APPLE_TEAM=${cur%% *}; APPLE_BUNDLE=${cur#* }
      apple_valid "$APPLE_TEAM" "$APPLE_BUNDLE" || die "the [apple] section in $CONF is invalid; fix it with --apple TEAM_ID BUNDLE_ID"
      echo "  [apple] kept from $CONF: $APPLE_TEAM.$APPLE_BUNDLE"
    fi
  elif [ -e "$CONF" ]; then
    echo "  !! $CONF not readable: an existing [apple] section isn't shown (pass --apple to render one)"
  fi
  return 0
}
if [ -n "$APPLE_TEAM" ]; then apple_valid "$APPLE_TEAM" "$APPLE_BUNDLE" || exit 2; fi

# ------------------------------------------------------------------------------------------------
# Renderers (pure: they only print). Inputs: PV_UID PV_GID WHOIS_UID CADDY_GID IMAGE_REF TOKEN_HASH
# PUSHOVER CLIENT_IPS APPLE_TEAM APPLE_BUNDLE.
# ------------------------------------------------------------------------------------------------

render_tmpfiles() {
  local g
  g=$(printf '%-6s' "$PROXY_GROUP")
  cat <<EOF
# password-vault socket directories (api.md §1.1, tailscale-gate §3.2). Written by password-vault
# deploy/setup.sh. Created by systemd-tmpfiles at boot and again before each start of the two units
# (ExecStartPre=+systemd-tmpfiles --create), never by RuntimeDirectory= (systemd re-chowns those
# before every command of a unit). setgid
EOF
  if [ "$GATE_MODE" = tailscale ]; then
    echo "# dirs, so each socket inherits the reader's group: server.sock -> $PROXY_GROUP, whois.sock -> pvault."
  else
    echo "# dirs, so each socket inherits the reader's group: server.sock -> $PROXY_GROUP (gate none: no whois)."
  fi
  echo "d /run/password-vault         2750 pvault       $g -"
  echo "d /run/password-vault-health  0700 pvault       pvault -"
  [ "$GATE_MODE" != tailscale ] || echo "d /run/pvault-whois           2750 pvault-whois pvault -"
}

render_whois_unit() {
  cat <<EOF
# Written by password-vault deploy/setup.sh — edit there, not here.
[Unit]
Description=password-vault whois shim (tailnet IP -> node identity, for pvault-server)
Documentation=$DOC_URL
After=tailscaled.service
Before=$UNIT

[Service]
Type=simple
User=pvault-whois
Group=pvault-whois
# Group tailscale-api comes from /etc/group, deliberately not from SupplementaryGroups=, so there is
# one place that grants LocalAPI access.
ExecStartPre=+/usr/bin/systemd-tmpfiles --create $TMPFILES
ExecStart=$WHOIS_BIN --server-uid $PV_UID --server-gid $PV_GID --listen $WHOIS_DIR/whois.sock --tailscaled-socket /run/tailscale/tailscaled.sock
Restart=always
RestartSec=2
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ReadWritePaths=$WHOIS_DIR
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
# Path-based unix sockets work across network namespaces; the shim needs no network at all.
PrivateNetwork=yes
IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
# No PrivateUsers=: it would remap uids, and both SO_PEERCRED checks (shim <-> server) need host uids.
MemoryMax=64M
TasksMax=32

[Install]
WantedBy=multi-user.target
EOF
}

render_container_unit() {
  local secret="" whois_mount="" whois_dep=""
  [ "$PUSHOVER" = 1 ] && secret="  --secret pvault-pushover,type=mount,target=pushover,uid=$PV_UID,gid=$PV_GID,mode=0400 \\
"
  if [ "$GATE_MODE" = tailscale ]; then
    whois_dep=" $WHOIS_UNIT"
    whois_mount="  -v $WHOIS_DIR:$WHOIS_DIR \\
"
  fi
  cat <<EOF
# Written by password-vault deploy/setup.sh — edit there, not here.
# Image is pinned to a commit: localhost/password-vault:<git sha> (never a floating tag).
[Unit]
Description=password-vault server — $FQDN (podman)
Wants=network-online.target$whois_dep
After=network-online.target$whois_dep
RequiresMountsFor=$ARRAY

[Service]
Type=notify
NotifyAccess=all
Restart=always
RestartSec=5
TimeoutStartSec=120
TimeoutStopSec=40
ExecStartPre=+/usr/bin/systemd-tmpfiles --create $TMPFILES
ExecStartPre=-/usr/bin/podman rm -f password-vault
# --userns=host: SO_PEERCRED and the server's stat() checks of the socket dirs need host uids.
# No -p: the only listeners are the two unix sockets (D27). No tailscaled socket (D26).
# --memory=1g: the largest accepted body is account/rotate-keys at 256 MiB (http/limits.rs), held
# once as bytes and once decoded (~0.45 GiB) next to everything else; 512m could OOM-kill a rotation.
ExecStart=/usr/bin/podman run --rm --replace --sdnotify=conmon --pull=never \\
  --name password-vault --hostname password-vault \\
  --userns=host --user $PV_UID:$PV_GID \\
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \\
  --memory=1g --pids-limit=256 \\
  --network=podman \\
  -e TZ=$CONTAINER_TZ \\
  -v $DATA:/data \\
  -v $ETC:$ETC:ro \\
  -v $SERVER_DIR:$SERVER_DIR \\
  -v $HEALTH_DIR:$HEALTH_DIR \\
$whois_mount$secret  $IMAGE_REF
ExecReload=/usr/bin/podman kill --signal HUP password-vault
ExecStop=/usr/bin/podman stop -t 30 password-vault

[Install]
WantedBy=multi-user.target
EOF
}

render_server_toml() {
  cat <<EOF
# password-vault server config. Written by deploy/setup.sh on every run — edit there, not here.
# Keys: crates/pvault-server/src/config.rs (unknown keys are refused).
[paths]
db = "/data/pvault.db"
blobs = "/data/blobs"
clients_conf = "$CLIENTS"

[listen]
server_socket = "$SERVER_DIR/server.sock"
health_socket = "$HEALTH_SOCK"
caddy_gid = $CADDY_GID
EOF
  if [ "$GATE_MODE" = tailscale ]; then
    cat <<EOF

[whois]
socket = "$WHOIS_DIR/whois.sock"
shim_uid = $WHOIS_UID
self_ip = "$TSIP"
EOF
  fi
  cat <<EOF

[server]
rp_id = "$FQDN"
EOF
  [ -z "$OWNER_LOGIN" ] || echo "owner_login = \"$OWNER_LOGIN\""
  if [ -n "$TOKEN_HASH" ]; then
    cat <<EOF
# SHA-256 of the one-time sign-up token in $TOKEN_FILE (D41): base64url, no padding, of
# SHA-256(the token's 32 raw bytes). Used only while no account exists; removed after sign-up.
setup_token_sha256 = "$TOKEN_HASH"
EOF
  fi
  cat <<EOF

[webauthn]
web_origin = "https://$FQDN"
extension_origin = "chrome-extension://$EXTENSION_ID"

[paste]
# Paste limits (data-model §18.3; defaults). paste-blobs/ sits next to blobs/ (/data/paste-blobs).
max_file_bytes = 104857600   # plaintext per file: 100 MiB (1 MiB – 256 MiB)
account_bytes = 10737418240  # records + blobs per account: 10 GiB (1 – 100 GiB)
max_live = 5000              # pastes per account, any state (100 – 50 000)
EOF
  if [ "$PUSHOVER" = 1 ]; then
    cat <<EOF

[outbound]
# podman secret pvault-pushover = a copy of $PUSHOVER_ENV (PUSHOVER_TOKEN=…, PUSHOVER_USER=…).
pushover_credentials = "/run/secrets/pushover"
EOF
  fi
  if [ -n "$APPLE_TEAM" ]; then
    cat <<EOF

[apple]
# The iOS app allowed to use the RP ID (apple-app-site-association, api.md §4.5a). Set with
# --apple TEAM_ID BUNDLE_ID; later runs keep it.
team_id = "$APPLE_TEAM"
bundle_id = "$APPLE_BUNDLE"
EOF
  fi
  # The install policy's server part (install-policy.md §6.3): policy.toml as [policy], same shape.
  if [ "$POLICY_ACTIVE" = 1 ]; then pol_server_section "$POLICY_SRC" "$POLICY_FILE"; fi
}

render_backup_units() {
  cat <<EOF
# Written by password-vault deploy/setup.sh — edit there, not here.
[Unit]
Description=password-vault nightly backup (SQLite online backup + blobs; age-encrypted copies)
RequiresMountsFor=$ARRAY
EOF
  # Only wanted (systemd 256 and later; older ones ignore the line): the script checks this disk itself
  # just before it copies to it, so a missing one never stops the backup.
  [ -z "$SECOND_COPY_MOUNT" ] || echo "WantsMountsFor=$SECOND_COPY_MOUNT"
  cat <<EOF
After=$UNIT
OnFailure=$BACKUP_NAME-failed.service

[Service]
Type=oneshot
ExecStart=$BACKUP_BIN
Nice=10
IOSchedulingClass=idle
UMask=0077
EOF
}

# The backup script sends its own alert; this covers a run that was killed or never started.
render_backup_failed_unit() {
  cat <<EOF
# Written by password-vault deploy/setup.sh — edit there, not here.
[Unit]
Description=password-vault: alert about a failed backup that couldn't report itself

[Service]
Type=oneshot
ExecStart=$BACKUP_BIN --failed
EOF
}

render_backup_timer() {
  cat <<'EOF'
# Written by password-vault deploy/setup.sh — edit there, not here.
[Unit]
Description=password-vault nightly backup at 03:10

[Timer]
OnCalendar=*-*-* 03:10:00
Persistent=true
AccuracySec=1min

[Install]
WantedBy=timers.target
EOF
}

render_caddy_body() {
  if [ "$GATE_MODE" = none ] && [ "$GATE1_OPEN" = 1 ]; then
    cat <<EOF
    # Gate none (api.md §21.1, §21.5) with policy.gate.sources empty: no address list here; whatever
    # reaches this site gets the server, so only your VPN or LAN must reach it. The vault's own sign-in
    # and device enrolment are the protection. Re-run deploy/setup.sh to refresh; don't edit by hand.
    handle {
        request_body {
            max_size 256MiB
        }
        reverse_proxy unix/$SERVER_DIR/server.sock {
            # The source address the server rate-limits and binds sessions to. header_up SETS it.
            header_up X-Pvault-Peer {http.request.remote.host}
        }
    }
EOF
    return
  fi
  if [ -z "$CLIENT_IPS" ]; then
    cat <<'EOF'
    # Gate 1: clients.conf lists no vault-client node yet, so everyone gets 403.
    # Add one with: sudo bash deploy/setup.sh --add-client <name>
    handle {
        respond "Forbidden" 403
    }
EOF
    return
  fi
  if [ "$GATE_MODE" = none ]; then
    cat <<EOF
    # Gate none (api.md §21.1): only the sources in policy.gate.sources ($POLICY_FILE).
    # Change them with deploy/setup.sh --interactive (or --policy); don't edit by hand.
EOF
  else
    cat <<EOF
    # Gate 1 (api.md §1.1, §1.2a, D47): the vault-client nodes in $CLIENTS, never the server itself.
    # Re-run deploy/setup.sh (--add-client / --remove-client) to refresh; don't edit by hand.
EOF
  fi
  cat <<EOF
    @clients remote_ip $CLIENT_IPS
    handle @clients {
        # Audit run 1, C4: nothing bigger than the server's largest body limit (rotate-keys,
        # 256 MiB) is streamed to it.
        request_body {
            max_size 256MiB
        }
        reverse_proxy unix/$SERVER_DIR/server.sock {
            # The one identity header gate 2 reads. header_up SETS it (replaces any client value).
            header_up X-Pvault-Peer {http.request.remote.host}
        }
    }
    handle {
        respond "Forbidden" 403
    }
EOF
}

# The nginx form of the same gate (api.md §21.2): a snippet for inside the vhost's `server { }` block
# (`include $NGINX_GATE_FILE;`), which keeps its own listen/server_name/TLS lines.
render_nginx_body() {
  local acl="" ip
  echo "# password-vault gate. Written by deploy/setup.sh on every run — edit there, not here."
  if [ "$GATE_MODE" = none ] && [ "$GATE1_OPEN" = 1 ]; then
    echo "# Gate none (api.md §21.1, §21.5) with policy.gate.sources empty: no address list here; whatever"
    echo "# reaches this vhost gets the server, so only your VPN or LAN must reach it."
  elif [ -z "$CLIENT_IPS" ]; then
    echo "# Gate 1: clients.conf lists no vault-client node yet, so everyone gets 403."
    echo "# Add one with: sudo bash deploy/setup.sh --add-client <name>"
    printf '%s\n' "client_max_body_size 256m;" "location / {" "    return 403;" "}"
    return
  elif [ "$GATE_MODE" = none ]; then
    echo "# Gate none (api.md §21.1): only the sources in policy.gate.sources ($POLICY_FILE)."
  else
    echo "# Gate 1 (api.md §1.1, §1.2a, D47): the vault-client nodes in $CLIENTS, never the server itself."
  fi
  if [ "$GATE1_OPEN" = 0 ]; then
    for ip in $CLIENT_IPS; do acl+="    allow $ip;"$'\n'; done
    acl+="    deny all;"$'\n'
  fi
  cat <<EOF
# Nothing bigger than the server's largest body limit (rotate-keys, 256 MiB) is passed on.
client_max_body_size 256m;
location = /v1/ws {
$acl    proxy_pass http://unix:$SERVER_DIR/server.sock:;
    proxy_http_version 1.1;
    proxy_set_header Host \$host;
    proxy_set_header Upgrade \$http_upgrade;
    proxy_set_header Connection "upgrade";
    # The one identity header gate 2 reads; proxy_set_header replaces any client value.
    proxy_set_header X-Pvault-Peer \$remote_addr;
    proxy_read_timeout 1h;
}
location / {
$acl    proxy_pass http://unix:$SERVER_DIR/server.sock:;
    proxy_http_version 1.1;
    proxy_set_header Host \$host;
    proxy_set_header Connection "";
    proxy_set_header X-Pvault-Peer \$remote_addr;
}
EOF
}

render_healthcheck_block() {
  # Leading tags keep a line only for: @TS@ gate tailscale, @NOTS@ gate none, @CADDY@ Caddy,
  # @NGINX@ nginx. A line with several tags needs all of them.
  local drop=() t
  if [ "$GATE_MODE" = tailscale ]; then drop+=(NOTS); else drop+=(TS); fi
  if [ "$PROXY" = caddy ]; then drop+=(NGINX); else drop+=(CADDY); fi
  local args=(-e "s|@BACKUPS@|$BACKUPS|g" -e "s|@PG@|$PROXY_GROUP|g")
  for t in "${drop[@]}"; do args+=(-e "/^\(@[A-Z]*@\)*@$t@/d"); done
  args+=(-e 's/^\(@[A-Z]*@\)*//')
  sed "${args[@]}" <<'EOF'
# >>> password-vault (managed by password-vault deploy/setup.sh — edit there, not here)
@CADDY@@TS@# 8. Password vault: units, /healthz + /readyz over its root-only health socket (api.md §7.4), the
@CADDY@@TS@#    gate preconditions (Caddy admin API not on TCP; shim group), and backup age.
@NGINX@@TS@# 8. Password vault: units, /healthz + /readyz over its root-only health socket (api.md §7.4), the
@NGINX@@TS@#    gate preconditions (shim group, proxy group), and backup age.
@TS@for u in container-password-vault pvault-whois; do
@CADDY@@NOTS@# 8. Password vault: unit, /healthz + /readyz over its root-only health socket (api.md §7.4), the
@CADDY@@NOTS@#    Caddy admin API not on TCP, the proxy group, and backup age.
@NGINX@@NOTS@# 8. Password vault: unit, /healthz + /readyz over its root-only health socket (api.md §7.4), the
@NGINX@@NOTS@#    proxy group, and backup age.
@NOTS@for u in container-password-vault; do
    systemctl is-active --quiet "$u" || add "unit down: ${u}"
done
pv_sock=/run/password-vault-health/health.sock
if ! curl -fsS -o /dev/null --max-time 5 --unix-socket "$pv_sock" http://localhost/healthz 2>/dev/null; then
    add "password-vault: /healthz not answering on ${pv_sock}"
else
    # /readyz writes and fsyncs a probe file on the data filesystem. While something else writes a
    # lot to the same disks (e.g. a nightly backup), that can take longer than 5 s. So: no answer
    # (000) gets one slower retry; an answer that isn't 200 alerts at once.
    pv_ready="$(curl -sS --max-time 5 --unix-socket "$pv_sock" -w ' %{http_code}' http://localhost/readyz 2>/dev/null | tr -cd '[:alnum:][]{}",: ')"
    if [ "${pv_ready##* }" = 000 ]; then
        sleep 10
        pv_ready="$(curl -sS --max-time 30 --unix-socket "$pv_sock" -w ' %{http_code}' http://localhost/readyz 2>/dev/null | tr -cd '[:alnum:][]{}",: ')"
    fi
    [ "${pv_ready##* }" = 200 ] || add "password-vault: /readyz not ready: ${pv_ready:0:120}"
fi
@CADDY@port_up 127.0.0.1 2019 && add "caddy admin API answers on 127.0.0.1:2019: vault gates void"
@TS@id -nG pvault-whois 2>/dev/null | tr ' ' '\n' | grep -qx tailscale-api \
@TS@    || add "password-vault: pvault-whois not in group tailscale-api (gate denies every request)"
@TS@id -nG pvault 2>/dev/null | tr ' ' '\n' | grep -qxE 'tailscale-api|@PG@' \
@TS@    && add "password-vault: user pvault is in tailscale-api or @PG@ (must not be)"
@NOTS@id -nG pvault 2>/dev/null | tr ' ' '\n' | grep -qx '@PG@' \
@NOTS@    && add "password-vault: user pvault is in @PG@ (must not be)"
[ -z "$(getent group @PG@ | cut -d: -f4)" ] \
    || add "password-vault: group @PG@ has members (server.sock trusts that group)"
find "@BACKUPS@/snapshots" -maxdepth 2 -name backup.json -mmin -1560 2>/dev/null | grep -q . \
    || add "password-vault: no backup snapshot in the last 26 h"
find "@BACKUPS@/age" -maxdepth 1 -name latest.tar.zst.age -mmin -1560 2>/dev/null | grep -q . \
    || add "password-vault: no age-encrypted backup in the last 26 h (recipients file?)"
# <<< password-vault
EOF
}

# ------------------------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------------------------

# put <path> <mode> <owner:group>  (content on stdin). Returns 0 if the file changed, 1 if not.
put() {
  local path=$1 mode=$2 own=$3 tmp
  tmp=$(mktemp "$path.new.XXXXXX")
  cat > "$tmp"
  chmod "$mode" "$tmp"; chown "$own" "$tmp"
  if [ -f "$path" ] && cmp -s "$tmp" "$path"; then
    rm -f "$tmp"; chmod "$mode" "$path"; chown "$own" "$path"; return 1
  fi
  [ -f "$path" ] && cp -a "$path" "$path.bak.$STAMP"
  mv -f "$tmp" "$path"
  echo "  wrote $path"
  return 0
}

as_repo_user() { /usr/sbin/runuser -u "$(stat -c %U "$REPO")" -- "$@"; }
in_group() { grep -qx "$2" < <(id -nG "$1" 2>/dev/null | tr ' ' '\n'); }
ts_status() { tailscale status --json; }

# The deploy helper from the deployed image (installed by image()). Never Python (D59).
admin() { "$ADMIN_BIN" "$@"; }
# A fixed query of the live DB as the server's uid (never creates root-owned -wal/-shm).
db_query() {
  [ -f "$DATA/pvault.db" ] || { echo 0; return 0; }
  (cd / && /usr/sbin/runuser -u pvault -- "$ADMIN_BIN" db query "$DATA/pvault.db" "$1")
}

# patch_appstate_text <host archive script>: prints it with two arguments on its first `tar -c` line:
# the encrypted backup as a path (before " 2>/dev/null") and the setup token excluded (after the -f
# argument). Idempotent. Exit 3 if the line or an anchor isn't there.
patch_appstate_text() {
  awk -v add="$BACKUPS/age/latest.tar.zst.age" -v excl="--exclude=etc/password-vault/setup-token" '
    function repl(s, a, b,   i) { i = index(s, a); return i ? substr(s, 1, i - 1) b substr(s, i + length(a)) : s }
    !done && $0 ~ /^[[:space:]]*tar -c/ {
      if (index($0, add) == 0) {
        if (index($0, " 2>/dev/null") == 0) { bad = 1 } else { $0 = repl($0, " 2>/dev/null", " " add " 2>/dev/null") }
      }
      anchor = "-f \"$DEST/appstate-$STAMP.tar.zst\""
      if (index($0, excl) == 0) {
        if (index($0, anchor) == 0) { bad = 1 } else { $0 = repl($0, anchor, anchor " " excl) }
      }
      done = 1
    }
    { print }
    END { if (!done || bad) exit 3 }
  ' "$1"
}

# patch_healthcheck_text <health-check script> <block file>: prints the script with any old managed
# block removed and the block inserted before its "# --- diff against previous state" line. Exit 3 if
# that line is missing.
patch_healthcheck_text() {
  awk -v blockfile="$2" '
    BEGIN { while ((getline l < blockfile) > 0) blk = blk l "\n" }
    /^# >>> password-vault / { skip = 1 }
    skip { if ($0 ~ /^# <<< password-vault/) skip = 0; next }
    !done && index($0, "# --- diff against previous state") { printf "%s", blk; done = 1 }
    { print }
    END { if (!done) exit 3 }
  ' "$1"
}

health() { curl -sS --max-time 3 --unix-socket "$HEALTH_SOCK" -w ' %{http_code}' "http://localhost$1" 2>/dev/null || echo " 000"; }

wait_ready() {
  local r=""
  for _ in $(seq 1 30); do
    r=$(health /readyz)
    [ "${r##* }" = 200 ] && { echo "  /readyz 200"; return 0; }
    sleep 2
  done
  echo "  /readyz: $r" >&2
  return 1
}

print_rollback() {
  cat <<EOF

Rollback
  Older version:   sudo bash $REPO/deploy/setup.sh --rollback   (before the last upgrade: $(cat "$STATE_DIR/previous-image" 2>/dev/null || echo none))
                   it also puts the data from before the upgrade back when the newer version changed the database
EOF
  if [ "$POLICY_ACTIVE" = 1 ]; then
    echo "  Older policy:    restore a $POLICY_FILE.bak.* copy (and the profile's $(basename "$PROFILE").bak-* copy, then rebuild"
    echo "                   the clients), sudo bash $REPO/deploy/setup.sh"
  fi
  if [ "$GATE_MODE" = tailscale ]; then
    cat <<EOF
  Remove entirely (data, config and backups stay):
    sudo systemctl disable --now $UNIT $WHOIS_UNIT $BACKUP_NAME.timer
    sudo rm -f $UNIT_DIR/{$UNIT,$WHOIS_UNIT,$BACKUP_NAME.service,$BACKUP_NAME-failed.service,$BACKUP_NAME.timer} $TMPFILES $WHOIS_BIN $BACKUP_BIN
    sudo systemctl daemon-reload
EOF
  else
    cat <<EOF
  Remove entirely (data, config and backups stay):
    sudo systemctl disable --now $UNIT $BACKUP_NAME.timer
    sudo rm -f $UNIT_DIR/{$UNIT,$WHOIS_UNIT,$BACKUP_NAME.service,$BACKUP_NAME-failed.service,$BACKUP_NAME.timer} $TMPFILES $WHOIS_BIN $BACKUP_BIN
    sudo systemctl daemon-reload
EOF
  fi
  if [ "$PROXY" = nginx ]; then
    echo "    nginx: remove the 'include $NGINX_GATE_FILE;' line from your $FQDN server block and that file, sudo systemctl reload nginx"
  elif [ -n "$VHOST_LIB" ]; then
    echo "    Caddy: delete the '# >>> $FQDN' block in $CADDYFILE (or restore a $CADDYFILE.bak.* copy), sudo systemctl reload caddy"
  else
    echo "    Caddy: delete your $FQDN site block (it imports $CADDY_GATE_FILE) and that file, sudo systemctl reload caddy"
  fi
  [ -z "$HEALTHCHECK" ] || echo "    Healthcheck: delete the '# >>> password-vault' block in $HEALTHCHECK (backup: $HEALTHCHECK.bak.*)"
  [ -z "$APPSTATE" ] || echo "    Host archive: remove the password-vault path and --exclude from the tar line in $APPSTATE (backup: $APPSTATE.bak.*)"
  if [ "$GATE_MODE" = tailscale ]; then
    echo "    tailscale-api: sudo gpasswd -d pvault-whois tailscale-api${LOCKDOWN:+ (and drop it from $LOCKDOWN)}"
  else
    echo "    tailscale-api (if an earlier gate tailscale install added it): sudo gpasswd -d pvault-whois tailscale-api${LOCKDOWN:+ (and drop it from $LOCKDOWN)}"
  fi
  echo "    Optional: sudo podman secret rm pvault-pushover; sudo userdel pvault-whois; sudo userdel pvault"
  echo "    The DNS records of $FQDN are harmless to leave."
}

# ------------------------------------------------------------------------------------------------
# --dry-run: render into DIR as an unprivileged user, validate what can be validated, change nothing.
# ------------------------------------------------------------------------------------------------
if [ "$MODE" = dry ]; then
  mkdir -p "$OUT"
  PV_UID=$(id -u pvault 2>/dev/null || echo 990); PV_GID=$(id -g pvault 2>/dev/null || echo 990)
  WHOIS_UID=$(id -u pvault-whois 2>/dev/null || echo 991)
  # No proxy on this machine (a dry run elsewhere): a stand-in id, like the ones above.
  CADDY_GID=$(getent group "$PROXY_GROUP" | cut -d: -f3) \
    || { CADDY_GID=989; echo "  note: no group $PROXY_GROUP on this machine; rendered with the sample gid $CADDY_GID"; }
  IMAGE_REF=$IMG:$(git -C "$REPO" rev-parse --verify "$REV^{commit}")
  TOKEN_HASH=SAMPLEONLYxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; PUSHOVER=1
  resolve_apple
  if [ "$POLICY_NEW" = 1 ]; then
    write_policy "$OUT/policy.toml"
    write_profile
    done_pending
    [ -z "$CLIENT_CHANGED_KEYS" ] || echo "  client trust anchors changed ($CLIENT_CHANGED_KEYS): rebuild every client with the new profile"
  elif [ "$POLICY_ACTIVE" = 1 ]; then
    policy_checker "$POLICY_SRC"
  fi
  sample_clients=${PVAULT_DRYRUN_CLIENTS:-}
  [ "$GATE_MODE" = tailscale ] || sample_clients=""
  [ "$GATE_MODE" = none ] || CLIENT_IPS=""
  if [ -n "$sample_clients" ]; then
    # The helper isn't installed before the first deploy: PVAULT_ADMIN may name a local build.
    ADMIN_BIN=${PVAULT_ADMIN:-$ADMIN_BIN}
    [ -x "$ADMIN_BIN" ] || { echo "PVAULT_DRYRUN_CLIENTS needs pvault-admin (PVAULT_ADMIN=…/target/release/pvault-admin)" >&2; exit 1; }
    CLIENT_IPS=$(ts_status | admin clients check "$sample_clients" "$OWNER_LOGIN")
  fi
  render_tmpfiles > "$OUT/password-vault.conf"
  if [ "$GATE_MODE" = tailscale ]; then render_whois_unit > "$OUT/$WHOIS_UNIT"; else rm -f "$OUT/$WHOIS_UNIT"; fi
  render_container_unit > "$OUT/$UNIT"
  render_server_toml > "$OUT/server.toml"
  render_backup_units > "$OUT/$BACKUP_NAME.service"
  render_backup_failed_unit > "$OUT/$BACKUP_NAME-failed.service"
  render_backup_timer > "$OUT/$BACKUP_NAME.timer"
  render_healthcheck_block > "$OUT/healthcheck-block.sh"
  # The two host-file patches, on sample inputs (the real files are root-only or may differ).
  printf '%s\n' '#!/bin/bash' 'add() { :; }' '# --- diff against previous state' 'exit 0' > "$OUT/healthcheck.sample"
  patch_healthcheck_text "$OUT/healthcheck.sample" "$OUT/healthcheck-block.sh" > "$OUT/healthcheck.patched"
  # shellcheck disable=SC2016  # literal $DEST/$STAMP: the sample is a script line
  printf '%s\n' '#!/bin/bash' 'DEST=/x; STAMP=y' \
    'tar -c -f "$DEST/appstate-$STAMP.tar.zst" /etc /opt 2>/dev/null' > "$OUT/appstate.sample"
  patch_appstate_text "$OUT/appstate.sample" > "$OUT/appstate.patched"
  if [ -n "$TSIP$TSIP6" ]; then
    { printf '{\n\tadmin off\n}\n\n%s {\n    bind %s\n' "$FQDN" "${TSIP:-$TSIP6}"; render_caddy_body; printf '}\n'; } > "$OUT/Caddyfile"
  else
    { printf '{\n\tadmin off\n}\n\n%s {\n' "$FQDN"; render_caddy_body; printf '}\n'; } > "$OUT/Caddyfile"
  fi
  if [ "$GATE_MODE" = none ] && [ "$GATE1_OPEN" = 1 ]; then
    echo "rendered into $OUT (gate none, no source list)"
  elif [ "$GATE_MODE" = none ]; then
    echo "rendered into $OUT (gate none, sources: $CLIENT_IPS)"
  else
    echo "rendered into $OUT (client IPs: ${CLIENT_IPS:-none})"
  fi
  if command -v systemd-analyze >/dev/null; then
    for u in "$WHOIS_UNIT" "$UNIT" "$BACKUP_NAME.service" "$BACKUP_NAME-failed.service" "$BACKUP_NAME.timer"; do
      [ -f "$OUT/$u" ] || continue
      systemd-analyze verify "$OUT/$u" 2>&1 | grep -v -e 'not executable' -e 'Failed to prepare filename' -e '^$' | sed "s|^|  $u: |" || true
    done
  fi
  render_caddy_body > "$OUT/$(basename "$CADDY_GATE_FILE")"
  render_nginx_body > "$OUT/$(basename "$NGINX_GATE_FILE")"
  if command -v caddy >/dev/null; then
    caddy adapt --config "$OUT/Caddyfile" --adapter caddyfile >/dev/null && echo "  caddy adapt OK"
  fi
  bash -n "$OUT/healthcheck-block.sh" && echo "  healthcheck block: bash -n OK"
  bash -n "$OUT/healthcheck.patched" && grep -q '^# >>> password-vault' "$OUT/healthcheck.patched" \
    && [ "$(patch_healthcheck_text "$OUT/healthcheck.patched" "$OUT/healthcheck-block.sh" | cmp - "$OUT/healthcheck.patched" && echo same)" = same ] \
    && echo "  healthcheck patch: inserted, bash -n OK, idempotent"
  bash -n "$OUT/appstate.patched" && grep -qF -- "--exclude=etc/password-vault/setup-token" "$OUT/appstate.patched" \
    && grep -qF "$BACKUPS/age/latest.tar.zst.age 2>/dev/null" "$OUT/appstate.patched" \
    && [ "$(patch_appstate_text "$OUT/appstate.patched" | cmp - "$OUT/appstate.patched" && echo same)" = same ] \
    && echo "  appstate patch: both arguments added, bash -n OK, idempotent"
  exit 0
fi

# ------------------------------------------------------------------------------------------------
# Real run: root from here on.
# ------------------------------------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || { echo "run with sudo (or --dry-run DIR as yourself)" >&2; exit 1; }
if [ -n "$VHOST_LIB" ]; then
  # shellcheck source=/dev/null
  . "$VHOST_LIB"     # ensure_dns, ensure_vhost, wait_https_gated
fi

preconditions() {
  say "preconditions"
  local need="podman curl rsync zstd git systemd-tmpfiles flock sha256sum"
  [ "$GATE_MODE" != tailscale ] || need+=" tailscale"
  for c in $need; do
    command -v "$c" >/dev/null || die "$c not installed"
  done
  if ! command -v age >/dev/null; then
    [ "$MODE" = install ] || die "age not installed"
    echo "  installing age (backup encryption)"; apt-get install -y age >/dev/null
  fi
  if [ "$REQUIRE_MOUNT" = 1 ]; then mountpoint -q "$ARRAY" || die "data root not mounted at $ARRAY"; fi
  [ -d "$ARRAY" ] || die "data root $ARRAY does not exist (PVAULT_DATA_ROOT in $HOST_ENV)"
  # api.md §1.1 / tailscale-gate §3.1 (DC-1, TM-R38): whoever can reconfigure Caddy defeats both gates.
  if [ "$PROXY" = caddy ]; then
    if curl -s -o /dev/null -m 3 http://127.0.0.1:2019/config/; then
      die "Caddy's admin API answers on 127.0.0.1:2019 — move it to a caddy-only unix socket first (docs/SELF-HOSTING.md)"
    fi
    grep -qE '^[[:space:]]*admin[[:space:]]+(unix//|off)' "$CADDYFILE" \
      || die "$CADDYFILE has no 'admin unix//…' (or 'admin off') line in its global block (docs/SELF-HOSTING.md)"
    echo "  OK Caddy admin API is not on TCP"
  fi
  if [ "$GATE_MODE" = tailscale ]; then
    [ "$(stat -c '%U:%G %a' /run/tailscale)" = "root:tailscale-api 750" ] \
      || die "/run/tailscale is $(stat -c '%U:%G %a' /run/tailscale), want root:tailscale-api 750 (docs/self-hosting/tailscale.md, \"tailscaled socket\")"
    echo "  OK tailscaled socket is group-gated"
  fi
}

users() {
  say "users pvault + pvault-whois"
  local u g
  # pvault-whois is created with gate none too (kept across a switch of the gate mode; unused).
  for u in pvault pvault-whois; do
    if ! id "$u" >/dev/null 2>&1; then
      useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$u"
      echo "  created $u"
    fi
  done
  for g in tailscale-api "$PROXY_GROUP" users sudo ${EXTRA_FORBIDDEN_GROUPS//,/ }; do
    in_group pvault "$g" && die "user pvault is in group $g; remove it (gpasswd -d pvault $g): the server uid must have none of these"
  done
  for g in pvault users "$PROXY_GROUP"; do
    in_group pvault-whois "$g" && die "user pvault-whois is in group $g; remove it (gpasswd -d pvault-whois $g)"
  done
  [ -z "$(getent group pvault | cut -d: -f4)" ] \
    || die "group pvault has members ($(getent group pvault | cut -d: -f4)); it must contain only the server uid"
  PV_UID=$(id -u pvault); PV_GID=$(id -g pvault); WHOIS_UID=$(id -u pvault-whois)
  CADDY_GID=$(getent group "$PROXY_GROUP" | cut -d: -f3) || CADDY_GID=  # the next line explains
  [ -n "$CADDY_GID" ] || die "no group $PROXY_GROUP (PVAULT_PROXY_GROUP in $HOST_ENV)"
  # Gate 2 trusts X-Pvault-Peer from server.sock's peer; the server serves only the proxy's primary
  # group there, and no one else may share that group (audit run 1, hardening).
  [ -z "$(getent group "$PROXY_GROUP" | cut -d: -f4)" ] \
    || die "group $PROXY_GROUP has members ($(getent group "$PROXY_GROUP" | cut -d: -f4)); remove them (gpasswd -d <user> $PROXY_GROUP): server.sock trusts that group"
  echo "  pvault=$PV_UID:$PV_GID pvault-whois=$WHOIS_UID $PROXY_GROUP gid=$CADDY_GID"
  if [ "$GATE_MODE" != tailscale ]; then
    echo "  OK pvault is in none of the forbidden groups (gate none: no tailscale-api needed)"
    return 0
  fi
  if ! in_group pvault-whois tailscale-api; then
    if [ -n "$LOCKDOWN" ]; then
      cat >&2 <<EOF

!! pvault-whois is not in group tailscale-api yet. That group is managed in one place,
   $LOCKDOWN. Add pvault-whois to its members, re-run it, then re-run this script.

EOF
    else
      cat >&2 <<EOF

!! pvault-whois is not in group tailscale-api yet (the group that may use tailscaled's socket,
   docs/SELF-HOSTING.md, "tailscaled socket"). Add it, then re-run this script:

     sudo gpasswd -a pvault-whois tailscale-api
     sudo bash $REPO/deploy/setup.sh

EOF
    fi
    exit 3
  fi
  echo "  OK pvault-whois is in tailscale-api; pvault is not"
}

socket_dirs() {
  say "socket dirs ($TMPFILES)"
  render_tmpfiles | put "$TMPFILES" 0644 root:root || true
  systemd-tmpfiles --create "$TMPFILES"
  local want got d wants=("$SERVER_DIR pvault:$PROXY_GROUP 2750" "$HEALTH_DIR pvault:pvault 700")
  [ "$GATE_MODE" != tailscale ] || wants+=("$WHOIS_DIR pvault-whois:pvault 2750")
  for want in "${wants[@]}"; do
    d=${want%% *}
    got="$d $(stat -c '%U:%G %a' "$d")"
    [ "$got" = "$want" ] || die "$d is '${got#* }', want '${want#* }'"
    echo "  OK $want"
  done
}

CLIENTS_CHANGED=0
config() {
  say "config $ETC"
  install -d -m 0750 -o root -g pvault "$ETC"
  # The install policy first: checked by the server's own parser, then policy.toml and the profile.
  if [ "$POLICY_NEW" = 1 ]; then
    write_policy "$POLICY_FILE"
    write_profile
    done_pending
    local now_server
    now_server=$(server_lines)
    if [ -n "$OLD_SERVER" ] && [ "$OLD_SERVER" != "$now_server" ]; then
      echo "  server values changed: $(diff <(echo "$OLD_SERVER") <(echo "$now_server") | sed -n 's/^> \([^=]*\)=.*/\1/p' | sort -u | xargs || true)"
    fi
  elif [ "$POLICY_ACTIVE" = 1 ]; then
    policy_checker "$POLICY_FILE"
    chown root:pvault "$POLICY_FILE"; chmod 0640 "$POLICY_FILE"
  fi
  if [ "$GATE_MODE" != tailscale ]; then
    # Gate none: no device list at the network layer (api.md §21.1); clients.conf is left as it is.
    config_rest; return 0
  fi
  if [ ! -f "$CLIENTS" ]; then
    printf '%s\n' "# password-vault vault-client nodes (api.md §1.2a, D47): '<Tailscale StableID> <name>' per line." \
      "# Edit with: sudo bash deploy/setup.sh --add-client <name> | --remove-client <name>" > "$CLIENTS"
    echo "  created $CLIENTS (empty list)"
  fi
  chown root:pvault "$CLIENTS"; chmod 0640 "$CLIENTS"
  local status line
  status=$(ts_status) || die "tailscale status --json failed"
  if [ -n "$ADD" ]; then
    line=$(admin clients resolve "$ADD" "$OWNER_LOGIN" <<<"$status") || exit 1
    if grep -q "^${line%% *}[[:space:]]" "$CLIENTS"; then
      echo "  $ADD is already listed"
    else
      { cat "$CLIENTS"; echo "$line"; } | put "$CLIENTS" 0640 root:pvault && CLIENTS_CHANGED=1
      echo "  + $line"
    fi
  fi
  if [ -n "$REMOVE" ]; then
    admin clients remove "$CLIENTS" "$REMOVE" > "$CLIENTS.rm.$STAMP" || { rm -f "$CLIENTS.rm.$STAMP"; exit 1; }
    put "$CLIENTS" 0640 root:pvault < "$CLIENTS.rm.$STAMP" && CLIENTS_CHANGED=1
    rm -f "$CLIENTS.rm.$STAMP"
    echo "  - $REMOVE"
  fi
  # Every run re-checks every listed node against the live netmap (Self, tags, owner, routes, exit
  # node, missing) and refuses before anything reaches Caddy.
  CLIENT_IPS=$(admin clients check "$CLIENTS" "$OWNER_LOGIN" <<<"$status") || die "fix $CLIENTS (see above), then re-run"
  echo "  vault clients: $(grep -cvE '^[[:space:]]*(#|$)' "$CLIENTS") node(s), $(wc -w <<<"$CLIENT_IPS") IP(s)"
  [ -n "$CLIENT_IPS" ] || echo "  !! no vault clients listed: the vhost will answer 403 to everyone. Add: --add-client <name>"
  config_rest
}

# config_rest: the part of config() both gate modes share (token, Pushover, [apple], server.toml).
config_rest() {
  # One-time sign-up token (api.md §3, D41). The token itself stays in $TOKEN_FILE (root 0600; read it
  # with 'sudo cat'); the server only ever gets its hash. Never printed here.
  TOKEN_HASH=""
  if [ "$(db_query signup-closed)" = 1 ]; then
    if [ -e "$TOKEN_FILE" ]; then rm -f "$TOKEN_FILE"; echo "  sign-up is closed: removed $TOKEN_FILE"; fi
    [ "$ROTATE" = 1 ] && echo "  !! --rotate-setup-token ignored: sign-up is closed for good (D41)"
  else
    if [ "$ROTATE" = 1 ] || [ ! -s "$TOKEN_FILE" ]; then
      (umask 077; admin token new > "$TOKEN_FILE.new")
      mv -f "$TOKEN_FILE.new" "$TOKEN_FILE"
      TOKEN_NEW=1
      echo "  new setup token in $TOKEN_FILE"
    fi
    chown root:root "$TOKEN_FILE"; chmod 0600 "$TOKEN_FILE"
    TOKEN_HASH=$(admin token hash "$TOKEN_FILE")
  fi

  PUSHOVER=0
  pushover_src=$PUSHOVER_ENV
  [ -r "$PUSHOVER_ENV_OWN" ] && pushover_src=$PUSHOVER_ENV_OWN
  if [ -r "$pushover_src" ]; then
    podman secret create --replace pvault-pushover "$pushover_src" >/dev/null
    PUSHOVER=1
    echo "  Pushover credentials from $pushover_src"
  else
    echo "  !! $PUSHOVER_ENV missing: the server's alerts will stay queued"
  fi
  resolve_apple
  # Paths and hooks for the installed backup script and restore.sh, which never read the repo.
  {
    echo "# Written by password-vault deploy/setup.sh on every run — edit deploy/host.env instead."
    echo "PVAULT_DATA_ROOT=$ARRAY"
    echo "PVAULT_REQUIRE_MOUNT=$REQUIRE_MOUNT"
    echo "PVAULT_SECOND_COPY_DIR=$SECOND_COPY_DIR"
    echo "PVAULT_SECOND_COPY_MOUNT=$SECOND_COPY_MOUNT"
    echo "PVAULT_OFFBOX_GROUP=$OFFBOX_GROUP"
    echo "PVAULT_NOTIFY=$NOTIFY_CMD"
  } | put "$DEPLOY_ENV" 0644 root:root || true
  CONF_CHANGED=0
  render_server_toml | put "$CONF" 0640 root:pvault && CONF_CHANGED=1
  [ -f "$RECIPIENTS" ] && { chown root:root "$RECIPIENTS"; chmod 0644 "$RECIPIENTS"; }
  return 0
}

# as_pvault CMD…: with the server's own rights (never root's), from a directory it can enter.
as_pvault() { (cd / && /usr/sbin/runuser -u pvault -- "$@"); }

# The data dir is the container's /data: the server's uid owns it and can rename or replace every
# entry in it. Root therefore creates and fixes only $DATA itself (a name in the data root, which
# the server's uid can't write), and never chowns, chmods or creates anything through a name inside
# it: blobs/ and paste-blobs/ are made and fixed with the server's own rights, and a symlink or a
# non-directory under either name is refused (threat-model TM-R33; audit run 2, D105 j). Before,
# root's chown/chmod followed a symlink planted as blobs/ to a directory outside the data dir.
data_dir() {
  say "data dir $DATA"
  [ ! -L "$DATA" ] || die "$DATA is a symlink (refused: root would act on its target)"
  [ -d "$DATA" ] || install -d -m 0700 -o pvault -g pvault "$DATA"
  [ ! -L "$DATA" ] && [ -d "$DATA" ] || die "$DATA is not a directory"
  chown -h pvault:pvault "$DATA"; chmod 0700 "$DATA"; chmod g-s "$DATA"
  local d why
  for d in blobs paste-blobs; do
    # One shell as the server's uid; it prints the reason and root only reports it. mkdir without -p
    # fails on a name that appeared meanwhile; a swap after the checks still acts as pvault only.
    # shellcheck disable=SC2016  # the script's own $1, not ours
    why=$(as_pvault /bin/sh -c '
      d=$1
      if [ -L "$d" ]; then echo "is a symlink"; exit 1; fi
      if [ ! -e "$d" ]; then mkdir -m 0700 "$d" || { echo "could not be created"; exit 1; }; fi
      if [ -L "$d" ] || [ ! -d "$d" ]; then echo "is not a directory"; exit 1; fi
      if [ ! -O "$d" ]; then echo "is not owned by the server user"; exit 1; fi
      chmod 0700 "$d" && chmod g-s "$d" || { echo "could not be set to 0700"; exit 1; }
    ' sh "$DATA/$d" 2>&1) \
      || die "$DATA/$d ${why:-could not be checked as pvault} (refused: root never acts through an entry of the data dir; if the server's uid planted it, treat the server as compromised. Otherwise fix it by hand, e.g. remove the symlink, and re-run)"
  done
  install -d -m 0755 -o root -g root "$BACKUPS"
  echo "  OK pvault:pvault 0700"
}

# The image the server's unit starts (empty: not installed).
installed_image() { grep -m 1 -oE "$IMG:[0-9a-f]{40}" "$UNIT_DIR/$UNIT" 2>/dev/null | head -n 1 || true; }

# What the installed version runs with, kept for --rollback before this run replaces it: an older
# server refuses a server.toml with keys it doesn't know. The backup script and pvault-admin are not in
# the list: they work with an older database (they made its pre-upgrade backup).
VERSION_FILES=("$UNIT_DIR/$UNIT" "$UNIT_DIR/$WHOIS_UNIT" "$WHOIS_BIN" "$TMPFILES" "$CONF")
keep_previous() {
  local cur f new=$STATE_DIR/previous-files.new
  cur=$(installed_image)
  [ -n "$cur" ] || return 0
  # Kept by a run that stopped half-way: that copy is the untouched one.
  [ "$(cat "$new/image" 2>/dev/null)" != "$cur" ] || return 0
  rm -rf "$new"
  install -d -m 0700 "$STATE_DIR" "$new"
  for f in "${VERSION_FILES[@]}"; do [ ! -f "$f" ] || cp -a "$f" "$new/"; done
  echo "$cur" > "$new/image"
}

# Which commit to deploy; everything that can refuse it, before anything is changed.
pick_commit() {
  SHA=$(as_repo_user git -C "$REPO" rev-parse --verify "$REV^{commit}") || die "no commit $REV in $REPO"
  IMAGE_REF=$IMG:$SHA
  # Deploying the version from before the last upgrade as if it were a newer one would overwrite what
  # is recorded about it, and it can't open a database the newer version changed.
  if [ "$IMAGE_REF" = "$(cat "$STATE_DIR/previous-image" 2>/dev/null)" ] && [ "$IMAGE_REF" != "$(installed_image)" ] \
     && [ -f "$DATA/pvault.db" ]; then
    die "$SHA is the version from before the last upgrade. To go back to it: sudo bash $REPO/deploy/setup.sh --rollback"
  fi
}

image() {
  say "image"
  echo "  commit $SHA ($(as_repo_user git -C "$REPO" log -1 --format='%cd %s' --date=short "$SHA"))"
  if [ "$REV" = HEAD ] && [ -n "$(as_repo_user git -C "$REPO" status --porcelain --untracked-files=no)" ]; then
    echo "  note: the working tree has uncommitted changes; the image and the scripts are taken from the commit only"
  fi
  # The commit's tree, never the working tree: the image is built from it and backup.sh is installed
  # from it (review finding 10), so nothing the repo owner can edit runs as root.
  CTX=$(mktemp -d /var/tmp/pvault-ctx.XXXXXX)
  as_repo_user git -C "$REPO" archive "$SHA" | tar -x -C "$CTX"
  if [ "$REBUILD" = 1 ] || ! podman image exists "$IMAGE_REF"; then
    echo "  building $IMAGE_REF (several minutes: toolchain + release build)"
    podman build -q -f "$CTX/deploy/Containerfile" --build-arg GIT_SHA="$SHA" -t "$IMAGE_REF" "$CTX" >/dev/null
  else
    echo "  $IMAGE_REF already built"
  fi
  # The shim and the admin helper come out of the same image, so they always match the server's commit.
  install -d -m 0755 /usr/local/libexec
  local cid
  cid=$(podman create --pull=never "$IMAGE_REF")
  WHOIS_CHANGED=0
  if [ "$GATE_MODE" = tailscale ]; then
    copy_out "$cid" /usr/local/libexec/pvault-whois "$WHOIS_BIN" && WHOIS_CHANGED=1
  fi
  copy_out "$cid" /usr/local/libexec/pvault-admin "$ADMIN_BIN" || true
  podman rm "$cid" >/dev/null
}

# copy_out <container> <path in image> <host path>: root 0755; returns 0 if the host file changed.
copy_out() {
  local tmpbin
  tmpbin=$(mktemp "$(dirname "$3")/.$(basename "$3").XXXXXX")
  podman cp "$1:$2" "$tmpbin" >/dev/null
  chown root:root "$tmpbin"; chmod 0755 "$tmpbin"
  if [ -f "$3" ] && cmp -s "$tmpbin" "$3"; then
    rm -f "$tmpbin"; return 1
  fi
  mv -f "$tmpbin" "$3"; echo "  installed $3"
}

# run_backup: a backup now; true if the data is safe (also when only a later copy failed: exit 3 and 4,
# see backup.sh, which has said and reported why).
run_backup() {
  local rc=0
  "$BACKUP_BIN" || rc=$?
  case $rc in 0|3|4) return 0 ;; *) return 1 ;; esac
}

units() {
  say "units"
  OLD_IMAGE=$(installed_image)
  local reload=0 whois_unit=0 upgrade=0
  CONTAINER_UNIT_CHANGED=0
  put "$BACKUP_BIN" 0755 root:root < "$CTX/deploy/backup.sh" || true
  # An image change on an existing DB is an upgrade: back up first (one-way migrations), while the units
  # still name the old image. If the backup fails, the next run starts here again. What --rollback goes
  # back to is written only after a good backup.
  if [ -n "$OLD_IMAGE" ] && [ "$OLD_IMAGE" != "$IMAGE_REF" ] && [ -f "$DATA/pvault.db" ]; then
    upgrade=1
    local schema snap
    schema=$(db_query schema-version)
    echo "  upgrade $OLD_IMAGE -> $IMAGE_REF: pre-upgrade backup"
    run_backup || die "pre-upgrade backup failed; not upgrading"
    snap=$(find "$BACKUPS/snapshots" -mindepth 1 -maxdepth 1 -name 'pvault-*' | sort | tail -n 1)
    echo "$OLD_IMAGE" > "$STATE_DIR/previous-image"
    echo "$schema" > "$STATE_DIR/previous-schema"
    echo "$snap" > "$STATE_DIR/pre-upgrade-snapshot"
    rm -rf "$STATE_DIR/previous-files"
    mv -T "$STATE_DIR/previous-files.new" "$STATE_DIR/previous-files"
    echo "  pre-upgrade snapshot: $snap"
  fi
  if [ "$GATE_MODE" = tailscale ]; then
    render_whois_unit | put "$UNIT_DIR/$WHOIS_UNIT" 0644 root:root && { reload=1; whois_unit=1; }
  elif [ -e "$UNIT_DIR/$WHOIS_UNIT" ]; then
    # A switch to gate none: the shim goes (its user and binary stay; a switch back reinstalls it).
    systemctl disable --now "$WHOIS_UNIT" >/dev/null 2>&1 || true
    rm -f "$UNIT_DIR/$WHOIS_UNIT"; reload=1
    echo "  gate none: stopped and removed $WHOIS_UNIT"
  fi
  render_container_unit | put "$UNIT_DIR/$UNIT" 0644 root:root && { reload=1; CONTAINER_UNIT_CHANGED=1; }
  render_backup_units | put "$UNIT_DIR/$BACKUP_NAME.service" 0644 root:root && reload=1
  render_backup_failed_unit | put "$UNIT_DIR/$BACKUP_NAME-failed.service" 0644 root:root && reload=1
  render_backup_timer | put "$UNIT_DIR/$BACKUP_NAME.timer" 0644 root:root && reload=1
  [ "$reload" = 1 ] && systemctl daemon-reload
  if [ "$GATE_MODE" = tailscale ]; then
    systemctl enable "$WHOIS_UNIT" "$UNIT" >/dev/null 2>&1
  else
    systemctl enable "$UNIT" >/dev/null 2>&1
  fi

  # The shim: restart if it changed, isn't running, or its process predates the tailscale-api group.
  if [ "$GATE_MODE" = tailscale ]; then
    local pid ts_gid
    pid=$(systemctl show -p MainPID --value "$WHOIS_UNIT")
    ts_gid=$(getent group tailscale-api | cut -d: -f3)
    if [ "$whois_unit" = 1 ] || [ "$WHOIS_CHANGED" = 1 ] || [ "$pid" = 0 ] \
       || ! grep -qE "^Groups:.*\b$ts_gid\b" "/proc/$pid/status" 2>/dev/null; then
      systemctl restart "$WHOIS_UNIT"; echo "  (re)started $WHOIS_UNIT"
    fi
    sleep 1
    systemctl is-active --quiet "$WHOIS_UNIT" || die "$WHOIS_UNIT failed: journalctl -u $WHOIS_UNIT -n 30"
  fi

  # The server.
  if [ "$CONTAINER_UNIT_CHANGED" = 1 ] || [ "$CONF_CHANGED" = 1 ] || [ "$WHOIS_CHANGED" = 1 ] \
     || ! systemctl is-active --quiet "$UNIT"; then
    systemctl restart "$UNIT"; echo "  (re)started $UNIT"
  elif [ "$CLIENTS_CHANGED" = 1 ]; then
    systemctl reload "$UNIT"; echo "  sent SIGHUP (clients.conf reload)"
  fi
  if ! wait_ready; then
    if [ "$upgrade" = 1 ]; then
      [ -z "$NOTIFY_CMD" ] || "$NOTIFY_CMD" "password-vault upgrade not ready" "$IMAGE_REF failed /readyz; previous $OLD_IMAGE" 1 || true
      cat >&2 <<EOF
!! The new version is not ready. Logs: sudo journalctl -u $UNIT -n 50
   Back to the version from before (and to the data from before, if the new one changed the database):
     sudo bash $REPO/deploy/setup.sh --rollback
EOF
    fi
    die "$UNIT is not ready: sudo journalctl -u $UNIT -n 50"
  fi
  rm -rf "$STATE_DIR/previous-files.new"   # not an upgrade: nothing to go back to
  # Keep the running image and the one before it; drop older tags and the dangling build stages.
  local keep_prev ref
  keep_prev=$(cat "$STATE_DIR/previous-image" 2>/dev/null || true)
  for ref in $(podman images --format '{{.Repository}}:{{.Tag}}' --filter "reference=$IMG"); do
    [ "$ref" = "$IMAGE_REF" ] || [ "$ref" = "$keep_prev" ] || podman rmi "$ref" >/dev/null 2>&1 || true
  done
  podman image prune -f >/dev/null 2>&1 || true
}

# The first FIDO metadata download (api.md §20.2, D86): only with the terms accepted in policy.toml,
# and only when the database holds no verified BLOB yet. The server refreshes it itself afterwards.
# Nothing is bundled; a failure leaves without_mds in force and is said, not fatal.
mds_first_fetch() {
  [ "$POLICY_ACTIVE" = 1 ] && [ "${P[webauthn.mds_terms_accepted]:-false}" = true ] || return 0
  say "FIDO metadata"
  if [ "$(mds_blob)" = 1 ]; then
    echo "  OK verified metadata present (the server refreshes it)"
    return 0
  fi
  local out
  if out=$(cd / && /usr/sbin/runuser -u pvault -- "$ADMIN_BIN" mds fetch "$DATA/pvault.db" --accept-terms --policy "$POLICY_FILE" 2>&1); then
    echo "  $out" | head -n 3
  else
    echo "  !! the FIDO metadata download failed; registrations follow without_mds = ${P[webauthn.without_mds]:-?} until it works."
    echo "     The server retries on its own schedule; to try now: sudo -u pvault $ADMIN_BIN mds fetch $DATA/pvault.db --accept-terms --policy $POLICY_FILE"
    echo "     ($(echo "$out" | tail -n 1))"
  fi
  return 0
}

backups() {
  say "backups"
  systemctl enable --now "$BACKUP_NAME.timer" >/dev/null 2>&1
  local next
  next=$(systemctl show -p NextElapseUSecRealtime --value "$BACKUP_NAME.timer")
  [ -n "$next" ] || die "$BACKUP_NAME.timer is enabled but not scheduled: systemctl list-timers $BACKUP_NAME.timer"
  echo "  OK timer scheduled, next run $next"
  if [ -z "$(find "$BACKUPS/snapshots" -maxdepth 2 -name backup.json 2>/dev/null)" ]; then
    echo "  first backup now"
    run_backup || die "first backup failed"
  fi
  if [ ! -s "$RECIPIENTS" ]; then
    cat <<EOF
  !! $RECIPIENTS is missing: nightly snapshots run, but NO encrypted copy is made (nothing may
     leave the data root) and the healthcheck will say so. Create an age key offline (kept with the
     recovery kit), then put its public key here:
       sudo tee $RECIPIENTS <<< 'age1…'    # one recipient per line
       sudo systemctl start $BACKUP_NAME.service
EOF
  fi
}

# The way a failed backup reaches the owner (D123): said when there is none; tried once when it is new.
notify_check() {
  if [ -z "$NOTIFY_CMD" ]; then
    local then="the server has no Pushover credentials ($PUSHOVER_ENV_OWN) either, so nothing will tell you."
    [ "$PUSHOVER" = 0 ] || then="you only hear about it from the server, 36 hours after the last good backup."
    cat <<EOF

!! No alert command is set, so a failed backup can't tell you: $then
   Set PVAULT_NOTIFY in $HOST_ENV to a command that sends you a message (called as
   <command> "<title>" "<message>" <priority>), then run this script again.
EOF
    return 0
  fi
  [ "$(cat "$STATE_DIR/notify-tested" 2>/dev/null)" != "$NOTIFY_CMD" ] || return 0
  say "alert command"
  if "$NOTIFY_CMD" "Password Vault: test message" "A failed backup will be reported like this." 0; then
    install -d -m 0700 "$STATE_DIR"
    echo "$NOTIFY_CMD" > "$STATE_DIR/notify-tested"
    echo "  sent a test message with $NOTIFY_CMD: check that it arrived"
  else
    echo "  !! $NOTIFY_CMD (PVAULT_NOTIFY in $HOST_ENV) failed: a failed backup can't reach you. Fix it and run this script again."
  fi
}

patch_appstate() {
  [ -n "$APPSTATE" ] || return 0
  say "host archive script $APPSTATE"
  [ -f "$APPSTATE" ] || { echo "  !! $APPSTATE missing; skipped"; return 0; }
  local new
  new=$(mktemp)
  if ! patch_appstate_text "$APPSTATE" > "$new"; then
    rm -f "$new"
    echo "  !! couldn't patch $APPSTATE. Add by hand to its tar line: before the paths," \
         "--exclude=etc/password-vault/setup-token ; as a path, $BACKUPS/age/latest.tar.zst.age"
    return 0
  fi
  bash -n "$new" || { rm -f "$new"; die "patched $APPSTATE fails bash -n; left unchanged"; }
  put "$APPSTATE" 0755 root:root < "$new" || echo "  already includes the encrypted backup, excludes the setup token"
  rm -f "$new"
}

patch_healthcheck() {
  [ -n "$HEALTHCHECK" ] || return 0
  say "health check $HEALTHCHECK"
  [ -f "$HEALTHCHECK" ] || die "$HEALTHCHECK missing"
  local new block
  new=$(mktemp); block=$(mktemp)
  render_healthcheck_block > "$block"
  if ! patch_healthcheck_text "$HEALTHCHECK" "$block" > "$new"; then
    rm -f "$new"
    echo "  !! couldn't patch $HEALTHCHECK automatically. Add this block before its '# --- diff' line:"
    cat "$block"; rm -f "$block"; return 0
  fi
  rm -f "$block"
  bash -n "$new" || { rm -f "$new"; die "patched $HEALTHCHECK fails bash -n; left unchanged"; }
  put "$HEALTHCHECK" 0755 root:root < "$new" || echo "  block already current"
  rm -f "$new"
  [ -z "$HEALTHCHECK_UNIT" ] || systemctl start "$HEALTHCHECK_UNIT" || true
  if [ -n "$HEALTHCHECK_STATE" ]; then
    if [ -s "$HEALTHCHECK_STATE" ]; then
      echo "  healthcheck currently reports:"; sed 's/^/    /' "$HEALTHCHECK_STATE"
    else
      echo "  OK healthcheck clean"
    fi
  fi
}

# The addresses the vhost listens on: the pinned ones, else a placeholder for the admin to fill in.
bind_addrs() {
  if [ -n "$TSIP$TSIP6" ]; then echo "$TSIP${TSIP:+${TSIP6:+ }}$TSIP6"; else echo "<your-VPN-or-LAN-address>"; fi
}

nginx_vhost() {
  say "nginx gate $NGINX_GATE_FILE"
  command -v nginx >/dev/null || die "nginx not installed (PVAULT_PROXY=nginx in $HOST_ENV)"
  install -d -m 0755 "$(dirname "$NGINX_GATE_FILE")"
  render_nginx_body | put "$NGINX_GATE_FILE" 0644 root:root || echo "  gate already current"
  if ! grep -qE "^[[:space:]]*include[[:space:]]+$NGINX_GATE_FILE;" < <(nginx -T 2>/dev/null); then
    cat <<EOF
  !! no nginx server block includes $NGINX_GATE_FILE yet. Add one like this (TLS as for your other
     sites; docs/SELF-HOSTING.md, "Reverse proxy"), then sudo systemctl reload nginx:

     server {
         listen $(bind_addrs | cut -d' ' -f1 | sed 's/^\(.*:.*\)$/[\1]/'):443 ssl;
         server_name $FQDN;
         # ssl_certificate / ssl_certificate_key as for your other sites
         include $NGINX_GATE_FILE;
     }
EOF
    return 0
  fi
  nginx -t >/dev/null 2>&1 || die "nginx -t failed (nginx -t shows why)"
  systemctl reload nginx
  echo "  nginx reloaded"
}

# wait_https_any FQDN PATH: gate none has no fixed answer for the server's own requests (gate.sources
# may admit its address), so wait until the site answers at all and show the status (no failure).
wait_https_any() {
  local code=000 resolve=()
  [ -z "${TSIP:-$TSIP6}" ] || resolve=(--resolve "$1:443:${TSIP:-[$TSIP6]}")
  for _ in $(seq 1 30); do
    code=$(curl -s -o /dev/null -m 5 "${resolve[@]}" -w '%{http_code}' "https://$1$2" 2>/dev/null) || true
    [ "$code" = 000 ] || break
    sleep 2
  done
  if [ "$code" = 000 ]; then
    echo "  !! https://$1$2 does not answer from here yet (DNS or certificate still pending?)"
  else
    echo "  https://$1$2 from the server: $code (gate none: 403 unless gate.sources admits the server's address)"
  fi
  return 0
}

proxy_vhost() {
  [ "$PROXY" = caddy ] || { nginx_vhost; return 0; }
  if [ -n "$VHOST_LIB" ]; then
    say "DNS + Caddy vhost $FQDN"
    ensure_dns "$FQDN"
    render_caddy_body | ensure_vhost "$FQDN" "password-vault deploy/setup.sh"
    if [ "$GATE_MODE" = tailscale ]; then
      wait_https_gated "$FQDN" /v1/meta     # expects 403 from the server itself (gate 1)
    else
      wait_https_any "$FQDN" /v1/meta       # gate none: 200 or 403 depends on gate.sources
    fi
    return 0
  fi
  say "Caddy gate $CADDY_GATE_FILE"
  install -d -m 0755 "$(dirname "$CADDY_GATE_FILE")"
  render_caddy_body | put "$CADDY_GATE_FILE" 0644 root:root || echo "  gate already current"
  if ! grep -qE "^[[:space:]]*import[[:space:]]+$CADDY_GATE_FILE([[:space:]]|\$)" "$CADDYFILE"; then
    cat <<EOF
  !! $CADDYFILE does not import $CADDY_GATE_FILE yet. Add a site block like this (TLS as for your
     other sites; docs/SELF-HOSTING.md, "Reverse proxy"), then sudo systemctl reload caddy:

     $FQDN {
         bind $(bind_addrs)
         import $CADDY_GATE_FILE
     }
EOF
    return 0
  fi
  caddy validate --config "$CADDYFILE" --adapter caddyfile >/dev/null 2>&1 || die "caddy validate failed for $CADDYFILE"
  systemctl reload caddy
  echo "  caddy reloaded"
}

# ok/no always return 0, so `test && ok || no` is a plain if/else here.
# shellcheck disable=SC2015
verify() {
  say "verify"
  local bad=0 c repo_user
  # The "who can't connect" checks need an ordinary user: the repo's owner, or `nobody` when the
  # repo is root's (a root-owned deploy clone), since root passes any socket's file mode.
  repo_user=$(stat -c %U "$REPO")
  [ "$repo_user" != root ] || repo_user=nobody
  ok() { echo "  OK   $*"; }
  no() { echo "  FAIL $*"; bad=1; }
  local wants=("$SERVER_DIR/server.sock pvault:$PROXY_GROUP 660 socket" "$HEALTH_SOCK pvault:pvault 600 socket") socks
  [ "$GATE_MODE" != tailscale ] || wants+=("$WHOIS_DIR/whois.sock pvault-whois:pvault 660 socket")
  for want in "${wants[@]}"; do
    # shellcheck disable=SC2086  # word splitting of the spec string is intended
    set -- $want
    c=$(stat -c '%U:%G %a %F' "$1" 2>/dev/null || echo missing)
    [ "$c" = "$2 $3 $4" ] && ok "$1 $c" || no "$1 is '$c', want '$2 $3 $4'"
  done
  c=$(health /healthz); [ "${c##* }" = 200 ] && ok "/healthz 200" || no "/healthz: $c"
  c=$(health /readyz); [ "${c##* }" = 200 ] && ok "/readyz 200" || no "/readyz: $c"
  c=$(health /v1/meta); [ "${c##* }" = 404 ] && ok "health.sock has no API (/v1/meta 404)" || no "health.sock /v1/meta: ${c##* } (want 404)"
  # Gate 2 fails closed for a peer that reaches server.sock without the proxy's header (both gate
  # modes, api.md §21.2), and with gate tailscale for the server itself.
  c=$(/usr/sbin/runuser -u "$PROXY_USER" -- curl -s -o /dev/null -w '%{http_code}' -m 5 --unix-socket "$SERVER_DIR/server.sock" http://localhost/v1/meta)
  [ "$c" = 403 ] && ok "server.sock, no X-Pvault-Peer: 403" || no "server.sock without header: $c (want 403)"
  if [ "$GATE_MODE" = tailscale ]; then
    c=$(/usr/sbin/runuser -u "$PROXY_USER" -- curl -s -o /dev/null -w '%{http_code}' -m 5 --unix-socket "$SERVER_DIR/server.sock" -H "X-Pvault-Peer: $TSIP" http://localhost/v1/meta)
    [ "$c" = 403 ] && ok "server.sock, X-Pvault-Peer = the server itself: 403" || no "server.sock with Self as peer: $c (want 403)"
  fi
  # Who can't connect at all (socket modes/dirs), and the shim's own SO_PEERCRED check.
  socks=("$SERVER_DIR/server.sock" "$HEALTH_SOCK")
  [ "$GATE_MODE" != tailscale ] || socks+=("$WHOIS_DIR/whois.sock")
  for s in "${socks[@]}"; do
    if /usr/sbin/runuser -u "$repo_user" -- curl -s -o /dev/null -m 3 --unix-socket "$s" http://localhost/ 2>/dev/null; then
      no "$repo_user can connect to $s"; else ok "$repo_user refused on $s"; fi
  done
  if [ "$GATE_MODE" = tailscale ]; then
    if /usr/sbin/runuser -u "$PROXY_USER" -- curl -s -o /dev/null -m 3 --unix-socket "$WHOIS_DIR/whois.sock" "http://localhost/whois?addr=$TSIP" 2>/dev/null; then
      no "$PROXY_USER can talk to whois.sock"; else ok "$PROXY_USER refused on whois.sock"; fi
    c=$(curl -s -o /dev/null -w '%{http_code}' -m 3 --unix-socket "$WHOIS_DIR/whois.sock" "http://localhost/whois?addr=$TSIP" 2>/dev/null || true)
    [ "$c" = 200 ] && no "the shim answered root (peer uid check missing)" || ok "the shim refuses a non-pvault peer (root: '$c')"
    in_group pvault-whois tailscale-api && ok "pvault-whois in tailscale-api" || no "pvault-whois not in tailscale-api"
  fi
  in_group pvault tailscale-api && no "pvault in tailscale-api" || ok "pvault not in tailscale-api"
  grep -qE "$IMG:[0-9a-f]{40}" "$UNIT_DIR/$UNIT" && ok "image pinned by commit" || no "image not pinned"
  [ -x "$ADMIN_BIN" ] && [ "$(stat -c '%U:%G %a' "$ADMIN_BIN")" = "root:root 755" ] && ok "$ADMIN_BIN root 0755" || no "$ADMIN_BIN missing or not root 0755"
  grep -q -- '--userns=host' "$UNIT_DIR/$UNIT" && ok "--userns=host" || no "unit lacks --userns=host"
  grep -qE -- '(^|[[:space:]])(-p|--publish)[[:space:]=]' "$UNIT_DIR/$UNIT" && no "unit publishes a port" || ok "no published port"
  grep -q '/run/tailscale' "$UNIT_DIR/$UNIT" && no "unit mounts the tailscaled socket" || ok "no tailscaled socket in the container"
  [ -n "$(systemctl show -p NextElapseUSecRealtime --value "$BACKUP_NAME.timer")" ] && ok "backup timer scheduled" || no "backup timer not scheduled"
  if [ "$PROXY" = caddy ]; then
    if curl -s -o /dev/null -m 3 http://127.0.0.1:2019/; then no "Caddy admin API answers on :2019"; else ok "Caddy admin API not on TCP"; fi
  fi
  if [ "$POLICY_ACTIVE" = 1 ]; then
    [ "$(stat -c '%U:%G %a' "$POLICY_FILE" 2>/dev/null)" = "root:pvault 640" ] && ok "$POLICY_FILE root:pvault 0640" || no "$POLICY_FILE missing or not root:pvault 0640"
    grep -q '^\[policy\]' "$CONF" && ok "server.toml has the [policy] table" || no "server.toml lacks [policy] (re-run setup.sh)"
  fi
  # Gate 1 seen from the server itself: with gate tailscale it is never a vault client (403). With
  # gate none it is refused unless gate.sources admits it; an open gate (no sources) has no check.
  local addr=${TSIP:-$TSIP6} resolve=()
  [ -z "$addr" ] || resolve=(--resolve "$FQDN:443:$addr")
  if [ "$GATE_MODE" = tailscale ]; then
    c=$(curl -s -o /dev/null -w '%{http_code}' -m 10 "${resolve[@]}" "https://$FQDN/v1/meta" || true)
    [ "$c" = 403 ] && ok "https://$FQDN from the server: 403 (gate 1)" || no "https://$FQDN from the server: $c (want 403)"
    c=$(curl -s -o /dev/null -w '%{http_code}' -m 10 "${resolve[@]}" -H "X-Pvault-Peer: $TSIP" "https://$FQDN/v1/meta" || true)
    [ "$c" = 403 ] && ok "forged X-Pvault-Peer from the server: 403" || no "forged header: $c (want 403)"
  else
    c=$(curl -s -o /dev/null -w '%{http_code}' -m 10 "${resolve[@]}" "https://$FQDN/v1/meta" || true)
    if [ "$GATE1_OPEN" = 1 ]; then
      echo "  INFO https://$FQDN from the server: $c (gate none without sources: no address check to verify)"
    else
      echo "  INFO https://$FQDN from the server: $c (403 unless gate.sources admits this host's address)"
    fi
  fi
  [ "$bad" = 0 ] && say "VERIFY PASSED" || say "VERIFY FAILED (see above)"
  return "$bad"
}

# --rollback: undo the last upgrade with what units() recorded about it. Reads those records and never
# writes them, so it can be repeated after a failure and a finished one has nothing to go back to.
rollback() {
  say "rollback"
  local prev cur snap="" list="" rc old_schema now_schema kept=$STATE_DIR/previous-files
  prev=$(cat "$STATE_DIR/previous-image" 2>/dev/null || true)
  cur=$(installed_image)
  [ -n "$cur" ] || die "$UNIT_DIR/$UNIT is missing: password-vault is not installed here"
  [[ $prev =~ ^$IMG:[0-9a-f]{40}$ ]] || die "no upgrade is recorded in $STATE_DIR: there is nothing to go back to"
  old_schema=$(cat "$STATE_DIR/previous-schema")
  if [ "$REQUIRE_MOUNT" = 1 ]; then mountpoint -q "$ARRAY" || die "data root not mounted at $ARRAY"; fi
  now_schema=$(db_query schema-version) || now_schema=unreadable
  if [ "$cur" = "$prev" ] && [ "$now_schema" = "$old_schema" ]; then
    die "the server already has the version from before the last upgrade (${prev##*:}): there is nothing to go back to. If it isn't ready: sudo journalctl -u $UNIT -n 50"
  fi
  if [ -e "$STATE_DIR/previous-files.new" ] && [ "$cur" != "$prev" ]; then
    die "the last run of this script stopped before it changed the version: the server still has ${cur##*:}. Run the script again until it finishes. If you do want to go back from ${cur##*:} to ${prev##*:}, first: sudo rm -r $STATE_DIR/previous-files.new"
  fi
  podman image exists "$prev" || die "the image $prev is not on this machine any more; nothing was changed"
  if [ "$now_schema" != "$old_schema" ]; then
    snap=$(cat "$STATE_DIR/pre-upgrade-snapshot" 2>/dev/null || true)
    [ -n "$snap" ] && [ -f "$snap/pvault.db" ] && [ "$(admin backup info "$snap/backup.json" schema-version)" = "$old_schema" ] \
      || die "the newer version changed the database, and the snapshot from before the upgrade (${snap:-not recorded}) is gone or doesn't fit ${prev##*:}; nothing was changed"
  fi
  # Held to the end, so no backup starts in between; restore.sh gets it as descriptor 9.
  install -d -m 0700 -o root -g root "$(dirname "$LOCK")"
  exec 9>"$LOCK"
  flock -n 9 || die "a backup or restore is running ($LOCK); nothing was changed"
  # What can fail is done before the server stops.
  if [ -n "$snap" ]; then
    local need free
    need=$(du -sb "$snap" | cut -f1)
    free=$(df --output=avail -B1 "$BACKUPS" | tail -n 1 | tr -d ' ')
    [ "$free" -gt "$need" ] || die "not enough free space on $BACKUPS to put $snap back; nothing was changed"
    ROLL_TMP=$(mktemp -d /var/tmp/pvault-rollback.XXXXXX)
    chown pvault:pvault "$ROLL_TMP"
    install -m 0600 -o pvault -g pvault "$snap/pvault.db" "$ROLL_TMP/before.db"
  fi

  # Once the old version is in place (an earlier try that stopped half way), it can't open the newer data.
  local half=0
  [ "$cur" != "$prev" ] || half=1
  ROLLING=$((1 + half))
  systemctl stop "$UNIT"
  if [ -n "$snap" ]; then
    # With the server stopped, so nothing is added after the check.
    local args=("$snap") state="The server was started again as it was."
    rc=0; list=$(as_pvault "$ADMIN_BIN" restore changes "$DATA/pvault.db" --since "$ROLL_TMP/before.db" 2>&1) || rc=$?
    rm -rf "$ROLL_TMP"; ROLL_TMP=""
    [ "$rc" = 0 ] || [ "$rc" = 4 ] || list="unknown: the check failed ($list)"
    if [ "$rc" = 0 ]; then
      echo "  nothing was changed since the upgrade: the data from before it can come back as it was"
      args+=(--no-restore-pending)
    elif [ "$DISCARD" = 0 ]; then
      if [ "$half" = 1 ]; then
        state="The server stays stopped: an earlier try already put the older version back, and it can't open the newer data."
      else
        systemctl start --no-block "$UNIT"
      fi
      ROLLING=0
      cat >&2 <<EOF

!! Not rolled back. The newer version changed the database, so going back also means going back to the data
   from before the upgrade ($snap). These changes since then would be lost:
$(printf '%s\n' "$list" | sed 's/^/     /')
   $state To go back and lose them (your devices will then ask you to
   confirm the restore):
     sudo bash $REPO/deploy/setup.sh --rollback --discard-changes
EOF
      exit 1
    fi
  fi

  ROLLING=2
  if [ "$(cat "$kept/image" 2>/dev/null)" = "$prev" ]; then
    local f
    for f in "${VERSION_FILES[@]}"; do
      [ -f "$kept/$(basename "$f")" ] || continue
      cp -a "$kept/$(basename "$f")" "$f.new.$STAMP"
      mv -f "$f.new.$STAMP" "$f"
    done
  else
    # An upgrade made by an older setup.sh, which kept no files: only the image goes back.
    sed -i "s|$cur|$prev|" "$UNIT_DIR/$UNIT"
  fi
  systemctl daemon-reload
  if [ -f "$UNIT_DIR/$WHOIS_UNIT" ]; then
    systemctl enable "$WHOIS_UNIT" >/dev/null 2>&1 || true
    systemctl restart "$WHOIS_UNIT"
  fi
  if [ -n "$snap" ]; then
    bash "$REPO/deploy/restore.sh" "${args[@]}"
    ROLLING=0
  else
    systemctl start "$UNIT"
    ROLLING=0
    wait_ready || die "the server has the version ${prev##*:} again but is not ready: sudo journalctl -u $UNIT -n 50"
  fi

  say "rolled back"
  echo "  version: ${prev##*:} (was ${cur##*:})"
  if [ -z "$snap" ]; then
    echo "  data:    not touched (both versions use the same database format)"
  elif [ "$rc" = 0 ]; then
    echo "  data:    as before the upgrade ($snap); nothing had changed since"
  else
    echo "  data:    as before the upgrade ($snap). Lost with --discard-changes:"
    printf '%s\n' "$list" | sed 's/^/             /'
  fi
  echo "  $CONF is the one from before the upgrade too."
  echo "  Running this script without --rollback upgrades again."
}

# ------------------------------------------------------------------------------------------------
if [ "$MODE" = verify ]; then
  preconditions
  rc=0; verify || rc=$?
  print_rollback
  exit "$rc"
fi

if [ "$MODE" = rollback ]; then
  rollback
  exit 0
fi

TOKEN_NEW=0
preconditions
users
pick_commit
keep_previous
socket_dirs
image
config
data_dir
units
mds_first_fetch
backups
patch_appstate
patch_healthcheck
proxy_vhost
rc=0; verify || rc=$?

if [ -n "$CLIENT_CHANGED_KEYS" ]; then
  cat <<EOF

Client trust anchors changed ($CLIENT_CHANGED_KEYS). They are compiled into the clients
(install-policy.md §2): rebuild and reinstall every client (Linux daemon and CLI, browser extension,
Android, iOS) with the updated profile. Until then the old builds keep their old values.
EOF
fi
if [ "$TOKEN_NEW" = 1 ]; then
  cat <<EOF

Sign-up token (one-time, D41): a new one is in $TOKEN_FILE. Read it only when you sign up:
  sudo cat $TOKEN_FILE
It is never printed here, never logged, and excluded from the host archive (if configured). After sign-up the
server forgets its hash and the next run of this script deletes the file.
EOF
fi
notify_check
print_rollback
exit "$rc"
