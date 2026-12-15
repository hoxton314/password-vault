#!/usr/bin/env bash
# Read-only check of the password-vault deployment, run as an unprivileged user, no sudo:
#   bash deploy/verify.sh
# What an unprivileged user can't see (the sockets inside the 0700/2750 dirs, /readyz on the root-only
# health socket, clients.conf) is checked by root with `sudo bash deploy/setup.sh --verify`. If
# deploy/host.env names a health-check script (PVAULT_HEALTHCHECK, which probes /healthz + /readyz as
# root) health is checked through it: its unit has run and its state file is empty.
# Reads deploy/profile.env and deploy/host.env (as deploy/setup.sh does).
# pass/fail always return 0, so `test && pass || fail` is a plain if/else here.
# shellcheck disable=SC2015,SC2016  # and nginx variables in single quotes are literal text
set -u
REPO=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
kv() {
  [ -r "$1" ] || return 0
  sed -n -E "s/^[[:space:]]*$2=([A-Za-z0-9_.,:@\/+-]*)[[:space:]]*\$/\1/p" "$1" | tail -n 1
}
setting() { local v=${!1:-}; [ -n "$v" ] || v=$(kv "$2" "$1"); printf '%s' "${v:-${3:-}}"; }
PROFILE=${PVAULT_PROFILE:-$REPO/deploy/profile.env}
HOST_ENV=${PVAULT_HOST_ENV:-$REPO/deploy/host.env}
FQDN=$(setting PVAULT_SERVER_HOST "$PROFILE")
TSIP=$(setting PVAULT_SERVER_IPV4 "$PROFILE")
TSIP6=$(setting PVAULT_SERVER_IPV6 "$PROFILE")
[ -n "$FQDN" ] || { echo "no deployment profile ($PROFILE)" >&2; exit 2; }
PROXY=$(setting PVAULT_PROXY "$HOST_ENV" caddy)
if [ "$PROXY" = nginx ]; then PG=$(setting PVAULT_PROXY_GROUP "$HOST_ENV" www-data); else PG=$(setting PVAULT_PROXY_GROUP "$HOST_ENV" caddy); fi
NGINX_GATE_FILE=$(setting PVAULT_NGINX_GATE_FILE "$HOST_ENV" /etc/nginx/snippets/password-vault-gate.conf)
ARRAY=$(setting PVAULT_DATA_ROOT "$HOST_ENV" /srv/password-vault-data)
EXTRA_FORBIDDEN_GROUPS=$(setting PVAULT_EXTRA_FORBIDDEN_GROUPS "$HOST_ENV")
HEALTHCHECK=$(setting PVAULT_HEALTHCHECK "$HOST_ENV")
HEALTHCHECK_UNIT=$(setting PVAULT_HEALTHCHECK_UNIT "$HOST_ENV")
HEALTHCHECK_STATE=$(setting PVAULT_HEALTHCHECK_STATE "$HOST_ENV")
APPSTATE=$(setting PVAULT_APPSTATE "$HOST_ENV")
VHOST_LIB=$(setting PVAULT_VHOST_LIB "$HOST_ENV")
CADDY_GATE_FILE=$(setting PVAULT_CADDY_GATE_FILE "$HOST_ENV" /etc/caddy/password-vault-gate.caddy)
# Another site on the same Caddy (optional): its SNI with Host: $FQDN must not reach the vault.
OTHER_VHOST=$(setting PVAULT_VERIFY_OTHER_VHOST "$HOST_ENV")
ME=$(id -un)
UNIT=container-password-vault.service
WHOIS_UNIT=pvault-whois.service
TIMER=password-vault-backup.timer
ok=0; bad=0
pass() { printf '  OK   %s\n' "$*"; ok=$((ok+1)); }
fail() { printf '  FAIL %s\n' "$*"; bad=$((bad+1)); }
chk()  { local d="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
code() { curl -s -o /dev/null -m 10 -w '%{http_code}' "$@"; }
in_group() { id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -qx "$2"; }

# The gate mode (api.md §21.1) as deployed: setup.sh mounts the whois dir only with gate tailscale.
def=$(systemctl cat "$UNIT" 2>/dev/null)
if grep -q -- '-v /run/pvault-whois:' <<<"$def" || [ -z "$def" ]; then GATE=tailscale; else GATE=none; fi
echo "== gate mode: $GATE, proxy: $PROXY (group $PG)"
if [ "$GATE" = tailscale ] && [ -z "$TSIP" ]; then fail "gate tailscale but no PVAULT_SERVER_IPV4 in $PROFILE"; fi

echo "== users and groups (api.md §1.1, tailscale-gate §3.2)"
chk "user pvault exists" id pvault
if [ "$GATE" = tailscale ]; then
  chk "user pvault-whois exists" id pvault-whois
  if in_group pvault-whois tailscale-api; then pass "pvault-whois in tailscale-api"; else fail "pvault-whois NOT in tailscale-api (gate denies everything)"; fi
fi
for g in tailscale-api "$PG" users sudo ${EXTRA_FORBIDDEN_GROUPS//,/ }; do
  if in_group pvault "$g"; then fail "pvault is in $g"; else pass "pvault not in $g"; fi
done
if [ "$GATE" = tailscale ]; then
  for g in pvault users "$PG"; do
    if in_group pvault-whois "$g"; then fail "pvault-whois is in $g"; else pass "pvault-whois not in $g"; fi
  done
fi
m=$(getent group pvault | cut -d: -f4); [ -z "$m" ] && pass "group pvault has no extra members" || fail "group pvault has members: $m"
m=$(getent group "$PG" | cut -d: -f4); [ -z "$m" ] && pass "group $PG has no members (server.sock trusts it)" || fail "group $PG has members: $m"

echo "== socket dirs (tmpfiles.d, setgid)"
wants=("/run/password-vault pvault:$PG 2750" "/run/password-vault-health pvault:pvault 700")
socks=(/run/password-vault/server.sock /run/password-vault-health/health.sock)
if [ "$GATE" = tailscale ]; then
  wants+=("/run/pvault-whois pvault-whois:pvault 2750"); socks+=(/run/pvault-whois/whois.sock)
fi
for want in "${wants[@]}"; do
  d=${want%% *}; got="$d $(stat -c '%U:%G %a' "$d" 2>/dev/null || echo missing)"
  [ "$got" = "$want" ] && pass "$got" || fail "$d is '${got#* }', want '${want#* }'"
done
chk "tmpfiles.d/password-vault.conf present" test -f /etc/tmpfiles.d/password-vault.conf
for s in "${socks[@]}"; do
  if curl -s -o /dev/null -m 3 --unix-socket "$s" http://localhost/ 2>/dev/null; then fail "$ME can connect to $s"
  else pass "$ME refused on $s"; fi
done

echo "== units"
units=("$UNIT"); [ "$GATE" != tailscale ] || units+=("$WHOIS_UNIT")
for u in "${units[@]}"; do
  chk "$u active" systemctl is-active --quiet "$u"
  chk "$u enabled" systemctl is-enabled --quiet "$u"
done
if [ "$GATE" = tailscale ]; then
  [ "$(systemctl show -p User --value "$WHOIS_UNIT")" = pvault-whois ] && pass "shim runs as pvault-whois" || fail "shim user"
  [ "$(systemctl show -p ProtectSystem --value "$WHOIS_UNIT")" = strict ] && pass "shim ProtectSystem=strict" || fail "shim ProtectSystem"
  [ "$(systemctl show -p PrivateNetwork --value "$WHOIS_UNIT")" = yes ] && pass "shim PrivateNetwork" || fail "shim PrivateNetwork"
  [ "$(systemctl show -p RestrictAddressFamilies --value "$WHOIS_UNIT")" = AF_UNIX ] && pass "shim AF_UNIX only" || fail "shim address families"
  [ "$(systemctl show -p PrivateUsers --value "$WHOIS_UNIT")" = no ] && pass "shim has no PrivateUsers (host uids)" || fail "shim PrivateUsers is on"
else
  systemctl is-active --quiet "$WHOIS_UNIT" 2>/dev/null && fail "$WHOIS_UNIT still runs with gate none" || pass "no whois shim running (gate none)"
fi
grep -qE 'localhost/password-vault:[0-9a-f]{40}([[:space:]]|$)' <<<"$def" && pass "image pinned to a commit: $(grep -oE 'password-vault:[0-9a-f]{12}' <<<"$def" | head -1)…" || fail "image not pinned to a commit"
grep -q -- '--userns=host' <<<"$def" && pass "--userns=host" || fail "no --userns=host"
grep -qE -- "--user $(id -u pvault 2>/dev/null):" <<<"$def" && pass "container runs as pvault" || fail "container --user is not pvault"
grep -q -- '--read-only' <<<"$def" && grep -q -- '--cap-drop=ALL' <<<"$def" && pass "read-only, no capabilities" || fail "container hardening flags missing"
grep -qE -- '(^|[[:space:]])(-p|--publish)[[:space:]=]' <<<"$def" && fail "container publishes a TCP port" || pass "no published port"
grep -q '/run/tailscale' <<<"$def" && fail "container mounts the tailscaled socket" || pass "no tailscaled socket in the container"

echo "== $PROXY (gate 1)"
if [ "$PROXY" = caddy ]; then
  if curl -s -m 3 http://127.0.0.1:2019/ >/dev/null; then fail "Caddy admin API answers on :2019 (both gates void)"; else pass "Caddy admin API not on TCP"; fi
fi
addr=${TSIP:-$TSIP6}; res=(); [ -z "$addr" ] || res=(--resolve "$FQDN:443:$addr")
if [ "$GATE" = tailscale ]; then
  c=$(code "${res[@]}" "https://$FQDN/v1/meta"); [ "$c" = 403 ] && pass "$FQDN/v1/meta from the server: 403" || fail "$FQDN from the server: $c (want 403)"
  c=$(code "${res[@]}" -H "X-Pvault-Peer: $TSIP" "https://$FQDN/v1/meta"); [ "$c" = 403 ] && pass "forged X-Pvault-Peer: 403" || fail "forged X-Pvault-Peer: $c"
  if [ -n "$OTHER_VHOST" ]; then
    c=$(code --resolve "$OTHER_VHOST:443:$TSIP" -H "Host: $FQDN" "https://$OTHER_VHOST/v1/meta"); [ "$c" = 403 ] && pass "other SNI + Host $FQDN: 403" || fail "SNI $OTHER_VHOST + Host $FQDN: $c (want 403)"
  fi
else
  c=$(code "${res[@]}" "https://$FQDN/v1/meta")
  echo "  --   $FQDN/v1/meta from the server: $c (gate none: 403 unless gate.sources admits this host)"
fi
ADMIN=/usr/local/libexec/pvault-admin
chk "deploy helper $ADMIN installed" test -x "$ADMIN"
self=""
[ "$GATE" != tailscale ] || self=$(tailscale status --json 2>/dev/null | "$ADMIN" clients self-ips 2>/dev/null)
if [ "$PROXY" = nginx ]; then gate_src=$NGINX_GATE_FILE
elif [ -n "$VHOST_LIB" ]; then gate_src=/etc/caddy/Caddyfile; else gate_src=$CADDY_GATE_FILE; fi
if [ -r "$gate_src" ] && [ "$PROXY" = nginx ]; then
  blk=$(cat "$gate_src")
  [ -n "$blk" ] && pass "gate snippet present ($gate_src)" || fail "empty $gate_src"
  grep -q 'proxy_set_header X-Pvault-Peer \$remote_addr;' <<<"$blk" && pass "X-Pvault-Peer set by nginx" || fail "snippet does not set X-Pvault-Peer"
  grep -q 'proxy_pass http://unix:/run/password-vault/server.sock:;' <<<"$blk" && pass "upstream is the unix socket" || fail "upstream is not server.sock"
  if [ -n "$self" ]; then
    hit=""; for ip in $self; do grep -qE "allow $ip;" <<<"$blk" && hit="$hit $ip"; done
    [ -z "$hit" ] && pass "the server's own IPs not allowed" || fail "the server's own IPs in the allowlist:$hit"
  fi
elif [ -r "$gate_src" ]; then
  if [ -n "$VHOST_LIB" ]; then blk=$(sed -n "/^# >>> $FQDN /,/^# <<< $FQDN/p" "$gate_src"); else blk=$(cat "$gate_src"); fi
  [ -n "$blk" ] && pass "gate block present ($gate_src)" || fail "no $FQDN gate in $gate_src"
  grep -q 'header_up X-Pvault-Peer {http.request.remote.host}' <<<"$blk" && pass "header_up X-Pvault-Peer set by Caddy" || fail "vhost does not set X-Pvault-Peer"
  grep -q 'reverse_proxy unix//run/password-vault/server.sock' <<<"$blk" && pass "upstream is the unix socket" || fail "upstream is not server.sock"
  if [ -n "$self" ]; then
    hit=""; for ip in $self; do grep -qE "remote_ip.*[[:space:]]$ip([[:space:]]|$)" <<<"$blk" && hit="$hit $ip"; done
    [ -z "$hit" ] && pass "the server's own IPs not in remote_ip" || fail "the server's own IPs in the allowlist:$hit"
  fi
else
  echo "  --   $gate_src not readable as $ME; vhost content checked by setup.sh --verify"
fi

if [ -n "$HEALTHCHECK" ]; then
  echo "== health (via $HEALTHCHECK, which probes /healthz + /readyz as root)"
  grep -q '^# >>> password-vault' "$HEALTHCHECK" 2>/dev/null && pass "password-vault block in $HEALTHCHECK" || fail "no password-vault block in $HEALTHCHECK"
  if [ -n "$HEALTHCHECK_UNIT" ]; then
    tmr=${HEALTHCHECK_UNIT%.service}.timer
    chk "$tmr enabled + active" bash -c "systemctl is-enabled --quiet $tmr && systemctl is-active --quiet $tmr"
    last=$(systemctl show -p LastTriggerUSecMonotonic --value "$tmr" 2>/dev/null)
    [ -n "$last" ] && [ "$last" != 0 ] && pass "healthcheck has run since boot" || fail "healthcheck never ran since boot"
  fi
  if [ -n "$HEALTHCHECK_STATE" ]; then
    [ ! -s "$HEALTHCHECK_STATE" ] && pass "healthcheck: nothing failing (incl. /readyz)" || fail "healthcheck reports failures (sudo cat $HEALTHCHECK_STATE)"
  fi
else
  echo "== health: no health-check script configured; /healthz + /readyz: sudo bash deploy/setup.sh --verify"
fi

echo "== backups (scheduled, not just enabled)"
chk "$TIMER enabled" systemctl is-enabled --quiet "$TIMER"
next=$(systemctl show -p NextElapseUSecRealtime --value "$TIMER" 2>/dev/null)
[ -n "$next" ] && pass "$TIMER next run: $next" || fail "$TIMER is not scheduled"
systemctl list-timers --all --no-pager "$TIMER" 2>/dev/null | sed -n '2p' | sed 's/^/       /'
lat=$ARRAY/password-vault-backups/age/latest.tar.zst.age
if [ -e "$lat" ]; then
  age_h=$(( ($(date +%s) - $(stat -c %Y "$lat")) / 3600 ))
  [ "$age_h" -lt 26 ] && pass "newest encrypted backup ${age_h} h old" || fail "newest encrypted backup is ${age_h} h old"
  head -c 64 "$lat" | grep -qa 'age-encryption.org/v1' && pass "latest backup is age-encrypted" || fail "latest backup has no age header"
else
  fail "no encrypted backup yet ($lat): is /etc/password-vault/backup-age-recipients set?"
fi
if [ -n "$APPSTATE" ]; then
  grep -qF "$lat" "$APPSTATE" 2>/dev/null && pass "host archive includes the encrypted backup" || fail "host archive lacks $lat"
  grep -qF -- '--exclude=etc/password-vault/setup-token' "$APPSTATE" 2>/dev/null && pass "host archive excludes the setup token" || fail "host archive doesn't exclude the setup token"
fi

echo
echo "RESULT: $ok ok, $bad failed   (root-side checks: sudo bash deploy/setup.sh --verify)"
[ "$bad" -eq 0 ]
