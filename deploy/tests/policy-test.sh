#!/bin/bash
# ok/bad always return 0, so `test && ok || bad` is a plain if/else; '$remote_addr' is nginx text.
# shellcheck disable=SC2015,SC2016
# Tests of deploy/setup.sh's install policy (docs/spec/install-policy.md §6) and gate rendering
# (api.md §21), all as --dry-run / --policy-show in a temp dir: nothing outside it is written, no
# root needed. Synthetic profile and host files only; the environment's PVAULT_PROFILE /
# PVAULT_HOST_ENV are overridden.
#
#   PVAULT_ADMIN=…/target/release/pvault-admin bash deploy/tests/policy-test.sh
#
# PVAULT_ADMIN (required): a pvault-admin build; every rendered policy.toml goes through its
#   `policy check` (the server's own parser).
# PVAULT_TEST_MASTER_SETUP (optional): a setup.sh from before the install policy (e.g.
#   `git show <base>:deploy/setup.sh > /tmp/master-setup.sh`); a dry run without a policy must
#   render the same files as it does.
# PVAULT_TEST_ANCHOR (optional): a program that reads a profile file and prints pvault-core's
#   CompiledPolicy::canonical_lines and, last, anchor_sha256_hex (a ten-line scratch crate on
#   CompiledPolicy::from_profile); the installer's client_anchor_sha256 must equal it.
# caddy / nginx on PATH (optional): `caddy adapt` / `nginx -t` on the rendered gate files.
set -uo pipefail

REPO=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../.." && pwd)
ADMIN=${PVAULT_ADMIN:?set PVAULT_ADMIN to a pvault-admin build}
[ -x "$ADMIN" ] || { echo "PVAULT_ADMIN=$ADMIN is not executable" >&2; exit 1; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for v in $(env | sed -n 's/^\(PVAULT_POLICY_[A-Z0-9_]*\)=.*/\1/p'); do unset "$v"; done
unset PVAULT_DRYRUN_CLIENTS PVAULT_SERVER_HOST PVAULT_SERVER_IPV4 PVAULT_SERVER_IPV6 PVAULT_ROUTE_CHECK \
      PVAULT_OWNER_LOGIN PVAULT_PROXY PVAULT_PROXY_GROUP PVAULT_PROXY_USER PVAULT_VHOST_LIB \
      PVAULT_EXTENSION_KEYS

# The scripts read the repo's git commit for the image tag: a throwaway repo with deploy/ and the
# extension's public keys (setup.sh derives the server's extension_origin from the prod key).
mkdir -p "$T/repo/extension"
cp -a "$REPO/deploy" "$T/repo/"
cp -a "$REPO/extension/keys" "$T/repo/extension/"
rm -f "$T/repo/deploy/profile.env" "$T/repo/deploy/host.env"
git -C "$T/repo" init -q && git -C "$T/repo" add -A \
  && git -C "$T/repo" -c user.name=test -c user.email=test@example.net commit -qm test || exit 1
SETUP=$T/repo/deploy/setup.sh

PROFILE=$T/profile.env
printf '%s\n' PVAULT_SERVER_HOST=vault.example.net PVAULT_SERVER_IPV4=100.64.0.11 PVAULT_SERVER_IPV6=fd7a:115c:a1e0::b > "$PROFILE"
cp "$PROFILE" "$T/profile.orig"
printf '%s\n' PVAULT_OWNER_LOGIN=alice@example.net "PVAULT_DATA_ROOT=$T/data" > "$T/host.env"
export PVAULT_PROFILE=$PROFILE PVAULT_HOST_ENV=$T/host.env PVAULT_ADMIN=$ADMIN

pass=0; fail=0
ok() { echo "ok   $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
n=0
# run WANT_RC [args…]: setup.sh with a fresh output dir ($D); stdout+stderr in $D.log.
run() {
  local want=$1 rc; shift
  [ -z "${TEST_DEBUG:-}" ] || echo "     run: $*"
  n=$((n + 1)); D=$T/out$n; mkdir -p "$D"
  bash "$SETUP" "$@" > "$D.log" 2>&1 < "${STDIN:-/dev/null}"; rc=$?
  if [ "$rc" = "$want" ]; then return 0; fi
  echo "     (exit $rc, want $want: setup.sh $*)"; sed 's/^/     | /' "$D.log" | tail -n 15
  return 1
}
# pol FILE LINES…: writes a policy input file.
pol() { local f=$T/$1; shift; printf '%s\n' "$@" > "$f"; echo "$f"; }
check() { "$ADMIN" policy check "$1" > "$T/check.log" 2>&1; }

# --- 1. Without any policy: the old rendering (owner deployment unchanged) ------------------------
run 0 --dry-run "$T/legacy" && [ ! -e "$T/legacy/policy.toml" ] && ! grep -q '^\[policy' "$T/legacy/server.toml" \
  && ok "no policy: no policy.toml, no [policy] table" || bad "no policy: dry run"
if [ -n "${PVAULT_TEST_MASTER_SETUP:-}" ]; then
  cp "$PVAULT_TEST_MASTER_SETUP" "$T/repo/deploy/setup-master.sh"
  bash "$T/repo/deploy/setup-master.sh" --dry-run "$T/master" > "$T/master.log" 2>&1 || bad "the old setup.sh's dry run fails"
  same=1
  for f in "$T/master"/*; do
    b=$(basename "$f")
    cmp -s "$f" "$T/legacy/$b" || { same=0; echo "     differs: $b"; diff "$f" "$T/legacy/$b" | head -n 10 | sed 's/^/     | /'; }
  done
  [ "$same" = 1 ] && ok "no policy: every file the old setup.sh renders is byte-identical" || bad "no policy: output differs from the old setup.sh"
fi

# --- 2. Presets through the server's checker ------------------------------------------------------
for p in strict balanced relaxed; do
  f=$(pol "$p.toml" "preset = \"$p\"" "[server.webauthn]" 'without_mds = "yubikey"')
  if run 0 --dry-run "$T/p-$p" --policy "$f" --accept-loosening=all && check "$T/p-$p/policy.toml"; then
    grep -q "^preset = \"$p\"" "$T/p-$p/policy.toml" && ok "preset $p: rendered, pvault-admin policy check passes" \
      || bad "preset $p: preset name not recorded"
  else
    bad "preset $p"; cat "$T/check.log" 2>/dev/null
  fi
  grep -q '^\[policy\]' "$T/p-$p/server.toml" && grep -q '^\[policy.webauthn\]' "$T/p-$p/server.toml" \
    && ok "preset $p: server.toml carries [policy]" || bad "preset $p: server.toml lacks [policy]"
  [ "$(grep -c '^PVAULT_POLICY_' "$T/p-$p/profile.env")" = 19 ] && ok "preset $p: profile copy has all 19 client keys" \
    || bad "preset $p: profile client keys"
done
cmp -s "$PROFILE" "$T/profile.orig" && ok "dry runs never touch the real profile" || bad "the profile was changed by a dry run"

# Strict has no warnings: no --accept-loosening needed.
run 0 --dry-run "$T/s0" --policy "$T/strict.toml" && ok "strict: no acceptance needed" || bad "strict needs acceptance"
# Balanced has ⚠ only; relaxed has ⚠⚠.
run 4 --dry-run "$T/b0" --policy "$T/balanced.toml" && [ ! -e "$T/b0/policy.toml" ] && ok "balanced without --accept-loosening: exit 4, nothing written" || bad "balanced without acceptance"
run 0 --dry-run "$T/b1" --policy "$T/balanced.toml" --accept-loosening && ok "balanced with --accept-loosening" || bad "balanced with --accept-loosening"
run 4 --dry-run "$T/r1" --policy "$T/relaxed.toml" --accept-loosening && [ ! -e "$T/r1/policy.toml" ] && ok "relaxed with --accept-loosening only: exit 4" || bad "relaxed with ⚠ acceptance"

# --- 3. Every ⚠⚠ and ⚠ row on its own --------------------------------------------------------------
twice() {   # twice NAME LEVEL(1|2) TOML-LINES…: refused one level below, accepted at its level
  local name=$1 lvl=$2 f; shift 2
  f=$(pol "w-$name.toml" 'preset = "strict"' "$@")
  if [ "$lvl" = 2 ]; then
    run 4 --dry-run "$T/w2-$name" --policy "$f" --accept-loosening && grep -q '⚠⚠' "$D.log" \
      && run 0 --dry-run "$T/w2-$name" --policy "$f" --accept-loosening=all && check "$T/w2-$name/policy.toml" \
      && ok "⚠⚠ $name: refused with --accept-loosening, written with =all" || bad "⚠⚠ $name"
  else
    run 4 --dry-run "$T/w1-$name" --policy "$f" && grep -q '⚠' "$D.log" \
      && run 0 --dry-run "$T/w1-$name" --policy "$f" --accept-loosening && check "$T/w1-$name/policy.toml" \
      && ok "⚠ $name: refused without acceptance, written with --accept-loosening" || bad "⚠ $name"
  fi
}
twice min-keys-0 2 '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"'
twice keyless-delay 2 '[server.keyless]' 'delay_default = "2h"' '[server.webauthn]' 'without_mds = "refuse"'
twice keyless-min 2 '[server.keyless]' 'delay_min = "0s"' '[server.webauthn]' 'without_mds = "refuse"'
twice idle-2h 2 '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_IDLE_LOCK = "2h"'
twice screen-lock 2 '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_LOCK_ON_SCREEN_LOCK = "off"'
twice cooldown-6h 2 '[server.recovery]' 'cooldown = "6h"' '[server.webauthn]' 'without_mds = "refuse"'
twice alerts-none 2 '[server.alerts]' 'channel = "none"' '[server.webauthn]' 'without_mds = "refuse"'
twice min-keys-1 1 '[server.accounts]' 'min_security_keys = 1' '[server.webauthn]' 'without_mds = "refuse"'
twice mp-30d 1 '[server.accounts]' 'mp_max_age = "30d"' '[server.webauthn]' 'without_mds = "refuse"'
twice stepup 1 '[server.stepup]' 'validity = "10m"' '[server.webauthn]' 'without_mds = "refuse"'
twice approval 1 '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_APPROVAL = "touch_or_biometric"'
twice pin-tries 1 '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_PIN_TRIES = 8'
twice idle-30m 1 '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_IDLE_LOCK = "30m"'
twice clipboard 1 '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_CLIPBOARD_CLEAR = "60s"'
twice web-max 1 '[server.sessions]' 'web_max = "20h"' '[server.webauthn]' 'without_mds = "refuse"'
twice cooldown-12h 1 '[server.recovery]' 'cooldown = "12h"' '[server.webauthn]' 'without_mds = "refuse"'
twice failures 1 '[server.recovery]' 'max_failures = 5' '[server.webauthn]' 'without_mds = "refuse"'
twice gate-none 1 '[server.gate]' 'mode = "none"' 'sources = ["10.8.0.0/24"]' '[server.webauthn]' 'without_mds = "refuse"'

# --- 4. Refused inputs (exit 2, nothing written) --------------------------------------------------
refuse() {   # refuse NAME PATTERN TOML-LINES…
  local name=$1 pat=$2 f; shift 2
  f=$(pol "x-$name.toml" "$@")
  run 2 --dry-run "$T/x-$name" --policy "$f" --accept-loosening=all && [ ! -e "$T/x-$name/policy.toml" ] \
    && grep -qiE -- "$pat" "$D.log" && ok "refused: $name" || bad "refused: $name"
}
refuse unknown-key 'unknown|not a' '[server.accounts]' 'min_security_keyz = 1' '[server.webauthn]' 'without_mds = "refuse"'
refuse unknown-client 'unknown' '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_NOPE = "on"'
refuse range-int 'min_security_keys' '[server.accounts]' 'min_security_keys = 9' '[server.webauthn]' 'without_mds = "refuse"'
refuse range-dur 'cooldown' '[server.recovery]' 'cooldown = "30m"' '[server.webauthn]' 'without_mds = "refuse"'
refuse enum 'approval' '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_APPROVAL = "face"'
refuse fixed 'signup' '[server.accounts]' 'signup = "open"' '[server.webauthn]' 'without_mds = "refuse"'
refuse no-without-mds 'without_mds' 'preset = "strict"'
refuse delay-order 'delay' '[server.keyless]' 'delay_default = "30m"' 'delay_min = "1h"' '[server.webauthn]' 'without_mds = "refuse"'
refuse logins-none 'logins' '[server.gate]' 'mode = "none"' 'tailscale.logins = ["alice@example.net"]' '[server.webauthn]' 'without_mds = "refuse"'
refuse sources-ts 'sources' '[server.gate]' 'sources = ["10.0.0.0/8"]' '[server.webauthn]' 'without_mds = "refuse"'
refuse open-keyless 'min_security_keys|sources' '[server.gate]' 'mode = "none"' '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"'
refuse bad-cidr 'cidr|sources' '[server.gate]' 'mode = "none"' 'sources = ["10.0.0.0/33"]' '[server.webauthn]' 'without_mds = "refuse"'
refuse installer-key 'installer' 'client_anchor_sha256 = "00"'
refuse inline-table 'inline|not supported' '[server]' 'webauthn = { without_mds = "refuse" }'
refuse dup-key 'duplicate|twice' '[server.webauthn]' 'without_mds = "refuse"' 'without_mds = "yubikey"'

# --- 5. Rerun: idempotent, and the installed policy is kept -----------------------------------------
f=$(pol none.toml 'preset = "balanced"' '[server.gate]' 'mode = "none"' 'sources = ["10.8.0.0/24", "fd00:8::/64"]' \
  '[server.webauthn]' 'without_mds = "yubikey"' 'mds_terms_accepted = true' '[server.alerts.events]' 'recovery_started = "high"')
run 0 --dry-run "$T/idem" --policy "$f" --accept-loosening && check "$T/idem/policy.toml" && ok "gate none + sources + events: written, checked" \
  || bad "gate none + sources"
cp -a "$T/idem" "$T/idem.1"
run 0 --dry-run "$T/idem" && diff -r "$T/idem.1" "$T/idem" > /dev/null && ok "plain rerun: every file identical" || bad "plain rerun differs"
run 0 --dry-run "$T/idem" --policy "$f" --accept-loosening && diff -r "$T/idem.1" "$T/idem" > /dev/null \
  && ok "same --policy again: every file identical" || bad "same --policy again differs"
grep -q 'remote_ip 10.8.0.0/24 fd00:8::/64' "$T/idem/Caddyfile" && ok "gate none: Caddy remote_ip = gate.sources" || bad "gate none Caddy matcher"
! grep -q whois "$T/idem/server.toml" && [ ! -e "$T/idem/pvault-whois.service" ] && ! grep -q pvault-whois "$T/idem/container-password-vault.service" \
  && ! grep -q pvault-whois "$T/idem/password-vault.conf" && ok "gate none: no whois in server.toml, units, tmpfiles" || bad "gate none: whois left over"
grep -q '^peer_binding = "prefix"' "$T/idem/policy.toml" && ok "gate none: peer_binding follows to prefix" || bad "gate none peer_binding"
grep -q 'allow 10.8.0.0/24;' "$T/idem/password-vault-gate.conf" && grep -q 'deny all;' "$T/idem/password-vault-gate.conf" \
  && grep -q 'X-Pvault-Peer \$remote_addr' "$T/idem/password-vault-gate.conf" && ok "nginx snippet: allow list, deny, X-Pvault-Peer" || bad "nginx snippet"

# A switch back to tailscale: the whois pieces return.
f=$(pol ts.toml 'preset = "balanced"' '[server.webauthn]' 'without_mds = "yubikey"')
run 0 --dry-run "$T/idem" --policy "$f" --accept-loosening && grep -q '^\[whois\]' "$T/idem/server.toml" && [ -e "$T/idem/pvault-whois.service" ] \
  && grep -q 'peer_binding = "node"' "$T/idem/policy.toml" && ok "switch back to tailscale: whois back, peer_binding node" || bad "switch back to tailscale"

# Gate none without sources (open): no matcher, no allow list.
f=$(pol open.toml 'preset = "strict"' '[server.gate]' 'mode = "none"' '[server.webauthn]' 'without_mds = "refuse"')
run 0 --dry-run "$T/open" --policy "$f" --accept-loosening && ! grep -q remote_ip "$T/open/Caddyfile" && grep -q 'reverse_proxy' "$T/open/Caddyfile" \
  && ! grep -q 'allow ' "$T/open/password-vault-gate.conf" && grep -q 'Rate-limit blocks' "$D.log" \
  && ok "gate none, no sources: open gate, rate-limit warning" || bad "gate none open"

# The example in deploy/README.md (comments after values).
sed -n '/^```toml$/,/^```$/p' "$REPO/deploy/README.md" | sed '1d;$d' > "$T/readme.toml"
run 0 --dry-run "$T/readme" --policy "$T/readme.toml" --accept-loosening && check "$T/readme/policy.toml" \
  && grep -q '^idle_lock\|PVAULT_POLICY_IDLE_LOCK=10m' "$T/readme/profile.env" && ok "deploy/README.md's example input works" || bad "README example"

# --- 6. --policy-show: shows, never installs, in every state -----------------------------------------
# show_only NAME DIR [args…]: exit 0, DIR's files unchanged, no install step reached.
show_only() {
  local name=$1 dir=$2 before after; shift 2
  before=$(cd "$dir" 2>/dev/null && find . -type f -exec sha256sum {} + | sort)
  if run 0 --policy-show --dry-run "$dir" "$@"; then
    after=$(cd "$dir" 2>/dev/null && find . -type f -exec sha256sum {} + | sort)
    [ "$before" = "$after" ] && ! grep -q '^== \|^rendered into\|run with sudo\|wrote ' "$D.log" \
      && ok "--policy-show ($name): exit 0, nothing written, no install step" || bad "--policy-show ($name) went further"
  else
    bad "--policy-show ($name)"
  fi
}
mkdir -p "$T/show-empty"
show_only "nothing installed" "$T/show-empty" && grep -q 'No \[policy\] installed' "$D.log" && grep -q 'Install policy, preset strict' "$D.log" \
  && ok "--policy-show, nothing installed: Strict, 'no [policy] installed'" || bad "--policy-show, nothing installed: text"
[ -z "$(ls -A "$T/show-empty")" ] && ok "--policy-show, nothing installed: DIR stays empty" || bad "--policy-show wrote into DIR"
show_only "installed policy" "$T/idem" && grep -q 'Install policy, preset' "$D.log" || bad "--policy-show installed: text"
show_only "--policy FILE" "$T/show-empty" --policy "$T/relaxed.toml" && grep -q '⚠⚠' "$D.log" && grep -q 'client_anchor_sha256' "$D.log" \
  && ok "--policy-show --policy: values, warnings, anchor hash" || bad "--policy-show --policy: text"
show_only "--policy without without_mds" "$T/show-empty" --policy "$T/x-no-without-mds.toml" && grep -q 'note: writing this policy needs' "$D.log" \
  && ok "--policy-show: a missing without_mds is a note, not a stop" || bad "--policy-show without_mds note"
run 2 --policy-show --verify && ok "--policy-show --verify: refused" || bad "--policy-show --verify"

# --- 7. Interactive, fed from stdin ----------------------------------------------------------------
printf '%s\n' balanced n none 10.8.0.0/24 "" accept yubikey yes > "$T/answers"
STDIN=$T/answers run 0 --dry-run "$T/inter" --interactive && check "$T/inter/policy.toml" \
  && grep -q '^mds_terms_accepted = true' "$T/inter/policy.toml" && grep -q '^mode = "none"' "$T/inter/policy.toml" \
  && grep -q '^preset = "balanced"' "$T/inter/policy.toml" && ok "interactive: balanced, gate none, terms accepted" || bad "interactive"
printf '%s\n' balanced n none 10.8.0.0/24 "" accept yubikey no > "$T/answers-no"
STDIN=$T/answers-no run 1 --dry-run "$T/inter-no" --interactive && [ ! -e "$T/inter-no/policy.toml" ] \
  && ok "interactive: not confirmed, nothing written" || bad "interactive abort"
printf '%s\n' balanced n > "$T/answers-eof"
STDIN=$T/answers-eof run 1 --dry-run "$T/inter-eof" --interactive && [ ! -e "$T/inter-eof/policy.toml" ] \
  && ok "interactive: end of input aborts, nothing written" || bad "interactive EOF"
# Rerun on the result: keep it, change nothing, confirm.
printf '%s\n' y n "" "" "" "" yes > "$T/answers-keep"
cp "$T/inter/policy.toml" "$T/inter.policy.1"
STDIN=$T/answers-keep run 0 --dry-run "$T/inter" --interactive && cmp -s "$T/inter.policy.1" "$T/inter/policy.toml" \
  && ok "interactive rerun, keep everything: policy.toml identical" || bad "interactive rerun"
# Relaxed: each ⚠⚠ confirmed on its own (install-policy §3), then `yes`.
printf '%s\n' relaxed n "" "" "" refuse loosen relaxed loosen loosen yes > "$T/answers-rel"
STDIN=$T/answers-rel run 0 --dry-run "$T/inter-rel" --interactive && grep -q '(1 of 4)' "$D.log" && grep -q '(4 of 4)' "$D.log" \
  && check "$T/inter-rel/policy.toml" && ok "interactive relaxed: four ⚠⚠ confirmed one by one" || bad "interactive relaxed"
printf '%s\n' relaxed n "" "" "" refuse loosen yes > "$T/answers-rel-no"
STDIN=$T/answers-rel-no run 1 --dry-run "$T/inter-rel-no" --interactive && [ ! -e "$T/inter-rel-no/policy.toml" ] \
  && ok "interactive relaxed: 'yes' to a ⚠⚠ aborts, nothing written" || bad "interactive ⚠⚠ abort"

# Answers survive a run that stops before writing them (saved, root 0600 on a server; resumable).
STDIN=$T/answers run 2 --dry-run "$T/pend" --interactive --apple BADTEAM x && [ -f "$T/pend/pending-policy.toml" ] \
  && [ "$(stat -c %a "$T/pend/pending-policy.toml")" = 600 ] && [ ! -e "$T/pend/policy.toml" ] \
  && grep -q -- "--policy $T/pend/pending-policy.toml --accept-loosening" "$D.log" \
  && ok "stopped after the answers: saved 0600, resume command printed" || bad "pending answers not saved"
run 0 --dry-run "$T/pend" --policy "$T/pend/pending-policy.toml" --accept-loosening && [ ! -e "$T/pend/pending-policy.toml" ] \
  && cmp -s "$T/pend/policy.toml" "$T/inter.policy.1" && ok "resume from the saved answers: same policy.toml, saved file deleted" \
  || bad "resume from saved answers"

# --- 8. Profile without pinned addresses, nginx proxy --------------------------------------------
printf '%s\n' PVAULT_SERVER_HOST=vault.example.net > "$T/profile-noroute.env"
PVAULT_PROFILE=$T/profile-noroute.env run 2 --dry-run "$T/noroute" && grep -q 'PVAULT_ROUTE_CHECK=none' "$D.log" \
  && ok "no pinned address without PVAULT_ROUTE_CHECK=none: refused (api.md §21.3)" || bad "no address, no route check"
printf '%s\n' PVAULT_SERVER_HOST=vault.example.net PVAULT_SERVER_IPV4=10.8.0.1 PVAULT_ROUTE_CHECK=vpn:wg0 > "$T/profile-wg.env"
f=$(pol wg.toml 'preset = "strict"' '[server.gate]' 'mode = "none"' 'sources = ["10.8.0.21/32", "10.8.0.22/32"]' '[server.webauthn]' 'without_mds = "refuse"')
PVAULT_PROFILE=$T/profile-wg.env run 0 --dry-run "$T/wg" --policy "$f" --accept-loosening && grep -q 'bind 10.8.0.1' "$T/wg/Caddyfile" \
  && grep -q 'remote_ip 10.8.0.21/32 10.8.0.22/32' "$T/wg/Caddyfile" \
  && ! grep -q "TM-R34\|route check none\|server's own" "$D.log" && ok "WireGuard example (docs/self-hosting/wireguard.md): pinned 10.8.0.1, vpn:wg0, one /32 per peer" || bad "WireGuard example"
f=$(pol wg24.toml 'preset = "strict"' '[server.gate]' 'mode = "none"' 'sources = ["10.8.0.0/24"]' '[server.webauthn]' 'without_mds = "refuse"')
PVAULT_PROFILE=$T/profile-wg.env run 4 --dry-run "$T/wg24" --policy "$f" && grep -q "admits the server's own pinned address" "$D.log" \
  && ok "gate.sources containing the pinned server address: ⚠" || bad "sources contain the server: no warning"
printf '%s\n' PVAULT_SERVER_HOST=vault.example.net PVAULT_SERVER_IPV4=10.8.0.1 PVAULT_ROUTE_CHECK=vpn:wg0/bad > "$T/profile-wgbad.env"
PVAULT_PROFILE=$T/profile-wgbad.env run 2 --dry-run "$T/wgbad" && ok "bad vpn:<interface>: refused" || bad "bad vpn interface"
printf '%s\n' PVAULT_SERVER_HOST=vault.example.net PVAULT_ROUTE_CHECK=none > "$T/profile-nopin.env"
f=$(pol nopin.toml 'preset = "strict"' '[server.gate]' 'mode = "none"' 'sources = ["192.168.50.0/24"]' '[server.webauthn]' 'without_mds = "refuse"')
PVAULT_PROFILE=$T/profile-nopin.env run 4 --dry-run "$T/nopin" --policy "$f" && grep -q 'TM-R34' "$D.log" \
  && ok "no pinned address: ⚠ TM-R34 warning" || bad "no pinned address warning"
PVAULT_PROFILE=$T/profile-nopin.env run 2 --dry-run "$T/nopin-ts" && grep -q 'PVAULT_SERVER_IPV4' "$D.log" \
  && ok "gate tailscale without an IPv4 in the profile: refused" || bad "tailscale needs IPv4"
printf '%s\n' "PVAULT_DATA_ROOT=$T/data" PVAULT_PROXY=nginx > "$T/host-nginx.env"
PVAULT_HOST_ENV=$T/host-nginx.env run 0 --dry-run "$T/nginx" --policy "$f" --accept-loosening && grep -q 'www-data' "$T/nginx/password-vault.conf" \
  && ! grep -q owner_login "$T/nginx/server.toml" && ok "nginx, gate none, no owner login: www-data group, no owner_login" || bad "nginx gate none"
PVAULT_HOST_ENV=$T/host-nginx.env run 2 --dry-run "$T/nginx2" --policy "$f" --accept-loosening --add-client x && grep -q 'gate.sources' "$D.log" \
  && ok "--add-client with gate none: refused" || bad "--add-client with gate none"

# --- 8b. Review round 2 ------------------------------------------------------------------------------
# M1: a source list that admits everything counts as empty.
refuse open-v4 'min_security_keys' '[server.gate]' 'mode = "none"' 'sources = ["0.0.0.0/0"]' '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"'
refuse open-v6 'min_security_keys' '[server.gate]' 'mode = "none"' 'sources = ["10.8.0.21/32", "::/0"]' '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"'
refuse open-halves 'min_security_keys' '[server.gate]' 'mode = "none"' 'sources = ["0.0.0.0/1", "128.0.0.0/1"]' '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"'
refuse open-v6-halves 'min_security_keys' '[server.gate]' 'mode = "none"' 'sources = ["::/1", "8000::/1"]' '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"'
f=$(pol near-open.toml 'preset = "strict"' '[server.gate]' 'mode = "none"' 'sources = ["0.0.0.0/1", "128.0.0.0/2"]' '[server.accounts]' 'min_security_keys = 0' '[server.webauthn]' 'without_mds = "refuse"')
run 0 --dry-run "$T/near-open" --policy "$f" --accept-loosening=all && ! grep -q 'Rate-limit blocks' "$D.log" \
  && ok "sources covering three quarters of IPv4: not open (keyless accepted, no open-gate ⚠)" || bad "near-open sources"
f=$(pol all4.toml 'preset = "strict"' '[server.gate]' 'mode = "none"' 'sources = ["0.0.0.0/0"]' '[server.webauthn]' 'without_mds = "refuse"')
run 4 --dry-run "$T/all4" --policy "$f" && grep -q 'Rate-limit blocks' "$D.log" && ok "sources 0.0.0.0/0: the empty-sources ⚠ row" || bad "0.0.0.0/0 warning"
# L1: exact enums, integers and durations without leading zeros, no backslash in URLs.
refuse enum-both 'one of on off' '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_PASTE = "on/off"'
refuse int-zero 'leading zeros' '[server.recovery]' 'max_failures = 05' '[server.webauthn]' 'without_mds = "refuse"'
refuse int-zero-str 'leading zeros' '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_PIN_MIN = "06"'
refuse dur-zero 'duration' '[server.recovery]' 'cooldown = "024h"' '[server.webauthn]' 'without_mds = "refuse"'
lib() { bash -c '. "$1/deploy/lib/policy.sh"; shift; "$@"' _ "$T/repo" "$@"; }
! lib pol_check webauthn.mds_url 'https://mds.example.net\x/' && lib pol_check webauthn.mds_url 'https://mds.example.net/x' \
  && ! lib pol_check PVAULT_POLICY_KDF_MIN '64,03' && ! lib pol_check sessions.peer_binding 'exact/prefix' \
  && ok "pol_check: backslash URL, 64,03, exact/prefix refused" || bad "pol_check L1"
# Answers: preset, change values, Enter for the five questions before webauthn.mds_url, the URL.
printf '%s\n' balanced y "" "" "" "" "" 'https://mds.example.net\x/' > "$T/answers-url"
STDIN=$T/answers-url run 1 --dry-run "$T/inter-url" --interactive && grep -q 'mds_url: an https:// URL without spaces, quotes or backslashes' "$D.log" \
  && ok "interactive: a URL with a backslash is refused" || bad "interactive URL backslash"
# L2: a hand edit of policy.toml is shown on the next plain run.
cp -a "$T/idem" "$T/hand"
run 0 --dry-run "$T/hand" && ! grep -q 'changed since server.toml' "$D.log" && ok "plain rerun, no edit: no change notice" || bad "plain rerun notice"
sed -i 's/^cooldown = .*/cooldown = "6h"/' "$T/hand/policy.toml"
run 0 --dry-run "$T/hand" && grep -q 'changed since server.toml was rendered' "$D.log" && grep -q 'now:cooldown = "6h"\|now: *cooldown = "6h"' "$D.log" \
  && grep -q '⚠⚠ Recovery cool-down 6h' "$D.log" && grep -q '^cooldown = "6h"' "$T/hand/server.toml" \
  && ok "hand-edited policy.toml: change notice and warnings, rendered without --accept-loosening" || bad "hand edit notice"
# L3: an installed gate-none policy without peer_binding reads as the server does (prefix).
mkdir -p "$T/hand-none"
printf '%s\n' '[gate]' 'mode = "none"' 'sources = ["10.8.0.21/32"]' '[webauthn]' 'without_mds = "refuse"' > "$T/hand-none/policy.toml"
run 0 --dry-run "$T/hand-none" && grep -q '^\[policy.gate\]' "$T/hand-none/server.toml" \
  && ok "installed gate none without peer_binding: accepted (server default prefix)" || bad "installed gate none without peer_binding"
# L6: a managed block with only its begin marker: refused, nothing changed.
cp "$PROFILE" "$T/profile-half.env"
printf '%s\n' '# >>> install policy: client trust anchors (written by deploy/setup.sh; docs/spec/install-policy.md §3)' 'PVAULT_POLICY_PIN_MIN=6' >> "$T/profile-half.env"
cp "$T/profile-half.env" "$T/profile-half.orig"
PVAULT_PROFILE=$T/profile-half.env run 2 --dry-run "$T/half" --policy "$T/strict.toml" && grep -q 'begin marker without its end marker' "$D.log" \
  && [ ! -e "$T/half/policy.toml" ] && [ ! -e "$T/half/profile.env" ] && cmp -s "$T/profile-half.env" "$T/profile-half.orig" \
  && ok "profile with a begin marker only: refused, nothing written" || bad "half managed block"
# §3.8: alert channel none adds the keyless-delay sentence.
run 4 --dry-run "$T/alerts-none" --policy "$T/w-alerts-none.toml" --accept-loosening && grep -q "Keyless mode's delay protects nothing" "$D.log" \
  && ok "alert channel none: the §3.8 keyless sentence" || bad "alert channel none sentence"

# --- 9. client_anchor_sha256 against pvault-core ---------------------------------------------------
# D90: `pvault-admin policy anchor` (pvault-core's own hash) is what the installer records; the bash
# fallback (no helper: PVAULT_ADMIN empty in a dry run) must give the same value.
for d in p-strict p-balanced p-relaxed inter w2-idle-2h w1-clipboard w1-approval; do
  want=$("$ADMIN" policy anchor "$T/$d/profile.env" 2>&1)
  got=$(sed -n 's/^client_anchor_sha256 = "\(.*\)"$/\1/p' "$T/$d/policy.toml")
  [ -n "$got" ] && [ "$got" = "$want" ] && ok "anchor hash = pvault-admin policy anchor: $d" || bad "anchor hash $d: $got vs $want"
done
f=$(pol fb.toml 'preset = "relaxed"' '[server.webauthn]' 'without_mds = "refuse"' '[client]' 'PVAULT_POLICY_CLIPBOARD_CLEAR = "60s"' 'PVAULT_POLICY_PIN_MIN = "6"')
PVAULT_ADMIN="" run 0 --dry-run "$T/fallback" --policy "$f" --accept-loosening=all \
  && got=$(sed -n 's/^client_anchor_sha256 = "\(.*\)"$/\1/p' "$T/fallback/policy.toml") \
  && [ -n "$got" ] && [ "$got" = "$("$ADMIN" policy anchor "$T/fallback/profile.env")" ] \
  && ok "anchor hash without the helper (bash fallback) = pvault-admin's" || bad "anchor hash bash fallback"
if [ -n "${PVAULT_TEST_ANCHOR:-}" ]; then
  for d in p-strict p-balanced p-relaxed inter w2-idle-2h w1-clipboard w1-approval; do
    want=$("$PVAULT_TEST_ANCHOR" "$T/$d/profile.env" 2>&1 | tail -n 1)
    got=$(sed -n 's/^client_anchor_sha256 = "\(.*\)"$/\1/p' "$T/$d/policy.toml")
    [ -n "$got" ] && [ "$got" = "$want" ] && ok "anchor hash = pvault-core's: $d" || bad "anchor hash $d: $got vs $want"
  done
fi

# --- 10. Gate files through the proxies themselves (when installed) --------------------------------
if command -v caddy >/dev/null; then
  for d in idem open; do caddy adapt --config "$T/$d/Caddyfile" --adapter caddyfile > /dev/null 2>&1 \
    && ok "caddy adapt: $d" || bad "caddy adapt: $d"; done
fi
if command -v nginx >/dev/null; then
  for d in idem.1 open nginx legacy; do
    printf 'pid %s/nginx.pid;\nerror_log stderr;\nevents {}\nhttp {\n  access_log off;\n  server {\n    listen 127.0.0.1:18080;\n    include %s;\n  }\n}\n' \
      "$T" "$T/$d/password-vault-gate.conf" > "$T/nginx-$d.conf"
    nginx -t -q -c "$T/nginx-$d.conf" -p "$T" > /dev/null 2>&1 && ok "nginx -t: $d" || bad "nginx -t: $d"
  done
fi

# --- 11. The extension id in server.toml comes from the prod public key ------------------------------
# ext_id FILE: the id of a base64 DER key file, computed apart from setup.sh's pipeline.
ext_id() { base64 -d < "$1" | sha256sum | cut -c1-32 | sed 'y/0123456789abcdef/abcdefghijklmnop/'; }
origin_of() { sed -n 's/^extension_origin = "chrome-extension:\/\/\(.*\)"$/\1/p' "$1/server.toml"; }
want=$(ext_id "$REPO/extension/keys/extension-pub.b64")
[[ $want =~ ^[a-p]{32}$ ]] && [ "$(origin_of "$T/legacy")" = "$want" ] \
  && ok "extension_origin = the id of extension/keys/extension-pub.b64" || bad "extension_origin: $(origin_of "$T/legacy") vs $want"
# Another key directory, named by the profile: a synthetic DER blob stands in for a key.
mkdir -p "$T/keys"
{ printf '\x30\x82\x01\x22'; head -c 290 /dev/zero | tr '\0' 'k'; } | base64 -w0 > "$T/keys/extension-pub.b64"
want=$(ext_id "$T/keys/extension-pub.b64")
echo "PVAULT_EXTENSION_KEYS=$T/keys" >> "$PROFILE"
run 0 --dry-run "$T/extkeys" && [ "$(origin_of "$T/extkeys")" = "$want" ] \
  && ok "PVAULT_EXTENSION_KEYS: extension_origin follows the named directory" || bad "PVAULT_EXTENSION_KEYS: $(origin_of "$T/extkeys") vs $want"
echo "not a key" > "$T/keys/extension-pub.b64"
run 2 --dry-run "$T/extkeys-bad" && grep -q 'not a base64 DER public key' "$D.log" \
  && ok "a key file that is no DER key: refused" || bad "a broken key file is accepted"
rm "$T/keys/extension-pub.b64"
run 2 --dry-run "$T/extkeys-none" && grep -q 'is missing' "$D.log" \
  && ok "a missing key file: refused" || bad "a missing key file is accepted"
cp "$T/profile.orig" "$PROFILE"

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
