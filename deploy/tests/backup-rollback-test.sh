#!/bin/bash
# ok/bad always return 0, so `test && ok || bad` is a plain if/else.
# shellcheck disable=SC2015
# Tests of the failure paths of backup.sh and of `setup.sh --rollback` (D123):
#
#   1. backup.sh in its test mode (PVAULT_* overrides): every failed run sends exactly one alert, a
#      missing second disk leaves the main backup good, leftovers of a killed encryption are deleted,
#      a full disk is reported before anything is written.
#   2. setup.sh, restore.sh and backup.sh as installed, on copies whose absolute paths point into a temp
#      dir, with stand-ins for podman, systemctl, curl, pvault-admin and the other root-only programs.
#      The "server" is the systemctl stand-in: a start runs the image named in the unit, which raises
#      the schema of the database (a text file) and refuses one that is newer than itself. Only
#      setup.sh's verify() is left out (it checks real sockets and owners).
#
# No root, podman or network needed; nothing outside the temp dir is written. Needs git, rsync, zstd.
#
#   bash deploy/tests/backup-rollback-test.sh
#
# PVAULT_TEST_DEPLOY_DIR (optional): a deploy/ directory to test instead of this one.
# TEST_DEBUG=1: print every run's output.
set -uo pipefail

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
DEPLOY=${PVAULT_TEST_DEPLOY_DIR:-$HERE}
REPO=$(dirname "$HERE")
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for v in $(env | sed -n 's/^\(PVAULT_[A-Z0-9_]*\)=.*/\1/p') INVOCATION_ID MONITOR_INVOCATION_ID; do unset "$v"; done
umask 022

pass=0; fail=0
ok() { echo "ok   $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); [ ! -f "${LOG:-}" ] || sed 's/^/     | /' "$LOG" | tail -n 15; }
# is WHAT GOT WANT
is() { [ "$2" = "$3" ] && ok "$1" || bad "$1: got '$2', want '$3'"; }
said() { grep -qF -- "$2" "$LOG" && ok "$1" || bad "$1: not said: $2"; }
wait_second() { "$REAL_SLEEP" 1.1; }   # snapshot names have one-second resolution
REAL_SLEEP=$(command -v sleep)

# --- Stand-ins ------------------------------------------------------------------------------------
BIN=$T/bin; mkdir -p "$BIN"
stub() { cat > "$BIN/$1"; chmod 0755 "$BIN/$1"; }

# pvault-admin on a text "database": schema=N, entry=…, last_ok=…, last_encrypted=…, pending=1.
stub pvault-admin <<'EOS'
#!/bin/bash
get() { sed -n "s/^$2=//p" "$1" | tail -n 1; }
put() { { grep -v "^$2=" "$1"; echo "$2=$3"; } > "$1.t" && cat "$1.t" > "$1"; rm -f "$1.t"; }
case "$1 $2" in
  "db backup")
    [ ! -e "${STUB_FAIL_BACKUP:-/nonexistent}" ] || exit 1
    [ -z "${STUB_KILL:-}" ] || { kill -"$STUB_KILL" "$(cat "$STUB_PID")"; exit 0; }
    cp "$3" "$4" && echo "{\"backup_ts\":$6,\"schema\":$(get "$3" schema)}" ;;
  "db check") echo ok ;;
  "db query") case $4 in schema-version) get "$3" schema ;; *) echo 0 ;; esac ;;
  "audit check") echo '{"head":"1 00"}' ;;
  "backup info")
    case "$4" in
      backup-ts) sed -n 's/.*"backup_ts":\([0-9]*\).*/\1/p' "$3" ;;
      schema-version) sed -n 's/.*"schema":\([0-9]*\).*/\1/p' "$3" ;;
      *) cat "$3" > /dev/null; echo "1 00" ;;
    esac ;;
  "backup record")
    [ -z "${STUB_FAIL_RECORD:-}" ] || exit 1
    case $4 in --ok-ms) put "$3" last_ok "$5" ;; --encrypted-ms) put "$3" last_encrypted "$5" ;; *) exit 2 ;; esac ;;
  "restore changes")
    new=$(diff <(grep '^entry=' "$5") <(grep '^entry=' "$3") | sed -n 's/^> //p')
    [ -n "$new" ] || { echo "no changes"; exit 0; }
    echo "$new"; exit 4 ;;
  "restore mark-pending") put "$3" pending 1 ;;
  "restore review") echo "review list"; exit 4 ;;
  "token new") echo token ;;
  "token hash") echo 0000 ;;
  "clients check") echo 100.64.0.12 ;;
  "mds status") echo "none" ;;
  *) echo "pvault-admin stand-in: $*" >&2; exit 2 ;;
esac
EOS
stub notify <<'EOS'
#!/bin/bash
printf '%s\n' "$1: $2 [$3]" >> "$NOTIFIED"
EOS
stub age <<'EOS'
#!/bin/bash
# age -R <recipients> -o <out>
{ echo age-encryption.org/v1; cat; } > "$4"
[ -z "${STUB_FAIL_AGE:-}" ]
EOS
stub mountpoint <<'EOS'
#!/bin/bash
[ -e "${*: -1}/.mounted" ]
EOS
stub df <<'EOS'
#!/bin/bash
printf 'Avail\n%s\n' "${STUB_FREE:-1000000000000}"
EOS
# rsync: users don't exist here.
REAL_RSYNC=$(command -v rsync) || { echo "rsync not installed" >&2; exit 1; }
stub rsync <<EOS
#!/bin/bash
args=(); for a in "\$@"; do case \$a in --chown=*) ;; *) args+=("\$a") ;; esac; done
exec "$REAL_RSYNC" "\${args[@]}"
EOS

# ------------------------------------------------------------------------------------------------
echo "== 1. backup.sh"
# CI runs as root: backup.sh then takes its non-root path all the same (part 2 covers the other one).
stub id <<EOS
#!/bin/bash
[ "\$*" = -u ] || exec "$(command -v id)" "\$@"
echo 1000
EOS
fixture() {
  F=$T/$1; D=$F/array/password-vault; DEST=$F/array/password-vault-backups; LOG=$F/log; NOTIFIED=$F/notified
  mkdir -p "$D/blobs" "$D/paste-blobs" "$F/second"
  printf 'schema=1\nentry=one\n' > "$D/pvault.db"
  echo age1test > "$F/recipients"
  : > "$NOTIFIED"
}
# backup [args]: rc in $rc. The variables of the stand-ins come from the caller's environment.
backup() {
  env PATH="$BIN:$PATH" NOTIFIED="$NOTIFIED" STUB_PID="$F/pid" PVAULT_ARRAY="$F/array" PVAULT_RUN_AS="$(id -un)" \
    PVAULT_NVME_DEST="${SECOND-}" PVAULT_SECOND_COPY_MOUNT="${SECOND:+$F/second}" \
    PVAULT_AGE_RECIPIENTS="$F/recipients" PVAULT_LOCK="$F/lock" PVAULT_ADMIN="$BIN/pvault-admin" \
    PVAULT_NOTIFY="${NOTIFY-$BIN/notify}" PVAULT_DEPLOY_ENV="$F/none" PVAULT_PRE_UPGRADE="$F/pre-upgrade" PVAULT_OFFBOX_GROUP="$(id -gn)" \
    bash -c 'echo $$ > "$STUB_PID"; exec bash "$@"' - "$DEPLOY/backup.sh" "$@" > "$LOG" 2>&1
  rc=$?
  [ -z "${TEST_DEBUG:-}" ] || sed 's/^/     | /' "$LOG"
}
alerts() { grep -c . "$NOTIFIED"; }
count() { find "$DEST/$1" -mindepth 1 -maxdepth 1 -name "$2" 2>/dev/null | wc -l; }
db() { sed -n "s/^$1=//p" "$D/pvault.db" | tail -n 1; }

fixture good
backup
is "good run: exit 0" "$rc" 0
is "good run: no alert" "$(alerts)" 0
[ -n "$(db last_ok)" ] && [ "$(db last_ok)" = "$(db last_encrypted)" ] && ok "good run: both times recorded" || bad "good run: times not recorded"

fixture keeps
backup
first=$(basename "$(find "$DEST/snapshots" -mindepth 1 -maxdepth 1 -name 'pvault-*')")
echo "/elsewhere/snapshots/$first" > "$F/pre-upgrade"
for _ in 1 2 3 4 5 6 7 8; do wait_second; backup; done
[ -d "$DEST/snapshots/$first" ] && ok "the snapshot from before the upgrade is kept" || bad "the snapshot from before the upgrade is gone"
is "of the others, 7 are kept" "$(count snapshots 'pvault-*')" 8

fixture fails
touch "$F/flag"; STUB_FAIL_BACKUP=$F/flag backup
is "failed snapshot: exit 1" "$rc" 1
is "failed snapshot: one alert" "$(alerts)" 1
is "failed snapshot: nothing recorded" "$(db last_ok)" ""
NOTIFY='' STUB_FAIL_BACKUP=$F/flag backup
is "no alert command: exit 1 all the same" "$rc" 1
NOTIFY=$F/no-such-command STUB_FAIL_BACKUP=$F/flag backup
is "broken alert command: exit 1" "$rc" 1
said "broken alert command: said in the log" "the alert command $F/no-such-command failed"

fixture norecipient
rm "$F/recipients"; backup
is "no backup key: exit 3" "$rc" 3
is "no backup key: one alert" "$(alerts)" 1
[ -n "$(db last_ok)" ] && [ -z "$(db last_encrypted)" ] && ok "no backup key: only the snapshot is recorded" || bad "no backup key: wrong times"

fixture agefails
STUB_FAIL_AGE=1 backup
is "failed encryption: exit 1" "$rc" 1
is "failed encryption: one alert" "$(alerts)" 1
is "failed encryption: no .part left" "$(count age '*.part')" 0
[ -n "$(db last_ok)" ] && [ -z "$(db last_encrypted)" ] && ok "failed encryption: only the snapshot is recorded" || bad "failed encryption: wrong times"

fixture norecord
STUB_FAIL_RECORD=1 backup
is "time not recorded: exit 4" "$rc" 4
is "time not recorded: one alert" "$(alerts)" 1
is "time not recorded: the encrypted copy is there" "$(count age 'pvault-*.age')" 1

fixture disk
SECOND=$F/second/copies backup
is "missing second disk: exit 4" "$rc" 4
is "missing second disk: one alert" "$(alerts)" 1
grep -q 'not copied to the second disk' "$NOTIFIED" && ok "missing second disk: the alert says so" || bad "missing second disk: alert is '$(cat "$NOTIFIED")'"
is "missing second disk: snapshot made" "$(count snapshots 'pvault-*')" 1
is "missing second disk: encrypted copy made" "$(count age 'pvault-*.age')" 1
[ -n "$(db last_ok)" ] && [ -n "$(db last_encrypted)" ] && ok "missing second disk: both times recorded" || bad "missing second disk: times not recorded"
[ ! -e "$F/second/copies" ] && ok "missing second disk: nothing written under its mount point" || bad "wrote under the empty mount point"
wait_second; touch "$F/second/.mounted"; : > "$NOTIFIED"
SECOND=$F/second/copies backup
is "second disk back: exit 0" "$rc" 0
is "second disk back: it gets both copies" "$(find "$F/second/copies" -name 'pvault-*.age' | wc -l)" 2

fixture space
mkdir -p "$DEST/age"; touch "$DEST/age/pvault-20250101-031000.tar.zst.age.part"
STUB_FREE=1000 backup
is "disk full: exit 1" "$rc" 1
said "disk full: clear message" "not enough free space on $DEST"
is "disk full: one alert" "$(alerts)" 1
is "disk full: no snapshot started" "$(find "$DEST/snapshots" -mindepth 1 | wc -l)" 0
is "leftover .part: deleted at the next run" "$(count age '*.part')" 0

fixture killed
export INVOCATION_ID=run1
STUB_KILL=TERM backup
is "stopped (TERM): exit 143" "$rc" 143
is "stopped (TERM): one alert" "$(alerts)" 1
MONITOR_INVOCATION_ID=run1 backup --failed
is "stopped (TERM): OnFailure= stays silent" "$(alerts)" 1
: > "$NOTIFIED"
export INVOCATION_ID=run2
{ STUB_KILL=KILL backup; } 2>/dev/null   # bash's own "Killed" line
is "killed (KILL): the script itself can't alert" "$(alerts)" 0
MONITOR_INVOCATION_ID=run2 backup --failed
is "killed (KILL): OnFailure= sends the one alert" "$(alerts)" 1
unset INVOCATION_ID

# ------------------------------------------------------------------------------------------------
echo "== 2. setup.sh --rollback"
R=$T/root; S=$T/server; mkdir -p "$S"
export NOTIFIED=$S/notified STUB_FAIL_BACKUP=$S/fail-backup S R BIN
: > "$NOTIFIED"; : > "$S/images"
SYSTEMD=$R/etc/systemd/system; STATE=$R/var/lib/password-vault-deploy; LOG=$S/log
D=$T/data/password-vault
export D
mkdir -p "$SYSTEMD" "$R"/etc/{caddy,tmpfiles.d,password-vault} "$R"/run/{tailscale,password-vault,password-vault-health,pvault-whois} \
  "$R/var/lib" "$R/var/tmp" "$R/usr/local/"{sbin,libexec} "$R/usr/sbin" "$T/data"
echo 'admin unix//run/caddy/admin.sock' > "$R/etc/caddy/Caddyfile"

echo age1test > "$R/etc/password-vault/backup-age-recipients"

cat > "$R/usr/sbin/runuser" <<'EOS'
#!/bin/bash
shift 3; exec "$@"   # -u USER --
EOS
chmod 0755 "$R/usr/sbin/runuser"
for c in chown chgrp useradd systemd-tmpfiles sleep apt-get; do stub "$c" <<< $'#!/bin/bash\nexit 0'; done
stub id <<'EOS'
#!/bin/bash
case "$*" in
  "-u") echo 0 ;; -u*|-g*) echo 990 ;;
  "-nG pvault-whois") echo "pvault-whois tailscale-api" ;; -nG*) echo "${*: -1}" ;;
esac
EOS
stub getent <<'EOS'
#!/bin/bash
echo "$2:x:990:"
EOS
REAL_INSTALL=$(command -v install); REAL_STAT=$(command -v stat)
stub install <<EOS
#!/bin/bash
args=()
while [ \$# -gt 0 ]; do case \$1 in -o|-g) shift 2 ;; *) args+=("\$1"); shift ;; esac; done
exec "$REAL_INSTALL" "\${args[@]}"
EOS
stub stat <<EOS
#!/bin/bash
case "\$2 \$3" in
  "%U:%G %a "*/run/tailscale) echo "root:tailscale-api 750" ;;
  "%U:%G %a "*/run/password-vault) echo "pvault:caddy 2750" ;;
  "%U:%G %a "*/run/password-vault-health) echo "pvault:pvault 700" ;;
  "%U:%G %a "*/run/pvault-whois) echo "pvault-whois:pvault 2750" ;;
  "%u %a "*) echo "0 \$("$REAL_STAT" -c %a "\$3")" ;;
  *) exec "$REAL_STAT" "\$@" ;;
esac
EOS
stub tailscale <<< $'#!/bin/bash\necho "{}"'
stub podman <<'EOS'
#!/bin/bash
case "$1 ${2:-}" in
  "image exists") grep -qxF "$3" "$S/images" ;;
  "image prune") ;;
  build*) while [ $# -gt 0 ]; do [ "$1" != -t ] || echo "$2" >> "$S/images"; shift; done ;;
  create*) echo cid ;;
  cp*) case $2 in *pvault-admin) cat "$BIN/pvault-admin" > "$3" ;; *) echo whois > "$3" ;; esac ;;
  rm\ *) ;;
  rmi*) grep -vxF "$2" "$S/images" > "$S/images.n"; mv "$S/images.n" "$S/images" ;;
  images*) cat "$S/images" ;;
  *) echo "podman stand-in: $*" >&2; exit 2 ;;
esac
EOS
stub systemctl <<'EOS'
#!/bin/bash
args=(); for a in "$@"; do case $a in --*) ;; *) args+=("$a") ;; esac; done
unit=${args[1]:-}
case "${args[0]} $unit" in
  "stop container-password-vault.service") rm -f "$S/active" "$S/ready" ;;
  *"start container-password-vault.service")
    rm -f "$S/ready"; touch "$S/active"
    sha=$(grep -oE 'localhost/password-vault:[0-9a-f]{40}' "$R/etc/systemd/system/container-password-vault.service" | cut -d: -f2)
    read -r schema state < "$S/schema-$sha"
    [ -f "$D/pvault.db" ] || printf 'schema=%s\n' "$schema" > "$D/pvault.db"
    have=$(sed -n 's/^schema=//p' "$D/pvault.db")
    echo "$sha on schema $have" >> "$S/starts"
    [ "$have" -le "$schema" ] || exit 0          # "too new": refuses to serve
    sed -i "s/^schema=.*/schema=$schema/" "$D/pvault.db"
    [ "$state" = broken ] || touch "$S/ready" ;;
  "is-active container-password-vault.service") [ -e "$S/active" ] ;;
  show*) echo "tomorrow" ;;
esac
EOS
stub curl <<'EOS'
#!/bin/bash
case "$*" in
  */readyz*) [ -e "$S/ready" ] || exit 22; case "$*" in *http_code*) printf 'ok 200' ;; esac ;;
  *) exit 7 ;;
esac
EOS

# The repo the scripts run from: two commits, so two images. All absolute paths point into $R.
W=$T/repo; mkdir -p "$W/extension"
cp -a "$DEPLOY" "$W/deploy"; cp -a "$REPO/extension/keys" "$W/extension/"
rm -f "$W/deploy/profile.env" "$W/deploy/host.env"
sed -i -E "s#(^|[^A-Za-z0-9_.\$}/])/(etc|run|var/lib|var/tmp|usr/local|usr/sbin)/#\1$R/\2/#g" "$W"/deploy/{setup,restore,backup}.sh
sed -i 's/^rc=0; verify || rc=\$?$/rc=0/' "$W/deploy/setup.sh"
grep -q '^rc=0$' "$W/deploy/setup.sh" || { echo "test bug: setup.sh's verify call not found" >&2; exit 1; }
g() { git -C "$W" -c user.name=test -c user.email=test@example.net -c commit.gpgsign=false "$@"; }
commit() { g add -A && g commit -qm "$1" && g rev-parse HEAD; }
g init -q
A=$(commit A)
# What a newer version typically brings: a config key the older server doesn't know.
sed -i '/^render_server_toml() {$/,/^\[paths\]$/s/^\[paths\]$/# only-in-newer = 1\n&/' "$W/deploy/setup.sh"
B=$(commit B)
echo c > "$W/extension/c"; C=$(commit C)
echo x > "$W/extension/x"; X=$(commit X)
echo "1" > "$S/schema-$A"; echo "2" > "$S/schema-$B"; echo "1" > "$S/schema-$C"; echo "3 broken" > "$S/schema-$X"

printf '%s\n' PVAULT_SERVER_HOST=vault.example.net PVAULT_SERVER_IPV4=100.64.0.11 > "$T/profile.env"
printf '%s\n' PVAULT_OWNER_LOGIN=alice@example.net "PVAULT_DATA_ROOT=$T/data" "PVAULT_NOTIFY=$BIN/notify" > "$T/host.env"
# setup VERSION|- [args]: runs that commit's own setup.sh ("-": the checkout as it is).
setup() {
  local v=$1; shift
  [ "$v" = - ] || g checkout -q "$v"
  wait_second
  env PATH="$BIN:$PATH" PVAULT_PROFILE="$T/profile.env" PVAULT_HOST_ENV="$T/host.env" \
    bash "$W/deploy/setup.sh" "$@" > "$LOG" 2>&1 < /dev/null
  rc=$?
  [ -z "${TEST_DEBUG:-}" ] || { echo "     setup.sh $*: exit $rc"; sed 's/^/     | /' "$LOG"; }
}
image() { grep -oE 'localhost/password-vault:[0-9a-f]{40}' "$SYSTEMD/container-password-vault.service" | cut -d: -f2; }
# The recorded state, as one checksum.
state() { (cd "$STATE" && find . -type f ! -name notify-tested -print0 | sort -z | xargs -0 sha256sum | sha256sum); }
entries() { sed -n 's/^entry=//p' "$D/pvault.db" | xargs; }
write() { echo "entry=$1" >> "$D/pvault.db"; }

setup "$A"
is "install: exit 0" "$rc" 0
is "install: test message sent" "$(cat "$NOTIFIED")" "Password Vault: test message: A failed backup will be reported like this. [0]"
grep -q '^OnFailure=password-vault-backup-failed.service$' "$SYSTEMD/password-vault-backup.service" \
  && [ -f "$SYSTEMD/password-vault-backup-failed.service" ] && ok "install: OnFailure= unit installed" || bad "install: no OnFailure= unit"
setup - --rollback
is "no upgrade yet: --rollback refuses" "$rc" 1
said "no upgrade yet: says why" "there is nothing to go back to"
write one
: > "$NOTIFIED"
setup "$A"
[ "$rc" = 0 ] && [ ! -s "$NOTIFIED" ] && ok "second run: exit 0, no second test message" || bad "second run: exit $rc, sent: $(cat "$NOTIFIED")"
conf_a=$(sha256sum < "$R/etc/password-vault/server.toml")

touch "$STUB_FAIL_BACKUP"
before=$(sha256sum "$SYSTEMD"/container-password-vault.service)
setup "$B"
[ "$rc" != 0 ] && [ "$(sha256sum "$SYSTEMD"/container-password-vault.service)" = "$before" ] && [ ! -e "$STATE/previous-image" ] \
  && ok "pre-upgrade backup fails: not upgraded, nothing recorded" || bad "pre-upgrade backup fails: exit $rc, image $(image)"
rm "$STUB_FAIL_BACKUP"

setup "$B"
is "upgrade with a schema change: exit 0" "$rc" 0
is "upgrade: the new image runs" "$(image)" "$B"
is "upgrade: the database was changed" "$(db schema)" 2
is "upgrade: the old image is recorded" "$(cat "$STATE/previous-image")" "localhost/password-vault:$A"
kept=$(state)
setup - --image "$A"
[ "$rc" = 1 ] && [ "$(image)" = "$B" ] && [ "$(state)" = "$kept" ] && ok "--image <previous>: refused, state files unchanged" \
  || bad "--image <previous>: exit $rc, image $(image)"
said "--image <previous>: points to --rollback" "setup.sh --rollback"
setup - --rollback
is "rollback: exit 0" "$rc" 0
is "rollback: the old image runs" "$(image)" "$A"
is "rollback: the old database is back" "$(db schema) $(entries)" "1 one"
is "rollback: no restore to confirm on the devices" "$(db pending)" ""
[ -e "$S/ready" ] && ok "rollback: the server is ready" || bad "rollback: the server is not ready"
is "rollback: the old server.toml is back" "$(sha256sum < "$R/etc/password-vault/server.toml")" "$conf_a"
is "rollback: state files unchanged" "$(state)" "$kept"
[ -n "$(db last_ok)" ] && ok "rollback: the time of the last backup is kept" || bad "rollback: no backup time in the database"
is "rollback: the new image never ran again" "$(tail -n 1 "$S/starts")" "$A on schema 1"
setup - --rollback
is "second rollback: exit 1" "$rc" 1
said "second rollback: says why" "there is nothing to go back to"
[ "$(image)" = "$A" ] && [ "$(state)" = "$kept" ] && [ -e "$S/ready" ] && ok "second rollback: nothing changed" || bad "second rollback changed something"

setup "$B"
is "upgrade again: exit 0" "$rc" 0
write two; kept=$(state)
setup - --rollback
is "entry saved since the upgrade: rollback refuses" "$rc" 1
said "entry saved since: it is listed" "entry=two"
[ "$(image)" = "$B" ] && [ "$(db schema) $(entries)" = "2 one two" ] && [ -e "$S/ready" ] && [ "$(state)" = "$kept" ] \
  && ok "entry saved since: the newer server runs on, data and state files unchanged" || bad "entry saved since: something changed"
setup - --rollback --discard-changes
is "--discard-changes: exit 0" "$rc" 0
is "--discard-changes: old image, old data" "$(image) $(db schema) $(entries)" "$A 1 one"
is "--discard-changes: the devices are asked to confirm" "$(db pending)" 1
[ "$(cat "$T"/data/password-vault.replaced-*/pvault.db | grep -c '^entry=two$')" = 1 ] && ok "--discard-changes: the newer data is kept aside" || bad "the newer data is gone"

setup "$C"
is "upgrade without a schema change: exit 0" "$rc" 0
write three
setup - --rollback
is "no schema change: rollback exit 0" "$rc" 0
is "no schema change: old image, newer data kept" "$(image) $(entries)" "$A one three"

setup "$B"
write four
# A rollback that stops half way: the snapshot can't be put back, and the next try finishes it.
snap=$(cat "$STATE/pre-upgrade-snapshot")
(flock 9; setup - --rollback --discard-changes; exit "$rc") 9> "$R/run/password-vault-deploy/lock"
is "a backup is running: rollback refuses" "$?" 1
said "a backup is running: says so" "nothing was changed"
[ "$(image)" = "$B" ] && [ -e "$S/ready" ] && ok "a backup is running: the server runs on" || bad "a backup is running: something changed"
ln -s /etc/hostname "$snap/blobs/odd"
setup - --rollback --discard-changes
is "the snapshot can't be put back: exit 1" "$rc" 1
said "the snapshot can't be put back: says to run it again" "the rollback did not finish"
setup - --rollback
is "half way, without --discard-changes: refused" "$rc" 1
said "half way: doesn't say the server was started" "The server stays stopped"
rm "$snap/blobs/odd"
setup - --rollback --discard-changes
is "second try: exit 0" "$rc" 0
is "second try: old image, old data" "$(image) $(db schema) $(entries)" "$A 1 one three"

setup "$X"
is "upgrade that is never ready: exit 1" "$rc" 1
said "never ready: points to --rollback" "setup.sh --rollback"
is "never ready: the database was changed" "$(db schema)" 3
setup - --rollback
is "never ready: rollback exit 0" "$rc" 0
is "never ready: old image and data" "$(image) $(db schema) $(entries)" "$A 1 one three"
[ -e "$S/ready" ] && ok "never ready: the server is ready again" || bad "never ready: the server is not ready"

setup - --discard-changes
is "--discard-changes alone: refused" "$rc" 2
sed -i '/^PVAULT_NOTIFY=/d' "$T/host.env"
setup "$A"
said "no alert command: setup.sh says so" "No alert command is set"

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
