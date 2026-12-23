#!/bin/bash
# Restore password-vault from a backup (api.md §5.2a, DC-26, threat-model TM-R33).
#
#   sudo bash deploy/restore.sh <snapshot dir | pvault-*.tar.zst.age> [--identity FILE]
#        [--no-restore-pending] [--accept-unknown-archive]
#
#   <snapshot dir>       <data root>/password-vault-backups/snapshots/pvault-<stamp>   (plaintext, on-box)
#   <file>.tar.zst.age   an encrypted copy; needs --identity <owner's age identity file> (kept offline
#                        with the recovery kit; plug it in, restore, unplug). Its SHA-256 must be in a
#                        SHA256SUMS this box wrote (age/ on the data root, or the second-disk copy): age has
#                        no sender authentication, so anyone with the public recipient could make one.
#                        --accept-unknown-archive skips that (the data root is gone and the archive came
#                        from your own desktop pull).
#
# What it does: checks the backup (no symlinks or special files; SQLite integrity_check run as the
# server's uid, never as root), stops container-password-vault, MOVES the current data dir aside to
# <data root>/password-vault.replaced-<stamp> (never deletes it), installs the backup's pvault.db + blobs/
# + paste-blobs/ (an older backup without paste-blobs/ gets an empty one) with the server's ownership
# and modes, sets server_meta.restore_pending = {"restored_at": <now ms>,
# "backup_ts": <backup ms>}, prints the REVIEW LIST, starts the server and waits for /readyz.
#
# restore_pending: when the server starts and sees the flag it ends every session, turns quick unlock
# off, supersedes an open recovery, and alerts (api.md §5.2a); it then refuses every chain write until
# the owner acknowledges the restore from a native app (MP + YubiKey step-up `restore`, kind 0x02
# AccountManifest). Devices whose high-water mark is newer than the backup show the restore warning
# (crypto §5.5).
# Pastes (data-model §18.4): a restored backup can hold pastes that expired since it was taken (and
# taken one-time pastes reappear, accepted). The server deletes every expired paste, row and file, in
# its start-up hook before it accepts a request (pvault-server `routes::pastes::gc::startup`, run on
# every start), so none is ever served; this script only puts paste-blobs/ back.
# The review list (`pvault-admin restore review`, also saved next to the backups): the restored
# database has forgotten every revocation, security-key removal, master-password change and kit
# regeneration made after the backup. With the replaced data dir it names them; repeat each one.
# --no-restore-pending skips the flag and the review, and is ONLY for undoing an upgrade from the
# snapshot that setup.sh took seconds before it, when no client has written since. `setup.sh --rollback`
# does that, after checking that nothing was written; by hand, if in doubt, leave the flag set.
set -euo pipefail

# Paths from /etc/password-vault/deploy.env (written by deploy/setup.sh; read, never sourced).
DEPLOY_ENV=/etc/password-vault/deploy.env
kv() {
  [ -r "$DEPLOY_ENV" ] || return 0
  sed -n -E "s/^[[:space:]]*$1=([A-Za-z0-9_.,:@\/+-]*)[[:space:]]*\$/\1/p" "$DEPLOY_ENV" | tail -n 1
}
ARRAY=$(kv PVAULT_DATA_ROOT)
ARRAY=${ARRAY:-/srv/password-vault-data}
REQUIRE_MOUNT=$(kv PVAULT_REQUIRE_MOUNT)
DATA=$ARRAY/password-vault
BACKUPS=$ARRAY/password-vault-backups
SECOND=$(kv PVAULT_SECOND_COPY_DIR)
NVME_SUMS=${SECOND:+$SECOND/SHA256SUMS}
UNIT=container-password-vault.service
HEALTH_SOCK=/run/password-vault-health/health.sock
ADMIN=/usr/local/libexec/pvault-admin
LOCK=/run/password-vault-deploy/lock
STAMP=$(date +%Y%m%d-%H%M%S)

usage() { sed -n '4,15p' "$0" >&2; exit 2; }
fail() { echo "restore: $*" >&2; exit 1; }
as_pvault() { (cd / && /usr/sbin/runuser -u pvault -- "$@"); }

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
SRC=""; IDENTITY=""; PENDING=1; ACCEPT_UNKNOWN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --identity) IDENTITY=${2:?--identity needs a file}; shift 2 ;;
    --no-restore-pending) PENDING=0; shift ;;
    --accept-unknown-archive) ACCEPT_UNKNOWN=1; shift ;;
    -h|--help) usage ;;
    -*) echo "unknown option $1" >&2; usage ;;
    *) [ -z "$SRC" ] || usage; SRC=$1; shift ;;
  esac
done
[ -n "$SRC" ] || usage
id pvault >/dev/null 2>&1 || fail "no user pvault (run deploy/setup.sh first)"
if [ "$REQUIRE_MOUNT" = 1 ]; then mountpoint -q "$ARRAY" || fail "data root not mounted at $ARRAY"; fi
[ -d "$ARRAY" ] || fail "no data root at $ARRAY (/etc/password-vault/deploy.env)"
[ -x "$ADMIN" ] || fail "$ADMIN missing (deploy/setup.sh installs it from the image)"

# Same lock as the nightly backup and setup.sh's pre-upgrade backup: none of them may run meanwhile.
install -d -m 0700 -o root -g root "$(dirname "$LOCK")"
# `setup.sh --rollback` holds it already and passes it on as descriptor 9: then this is the same lock.
[ "$(readlink -f /proc/self/fd/9 2>/dev/null || true)" = "$(readlink -f "$LOCK" 2>/dev/null || echo none)" ] || exec 9>"$LOCK"
flock -n 9 || fail "a backup or upgrade is running ($LOCK)"

work=$BACKUPS/.restore-$STAMP
chk=""
# shellcheck disable=SC2329  # called by the trap
cleanup() { rm -rf "$work"; [ -z "$chk" ] || rm -rf "$chk"; }
trap cleanup EXIT
install -d -m 0700 "$work"

# Only directories and regular files: a symlink in a backup would make root read or write through it.
only_plain_files() {
  local odd
  odd=$(find "$1" ! -type f ! -type d -printf '%P\n' | head -n 5)
  [ -z "$odd" ] || fail "$2 contains symlinks or special files (refused): $odd"
}

if [ -d "$SRC" ]; then
  [ ! -L "$SRC" ] || fail "$SRC is a symlink"
  [ -f "$SRC/pvault.db" ] && [ -f "$SRC/backup.json" ] || fail "$SRC is not a snapshot (no pvault.db / backup.json)"
  only_plain_files "$SRC" "$SRC"
  cp -a "$SRC/." "$work/"
elif [ -f "$SRC" ]; then
  [ -n "$IDENTITY" ] || fail "$SRC is encrypted: pass --identity <age identity file>"
  command -v age >/dev/null || fail "age not installed (apt install age)"
  sum=$(sha256sum "$SRC" | cut -d' ' -f1)
  known=""
  for s in "$BACKUPS/age/SHA256SUMS" "$NVME_SUMS"; do
    if [ -f "$s" ]; then
      known=$(awk -v h="$sum" '$1 == h { print $2; exit }' "$s")
      if [ -n "$known" ]; then break; fi
    fi
  done
  if [ -n "$known" ]; then
    echo "archive matches $known, made by this box (SHA-256 $sum)"
  elif [ "$ACCEPT_UNKNOWN" = 1 ]; then
    echo "!! archive SHA-256 $sum is in no SHA256SUMS on this box; accepted (--accept-unknown-archive)"
  else
    fail "$SRC (SHA-256 $sum) is not an archive this box made (no SHA256SUMS lists it). age has no
sender authentication: anyone with the public recipient can make one. If it is your own copy (e.g.
a copy you pulled off the box before losing the data root), re-run with --accept-unknown-archive."
  fi
  age -d -i "$IDENTITY" "$SRC" | zstd -dq | tar -x --no-same-owner --no-same-permissions -C "$work" \
    || fail "decrypting/unpacking $SRC"
  [ -f "$work/pvault.db" ] && [ -f "$work/backup.json" ] || fail "$SRC did not contain a snapshot"
else
  fail "$SRC: no such file or directory"
fi
only_plain_files "$work" "the backup"

backup_ts=$("$ADMIN" backup info "$work/backup.json" backup-ts) || fail "unreadable backup.json"
echo "backup taken $(date -d "@$((backup_ts / 1000))" '+%F %T')"
# integrity_check as the server's uid: a crafted database is never parsed by root.
chk=$(mktemp -d /var/tmp/pvault-restore-check.XXXXXX)
chown pvault:pvault "$chk"; chmod 0700 "$chk"
install -m 0600 -o pvault -g pvault "$work/pvault.db" "$chk/pvault.db"
as_pvault "$ADMIN" db check "$chk/pvault.db" >/dev/null || fail "the backup's database failed integrity_check"
rm -rf "$chk"; chk=""

echo "stopping $UNIT"
systemctl stop "$UNIT"
replaced=""
# The old data dir is renamed as a whole (a rename follows nothing in it; -L: also a dangling symlink).
if [ -e "$DATA" ] || [ -L "$DATA" ]; then
  replaced=$ARRAY/password-vault.replaced-$STAMP
  mv -T "$DATA" "$replaced"
  echo "current data moved aside: $replaced (delete it yourself once happy)"
fi
# Root writes only into a data dir the server's uid can't enter (TM-R33; audit run 2, D105 j): the
# new one is root's, 0700, while it is filled, and is handed to pvault as the last step. Its content
# gets the server's ownership as it is written.
install -d -m 0700 -o root -g root "$DATA"
install -m 0600 -o pvault -g pvault "$work/pvault.db" "$DATA/pvault.db"
rsync -a --no-links --no-devices --no-specials --chown=pvault:pvault --chmod=D0700,F0600 \
  "$work/blobs/" "$DATA/blobs/"
if [ -d "$work/paste-blobs" ]; then
  rsync -a --no-links --no-devices --no-specials --chown=pvault:pvault --chmod=D0700,F0600 \
    "$work/paste-blobs/" "$DATA/paste-blobs/"
else
  install -d -m 0700 -o pvault -g pvault "$DATA/paste-blobs"
fi
chown -h pvault:pvault "$DATA"

# The restored database only knows the backups before this one; without the time of the later ones the
# server would soon call the backup overdue (D123). Not worth stopping a restore for.
record_args=(--ok-ms "$backup_ts")
[ -z "$replaced" ] || [ ! -f "$replaced/pvault.db" ] || record_args+=(--replaced "$replaced/pvault.db")
as_pvault "$ADMIN" backup record "$DATA/pvault.db" "${record_args[@]}" >/dev/null \
  || echo "note: the time of the last backup could not be recorded; the server may report it as overdue until the next one"

now_ms=$(date +%s%3N)
if [ "$PENDING" = 1 ]; then
  as_pvault "$ADMIN" restore mark-pending "$DATA/pvault.db" --restored-at "$now_ms" --backup-ts "$backup_ts" \
    || fail "setting restore_pending"
  echo "restore_pending set (restored_at $now_ms, backup_ts $backup_ts)"
  review_args=(--backup-ts "$backup_ts")
  [ -n "$replaced" ] && [ -f "$replaced/pvault.db" ] && review_args+=(--replaced "$replaced/pvault.db")
  review_file=$BACKUPS/restore-review-$STAMP.txt
  rc=0; review=$(as_pvault "$ADMIN" restore review "$DATA/pvault.db" "${review_args[@]}") || rc=$?
  [ "$rc" = 0 ] || [ "$rc" = 4 ] || fail "restore review failed (rc $rc)"
  (umask 077; printf '%s\n' "$review" > "$review_file")
  echo
  printf '%s\n' "$review"
  echo "(saved to $review_file)"
  echo
else
  echo "restore_pending NOT set (--no-restore-pending)"
fi

echo "starting $UNIT"
systemctl start "$UNIT"
for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null --max-time 3 --unix-socket "$HEALTH_SOCK" http://localhost/readyz; then
    echo "OK: password-vault is ready on the restored data."
    if [ "$PENDING" = 1 ]; then
      echo "Next: open a native app (MP + YubiKey) and acknowledge the restore (api.md §5.2a), then"
      echo "work through the review list above ($review_file)."
    fi
    exit 0
  fi
  sleep 2
done
curl -sS --max-time 3 --unix-socket "$HEALTH_SOCK" http://localhost/readyz >&2 || true
echo >&2
fail "server not ready after 60 s: sudo journalctl -u $UNIT -n 50. Previous data: ${replaced:-none}"
