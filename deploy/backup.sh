#!/bin/bash
# password-vault nightly backup (PLAN §5, threat-model TM-R33, api.md §5.2a).
#
# Installed by deploy/setup.sh as /usr/local/sbin/password-vault-backup.sh, a root-owned copy taken from
# the same `git archive` tree as the image (never the user-writable working tree), and run by
# password-vault-backup.timer at 03:10. Its helper is /usr/local/libexec/pvault-admin, copied out of
# the same image (D59: fixed, named operations; no Python, no SQL from the command line).
#
#   1. Snapshot (on the data root, plaintext, root 0700):
#        <data root>/password-vault-backups/snapshots/pvault-<stamp>/{pvault.db, blobs/, paste-blobs/,
#                                                                  backup.json}
#      pvault.db comes from `pvault-admin db backup` (SQLite VACUUM INTO: consistent while the server
#      runs; then integrity_check), run as the server's uid so no root-owned -wal/-shm is ever created
#      next to the live DB. The copy is staged in <backups>/.backup-staging, on the same filesystem
#      but outside the data dir, which setup.sh bind-mounts into the server container: the server's
#      uid can't swap the staged copy between the backup and the audit check (audit run 1, C7).
#      Root then moves the file in and refuses anything but a regular file with one link (review
#      finding 6), and the anchor recorded in backup.json must be the head of the copy that was
#      checked. blobs/ is an rsync with --link-dest to the previous snapshot
#      (unchanged blobs are hard links, so 7 snapshots cost about one copy); symlinks, devices and
#      special files are skipped, and a blobs/ that is itself a symlink is refused (the server's uid
#      owns the data dir and could plant one; audit run 2). paste-blobs/ (pastes' files, data-model
#      §18.4) is copied the same way. Keeps 7.
#      backup.json records the audit chain's head (`audit_head`: id + row hash) outside the database;
#      each run checks the live chain against the previous snapshot's anchor (`pvault-admin audit
#      check`) and pushes a high-priority alert if a row was rewritten or the tail truncated (review
#      finding 9). Expected once after a restore (the restored log is older than the last anchor).
#      Plaintext is deliberate: these sit on the same disk, under the same root-only access, as the
#      live DB itself, so encrypting them would protect nothing the live file doesn't already expose,
#      and a restore needs no offline key. Everything below is encrypted.
#   2. Encrypted copies, age-encrypted to the owner's recipients in
#      /etc/password-vault/backup-age-recipients (one `age1…` per line; the identities stay offline
#      with the recovery kit). With no recipients file this step is REFUSED (exit 3) and nothing
#      leaves the data root:
#        <data root>/password-vault-backups/age/pvault-<stamp>.tar.zst.age   keep 7   (pull these off the box)
#        <data root>/password-vault-backups/age/latest.tar.zst.age            hard link (for a host archive)
#        <second copy dir>/pvault-<stamp>.tar.zst.age                         newest 3 (optional)
#      Mode 0640 root:<offbox group>, so a pull as a user in that group can fetch them. Each archive's
#      SHA-256 is appended to SHA256SUMS next to it (and copied to the second disk): age has no sender
#      authentication, so restore.sh only takes an archive this box made unless told otherwise.
#
# Paths come from /etc/password-vault/deploy.env (written by deploy/setup.sh from deploy/host.env):
# PVAULT_DATA_ROOT, PVAULT_REQUIRE_MOUNT, PVAULT_SECOND_COPY_DIR (empty = no second copy),
# PVAULT_OFFBOX_GROUP, PVAULT_NOTIFY (a command `<cmd> "<title>" "<message>" <priority>`, optional).
#
# Lock: /run/password-vault-deploy/lock, in a root-only directory (a lock file in the world-writable
# /run/lock could be pre-created by any user to block backups and upgrades, review finding 7).
# Exit: 0 all done; 3 snapshot done but encrypted copies refused (no recipients); 1 failure.
# Overrides (for tests only): PVAULT_ARRAY, PVAULT_DATA, PVAULT_BACKUP_DEST, PVAULT_NVME_DEST,
# PVAULT_AGE_RECIPIENTS, PVAULT_RUN_AS, PVAULT_AGE, PVAULT_LOCK, PVAULT_OFFBOX_GROUP, PVAULT_ADMIN,
# PVAULT_NOTIFY, PVAULT_DEPLOY_ENV.
set -euo pipefail

# kv <KEY>: the value of KEY=value in the deploy settings (read, never sourced; root-owned file).
DEPLOY_ENV=${PVAULT_DEPLOY_ENV:-/etc/password-vault/deploy.env}
kv() {
  [ -r "$DEPLOY_ENV" ] || return 0
  sed -n -E "s/^[[:space:]]*$1=([A-Za-z0-9_.,:@\/+-]*)[[:space:]]*\$/\1/p" "$DEPLOY_ENV" | tail -n 1
}
ROOT_DIR=$(kv PVAULT_DATA_ROOT)
ARRAY=${PVAULT_ARRAY:-${ROOT_DIR:-/srv/password-vault-data}}
REQUIRE_MOUNT=$(kv PVAULT_REQUIRE_MOUNT)
DATA=${PVAULT_DATA:-$ARRAY/password-vault}
DEST=${PVAULT_BACKUP_DEST:-$ARRAY/password-vault-backups}
NVME=${PVAULT_NVME_DEST:-$(kv PVAULT_SECOND_COPY_DIR)}
RECIPIENTS=${PVAULT_AGE_RECIPIENTS:-/etc/password-vault/backup-age-recipients}
RUN_AS=${PVAULT_RUN_AS:-pvault}
AGE=${PVAULT_AGE:-age}
LOCK=${PVAULT_LOCK:-/run/password-vault-deploy/lock}
ADMIN=${PVAULT_ADMIN:-/usr/local/libexec/pvault-admin}
NOTIFY=${PVAULT_NOTIFY:-$(kv PVAULT_NOTIFY)}
OFFBOX_GROUP=${PVAULT_OFFBOX_GROUP:-$(kv PVAULT_OFFBOX_GROUP)}
OFFBOX_GROUP=${OFFBOX_GROUP:-root}
KEEP=7
NVME_KEEP=3
SNAPS=$DEST/snapshots
ENC=$DEST/age
STAMP=$(date +%Y%m%d-%H%M%S)
ROOT=0; [ "$(id -u)" -eq 0 ] && ROOT=1

fail() { echo "password-vault-backup: FAILED: $*" >&2; exit 1; }
as_user() {
  if [ "$ROOT" = 1 ]; then (cd / && /usr/sbin/runuser -u "$RUN_AS" -- "$@"); else "$@"; fi
}
alert() {
  echo "password-vault-backup: ALERT: $2" >&2
  if [ -n "$NOTIFY" ] && [ -x "$NOTIFY" ]; then "$NOTIFY" "$1" "$2" 1 || true; fi
}

umask 077
lock_dir=$(dirname "$LOCK")
if [ "$ROOT" = 1 ] && [ -z "${PVAULT_LOCK:-}" ]; then
  install -d -m 0700 -o root -g root "$lock_dir"
  [ ! -L "$lock_dir" ] && [ "$(stat -c '%u %a' "$lock_dir")" = "0 700" ] \
    || fail "$lock_dir is not a root-only directory"
fi
exec 9>"$LOCK"
flock -n 9 || fail "another backup, restore or upgrade holds $LOCK"
[ -x "$ADMIN" ] || fail "$ADMIN missing (deploy/setup.sh installs it from the image)"

if [ -z "${PVAULT_ARRAY:-}" ] && [ "$REQUIRE_MOUNT" = 1 ]; then mountpoint -q "$ARRAY" || fail "data root not mounted at $ARRAY"; fi
[ -f "$DATA/pvault.db" ] || fail "no database at $DATA/pvault.db"
[ "$ROOT" = 0 ] || id "$RUN_AS" >/dev/null 2>&1 || fail "no user $RUN_AS"

install -d -m 0755 "$DEST"
install -d -m 0700 "$SNAPS"

# Root rsyncs blobs/ from a tree the server's uid writes: rsync before 3.4.1 has symlink races
# there (CVE-2024-12747 class). Debian 13 ships 3.4.1.
rsync_v=$(rsync --version | sed -n '1s/^rsync *version \([0-9.]*\).*/\1/p')
printf '%s\n3.4.1\n' "$rsync_v" | sort -V -C -r || fail "rsync $rsync_v is older than 3.4.1"

# --- 1. snapshot --------------------------------------------------------------------------------
tmp=$SNAPS/.tmp-$STAMP
# The DB copy is written by the server's uid (it can't reach root's 0700 snapshot dir), then moved in
# by root. It is staged under $DEST, not $DATA (audit run 1, C7): $DATA is the container's /data, so
# code running as the server's uid could rename another file over the staged copy between the backup
# and the audit check. $DEST is on the same filesystem (the move is a rename), root-owned, and not
# mounted into the container.
stage=$DEST/.backup-staging
rm -rf "$tmp" "$stage"
# A staging dir left in the data dir by a script from before C7: removed with the server's rights
# (root deletes nothing through a name in the data dir).
as_user rm -rf "$DATA/.backup-staging" || true
install -d -m 0700 "$tmp"
if [ "$ROOT" = 1 ]; then
  install -d -m 0700 -o "$RUN_AS" -g "$(id -g "$RUN_AS")" "$stage"
else
  install -d -m 0700 "$stage"
fi
trap 'rm -rf "$tmp" "$stage"' EXIT

prev=$(find "$SNAPS" -mindepth 1 -maxdepth 1 -type d -name 'pvault-*' | sort | tail -n 1)
backup_ts=$(date +%s%3N)
as_user "$ADMIN" db backup "$DATA/pvault.db" "$stage/pvault.db" --backup-ts "$backup_ts" --source "$DATA" \
  > "$tmp/backup.json" || fail "SQLite backup of $DATA/pvault.db"

# Audit chain: intact, and the previous snapshot's anchor row still there with the same hash. Checked
# on the copy just taken (one consistent state), as the server's uid, before root touches the file.
anchor=""
[ -n "$prev" ] && [ -f "$prev/backup.json" ] && anchor=$("$ADMIN" backup info "$prev/backup.json" audit-anchor || true)
audit_args=()
[ -n "$anchor" ] && audit_args=(--anchor-id "${anchor%% *}" --anchor-hash "${anchor#* }")
arc=0; audit_out=$(as_user "$ADMIN" audit check "$stage/pvault.db" "${audit_args[@]}") || arc=$?
case "$arc" in
  0) echo "OK audit chain ${audit_out}" ;;
  4) alert "password-vault audit log altered" "Backup check: ${audit_out:0:300}" ;;
  *) fail "audit check (rc $arc)" ;;
esac

# Root takes the copy out of a directory the server's uid controls: only a regular file with one link.
[ ! -L "$stage" ] && [ -d "$stage" ] || fail "$stage was replaced"
mv -T "$stage/pvault.db" "$tmp/pvault.db"
if [ -L "$tmp/pvault.db" ] || [ ! -f "$tmp/pvault.db" ] || [ "$(stat -c %h "$tmp/pvault.db")" != 1 ]; then
  fail "the staged database is not a plain file (symlink or hard link planted in $stage?)"
fi
[ "$ROOT" = 0 ] || chown root:root "$tmp/pvault.db"
chmod 0600 "$tmp/pvault.db"
rm -rf "$stage"
[ "$("$ADMIN" backup info "$tmp/backup.json" backup-ts)" = "$backup_ts" ] || fail "backup.json mismatch"
# The anchor backup.json records (from `db backup`'s open) must be the head of the copy `audit check`
# verified (its own open): one file, so a swap in between can't make the two disagree unnoticed.
recorded=$("$ADMIN" backup info "$tmp/backup.json" audit-anchor)
checked=$(printf '%s' "$audit_out" | "$ADMIN" backup info /dev/stdin check-head)
[ "$recorded" = "$checked" ] || fail "the anchored copy is not the checked copy (backup.json head '$recorded', checked '$checked')"
schema=$("$ADMIN" backup info "$tmp/backup.json" schema-version)

# blobs/ and paste-blobs/ are names in the data dir, which the server's uid owns: it can replace
# either with a symlink to any directory on the host. Root therefore (a) refuses a symlink or a
# non-directory under these names, and (b) gives rsync the name itself, with no trailing slash, so
# the top-level entry is part of the transfer and --no-links also skips a symlink swapped in after
# the check; the snapshot then lacks the directory and the run fails (threat-model TM-R33; audit
# run 2, D105 j). Before, "$DATA/blobs/" made the kernel resolve a planted symlink and the target
# directory's files were copied into the snapshot.
# tmp/ holds unfinished uploads (data-model §5.3): not part of any committed state. The stores only
# make regular files and directories: anything else is skipped, never followed. Pastes are durable
# data once pins and "never expire" exist (data-model §18.4): paste-blobs/ is copied exactly like
# blobs/. Unchanged files are hard links to the previous snapshot (--link-dest).
link=()
[ -n "$prev" ] && link=(--link-dest="$prev/")
for sub in blobs paste-blobs; do
  src=$DATA/$sub
  [ ! -L "$src" ] || fail "$src is a symlink (refused: root would copy its target into the backup; planted by the server's uid?)"
  if [ ! -e "$src" ]; then
    install -d -m 0700 "$tmp/$sub"
    continue
  fi
  [ -d "$src" ] || fail "$src is not a directory (refused)"
  rsync -a --no-links --no-devices --no-specials --delete --exclude="/$sub/tmp/" "${link[@]}" \
    "$src" "$tmp/" || fail "rsync of $sub"
  [ ! -L "$tmp/$sub" ] && [ -d "$tmp/$sub" ] \
    || fail "$src was replaced during the backup (not a directory any more; nothing was copied through it)"
done

snap=$SNAPS/pvault-$STAMP
[ ! -e "$snap" ] || fail "$snap already exists (two runs in one second?)"
mv -T "$tmp" "$snap"
trap - EXIT

find "$SNAPS" -mindepth 1 -maxdepth 1 -type d -name 'pvault-*' | sort | head -n -"$KEEP" | xargs -r rm -rf
echo "OK snapshot $snap (schema $schema, db $(du -h "$snap/pvault.db" | cut -f1), blobs $(du -sh "$snap/blobs" | cut -f1), paste-blobs $(du -sh "$snap/paste-blobs" | cut -f1))"

# --- 2. encrypted copies ------------------------------------------------------------------------
if [ ! -r "$RECIPIENTS" ] || ! grep -qE '^[[:space:]]*age1[0-9a-z]+[[:space:]]*$' "$RECIPIENTS"; then
  cat >&2 <<EOF
password-vault-backup: REFUSED encrypted/off-box copies: $RECIPIENTS is missing or lists no age
recipient. Without it nothing may leave the data root (threat-model TM-R33: with no server pepper, an
unencrypted copy allows offline master-password guessing). Fix: put the owner's public key(s), one
'age1…' per line, in that file (see deploy/README.md, "Backups"). The snapshot above was made.
EOF
  exit 3
fi
command -v "$AGE" >/dev/null || fail "'$AGE' not installed (apt install age)"

install -d -m 0750 "$ENC"
[ "$ROOT" = 1 ] && chgrp "$OFFBOX_GROUP" "$ENC"
name=pvault-$STAMP.tar.zst.age
out=$ENC/$name
tar -C "$snap" -cf - . | zstd -q -T0 -3 | "$AGE" -R "$RECIPIENTS" -o "$out.part" || fail "age encryption"
head -c 64 "$out.part" | grep -qa 'age-encryption.org/v1' || fail "$out.part has no age header"
chmod 0640 "$out.part"
[ "$ROOT" = 1 ] && chgrp "$OFFBOX_GROUP" "$out.part"
mv "$out.part" "$out"
ln -f "$out" "$ENC/latest.tar.zst.age"
# SHA-256 of every archive this box made (append-only; restore.sh checks a given archive against it).
sums=$ENC/SHA256SUMS
(cd "$ENC" && sha256sum "$name") >> "$sums"
chmod 0640 "$sums"; [ "$ROOT" = 1 ] && chgrp "$OFFBOX_GROUP" "$sums"
find "$ENC" -maxdepth 1 -type f -name 'pvault-*.tar.zst.age' | sort | head -n -"$KEEP" | xargs -r rm -f
echo "OK encrypted $out ($(du -h "$out" | cut -f1))"

# Second disk (optional): newest $NVME_KEEP only (the partition may hold other things). Prune first.
[ -n "$NVME" ] || exit 0
install -d -m 0750 "$NVME"
[ "$ROOT" = 1 ] && chgrp "$OFFBOX_GROUP" "$NVME"
mapfile -t keep < <(find "$ENC" -maxdepth 1 -type f -name 'pvault-*.tar.zst.age' -printf '%f\n' | sort | tail -n "$NVME_KEEP")
for f in "$NVME"/pvault-*.tar.zst.age; do
  [ -e "$f" ] || continue
  printf '%s\n' "${keep[@]}" | grep -qxF "$(basename "$f")" || rm -f "$f"
done
for f in "${keep[@]}"; do rsync -a "$ENC/$f" "$NVME/"; done
rsync -a "$sums" "$NVME/SHA256SUMS"
echo "OK second-disk copies: ${#keep[@]} in $NVME"
