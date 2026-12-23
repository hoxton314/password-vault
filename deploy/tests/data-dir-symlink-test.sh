#!/bin/bash
# ok/bad always return 0, so `test && ok || bad` is a plain if/else; the stubs and variables in
# run_data_dir are used by the sourced data_dir().
# shellcheck disable=SC2015,SC2034,SC2329
# Regression test for audit run 2, `deploy:root-follows-server-planted-symlink-in-data-dir`
# (threat-model TM-R33, PLAN D105 j): the server's uid owns the data dir and can put a symlink where
# blobs/ or paste-blobs/ was. Root's scripts must refuse it and must not act on its target:
#
#   1. deploy/setup.sh data_dir(): the function is taken out of setup.sh and run here with stubs
#      for the root-only parts (`chown` only logs what it would act on, `install` drops -o/-g,
#      `as_pvault` runs the command directly). chmod, mkdir and the tests are the real ones.
#   2. deploy/backup.sh in its non-root test mode (PVAULT_* overrides), with a stub pvault-admin
#      (the database part is covered by `admin::audit_c7_backup_stages_outside_the_data_dir`).
#
# Everything happens in a temp dir with dummy files; no root, no real data, nothing installed.
#
#   bash deploy/tests/data-dir-symlink-test.sh
#
# PVAULT_TEST_DEPLOY_DIR (optional): a deploy/ directory to test instead of this one (e.g. a
#   checkout from before the fix: the symlink cases must then fail).
set -uo pipefail

HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)
DEPLOY=${PVAULT_TEST_DEPLOY_DIR:-$HERE}
SETUP=$DEPLOY/setup.sh
BACKUP=$DEPLOY/backup.sh
[ -f "$SETUP" ] && [ -f "$BACKUP" ] || { echo "no setup.sh / backup.sh in $DEPLOY" >&2; exit 1; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
for v in $(env | sed -n 's/^\(PVAULT_[A-Z0-9_]*\)=.*/\1/p'); do
  [ "$v" = PVAULT_TEST_DEPLOY_DIR ] || unset "$v"
done
umask 022

pass=0; fail=0
ok() { echo "ok   $*"; pass=$((pass + 1)); }
bad() { echo "FAIL $*"; fail=$((fail + 1)); }
mode() { stat -c %a "$1"; }
MARK=DUMMY-MARKER

# victim NAME: a directory outside the data dir (mode 0755) with one file (0600), as the target.
victim() {
  mkdir -p "$1"; chmod 0755 "$1"
  printf '%s\n' "$MARK" > "$1/id_dummy"; chmod 0600 "$1/id_dummy"
}

# ------------------------------------------------------------------------------------------------
echo "== 1. setup.sh data_dir()"
sed -n '/^data_dir() {$/,/^}$/p' "$SETUP" > "$T/data_dir.sh"
grep -q '^data_dir() {$' "$T/data_dir.sh" || { echo "data_dir() not found in $SETUP" >&2; exit 1; }

# run_data_dir FIXTURE: data_dir with DATA=FIXTURE/array/password-vault; rc in $rc, output in
# FIXTURE/log, one line per chown call in FIXTURE/chown.log: "<h|deref> <path acted on> <args…>".
run_data_dir() {
  local f=$1
  : > "$f/chown.log"
  (
    DATA=$f/array/password-vault
    BACKUPS=$f/array/password-vault-backups
    say() { printf '== %s\n' "$*"; }
    die() { echo "!! $*" >&2; exit 1; }
    as_pvault() { "$@"; }
    chown() {
      local how=deref a last
      for a in "$@"; do last=$a; [ "$a" != -h ] || how=h; done
      if [ "$how" = h ]; then a=$last; else a=$(readlink -f "$last"); fi
      echo "$how $a $*" >> "$f/chown.log"
    }
    install() {
      local args=()
      while [ $# -gt 0 ]; do
        case "$1" in -o|-g) shift 2 ;; *) args+=("$1"); shift ;; esac
      done
      command install "${args[@]}"
    }
    # shellcheck disable=SC1091
    . "$T/data_dir.sh"
    data_dir
  ) > "$f/log" 2>&1
  rc=$?
}
show() { sed 's/^/     | /' "$1" | tail -n 8; }

# 1a. Nothing there yet: created, 0700. Again with loose modes: fixed.
F=$T/s-new; mkdir -p "$F/array"
run_data_dir "$F"; D=$F/array/password-vault
[ "$rc" = 0 ] && ok "new data dir: exit 0" || { bad "new data dir: exit $rc"; show "$F/log"; }
for d in "$D" "$D/blobs" "$D/paste-blobs"; do
  [ -d "$d" ] && [ ! -L "$d" ] && [ "$(mode "$d")" = 700 ] && ok "${d#"$F"/array/} is a directory, 0700" \
    || bad "${d#"$F"/array/}: $(stat -c '%F %a' "$d" 2>&1)"
done
[ -d "$F/array/password-vault-backups" ] && ok "backups dir made" || bad "no backups dir"
chmod 2755 "$D/blobs"; chmod 0750 "$D/paste-blobs"; echo x > "$D/blobs/keep"
run_data_dir "$F"
[ "$rc" = 0 ] && [ "$(mode "$D/blobs")" = 700 ] && [ "$(mode "$D/paste-blobs")" = 700 ] && [ -f "$D/blobs/keep" ] \
  && ok "existing dirs: modes fixed (setgid cleared), content kept" \
  || { bad "existing dirs: exit $rc, blobs $(mode "$D/blobs"), paste-blobs $(mode "$D/paste-blobs")"; show "$F/log"; }
grep -q "^h $D " "$F/chown.log" && ! grep -q '^deref ' "$F/chown.log" \
  && ok "root's only chown is 'chown -h' on the data dir itself" \
  || { bad "chown calls: $(tr '\n' ';' < "$F/chown.log")"; }

# 1b/1c. blobs (paste-blobs) is a symlink to a directory outside the data dir.
for sub in blobs paste-blobs; do
  F=$T/s-link-$sub; D=$F/array/password-vault
  mkdir -p "$D/blobs" "$D/paste-blobs"; chmod 0700 "$D" "$D/blobs" "$D/paste-blobs"
  victim "$F/victim"
  rmdir "$D/$sub"; ln -s "$F/victim" "$D/$sub"
  run_data_dir "$F"
  [ "$rc" != 0 ] && ok "$sub -> outside dir: refused (exit $rc)" || { bad "$sub -> outside dir: exit 0"; show "$F/log"; }
  grep -q "password-vault/$sub is a symlink" "$F/log" && ok "$sub -> outside dir: message names the symlink" \
    || { bad "$sub -> outside dir: no clear message"; show "$F/log"; }
  [ "$(mode "$F/victim")" = 755 ] && [ "$(mode "$F/victim/id_dummy")" = 600 ] \
    && ok "$sub -> outside dir: target's mode untouched (755)" \
    || bad "$sub -> outside dir: target's mode is now $(mode "$F/victim")"
  grep -q " $F/victim " "$F/chown.log" && bad "$sub -> outside dir: root chown would act on the target: $(grep " $F/victim " "$F/chown.log")" \
    || ok "$sub -> outside dir: no chown acts on the target"
  [ -L "$D/$sub" ] && ok "$sub -> outside dir: the symlink is left for the owner to look at" || bad "$sub: symlink gone"
done

# 1d. A regular file under the name.
F=$T/s-file; D=$F/array/password-vault
mkdir -p "$D/paste-blobs"; chmod 0700 "$D"; echo x > "$D/blobs"; chmod 0644 "$D/blobs"
run_data_dir "$F"
[ "$rc" != 0 ] && grep -q 'password-vault/blobs is not a directory' "$F/log" && [ "$(mode "$D/blobs")" = 644 ] \
  && ok "blobs is a file: refused, untouched" || { bad "blobs is a file: exit $rc, mode $(mode "$D/blobs")"; show "$F/log"; }

# 1e. The data dir itself is a symlink.
F=$T/s-datalink; mkdir -p "$F/array"; victim "$F/victim"; ln -s "$F/victim" "$F/array/password-vault"
run_data_dir "$F"
[ "$rc" != 0 ] && grep -q 'password-vault is a symlink' "$F/log" && [ "$(mode "$F/victim")" = 755 ] \
  && [ ! -e "$F/victim/blobs" ] && ! grep -q " $F/victim " "$F/chown.log" \
  && ok "data dir is a symlink: refused, target untouched" \
  || { bad "data dir is a symlink: exit $rc, target $(mode "$F/victim")"; show "$F/log"; }

# ------------------------------------------------------------------------------------------------
echo "== 2. backup.sh"
# A stand-in for pvault-admin: copies the "database", answers the fixed questions backup.sh asks.
cat > "$T/admin.sh" <<'EOF'
#!/bin/bash
case "$1 $2" in
  "db backup") cp "$3" "$4" && echo "{\"backup_ts\":$6}" ;;
  "audit check") echo '{"head":"1 00"}' ;;
  "backup record") ;;
  "backup info")
    case "$4" in
      backup-ts) sed -n 's/.*"backup_ts":\([0-9]*\).*/\1/p' "$3" ;;
      audit-anchor) echo "1 00" ;;
      check-head) cat "$3" > /dev/null; echo "1 00" ;;
      schema-version) echo 1 ;;
      *) exit 2 ;;
    esac ;;
  *) exit 2 ;;
esac
EOF
chmod 0755 "$T/admin.sh"
# An rsync that plays the server's uid winning the race: between backup.sh's check and the copy it
# puts a symlink where $SWAP_NAME was (only in the call that copies that name).
REAL_RSYNC=$(command -v rsync) || { echo "rsync not installed" >&2; exit 1; }
mkdir -p "$T/bin"
cat > "$T/bin/rsync" <<'EOF'
#!/bin/bash
for a in "$@"; do
  if [ -n "${SWAP_NAME:-}" ] && [ "${a%/}" = "$SWAP_NAME" ] && [ ! -L "$SWAP_NAME" ]; then
    mv "$SWAP_NAME" "$SWAP_NAME.real" && ln -s "$SWAP_TO" "$SWAP_NAME"
  fi
done
exec "$REAL_RSYNC" "$@"
EOF
chmod 0755 "$T/bin/rsync"

# fixture NAME: a data dir with a dummy database, two blobs, an unfinished upload and one paste file.
fixture() {
  F=$T/$1; D=$F/array/password-vault; DEST=$F/array/password-vault-backups
  mkdir -p "$D/blobs/aa" "$D/blobs/tmp" "$D/paste-blobs/tmp"
  chmod 0700 "$D" "$D/blobs" "$D/paste-blobs"
  echo "not a real database" > "$D/pvault.db"
  echo blob-one > "$D/blobs/aa/one"; echo partial > "$D/blobs/tmp/upload"
  echo paste-one > "$D/paste-blobs/p1"; echo partial > "$D/paste-blobs/tmp/upload"
  victim "$F/victim"
}
# run_backup: backup.sh on the current fixture; rc in $rc, output in $F/log.
run_backup() {
  env PATH="$T/bin:$PATH" REAL_RSYNC="$REAL_RSYNC" SWAP_NAME="${SWAP_NAME:-}" SWAP_TO="${SWAP_TO:-}" \
    PVAULT_ARRAY="$F/array" PVAULT_DATA="$D" PVAULT_BACKUP_DEST="$DEST" PVAULT_NVME_DEST="$F/nvme" \
    PVAULT_AGE_RECIPIENTS="$F/no-recipients" PVAULT_LOCK="$F/lock" PVAULT_ADMIN="$T/admin.sh" \
    PVAULT_NOTIFY="$F/no-notify" PVAULT_DEPLOY_ENV="$F/no-deploy.env" PVAULT_OFFBOX_GROUP="$(id -gn)" \
    bash "$BACKUP" > "$F/log" 2>&1
  rc=$?
}
snaps() { find "$DEST/snapshots" -mindepth 1 -maxdepth 1 -name 'pvault-*' 2>/dev/null | sort; }
# leaked: the target's file (by name or content) anywhere under the backup destination.
leaked() {
  [ -d "$DEST" ] || return 1
  [ -n "$(find "$DEST" -name id_dummy -print -quit)" ] || grep -rqF "$MARK" "$DEST"
}

# 2a. Normal directories: snapshot made (exit 3: no age recipients, as in the C7 test).
fixture b-normal
ln -s "$F/victim" "$D/blobs/aa/inner"     # a symlink inside the tree was already skipped
run_backup
[ "$rc" = 3 ] && ok "normal dirs: snapshot made (exit 3, no recipients)" || { bad "normal dirs: exit $rc"; show "$F/log"; }
S=$(snaps | tail -n 1)
[ -n "$S" ] && [ "$(cat "$S/blobs/aa/one" 2>/dev/null)" = blob-one ] && [ "$(cat "$S/paste-blobs/p1" 2>/dev/null)" = paste-one ] \
  && ok "normal dirs: blobs/ and paste-blobs/ files are in the snapshot" || { bad "normal dirs: files missing in ${S:-no snapshot}"; show "$F/log"; }
[ -n "$S" ] && [ ! -e "$S/blobs/tmp" ] && [ ! -e "$S/paste-blobs/tmp" ] && [ ! -e "$S/blobs/aa/inner" ] && [ ! -L "$S/blobs/aa/inner" ] \
  && ok "normal dirs: tmp/ and the inner symlink are not in the snapshot" || bad "normal dirs: tmp/ or a symlink was copied"
[ -n "$S" ] && [ -f "$S/pvault.db" ] && [ -f "$S/backup.json" ] && [ "$(mode "$S")" = 700 ] \
  && [ "$(stat -c %U "$S")" = "$(id -un)" ] && ok "normal dirs: pvault.db, backup.json; snapshot dir 0700" \
  || bad "normal dirs: snapshot dir is $(stat -c '%U %a' "$S" 2>&1)"
leaked && bad "normal dirs: the outside file reached the backup" || ok "normal dirs: nothing from outside the data dir"
sleep 1.1   # the snapshot name has one-second resolution
echo blob-two > "$D/blobs/aa/two"
run_backup
S2=$(snaps | tail -n 1)
[ "$rc" = 3 ] && [ "$S2" != "$S" ] && [ "$(cat "$S2/blobs/aa/two" 2>/dev/null)" = blob-two ] \
  && [ "$(stat -c %i "$S2/blobs/aa/one")" = "$(stat -c %i "$S/blobs/aa/one")" ] \
  && [ "$(stat -c %i "$S2/paste-blobs/p1")" = "$(stat -c %i "$S/paste-blobs/p1")" ] \
  && ok "second run: new blob copied, unchanged files hard-linked to the previous snapshot" \
  || { bad "second run: exit $rc, or no hard links to the previous snapshot"; show "$F/log"; }

# 2b. A missing blobs/ or paste-blobs/ (an old data dir): empty directories in the snapshot.
fixture b-missing
rm -rf "$D/paste-blobs"
run_backup
S=$(snaps | tail -n 1)
[ "$rc" = 3 ] && [ -d "$S/paste-blobs" ] && [ -z "$(ls -A "$S/paste-blobs")" ] && [ -f "$S/blobs/aa/one" ] \
  && ok "no paste-blobs/: snapshot has an empty one" || { bad "no paste-blobs/: exit $rc"; show "$F/log"; }

# 2c/2d. blobs (paste-blobs) is a symlink to a directory outside the data dir.
for sub in blobs paste-blobs; do
  fixture "b-link-$sub"
  rm -rf "${D:?}/$sub"; ln -s "$F/victim" "$D/$sub"
  run_backup
  [ "$rc" = 1 ] && ok "$sub -> outside dir: backup refused (exit 1)" || { bad "$sub -> outside dir: exit $rc"; show "$F/log"; }
  grep -q "password-vault/$sub is a symlink" "$F/log" && ok "$sub -> outside dir: message names the symlink" \
    || { bad "$sub -> outside dir: no clear message"; show "$F/log"; }
  leaked && bad "$sub -> outside dir: the target's file is in the backup: $(find "$DEST" -name id_dummy | head -n 1)" \
    || ok "$sub -> outside dir: none of the target's files reached the backup"
  [ -z "$(snaps)" ] && ok "$sub -> outside dir: no snapshot was kept" || bad "$sub -> outside dir: a snapshot was kept"
  [ "$(mode "$F/victim")" = 755 ] && [ "$(mode "$F/victim/id_dummy")" = 600 ] \
    && ok "$sub -> outside dir: target untouched" || bad "$sub -> outside dir: target changed"
done

# 2e/2f. The symlink appears after backup.sh's check, just before rsync reads the name.
for sub in blobs paste-blobs; do
  fixture "b-swap-$sub"
  SWAP_NAME=$D/$sub SWAP_TO=$F/victim run_backup
  [ -L "$D/$sub" ] || bad "$sub swapped late: the test's rsync wrapper did not swap (test bug)"
  [ "$rc" = 1 ] && grep -q "password-vault/$sub was replaced during the backup" "$F/log" \
    && ok "$sub swapped after the check: backup refused (exit 1) with a message" \
    || { bad "$sub swapped after the check: exit $rc"; show "$F/log"; }
  leaked && bad "$sub swapped after the check: the target's file is in the backup" \
    || ok "$sub swapped after the check: none of the target's files reached the backup"
  [ -z "$(snaps)" ] && ok "$sub swapped after the check: no snapshot was kept" || bad "$sub swapped late: a snapshot was kept"
done

# 2g. A regular file under the name.
fixture b-file
rm -rf "$D/blobs"; echo x > "$D/blobs"
run_backup
[ "$rc" = 1 ] && grep -q 'password-vault/blobs is not a directory' "$F/log" && [ -z "$(snaps)" ] \
  && ok "blobs is a file: backup refused" || { bad "blobs is a file: exit $rc"; show "$F/log"; }

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" = 0 ]
