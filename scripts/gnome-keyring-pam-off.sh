#!/usr/bin/env bash
# Stop SDDM's PAM stack from starting gnome-keyring at login (D73, docs/linux-keyring-switch.md §7.2).
#
# Arch/CachyOS sddm ships `pam_gnome_keyring.so` lines in /etc/pam.d/sddm-autologin and
# /etc/pam.d/sddm (`-session optional pam_gnome_keyring.so auto_start` starts
# `gnome-keyring-daemon --daemonize --login`). Masking the user units doesn't stop that. The
# PAM-started daemon only takes org.freedesktop.secrets if something sends it `--start` within
# 120 s (usually D-Bus activation, which runbook §3 already points at pvault), but it then waits in
# the name's queue and takes over whenever pvault-daemon stops. This script comments those lines out.
#
# Safe across upgrades: the files are in sddm's backup=() array, so pacman keeps the edit and
# writes a .pacnew when upstream changes them (check for one after sddm upgrades: rerun this).
# The leading `-` on those lines already means "skip if missing", so login can't break.
#
# Usage (as root):  sudo bash scripts/gnome-keyring-pam-off.sh            apply (rerunnable)
#                   sudo bash scripts/gnome-keyring-pam-off.sh --revert   put the lines back
#                   bash scripts/gnome-keyring-pam-off.sh --check         show the state (no root)
set -euo pipefail

FILES=(/etc/pam.d/sddm-autologin /etc/pam.d/sddm)
MARK='# pvault D73 (gnome-keyring-pam-off.sh): '
BACKUP_ROOT=/root/pvault-gnome-keyring-pam
# An active pam_gnome_keyring line: optional leading "-", any type, any control (a word or a
# [bracketed] list, which may hold spaces), the module by name or by absolute path.
ACTIVE_RE='^[[:space:]]*-?(auth|account|password|session)[[:space:]]+(\[[^]]*\]|[^[:space:]]+)[[:space:]]+([^[:space:]]*/)?pam_gnome_keyring\.so'
export ACTIVE_RE MARK

mode=apply
case "${1:-}" in
  "") ;;
  --revert) mode=revert ;;
  --check) mode=check ;;
  *) echo "usage: $0 [--revert|--check]" >&2; exit 2 ;;
esac

check() {
  local f
  for f in "${FILES[@]}"; do
    [[ -f $f ]] || { echo "$f: missing (nothing to do)"; continue; }
    local active marked
    active=$(grep -cE "$ACTIVE_RE" "$f" || true)
    marked=$(grep -cF "$MARK" "$f" || true)
    echo "$f: $active active pam_gnome_keyring line(s), $marked commented out by this script"
    [[ -f $f.pacnew ]] && echo "  ⚠ $f.pacnew exists: merge it, then rerun this script"
  done
  local others
  others=$(grep -lE "$ACTIVE_RE" /etc/pam.d/* 2>/dev/null | grep -vxF -e "${FILES[0]}" -e "${FILES[1]}" || true)
  if [[ -n $others ]]; then
    echo "⚠ other PAM files still load pam_gnome_keyring (not changed by this script):"
    sed 's/^/  /' <<<"$others"
  fi
  if grep -qE '^[[:space:]]*-?session[[:space:]].*pam_kwallet' "${FILES[@]}" 2>/dev/null; then
    echo "note: pam_kwallet5 lines are left alone; on Plasma check that kwallet doesn't own org.freedesktop.secrets"
  fi
}

if [[ $mode == check ]]; then
  check
  exit 0
fi

[[ $EUID -eq 0 ]] || { echo "run as root (sudo bash $0 ${1:-})" >&2; exit 1; }

stamp=$(date +%Y%m%d-%H%M%S-%N)
backup_dir=$BACKUP_ROOT/$stamp
changed=0
tmp=
# A failure between mktemp and mv must not leave a stray file in /etc/pam.d.
trap 'if [[ -n $tmp ]]; then rm -f "$tmp"; fi' EXIT
for f in "${FILES[@]}"; do
  [[ -f $f ]] || continue
  tmp=$(mktemp "$f.pvault.XXXXXX")
  if [[ $mode == apply ]]; then
    # Prefix each active line with the marker (a marked line no longer matches, so reruns are no-ops).
    # ENVIRON, not -v: awk would interpret the backslashes of the regex.
    awk '$0 ~ ENVIRON["ACTIVE_RE"] { print ENVIRON["MARK"] $0; next } { print }' "$f" >"$tmp"
  else
    awk 'index($0, ENVIRON["MARK"]) == 1 { print substr($0, length(ENVIRON["MARK"]) + 1); next } { print }' "$f" >"$tmp"
  fi
  if cmp -s "$f" "$tmp"; then
    rm -f "$tmp"
    tmp=
    continue
  fi
  mkdir -p "$backup_dir"
  chmod 700 "$BACKUP_ROOT" "$backup_dir"
  cp -a "$f" "$backup_dir/"
  chmod --reference="$f" "$tmp"
  chown --reference="$f" "$tmp"
  mv "$tmp" "$f"
  tmp=
  echo "$mode: $f (backup in $backup_dir)"
  changed=1
done
[[ $changed -eq 1 ]] || echo "$mode: nothing to change"
check
if [[ $changed -eq 1 ]]; then
  echo
  echo "Rollback: sudo bash $0 $([[ $mode == apply ]] && echo --revert)"
  echo "          (or copy the files back from $backup_dir)"
  echo "Takes effect at the next login. Verify then (runbook §7.2):"
  echo "  busctl --user status org.freedesktop.secrets      # pvault-daemon"
  echo "  pgrep -a gnome-keyring                            # nothing"
fi
