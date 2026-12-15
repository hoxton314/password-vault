#!/usr/bin/env bash
# Gives a Linux user access to the TPM so Password Vault can keep its device key there (crypto §8.1)
# and offer quick unlock (§8.3). D74 enrol guard (owner decision 2026-11-24): when /dev/tpmrm0
# exists but the user can't open it, `pvault enrol` / sign-up / recovery refuse and point here.
#
# Run as root, for the user who runs pvault (default: the one who called sudo). Rerunnable; prints
# its rollback. Reads nothing under ~/.local/share/pvault and changes nothing there.
#
#   sudo bash scripts/linux-tpm-access.sh [user]
#   sudo bash scripts/linux-tpm-access.sh --rollback [user]
#
# What it does:
# - Checks that /dev/tpmrm0 (the kernel's TPM resource manager) exists and is a character device
#   whose group can read and write it. Distribution packages (tpm2-tss) ship the udev rule that
#   makes it root:tss 0660; this script doesn't write udev rules. If the device belongs to another
#   group or the group can't read and write it, it stops and says so.
# - Adds the user to that group (usually `tss`). Nothing else.
# Afterwards: reboot (a group change reaches new logins only, and the `systemctl --user` manager
# keeps its old groups until every session of the user ends, which with linger on means never; a
# reboot, or `loginctl terminate-user <user>` from another account, does it), then check
# `pvault status`. `--rollback` removes the user from the group even if they were in it before this
# script ran (it doesn't remember that). An already enrolled device
# with a software key then moves to the TPM with `pvault device upgrade-key` (D74).
set -euo pipefail

DEV=/dev/tpmrm0
ROLLBACK=0
if [ "${1:-}" = "--rollback" ]; then
    ROLLBACK=1
    shift
fi
USER_NAME=${1:-${SUDO_USER:-}}

die() {
    echo "linux-tpm-access: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || die "run as root (sudo bash $0 [user])"
[ -n "$USER_NAME" ] || die "name the user: sudo bash $0 <user>"
[ "$USER_NAME" != root ] || die "not for root: name the user who runs pvault"
id "$USER_NAME" >/dev/null 2>&1 || die "no such user: $USER_NAME"

[ -e "$DEV" ] || die "$DEV doesn't exist: no TPM 2.0 (or it is off in the firmware). Nothing to do."
[ -c "$DEV" ] || die "$DEV isn't a character device"

GROUP=$(stat -c %G "$DEV")
MODE=$(stat -c %a "$DEV")
GROUP_BITS=$(( (8#$MODE >> 3) & 7 ))

if [ "$ROLLBACK" -eq 1 ]; then
    if id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx "$GROUP"; then
        gpasswd -d "$USER_NAME" "$GROUP"
        echo "Removed $USER_NAME from group $GROUP (takes effect at the next login)."
    else
        echo "$USER_NAME isn't in group $GROUP: nothing to undo."
    fi
    exit 0
fi

[ "$GROUP" != root ] || die "$DEV belongs to group root (mode $MODE): the udev rule from tpm2-tss \
(group tss, mode 0660) is missing. Install your distribution's tpm2-tss package, then run this again."
[ $(( GROUP_BITS & 6 )) -eq 6 ] || die "$DEV is group $GROUP but mode $MODE: the group can't read \
and write it. Fix the udev rule (tpm2-tss: group tss, mode 0660), then run this again."

if id -nG "$USER_NAME" | tr ' ' '\n' | grep -qx "$GROUP"; then
    echo "$USER_NAME is already in group $GROUP ($DEV is $GROUP, mode $MODE)."
else
    usermod -aG "$GROUP" "$USER_NAME"
    echo "Added $USER_NAME to group $GROUP ($DEV is $GROUP, mode $MODE)."
fi
cat <<EOF

Next, as $USER_NAME:
  1. Reboot (or, from another account, loginctl terminate-user $USER_NAME): the systemd user
     manager, which starts pvault-daemon, keeps its old groups until then (linger).
  2. pvault status    (a software-key device says "Quick unlock: not available …")
  3. pvault device upgrade-key    (only if this device enrolled with a software key)

Rollback: sudo bash $0 --rollback $USER_NAME
EOF
