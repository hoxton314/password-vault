#!/bin/sh
# Empties the directories given as arguments and prints the free space before and after. For CI jobs
# whose build needs more disk than a hosted runner has free (about 14 GB): the job mounts the runner's
# preinstalled SDKs that it doesn't use (container `volumes:`) and passes the mount points here.
# A mount point stays (it is a mount); only what is in it goes. A missing directory is skipped.
#
# CI only: it deletes whatever it is pointed at.
set -eu

if [ "${CI:-}" != true ] && [ -z "${GITHUB_ACTIONS:-}" ]; then
    echo "free-disk.sh is for CI jobs only (it deletes the directories it is given)" >&2
    exit 2
fi

df -h /
for d in "$@"; do
    [ -d "$d" ] || continue
    echo "emptying $d"
    find "$d" -mindepth 1 -delete
done
df -h /
