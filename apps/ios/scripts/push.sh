#!/usr/bin/env bash
# Push a snapshot to a Mac already configured for hoxc-apple.
set -euo pipefail
cd "$(dirname "$0")/../../.."
host=${1:?usage: push.sh ssh-host [iphone|ipad ...]}
shift
if (($# == 0)); then set -- iphone ipad; fi
for device; do
    case "$device" in iphone|ipad) ;; *) echo "Unknown device: $device" >&2; exit 2;; esac
done
profile=${PVAULT_PROFILE:-deploy/profile.env}
for key in SERVER_HOST SERVER_IPV4 SERVER_IPV6 APP_ID; do
    grep -Eq "^PVAULT_$key=[A-Za-z0-9_.:-]+$" "$profile" || exit 2
done
if grep -Eq '=(vault.example.com|org.example.pvault)$' "$profile"; then exit 2; fi
commit=$(git rev-parse --short=12 HEAD)
if [[ -n $(git status --porcelain -- apps/ios crates Cargo.toml Cargo.lock rust-toolchain.toml) ]]; then commit+=-dirty; fi
remote() { ssh -o BatchMode=yes "$host" "$@"; }
stage=$(remote 'umask 077; mkdir -p ~/pvault-dev/push && cd ~/pvault-dev/push && mktemp -d incoming.XXXXXXXX')
[[ $stage =~ ^incoming\.[a-zA-Z0-9]+$ ]] || exit 1
dir="pvault-dev/push/$stage"
{ git ls-files -z -- Cargo.toml Cargo.lock rust-toolchain.toml apps/ios crates; git ls-files -z --others --exclude-standard -- apps/ios/scripts/{activate.sh,personal.rb,personal.sh,push.sh}; } |
    tar --null -T - -cf - | remote "cd $dir && tar xf -"
remote "umask 077; cd $dir && mkdir -p deploy && cat > deploy/profile.env" < "$profile"
remote "cd $dir && echo $commit > revision && bash apps/ios/scripts/activate.sh $*"
