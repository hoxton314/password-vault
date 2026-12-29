#!/bin/bash
# Called over SSH from push.sh with a fully uploaded snapshot.
set -euo pipefail
umask 077
root=$HOME/pvault-dev/push
label=dev.pvault.personal
domain=gui/$(id -u)
plist=$HOME/Library/LaunchAgents/$label.plist
snapshot=$PWD
cd "$root"
mkdir activating || { echo "Another push is active"; exit 1; }
trap 'rmdir activating' EXIT
if grep -q 'state = running' < <(launchctl print "$domain/$label" 2>/dev/null); then
    echo "Build already running"; exit 1
fi
launchctl bootout "$domain/$label" 2>/dev/null || true
# Retain a single previous snapshot for rollback.
rm -rf "$root/previous"
if [[ -d src ]]; then mv src previous; fi
mv "$snapshot" src
printf '%s\n' "$@" > devices
rm -f result
: > agent.log
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>/bin/bash</string><string>$root/src/apps/ios/scripts/personal.sh</string></array>
<key>RunAtLoad</key><true/>
<key>StartInterval</key><integer>3600</integer>
<key>StandardOutPath</key><string>$root/agent.log</string>
<key>StandardErrorPath</key><string>$root/agent.log</string>
</dict></plist>
PLIST
launchctl bootstrap "$domain" "$plist"
for ((i=0;i<1800;i++)); do
    if [[ -s result ]]; then tail -25 agent.log; exit "$(cat result)"; fi
    sleep 2
done
tail -25 agent.log
exit 1
