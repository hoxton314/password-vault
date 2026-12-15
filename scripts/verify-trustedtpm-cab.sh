#!/usr/bin/env bash
# Verifies Microsoft's TrustedTpm.cab (Authenticode, pinned Microsoft roots, CRLs) and that the
# certificates vendored in crates/pvault-server/src/attest/tpm_roots/ are exactly the cab's (plus AMD's
# AMDTPM root, which isn't in the cab). Changes nothing. Same tools as scripts/refresh-trustedtpm.sh;
# use that script with --apply to update the vendored set.
#
#   bash scripts/verify-trustedtpm-cab.sh [TrustedTpm.cab]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if [ $# -gt 0 ]; then
    exec bash "$here/refresh-trustedtpm.sh" --cab "$1"
fi
exec bash "$here/refresh-trustedtpm.sh"
