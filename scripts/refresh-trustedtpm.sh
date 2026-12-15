#!/usr/bin/env bash
# Refreshes the TPM EK roots vendored in crates/pvault-server/src/attest/tpm_roots/ from Microsoft's
# TrustedTpm.cab (crypto §26.11: "Authenticode verified when vendored"). Rerunnable, no root.
#
#   bash scripts/refresh-trustedtpm.sh            # download, verify, compare with the vendored set
#   bash scripts/refresh-trustedtpm.sh --apply    # ... and replace the vendored set
#   bash scripts/refresh-trustedtpm.sh --cab FILE # use a cab already downloaded
#
# Needs osslsigncode, cabextract, openssl, curl, python3. Without root they can be unpacked
# user-locally (Debian):
#   mkdir -p T && cd T && apt-get download osslsigncode cabextract libmspack0t64 \
#     && for d in *.deb; do dpkg -x "$d" root; done
#   export PATH=$PWD/root/usr/bin:$PATH LD_LIBRARY_PATH=$PWD/root/usr/lib/x86_64-linux-gnu
#
# The Authenticode check trusts only two Microsoft roots, fetched from microsoft.com and pinned by
# SHA-256 below (Debian's store has neither): Microsoft Root Certificate Authority 2011 (code
# signing) and 2010 (time-stamping). The issuing CAs' CRLs are fetched over HTTPS and passed in
# (osslsigncode's own fetch uses the http:// URLs, which Microsoft answers with the wrong type).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="$here/crates/pvault-server/src/attest/tpm_roots"
apply=0
cab=""
while [ $# -gt 0 ]; do
    case "$1" in
        --apply) apply=1 ;;
        --cab) cab="$2"; shift ;;
        *) echo "usage: $0 [--apply] [--cab FILE]" >&2; exit 2 ;;
    esac
    shift
done
for t in osslsigncode cabextract openssl curl python3 sha256sum; do
    command -v "$t" >/dev/null || { echo "missing: $t (see the header of this script)" >&2; exit 2; }
done
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

ROOT2011_SHA256=847df6a78497943f27fc72eb93f9a637320a02b561d0a91b09e87a7807ed7c61
ROOT2010_SHA256=df545bf919a2439c36983b54cdfc903dfa4f37d3996d8d84b4c31eec6f3c163e
fetch_pinned() { # url sha256 out.pem
    curl -fsSL -o "$work/r.der" "$1"
    local got
    got=$(sha256sum "$work/r.der" | cut -d' ' -f1)
    [ "$got" = "$2" ] || { echo "pinned root mismatch for $1: $got" >&2; exit 1; }
    openssl x509 -inform DER -in "$work/r.der" -out "$3"
}
fetch_pinned "http://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt" "$ROOT2011_SHA256" "$work/root2011.pem"
fetch_pinned "http://www.microsoft.com/pki/certs/MicRooCerAut_2010-06-23.crt" "$ROOT2010_SHA256" "$work/root2010.pem"

if [ -z "$cab" ]; then
    cab="$work/TrustedTpm.cab"
    curl -fsSL -o "$cab" "https://go.microsoft.com/fwlink/?linkid=2097925"
fi
cabsha=$(sha256sum "$cab" | cut -d' ' -f1)
echo "cab sha256: $cabsha"

# The CRLs of the signing and time-stamping CAs, from the cab's own signature (verbose listing).
crl_args=()
mapfile -t cdps < <(osslsigncode verify -in "$cab" -CAfile "$work/root2011.pem" \
    -TSA-CAfile "$work/root2010.pem" -verbose 2>&1 \
    | grep -oE 'https?://www\.microsoft\.com/pkiops/crl/[^ ]+\.crl' | sort -u || true)
[ "${#cdps[@]}" -gt 0 ] || { echo "no CRL URLs found in the signature" >&2; exit 1; }
i=0
for u in "${cdps[@]}"; do
    u="https://${u#*://}"
    if curl -fsSL -o "$work/c$i.crl" "$u"; then
        openssl crl -inform DER -in "$work/c$i.crl" -out "$work/c$i.pem"
        case "$u" in
            *Time-Stamp*) crl_args+=(-TSA-CRLfile "$work/c$i.pem") ;;
            *) crl_args+=(-CRLfile "$work/c$i.pem") ;;
        esac
    fi
    i=$((i + 1))
done
out="$(osslsigncode verify -in "$cab" -CAfile "$work/root2011.pem" -TSA-CAfile "$work/root2010.pem" "${crl_args[@]}" 2>&1 || true)"
echo "$out" | grep -E "Signer|Subject|Timestamp time|verification|Succeeded|Failed" | sed 's/^/  /'
echo "$out" | grep -q "^Signature verification: ok" || { echo "Authenticode: FAILED" >&2; exit 1; }
echo "$out" | grep -q "^Timestamp Server Signature verification: ok" || { echo "timestamp: FAILED" >&2; exit 1; }
echo "$out" | grep -q "^Succeeded" || { echo "Authenticode: FAILED" >&2; exit 1; }
signer=$(echo "$out" | grep -m1 -A1 "Signer #0" | grep -oE "CN=[^/]+" | head -1)
ts=$(echo "$out" | grep -m1 "Timestamp time" | sed 's/.*Timestamp time: //')
echo "Authenticode: OK"

mkdir "$work/x"
cabextract -q -d "$work/x" "$cab" 2>/dev/null
note="Authenticode verified $(date -u +%Y-%m-%d) with osslsigncode: signer ${signer:-?} (Microsoft Code Signing PCA 2024 → Microsoft Root Certificate Authority 2011, SHA-256 \`$ROOT2011_SHA256\`), time stamp $ts (Microsoft Time-Stamp PCA 2010 → Root Certificate Authority 2010, \`$ROOT2010_SHA256\`), CRLs checked."
python3 -I "$here/scripts/lib/tpm_roots_gen.py" "$work/x" "$dest/AMD/RootCA/AMDTPM-from-amd.der" "$cabsha" "$work/out" "$note"
changed=0
diff -q <(cd "$work/out" && find . -name '*.der' -exec sha256sum {} + | sort -k2) \
        <(cd "$dest" && find . -name '*.der' -exec sha256sum {} + | sort -k2) >/dev/null || changed=1
if [ "$changed" = 0 ]; then
    echo "certificates: unchanged from the vendored set"
else
    echo "certificates: CHANGED"
    diff <(cd "$work/out" && find . -name '*.der' | sort) <(cd "$dest" && find . -name '*.der' | sort) || true
fi
if [ "$apply" = 1 ]; then
    find "$dest" -mindepth 1 -maxdepth 1 -type d -exec rm -rf {} +
    cp -r "$work/out/." "$dest/"
    echo "applied to $dest (README.md and list.rs regenerated); run the server tests"
fi
