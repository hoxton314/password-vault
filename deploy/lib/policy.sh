# shellcheck shell=bash
# The install policy for deploy/setup.sh (docs/spec/install-policy.md; PLAN D75): presets, the
# option table, reading and writing /etc/password-vault/policy.toml (the server part, kind S) and the
# PVAULT_POLICY_* lines of the deployment profile (the client part, kind C), the warning summary
# (deploy/policy-warnings.txt) and the interactive questions. Sourced by setup.sh; pure bash + awk.
#
# The server's own checker (`pvault-admin policy check`, the server's parser) has the last word on
# the server part; the client build (crates/pvault-core/build.rs) has it on the client part. The
# checks here mirror their ranges so that mistakes show up before anything is written.

# ------------------------------------------------------------------------------------------------
# The option table (install-policy.md §3). One row per key:
#   section|key|type|argument|strict|balanced|relaxed|label
# Types: int lo,hi | dur lo,hi (durations as the profile writes them: 30s 15m 24h 14d) |
#   durnever lo,hi (a duration or "never") | enum a/b/c | bool | fixed (only that value) |
#   kdf (<MiB>,<t>) | url | logins | cidrs | pkg | digests.
# Keys with a dot are server keys (policy.toml); PVAULT_POLICY_* keys are client anchors.
# Empty preset columns mean "not set" (lists, optional strings, without_mds).
# ------------------------------------------------------------------------------------------------
pol_table() {
  cat <<'EOF'
3.1|accounts.min_security_keys|int|0,5|2|1|0|Minimum security keys per account (1)
3.1|PVAULT_POLICY_ALLOW_KEYLESS|enum|yes/no|no|no|yes|Keyless mode allowed in client builds (1a)
3.1|webauthn.authenticators|enum|mds_l1/mds_l2/yubikey|mds_l1|mds_l1|mds_l1|Accepted security keys: FIDO certified L1+, L2+, or YubiKey only (2)
3.1|webauthn.mds_terms_accepted|bool||false|false|false|FIDO Metadata Legal Terms accepted (api.md §20.2)
3.1|webauthn.without_mds|enum|yubikey/refuse||||Without FIDO metadata: D58's YubiKey list, or refuse registrations (2b')
3.1|webauthn.mds_refresh|dur|1h,7d|24h|24h|24h|FIDO metadata refresh interval (2a)
3.1|webauthn.mds_block_compromised_existing|bool||false|false|false|Block registered keys whose model is later reported compromised (2b)
3.1|webauthn.mds_url|url||https://mds.fidoalliance.org/|https://mds.fidoalliance.org/|https://mds.fidoalliance.org/|FIDO metadata URL
3.1|accounts.signup|fixed||token|token|token|Sign-up mode (3)
3.1|devices.software_keys|enum|allow/refuse|allow|allow|allow|Software device keys on keyed accounts (4)
3.1|devices.max|int|0,100|0|0|0|Maximum enrolled devices, 0 = unlimited (5)
3.2|PVAULT_POLICY_MP_MIN_BITS|int|80,128|80|80|80|Minimum master-password strength, bits (7)
3.2|accounts.mp_max_age|dur|1h,30d|14d|30d|30d|Master-password re-entry interval, server ceiling (8)
3.2|PVAULT_POLICY_MP_MAX_AGE|dur|1h,30d|14d|30d|30d|Master-password re-entry interval, client ceiling (8a)
3.2|PVAULT_POLICY_PERSISTENT_QUICK_UNLOCK|enum|allow/forbid|allow|allow|allow|Per-device "no master password after reboot" opt-out (9)
3.2|kdf.new_account|fixed||64,3|64,3|64,3|Argon2id for new accounts, <MiB>,<t> (10)
3.2|PVAULT_POLICY_KDF_MIN|kdf||64,3|64,3|64,3|Argon2id floor in client builds, <MiB>,<t> (10)
3.3|stepup.validity|dur|1m,15m|5m|5m|15m|Step-up validity (15)
3.3|keyless.delay_default|dur|0s,14d|24h|24h|1h|Keyless delay, default for new keyless accounts (15a)
3.3|keyless.delay_min|dur|0s,24h|1h|1h|0s|Keyless delay, lowest value an account may choose (15b)
3.4|PVAULT_POLICY_APPROVAL|enum|touch/touch_or_biometric|touch|touch_or_biometric|touch_or_biometric|Approval factor for keyring / Secret Service / ssh-agent (11)
3.4|PVAULT_POLICY_KEYRING_UNTIL_REBOOT|enum|allow/forbid|allow|allow|allow|Keyring open until reboot (12)
3.4|PVAULT_POLICY_SSH_SESSION_CONFIRM|enum|allow/forbid|allow|allow|allow|ssh-agent "per session" confirm mode (13)
3.5|PVAULT_POLICY_QUICK_UNLOCK|enum|all/mobile_only/none|all|all|all|Quick unlock (16)
3.5|PVAULT_POLICY_PIN_MIN|int|4,12|4|4|4|Minimum quick-unlock PIN length (17; the platform floors 4 Linux / 6 Windows stay)
3.5|PVAULT_POLICY_PIN_TRIES|int|3,10|5|5|10|Wrong PINs before the quick-unlock record is wiped (18)
3.6|PVAULT_POLICY_IDLE_LOCK|dur|1m,24h|15m|15m|60m|Idle lock (19)
3.6|PVAULT_POLICY_CLIPBOARD_CLEAR|dur|5s,600s|30s|30s|120s|Clipboard clear (20)
3.6|PVAULT_POLICY_MOBILE_BG_LOCK|dur|0s,15m|60s|60s|5m|Mobile background lock (21)
3.6|sessions.web_max|dur|15m,24h|12h|12h|24h|Web viewer session (22)
3.6|PVAULT_POLICY_LOCK_ON_SCREEN_LOCK|enum|on/off|on|on|on|Lock on screen lock / suspend (23)
3.7|recovery.cooldown|dur|1h,14d|24h|12h|1h|Recovery cool-down (24)
3.7|recovery.claim_window|dur|24h,14d|72h|72h|72h|Claim window after the cool-down (25)
3.7|recovery.max_failures|int|1,10|3|3|10|Wrong recovery-key attempts per peer per 24 h (26)
3.8|rate_limits.profile|enum|normal/strict|normal|normal|normal|Failure thresholds (27)
3.8|alerts.channel|enum|pushover/none|pushover|pushover|pushover|Alert channel (28; ntfy and webhook are not available yet)
3.9|quotas.attachment_max|fixed||268435456|268435456|268435456|Attachment size limit, bytes (29)
3.9|quotas.account_bytes|fixed||10737418240|10737418240|10737418240|Account size limit, bytes (29)
3.9|quotas.items_per_vault|fixed||20000|20000|20000|Items per vault (29)
3.9|paste.max_lifetime|durnever|1d,3650d|366d|366d|366d|Maximum paste lifetime, or never; with a finite cap a paste that never expires is refused (30, D90)
3.9|vaults.trash_days_default|fixed||30|30|30|Trash retention for new vaults, days (31)
3.9|audit.retention|dur|90d,3650d|730d|730d|730d|Audit log retention (32)
3.10|features.web_viewer|bool||true|true|true|Web viewer (34)
3.10|features.hibp|bool||true|true|true|Breach check through the server (35)
3.10|features.paste|bool||true|true|true|Paste / clipboard sync, server (36)
3.10|PVAULT_POLICY_PASTE|enum|on/off|on|on|on|Paste / clipboard sync, client builds (36)
3.10|PVAULT_POLICY_SSH_AGENT|enum|on/off|on|on|on|ssh-agent (37)
3.10|PVAULT_POLICY_PASSKEYS|enum|on/off|on|on|on|Passkey provider (38)
3.10|PVAULT_POLICY_FILL_CARDS_IDS|enum|on/off|on|on|on|Autofill of cards and identities (39)
3.11|gate.mode|enum|tailscale/none|tailscale|tailscale|tailscale|Gate mode (40; api.md §21)
3.11|gate.tailscale.logins|logins||||| Allowed Tailscale logins, empty = PVAULT_OWNER_LOGIN (40a)
3.11|gate.sources|cidrs||||| Source allowlist for gate none, CIDRs, empty = any source (40b)
3.11|sessions.peer_binding|enum|node/exact/prefix/off|node|node|node|Session binding to the peer (40c)
att|attestation.android_package|pkg||||| Android app package name for Key Attestation (crypto §26.11)
att|attestation.android_cert_sha256|digests||||| SHA-256 of the Android app's release signing certificates
att|attestation.apple_development|bool||false|false|false|Accept App Attest development environments
EOF
}

# The server keys in policy.toml file order (sections as in crates/pvault-server/src/policy/mod.rs).
POL_S_ORDER="accounts.min_security_keys accounts.signup accounts.mp_max_age webauthn.authenticators
webauthn.without_mds webauthn.mds_refresh webauthn.mds_block_compromised_existing
webauthn.mds_terms_accepted webauthn.mds_url devices.software_keys devices.max kdf.new_account
stepup.validity keyless.delay_default keyless.delay_min sessions.peer_binding sessions.web_max
recovery.cooldown recovery.claim_window recovery.max_failures rate_limits.profile alerts.channel
quotas.attachment_max quotas.account_bytes quotas.items_per_vault paste.max_lifetime
vaults.trash_days_default audit.retention features.web_viewer features.hibp features.paste gate.mode
gate.sources gate.tailscale.logins attestation.apple_development attestation.android_package
attestation.android_cert_sha256"
# Keys a preset doesn't define (network, MDS, attestation): changing them keeps the preset name.
POL_NOT_PRESET="webauthn.mds_terms_accepted webauthn.without_mds webauthn.mds_url gate.mode
gate.tailscale.logins gate.sources sessions.peer_binding attestation.android_package
attestation.android_cert_sha256 attestation.apple_development"

declare -A T_SEC T_TYPE T_ARG T_STRICT T_BAL T_REL T_LABEL
T_KEYS=()
while IFS='|' read -r sec key type arg strict bal rel label; do
  [ -n "$key" ] || continue
  T_SEC[$key]=$sec; T_TYPE[$key]=$type; T_ARG[$key]=$arg
  T_STRICT[$key]=$strict; T_BAL[$key]=$bal; T_REL[$key]=$rel; T_LABEL[$key]=${label# }
  T_KEYS+=("$key")
done < <(pol_table)

# P: the policy being worked on (values as written; lists space-separated). EXPLICIT: keys set by
# the input rather than by the preset. PROF: profile keys the warnings look at (read-only here).
declare -A P EXPLICIT PROF
POL_ERR=""

pol_is_client() { [[ $1 == PVAULT_POLICY_* ]]; }
pol_client_keys() { local k; for k in "${T_KEYS[@]}"; do pol_is_client "$k" && echo "$k"; done; return 0; }
pol_server_keys() { local k; for k in "${T_KEYS[@]}"; do pol_is_client "$k" || echo "$k"; done; }

# pol_secs VALUE: a profile-syntax duration in seconds (empty output if malformed).
pol_secs() {
  [[ $1 =~ ^(0|[1-9][0-9]{0,8})([smhd])$ ]] || return 1
  local n=$((10#${BASH_REMATCH[1]}))
  case ${BASH_REMATCH[2]} in s) echo "$n" ;; m) echo $((n * 60)) ;; h) echo $((n * 3600)) ;; d) echo $((n * 86400)) ;; esac
}
# pol_human SECONDS: the largest exact unit (as the server prints durations).
pol_human() {
  local s=$1
  if [ "$s" -ne 0 ] && [ $((s % 86400)) -eq 0 ]; then echo "$((s / 86400))d"
  elif [ "$s" -ne 0 ] && [ $((s % 3600)) -eq 0 ]; then echo "$((s / 3600))h"
  elif [ "$s" -ne 0 ] && [ $((s % 60)) -eq 0 ]; then echo "$((s / 60))m"
  else echo "${s}s"; fi
}

# pol_check KEY VALUE: 0 if VALUE is valid for KEY, else sets POL_ERR ("KEY: what is wrong").
pol_check() {
  local k=$1 v=$2 t=${T_TYPE[$1]:-} a=${T_ARG[$1]:-} lo hi s x n
  POL_ERR=""
  [ -n "$t" ] || { POL_ERR="$k: unknown key"; return 1; }
  case $t in
    int)
      lo=${a%,*}; hi=${a#*,}
      [[ $v =~ ^(0|[1-9][0-9]{0,11})$ ]] && n=$((10#$v)) && [ "$n" -ge "$lo" ] && [ "$n" -le "$hi" ] \
        || { POL_ERR="$k: an integer $lo..$hi without leading zeros (got '$v')"; return 1; } ;;
    dur|durnever)
      [ "$t" = durnever ] && [ "$v" = never ] && return 0
      lo=$(pol_secs "${a%,*}"); hi=$(pol_secs "${a#*,}")
      s=$(pol_secs "$v") && [ "$s" -ge "$lo" ] && [ "$s" -le "$hi" ] \
        || { POL_ERR="$k: a duration ${a%,*}..${a#*,} written like 30s, 15m, 24h, 14d$([ "$t" != durnever ] || echo ', or never') (got '$v')"; return 1; } ;;
    enum)
      n=0
      for x in ${a//\// }; do [ "$v" != "$x" ] || n=1; done
      [ "$n" = 1 ] || { POL_ERR="$k: one of ${a//\// } (got '$v')"; return 1; } ;;
    bool)
      [[ $v == true || $v == false ]] || { POL_ERR="$k: true or false (got '$v')"; return 1; } ;;
    fixed)
      [ "$v" = "${T_STRICT[$k]}" ] || { POL_ERR="$k: only ${T_STRICT[$k]} is supported in this version (got '$v')"; return 1; } ;;
    kdf)
      [[ $v =~ ^(64|128|256),([3-9]|10)$ ]] \
        || { POL_ERR="$k: <MiB>,<t> with MiB 64, 128 or 256 and t 3..10 (got '$v')"; return 1; } ;;
    url)
      [[ $v == https://* && ${#v} -le 512 && $v != *[[:space:]\"\'\\]* ]] \
        || { POL_ERR="$k: an https:// URL without spaces, quotes or backslashes"; return 1; } ;;
    pkg)
      [ -z "$v" ] && return 0
      [[ $v =~ ^[A-Za-z0-9._]{3,255}$ && $v == *.* ]] || { POL_ERR="$k: a package name such as org.example.pvault (got '$v')"; return 1; } ;;
    logins)
      n=0
      for x in $v; do
        n=$((n + 1)); [[ ${#x} -le 256 && $x != *[\"\'\\]* ]] || { POL_ERR="$k: logins of at most 256 characters"; return 1; }
      done
      [ "$n" -le 16 ] || { POL_ERR="$k: at most 16 logins"; return 1; } ;;
    cidrs)
      n=0
      for x in $v; do
        n=$((n + 1)); pol_cidr_ok "$x" || { POL_ERR="$k: CIDRs such as 10.0.0.0/24 with the host bits zero (got '$x')"; return 1; }
      done
      [ "$n" -le 256 ] || { POL_ERR="$k: at most 256 entries"; return 1; } ;;
    digests)
      for x in $v; do
        x=${x//:/}
        [[ $x =~ ^[0-9A-Fa-f]{64}$ ]] || { POL_ERR="$k: SHA-256 digests, 64 hex digits (colons allowed)"; return 1; }
      done ;;
    *) POL_ERR="$k: unknown type $t"; return 1 ;;
  esac
  return 0
}

# pol_cidr_ok CIDR: IPv4 a.b.c.d[/n] with the host bits zero; IPv6 x:…[/n] syntax only (the
# server's checker verifies the IPv6 host bits).
pol_cidr_ok() {
  local c=$1 ip len o1 o2 o3 o4 v
  ip=${c%/*}; len=""; [[ $c == */* ]] && len=${c##*/}
  if [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    o1=${BASH_REMATCH[1]}; o2=${BASH_REMATCH[2]}; o3=${BASH_REMATCH[3]}; o4=${BASH_REMATCH[4]}
    for v in "$o1" "$o2" "$o3" "$o4"; do [ "$((10#$v))" -le 255 ] || return 1; done
    [ -n "$len" ] || len=32
    [[ $len =~ ^[0-9]{1,2}$ ]] && [ "$((10#$len))" -le 32 ] || return 1
    v=$(( (10#$o1 << 24) | (10#$o2 << 16) | (10#$o3 << 8) | 10#$o4 ))
    len=$((10#$len))
    [ "$len" -eq 32 ] || [ $(( v & ((1 << (32 - len)) - 1) )) -eq 0 ]
  elif [[ $ip =~ ^[0-9A-Fa-f:]+$ && $ip == *:* ]]; then
    [ -n "$len" ] || len=128
    [[ $len =~ ^[0-9]{1,3}$ ]] && [ "$((10#$len))" -le 128 ]
  else
    return 1
  fi
}

# pol_ip_bits ADDR[/LEN]: "4 <bits>" or "6 <bits>", the address's first LEN bits (all without /LEN)
# as a string of 0 and 1; returns 1 if it isn't an address. IPv6 "::" is expanded.
pol_ip_bits() {
  local c=$1 ip len="" g out="" i n left right parts=() lp=() rp=()
  ip=${c%/*}; [[ $c == */* ]] && len=$((10#${c##*/}))
  if [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    for g in "${BASH_REMATCH[@]:1}"; do
      n=$((10#$g)); [ "$n" -le 255 ] || return 1
      for ((i = 7; i >= 0; i--)); do out+=$(( (n >> i) & 1 )); done
    done
    echo "4 ${out:0:${len:-32}}"; return 0
  fi
  [[ $ip =~ ^[0-9A-Fa-f:]+$ && $ip == *:* ]] || return 1
  if [[ $ip == *::* ]]; then
    left=${ip%%::*}; right=${ip#*::}
    [[ $right != *::* ]] || return 1
    IFS=: read -r -a lp <<<"$left"; IFS=: read -r -a rp <<<"$right"
    parts=("${lp[@]}")
    for ((i = ${#lp[@]} + ${#rp[@]}; i < 8; i++)); do parts+=(0); done
    parts+=("${rp[@]}")
  else
    IFS=: read -r -a parts <<<"$ip"
  fi
  [ "${#parts[@]}" -eq 8 ] || return 1
  for g in "${parts[@]}"; do
    [[ $g =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
    n=$((16#$g))
    for ((i = 15; i >= 0; i--)); do out+=$(( (n >> i) & 1 )); done
  done
  echo "6 ${out:0:${len:-128}}"
}

# pol_covers PREFIX MAXLEN BITS…: whether the prefixes BITS… together cover every address that
# starts with PREFIX (a binary walk over the prefixes; at most MAXLEN deep).
pol_covers() {
  local p=$1 max=$2 b any=0; shift 2
  for b in "$@"; do [[ $p == "$b"* ]] && return 0; [[ $b == "$p"* ]] && any=1; done
  [ "$any" = 1 ] && [ "${#p}" -lt "$max" ] || return 1
  pol_covers "${p}0" "$max" "$@" && pol_covers "${p}1" "$max" "$@"
}

# pol_sources_open: 0 if gate.sources admits every source: empty, or the CIDRs together cover all of
# IPv4 or all of IPv6 (0.0.0.0/0, ::/0, 0.0.0.0/1 + 128.0.0.0/1, …).
pol_sources_open() {
  local x f b v4=() v6=()
  [ -n "${P[gate.sources]}" ] || return 0
  for x in ${P[gate.sources]}; do
    read -r f b < <(pol_ip_bits "$x") || continue
    if [ "$f" = 4 ]; then v4+=("$b"); else v6+=("$b"); fi
  done
  { [ "${#v4[@]}" -gt 0 ] && pol_covers "" 32 "${v4[@]}"; } || { [ "${#v6[@]}" -gt 0 ] && pol_covers "" 128 "${v6[@]}"; }
}

# pol_sources_has ADDR: 0 if one of gate.sources contains the address ADDR.
pol_sources_has() {
  local x f b af ab
  [ -n "$1" ] || return 1
  read -r af ab < <(pol_ip_bits "$1") || return 1
  for x in ${P[gate.sources]}; do
    read -r f b < <(pol_ip_bits "$x") || continue
    [ "$f" = "$af" ] && [[ $ab == "$b"* ]] && return 0
  done
  return 1
}

# pol_set KEY VALUE: validated assignment (returns 1 with POL_ERR set).
pol_set() { pol_check "$1" "$2" || return 1; P[$1]=$2; }

# pol_col PRESET KEY: the key's value in a preset.
pol_col() {
  case $1 in strict) printf '%s' "${T_STRICT[$2]}" ;; balanced) printf '%s' "${T_BAL[$2]}" ;; relaxed) printf '%s' "${T_REL[$2]}" ;; esac
}

# pol_preset NAME: every table key to the preset's value (install-policy.md §2).
pol_preset() {
  local k
  case $1 in strict|balanced|relaxed) ;;
    *) POL_ERR="preset: strict, balanced or relaxed (got '$1')"; return 1 ;; esac
  for k in "${T_KEYS[@]}"; do P[$k]=$(pol_col "$1" "$k"); done
  for k in "${!P[@]}"; do [[ $k == alerts.events.* ]] && unset "P[$k]"; done
  P[preset]=$1
  return 0
}

# pol_preset_of: the preset whose values P has (ignoring network, MDS and attestation), else custom.
pol_preset_of() {
  local name k ok skip=" ${POL_NOT_PRESET//$'\n'/ } "
  for name in strict balanced relaxed; do
    ok=1
    for k in "${T_KEYS[@]}"; do
      [[ $skip == *" $k "* ]] && continue
      [ "$(pol_norm "$k" "${P[$k]}")" = "$(pol_norm "$k" "$(pol_col "$name" "$k")")" ] || { ok=0; break; }
    done
    [ "$ok" = 1 ] && { echo "$name"; return; }
  done
  echo custom
}

# pol_norm KEY VALUE: a comparable form (durations in seconds, numbers without leading zeros).
pol_norm() {
  case ${T_TYPE[$1]:-} in
    dur|durnever) if [ "$2" = never ]; then echo never; else pol_secs "$2" || echo "$2"; fi ;;
    int) if [[ $2 =~ ^[0-9]+$ ]]; then echo $((10#$2)); else echo "$2"; fi ;;
    kdf) echo "${2// /}" ;;
    digests) local x out=""; for x in $2; do x=${x//:/}; out+="${x,,} "; done; echo "${out% }" ;;
    *) echo "$2" ;;
  esac
}

# ------------------------------------------------------------------------------------------------
# Reading files
# ------------------------------------------------------------------------------------------------

# pol_flat FILE: the TOML subset policy files use, flattened to "dotted.key<TAB>s:value" (scalars;
# strings unquoted) or "dotted.key<TAB>a:v1 v2" (arrays). Tables, dotted keys, "strings", 'literal
# strings', integers, true/false and arrays of those (also across lines) are supported; anything
# else (inline tables, arrays of tables, escapes, multi-line strings, duplicate keys) is refused
# with the line number.
pol_flat() {
  awk -v SQ="'" '
    function fail(m) { printf "%s:%d: %s\n", FILENAME, NR, m > "/dev/stderr"; failed = 1; exit 2 }
    function trim(s) { sub(/^[ \t\r]+/, "", s); sub(/[ \t\r]+$/, "", s); return s }
    function nocomment(s,   i, c, q, out) {
      q = ""; out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (q == "") { if (c == "#") break; if (c == "\"" || c == SQ) q = c }
        else if (c == q) q = ""
        out = out c
      }
      return out
    }
    # One scalar at the start of s: sets VAL; returns the rest.
    function scalar(s,   q, i) {
      s = trim(s); q = substr(s, 1, 1)
      if (q == "\"" || q == SQ) {
        if (substr(s, 1, 3) == q q q) fail("multi-line strings are not supported")
        i = index(substr(s, 2), q)
        if (i == 0) fail("unterminated string")
        VAL = substr(s, 2, i - 1)
        if (VAL ~ /[\\]/) fail("backslashes in strings are not supported")
        return substr(s, i + 2)
      }
      if (match(s, /^(true|false)/)) { VAL = substr(s, 1, RLENGTH); return substr(s, RLENGTH + 1) }
      if (match(s, /^[+]?[0-9][0-9_]*/)) {
        VAL = substr(s, 1, RLENGTH); gsub(/[_+]/, "", VAL); return substr(s, RLENGTH + 1)
      }
      if (substr(s, 1, 1) == "{") fail("inline tables are not supported")
      fail("unsupported value: use \"strings\", integers, true/false or [\"arrays\"]")
    }
    function emit(k, v) {
      if (k in seen) fail("duplicate key " k)
      seen[k] = 1; printf "%s\t%s\n", k, v
    }
    function array_done(s,   out, n, r) {
      out = ""; n = 0
      while (1) {
        s = trim(s)
        if (s == "") fail("unterminated array")
        if (substr(s, 1, 1) == "]") { r = trim(substr(s, 2)); if (r != "") fail("unexpected text after the array"); break }
        if (substr(s, 1, 1) == ",") { s = substr(s, 2); continue }
        s = scalar(s)
        if (VAL ~ /[ \t]/ || VAL == "") fail("array elements must be non-empty and without spaces")
        out = out (n++ ? " " : "") VAL
      }
      emit(AKEY, "a:" out)
    }
    {
      line = trim(nocomment($0))
      if (inarr) { abuf = abuf " " line; if (closes(abuf)) { inarr = 0; array_done(abuf) }; next }
      if (line == "") next
      if (substr(line, 1, 2) == "[[") fail("arrays of tables are not supported")
      if (substr(line, 1, 1) == "[") {
        if (line !~ /^\[[ \t]*[A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*[ \t]*\]$/) fail("bad table header")
        tbl = line; gsub(/[[]/, "", tbl); gsub(/[]]/, "", tbl); gsub(/[ \t]/, "", tbl)
        if (tbl in tables) fail("table [" tbl "] appears twice")
        tables[tbl] = 1
        next
      }
      eq = index(line, "=")
      if (eq == 0) fail("expected key = value")
      key = trim(substr(line, 1, eq - 1)); val = trim(substr(line, eq + 1))
      if (key !~ /^[A-Za-z0-9_-]+([.][A-Za-z0-9_-]+)*$/) fail("unsupported key " key)
      full = (tbl == "" ? key : tbl "." key)
      if (substr(val, 1, 1) == "[") {
        AKEY = full; abuf = substr(val, 2)
        if (closes(abuf)) array_done(abuf); else inarr = 1
        next
      }
      rest = scalar(val)
      if (trim(rest) != "") fail("unexpected text after the value")
      emit(full, "s:" VAL)
    }
    # Whether s holds a "]" outside quotes.
    function closes(s,   i, c, q) {
      q = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (q == "") { if (c == "]") return 1; if (c == "\"" || c == SQ) q = c }
        else if (c == q) q = ""
      }
      return 0
    }
    END { if (!failed && inarr) fail("unterminated array") }
  ' "$1"
}

# pol_type_ok KEY KIND: lists need an array, everything else a scalar.
pol_type_ok() {
  case ${T_TYPE[$1]} in
    logins|cidrs|digests) [ "$2" = a ] || { POL_ERR="$1: an array such as [\"…\"]"; return 1; } ;;
    *) [ "$2" = s ] || { POL_ERR="$1: a single value, not an array"; return 1; } ;;
  esac
}

# pol_take KEY "s:value"|"a:values": validated assignment of one flattened entry; marks it explicit.
pol_take() {
  local k=$1 kind=${2%%:*} v=${2#*:}
  if [[ $k == alerts.events.* ]]; then
    [ "$kind" = s ] && [[ ${k#alerts.events.} =~ ^[a-z0-9_]+$ ]] \
      && [[ $v == off || $v == normal || $v == high ]] \
      || { POL_ERR="$k: off, normal or high"; return 1; }
    P[$k]=$v; EXPLICIT[$k]=1; return 0
  fi
  [ -n "${T_TYPE[$k]:-}" ] || { POL_ERR="$k: unknown key"; return 1; }
  pol_type_ok "$k" "$kind" || return 1
  pol_set "$k" "$v" || return 1
  EXPLICIT[$k]=1
}

# pol_load_installed FILE: the server part from policy.toml ([policy] shape). Missing keys are Strict,
# as the server reads them. Returns 1 with POL_ERR set.
pol_load_installed() {
  local file=$1 flat k v
  pol_preset strict
  EXPLICIT=()
  flat=$(pol_flat "$file" 2>&1) || { POL_ERR="$flat"; return 1; }
  while IFS=$'\t' read -r k v; do
    [ -n "$k" ] || continue
    case $k in
      preset) [[ ${v#s:} =~ ^(strict|balanced|relaxed|custom)$ ]] || { POL_ERR="$file: preset: strict, balanced, relaxed or custom"; return 1; }
              P[preset]=${v#s:} ;;
      client_anchor_sha256) P[client_anchor_sha256]=${v#s:} ;;
      PVAULT_POLICY_*) POL_ERR="$file: $k: client keys belong in the deployment profile"; return 1 ;;
      *) pol_is_client "$k" && { POL_ERR="$file: $k: unknown key"; return 1; }
         pol_take "$k" "$v" || { POL_ERR="$file: $POL_ERR"; return 1; } ;;
    esac
  done <<<"$flat"
  # As the server reads it: gate none without sessions.peer_binding binds to the prefix.
  pol_fixups
  return 0
}

# pol_load_profile FILE: the client part from the profile's PVAULT_POLICY_* lines (missing = Strict,
# as crates/pvault-core/build.rs reads them), and the profile keys the warnings need.
pol_load_profile() {
  local file=$1 k v line
  for k in $(pol_client_keys); do P[$k]=${T_STRICT[$k]}; done
  if [ -r "$file" ]; then
    while IFS= read -r line; do
      [[ $line =~ ^[[:space:]]*(PVAULT_POLICY_[A-Z0-9_]*)=(.*)$ ]] || continue
      k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
      v=${v%"${v##*[![:space:]]}"}
      [ -n "${T_TYPE[$k]:-}" ] || { POL_ERR="$file: $k: unknown client policy key"; return 1; }
      pol_set "$k" "$v" || { POL_ERR="$file: $POL_ERR"; return 1; }
    done < "$file"
  fi
  return 0
}

# pol_load_input FILE: the --policy file: `preset`, a [server] table (policy.toml keys) and a
# [client] table (PVAULT_POLICY_* keys). Starts from the preset (default strict).
pol_load_input() {
  local file=$1 flat k v preset=strict
  flat=$(pol_flat "$file" 2>&1) || { POL_ERR="$flat"; return 1; }
  v=$(awk -F'\t' '$1 == "preset" { print $2 }' <<<"$flat")
  if [ -n "$v" ]; then
    [ "${v%%:*}" = s ] || { POL_ERR="$file: preset: a string"; return 1; }
    preset=${v#s:}
  fi
  pol_preset "$preset" || { POL_ERR="$file: $POL_ERR"; return 1; }
  EXPLICIT=()
  while IFS=$'\t' read -r k v; do
    [ -n "$k" ] || continue
    case $k in
      preset) ;;
      server.client_anchor_sha256|server.preset)
        POL_ERR="$file: $k: written by the installer, not an input"; return 1 ;;
      server.PVAULT_POLICY_*) POL_ERR="$file: ${k#server.}: belongs in [client]"; return 1 ;;
      server.*) pol_take "${k#server.}" "$v" || { POL_ERR="$file: [server] $POL_ERR"; return 1; } ;;
      client.PVAULT_POLICY_*)
        [ "${v%%:*}" = s ] || { POL_ERR="$file: ${k#client.}: a single value"; return 1; }
        pol_take "${k#client.}" "$v" || { POL_ERR="$file: [client] $POL_ERR"; return 1; } ;;
      client.*) POL_ERR="$file: $k: unknown client key (the keys are PVAULT_POLICY_*)"; return 1 ;;
      *) POL_ERR="$file: $k: unknown key (top level: preset, [server], [client])"; return 1 ;;
    esac
  done <<<"$flat"
  pol_fixups
  P[preset]=$(pol_preset_of)
  return 0
}

# pol_fixups: values that follow another one unless set explicitly.
pol_fixups() {
  if [ -z "${EXPLICIT[sessions.peer_binding]:-}" ]; then
    if [ "${P[gate.mode]}" = none ]; then
      [ "${P[sessions.peer_binding]}" = node ] && P[sessions.peer_binding]=prefix
    else
      P[sessions.peer_binding]=node
    fi
  fi
  return 0
}

# pol_cross: the rules between keys (the server's checker repeats them; api.md §21.1, install-policy
# §3.3, §3.8). Returns 1 with POL_ERR set.
pol_cross() {
  local k
  for k in "${T_KEYS[@]}"; do
    [ -n "${P[$k]}" ] || continue
    pol_check "$k" "${P[$k]}" || return 1
  done
  if [ "${P[gate.mode]}" = tailscale ]; then
    [ "${P[sessions.peer_binding]}" = node ] || { POL_ERR="sessions.peer_binding: gate tailscale binds sessions to the node (\"node\")"; return 1; }
    [ -z "${P[gate.sources]}" ] || { POL_ERR="gate.sources: only with gate.mode = none"; return 1; }
  else
    [ "${P[sessions.peer_binding]}" != node ] || { POL_ERR="sessions.peer_binding: exact, prefix or off with gate none"; return 1; }
    [ -z "${P[gate.tailscale.logins]}" ] || { POL_ERR="gate.tailscale.logins: only with gate.mode = tailscale"; return 1; }
  fi
  [ "$(pol_secs "${P[keyless.delay_default]}")" -ge "$(pol_secs "${P[keyless.delay_min]}")" ] \
    || { POL_ERR="keyless.delay_default: must not be below keyless.delay_min"; return 1; }
  if [ "${P[accounts.min_security_keys]}" = 0 ]; then
    if [ "${P[gate.mode]}" = none ] && pol_sources_open; then
      POL_ERR="accounts.min_security_keys: 0 is refused with gate.mode = none and a gate.sources that admits every address (empty, 0.0.0.0/0, ::/0, …; install-policy §3.8, D86)"; return 1
    fi
    [ "${P[alerts.channel]}" != none ] || { POL_ERR="accounts.min_security_keys: 0 is refused with alerts.channel = none (install-policy §3.8, D86)"; return 1; }
  fi
  for k in "${!P[@]}"; do
    [[ $k == alerts.events.* ]] || continue
    case ${k#alerts.events.} in
      recovery_started|recovery_claimed|recovery_finished|action_started|possible_clone|audit_chain_broken|mds_compromise|keyless_downgrade)
        [ "${P[$k]}" = high ] || { POL_ERR="$k: always on at high priority (install-policy §3.8)"; return 1; } ;;
    esac
  done
  return 0
}

# pol_need_without_mds HAS_BLOB: without_mds must be chosen while no verified FIDO metadata exists
# (api.md §20.2; the server refuses to start otherwise).
pol_need_without_mds() {
  [ "$1" = 1 ] && return 0
  [ -n "${P[webauthn.without_mds]}" ] && return 0
  POL_ERR="webauthn.without_mds: choose yubikey or refuse: this server has no verified FIDO metadata yet (api.md §20.2, D86)"
  return 1
}

# ------------------------------------------------------------------------------------------------
# Writing
# ------------------------------------------------------------------------------------------------

# pol_toml_value KEY: the value in TOML syntax.
pol_toml_value() {
  local k=$1 v=${P[$1]} x out=""
  case ${T_TYPE[$k]:-str} in
    int|bool) echo "$v" ;;
    fixed) if [[ $v =~ ^[0-9]+$ ]]; then echo "$v"; else echo "\"$v\""; fi ;;
    logins|cidrs|digests) for x in $v; do out+="\"$x\", "; done; echo "[${out%, }]" ;;
    *) echo "\"$v\"" ;;
  esac
}

# pol_render_toml: /etc/password-vault/policy.toml (the server part, every value resolved).
pol_render_toml() {
  local k sec cur="" ev
  cat <<EOF
# password-vault install policy, server part (docs/spec/install-policy.md §1, kind S). Written by
# deploy/setup.sh with every value resolved: a later change of a preset's definition never changes
# this server. Change it with \`setup.sh --interactive\`, or edit it and run setup.sh (which checks
# it with \`pvault-admin policy check\` and renders it into server.toml [policy]). The client part is
# in the deployment profile (PVAULT_POLICY_* lines).
preset = "${P[preset]}"
client_anchor_sha256 = "$(pol_anchor_sha256)"
EOF
  for k in $POL_S_ORDER; do
    # Empty = not set, except gate.sources (an empty list is a value of its own).
    [ -n "${P[$k]}" ] || [ "$k" = gate.sources ] || continue
    sec=${k%.*}
    if [ "$sec" != "$cur" ]; then
      if [ "$cur" = alerts ]; then
        for ev in $(printf '%s\n' "${!P[@]}" | grep '^alerts\.events\.' | sort); do
          [ "$cur" = alerts.events ] || { printf '\n[alerts.events]\n'; cur=alerts.events; }
          printf '%s = "%s"\n' "${ev#alerts.events.}" "${P[$ev]}"
        done
      fi
      printf '\n[%s]\n' "$sec"; cur=$sec
    fi
    printf '%s = %s\n' "${k##*.}" "$(pol_toml_value "$k")"
  done
}

# pol_render_input: P as a --policy input file (every value explicit), to resume a run that stopped
# before it wrote policy.toml.
pol_render_input() {
  local k
  echo "# install policy answers saved by deploy/setup.sh before they were written; resume with"
  echo "# setup.sh --policy <this file> (docs/spec/install-policy.md §6.2)"
  echo "preset = \"strict\""
  pol_render_toml | awk '
    /^preset = / || /^client_anchor_sha256 = / || /^#/ { next }
    /^\[/ { sub(/^\[/, "[server."); print; next }
    { print }'
  printf '\n[client]\n'
  for k in $(pol_client_keys); do printf '%s = "%s"\n' "$k" "${P[$k]}"; done
}

# pol_profile_markers FILE: 0 unless FILE has a begin marker of the managed block without its end
# marker (or the other way round, or in the wrong order); then POL_ERR is set.
pol_profile_markers() {
  [ -r "$1" ] || return 0
  local r
  r=$(awk -v b="$POL_PROFILE_BEGIN" -v e="$POL_PROFILE_END" '
    $0 == b { if (open) { print NR ": a second begin marker"; done = 1; exit } open = 1; ob = NR; next }
    $0 == e { if (!open) { print NR ": an end marker without its begin marker"; done = 1; exit } open = 0; next }
    END { if (!done && open) print ob ": a begin marker without its end marker" }' "$1")
  [ -z "$r" ] && return 0
  POL_ERR="$1:$r ('$POL_PROFILE_BEGIN' … '$POL_PROFILE_END'): fix the file by hand; nothing was changed"
  return 1
}

# pol_canon KEY: a client key's value as CompiledPolicy::canonical_lines writes it (durations in
# seconds with "s", numbers without leading zeros).
pol_canon() {
  local k=$1 v=${P[$1]}
  case ${T_TYPE[$k]} in
    dur) echo "$(pol_secs "$v")s" ;;
    int) echo $((10#$v)) ;;
    kdf) echo "$((10#${v%,*})),$((10#${v#*,}))" ;;
    *) echo "$v" ;;
  esac
}

# pol_canonical_lines: every client key, sorted bytewise (install-policy.md §8).
pol_canonical_lines() {
  local k
  for k in $(pol_client_keys); do echo "$k=$(pol_canon "$k")"; done | LC_ALL=C sort
}

# pol_anchor_sha256: client_anchor_sha256 of the client keys in P (install-policy.md §4, §8).
# Computed by pvault-core itself through `pvault-admin policy anchor` when POL_ADMIN names a build
# that has it (D90); otherwise (a first install before the helper is copied out of the image, a dry
# run without PVAULT_ADMIN, an older helper) by the bash fallback below, the SHA-256 of the
# canonical lines (pvault_core::policy::CompiledPolicy::anchor_sha256; policy-test.sh compares both).
pol_anchor_sha256() {
  local f h
  if [ -n "${POL_ADMIN:-}" ] && [ -x "$POL_ADMIN" ] && f=$(mktemp); then
    pol_profile_block > "$f"
    h=$("$POL_ADMIN" policy anchor "$f" 2>/dev/null) || h=""
    rm -f "$f"
    if [[ $h =~ ^[0-9a-f]{64}$ ]]; then echo "$h"; return 0; fi
  fi
  pol_anchor_sha256_bash
}

# pol_anchor_sha256_bash: the fallback: SHA-256 of the canonical lines, each followed by "\n".
pol_anchor_sha256_bash() { pol_canonical_lines | sha256sum | cut -d' ' -f1; }

POL_PROFILE_BEGIN="# >>> install policy: client trust anchors (written by deploy/setup.sh; docs/spec/install-policy.md §3)"
POL_PROFILE_END="# <<< install policy"

# pol_profile_block: the managed block of PVAULT_POLICY_* lines for the profile.
pol_profile_block() {
  local k
  echo "$POL_PROFILE_BEGIN"
  for k in $(pol_client_keys); do echo "$k=${P[$k]}"; done
  echo "$POL_PROFILE_END"
}

# pol_patch_profile FILE: the profile with its PVAULT_POLICY_* lines replaced by the managed block.
pol_patch_profile() {
  local block
  block=$(pol_profile_block)
  {
    [ -r "$1" ] && awk -v b="$POL_PROFILE_BEGIN" -v e="$POL_PROFILE_END" '
      $0 == b { skip = 1; next }
      skip { if ($0 == e) skip = 0; next }
      /^[[:space:]]*PVAULT_POLICY_/ { next }
      { lines[++n] = $0 }
      END { while (n > 0 && lines[n] == "") n--; for (i = 1; i <= n; i++) print lines[i] }
    ' "$1"
    echo
    echo "$block"
  }
}

# pol_server_section FILE [NAME]: policy.toml as server.toml's [policy] table (NAME: for the comment).
pol_server_section() {
  echo
  echo "# The install policy (docs/spec/install-policy.md): ${2:-$1}, rendered by deploy/setup.sh."
  echo "[policy]"
  awk '
    /^[[:space:]]*\[/ { sub(/\[[[:space:]]*/, "[policy."); print; next }
    /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
    { print }
  ' "$1"
}

# ------------------------------------------------------------------------------------------------
# Warnings and display
# ------------------------------------------------------------------------------------------------

# pol_value KEY: a key's value for the warning conditions (policy, then profile keys).
pol_value() {
  if [ -n "${P[$1]+x}" ]; then printf '%s' "${P[$1]}"; else printf '%s' "${PROF[$1]:-}"; fi
}

# pol_clause "KEY OP VALUE": whether one warning clause holds.
pol_clause() {
  local c=$1 k op want have a b
  if [[ $c =~ ^([A-Za-z0-9_.]+)~(empty|set)$ ]]; then
    have=$(pol_value "${BASH_REMATCH[1]}")
    if [ "${BASH_REMATCH[2]}" = empty ]; then [ -z "$have" ]; else [ -n "$have" ]; fi
    return
  fi
  [[ $c =~ ^([A-Za-z0-9_.]+)(!=|>=|<=|=|>|<)(.*)$ ]] || return 1
  k=${BASH_REMATCH[1]}; op=${BASH_REMATCH[2]}; want=${BASH_REMATCH[3]}
  have=$(pol_value "$k")
  case $op in
    =) [ "$have" = "$want" ]; return ;;
    !=) [ "$have" != "$want" ]; return ;;
  esac
  a=$(pol_secs "$have" 2>/dev/null) || a=$have
  b=$(pol_secs "$want" 2>/dev/null) || b=$want
  [[ $a =~ ^[0-9]+$ && $b =~ ^[0-9]+$ ]] || return 1
  case $op in '>') [ "$a" -gt "$b" ] ;; '>=') [ "$a" -ge "$b" ] ;; '<') [ "$a" -lt "$b" ] ;; '<=') [ "$a" -le "$b" ] ;; esac
}

# pol_warnings FILE: fills W2 / W1 / WI (arrays of texts) from the warnings file.
pol_warnings() {
  local lvl cond text c ok k v
  W2=(); W1=(); WI=()
  PROF[profile.pinned]=no
  { [ -n "${PROF[PVAULT_SERVER_IPV4]:-}" ] || [ -n "${PROF[PVAULT_SERVER_IPV6]:-}" ]; } && PROF[profile.pinned]=yes
  PROF[sources.open]=no; PROF[sources.server]=no
  if pol_sources_open; then PROF[sources.open]=yes; fi
  if pol_sources_has "${PROF[PVAULT_SERVER_IPV4]:-}" || pol_sources_has "${PROF[PVAULT_SERVER_IPV6]:-}"; then
    PROF[sources.server]=yes
  fi
  while IFS='|' read -r lvl cond text; do
    [[ -z $lvl || $lvl == \#* ]] && continue
    ok=1
    while [ -n "$cond" ]; do
      c=${cond%% && *}
      [ "$c" = "$cond" ] && cond="" || cond=${cond#* && }
      pol_clause "$c" || { ok=0; break; }
    done
    [ "$ok" = 1 ] || continue
    while [[ $text =~ \{([A-Za-z0-9_.]+)\} ]]; do
      k=${BASH_REMATCH[1]}
      v=$(pol_value "$k"); text=${text//\{$k\}/${v:-(not set)}}
    done
    case $lvl in 2) W2+=("$text") ;; 1) W1+=("$text") ;; *) WI+=("$text") ;; esac
  done < "$1"
}

pol_red() { if [ -t 1 ]; then printf '\033[1;31m%s\033[0m\n' "$*"; else printf '%s\n' "$*"; fi; }

# pol_summary: the warning summary (install-policy.md §6.1 step 4), grouped ⚠⚠ / ⚠ / notes.
pol_summary() {
  local t
  echo "Warning summary (preset: ${P[preset]})"
  if [ "${#W2[@]}" -eq 0 ] && [ "${#W1[@]}" -eq 0 ]; then
    echo "  No loosened value: every option is at its Strict value or stricter."
  fi
  for t in "${W2[@]}"; do pol_red "  ⚠⚠ $t"; done
  for t in "${W1[@]}"; do echo "  ⚠  $t"; done
  for t in "${WI[@]}"; do echo "  note: $t"; done
  return 0
}

# pol_show: every value, marking the ones that differ from Strict (setup.sh --policy-show).
pol_show() {
  local k mark
  echo "Install policy, preset ${P[preset]}"
  echo "Server part (policy.toml, rendered into server.toml [policy]):"
  for k in $POL_S_ORDER; do
    mark=""
    [ "$(pol_norm "$k" "${P[$k]}")" = "$(pol_norm "$k" "${T_STRICT[$k]}")" ] || mark="   (Strict: ${T_STRICT[$k]:-not set})"
    printf '  %-44s %s%s\n' "$k" "$(pol_toml_value "$k")" "$mark"
  done
  for k in $(printf '%s\n' "${!P[@]}" | grep '^alerts\.events\.' | sort); do
    printf '  %-44s "%s"\n' "$k" "${P[$k]}"
  done
  echo "Client part (deployment profile; compiled into client builds):"
  for k in $(pol_client_keys); do
    mark=""
    [ "$(pol_norm "$k" "${P[$k]}")" = "$(pol_norm "$k" "${T_STRICT[$k]}")" ] || mark="   (Strict: ${T_STRICT[$k]})"
    printf '  %-44s %s%s\n' "$k" "${P[$k]}" "$mark"
  done
  echo "  client_anchor_sha256 = $(pol_anchor_sha256)"
  echo "Network in the profile (api.md §21.3; read here, not written):"
  if [ -n "${PROF[PVAULT_SERVER_IPV4]:-}${PROF[PVAULT_SERVER_IPV6]:-}" ]; then
    echo "  clients pin ${PROF[PVAULT_SERVER_IPV4]:-} ${PROF[PVAULT_SERVER_IPV6]:-} for ${PROF[PVAULT_SERVER_HOST]:-?}; route check ${PROF[PVAULT_ROUTE_CHECK]:-tailscale}"
  else
    echo "  clients use DNS + normal TLS for ${PROF[PVAULT_SERVER_HOST]:-?} (no pinned address); route check ${PROF[PVAULT_ROUTE_CHECK]:-none}"
  fi
}

# pol_diff_client OLD_CANONICAL: the client keys whose value changed (for the rebuild notice).
pol_diff_client() {
  diff <(printf '%s\n' "$1") <(pol_canonical_lines) | sed -n 's/^> \([^=]*\)=.*/\1/p' | tr '\n' ' ' || true
}

# ------------------------------------------------------------------------------------------------
# Interactive questions (install-policy.md §6.1 steps 1-3)
# ------------------------------------------------------------------------------------------------

# pol_read PROMPT: one answer from stdin into REPLY (EOF aborts: nothing has been written).
pol_read() {
  printf '%s' "$1" >&2
  IFS= read -r REPLY || { echo >&2; echo "!! no answer (end of input): nothing written" >&2; exit 1; }
  REPLY=${REPLY#"${REPLY%%[![:space:]]*}"}; REPLY=${REPLY%"${REPLY##*[![:space:]]}"}
}

# pol_range KEY: the range text shown with a question.
pol_range() {
  local a=${T_ARG[$1]}
  case ${T_TYPE[$1]} in
    int|dur) echo "${a%,*}–${a#*,}" ;;
    durnever) echo "${a%,*}–${a#*,} or never" ;;
    enum) echo "${a//\// / }" ;;
    bool) echo "true / false" ;;
    kdf) echo "<MiB>,<t>: 64/128/256, t 3–10" ;;
    logins|cidrs|digests) echo "space-separated list, '-' = empty" ;;
    pkg) echo "package name, '-' = none" ;;
    *) echo "" ;;
  esac
}

# pol_ask KEY: asks for one value; Enter keeps the current one.
pol_ask() {
  local k=$1 cur=${P[$1]} strict=${T_STRICT[$1]}
  while :; do
    pol_read "  ${T_LABEL[$k]}
    $k [$(pol_range "$k"); Strict: ${strict:-not set}] (now: ${cur:-not set}): "
    [ -z "$REPLY" ] && return 0
    [ "$REPLY" = - ] && case ${T_TYPE[$k]} in logins|cidrs|digests|pkg) REPLY="" ;; esac
    if pol_check "$k" "$REPLY"; then P[$k]=$REPLY; EXPLICIT[$k]=1; return 0; fi
    echo "    !! $POL_ERR" >&2
  done
}

# pol_yes PROMPT DEFAULT(y|n): a yes/no question.
pol_yes() {
  local d=$2
  while :; do
    pol_read "$1 [$( [ "$d" = y ] && echo Y/n || echo y/N )] "
    case ${REPLY,,} in "") [ "$d" = y ]; return ;; y|yes) return 0 ;; n|no) return 1 ;; esac
  done
}

# pol_interactive INSTALLED(file or "") HAS_BLOB(0|1): steps 1-3 of install-policy.md §6.1. Fills P.
pol_interactive() {
  local installed=$1 has_blob=$2 k sec last="" p
  echo >&2
  echo "== Install policy (docs/spec/install-policy.md)" >&2
  local kept=0
  if [ -n "$installed" ]; then
    echo "  Current policy: $installed (preset ${P[preset]})." >&2
    pol_yes "  Keep the current policy as the starting point?" y && kept=1
  fi
  if [ "$kept" = 0 ]; then
    local s_keep c_keep
    s_keep=$(for k in $POL_NOT_PRESET; do printf '%s=%s\n' "$k" "${P[$k]}"; done)
    echo "  Presets: strict (default, today's behaviour) / balanced (one key, 12 h recovery" >&2
    echo "  cool-down, 30-day master password, fingerprint approvals) / relaxed (the loosest value" >&2
    echo "  of every range; must be confirmed with the word 'relaxed')." >&2
    while :; do
      pol_read "  Preset [strict]: "
      p=${REPLY:-strict}
      pol_preset "$p" && break
      echo "    !! $POL_ERR" >&2
    done
    # Network, MDS and attestation aren't part of a preset: keep what was there.
    while IFS='=' read -r k c_keep; do [ -n "$k" ] && P[$k]=$c_keep; done <<<"$s_keep"
  fi
  if pol_yes "  Change single values?" n; then
    for k in "${T_KEYS[@]}"; do
      sec=${T_SEC[$k]}
      [[ $sec == 3.11 || $k == webauthn.mds_terms_accepted || $k == webauthn.without_mds ]] && continue
      [ "${T_TYPE[$k]}" = fixed ] && continue
      if [ "$sec" != "$last" ]; then
        case $sec in
          3.1) echo "  -- §3.1 Accounts and security keys" >&2 ;; 3.2) echo "  -- §3.2 Master password and KDF" >&2 ;;
          3.3) echo "  -- §3.3 Step-up and delays" >&2 ;; 3.4) echo "  -- §3.4 Approvals and local features" >&2 ;;
          3.5) echo "  -- §3.5 Unlock" >&2 ;; 3.6) echo "  -- §3.6 Lock and clipboard" >&2 ;;
          3.7) echo "  -- §3.7 Recovery" >&2 ;; 3.8) echo "  -- §3.8 Rate limits and alerts" >&2 ;;
          3.9) echo "  -- §3.9 Data and retention" >&2 ;; 3.10) echo "  -- §3.10 Features" >&2 ;;
          att) echo "  -- Platform attestation for keyless approvers (crypto §26.11)" >&2 ;;
        esac
        last=$sec
      fi
      pol_ask "$k"
    done
  fi

  echo "  -- §3.11 Network access (api.md §21)" >&2
  local old_gate=${P[gate.mode]}
  pol_ask gate.mode
  if [ "${P[gate.mode]}" != "$old_gate" ]; then
    unset 'EXPLICIT[sessions.peer_binding]'
    [ "${P[gate.mode]}" = none ] && P[gate.tailscale.logins]="" || P[gate.sources]=""
  fi
  pol_fixups
  if [ "${P[gate.mode]}" = none ]; then
    echo "    With gate none, network admission is your job (a VPN, a firewall, a proxy rule)." >&2
    pol_ask gate.sources
    pol_ask sessions.peer_binding
  else
    pol_ask gate.tailscale.logins
  fi
  if [ -n "${PROF[PVAULT_SERVER_IPV4]:-}${PROF[PVAULT_SERVER_IPV6]:-}" ]; then
    echo "    The profile pins ${PROF[PVAULT_SERVER_IPV4]:-} ${PROF[PVAULT_SERVER_IPV6]:-}: client builds connect only there (route check ${PROF[PVAULT_ROUTE_CHECK]:-tailscale})." >&2
  else
    echo "    The profile pins no address: client builds use DNS and normal TLS for ${PROF[PVAULT_SERVER_HOST]:-the host}." >&2
  fi

  echo "  -- FIDO metadata (api.md §20.2, D86)" >&2
  if [ "$has_blob" = 1 ]; then
    echo "    This server has verified FIDO metadata." >&2
  fi
  if [ "${P[webauthn.mds_terms_accepted]}" != true ]; then
    cat >&2 <<'EOF'
    The server checks security keys against the FIDO Alliance Metadata Service (MDS3). It
    downloads the metadata BLOB itself; no build bundles it. Every BLOB carries FIDO's legal
    header: "Retrieval and use of this BLOB indicates acceptance of the appropriate agreement",
    the FIDO Metadata Legal Terms: https://fidoalliance.org/metadata/metadata-legal-terms/
    Read them before you answer.
EOF
    pol_read "    Do you accept FIDO's Metadata Legal Terms for this server? Type 'accept' to accept, Enter to decline: "
    [ "$REPLY" = accept ] && P[webauthn.mds_terms_accepted]=true
  else
    echo "    FIDO's Metadata Legal Terms: accepted earlier (webauthn.mds_terms_accepted = true)." >&2
  fi
  if [ "$has_blob" = 0 ] || [ -z "${P[webauthn.without_mds]}" ] || pol_yes "    Change what happens without FIDO metadata (now: ${P[webauthn.without_mds]})?" n; then
    echo "    Until verified metadata is present (no internet, terms not accepted, download failed)," >&2
    echo "    security-key registrations need an explicit choice; there is no default:" >&2
    echo "      yubikey  D58's pinned YubiKey 5 list (in the source code, not MDS data)" >&2
    echo "      refuse   every security-key registration fails (503 mds_unavailable)" >&2
    while :; do
      pol_read "    without_mds (yubikey / refuse)${P[webauthn.without_mds]:+ [now: ${P[webauthn.without_mds]}]}: "
      [ -z "$REPLY" ] && [ -n "${P[webauthn.without_mds]}" ] && break
      [ -z "$REPLY" ] && [ "$has_blob" = 1 ] && break
      if pol_check webauthn.without_mds "$REPLY"; then P[webauthn.without_mds]=$REPLY; break; fi
      echo "      !! $POL_ERR" >&2
    done
  fi
  P[preset]=$(pol_preset_of)
  return 0
}

# pol_confirm: install-policy.md §3 and §6.1 step 5: every ⚠⚠ one by one with `relaxed` or
# `loosen`, then `yes` for the whole policy.
pol_confirm() {
  local t i=0
  for t in "${W2[@]}"; do
    i=$((i + 1))
    pol_red "⚠⚠ ($i of ${#W2[@]}) $t" >&2
    pol_read "Accept this one? Type 'relaxed' or 'loosen' to accept it, anything else aborts: "
    [ "$REPLY" = relaxed ] || [ "$REPLY" = loosen ] || return 1
  done
  pol_read "Write this policy? Type 'yes' to continue, anything else aborts: "
  [ "$REPLY" = yes ]
}
