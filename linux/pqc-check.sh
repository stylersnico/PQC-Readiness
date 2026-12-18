#!/usr/bin/env bash
# pqc-check.sh - post-quantum (PQC) readiness check and hardening for Linux.
#
# Checks that key exchanges are hybrid post-quantum (ML-KEM + X25519) where the
# platform allows it, and fixes the settings it can fix safely:
#   - OpenSSL: version, ML-KEM groups, system-wide group overrides
#   - OpenSSH: server and client key exchange (mlkem768x25519-sha256)
#   - nginx:   ssl_ecdh_curve / ssl_conf_command (tiered hybrid list)
#   - Apache, Postfix, Exim, Dovecot, HAProxy, OpenVPN, strongSwan,
#     WireGuard, PostgreSQL: checked, with the fix to apply by hand
#   - every listening TCP port: real TLS handshakes, so containers, Java
#     apps and anything else with its own TLS stack are measured too
#   - signatures (SSH host keys, certificates): inventoried only; there is
#     nothing to switch yet, see README
#
# Default is a read-only audit. --apply changes sshd, the ssh client and
# nginx only, with a backup, a syntax check and a reload; --rollback undoes
# the last --apply.
#
# Usage: pqc-check.sh [--apply | --rollback [RUN_ID]] [--policy hybrid|strict|cnsa]
#                     [--probe HOST:PORT[=SNI][,...]] [--probe-ssh HOST[:PORT][,...]]
#                     [--no-local] [--skip-ports P1,P2] [--quiet] [--no-color]
#                     [--json FILE] [--exit-zero]
#
# Exit code: 0 = all OK, 1 = warnings, 2 = failures, 3 = usage/runtime error.
# --json FILE writes the results as JSON (see README); --exit-zero returns 0
# whatever the findings (3 still means a usage/runtime error).

set -uo pipefail

VERSION="1.1.0"
ACTION="audit"
POLICY="hybrid"
ROLLBACK_ID=""
PROBE_TLS=""
PROBE_SSH=""
LOCAL=1
QUIET=0
SKIP_PORTS="22"
STATE_DIR="/var/backups/pqc-check"
TIMEOUT=4

PQ_TLS_RE='MLKEM'                                    # X25519MLKEM768, SecP256r1MLKEM768, ...
PQ_SSH_RE='^(mlkem|sntrup)'                          # mlkem768x25519-sha256, sntrup761x25519-sha512...
NGINX_HYBRID="X25519MLKEM768/X25519:prime256v1"      # tier 1: hybrid; tier 2: classical fallback
# cnsa: ML-KEM-1024 + P-384 hybrid first (CNSA 2.0 level), X25519MLKEM768 kept in the
# same tier for browsers, classical fallback led by P-384
NGINX_CNSA="SecP384r1MLKEM1024:X25519MLKEM768/secp384r1:X25519:prime256v1"
P256_CA_DEADLINE="2027-03-15"   # Chrome 164+ blocks Chrome Root Store chains with any P-256 CA key (root included)
# one line per certificate of `openssl storeutl -noout -text -certs`:
# index|curve|subject key id|authority key id|subject
CA_AWK='/^[0-9]+: Certificate/{n=$1+0; next}
/^ *Subject: /{v=$0; sub(/^ *Subject: */,"",v); s[n]=v}
/NIST CURVE:/{c[n]=$3}
want!=""{v=$0; gsub(/^ *(keyid:)?|[ \t]+$/,"",v); if(want=="s") k[n]=v; else a[n]=v; want=""}
/X509v3 Subject Key Identifier:/{want="s"}
/X509v3 Authority Key Identifier:/{want="a"}
END{for(i=0;i<=n;i++) printf "%d|%s|%s|%s|%s\n",i,c[i],k[i],a[i],s[i]}'

N_OK=0; N_WARN=0; N_FAIL=0; N_FIX=0
JSON_FILE=""; EXIT_ZERO=0; JREC=""; CUR_SECTION=""
RUN_DIR=""

# ---------------------------------------------------------------- output ---

if [[ -t 1 ]]; then C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_FAIL=$'\e[31m'; C_FIX=$'\e[36m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'; C_0=$'\e[0m'
else C_OK=""; C_WARN=""; C_FAIL=""; C_FIX=""; C_DIM=""; C_B=""; C_0=""; fi

section() { CUR_SECTION="$*"; [[ $QUIET -eq 1 ]] || printf '\n%s== %s ==%s\n' "$C_B" "$*" "$C_0"; }
ok()   { rec OK "$*"; N_OK=$((N_OK+1));     [[ $QUIET -eq 1 ]] || printf '  %s[ OK ]%s %s\n' "$C_OK" "$C_0" "$*"; }
info() { rec INFO "$*";                        [[ $QUIET -eq 1 ]] || printf '  %s[INFO]%s %s\n' "$C_DIM" "$C_0" "$*"; }
warn() { rec WARN "$*"; N_WARN=$((N_WARN+1)); printf '  %s[WARN]%s %s\n' "$C_WARN" "$C_0" "$*"; }
fail() { rec FAIL "$*"; N_FAIL=$((N_FAIL+1)); printf '  %s[FAIL]%s %s\n' "$C_FAIL" "$C_0" "$*"; }
fix()  { rec FIX "$*"; N_FIX=$((N_FIX+1));   printf '  %s[FIX ]%s %s\n' "$C_FIX" "$C_0" "$*"; }
hint() { rec HINT "$*";                        [[ $QUIET -eq 1 ]] || printf '         %s-> %s%s\n' "$C_DIM" "$*" "$C_0"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 3; }

# JSON: one record per line (status, section, message), separated by \037
rec() { [ -n "$JREC" ] || return 0; printf '%s\037%s\037%s\n' "$1" "$CUR_SECTION" "$(printf '%s' "$2" | tr '\n\t' '  ')" >>"$JREC"; }
write_json() {
  [ -n "$JSON_FILE" ] || return 0
  _h=$(hostname -f 2>/dev/null || hostname)
  awk -v FS="$(printf '\037')" -v host="$_h" -v date="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -v os="linux" \
      -v ver="$VERSION" -v pol="$POLICY" -v mode="$ACTION" -v rc="$1" \
      -v nok="$N_OK" -v nw="$N_WARN" -v nf="$N_FAIL" -v nx="$N_FIX" '
    function esc(v) { gsub(/\\/, "\\\\", v); gsub(/"/, "\\\"", v); gsub(/[[:cntrl:]]/, " ", v); return "\"" v "\"" }
    $1 == "HINT" { if (n) h[n] = (h[n] == "" ? $3 : h[n] "; " $3); next }
    { n++; st[n] = $1; se[n] = $2; ms[n] = $3 }
    END {
      printf "{\n  \"tool\": \"pqc-check\",\n  \"version\": %s,\n  \"os\": %s,\n  \"host\": %s,\n  \"date\": %s,\n", esc(ver), esc(os), esc(host), esc(date)
      printf "  \"policy\": %s,\n  \"mode\": %s,\n  \"exit_code\": %d,\n", esc(pol), esc(mode), rc
      printf "  \"summary\": {\"ok\": %d, \"warnings\": %d, \"failures\": %d, \"fixes\": %d},\n  \"checks\": [", nok, nw, nf, nx
      for (i = 1; i <= n; i++) {
        printf "%s\n    {\"status\": %s, \"section\": %s, \"message\": %s", (i > 1 ? "," : ""), esc(st[i]), esc(se[i]), esc(ms[i])
        if (h[i] != "") printf ", \"hint\": %s", esc(h[i])
        printf "}"
      }
      printf "%s]\n}\n", (n ? "\n  " : "")
    }' "$JREC" >"$JSON_FILE.tmp.$$" && mv "$JSON_FILE.tmp.$$" "$JSON_FILE" || { rm -f "$JSON_FILE.tmp.$$"; printf 'error: cannot write %s\n' "$JSON_FILE" >&2; }
}

usage() { sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 0; }

# --------------------------------------------------------------- helpers ---

have() { command -v "$1" >/dev/null 2>&1; }
# ver_ge A B: true when version A >= B
ver_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]; }
is_root() { [[ $(id -u) -eq 0 ]]; }
re_escape() { printf '%s' "$1" | sed 's/[][\.*^$?+(){}|/]/\\&/g'; }

OPENSSL_BIN=""; OPENSSL_VER=""; OPENSSL_PQ=0
detect_openssl() {
  OPENSSL_BIN=$(command -v openssl || true)
  [[ -n $OPENSSL_BIN ]] || return
  local v; v=$("$OPENSSL_BIN" version 2>/dev/null)
  if [[ $v == OpenSSL* ]]; then
    OPENSSL_VER=$(awk '{print $2}' <<<"$v"); OPENSSL_VER=${OPENSSL_VER%%[-a-z]*}
    local groups; groups=$("$OPENSSL_BIN" list -tls1_3 -tls-groups 2>/dev/null)
    if ver_ge "$OPENSSL_VER" 3.5.0 && [[ $groups =~ $PQ_TLS_RE ]]; then OPENSSL_PQ=1; fi
  fi
}

# Backups and manifest for --rollback.
begin_change() {
  [[ -n $RUN_DIR ]] && return
  RUN_DIR="$STATE_DIR/$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$RUN_DIR/files" || die "cannot create $RUN_DIR"
  chmod 700 "$STATE_DIR" "$RUN_DIR"
}
backup_file() {   # backup_file PATH: remember the original (or its absence)
  begin_change
  local f=$1
  grep -qxF -- "modified	$f" "$RUN_DIR/manifest" 2>/dev/null && return
  grep -qxF -- "created	$f" "$RUN_DIR/manifest" 2>/dev/null && return
  if [[ -e $f ]]; then
    mkdir -p "$RUN_DIR/files$(dirname "$f")"
    cp -p -- "$f" "$RUN_DIR/files$f"
    printf 'modified\t%s\n' "$f" >>"$RUN_DIR/manifest"
  else
    printf 'created\t%s\n' "$f" >>"$RUN_DIR/manifest"
  fi
}
note_service() { begin_change; grep -qxF "service	$1" "$RUN_DIR/manifest" 2>/dev/null || printf 'service\t%s\n' "$1" >>"$RUN_DIR/manifest"; }
restore_files() {  # restore_files RUN_DIR [PATH...]: restore all (or the given) files of a run
  local dir=$1; shift
  local kind path
  while IFS=$'\t' read -r kind path; do
    if [[ $# -gt 0 ]]; then local want=0 a; for a in "$@"; do [[ $a == "$path" ]] && want=1; done; [[ $want -eq 1 ]] || continue; fi
    case $kind in
      modified) cp -p -- "$dir/files$path" "$path" ;;
      created)  rm -f -- "$path" ;;
    esac
  done <"$dir/manifest"
}

reload_service() {   # reload_service sshd|nginx
  case $1 in
    sshd)
      if have systemctl; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
      else service ssh reload 2>/dev/null || service sshd reload 2>/dev/null; fi ;;
    nginx)
      if have systemctl && systemctl is-active -q nginx; then systemctl reload nginx
      else nginx -s reload; fi ;;
  esac
}

# --------------------------------------------------------------- probes ----

STARTTLS_FOR_PORT() {
  case $1 in
    25|587) echo smtp ;; 110) echo pop3 ;; 143) echo imap ;; 21) echo ftp ;;
    5432) echo postgres ;; 3306) echo mysql ;; 389) echo ldap ;; 5222) echo xmpp ;; 4190) echo sieve ;;
    *) echo "" ;;
  esac
}

# tls_handshake HOST PORT GROUPS [SNI] -> prints "PROTO GROUP" or nothing
tls_handshake() {
  local host=$1 port=$2 groups=$3 sni=${4:-} st out proto grp
  st=$(STARTTLS_FOR_PORT "$port")
  local args=(-brief -connect "$host:$port" -groups "$groups")
  [[ -z $sni && ! $host =~ ^[][0-9.:]+$ ]] && sni=$host
  [[ -n $sni ]] && args+=(-servername "$sni")
  [[ -n $st ]] && args+=(-starttls "$st")
  out=$(timeout "$TIMEOUT" "$OPENSSL_BIN" s_client "${args[@]}" </dev/null 2>&1)
  proto=$(sed -n 's/^Protocol version: *//p' <<<"$out" | head -n1)
  [[ -z $proto ]] && return 0
  grp=$(sed -n 's/^Negotiated TLS1.3 group: *//p' <<<"$out" | head -n1)
  [[ -z $grp || $grp == "<NULL>" ]] && grp=$(sed -n 's/^\(Peer\|Server\) Temp Key: *\(ECDH, \)\{0,1\}\([^,]*\).*/\3/p' <<<"$out" | head -n1)
  echo "$proto ${grp:-?}"
}

# Loopback-only listeners never put traffic on the wire: report, don't count.
PROBE_LOOPBACK=0
pfail() { if [[ $PROBE_LOOPBACK -eq 1 ]]; then info "$* [loopback only, not exposed]"; else fail "$@"; fi; }
pwarn() { if [[ $PROBE_LOOPBACK -eq 1 ]]; then info "$* [loopback only, not exposed]"; else warn "$@"; fi; }

# probe_tls HOST PORT LABEL [SNI]: classify one TLS endpoint, then run tls_extras
probe_tls() { probe_tls_main "$@" || return 1; tls_extras "$1" "$2" "$PROBE_SNI"; return 0; }
PROBE_SNI=""
# probe_tls_main HOST PORT LABEL [SNI]
# A server that rejects handshakes without SNI (nginx ssl_reject_handshake) is
# retried with the SNI names in $SNI_CANDIDATES.
SNI_CANDIDATES=""
probe_tls_main() {
  local host=$1 port=$2 label=${3:-$1:$2} sni=${4:-} r1 r2 r3 c
  PROBE_SNI=$sni
  r1=$(tls_handshake "$host" "$port" "X25519MLKEM768:X25519:prime256v1:secp384r1" "$sni")   # modern client, PQ first
  if [[ -z $r1 && -z $sni ]]; then
    for c in $SNI_CANDIDATES; do
      r1=$(tls_handshake "$host" "$port" "X25519MLKEM768:X25519:prime256v1:secp384r1" "$c")
      [[ -n $r1 ]] && { sni=$c; PROBE_SNI=$c; label+=" sni=$c"; break; }
    done
  fi
  if [[ -z $r1 ]]; then
    # maybe the server refuses some group in our list: try classical only
    r3=$(tls_handshake "$host" "$port" "X25519:prime256v1:secp384r1" "$sni")
    [[ -z $r3 ]] && return 1                                                          # not TLS
    if [[ $r3 == TLSv1.3* ]]; then pfail "$label: TLS 1.3, classical key exchange only (${r3#* })"
    else pfail "$label: ${r3%% *} only, no TLS 1.3, classical key exchange (${r3#* })"; fi
    return 0
  fi
  if [[ ${r1#* } =~ $PQ_TLS_RE ]]; then
    r2=$(tls_handshake "$host" "$port" "*X25519:*X25519MLKEM768" "$sni")                     # client that prefers X25519
    if [[ ${r2#* } =~ $PQ_TLS_RE ]]; then
      if [[ $POLICY == strict ]]; then
        r3=$(tls_handshake "$host" "$port" "X25519:prime256v1:secp384r1" "$sni")
        if [[ -n $r3 ]]; then pwarn "$label: hybrid PQ enforced, classical clients still accepted (${r3#* })"; return 0; fi
      fi
      ok "$label: ${r1%% *}, hybrid PQ enforced (${r1#* })"
    else
      pwarn "$label: hybrid PQ accepted but not enforced: a client preferring X25519 gets ${r2#* }"
      hint "server group list should put the hybrid in its own tier, e.g. $NGINX_HYBRID"
    fi
  elif [[ $r1 == TLSv1.3* ]]; then
    pfail "$label: TLS 1.3, classical key exchange only (${r1#* })"
  else
    pfail "$label: ${r1%% *} only, no TLS 1.3, classical key exchange (${r1#* })"
  fi
  return 0
}

# tls_extras HOST PORT SNI: legacy protocols, CNSA-level hybrid, CA keys in the served chain
tls_extras() {
  local host=$1 port=$2 sni=$3 st args out v
  st=$(STARTTLS_FOR_PORT "$port")
  args=(-connect "$host:$port"); [[ -n $sni ]] && args+=(-servername "$sni"); [[ -n $st ]] && args+=(-starttls "$st")
  for v in tls1 tls1_1; do
    out=$(timeout "$TIMEOUT" "$OPENSSL_BIN" s_client -brief "${args[@]}" "-$v" -cipher 'DEFAULT:@SECLEVEL=0' </dev/null 2>&1)
    if grep -q '^Protocol version: TLSv1\(\.1\)\{0,1\}$' <<<"$out"; then pwarn "  ${v/_/.} still accepted: obsolete, disable it"; fi
  done
  out=$(tls_handshake "$host" "$port" "SecP384r1MLKEM1024" "$sni")
  if [[ -n $out ]]; then [[ $POLICY == cnsa ]] && ok "  SecP384r1MLKEM1024 (ML-KEM-1024 + P-384, CNSA 2.0 level) accepted"
  elif [[ $POLICY == cnsa ]]; then pwarn "  SecP384r1MLKEM1024 (ML-KEM-1024 + P-384) not accepted"; hint "group list: $NGINX_CNSA"; fi
  # CA keys: the CAs the server sends (leaf excluded), plus the root the chain ends
  # at in the local trust store, which servers usually don't send
  local full tmp certs vrc i curve ski aki subj tski taki root ca p256=()
  full=$(timeout "$TIMEOUT" "$OPENSSL_BIN" s_client -showcerts "${args[@]}" </dev/null 2>/dev/null)
  tmp=$(mktemp) || return
  sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' <<<"$full" >"$tmp"
  certs=$("$OPENSSL_BIN" storeutl -noout -text -certs "$tmp" 2>/dev/null | awk "$CA_AWK" | awk -F'|' '$5!=""')
  rm -f "$tmp"
  [[ -z $certs ]] && return 0
  vrc=$(sed -n 's/^ *Verify return code: \([0-9]*\).*/\1/p' <<<"$full" | tail -n1)
  while IFS='|' read -r i curve ski aki subj; do
    [[ $i -ge 1 && $curve == P-256 ]] && p256+=("$subj")
    tski=$ski; taki=$aki
  done <<<"$certs"
  if [[ -n $taki && $taki != "$tski" ]]; then           # top certificate is not a root
    load_roots
    root=$(awk -F'|' -v k="$taki" '$3==k {print $5; exit}' <<<"$ROOTS_P256")
    [[ -n $root ]] && p256+=("$root, root from the local trust store")
  fi
  for ca in ${p256[@]+"${p256[@]}"}; do
    if [[ $vrc == 0 ]]; then
      pfail "  chain has a P-256 CA key ($ca): Chrome 164+ blocks it from $P256_CA_DEADLINE"
    else
      pwarn "  chain has a P-256 CA key ($ca), not trusted by this host: a private CA is not concerned; a public one is blocked by Chrome 164+ from $P256_CA_DEADLINE"
    fi
    hint "use a chain whose CA keys, root included, are P-384 or RSA-3072+ (e.g. Let's Encrypt YE1 > Root YE > ISRG Root X2)"
  done
}

# Public P-256 roots of the local trust store (Mozilla/Debian bundle ~ Chrome Root Store),
# loaded once: "index|curve|SKI|AKI|subject" lines
ROOTS_P256=""; ROOTS_LOADED=0
load_roots() {
  [[ $ROOTS_LOADED -eq 1 ]] && return 0
  ROOTS_LOADED=1
  local d f; d=$("$OPENSSL_BIN" version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"/\1/p')
  for f in "${SSL_CERT_FILE:-}" "$d/cert.pem" /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [[ -n $f && -s $f ]] || continue
    ROOTS_P256=$("$OPENSSL_BIN" storeutl -noout -text -certs "$f" 2>/dev/null | awk "$CA_AWK" | awk -F'|' '$2=="P-256" && $3!=""')
    return 0
  done
}
# probe_ssh HOST PORT LABEL
probe_ssh() {
  local host=$1 port=$2 label=${3:-ssh://$1:$2} out kex srv classic
  local base=(-vv -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no
              -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout="$TIMEOUT"
              -o LogLevel=DEBUG2 -p "$port")
  out=$(timeout $((TIMEOUT+2)) ssh "${base[@]}" "pqc-probe@$host" true 2>&1)
  srv=$(sed -n '/peer server KEXINIT proposal/{n;s/^debug2: KEX algorithms: //p;}' <<<"$out" | head -n1)
  kex=$(sed -n 's/^debug1: kex: algorithm: //p' <<<"$out" | head -n1)
  if [[ -z $srv ]]; then info "$label: no SSH answer"; return; fi
  if [[ ,$srv, == *,mlkem768x25519-sha256,* ]]; then
    if [[ $POLICY == strict ]]; then
      classic=$(timeout $((TIMEOUT+2)) ssh "${base[@]}" -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256 "pqc-probe@$host" true 2>&1 | sed -n 's/^debug1: kex: algorithm: //p' | grep -v 'no match' | head -n1)
      if [[ -n $classic ]]; then warn "$label: ML-KEM offered, classical key exchange still accepted ($classic)"; return; fi
      ok "$label: PQ key exchange only (negotiated ${kex:-?})"
    else
      ok "$label: ML-KEM hybrid offered (negotiated with this client: ${kex:-?})"
    fi
  elif [[ ,$srv, == *,sntrup761x25519-sha512* ]]; then
    warn "$label: only sntrup761x25519 (NTRU Prime hybrid, not FIPS 203 ML-KEM); server OpenSSH < 9.9"
  else
    fail "$label: no PQ key exchange offered (server: ${srv%%,ext-info*})"
  fi
}

# cve_backported CVE: true when the distribution's OpenSSL package changelog names the fix
# (Debian/Ubuntu and RHEL patch without changing the upstream version number)
cve_backported() {
  local f
  for f in /usr/share/doc/libssl3t64/changelog.Debian.gz /usr/share/doc/libssl3/changelog.Debian.gz /usr/share/doc/openssl/changelog.Debian.gz; do
    [[ -f $f ]] && zgrep -q -- "$1" "$f" 2>/dev/null && return 0
  done
  have rpm && rpm -q --changelog openssl-libs 2>/dev/null | grep -q -- "$1" && return 0
  return 1
}

# listening TCP sockets -> "addr port" lines (wildcards mapped to loopback)
listening_ports() {
  ss -Hltn 2>/dev/null | awk '{print $4}' | while read -r a; do
    local port=${a##*:} addr=${a%:*}
    addr=${addr#[}; addr=${addr%]}; addr=${addr%%%*}
    addr=${addr#::ffff:}            # IPv4-mapped (Java/Node dual-stack sockets): probe the IPv4 address
    local scope=exposed
    case $addr in '*'|0.0.0.0|::) addr=127.0.0.1 ;; 127.*|::1) scope=loopback ;; esac
    echo "$addr $port $scope"
  done | sort -u -k2,2n -k1,1
}

# ---------------------------------------------------------------- checks ---

check_platform() {
  section "Platform"
  local os="unknown"
  [[ -r /etc/os-release ]] && os=$(. /etc/os-release; echo "${PRETTY_NAME:-$ID}")
  info "$(hostname) - $os - kernel $(uname -r) - pqc-check $VERSION, policy $POLICY, mode $ACTION"
  is_root || info "not running as root: sshd -T, service configs and --apply need root"
}

check_openssl() {
  section "OpenSSL"
  if [[ -z $OPENSSL_BIN ]]; then fail "openssl not found"; return; fi
  local v; v=$("$OPENSSL_BIN" version)
  if [[ $v != OpenSSL* ]]; then fail "$v: not OpenSSL, no ML-KEM support check possible"; return; fi
  if ! ver_ge "$OPENSSL_VER" 3.5.0; then
    fail "$v: ML-KEM (FIPS 203) needs OpenSSL >= 3.5; TLS here can only be classical"
    hint "upgrade the distribution (e.g. Debian 13, Ubuntu 26.04, RHEL 9.8/10) or build services against OpenSSL 3.5+"
    return
  fi
  if [[ $OPENSSL_PQ -eq 1 ]]; then
    ok "$v, TLS groups: $("$OPENSSL_BIN" list -tls1_3 -tls-groups 2>/dev/null | tr ':' '\n' | grep "$PQ_TLS_RE" | paste -sd' ')"
  else
    fail "$v: no ML-KEM TLS group available (provider disabled?)"
  fi
  if ! ver_ge "$OPENSSL_VER" 3.5.6 || { ver_ge "$OPENSSL_VER" 3.6.0 && ! ver_ge "$OPENSSL_VER" 3.6.2; }; then
    if cve_backported CVE-2026-2673; then
      ok "OpenSSL $OPENSSL_VER: CVE-2026-2673 fixed by the distribution (backported patch in the package changelog)"
    else
      warn "OpenSSL $OPENSSL_VER: CVE-2026-2673, a group list that uses DEFAULT loses its hybrid tier"
      hint "upgrade to 3.5.6+ / 3.6.2+, or list the groups explicitly (the live probes show the effect)"
    fi
  fi
  # system-wide overrides that would drop the hybrid group for every app
  local dir cnf lines
  dir=$("$OPENSSL_BIN" version -d | sed 's/^OPENSSLDIR: "\(.*\)"/\1/')
  for cnf in "$dir/openssl.cnf" /etc/crypto-policies/back-ends/opensslcnf.config; do
    [[ -r $cnf ]] || continue
    lines=$(grep -iE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$cnf" || true)
    [[ -z $lines ]] && continue
    if grep -q "$PQ_TLS_RE" <<<"$lines"; then ok "$cnf sets groups, hybrid included: $(echo $lines)"
    else fail "$cnf restricts TLS groups for all apps without ML-KEM: $(echo $lines)"
         hint "add X25519MLKEM768 first (or remove the line to use OpenSSL's defaults)"; fi
  done
  if have update-crypto-policies; then
    info "crypto policy: $(update-crypto-policies --show 2>/dev/null)"
  fi
}

ssh_pq_list() {   # PQ kex this OpenSSH supports, in preference order
  local all; all=$(ssh -Q kex 2>/dev/null)
  for k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
    grep -qxF "$k" <<<"$all" && echo "$k"
  done
}

check_sshd() {
  section "OpenSSH server"
  local sshd; sshd=$(command -v sshd || ls /usr/sbin/sshd 2>/dev/null || true)
  if [[ -z $sshd ]]; then info "sshd not installed"; return; fi
  info "$(ssh -V 2>&1)"
  if ! is_root; then info "sshd -T needs root, server config not checked"; return; fi
  local eff pq classical
  eff=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  [[ -n $eff ]] || { fail "sshd -T failed, cannot read the effective configuration"; return; }
  pq=$(tr ',' '\n' <<<"$eff" | grep -E "$PQ_SSH_RE" | paste -sd, -)
  classical=$(tr ',' '\n' <<<"$eff" | grep -vE "$PQ_SSH_RE" | paste -sd, -)
  local status=ok
  if [[ ,$pq, == *,mlkem768x25519-sha256,* ]]; then
    if [[ $POLICY == strict && -n $classical ]]; then warn "ML-KEM offered, but classical kex still accepted: $classical"; status=fix
    else ok "key exchange: $eff"; fi
  elif [[ -n $pq ]]; then
    warn "only $pq offered (NTRU Prime, not ML-KEM): OpenSSH 9.9+ adds mlkem768x25519-sha256"
    [[ $POLICY == strict && -n $classical ]] && status=fix
  else
    fail "no PQ key exchange accepted: $eff"; status=fix
  fi
  # host keys: signatures stay classical for now (no standard ML-DSA host keys yet)
  local f
  for f in /etc/ssh/ssh_host_*_key.pub; do
    [[ -r $f ]] || continue
    local kt; kt=$(ssh-keygen -lf "$f" 2>/dev/null | awk '{print $4, $1 " bits"}')
    [[ -z $kt ]] && { info "$f: unreadable host key (stale file?)"; continue; }
    if [[ $kt =~ ^\(RSA\)\ (1024|2048)\  ]]; then info "host key $kt: classical; RSA-2048 is 112-bit security, NIST deprecates it after 2030"
    else info "host key $kt (classical signature, nothing to change yet)"; fi
  done
  [[ $status == fix && $ACTION == apply ]] && apply_sshd "$sshd" "$eff"
  [[ $status == fix && $ACTION == audit ]] && hint "run with --apply to fix"
}

apply_sshd() {
  local sshd=$1 eff=$2 want pq conf
  pq=$(ssh_pq_list | paste -sd, -)
  [[ -n $pq ]] || { fail "this OpenSSH has no PQ key exchange: upgrade OpenSSH first"; return; }
  if [[ $POLICY == strict ]]; then want=$pq
  else want=$(printf '%s\n' "${pq//,/$'\n'}" "${eff//,/$'\n'}" | awk 'NF && !seen[$0]++' | paste -sd, -); fi
  if grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config; then
    conf=/etc/ssh/sshd_config.d/00-pqc.conf
    backup_file "$conf"
    printf '# Managed by pqc-check.sh (policy %s): hybrid post-quantum key exchange\nKexAlgorithms %s\n' "$POLICY" "$want" >"$conf"
  else
    conf=/etc/ssh/sshd_config
    backup_file "$conf"
    sed -i '/^# BEGIN pqc-check/,/^# END pqc-check/d' "$conf"
    sed -i "1i # BEGIN pqc-check (policy $POLICY)\nKexAlgorithms $want\n# END pqc-check" "$conf"
  fi
  if ! "$sshd" -t 2>/dev/null; then
    restore_files "$RUN_DIR" "$conf"; fail "sshd -t rejected the change, restored $conf"; return
  fi
  local got; got=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  if [[ $got != "$want" ]]; then
    restore_files "$RUN_DIR" "$conf"
    fail "another KexAlgorithms line takes precedence, restored $conf: $(grep -rilE '^[[:space:]]*KexAlgorithms' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null | paste -sd' ')"
    return
  fi
  note_service sshd
  if reload_service sshd; then fix "sshd: KexAlgorithms $want ($conf, reloaded; open sessions are kept)"
  else fail "sshd reload failed; config is valid, reload by hand"; fi
}

check_ssh_client() {
  section "OpenSSH client"
  have ssh || { info "ssh client not installed"; return; }
  local eff first pq
  eff=$(ssh -G pqc-check.invalid 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  first=${eff%%,*}
  pq=$(ssh_pq_list | head -n1)
  if [[ -z $pq ]]; then fail "this ssh client has no PQ key exchange ($(ssh -V 2>&1))"; return; fi
  if [[ $first =~ $PQ_SSH_RE ]]; then
    if [[ $first != "$pq" ]]; then warn "client offers $first first, $pq is available"
    else ok "client offers $first first"; return; fi
  elif [[ ,$eff, == *,$pq,* ]]; then warn "client offers $first before $pq"
  else fail "client does not offer any PQ key exchange: $eff"; fi
  if [[ $ACTION == apply ]] && is_root && [[ -d /etc/ssh/ssh_config.d ]]; then
    local want conf=/etc/ssh/ssh_config.d/00-pqc.conf
    want=$(printf '%s\n' "$(ssh_pq_list)" "${eff//,/$'\n'}" | awk 'NF && !seen[$0]++' | paste -sd, -)
    backup_file "$conf"
    printf '# Managed by pqc-check.sh: prefer hybrid post-quantum key exchange\nHost *\n    KexAlgorithms %s\n' "$want" >"$conf"
    if [[ $(ssh -G pqc-check.invalid 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}') == "$want" ]]; then
      fix "ssh client: PQ key exchange preferred ($conf)"
    else restore_files "$RUN_DIR" "$conf"; fail "another KexAlgorithms (~/.ssh/config or ssh_config) takes precedence, restored"; fi
  else hint "client fix: KexAlgorithms $pq,... in ssh_config (--apply does it in /etc/ssh/ssh_config.d)"; fi
}

# nginx: classify one group value
nginx_value_state() {   # -> ok | notier | classical
  local v=$1
  [[ $v == auto ]] && { echo ok; return; }
  [[ $v =~ $PQ_TLS_RE ]] || { echo classical; return; }
  [[ $POLICY == cnsa && $v != *SecP384r1MLKEM1024* ]] && { echo notier; return; }
  # first tier must contain only hybrid groups
  local tier1=${v%%/*}
  [[ $v == */* ]] || tier1=$v
  if [[ $v == */* ]] && ! tr ':' '\n' <<<"${tier1//\?/}" | grep -vq "$PQ_TLS_RE"; then echo ok; else echo notier; fi
}

check_nginx() {
  section "nginx"
  have nginx || { info "nginx not installed"; return; }
  local V lib dump
  V=$(nginx -V 2>&1)
  lib=$(sed -n 's/.*running with OpenSSL \([0-9.]*\).*/\1/p' <<<"$V" | head -n1)
  [[ -z $lib ]] && lib=$(sed -n 's/.*built with OpenSSL \([0-9.]*\).*/\1/p' <<<"$V" | head -n1)
  info "$(head -n1 <<<"$V"), OpenSSL ${lib:-unknown}"
  if ! is_root; then info "nginx -T needs root, config not checked"; return; fi
  dump=$(nginx -T 2>/dev/null) || { fail "nginx -T failed"; return; }
  local file="" line found=0 todo=()
  while IFS= read -r line; do
    if [[ $line =~ ^#\ configuration\ file\ (.*):$ ]]; then file=${BASH_REMATCH[1]}; continue; fi
    line=${line%%#*}
    if [[ $line =~ ^[[:space:]]*ssl_ecdh_curve[[:space:]]+([^;[:space:]]+)[[:space:]]*\; ]] ||
       [[ $line =~ ^[[:space:]]*(proxy_)?ssl_conf_command[[:space:]]+(Groups|Curves)[[:space:]]+([^;[:space:]]+) ]]; then
      local v=${BASH_REMATCH[1]}; [[ $line == *conf_command* ]] && v=${BASH_REMATCH[3]}
      found=1
      case $(nginx_value_state "$v") in
        ok) ok "$file: $(echo $line)" ;;
        notier) if [[ $POLICY == cnsa ]]; then warn "$file: '$v': no ML-KEM-1024 hybrid in the first tier (cnsa)"
                else warn "$file: '$v': hybrid accepted, but a client preferring X25519 gets classical"; fi
                [[ $line == *ssl_ecdh_curve* ]] && todo+=("$file|$v") ;;
        classical) fail "$file: '$v' has no ML-KEM group"
                   [[ $line == *ssl_ecdh_curve* ]] && todo+=("$file|$v") ;;
      esac
    fi
  done <<<"$dump"
  if ! grep -qE '^[[:space:]]*(listen[^;]*ssl|ssl[[:space:]]+on)' <<<"$dump"; then info "no TLS listener configured"; return; fi
  if [[ $found -eq 0 ]]; then
    if [[ -n $lib ]] && ver_ge "$lib" 3.5.0; then ok "no group override: OpenSSL $lib defaults put X25519MLKEM768 in its own tier"
    else fail "nginx uses OpenSSL ${lib:-?}: no ML-KEM possible"; fi
  fi
  [[ ${#todo[@]} -eq 0 ]] && return
  if [[ -n $lib ]] && ! ver_ge "$lib" 3.5.0; then hint "nginx runs with OpenSSL $lib: upgrade first, a hybrid group name would stop nginx"; return; fi
  if [[ $ACTION != apply ]]; then hint "fix: ssl_ecdh_curve $NGINX_HYBRID; (run with --apply)"; return; fi
  local t f old new changed=()
  for t in "${todo[@]}"; do
    f=${t%%|*}; old=${t#*|}
    # keep the existing classical groups as the fallback tier
    if [[ $POLICY == cnsa ]]; then new=$NGINX_CNSA
    else
      new="X25519MLKEM768/$(tr ':/' '\n\n' <<<"${old//\?/}" | grep -vE "$PQ_TLS_RE|^auto$" | awk 'NF && !s[$0]++' | paste -sd: -)"
      [[ $new == */ ]] && new=$NGINX_HYBRID
    fi
    backup_file "$f"
    sed -i -E "s|^([[:space:]]*ssl_ecdh_curve[[:space:]]+)$(re_escape "$old")([[:space:]]*;)|\1${new}\2|" "$f"
    changed+=("$f")
  done
  if nginx -t 2>/dev/null; then
    note_service nginx
    if reload_service nginx; then fix "nginx: ssl_ecdh_curve set to a tiered hybrid list in ${changed[*]} (reloaded)"
    else fail "nginx reload failed"; fi
  else
    restore_files "$RUN_DIR" "${changed[@]}"; fail "nginx -t rejected the change, files restored"
  fi
}

check_other_services() {
  section "Other TLS / VPN services (checked, fix by hand)"
  local any=0 v
  if have apachectl || have apache2ctl || have httpd; then any=1
    v=$(grep -rhiE '^[[:space:]]*SSLOpenSSLConfCmd[[:space:]]+(Groups|Curves)' /etc/apache2 /etc/httpd 2>/dev/null | head -n3)
    if [[ -z $v ]]; then ok "Apache: no group override (OpenSSL defaults)"
    elif grep -q "$PQ_TLS_RE" <<<"$v"; then ok "Apache: $v"
    else fail "Apache: $v"; hint "SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:P-256"; fi
  fi
  if have postconf; then any=1
    v=$(postconf -h tls_eecdh_auto_curves 2>/dev/null)
    info "Postfix $(postconf -h mail_version 2>/dev/null): tls_eecdh_auto_curves = ${v:-<empty>}"
    if [[ -n $v && ! $v =~ $PQ_TLS_RE && $OPENSSL_PQ -ne 1 ]]; then
      info "Postfix: explicit curve list without ML-KEM; irrelevant until OpenSSL >= 3.5, then clear it:"
      hint "postconf -e 'tls_eecdh_auto_curves =' 'tls_ffdhe_auto_groups ='"
    elif [[ -n $v && ! $v =~ $PQ_TLS_RE ]]; then
      warn "Postfix: explicit curve list without ML-KEM, port 25 stays classical"
      hint "cp /etc/postfix/main.cf /etc/postfix/main.cf.before-pqc; postconf -e 'tls_eecdh_auto_curves =' 'tls_ffdhe_auto_groups ='; postfix check && postfix reload"
      hint "never enforce PQ on port 25: some senders would fall back to plaintext"
    fi
  fi
  local exim; exim=$(command -v exim4 || command -v exim || true)
  if [[ -n $exim ]] && is_root; then any=1
    v=$("$exim" -bP tls_eccurve 2>/dev/null | sed 's/^tls_eccurve = //')
    local tlslib; tlslib=OpenSSL; [[ $("$exim" -bV 2>/dev/null) == *GnuTLS* ]] && tlslib=GnuTLS
    if [[ -z $v || $v == auto ]]; then ok "Exim ($tlslib): tls_eccurve = ${v:-auto} (library defaults)"
    elif [[ $v =~ $PQ_TLS_RE ]]; then ok "Exim: tls_eccurve = $v"
    else warn "Exim: tls_eccurve = $v, no ML-KEM"; hint "keep tls_eccurve = auto"; fi
  fi
  if have doveconf; then any=1
    v=$(doveconf -h ssl_curve_list 2>/dev/null)
    if [[ -z $v ]]; then ok "Dovecot: ssl_curve_list unset (library defaults)"
    elif [[ $v =~ $PQ_TLS_RE ]]; then ok "Dovecot: ssl_curve_list = $v"
    else warn "Dovecot: ssl_curve_list = $v"; hint "unset ssl_curve_list"; fi
  fi
  if have haproxy; then any=1
    info "HAProxy: $(haproxy -vv 2>/dev/null | grep -i 'built with' | grep -iE 'ssl|aws-lc' | head -n1)"
    v=$(grep -rhE '^[[:space:]]*(ssl-default-(bind|server)-curves|.*curves )' /etc/haproxy 2>/dev/null | head -n3)
    if [[ -n $v && ! $v =~ $PQ_TLS_RE ]]; then warn "HAProxy: curves without ML-KEM: $(echo $v)"
      hint "ssl-default-bind-curves X25519MLKEM768:X25519:P-256 ; backends: ssl-default-server-curves X25519MLKEM768"
    elif [[ -n $v ]]; then ok "HAProxy: $(echo $v)"; fi
  fi
  if have openvpn; then any=1
    info "OpenVPN: $(openvpn --version 2>/dev/null | head -n1 | cut -c1-80)"
    v=$(grep -rhE '^[[:space:]]*(tls-groups|ecdh-curve)' /etc/openvpn 2>/dev/null | head -n3)
    if [[ -n $v && ! $v =~ $PQ_TLS_RE ]]; then warn "OpenVPN: $(echo $v)"; hint "tls-groups X25519MLKEM768:X25519 (then X25519MLKEM768 only once every client runs OpenVPN 2.7+)"; fi
  fi
  if have swanctl; then any=1
    if grep -rqiE 'ke[0-9]_mlkem|mlkem' /etc/swanctl /etc/strongswan* 2>/dev/null; then ok "strongSwan: ML-KEM proposals present"
    else warn "strongSwan: no ML-KEM proposal"; hint "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768 (strongSwan 6.0+)"; fi
  fi
  if have wg && is_root; then
    local peers nopsk
    peers=$(wg show all preshared-keys 2>/dev/null)
    if [[ -n $peers ]]; then any=1
      nopsk=$(awk '$3=="(none)"' <<<"$peers" | wc -l)
      if [[ $nopsk -gt 0 ]]; then fail "WireGuard: $nopsk peer(s) without PresharedKey: handshake is X25519 only"
        hint "add a PresharedKey per peer (wg genpsk, or Rosenpass for a rotating PQ PSK)"
      else ok "WireGuard: every peer has a PresharedKey"; fi
    fi
  fi
  if have psql && is_root && have runuser && runuser -u postgres -- psql -Atqc 'select 1' >/dev/null 2>&1; then any=1
    local ssl ver; ssl=$(runuser -u postgres -- psql -Atqc 'show ssl'); ver=$(runuser -u postgres -- psql -Atqc 'show server_version_num')
    if [[ $ssl != on ]]; then info "PostgreSQL: ssl = off (only fine for local/unix-socket clients)"
    elif [[ $ver -ge 180000 ]]; then
      v=$(runuser -u postgres -- psql -Atqc 'show ssl_groups')
      if [[ $v =~ $PQ_TLS_RE ]]; then ok "PostgreSQL: ssl_groups = $v"; else warn "PostgreSQL: ssl_groups = $v"; hint "ssl_groups = 'X25519MLKEM768:X25519:prime256v1'"; fi
    else
      local la; la=$(runuser -u postgres -- psql -Atqc 'show listen_addresses')
      if [[ $la =~ ^(localhost|127\.0\.0\.1|::1|,| )*$ ]]; then info "PostgreSQL $((ver/10000)): TLS classical (ssl_ecdh_curve), but listen_addresses = $la: not exposed"
      else fail "PostgreSQL $((ver/10000)) with TLS on '$la': single ssl_ecdh_curve, no ML-KEM before PostgreSQL 18"; hint "upgrade to PostgreSQL 18+ and set ssl_groups"; fi
    fi
  fi
  [[ $any -eq 0 ]] && info "none of Apache, Postfix, Exim, Dovecot, HAProxy, OpenVPN, strongSwan, WireGuard, PostgreSQL found"
}

check_certs() {
  section "Certificates (signatures: inventory only)"
  is_root || { info "needs root"; return; }
  local files f alg
  files=$( { nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\+\([^;]*\);.*/\1/p';
             grep -rhoE '^[[:space:]]*SSLCertificateFile[[:space:]]+[^[:space:]]+' /etc/apache2 /etc/httpd 2>/dev/null | awk '{print $2}'; } | sort -u )
  [[ -z $files ]] && { info "no certificate referenced by nginx/Apache"; return; }
  while read -r f; do
    [[ -r $f ]] || continue
    alg=$("$OPENSSL_BIN" x509 -in "$f" -noout -text 2>/dev/null | sed -n 's/^ *Public Key Algorithm: //p;s/^ *Public-Key: (\(.*\))/\1/p;s/^ *NIST CURVE: //p' | paste -sd' ')
    info "$f: $alg, expires $("$OPENSSL_BIN" x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)"
  done <<<"$files"
  hint "no public CA issues ML-DSA certificates yet: keep these, plan ML-DSA for internal PKI (see README)"
}

check_live() {
  section "Live TLS handshakes on listening ports"
  if [[ $OPENSSL_PQ -ne 1 ]]; then
    info "local openssl cannot offer ML-KEM: probe this host from a PQ-capable one:"
    hint "pqc-check.sh --no-local --probe $(hostname -I 2>/dev/null | awk '{print $1}'):PORT,... --probe-ssh $(hostname -I 2>/dev/null | awk '{print $1}')"
    return
  fi
  have ss || { info "ss not found"; return; }
  if have nginx && is_root; then
    SNI_CANDIDATES=$(nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*server_name[[:space:]]\+\([^;]*\);.*/\1/p' |
      tr ' ' '\n' | grep -E '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' | awk '!s[$0]++' | head -n3 | paste -sd' ')
  fi
  local addr port scope tls=0 plain=""
  while read -r addr port scope; do
    [[ -z $port ]] && continue
    [[ ,$SKIP_PORTS, == *,$port,* ]] && continue
    local host=$addr; [[ $host == *:* ]] && host="[$host]"
    PROBE_LOOPBACK=0; [[ $scope == loopback ]] && PROBE_LOOPBACK=1
    if probe_tls "$host" "$port" "$addr:$port ($(ss -Hltnp "sport = :$port" 2>/dev/null | grep -o 'users:(("[^"]*' | head -n1 | cut -d'"' -f2))"; then tls=$((tls+1))
    else [[ " $plain " == *" $port "* ]] || plain+="$port "; fi
  done < <(listening_ports)
  PROBE_LOOPBACK=0
  [[ -n $plain ]] && info "not TLS (or no answer): ${plain% }"
  [[ $tls -eq 0 ]] && info "no TLS listener found"
  section "Live SSH key exchange"
  local p="" sshd; sshd=$(command -v sshd || echo /usr/sbin/sshd)
  is_root && p=$("$sshd" -T 2>/dev/null | awk 'tolower($1)=="port"{p=$2} END{print p}')
  p=${p:-22}
  if [[ -n $(ss -Hltn "sport = :$p" 2>/dev/null) ]]; then probe_ssh 127.0.0.1 "$p" "sshd 127.0.0.1:$p"
  else info "no SSH server listening on port $p"; fi
}

check_remote() {
  [[ -z $PROBE_TLS && -z $PROBE_SSH ]] && return
  section "Remote probes"
  if [[ -n $PROBE_TLS ]]; then
    if [[ $OPENSSL_PQ -ne 1 ]]; then fail "local openssl cannot offer ML-KEM, TLS probes skipped"
    else
      local t
      local hp sni
      for t in ${PROBE_TLS//,/ }; do
        hp=${t%%=*}; sni=""; [[ $t == *=* ]] && sni=${t#*=}
        probe_tls "${hp%:*}" "${hp##*:}" "$t" "$sni" || info "$t: not TLS or no answer"
      done
    fi
  fi
  if [[ -n $PROBE_SSH ]]; then
    local s
    for s in ${PROBE_SSH//,/ }; do
      if [[ $s == *:* ]]; then probe_ssh "${s%:*}" "${s##*:}" "ssh://$s"; else probe_ssh "$s" 22 "ssh://$s:22"; fi
    done
  fi
}

do_rollback() {
  is_root || die "--rollback needs root"
  local dir
  if [[ -n $ROLLBACK_ID ]]; then dir="$STATE_DIR/$ROLLBACK_ID"
  else   # newest run not rolled back yet
    local d; dir=""
    for d in "$STATE_DIR"/*/; do [[ -f $d/manifest && ! -e $d/rolled-back ]] && dir=${d%/}; done
  fi
  [[ -n $dir && -f $dir/manifest ]] || die "no run to roll back in $STATE_DIR"
  [[ -e $dir/rolled-back ]] && die "$dir was already rolled back"
  restore_files "$dir"
  local kind svc
  while IFS=$'\t' read -r kind svc; do
    [[ $kind == service ]] || continue
    case $svc in
      sshd) sshd -t && reload_service sshd && echo "sshd reloaded" ;;
      nginx) nginx -t 2>/dev/null && reload_service nginx && echo "nginx reloaded" ;;
    esac
  done <"$dir/manifest"
  date >"$dir/rolled-back"
  echo "rolled back $(basename "$dir"):"; grep -v '^service' "$dir/manifest" | sed 's/^/  /'
  exit 0
}

# ------------------------------------------------------------------ main ---

while [[ $# -gt 0 ]]; do
  case $1 in
    --apply) ACTION=apply ;;
    --rollback) ACTION=rollback; [[ ${2:-} =~ ^[0-9]{8}-[0-9]{6}$ ]] && { ROLLBACK_ID=$2; shift; } ;;
    --policy) POLICY=${2:-}; shift; [[ $POLICY =~ ^(hybrid|strict|cnsa)$ ]] || die "--policy hybrid|strict|cnsa" ;;
    --probe) PROBE_TLS=${2:-}; shift ;;
    --probe-ssh) PROBE_SSH=${2:-}; shift ;;
    --no-local) LOCAL=0 ;;
    --skip-ports) SKIP_PORTS=${2:-}; shift ;;
    --timeout) TIMEOUT=${2:-4}; shift ;;
    --quiet|-q) QUIET=1 ;;
    --json) JSON_FILE=${2:-}; shift; [[ -n "$JSON_FILE" ]] || die "--json FILE" ;;
    --exit-zero) EXIT_ZERO=1 ;;
    --no-color) C_OK=""; C_WARN=""; C_FAIL=""; C_FIX=""; C_DIM=""; C_B=""; C_0="" ;;
    -h|--help) usage ;;
    -V|--version) echo "$VERSION"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

[[ $ACTION == rollback ]] && do_rollback
if [[ -n $JSON_FILE ]]; then JREC=$(mktemp) || die "mktemp failed"; trap 'rm -f "$JREC"' EXIT; fi
[[ $ACTION == apply ]] && ! is_root && die "--apply needs root"
have timeout || die "timeout (coreutils) is required"

detect_openssl
check_platform
if [[ $LOCAL -eq 1 ]]; then
  check_openssl
  check_sshd
  check_ssh_client
  check_nginx
  check_other_services
  check_certs
  check_live
fi
check_remote

printf '\n%sSummary:%s %d OK, %d warning(s), %d failure(s)' "$C_B" "$C_0" "$N_OK" "$N_WARN" "$N_FAIL"
[[ $N_FIX -gt 0 ]] && printf ', %d fix(es) applied - undo with: pqc-check.sh --rollback %s' "$N_FIX" "$(basename "$RUN_DIR")"
printf '\n'
RC=0; [[ $N_WARN -gt 0 ]] && RC=1; [[ $N_FAIL -gt 0 ]] && RC=2
write_json "$RC"
[[ $EXIT_ZERO -eq 1 ]] && exit 0
exit "$RC"
