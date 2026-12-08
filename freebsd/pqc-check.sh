#!/bin/sh
# pqc-check.sh - post-quantum (PQC) readiness check and hardening for FreeBSD
# (and a read-only audit on OPNsense / pfSense).
#
# Same checks and output as linux/pqc-check.sh, in POSIX sh (no bash needed):
#   - OpenSSL (base and ports): version, ML-KEM groups
#   - OpenSSH server and client key exchange (mlkem768x25519-sha256)
#   - nginx: ssl_ecdh_curve / ssl_conf_command (tiered hybrid list)
#   - Postfix, HAProxy, OpenVPN, strongSwan, WireGuard: checked, fix by hand
#   - every listening TCP port: real TLS handshakes (PQ, legacy TLS, CA keys)
#   - signatures (SSH host keys, certificates): inventoried only
#
# Default is a read-only audit. --apply changes sshd, the ssh client and nginx
# only, with a backup, a syntax check and a reload; --rollback undoes the last
# --apply. On OPNsense/pfSense --apply is refused: their configs are generated
# from the GUI, see README.
#
# Usage: pqc-check.sh [--apply | --rollback [RUN_ID]] [--policy hybrid|strict|cnsa]
#                     [--probe HOST:PORT[=SNI][,...]] [--probe-ssh HOST[:PORT][,...]]
#                     [--no-local] [--skip-ports P1,P2] [--quiet] [--no-color]
#                     [--json FILE] [--exit-zero]
#
# Exit code: 0 = all OK, 1 = warnings, 2 = failures, 3 = usage/runtime error.
# --json FILE writes the results as JSON (see README); --exit-zero returns 0
# whatever the findings (3 still means a usage/runtime error).

VERSION="1.1.0"
ACTION=audit
POLICY=hybrid
ROLLBACK_ID=""
PROBE_TLS=""
PROBE_SSH=""
LOCAL=1
QUIET=0
SKIP_PORTS="22"
STATE_DIR="/var/backups/pqc-check"
TIMEOUT=4

PQ_TLS_RE='MLKEM'
PQ_SSH_RE='^(mlkem|sntrup)'
NGINX_HYBRID="X25519MLKEM768/X25519:prime256v1"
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
APPLIANCE=""
TMPD=$(mktemp -d -t pqc-check) || exit 3
trap 'rm -rf "$TMPD"' EXIT INT TERM

# ---------------------------------------------------------------- output ---

if [ -t 1 ]; then E=$(printf '\033'); C_OK="${E}[32m"; C_WARN="${E}[33m"; C_FAIL="${E}[31m"; C_FIX="${E}[36m"; C_DIM="${E}[2m"; C_B="${E}[1m"; C_0="${E}[0m"
else C_OK=""; C_WARN=""; C_FAIL=""; C_FIX=""; C_DIM=""; C_B=""; C_0=""; fi

section() { CUR_SECTION="$*"; [ "$QUIET" -eq 1 ] || printf '\n%s== %s ==%s\n' "$C_B" "$*" "$C_0"; }
ok()   { rec OK "$*"; N_OK=$((N_OK+1));     [ "$QUIET" -eq 1 ] || printf '  %s[ OK ]%s %s\n' "$C_OK" "$C_0" "$*"; }
info() { rec INFO "$*";                        [ "$QUIET" -eq 1 ] || printf '  %s[INFO]%s %s\n' "$C_DIM" "$C_0" "$*"; }
warn() { rec WARN "$*"; N_WARN=$((N_WARN+1)); printf '  %s[WARN]%s %s\n' "$C_WARN" "$C_0" "$*"; }
fail() { rec FAIL "$*"; N_FAIL=$((N_FAIL+1)); printf '  %s[FAIL]%s %s\n' "$C_FAIL" "$C_0" "$*"; }
fix()  { rec FIX "$*"; N_FIX=$((N_FIX+1));   printf '  %s[FIX ]%s %s\n' "$C_FIX" "$C_0" "$*"; }
hint() { rec HINT "$*";                        [ "$QUIET" -eq 1 ] || printf '         %s-> %s%s\n' "$C_DIM" "$*" "$C_0"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 3; }
# JSON: one record per line (status, section, message), separated by \037
rec() { [ -n "$JREC" ] || return 0; printf '%s\037%s\037%s\n' "$1" "$CUR_SECTION" "$(printf '%s' "$2" | tr '\n\t' '  ')" >>"$JREC"; }
write_json() {
  [ -n "$JSON_FILE" ] || return 0
  _h=$(hostname -f 2>/dev/null || hostname)
  awk -v FS="$(printf '\037')" -v host="$_h" -v date="$(date -u +%Y-%m-%dT%H:%M:%SZ)" -v os="freebsd" \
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

# Loopback-only listeners never put traffic on the wire: report, don't count.
PROBE_LOOPBACK=0
pfail() { if [ "$PROBE_LOOPBACK" -eq 1 ]; then info "$* [loopback only, not exposed]"; else fail "$*"; fi; }
pwarn() { if [ "$PROBE_LOOPBACK" -eq 1 ]; then info "$* [loopback only, not exposed]"; else warn "$*"; fi; }

# --------------------------------------------------------------- helpers ---

have() { command -v "$1" >/dev/null 2>&1; }
ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }
is_root() { [ "$(id -u)" -eq 0 ]; }
contains() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }     # contains HAYSTACK NEEDLE
matches() { printf '%s\n' "$1" | grep -Eq -- "$2"; }               # matches STRING ERE
in_list() { case ",$1," in *",$2,"*) return 0 ;; esac; return 1; }  # in_list A,B,C B
re_escape() { printf '%s' "$1" | sed 's/[][\.*^$?+(){}|/]/\\&/g'; }

OPENSSL_BIN=""; OPENSSL_VER=""; OPENSSL_PQ=0
detect_openssl() {
  # base OpenSSL vs ports OpenSSL: keep the newest
  for b in /usr/local/bin/openssl /usr/bin/openssl; do
    [ -x "$b" ] || continue
    v=$("$b" version 2>/dev/null | awk '$1=="OpenSSL"{print $2}' | sed 's/[-a-z].*//')
    [ -n "$v" ] || continue
    if [ -z "$OPENSSL_VER" ] || ! ver_ge "$OPENSSL_VER" "$v"; then OPENSSL_BIN=$b; OPENSSL_VER=$v; fi
  done
  [ -n "$OPENSSL_BIN" ] || return 0
  if ver_ge "$OPENSSL_VER" 3.5.0 && "$OPENSSL_BIN" list -tls1_3 -tls-groups 2>/dev/null >"$TMPD/groups" && grep -q "$PQ_TLS_RE" "$TMPD/groups"; then
    OPENSSL_PQ=1
  fi
}

detect_appliance() {
  if [ -d "${PQC_ROOT:-}/usr/local/opnsense" ]; then APPLIANCE="OPNsense $(cat "${PQC_ROOT:-}/usr/local/opnsense/version/core" 2>/dev/null | sed -n 's/.*"product_version": *"\([^"]*\)".*/\1/p')"
  elif [ -f /etc/platform ] && grep -qi pfsense /etc/platform; then APPLIANCE="pfSense"; fi
}

begin_change() {
  [ -n "$RUN_DIR" ] && return 0
  RUN_DIR="$STATE_DIR/$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$RUN_DIR/files" || die "cannot create $RUN_DIR"
  chmod 700 "$STATE_DIR" "$RUN_DIR"
  : >"$RUN_DIR/manifest"
}
backup_file() {
  begin_change
  f=$1
  grep -qx "modified	$f" "$RUN_DIR/manifest" && return 0
  grep -qx "created	$f" "$RUN_DIR/manifest" && return 0
  if [ -e "$f" ]; then
    mkdir -p "$RUN_DIR/files$(dirname "$f")"
    cp -p "$f" "$RUN_DIR/files$f"
    printf 'modified\t%s\n' "$f" >>"$RUN_DIR/manifest"
  else
    printf 'created\t%s\n' "$f" >>"$RUN_DIR/manifest"
  fi
}
note_service() { begin_change; grep -qx "service	$1" "$RUN_DIR/manifest" || printf 'service\t%s\n' "$1" >>"$RUN_DIR/manifest"; }
restore_files() {   # restore_files RUN_DIR [PATH]: one path, or every file of the run
  dir=$1; only=${2:-}
  while IFS='	' read -r kind path; do
    [ -n "$only" ] && [ "$path" != "$only" ] && continue
    case $kind in
      modified) cp -p "$dir/files$path" "$path" ;;
      created)  rm -f "$path" ;;
    esac
  done <"$dir/manifest"
}
reload_service() {
  case $1 in
    sshd)  service sshd reload >/dev/null 2>&1 ;;
    nginx) service nginx reload >/dev/null 2>&1 || nginx -s reload ;;
  esac
}

# --------------------------------------------------------------- probes ----

starttls_for_port() {
  case $1 in
    25|587) echo smtp ;; 110) echo pop3 ;; 143) echo imap ;; 21) echo ftp ;;
    5432) echo postgres ;; 3306) echo mysql ;; 389) echo ldap ;; 5222) echo xmpp ;; 4190) echo sieve ;;
  esac
}

# tls_handshake HOST PORT GROUPS [SNI] -> "PROTO GROUP" or nothing
tls_handshake() {
  h=$1; p=$2; g=$3; s=${4:-}
  st=$(starttls_for_port "$p")
  [ -z "$s" ] && ! matches "$h" '^[][0-9.:]+$' && s=$h
  set -- -brief -connect "$h:$p" -groups "$g"
  [ -n "$s" ] && set -- "$@" -servername "$s"
  [ -n "$st" ] && set -- "$@" -starttls "$st"
  timeout "$TIMEOUT" "$OPENSSL_BIN" s_client "$@" </dev/null >"$TMPD/hs" 2>&1
  proto=$(sed -n 's/^Protocol version: *//p' "$TMPD/hs" | head -n1)
  [ -z "$proto" ] && return 0
  grp=$(sed -n 's/^Negotiated TLS1.3 group: *//p' "$TMPD/hs" | head -n1)
  if [ -z "$grp" ] || [ "$grp" = "<NULL>" ]; then
    grp=$(sed -En 's/^(Peer|Server) Temp Key: *(ECDH, )?([^,]*).*/\3/p' "$TMPD/hs" | head -n1)
  fi
  echo "$proto ${grp:-?}"
}

SNI_CANDIDATES=""
PROBE_SNI=""
# probe_tls HOST PORT LABEL [SNI]: returns 1 when the port does not speak TLS
probe_tls() {
  ph=$1; pp=$2; label=${3:-$1:$2}; PROBE_SNI=${4:-}
  r1=$(tls_handshake "$ph" "$pp" "X25519MLKEM768:X25519:prime256v1:secp384r1" "$PROBE_SNI")
  if [ -z "$r1" ] && [ -z "$PROBE_SNI" ]; then
    for c in $SNI_CANDIDATES; do
      r1=$(tls_handshake "$ph" "$pp" "X25519MLKEM768:X25519:prime256v1:secp384r1" "$c")
      if [ -n "$r1" ]; then PROBE_SNI=$c; label="$label sni=$c"; break; fi
    done
  fi
  if [ -z "$r1" ]; then
    r3=$(tls_handshake "$ph" "$pp" "X25519:prime256v1:secp384r1" "$PROBE_SNI")
    [ -z "$r3" ] && return 1
    case $r3 in TLSv1.3*) pfail "$label: TLS 1.3, classical key exchange only (${r3#* })" ;;
                *) pfail "$label: ${r3%% *} only, no TLS 1.3, classical key exchange (${r3#* })" ;; esac
  elif matches "${r1#* }" "$PQ_TLS_RE"; then
    r2=$(tls_handshake "$ph" "$pp" "*X25519:*X25519MLKEM768" "$PROBE_SNI")
    if matches "${r2#* }" "$PQ_TLS_RE"; then
      r3=""
      [ "$POLICY" = strict ] && r3=$(tls_handshake "$ph" "$pp" "X25519:prime256v1:secp384r1" "$PROBE_SNI")
      if [ -n "$r3" ]; then pwarn "$label: hybrid PQ enforced, classical clients still accepted (${r3#* })"
      else ok "$label: ${r1%% *}, hybrid PQ enforced (${r1#* })"; fi
    else
      pwarn "$label: hybrid PQ accepted but not enforced: a client preferring X25519 gets ${r2#* }"
      hint "server group list should put the hybrid in its own tier, e.g. $NGINX_HYBRID"
    fi
  else
    case $r1 in TLSv1.3*) pfail "$label: TLS 1.3, classical key exchange only (${r1#* })" ;;
                *) pfail "$label: ${r1%% *} only, no TLS 1.3, classical key exchange (${r1#* })" ;; esac
  fi
  tls_extras "$ph" "$pp" "$PROBE_SNI"
  return 0
}

# legacy protocols, CNSA-level hybrid, CA keys in the served chain
tls_extras() {
  eh=$1; ep=$2; es=$3
  st=$(starttls_for_port "$ep")
  for v in tls1 tls1_1; do
    set -- -brief -connect "$eh:$ep" "-$v" -cipher 'DEFAULT:@SECLEVEL=0'
    [ -n "$es" ] && set -- "$@" -servername "$es"
    [ -n "$st" ] && set -- "$@" -starttls "$st"
    if timeout "$TIMEOUT" "$OPENSSL_BIN" s_client "$@" </dev/null 2>&1 | grep -Eq '^Protocol version: TLSv1(\.1)?$'; then
      pwarn "  $(echo "$v" | tr _ .) still accepted: obsolete, disable it"
    fi
  done
  r=$(tls_handshake "$eh" "$ep" "SecP384r1MLKEM1024" "$es")
  if [ -n "$r" ]; then [ "$POLICY" = cnsa ] && ok "  SecP384r1MLKEM1024 (ML-KEM-1024 + P-384, CNSA 2.0 level) accepted"
  elif [ "$POLICY" = cnsa ]; then pwarn "  SecP384r1MLKEM1024 (ML-KEM-1024 + P-384) not accepted"; hint "group list: $NGINX_CNSA"; fi
  # CA keys: the CAs the server sends (leaf excluded), plus the root the chain ends
  # at in the local trust store, which servers usually don't send
  set -- -showcerts -connect "$eh:$ep"
  [ -n "$es" ] && set -- "$@" -servername "$es"
  [ -n "$st" ] && set -- "$@" -starttls "$st"
  timeout "$TIMEOUT" "$OPENSSL_BIN" s_client "$@" </dev/null >"$TMPD/sc" 2>/dev/null
  sed -n '/-BEGIN CERTIFICATE-/,/-END CERTIFICATE-/p' "$TMPD/sc" >"$TMPD/chain"
  "$OPENSSL_BIN" storeutl -noout -text -certs "$TMPD/chain" 2>/dev/null | awk "$CA_AWK" | awk -F'|' '$5!=""' >"$TMPD/certs"
  [ -s "$TMPD/certs" ] || return 0
  vrc=$(sed -n 's/^ *Verify return code: \([0-9]*\).*/\1/p' "$TMPD/sc" | tail -n1)
  awk -F'|' '$1>=1 && $2=="P-256" {print $5}' "$TMPD/certs" >"$TMPD/p256"
  tski=$(tail -n1 "$TMPD/certs" | cut -d'|' -f3); taki=$(tail -n1 "$TMPD/certs" | cut -d'|' -f4)
  if [ -n "$taki" ] && [ "$taki" != "$tski" ]; then      # top certificate is not a root
    load_roots
    awk -F'|' -v k="$taki" '$3==k {print $5 ", root from the local trust store"; exit}' "$TMPD/roots" >>"$TMPD/p256"
  fi
  while IFS= read -r ca; do
    [ -z "$ca" ] && continue
    if [ "$vrc" = 0 ]; then
      pfail "  chain has a P-256 CA key ($ca): Chrome 164+ blocks it from $P256_CA_DEADLINE"
    else
      pwarn "  chain has a P-256 CA key ($ca), not trusted by this host: a private CA is not concerned; a public one is blocked by Chrome 164+ from $P256_CA_DEADLINE"
    fi
    hint "use a chain whose CA keys, root included, are P-384 or RSA-3072+ (e.g. Let's Encrypt YE1 > Root YE > ISRG Root X2)"
  done <"$TMPD/p256"
}

# Public P-256 roots of the local trust store (Mozilla bundle ~ Chrome Root Store),
# loaded once into $TMPD/roots: "index|curve|SKI|AKI|subject" lines
load_roots() {
  [ -f "$TMPD/roots" ] && return 0
  : >"$TMPD/roots"
  lr_d=$("$OPENSSL_BIN" version -d 2>/dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"/\1/p')
  for lr_f in "${SSL_CERT_FILE:-}" "$lr_d/cert.pem" /etc/ssl/cert.pem /usr/local/share/certs/ca-root-nss.crt /usr/local/etc/ssl/cert.pem; do
    [ -n "$lr_f" ] && [ -s "$lr_f" ] || continue
    "$OPENSSL_BIN" storeutl -noout -text -certs "$lr_f" 2>/dev/null | awk "$CA_AWK" | awk -F'|' '$2=="P-256" && $3!=""' >"$TMPD/roots"
    return 0
  done
}

probe_ssh() {
  sh_=$1; sp=$2; label=${3:-ssh://$1:$2}
  set -- -vv -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no \
         -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout="$TIMEOUT" \
         -o LogLevel=DEBUG2 -p "$sp"
  timeout $((TIMEOUT+2)) ssh "$@" "pqc-probe@$sh_" true >"$TMPD/ssh" 2>&1
  srv=$(sed -n '/peer server KEXINIT proposal/{n;s/^debug2: KEX algorithms: //p;}' "$TMPD/ssh" | head -n1)
  kex=$(sed -n 's/^debug1: kex: algorithm: //p' "$TMPD/ssh" | head -n1)
  if [ -z "$srv" ]; then info "$label: no SSH answer"; return 0; fi
  if in_list "$srv" mlkem768x25519-sha256; then
    if [ "$POLICY" = strict ]; then
      classic=$(timeout $((TIMEOUT+2)) ssh "$@" -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256 "pqc-probe@$sh_" true 2>&1 | sed -n 's/^debug1: kex: algorithm: //p' | grep -v 'no match' | head -n1)
      if [ -n "$classic" ]; then warn "$label: ML-KEM offered, classical key exchange still accepted ($classic)"
      else ok "$label: PQ key exchange only (negotiated ${kex:-?})"; fi
    else ok "$label: ML-KEM hybrid offered (negotiated with this client: ${kex:-?})"; fi
  elif contains "$srv" sntrup761x25519-sha512; then
    warn "$label: only sntrup761x25519 (NTRU Prime hybrid, not FIPS 203 ML-KEM); server OpenSSH < 9.9"
  else
    fail "$label: no PQ key exchange offered (server: ${srv%%,ext-info*})"
  fi
}

# listening TCP sockets -> "addr port scope"
listening_ports() {
  sockstat -46lq -P tcp 2>/dev/null | awk '{print $6}' | while read -r a; do
    port=${a##*:}; addr=${a%:*}; scope=exposed
    case $addr in '*'|0.0.0.0|::) addr=127.0.0.1 ;; 127.*|::1) scope=loopback ;; esac
    case $addr in *%*) addr=${addr%%%*} ;; esac
    echo "$addr $port $scope"
  done | sort -u -k2,2n -k1,1
}

# ---------------------------------------------------------------- checks ---

check_platform() {
  section "Platform"
  info "$(hostname) - $(uname -sr)${APPLIANCE:+ - $APPLIANCE} - pqc-check $VERSION, policy $POLICY, mode $ACTION"
  is_root || info "not running as root: sshd -T, service configs and --apply need root"
  [ -n "$APPLIANCE" ] && info "$APPLIANCE: audit only, change settings in the GUI (see README)"
}

check_openssl() {
  section "OpenSSL"
  [ -n "$OPENSSL_BIN" ] || { fail "openssl not found"; return; }
  v=$("$OPENSSL_BIN" version)
  if ! ver_ge "$OPENSSL_VER" 3.5.0; then
    fail "$v ($OPENSSL_BIN): ML-KEM (FIPS 203) needs OpenSSL >= 3.5"
    hint "FreeBSD 15.0+ ships OpenSSL 3.5 in base; otherwise security/openssl35 from ports"
    return
  fi
  if [ "$OPENSSL_PQ" -eq 1 ]; then ok "$v ($OPENSSL_BIN), TLS groups: $(tr ':' '\n' <"$TMPD/groups" | grep "$PQ_TLS_RE" | paste -sd' ' -)"
  else fail "$v: no ML-KEM TLS group available"; fi
  if ! ver_ge "$OPENSSL_VER" 3.5.6 || { ver_ge "$OPENSSL_VER" 3.6.0 && ! ver_ge "$OPENSSL_VER" 3.6.2; }; then
    warn "OpenSSL $OPENSSL_VER: CVE-2026-2673, a group list that uses DEFAULT loses its hybrid tier"
    hint "upgrade to 3.5.6+ / 3.6.2+, or list the groups explicitly (the live probes show the effect)"
  fi
  for cnf in /etc/ssl/openssl.cnf /usr/local/openssl/openssl.cnf; do
    [ -r "$cnf" ] || continue
    lines=$(grep -iE '^[[:space:]]*(Groups|Curves)[[:space:]]*=' "$cnf")
    [ -z "$lines" ] && continue
    if matches "$lines" "$PQ_TLS_RE"; then ok "$cnf sets groups, hybrid included"
    else fail "$cnf restricts TLS groups without ML-KEM: $(echo $lines)"; fi
  done
}

ssh_pq_list() {
  ssh -Q kex 2>/dev/null >"$TMPD/kex"
  for k in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
    grep -qx "$k" "$TMPD/kex" && echo "$k"
  done
}

SSHD_CONF=/etc/ssh/sshd_config
check_sshd() {
  section "OpenSSH server"
  sshd=/usr/sbin/sshd
  # ports or appliances may run their own sshd
  # (OPNsense has no base sshd at all; a setproctitle'd listener may not match pgrep -f)
  if [ -x /usr/local/sbin/sshd ] && { [ ! -x /usr/sbin/sshd ] || pgrep -qf /usr/local/sbin/sshd; }; then
    sshd=/usr/local/sbin/sshd; SSHD_CONF=/usr/local/etc/ssh/sshd_config; fi
  SSHD_BIN=$sshd
  [ -x "$sshd" ] || { info "sshd not installed"; return; }
  info "$(ssh -V 2>&1)"
  is_root || { info "sshd -T needs root, server config not checked"; return; }
  eff=$("$sshd" -T -f "$SSHD_CONF" 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  [ -n "$eff" ] || { fail "sshd -T failed, cannot read the effective configuration"; return; }
  pq=$(echo "$eff" | tr ',' '\n' | grep -E "$PQ_SSH_RE" | paste -sd, -)
  classical=$(echo "$eff" | tr ',' '\n' | grep -vE "$PQ_SSH_RE" | paste -sd, -)
  status=ok
  if in_list "$pq" mlkem768x25519-sha256; then
    if [ "$POLICY" = strict ] && [ -n "$classical" ]; then warn "ML-KEM offered, but classical kex still accepted: $classical"; status=fix
    else ok "key exchange: $eff"; fi
  elif [ -n "$pq" ]; then
    warn "only $pq offered (NTRU Prime, not ML-KEM): OpenSSH 9.9+ adds mlkem768x25519-sha256"
    [ "$POLICY" = strict ] && [ -n "$classical" ] && status=fix
  else fail "no PQ key exchange accepted: $eff"; status=fix; fi
  for f in "$(dirname "$SSHD_CONF")"/ssh_host_*_key.pub; do
    [ -r "$f" ] || continue
    kt=$(ssh-keygen -lf "$f" 2>/dev/null | awk '{print $4, $1 " bits"}')
    [ -z "$kt" ] && { info "$f: unreadable host key (stale file?)"; continue; }
    case $kt in "(RSA) 1024 "*|"(RSA) 2048 "*) info "host key $kt: classical; RSA-2048 is 112-bit security, NIST deprecates it after 2030" ;;
                *) info "host key $kt (classical signature, nothing to change yet)" ;; esac
  done
  [ "$status" = fix ] || return 0
  if [ "$ACTION" != apply ]; then hint "run with --apply to fix"; return; fi
  [ -n "$APPLIANCE" ] && { hint "$APPLIANCE: set the key exchange in the GUI (System > Settings > Administration > Secure Shell)"; return; }
  apply_sshd "$sshd" "$eff"
}

apply_sshd() {
  sshd=$1; eff=$2
  pq=$(ssh_pq_list | paste -sd, -)
  [ -n "$pq" ] || { fail "this OpenSSH has no PQ key exchange: upgrade first"; return; }
  if [ "$POLICY" = strict ]; then want=$pq
  else want=$(printf '%s,%s\n' "$pq" "$eff" | tr ',' '\n' | awk 'NF && !s[$0]++' | paste -sd, -); fi
  backup_file "$SSHD_CONF"
  # first value wins in sshd_config: put our block at the very top
  { printf '# BEGIN pqc-check (policy %s)\nKexAlgorithms %s\n# END pqc-check\n' "$POLICY" "$want"
    sed '/^# BEGIN pqc-check/,/^# END pqc-check/d' "$SSHD_CONF"; } >"$TMPD/sshd_config"
  cat "$TMPD/sshd_config" >"$SSHD_CONF"
  if ! "$sshd" -t -f "$SSHD_CONF" 2>/dev/null; then restore_files "$RUN_DIR" "$SSHD_CONF"; fail "sshd -t rejected the change, restored"; return; fi
  got=$("$sshd" -T -f "$SSHD_CONF" 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  if [ "$got" != "$want" ]; then restore_files "$RUN_DIR" "$SSHD_CONF"; fail "effective KexAlgorithms differs from the block written, restored"; return; fi
  note_service sshd
  if reload_service sshd; then fix "sshd: KexAlgorithms $want ($SSHD_CONF, reloaded; open sessions are kept)"
  else fail "sshd reload failed; config is valid, reload by hand"; fi
}

check_ssh_client() {
  section "OpenSSH client"
  have ssh || { info "ssh client not installed"; return; }
  eff=$(ssh -G pqc-check.invalid 2>/dev/null | awk 'tolower($1)=="kexalgorithms"{print $2}')
  first=${eff%%,*}
  pq=$(ssh_pq_list | head -n1)
  [ -n "$pq" ] || { fail "this ssh client has no PQ key exchange ($(ssh -V 2>&1))"; return; }
  if matches "$first" "$PQ_SSH_RE"; then
    if [ "$first" = "$pq" ]; then ok "client offers $first first"; return; fi
    warn "client offers $first first, $pq is available"
  elif in_list "$eff" "$pq"; then warn "client offers $first before $pq"
  else fail "client does not offer any PQ key exchange: $eff"; fi
  hint "client fix: KexAlgorithms $pq,... at the top of /etc/ssh/ssh_config"
}

nginx_value_state() {
  v=$1
  [ "$v" = auto ] && { echo ok; return; }
  matches "$v" "$PQ_TLS_RE" || { echo classical; return; }
  [ "$POLICY" = cnsa ] && ! contains "$v" SecP384r1MLKEM1024 && { echo notier; return; }
  contains "$v" / || { echo notier; return; }
  tier1=$(echo "${v%%/*}" | tr -d '?' | tr ':' '\n' | grep -v "$PQ_TLS_RE")
  if [ -z "$tier1" ]; then echo ok; else echo notier; fi
}

check_nginx() {
  section "nginx"
  have nginx || { info "nginx not installed"; return; }
  V=$(nginx -V 2>&1)
  lib=$(echo "$V" | sed -n 's/.*running with OpenSSL \([0-9.]*\).*/\1/p' | head -n1)
  [ -z "$lib" ] && lib=$(echo "$V" | sed -n 's/.*built with OpenSSL \([0-9.]*\).*/\1/p' | head -n1)
  info "$(echo "$V" | head -n1), OpenSSL ${lib:-unknown}"
  is_root || { info "nginx -T needs root, config not checked"; return; }
  nginx -T >"$TMPD/nginx" 2>/dev/null || { fail "nginx -T failed"; return; }
  awk '/^# configuration file .*:$/{f=$4; sub(/:$/,"",f); next}
       {sub(/#.*/,"")}
       /^[ \t]*ssl_ecdh_curve[ \t]+[^; \t]+[ \t]*;/{v=$2; sub(/;$/,"",v); print f "|" v "|curve"}
       /^[ \t]*(proxy_)?ssl_conf_command[ \t]+(Groups|Curves)[ \t]+/{v=$3; sub(/;$/,"",v); print f "|" v "|cmd"}' "$TMPD/nginx" >"$TMPD/nginx_groups"
  : >"$TMPD/nginx_todo"
  while IFS='|' read -r file v kind; do
    case $(nginx_value_state "$v") in
      ok) ok "$file: $v" ;;
      notier) if [ "$POLICY" = cnsa ]; then warn "$file: '$v': no ML-KEM-1024 hybrid in the first tier (cnsa)"
              else warn "$file: '$v': hybrid accepted, but a client preferring X25519 gets classical"; fi
              [ "$kind" = curve ] && echo "$file|$v" >>"$TMPD/nginx_todo" ;;
      classical) fail "$file: '$v' has no ML-KEM group"
                 [ "$kind" = curve ] && echo "$file|$v" >>"$TMPD/nginx_todo" ;;
    esac
  done <"$TMPD/nginx_groups"
  grep -Eq '^[[:space:]]*(listen[^;]*ssl|ssl[[:space:]]+on)' "$TMPD/nginx" || { info "no TLS listener configured"; return; }
  if [ ! -s "$TMPD/nginx_groups" ]; then
    if [ -n "$lib" ] && ver_ge "$lib" 3.5.0; then ok "no group override: OpenSSL $lib defaults put X25519MLKEM768 in its own tier"
    else fail "nginx uses OpenSSL ${lib:-?}: no ML-KEM possible"; fi
  fi
  [ -s "$TMPD/nginx_todo" ] || return 0
  if [ -n "$lib" ] && ! ver_ge "$lib" 3.5.0; then hint "nginx runs with OpenSSL $lib: upgrade first, a hybrid group name would stop nginx"; return; fi
  if [ "$ACTION" != apply ]; then hint "fix: ssl_ecdh_curve $NGINX_HYBRID; (run with --apply)"; return; fi
  changed=""
  while IFS='|' read -r f old; do
    if [ "$POLICY" = cnsa ]; then new=$NGINX_CNSA
    else
      rest=$(echo "$old" | tr -d '?' | tr ':/' '\n\n' | grep -vE "$PQ_TLS_RE|^auto$" | awk 'NF && !s[$0]++' | paste -sd: -)
      if [ -n "$rest" ]; then new="X25519MLKEM768/$rest"; else new=$NGINX_HYBRID; fi
    fi
    backup_file "$f"
    sed -i '' -E "s|^([[:space:]]*ssl_ecdh_curve[[:space:]]+)$(re_escape "$old")([[:space:]]*;)|\1${new}\2|" "$f"
    changed="$changed $f"
  done <"$TMPD/nginx_todo"
  if nginx -t 2>/dev/null; then
    note_service nginx
    if reload_service nginx; then fix "nginx: ssl_ecdh_curve set to a tiered hybrid list in$changed (reloaded)"
    else fail "nginx reload failed"; fi
  else
    for f in $changed; do restore_files "$RUN_DIR" "$f"; done
    fail "nginx -t rejected the change, files restored"
  fi
}

check_other_services() {
  section "Other TLS / VPN services (checked, fix by hand)"
  any=0
  if have postconf; then any=1
    v=$(postconf -h tls_eecdh_auto_curves 2>/dev/null)
    info "Postfix $(postconf -h mail_version 2>/dev/null): tls_eecdh_auto_curves = ${v:-<empty>}"
    if [ -n "$v" ] && ! matches "$v" "$PQ_TLS_RE"; then
      warn "Postfix: explicit curve list without ML-KEM, port 25 stays classical"
      hint "postconf -e 'tls_eecdh_auto_curves =' 'tls_ffdhe_auto_groups ='; postfix check && postfix reload (never enforce PQ on port 25)"
    fi
  fi
  if have haproxy; then any=1
    v=$(grep -rhE '^[[:space:]]*ssl-default-(bind|server)-curves' /usr/local/etc/haproxy* 2>/dev/null | head -n3)
    if [ -n "$v" ] && ! matches "$v" "$PQ_TLS_RE"; then warn "HAProxy: curves without ML-KEM: $(echo $v)"; hint "ssl-default-bind-curves X25519MLKEM768:X25519:P-256"; fi
  fi
  if have openvpn; then any=1
    v=$(grep -rhE '^[[:space:]]*(tls-groups|ecdh-curve)' /usr/local/etc/openvpn /var/etc/openvpn 2>/dev/null | head -n3)
    if [ -n "$v" ] && ! matches "$v" "$PQ_TLS_RE"; then warn "OpenVPN: $(echo $v)"; hint "tls-groups X25519MLKEM768:X25519 (OpenVPN 2.7+, OpenSSL 3.5+)"; fi
    [ -n "$APPLIANCE" ] && [ -d /var/etc/openvpn ] && info "OpenVPN instances: $(ls /var/etc/openvpn/*.conf 2>/dev/null | wc -l | tr -d ' ') config file(s) in /var/etc/openvpn"
  fi
  # on OPNsense, IPsec and WireGuard are checked per connection/peer in check_opnsense
  case $APPLIANCE in OPNsense*) skipvpn=1 ;; *) skipvpn=0 ;; esac
  if [ "$skipvpn" -eq 0 ] && have swanctl; then any=1
    if grep -rqi mlkem /usr/local/etc/swanctl /usr/local/etc/strongswan* 2>/dev/null; then ok "strongSwan: ML-KEM proposals present"
    elif [ -n "$(find /usr/local/etc/swanctl -name '*.conf' -size +0 2>/dev/null | head -n1)" ]; then
      warn "strongSwan: no ML-KEM proposal"; hint "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768 (strongSwan 6.0+)"
    else info "strongSwan installed, no connection configured"; fi
  fi
  if [ "$skipvpn" -eq 0 ] && have wg && is_root; then
    wg show all preshared-keys 2>/dev/null >"$TMPD/wg"
    if [ -s "$TMPD/wg" ]; then any=1
      nopsk=$(awk '$3=="(none)"' "$TMPD/wg" | wc -l | tr -d ' ')
      if [ "$nopsk" -gt 0 ]; then fail "WireGuard: $nopsk peer(s) without PresharedKey: handshake is X25519 only"
        hint "add a PresharedKey per peer (wg genpsk, or Rosenpass for a rotating PQ PSK)"
      else ok "WireGuard: every peer has a PresharedKey"; fi
    fi
  fi
  [ "$any" -eq 0 ] && info "none of Postfix, HAProxy, OpenVPN, strongSwan, WireGuard found"
}

# ------------------------------------------------------------- OPNsense ---
# OPNsense generates sshd_config, lighttpd, swanctl, OpenVPN and WireGuard
# configs from /conf/config.xml: read both, report, and point to the GUI page.
# PQC_ROOT (env) prefixes every path, to audit a copied tree offline.
xml_value() {   # xml_value SECTION TAG: first <TAG> inside the first <SECTION> block of config.xml
  sed -n "/<$1>/,/<\/$1>/s/.*<$2>\(.*\)<\/$2>.*/\1/p" "$R/conf/config.xml" 2>/dev/null | head -n1
}

check_opnsense() {
  R=${PQC_ROOT:-}
  section "OPNsense (generated configs)"
  [ -r "$R/conf/config.xml" ] || { info "$R/conf/config.xml not readable (run as root)"; return; }

  # SSH: custom kex list, PQ host keys, OpenSSH 10.6 WarnWeakCrypto
  kexcfg=$(xml_value ssh kex)
  if [ -z "$kexcfg" ]; then ok "SSH key exchange: GUI default (OpenSSH list, ML-KEM hybrid first)"
  elif matches "$kexcfg" 'mlkem'; then ok "SSH key exchange (GUI list): $kexcfg"
  elif matches "$kexcfg" 'sntrup'; then warn "SSH key exchange (GUI list) has sntrup761 but no ML-KEM: $kexcfg"
  else fail "SSH key exchange (GUI list) has no PQ algorithm: $kexcfg"; fi
  if [ -n "$kexcfg" ] && ! matches "$kexcfg" 'mlkem'; then
    hint "System > Settings > Administration > Secure Shell > Key exchange algorithms: add mlkem768x25519-sha256 (or clear the list)"
  fi
  if [ -f "$R/conf/sshd/ssh_host_mldsa44_ed25519_key.pub" ]; then
    if grep -q '^ssh-mldsa44-ed25519@openssh.com' "$R/conf/sshd/ssh_host_mldsa44_ed25519_key.pub"; then
      warn "experimental ML-DSA host key (@openssh.com, pre-10.6 format): OpenSSH 10.6 cannot load it"
      hint "rm /conf/sshd/ssh_host_mldsa44_ed25519_key* and restart sshd from the GUI to regenerate it"
    else
      ok "hybrid post-quantum SSH host key present (ssh-mldsa44-ed25519)"
      hint "clients with OpenSSH 10.6+ can pin it: HostKeyAlgorithms ssh-mldsa44-ed25519 (update known_hosts once)"
    fi
  else
    info "no ML-DSA host key in /conf/sshd (OPNsense adds it with OpenSSH 10.6+)"
  fi
  hk=$(xml_value ssh keys)
  [ -n "$hk" ] && info "SSH host key algorithms restricted in the GUI: $hk"

  # Web GUI (lighttpd): group selection and minimum protocol
  lc=""
  for f in "$R/usr/local/etc/lighttpd_webgui/lighttpd.conf" "$R/var/etc/lighty-webConfigurator.conf"; do
    [ -r "$f" ] && { lc=$f; break; }
  done
  if [ -z "$lc" ]; then info "web GUI lighttpd config not found"
  elif ! grep -q 'ssl.engine *= *"enable"' "$lc"; then warn "web GUI without TLS ($lc)"
  else
    if grep -Eq '"Groups"|"Curves"' "$lc"; then
      g=$(sed -En 's/.*"(Groups|Curves)" *=> *"([^"]*)".*/\2/p' "$lc" | head -n1)
      if matches "$g" "$PQ_TLS_RE"; then ok "web GUI TLS groups: $g"; else fail "web GUI TLS groups without ML-KEM: $g"; fi
    else
      ok "web GUI TLS groups: OpenSSL defaults (X25519MLKEM768 offered)"
    fi
    if grep -q -- '-ServerPreference' "$lc"; then
      warn "web GUI: Options -ServerPreference, the client picks the group: hybrid accepted, not enforced"
      hint "browsers send X25519MLKEM768 first, so they get it anyway; OPNsense has no GUI field for this (core default)"
    fi
    minp=$(sed -n 's/.*"MinProtocol" *=> *"\([^"]*\)".*/\1/p' "$lc" | head -n1)
    case $minp in
      TLSv1.3) ok "web GUI: MinProtocol TLSv1.3 (hybrid for every client that supports it)" ;;
      TLSv1.2) ok "web GUI: MinProtocol TLSv1.2" ;;
      TLSv1|TLSv1.1) warn "web GUI: MinProtocol $minp (custom cipher list with TLS 1.2 suites lowers it)"
                     hint "System > Settings > Administration > SSL Ciphers: keep TLS 1.3 suites only, or clear the list" ;;
    esac
  fi

  # IPsec (swanctl generated from VPN > IPsec)
  sc="$R/usr/local/etc/swanctl/swanctl.conf"
  # IKE (proposals) and ESP (esp_proposals) key exchanges, wherever they sit on the line; comments ignored
  [ -s "$sc" ] && sed 's/#.*//' "$sc" | grep -oE '(esp_)?proposals[[:space:]]*=[[:space:]]*[^[:space:]}]+' >"$TMPD/props"
  if [ -s "$TMPD/props" ]; then
    n=$(grep -c . "$TMPD/props"); pqn=$(grep -c mlkem "$TMPD/props")
    if [ "$pqn" -eq "$n" ]; then ok "IPsec: $n IKE/ESP proposal(s), all with ML-KEM"
    else warn "IPsec: $((n-pqn)) of $n IKE/ESP proposal(s) without ML-KEM: $(grep -v mlkem "$TMPD/props" | sed 's/[[:space:]]//g' | paste -sd' ' -)"
         hint "VPN > IPsec > Connections: add ML-KEM 768 as additional key exchange (ke1), e.g. aes256gcm16-prfsha384-x25519-ke1_mlkem768 (strongSwan 6.0+)"; fi
  else info "IPsec: no connection configured"; fi

  # OpenVPN instances
  ovpn=$(ls "$R"/var/etc/openvpn/*.conf 2>/dev/null)
  if [ -n "$ovpn" ]; then
    for f in $ovpn; do
      g=$(sed -En 's/^[[:space:]]*(tls-groups|ecdh-curve)[[:space:]]+//p' "$f" | head -n1)
      if [ -z "$g" ]; then ok "OpenVPN $(basename "$f"): library default groups (hybrid with OpenVPN 2.7 + OpenSSL 3.5)"
      elif matches "$g" "$PQ_TLS_RE"; then ok "OpenVPN $(basename "$f"): $g"
      else warn "OpenVPN $(basename "$f"): groups $g, no ML-KEM"; fi
    done
    have openvpn && info "$(openvpn --version 2>/dev/null | head -n1 | cut -c1-90)"
  else info "OpenVPN: no instance"; fi

  # WireGuard: PresharedKey on every peer (read from the generated configs)
  wgf=$(ls "$R"/usr/local/etc/wireguard/*.conf 2>/dev/null)
  if [ -n "$wgf" ]; then
    for f in $wgf; do
      peers=$(grep -c '^\[Peer\]' "$f"); psk=$(grep -c '^[[:space:]]*PresharedKey' "$f")
      if [ "$peers" -gt "$psk" ]; then fail "WireGuard $(basename "$f"): $((peers-psk)) of $peers peer(s) without PresharedKey (X25519 only)"
           hint "VPN > WireGuard > Peers: set a pre-shared key on each peer (and on the other side)"
      else ok "WireGuard $(basename "$f"): $peers peer(s), all with PresharedKey"; fi
    done
  else info "WireGuard: no instance"; fi
}

check_certs() {
  section "Certificates (signatures: inventory only)"
  is_root || { info "needs root"; return; }
  [ -s "$TMPD/nginx" ] || { info "no certificate referenced by nginx"; return; }
  sed -n 's/^[[:space:]]*ssl_certificate[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$TMPD/nginx" | sort -u >"$TMPD/certs"
  [ -s "$TMPD/certs" ] || { info "no certificate referenced by nginx"; return; }
  while read -r f; do
    [ -r "$f" ] || continue
    alg=$("$OPENSSL_BIN" x509 -in "$f" -noout -text 2>/dev/null | sed -n 's/^ *Public Key Algorithm: //p;s/^ *Public-Key: (\(.*\))/\1/p;s/^ *NIST CURVE: //p' | paste -sd' ' -)
    info "$f: $alg, expires $("$OPENSSL_BIN" x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)"
  done <"$TMPD/certs"
  hint "no public CA issues ML-DSA certificates yet: keep these, plan ML-DSA for internal PKI (see README)"
}

check_live() {
  section "Live TLS handshakes on listening ports"
  if [ "$OPENSSL_PQ" -ne 1 ]; then info "local openssl cannot offer ML-KEM: probe this host from a PQ-capable one (--probe)"; return; fi
  if [ -s "$TMPD/nginx" ]; then
    SNI_CANDIDATES=$(sed -n 's/^[[:space:]]*server_name[[:space:]]\{1,\}\([^;]*\);.*/\1/p' "$TMPD/nginx" | tr ' ' '\n' |
      grep -E '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' | awk '!s[$0]++' | head -n3 | paste -sd' ' -)
  fi
  listening_ports >"$TMPD/ports"
  plain=""; tls=0
  while read -r addr port scope; do
    [ -z "$port" ] && continue
    in_list "$SKIP_PORTS" "$port" && continue
    host=$addr; contains "$host" : && host="[$host]"
    PROBE_LOOPBACK=0; [ "$scope" = loopback ] && PROBE_LOOPBACK=1
    cmd=$(sockstat -46lq -P tcp -p "$port" 2>/dev/null | awk 'NR==1{print $2}')
    if probe_tls "$host" "$port" "$addr:$port ($cmd)" </dev/null; then tls=$((tls+1))
    else contains " $plain " " $port " || plain="$plain$port "; fi
  done <"$TMPD/ports"
  PROBE_LOOPBACK=0
  [ -n "$plain" ] && info "not TLS (or no answer): ${plain% }"
  [ "$tls" -eq 0 ] && info "no TLS listener found"
  section "Live SSH key exchange"
  p=""; is_root && p=$("${SSHD_BIN:-/usr/sbin/sshd}" -T -f "$SSHD_CONF" 2>/dev/null | awk 'tolower($1)=="port"{p=$2} END{print p}')
  p=${p:-22}
  if [ -n "$(sockstat -46lq -P tcp -p "$p" 2>/dev/null)" ]; then probe_ssh 127.0.0.1 "$p" "sshd 127.0.0.1:$p" </dev/null
  else info "no SSH server listening on port $p"; fi
}

check_remote() {
  [ -z "$PROBE_TLS" ] && [ -z "$PROBE_SSH" ] && return 0
  section "Remote probes"
  if [ -n "$PROBE_TLS" ]; then
    if [ "$OPENSSL_PQ" -ne 1 ]; then fail "local openssl cannot offer ML-KEM, TLS probes skipped"
    else
      for t in $(echo "$PROBE_TLS" | tr ',' ' '); do
        hp=${t%%=*}; sni=""; contains "$t" = && sni=${t#*=}
        probe_tls "${hp%:*}" "${hp##*:}" "$t" "$sni" </dev/null || info "$t: not TLS or no answer"
      done
    fi
  fi
  for s in $(echo "$PROBE_SSH" | tr ',' ' '); do
    if contains "$s" :; then probe_ssh "${s%:*}" "${s##*:}" "ssh://$s" </dev/null; else probe_ssh "$s" 22 "ssh://$s:22" </dev/null; fi
  done
}

do_rollback() {
  is_root || die "--rollback needs root"
  if [ -n "$ROLLBACK_ID" ]; then dir="$STATE_DIR/$ROLLBACK_ID"
  else   # newest run not rolled back yet
    dir=""
    for d in "$STATE_DIR"/*/; do [ -f "$d/manifest" ] && [ ! -e "$d/rolled-back" ] && dir=${d%/}; done
  fi
  [ -n "$dir" ] && [ -f "$dir/manifest" ] || die "no run to roll back in $STATE_DIR"
  [ -e "$dir/rolled-back" ] && die "$dir was already rolled back"
  restore_files "$dir"
  while IFS='	' read -r kind svc; do
    [ "$kind" = service ] || continue
    case $svc in
      sshd) /usr/sbin/sshd -t && reload_service sshd && echo "sshd reloaded" ;;
      nginx) nginx -t 2>/dev/null && reload_service nginx && echo "nginx reloaded" ;;
    esac
  done <"$dir/manifest"
  date >"$dir/rolled-back"
  echo "rolled back $(basename "$dir"):"; grep -v '^service' "$dir/manifest" | sed 's/^/  /'
  exit 0
}

# ------------------------------------------------------------------ main ---

while [ $# -gt 0 ]; do
  case $1 in
    --apply) ACTION=apply ;;
    --rollback) ACTION=rollback; if matches "${2:-}" '^[0-9]{8}-[0-9]{6}$'; then ROLLBACK_ID=$2; shift; fi ;;
    --policy) POLICY=${2:-}; shift; matches "$POLICY" '^(hybrid|strict|cnsa)$' || die "--policy hybrid|strict|cnsa" ;;
    --probe) PROBE_TLS=${2:-}; shift ;;
    --probe-ssh) PROBE_SSH=${2:-}; shift ;;
    --no-local) LOCAL=0 ;;
    --skip-ports) SKIP_PORTS=${2:-}; shift ;;
    --timeout) TIMEOUT=${2:-4}; shift ;;
    --quiet|-q) QUIET=1 ;;
    --json) JSON_FILE=${2:-}; shift; [ -n "$JSON_FILE" ] || die "--json FILE" ;;
    --exit-zero) EXIT_ZERO=1 ;;
    --no-color) C_OK=""; C_WARN=""; C_FAIL=""; C_FIX=""; C_DIM=""; C_B=""; C_0="" ;;
    -h|--help) usage ;;
    -V|--version) echo "$VERSION"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
  shift
done

detect_appliance
[ "$ACTION" = rollback ] && do_rollback
[ -n "$JSON_FILE" ] && { JREC="$TMPD/json-records"; : >"$JREC"; }
if [ "$ACTION" = apply ]; then
  is_root || die "--apply needs root"
  [ -n "$APPLIANCE" ] && die "$APPLIANCE detected: --apply is disabled, configs are generated from the GUI (audit runs without --apply)"
fi
have timeout || die "timeout(1) is required"

detect_openssl
check_platform
if [ "$LOCAL" -eq 1 ]; then
  check_openssl
  check_sshd
  check_ssh_client
  check_nginx
  check_other_services
  case $APPLIANCE in OPNsense*) check_opnsense ;; esac
  check_certs
  check_live
fi
check_remote

printf '\n%sSummary:%s %d OK, %d warning(s), %d failure(s)' "$C_B" "$C_0" "$N_OK" "$N_WARN" "$N_FAIL"
[ "$N_FIX" -gt 0 ] && printf ', %d fix(es) applied - undo with: pqc-check.sh --rollback %s' "$N_FIX" "$(basename "$RUN_DIR")"
printf '\n'
RC=0; [ "$N_WARN" -gt 0 ] && RC=1; [ "$N_FAIL" -gt 0 ] && RC=2
write_json "$RC"
[ "$EXIT_ZERO" -eq 1 ] && exit 0
exit "$RC"
