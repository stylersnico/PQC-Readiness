#!/usr/bin/env bash
# pqc-config-audit.sh - offline PQC audit of exported firewall configs (no network, no credentials)
#   - OPNsense  config.xml backup  (<opnsense> root)
#   - WatchGuard Fireware XML      (<profile> root)
# The XML is really parsed (python3), so only ACTIVE objects are judged: enabled tunnels,
# proposals actually referenced, enabled peers. Nothing identifying is printed: objects are
# numbered (gateway #1, peer #2), only algorithm codes, counts and statuses are shown.
#
# Usage: pqc-config-audit.sh [--json FILE] [--exit-zero] [--quiet] config.xml [config2.xml ...]
# Exit:  0 = OK, 1 = warnings, 2 = failures, 3 = usage / unreadable file / unknown format
#        (--exit-zero: 0 unless 3)
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "error: python3 is required" >&2; exit 3; }
exec python3 -I - "$@" <<'PY'
import sys, json, datetime, xml.etree.ElementTree as ET

args = sys.argv[1:]; files = []; json_file = None; exit_zero = False; quiet = False
while args:
    a = args.pop(0)
    if a == '--json' and args: json_file = args.pop(0)
    elif a == '--exit-zero': exit_zero = True
    elif a in ('-q', '--quiet'): quiet = True
    elif a in ('-h', '--help'): print("usage: pqc-config-audit.sh [--json FILE] [--exit-zero] [--quiet] config.xml ..."); sys.exit(0)
    elif a.startswith('--'): print(f"error: unknown option {a}", file=sys.stderr); sys.exit(3)
    else: files.append(a)
if not files: print("usage: pqc-config-audit.sh [--json FILE] [--exit-zero] [--quiet] config.xml ...", file=sys.stderr); sys.exit(3)

N = {'OK': 0, 'WARN': 0, 'FAIL': 0}; CHECKS = []; SEC = ['']; FILE = ['']
def out(st, msg, hint=None):
    if st in N: N[st] += 1
    CHECKS.append({'file': FILE[0], 'status': st, 'section': SEC[0], 'message': msg, **({'hint': hint} if hint else {})})
    if quiet and st in ('OK', 'INFO'): return
    print(f"  [{ {'OK':' OK '}.get(st, st):4}] {msg}")
    if hint and not quiet: print(f"         -> {hint}")
def section(t):
    SEC[0] = t
    if not quiet: print(f"\n== {t} ==")
txt = lambda e, p, d='': (e.findtext(p) or d).strip() if e is not None else d
on = lambda v: v.strip().lower() in ('1', 'true', 'yes', 'on', 'enabled')

# ------------------------------------------------------------------ OPNsense ---
def opnsense(r):
    section("SSH (admin)")
    ssh = r.find('system/ssh')
    if ssh is None or not on(txt(ssh, 'enabled', '0')): out('INFO', "SSH server disabled")
    else:
        kex = [k for k in txt(ssh, 'kex').split(',') if k]
        if not kex: out('OK', "key exchange list empty = OpenSSH default (ML-KEM first with OpenSSH 9.9+, i.e. OPNsense 25.x+)")
        elif any('mlkem' in k for k in kex): out('OK', f"custom key exchange list with ML-KEM ({len(kex)} algorithm(s))")
        elif any('sntrup' in k for k in kex): out('WARN', "custom key exchange list: sntrup761 only (PQ hybrid, not ML-KEM)", "add mlkem768x25519-sha256 first, or empty the list")
        else: out('FAIL', "custom key exchange list without any PQ algorithm", "System > Settings > Administration > Secure Shell: empty the list or put mlkem768x25519-sha256 first")

    section("IPsec")
    conns = [c for c in r.findall('OPNsense/Swanctl/Connections/Connection') if on(txt(c, 'enabled', '1'))]
    children = r.findall('OPNsense/Swanctl/children/child')
    if not conns: out('INFO', "no enabled IPsec connection (new style)")
    for i, c in enumerate(conns, 1):
        props = [p for p in txt(c, 'proposals', 'default').split(',') if p]
        esp = [p for ch in children if txt(ch, 'connection') == c.get('uuid') and on(txt(ch, 'enabled', '1'))
               for p in txt(ch, 'esp_proposals', 'default').split(',') if p]
        ike_pq = props and all('mlkem' in p for p in props); esp_pq = esp and all('mlkem' in p for p in esp)
        if ike_pq and (not esp or esp_pq): out('OK', f"connection #{i}: every IKE/ESP proposal has an ML-KEM additional key exchange")
        else: out('WARN', f"connection #{i}: IKE proposals {'with' if ike_pq else 'without'} ML-KEM, {sum('mlkem' not in p for p in esp)} of {len(esp)} ESP proposal(s) without",
                  "add ke1_mlkem768 (strongSwan 6, RFC 9370), e.g. aes256gcm16-prfsha384-x25519-ke1_mlkem768; the peer must support it")
    legacy = [p for p in r.findall('ipsec/phase1') if 'disabled' not in [c.tag for c in p]]
    if legacy: out('WARN', f"{len(legacy)} legacy IPsec phase 1 entr(y/ies) still enabled (no ML-KEM option in the legacy GUI)", "migrate to VPN > IPsec > Connections")

    section("WireGuard")
    srvs = [s for s in r.findall('OPNsense/wireguard/server/servers/server') if on(txt(s, 'enabled', '0'))]
    if not on(txt(r, 'OPNsense/wireguard/general/enabled', '0')) or not srvs: out('INFO', "WireGuard disabled or no enabled instance")
    peers = {c.get('uuid'): c for c in r.findall('OPNsense/wireguard/client/clients/client')}
    for i, s in enumerate(srvs, 1):
        ps = [peers[u] for u in txt(s, 'peers').split(',') if u in peers and on(txt(peers[u], 'enabled', '1'))]
        nopsk = sum(1 for p in ps if not txt(p, 'psk'))
        if not ps: out('INFO', f"instance #{i}: no enabled peer")
        elif nopsk: out('FAIL', f"instance #{i}: {nopsk} of {len(ps)} enabled peer(s) without pre-shared key (no PQ protection)", "VPN > WireGuard > Peers: generate a PSK and put the same one on the client")
        else: out('OK', f"instance #{i}: all {len(ps)} enabled peer(s) have a pre-shared key")

    section("OpenVPN")
    inst = [x for x in r.findall('OPNsense/OpenVPN/Instances/Instance') if on(txt(x, 'enabled', '1'))]
    for i, x in enumerate(inst, 1):
        out('INFO', f"instance #{i} ({txt(x, 'role', '?')}): no TLS group field, OpenVPN 2.7 + OpenSSL 3.5 default = hybrid ML-KEM; tls-crypt: {'yes' if txt(x, 'tls_key') else 'no'}")
    leg = [x for t in ('openvpn-server', 'openvpn-client') for x in r.findall(f'openvpn/{t}') if 'disable' not in [c.tag for c in x]]
    if leg: out('WARN', f"{len(leg)} legacy OpenVPN server/client entr(y/ies) enabled", "migrate to VPN > OpenVPN > Instances")
    if not inst and not leg: out('INFO', "no enabled OpenVPN instance")

    section("Web GUI")
    if txt(r, 'system/webgui/ssl-ciphers'): out('INFO', "custom TLS cipher list (check it does not lower MinProtocol)")
    out('WARN', "lighttpd uses -ServerPreference: hybrid ML-KEM accepted, not enforced (no GUI setting)", "modern browsers negotiate it anyway; measure live with pqc-check.sh --probe")

# ---------------------------------------------------------------- WatchGuard ---
DH_PQ = {'35', '36', '37'}                       # IANA ML-KEM-512/768/1024 (RFC 9370 additional key exchange)
DH_BROKEN = {'1': 'MODP-768', '2': 'MODP-1024', '5': 'MODP-1536'}
DH_NAME = {'14': 'MODP-2048', '15': 'MODP-3072', '16': 'MODP-4096', '19': 'ECP-256', '20': 'ECP-384', '21': 'ECP-521', '31': 'Curve25519', '32': 'Curve448'}
IKE_ENC_BAD = {'1': 'DES', '5': '3DES'}           # IANA IKEv1 encryption ids used by Fireware
IKE_HASH = {'1': 'MD5', '2': 'SHA1', '4': 'SHA2-256', '5': 'SHA2-384', '6': 'SHA2-512'}
ESP_ENC = {'2': 'DES', '3': '3DES', '12': 'AES-CBC', '20': 'AES-GCM'}     # Fireware ESP ids
ESP_AUTH = {'0': 'AEAD', '1': 'MD5', '2': 'SHA1', '5': 'SHA2-256'}

def dh_judge(what, g, pq_extra=False):
    if g in DH_PQ or pq_extra: out('OK', f"{what}: ML-KEM key exchange (group {g})")
    elif g in DH_BROKEN: out('FAIL', f"{what}: DH group {g} ({DH_BROKEN[g]}), broken even without a quantum computer", "use group 20/21 now, plus ML-KEM when the firmware offers it")
    else: out('WARN', f"{what}: DH group {g} ({DH_NAME.get(g, 'unknown')}), classical only: no PQ key exchange", "ML-KEM (RFC 9370) needs firmware support; check the Fireware release notes")

def watchguard(r):
    v = txt(r, 'for-version')
    if v: out('INFO', f"configuration for Fireware {v}")
    pq_tags = any('mlkem' in e.tag.lower() or 'additional-ke' in e.tag.lower() for e in r.iter())

    section("Branch office VPN (IKE)")
    actions = {txt(a, 'name'): a for a in r.findall('ike-action-list/ike-action')}
    pols = [p for p in r.findall('ike-policy-list/ike-policy') if on(txt(p, 'enabled', '0'))]
    if not pols: out('INFO', "no enabled IKE gateway")
    for i, p in enumerate(pols, 1):
        ver = txt(p, 'version', '1')
        if ver != '2': out('WARN', f"gateway #{i}: IKEv1 (no standard PQ key exchange for IKEv1)", "move the gateway to IKEv2")
        a = actions.get(txt(p, 'ike-action'))
        if a is None: out('WARN', f"gateway #{i}: phase 1 settings not found"); continue
        for j, m in enumerate(a.findall('ike-transform/member'), 1):
            w = f"gateway #{i} transform {j}"
            dh_judge(w, txt(m, 'dh-group', '?'), pq_tags)
            e, h = txt(m, 'encryp-algm'), txt(m, 'auth-algm')
            if e in IKE_ENC_BAD: out('FAIL', f"{w}: {IKE_ENC_BAD[e]} encryption", "use AES-256 (or AES-GCM)")
            if h == '1': out('FAIL', f"{w}: MD5 integrity", "use SHA2-256 or better")
            elif h == '2': out('WARN', f"{w}: SHA1 integrity", "use SHA2-256 or better")

    section("Branch office VPN (phase 2)")
    props = {txt(x, 'name'): x for x in r.findall('ipsec-proposal-list/ipsec-proposal')}
    used = set()
    acts = [a for a in r.findall('ipsec-action-list/ipsec-action') if on(txt(a, 'enabled', '1'))]
    if not acts: out('INFO', "no enabled tunnel")
    for i, a in enumerate(acts, 1):
        w = f"tunnel #{i}"
        if on(txt(a, 'pfs', '0')): dh_judge(f"{w} PFS", txt(a, 'dh-group', '?'), pq_tags)
        else: out('WARN', f"{w}: PFS disabled (phase 2 keys derived from phase 1)", "enable PFS with group 20 or better")
        for m in a.findall('ipsec-proposal/member'):
            x = props.get((m.text or '').strip()); used.add((m.text or '').strip())
            if x is None: continue
            for t in x.findall('esp-transform/member'):
                e, h = txt(t, 'encryp-algm'), txt(t, 'auth-algm')
                if e in ('2', '3'): out('FAIL', f"{w}: ESP {ESP_ENC[e]} encryption", "use AES-GCM or AES-256")
                if h == '1': out('FAIL', f"{w}: ESP MD5 integrity", "use SHA2-256 or AES-GCM")
                elif h == '2' and e != '20': out('WARN', f"{w}: ESP SHA1 integrity", "use SHA2-256 or AES-GCM")
                if e not in ('2', '3') and h not in ('1', '2'): out('OK', f"{w}: ESP {ESP_ENC.get(e, 'code ' + e)}/{ESP_AUTH.get(h, 'code ' + h)}")
    weak = [n for n, x in props.items() if n not in used and any(txt(t, 'encryp-algm') in ('2', '3') or txt(t, 'auth-algm') == '1' for t in x.findall('esp-transform/member'))]
    if weak: out('INFO', f"{len(weak)} weak phase 2 proposal(s) defined but not used by any tunnel (built-in objects, harmless)")

    section("Remote access")
    if on(txt(r, 'system-parameters/pptp/pptp-enabled', '0')): out('FAIL', "PPTP enabled (MS-CHAPv2/MPPE, broken)", "disable PPTP, use IKEv2 or SSL VPN")
    else: out('OK', "PPTP disabled")
    l2 = [e for e in r.iter() if e.tag.lower().startswith('l2tp') and any(on(txt(e, t, '0')) for t in ('enabled', 'enable', 'l2tp-enabled'))]
    if l2: out('WARN', "L2TP enabled (IKEv1-based, no PQ)", "prefer Mobile VPN with IKEv2")
    for i, s in enumerate([s for s in r.findall('sslvpn-list/sslvpn') if on(txt(s, 'enable', '0'))], 1):
        a = s.find('auth')
        out('INFO', f"SSL VPN #{i} enabled (OpenVPN-based; auth codes cipher={txt(a, 'cipher')} hash={txt(a, 'hash')} dh={txt(a, 'dh')}): PQ status depends on the firmware's OpenSSL, measure from a client", None)

    section("TLS inspection profiles")
    vers = [e.text.strip() for e in r.iter('type') if e.text and e.text.strip().startswith('TLS_V')]
    old = [v for v in vers if v in ('TLS_V10', 'TLS_V11')]
    if old: out('WARN', f"{len(old)} TLS profile side(s) allow TLS 1.0/1.1", "set the minimum to TLS 1.2")
    elif vers: out('OK', f"TLS profiles: minimum {min(vers).replace('TLS_V1', 'TLS 1.')}")

# ---------------------------------------------------------------------- main ---
for n, f in enumerate(files, 1):
    FILE[0] = f"#{n}"
    try: root = ET.parse(f).getroot()
    except FileNotFoundError: print(f"error: file #{n} not found", file=sys.stderr); sys.exit(3)
    except ET.ParseError as e: print(f"error: file #{n} is not valid XML ({e})", file=sys.stderr); sys.exit(3)
    kind = {'opnsense': 'OPNsense', 'pfsense': 'pfSense', 'profile': 'WatchGuard Fireware'}.get(root.tag)
    if not quiet: print(f"\n######## file #{n}: {kind or 'unknown format'}")
    if root.tag == 'opnsense': opnsense(root)
    elif root.tag == 'profile': watchguard(root)
    else: print(f"error: file #{n}: unsupported format (root <{root.tag}>)", file=sys.stderr); sys.exit(3)

rc = 2 if N['FAIL'] else 1 if N['WARN'] else 0
print(f"\nSummary: {N['OK']} OK, {N['WARN']} warning(s), {N['FAIL']} failure(s)")
if json_file:
    doc = {'tool': 'pqc-config-audit', 'date': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
           'files': len(files), 'exit_code': rc, 'summary': {'ok': N['OK'], 'warnings': N['WARN'], 'failures': N['FAIL']}, 'checks': CHECKS}
    with open(json_file, 'w', encoding='utf-8') as fh: json.dump(doc, fh, indent=2, ensure_ascii=False)
sys.exit(0 if exit_zero else rc)
PY
