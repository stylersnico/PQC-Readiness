# PQC Readiness

> **In development and testing.** Published early on purpose: the scripts are still changing and are being validated on one small mixed fleet (Debian 12/13, Ubuntu 24.04, Raspbian 13, FreeBSD 15.1, OPNsense, Windows Server 2025). Options, checks and output may change without notice. Run the audit first, read what it says, then decide; use `--apply` only after testing on a non-critical host.

One script per OS, in the OS's own language, that checks whether a machine's **key exchanges are post-quantum** and fixes what can be fixed safely:

| OS | Script | Language | Fixes with `--apply` / `-Apply` |
|---|---|---|---|
| Linux (Debian, Ubuntu, RHEL family, Raspbian) | [`linux/pqc-check.sh`](linux/pqc-check.sh) | bash | sshd, ssh client, nginx |
| FreeBSD, and OPNsense (audit only, with OPNsense-specific checks) | [`freebsd/pqc-check.sh`](freebsd/pqc-check.sh) | POSIX sh | sshd, nginx |
| Windows (Server 2025 / 11 24H2+) | [`windows/pqc-check.ps1`](windows/pqc-check.ps1) | PowerShell 5.1+ | Schannel group order, TLS 1.0/1.1 (opt-in) |

The audit is read-only. It doesn't stop at the config files: **every listening TCP port gets real TLS handshakes**. Containers, Java apps, Node, MariaDB, Wazuh and anything else with its own TLS stack get measured too, not guessed.

## Why now

In early December 2026 three things landed in the same week:

- NSA, ONCD and CISA asked for an **immediate push to post-quantum cryptography**, after an AI lab published theoretical quantum algorithms against lattice problems, the maths under ML-KEM and ML-DSA ("on paper" for now). Their joint statement says this is *not* an immediate, widespread threat. The urgency comes from **"harvest now, decrypt later"**: traffic recorded today with an RSA/ECC key exchange can be decrypted once a large quantum computer exists.
- Google announced that **Chrome 164+ blocks certificate chains with a P-256 CA key from 2027-03-15**: roots, intermediates and cross-certificates of chains to the Chrome Root Store, whatever their issue date. A P-256 leaf key is still fine, and private PKIs are not concerned.
- Practical guides followed. This repo turns two of them into checks: [OVHcloud's RSA/ECC switch guide](https://blog.ovhcloud.com/fr/posts/rsa-ecc-switch-paic-encryption/) (per-service settings) and [IT-Connect's summary of the NSA advisory](https://www.it-connect.fr/nsa-post-quantique-ia-decouvertes-chiffrement/) (inventory, remove legacy, CNSA levels).

The common line, and what these scripts implement:

1. **Key exchange: migrate now**, in **hybrid** mode: ML-KEM (FIPS 203) combined with X25519 or P-384. A hybrid stays secure as long as either half holds, so it never makes things worse, even if the lattice results above ever weaken ML-KEM.
2. **Signatures and certificates: inventory now, switch later.** Forging a signature needs a quantum computer at the time of the attack; recording traffic gives an attacker nothing. Public CAs don't issue ML-DSA certificates yet, so the scripts only report key types and the Chrome P-256 CA deadline.
3. **Remove what is obsolete anyway**: TLS 1.0/1.1, native RDP encryption, key exchanges without any PQ option.

## What gets checked

| Area | Linux | FreeBSD | Windows | Fix |
|---|---|---|---|---|
| Crypto library | OpenSSL >= 3.5 with ML-KEM groups (3.5.6+ / 3.6.2+ advised: CVE-2026-2673 drops the hybrid tier of group lists that use `DEFAULT`), system-wide `Groups =` overrides, RHEL crypto-policies | base vs ports OpenSSL, newest wins | build 26100+ | upgrade (reported) |
| SSH server | `sshd -T`: `mlkem768x25519-sha256` offered; `strict`: PQ only | same | Win32-OpenSSH `sshd` if running | `--apply` |
| SSH client | `ssh -G`: PQ offered first | same | `ssh.exe` versions in PATH | Linux `--apply` |
| TLS groups | nginx `ssl_ecdh_curve` / `ssl_conf_command`, Apache, HAProxy, Postfix, Exim, Dovecot, OpenVPN, PostgreSQL | nginx, HAProxy, Postfix, OpenVPN | Schannel ECC curve order (GPO aware) | nginx / Schannel |
| VPN | strongSwan `ke1_mlkem`, WireGuard PSK per peer | same | - | reported |
| Live TLS (every listening port) | PQ accepted? **enforced** for a client that prefers X25519? TLS 1.0/1.1? `SecP384r1MLKEM1024`? P-256 CA keys in the chain, root included (looked up in the local trust store)? | same | prints the `--probe` command to run from Linux | - |
| Live SSH | negotiated kex; `strict`: is a classical-only client refused? | same | - | - |
| Certificates | key type/size of the configured certs | same | LocalMachine\My, P-256 CA keys in chains | inventory only |
| RDP | - | - | Security layer (native RDP = RSA key exchange), NLA | reported |

Loopback-only listeners are reported but never counted as failures: their traffic never leaves the host.

### "Accepted" vs "enforced"

A server that lists `X25519MLKEM768:X25519` lets the **client** choose. A client that puts X25519 first gets a classical key exchange, even though both sides support the hybrid. OpenSSL 3.5 tuple syntax fixes that by putting the hybrid in its own tier:

```nginx
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1;
```

The live probe tests exactly this case. It offers `*X25519:*X25519MLKEM768`, i.e. it prefers X25519 and sends both key shares, and only reports **enforced** if the server still picks the hybrid. Classical clients keep working through the second tier.

## Policies

| `--policy` | Key exchange target | Use it for |
|---|---|---|
| `hybrid` (default) | hybrid ML-KEM preferred and enforced, classical fallback kept | anything that serves browsers, mail, unknown clients |
| `strict` | SSH: PQ key exchanges only (`mlkem768x25519-sha256`, `sntrup761x25519`), classical clients refused. TLS probes also flag classical fallbacks | admin SSH between up-to-date hosts, internal links |
| `cnsa` | ML-KEM-1024 + P-384 (`SecP384r1MLKEM1024`) first, `X25519MLKEM768` in the same tier for browsers, P-384 first in the classical tier | aligning with NSA CNSA 2.0 levels |

`strict` is the OVH guide's "FORCE" level. Check every client first. In particular, Windows' built-in OpenSSH 9.5 has no PQ key exchange at all and would be locked out.

## Usage

### Linux

```bash
sudo ./linux/pqc-check.sh                      # read-only audit, exit 0/1/2 = ok/warn/fail
sudo ./linux/pqc-check.sh --apply              # fix sshd, ssh client, nginx (backup + syntax check + reload)
sudo ./linux/pqc-check.sh --rollback           # undo the last --apply (or: --rollback 20261204-202338)
sudo ./linux/pqc-check.sh --apply --policy strict

# measure other machines (Windows, appliances, hosts with OpenSSL < 3.5) from here
./linux/pqc-check.sh --no-local \
    --probe 192.168.1.30:5986,192.168.1.12:443=www.example.net \
    --probe-ssh 192.168.1.254,10.0.0.5:2222
```

`HOST:PORT=SNI` sets the SNI for servers that reject handshakes without one (nginx `ssl_reject_handshake on`). For local ports the script retries with the `server_name`s it finds in nginx. STARTTLS is used automatically on 25, 587, 110, 143, 21, 389, 3306, 5432, 5222 and 4190.

### FreeBSD

```sh
sh ./freebsd/pqc-check.sh            # same options as Linux
sh ./freebsd/pqc-check.sh --apply
```

FreeBSD's `sshd_config` has no drop-in directory, so the script writes a marked block at the very top. In `sshd_config` the first value wins, and a line appended at the end could land inside a `Match` block. `--rollback` restores the original file byte for byte. On **OPNsense / pfSense** `--apply` refuses to run: those configs are generated from the GUI and would be overwritten.

### OPNsense

Copy `freebsd/pqc-check.sh` to the firewall and run it as root (`sh pqc-check.sh`). It detects OPNsense, stays read-only, and adds a section built from what OPNsense generates out of `/conf/config.xml`:

| Area | Checked | Where to fix it in the GUI |
|---|---|---|
| SSH key exchange | custom `<ssh><kex>` list without ML-KEM (empty list = OpenSSH default, ML-KEM first) | System > Settings > Administration > Secure Shell |
| SSH host keys | hybrid `ssh-mldsa44-ed25519` key in `/conf/sshd`; an experimental `@openssh.com` key that OpenSSH 10.6 can no longer load | regenerated by OPNsense |
| Web GUI (lighttpd) | TLS groups, `-ServerPreference` (the client picks the group), `MinProtocol` lowered to TLSv1 by a custom cipher list | System > Settings > Administration > SSL Ciphers |
| IPsec | every IKE `proposals` and ESP `esp_proposals` has a `ke1_mlkem*` additional key exchange | VPN > IPsec > Connections |
| OpenVPN | `tls-groups` / `ecdh-curve` of each instance | VPN > OpenVPN > Instances |
| WireGuard | a `PresharedKey` on every peer | VPN > WireGuard > Peers |

The generic checks run as well: OpenSSL, the sshd that is actually running, and live TLS/SSH handshakes. `PQC_ROOT=/path/to/copy sh pqc-check.sh` audits a copied tree (`/conf`, `/usr/local/etc`, `/var/etc`) offline. From any Linux host, `pqc-check.sh --no-local --probe FW:443 --probe-ssh FW` measures the firewall without logging in.

Tested on OPNsense 26.7.10 (OpenSSL 3.5.10, OpenSSH 10.6p2): SSH and unbound are hybrid out of the box; the web GUI accepts the hybrid without enforcing it, and no GUI field changes that.

A WireGuard PSK must be identical on both ends, so adding one cuts the tunnel until the client is updated. OPNsense stores only the client's public key: to hand out a complete client config, generate a new client key pair and the PSK together (`wg genkey`, `wg pubkey`, `wg genpsk`), set the public key and PSK on the peer, apply, and import the new config on the client.

OPNsense 26.7 with OpenSSH 10.6 adds an ML-DSA host key and regenerated the older ones on some updates (see [opnsense/core#11014](https://github.com/opnsense/core/issues/11014)). Expect a "host key changed" warning once, and check the new fingerprints on the console before trusting them.

Tested on OPNsense 26.7.10 (OpenSSL 3.5.10, OpenSSH 10.6p2). Notes from fixing the findings there:

- **WireGuard PSK**: the same key must be on both ends, so update the client config right after saving the peer, or the tunnel drops. If you rotate the client key too, OPNsense only stores its public key: generate the client config before saving.
- **IPsec**: with no connection defined, the script reports `no connection configured`. The commented examples in `swanctl.conf` are ignored.
- **Web GUI**: lighttpd uses `-ServerPreference` and no GUI field changes that, so the hybrid group is accepted but not enforced. Modern browsers negotiate it anyway.

### Windows

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\pqc-check.ps1                          # audit
powershell -ExecutionPolicy Bypass -File .\windows\pqc-check.ps1 -Apply                   # x25519_mlkem768 first
powershell -ExecutionPolicy Bypass -File .\windows\pqc-check.ps1 -Apply -DisableLegacyTls # + TLS 1.0/1.1 off
powershell -ExecutionPolicy Bypass -File .\windows\pqc-check.ps1 -Rollback
```

Measured on Windows Server 2025 (build 26100.33822): **the Schannel group order applies to new handshakes immediately**, no restart. RDP, WinRM, Windows Admin Center and the Veeam APIs all switched at once. The TLS 1.0/1.1 protocol switches are only read at boot. The script never restarts anything, and it prints the `pqc-check.sh --probe` line to re-measure the host from Linux.

With Ansible, the scripts run as they are (`ansible -m script -a "linux/pqc-check.sh --apply"`, and the same with `pqc-check.ps1` over WinRM).

## Safety

- Audit by default. Nothing changes without `--apply` / `-Apply`.
- Every change is backed up under `/var/backups/pqc-check/<run>/` (Windows: `%ProgramData%\pqc-check\<run>\state.json`), with a manifest of created and modified files and the services to reload.
- sshd: `sshd -t`, then `sshd -T` must show exactly the new list (another `KexAlgorithms` line taking precedence is detected and the change reverted), then **reload**, never restart: open sessions survive.
- nginx: `nginx -t` before reload; on failure the files are restored. A hybrid group name is never written when nginx runs with OpenSSL < 3.5, because nginx would refuse to start.
- Only what was tested on real hosts is applied automatically. Postfix, Apache, HAProxy, OpenVPN, strongSwan, WireGuard and PostgreSQL get the exact fix as a hint.

## Example: my fleet, before and after

The audit ran on 12 machines. Most Debian 13 hosts were already hybrid by default: OpenSSL 3.5 and OpenSSH 10 put ML-KEM first. What changed:

| Host | Before | After |
|---|---|---|
| Web host (nginx) | `X25519MLKEM768:X25519:prime256v1`: hybrid accepted, an X25519-first client got X25519 | `X25519MLKEM768/X25519:prime256v1`: hybrid enforced, every vhost checked through the reverse proxy |
| Hyper-V host and backup server (Windows Server 2025) | Schannel `curve25519, NistP256, NistP384`: RDP, WinRM, Admin Center and Veeam APIs classical only | `x25519_mlkem768` first: all of them negotiate `X25519MLKEM768`, classical clients still connect. TLS 1.0/1.1 disabled with `-DisableLegacyTls`, then a reboot in a night window: every port now refuses them |
| Reverse proxy (FreeBSD) | already tiered since the [Custom-Naxsi-Crowdsec-Configs](https://github.com/stylersnico/Custom-Naxsi-Crowdsec-Configs) update | unchanged; its Let's Encrypt chain (YE1 → Root YE → ISRG Root X2) is all P-384, so the Chrome P-256 CA deadline doesn't apply |

Things the audit found that no script can fix:

- **OpenSSL 3.0 hosts** (Debian 12, Ubuntu 24.04): no ML-KEM in TLS until the OS moves to Debian 13 / Ubuntu 26.04. Their SSH still gets a PQ hybrid (`sntrup761x25519`), just not the NIST one. Services that bundle their own OpenSSL already negotiate `X25519MLKEM768` on those hosts: the Wazuh dashboard, API and enrollment do.
- **Windows' built-in OpenSSH 9.5** has no PQ key exchange. SSH sessions started from Windows stay classical until Win32-OpenSSH 10.x is installed.
- Exim (GnuTLS) and PostgreSQL 17 negotiate classical TLS, but only on loopback.

## Related repositories

| Repo | Link with this one |
|---|---|
| [nginx-secure-config](https://github.com/stylersnico/nginx-secure-config) | generic nginx template, already uses the tiered hybrid `ssl_ecdh_curve` |
| [Custom-Naxsi-Crowdsec-Configs](https://github.com/stylersnico/Custom-Naxsi-Crowdsec-Configs) | the FreeBSD reverse proxy measured above |
| [Wazuh-Antimalware-Stack](https://github.com/stylersnico/Wazuh-Antimalware-Stack) | same fleet, same Ansible/Semaphore setup used to roll these scripts out |

## References

- [OVHcloud: switching RSA/ECC to post-quantum key exchange](https://blog.ovhcloud.com/fr/posts/rsa-ecc-switch-paic-encryption/): per-service settings (OpenSSH, nginx, Apache, HAProxy, Postfix, OpenVPN, strongSwan, WireGuard, PostgreSQL, MySQL, Windows)
- [IT-Connect: NSA, post-quantum and AI discoveries](https://www.it-connect.fr/nsa-post-quantique-ia-decouvertes-chiffrement/): NSA immediate actions, CNSA 2.0, legacy removal
- [Chrome: distrust of P-256 CA keys (CCADB announcement)](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)

## License

GPL-3.0, see [LICENSE](LICENSE).
