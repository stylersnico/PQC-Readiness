# config-audit: offline PQC audit of firewall config exports

Audits an exported configuration file without touching the device: no network access, no credentials. Use it for a firewall you cannot log into, or on backups collected from many sites.

```bash
./pqc-config-audit.sh [--json FILE] [--exit-zero] [--quiet] export.xml [export2.xml ...]     # needs python3
```
```powershell
powershell -ExecutionPolicy Bypass -File pqc-config-audit.ps1 [-Json FILE] [-ExitZero] [-Quiet] export.xml
```

Exit codes and JSON format follow the main scripts: 0 OK, 1 warnings, 2 failures, 3 error. `--exit-zero` returns 0 unless the exit code is 3.

The XML is really parsed. Only **active** objects are judged: enabled tunnels, proposals that a tunnel actually uses, and enabled peers. Built-in weak objects that nothing references are reported as INFO. The output never shows names, addresses or keys: objects are numbered (gateway #1, tunnel #2), so the report can be shared.

| Format | Checked |
|---|---|
| OPNsense `config.xml` | SSH key exchange (empty list = OpenSSH default with ML-KEM; a custom list is verified); every enabled IPsec connection and its children for `ke1_mlkem*`; legacy phase 1 entries; a PSK on every enabled WireGuard peer; OpenVPN instances and legacy entries; web GUI (hybrid accepted, not enforced) |
| WatchGuard Fireware XML (`<profile>`) | enabled IKE gateways: IKE version, DH groups (1/2/5 = FAIL, classical = WARN, ML-KEM = OK), DES/3DES/MD5/SHA1; enabled tunnels: PFS and the proposals they use; PPTP and L2TP; SSL VPN (reported, measure it live); TLS profile minimum version |

Fireware codes: IKE uses IANA numbers (encryption 1 DES, 5 3DES, 7 AES; hash 1 MD5, 2 SHA1, 4-6 SHA2). ESP uses Fireware's own codes, read from its built-in proposals (encryption 2 DES, 3 3DES, 12 AES-CBC, 20 AES-GCM; integrity 0 AEAD, 1 MD5, 2 SHA1, 5 SHA2-256). The way Fireware stores ML-KEM has not been seen in a real export yet, so IANA groups 35-37 and any `mlkem` element count as PQ. Please open an issue with an anonymised sample if your firmware offers it.

`tests/` holds synthetic samples: a failing OPNsense config, a failing Fireware config and a PQ one. The bash and PowerShell versions give identical results on them.
