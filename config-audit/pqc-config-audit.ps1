<#
.SYNOPSIS
    Offline PQC audit of exported firewall configs (OPNsense config.xml, WatchGuard Fireware XML).
.DESCRIPTION
    Same checks and output as pqc-config-audit.sh. The XML is really parsed, so only ACTIVE objects
    are judged (enabled tunnels, referenced proposals, enabled peers). Nothing identifying is printed:
    objects are numbered, only algorithm codes, counts and statuses are shown.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File pqc-config-audit.ps1 backup.xml
    powershell -ExecutionPolicy Bypass -File pqc-config-audit.ps1 -Json report.json -ExitZero a.xml b.xml
.NOTES
    Exit: 0 = OK, 1 = warnings, 2 = failures, 3 = usage / unreadable file / unknown format
    (-ExitZero: 0 unless 3). PowerShell 5.1+.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)][string[]]$Files,
    [string]$Json,
    [switch]$ExitZero,
    [switch]$Quiet
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$script:Cnt = @{ OK = 0; WARN = 0; FAIL = 0 }
$script:Checks = New-Object System.Collections.Generic.List[object]
$script:Sec = ''; $script:File = ''

function Out-Check([string]$st, [string]$msg, [string]$hint = '') {
    if ($script:Cnt.ContainsKey($st)) { $script:Cnt[$st]++ }
    $o = [ordered]@{ file = $script:File; status = $st; section = $script:Sec; message = $msg }
    if ($hint) { $o['hint'] = $hint }
    $script:Checks.Add($o)
    if ($Quiet -and ($st -eq 'OK' -or $st -eq 'INFO')) { return }
    $lbl = @{ OK = ' OK '; INFO = 'INFO'; WARN = 'WARN'; FAIL = 'FAIL' }[$st]
    $col = @{ OK = 'Green'; INFO = 'Gray'; WARN = 'Yellow'; FAIL = 'Red' }[$st]
    Write-Host "  [$lbl] $msg" -ForegroundColor $col
    if ($hint -and -not $Quiet) { Write-Host "         -> $hint" -ForegroundColor DarkGray }
}
function Section([string]$t) { $script:Sec = $t; if (-not $Quiet) { Write-Host ''; Write-Host "== $t ==" -ForegroundColor White } }
function T($node, [string]$path, [string]$def = '') {
    if ($null -eq $node) { return $def }
    $n = $node.SelectSingleNode($path)
    if ($null -eq $n -or $null -eq $n.InnerText) { return $def }
    $v = $n.InnerText.Trim()
    if ($v -eq '' -and $def -ne '' -and $n.ChildNodes.Count -eq 0 -and $n.IsEmpty) { return $v }
    return $v
}
function On([string]$v) { return @('1', 'true', 'yes', 'on', 'enabled') -contains $v.Trim().ToLower() }
function Nodes($node, [string]$path) { if ($null -eq $node) { return @() }; return @($node.SelectNodes($path)) }
function HasChild($node, [string]$name) { return $null -ne $node.SelectSingleNode($name) }

# ------------------------------------------------------------------ OPNsense ---
function Test-OPNsense($r) {
    Section 'SSH (admin)'
    $ssh = $r.SelectSingleNode('system/ssh')
    if ($null -eq $ssh -or -not (On (T $ssh 'enabled' '0'))) { Out-Check INFO 'SSH server disabled' }
    else {
        $kex = @((T $ssh 'kex') -split ',' | Where-Object { $_ })
        if ($kex.Count -eq 0) { Out-Check OK 'key exchange list empty = OpenSSH default (ML-KEM first with OpenSSH 9.9+, i.e. OPNsense 25.x+)' }
        elseif ($kex | Where-Object { $_ -like '*mlkem*' }) { Out-Check OK "custom key exchange list with ML-KEM ($($kex.Count) algorithm(s))" }
        elseif ($kex | Where-Object { $_ -like '*sntrup*' }) { Out-Check WARN 'custom key exchange list: sntrup761 only (PQ hybrid, not ML-KEM)' 'add mlkem768x25519-sha256 first, or empty the list' }
        else { Out-Check FAIL 'custom key exchange list without any PQ algorithm' 'System > Settings > Administration > Secure Shell: empty the list or put mlkem768x25519-sha256 first' }
    }

    Section 'IPsec'
    $conns = @(Nodes $r 'OPNsense/Swanctl/Connections/Connection' | Where-Object { On (T $_ 'enabled' '1') })
    $children = Nodes $r 'OPNsense/Swanctl/children/child'
    if ($conns.Count -eq 0) { Out-Check INFO 'no enabled IPsec connection (new style)' }
    $i = 0
    foreach ($c in $conns) {
        $i++
        $props = @((T $c 'proposals' 'default') -split ',' | Where-Object { $_ })
        $esp = @(foreach ($ch in $children) { if ((T $ch 'connection') -eq $c.GetAttribute('uuid') -and (On (T $ch 'enabled' '1'))) { (T $ch 'esp_proposals' 'default') -split ',' | Where-Object { $_ } } })
        $ikePq = $props.Count -gt 0 -and -not ($props | Where-Object { $_ -notlike '*mlkem*' })
        $espNo = @($esp | Where-Object { $_ -notlike '*mlkem*' }).Count
        if ($ikePq -and $espNo -eq 0) { Out-Check OK "connection #${i}: every IKE/ESP proposal has an ML-KEM additional key exchange" }
        else { Out-Check WARN "connection #${i}: IKE proposals $(if ($ikePq) {'with'} else {'without'}) ML-KEM, $espNo of $($esp.Count) ESP proposal(s) without" 'add ke1_mlkem768 (strongSwan 6, RFC 9370), e.g. aes256gcm16-prfsha384-x25519-ke1_mlkem768; the peer must support it' }
    }
    $legacy = @(Nodes $r 'ipsec/phase1' | Where-Object { -not (HasChild $_ 'disabled') })
    if ($legacy.Count) { Out-Check WARN "$($legacy.Count) legacy IPsec phase 1 entr(y/ies) still enabled (no ML-KEM option in the legacy GUI)" 'migrate to VPN > IPsec > Connections' }

    Section 'WireGuard'
    $srvs = @(Nodes $r 'OPNsense/wireguard/server/servers/server' | Where-Object { On (T $_ 'enabled' '0') })
    if (-not (On (T $r 'OPNsense/wireguard/general/enabled' '0')) -or $srvs.Count -eq 0) { Out-Check INFO 'WireGuard disabled or no enabled instance' }
    $peers = @{}; foreach ($p in (Nodes $r 'OPNsense/wireguard/client/clients/client')) { $peers[$p.GetAttribute('uuid')] = $p }
    $i = 0
    foreach ($s in $srvs) {
        $i++
        $ps = @(foreach ($u in ((T $s 'peers') -split ',')) { if ($u -and $peers.ContainsKey($u) -and (On (T $peers[$u] 'enabled' '1'))) { $peers[$u] } })
        $nopsk = @($ps | Where-Object { -not (T $_ 'psk') }).Count
        if ($ps.Count -eq 0) { Out-Check INFO "instance #${i}: no enabled peer" }
        elseif ($nopsk) { Out-Check FAIL "instance #${i}: $nopsk of $($ps.Count) enabled peer(s) without pre-shared key (no PQ protection)" 'VPN > WireGuard > Peers: generate a PSK and put the same one on the client' }
        else { Out-Check OK "instance #${i}: all $($ps.Count) enabled peer(s) have a pre-shared key" }
    }

    Section 'OpenVPN'
    $inst = @(Nodes $r 'OPNsense/OpenVPN/Instances/Instance' | Where-Object { On (T $_ 'enabled' '1') })
    $i = 0
    foreach ($x in $inst) { $i++; Out-Check INFO "instance #${i} ($(T $x 'role' '?')): no TLS group field, OpenVPN 2.7 + OpenSSL 3.5 default = hybrid ML-KEM; tls-crypt: $(if (T $x 'tls_key') {'yes'} else {'no'})" }
    $leg = @(foreach ($t in 'openvpn-server', 'openvpn-client') { Nodes $r "openvpn/$t" | Where-Object { -not (HasChild $_ 'disable') } })
    if ($leg.Count) { Out-Check WARN "$($leg.Count) legacy OpenVPN server/client entr(y/ies) enabled" 'migrate to VPN > OpenVPN > Instances' }
    if ($inst.Count -eq 0 -and $leg.Count -eq 0) { Out-Check INFO 'no enabled OpenVPN instance' }

    Section 'Web GUI'
    if (T $r 'system/webgui/ssl-ciphers') { Out-Check INFO 'custom TLS cipher list (check it does not lower MinProtocol)' }
    Out-Check WARN 'lighttpd uses -ServerPreference: hybrid ML-KEM accepted, not enforced (no GUI setting)' 'modern browsers negotiate it anyway; measure live with pqc-check.sh --probe'
}

# ---------------------------------------------------------------- WatchGuard ---
$DhPq = @('35', '36', '37')
$DhBroken = @{ '1' = 'MODP-768'; '2' = 'MODP-1024'; '5' = 'MODP-1536' }
$DhName = @{ '14' = 'MODP-2048'; '15' = 'MODP-3072'; '16' = 'MODP-4096'; '19' = 'ECP-256'; '20' = 'ECP-384'; '21' = 'ECP-521'; '31' = 'Curve25519'; '32' = 'Curve448' }
$IkeEncBad = @{ '1' = 'DES'; '5' = '3DES' }
$EspEnc = @{ '2' = 'DES'; '3' = '3DES'; '12' = 'AES-CBC'; '20' = 'AES-GCM' }
$EspAuth = @{ '0' = 'AEAD'; '1' = 'MD5'; '2' = 'SHA1'; '5' = 'SHA2-256' }

function Test-Dh([string]$what, [string]$g, [bool]$pqExtra) {
    if ($DhPq -contains $g -or $pqExtra) { Out-Check OK "${what}: ML-KEM key exchange (group $g)" }
    elseif ($DhBroken.ContainsKey($g)) { Out-Check FAIL "${what}: DH group $g ($($DhBroken[$g])), broken even without a quantum computer" 'use group 20/21 now, plus ML-KEM when the firmware offers it' }
    else { $n = if ($DhName.ContainsKey($g)) { $DhName[$g] } else { 'unknown' }; Out-Check WARN "${what}: DH group $g ($n), classical only: no PQ key exchange" 'ML-KEM (RFC 9370) needs firmware support; check the Fireware release notes' }
}

function Test-WatchGuard($r) {
    $v = T $r 'for-version'
    if ($v) { Out-Check INFO "configuration for Fireware $v" }
    $pqTags = $null -ne ($r.SelectNodes('//*') | Where-Object { $_.LocalName -match 'mlkem|additional-ke' } | Select-Object -First 1)

    Section 'Branch office VPN (IKE)'
    $actions = @{}; foreach ($a in (Nodes $r 'ike-action-list/ike-action')) { $actions[(T $a 'name')] = $a }
    $pols = @(Nodes $r 'ike-policy-list/ike-policy' | Where-Object { On (T $_ 'enabled' '0') })
    if ($pols.Count -eq 0) { Out-Check INFO 'no enabled IKE gateway' }
    $i = 0
    foreach ($p in $pols) {
        $i++
        if ((T $p 'version' '1') -ne '2') { Out-Check WARN "gateway #${i}: IKEv1 (no standard PQ key exchange for IKEv1)" 'move the gateway to IKEv2' }
        $a = $actions[(T $p 'ike-action')]
        if ($null -eq $a) { Out-Check WARN "gateway #${i}: phase 1 settings not found"; continue }
        $j = 0
        foreach ($m in (Nodes $a 'ike-transform/member')) {
            $j++; $w = "gateway #$i transform $j"
            Test-Dh $w (T $m 'dh-group' '?') $pqTags
            $e = T $m 'encryp-algm'; $h = T $m 'auth-algm'
            if ($IkeEncBad.ContainsKey($e)) { Out-Check FAIL "${w}: $($IkeEncBad[$e]) encryption" 'use AES-256 (or AES-GCM)' }
            if ($h -eq '1') { Out-Check FAIL "${w}: MD5 integrity" 'use SHA2-256 or better' }
            elseif ($h -eq '2') { Out-Check WARN "${w}: SHA1 integrity" 'use SHA2-256 or better' }
        }
    }

    Section 'Branch office VPN (phase 2)'
    $props = @{}; foreach ($x in (Nodes $r 'ipsec-proposal-list/ipsec-proposal')) { $props[(T $x 'name')] = $x }
    $used = @{}
    $acts = @(Nodes $r 'ipsec-action-list/ipsec-action' | Where-Object { On (T $_ 'enabled' '1') })
    if ($acts.Count -eq 0) { Out-Check INFO 'no enabled tunnel' }
    $i = 0
    foreach ($a in $acts) {
        $i++; $w = "tunnel #$i"
        if (On (T $a 'pfs' '0')) { Test-Dh "$w PFS" (T $a 'dh-group' '?') $pqTags }
        else { Out-Check WARN "${w}: PFS disabled (phase 2 keys derived from phase 1)" 'enable PFS with group 20 or better' }
        foreach ($m in (Nodes $a 'ipsec-proposal/member')) {
            $nm = $m.InnerText.Trim(); $used[$nm] = $true
            if (-not $props.ContainsKey($nm)) { continue }
            foreach ($t in (Nodes $props[$nm] 'esp-transform/member')) {
                $e = T $t 'encryp-algm'; $h = T $t 'auth-algm'
                if ($e -eq '2' -or $e -eq '3') { Out-Check FAIL "${w}: ESP $($EspEnc[$e]) encryption" 'use AES-GCM or AES-256' }
                if ($h -eq '1') { Out-Check FAIL "${w}: ESP MD5 integrity" 'use SHA2-256 or AES-GCM' }
                elseif ($h -eq '2' -and $e -ne '20') { Out-Check WARN "${w}: ESP SHA1 integrity" 'use SHA2-256 or AES-GCM' }
                if ($e -ne '2' -and $e -ne '3' -and $h -ne '1' -and $h -ne '2') {
                    $en = if ($EspEnc.ContainsKey($e)) { $EspEnc[$e] } else { "code $e" }; $an = if ($EspAuth.ContainsKey($h)) { $EspAuth[$h] } else { "code $h" }
                    Out-Check OK "${w}: ESP $en/$an"
                }
            }
        }
    }
    $weak = @($props.Keys | Where-Object { -not $used.ContainsKey($_) -and (Nodes $props[$_] 'esp-transform/member' | Where-Object { (T $_ 'encryp-algm') -in '2', '3' -or (T $_ 'auth-algm') -eq '1' }) })
    if ($weak.Count) { Out-Check INFO "$($weak.Count) weak phase 2 proposal(s) defined but not used by any tunnel (built-in objects, harmless)" }

    Section 'Remote access'
    if (On (T $r 'system-parameters/pptp/pptp-enabled' '0')) { Out-Check FAIL 'PPTP enabled (MS-CHAPv2/MPPE, broken)' 'disable PPTP, use IKEv2 or SSL VPN' }
    else { Out-Check OK 'PPTP disabled' }
    $l2 = $r.SelectNodes('//*') | Where-Object { $_.LocalName -like 'l2tp*' -and ((On (T $_ 'enabled' '0')) -or (On (T $_ 'enable' '0')) -or (On (T $_ 'l2tp-enabled' '0'))) }
    if ($l2) { Out-Check WARN 'L2TP enabled (IKEv1-based, no PQ)' 'prefer Mobile VPN with IKEv2' }
    $i = 0
    foreach ($s in (Nodes $r 'sslvpn-list/sslvpn' | Where-Object { On (T $_ 'enable' '0') })) {
        $i++; $a = $s.SelectSingleNode('auth')
        Out-Check INFO "SSL VPN #$i enabled (OpenVPN-based; auth codes cipher=$(T $a 'cipher') hash=$(T $a 'hash') dh=$(T $a 'dh')): PQ status depends on the firmware's OpenSSL, measure from a client"
    }

    Section 'TLS inspection profiles'
    $vers = @($r.SelectNodes('//type') | ForEach-Object { $_.InnerText.Trim() } | Where-Object { $_ -like 'TLS_V*' })
    $old = @($vers | Where-Object { $_ -in 'TLS_V10', 'TLS_V11' })
    if ($old.Count) { Out-Check WARN "$($old.Count) TLS profile side(s) allow TLS 1.0/1.1" 'set the minimum to TLS 1.2' }
    elseif ($vers.Count) { Out-Check OK "TLS profiles: minimum $((($vers | Sort-Object)[0]) -replace 'TLS_V1', 'TLS 1.')" }
}

# ---------------------------------------------------------------------- main ---
$n = 0
foreach ($f in $Files) {
    $n++; $script:File = "#$n"
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Write-Host "error: file #$n not found" -ForegroundColor Red; exit 3 }
    try { $doc = New-Object System.Xml.XmlDocument; $doc.XmlResolver = $null; $doc.Load((Resolve-Path -LiteralPath $f).ProviderPath) }
    catch { Write-Host "error: file #$n is not valid XML ($($_.Exception.Message))" -ForegroundColor Red; exit 3 }
    $root = $doc.DocumentElement
    $kind = @{ opnsense = 'OPNsense'; pfsense = 'pfSense'; profile = 'WatchGuard Fireware' }[$root.LocalName]
    if (-not $Quiet) { Write-Host ''; Write-Host "######## file #${n}: $(if ($kind) { $kind } else { 'unknown format' })" }
    switch ($root.LocalName) {
        'opnsense' { Test-OPNsense $root }
        'profile' { Test-WatchGuard $root }
        default { Write-Host "error: file #${n}: unsupported format (root <$($root.LocalName)>)" -ForegroundColor Red; exit 3 }
    }
}
$rc = 0; if ($script:Cnt.WARN) { $rc = 1 }; if ($script:Cnt.FAIL) { $rc = 2 }
Write-Host ''
Write-Host "Summary: $($script:Cnt.OK) OK, $($script:Cnt.WARN) warning(s), $($script:Cnt.FAIL) failure(s)"
if ($Json) {
    $out = [ordered]@{ tool = 'pqc-config-audit'; date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); files = $Files.Count; exit_code = $rc
        summary = [ordered]@{ ok = $script:Cnt.OK; warnings = $script:Cnt.WARN; failures = $script:Cnt.FAIL }; checks = $script:Checks.ToArray() }
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Json)
    [IO.File]::WriteAllText($path, ($out | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false))
}
if ($ExitZero) { exit 0 }
exit $rc
