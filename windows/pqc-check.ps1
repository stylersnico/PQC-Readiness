<#
.SYNOPSIS
    Post-quantum (PQC) readiness check and hardening for Windows (Schannel, RDP, OpenSSH).

.DESCRIPTION
    Checks that the key exchange of every Schannel-based service (IIS, RDP, WinRM over
    HTTPS, Windows Admin Center, .NET apps, ...) can use the hybrid post-quantum group
    x25519_mlkem768 (ML-KEM-768 + X25519), plus the points that weaken it:
      - Schannel TLS groups (ECC curve order), TLS 1.3, legacy TLS 1.0/1.1
      - RDP security layer (native RDP encryption = RSA key exchange)
      - OpenSSH client and server key exchange
      - certificates: key types, P-256 CA keys in chains (Chrome distrust 2027-03-15)
    Windows has no OpenSSL, so live handshakes are measured from a Linux/FreeBSD host:
    the script prints the ready-made pqc-check.sh --probe command for this machine.

    Default is a read-only audit. -Apply enables x25519_mlkem768 first in the Schannel
    group order (and, with -DisableLegacyTls, turns TLS 1.0/1.1 off). The previous
    state is saved; -Rollback restores it. The group order applies to new handshakes
    at once (measured on Server 2025 build 26100.33822); the TLS 1.0/1.1 switches are
    read at boot. The script never restarts anything.

.PARAMETER Apply
    Fix what can be fixed safely (Schannel group order).
.PARAMETER DisableLegacyTls
    With -Apply: also disable TLS 1.0 and 1.1 (client and server). Opt-in: old clients
    or appliances talking to this host may break.
.PARAMETER Rollback
    Restore the state saved by the last -Apply (or the run given with -RunId).
.PARAMETER Json
    Also write the results as JSON to this file (UTF-8): host, date, policy, mode,
    exit_code, summary and one entry per check (status, section, message, hint).
.PARAMETER ExitZero
    Exit 0 whatever the findings (3 still means an error). For CI/Ansible audits.
.PARAMETER Policy
    hybrid (default) or cnsa (also report P-256/X25519-only fallbacks and RSA < 3072).
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\pqc-check.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\pqc-check.ps1 -Apply -DisableLegacyTls
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\pqc-check.ps1 -Json C:\Windows\Temp\pqc.json -ExitZero
.NOTES
    Exit code: 0 = all OK, 1 = warnings, 2 = failures, 3 = error (-ExitZero: 0 unless error). PowerShell 5.1+.
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$DisableLegacyTls,
    [switch]$Rollback,
    [string]$RunId,
    [ValidateSet('hybrid', 'cnsa')][string]$Policy = 'hybrid',
    [switch]$Quiet,
    [string]$Json,
    [switch]$ExitZero
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$Version = '1.1.0'
$StateRoot = Join-Path $env:ProgramData 'pqc-check'
$PqCurve = 'x25519_mlkem768'
$P256Deadline = '2027-03-15'
$SchannelProtocols = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
$script:N = @{ OK = 0; WARN = 0; FAIL = 0; FIX = 0 }
$script:RunDir = $null
$script:Rec = New-Object System.Collections.Generic.List[object]
$script:Sec = ''

# ---------------------------------------------------------------- output ---
function Rec($s, $t) { $script:Rec.Add([ordered]@{ status = $s; section = $script:Sec; message = "$t" }) }
function Section($t) { $script:Sec = "$t"; if (-not $Quiet) { Write-Host ''; Write-Host "== $t ==" -ForegroundColor White } }
function Ok($t)   { Rec 'OK' $t; $script:N.OK++;   if (-not $Quiet) { Write-Host "  [ OK ] $t" -ForegroundColor Green } }
function Info($t) { Rec 'INFO' $t; if (-not $Quiet) { Write-Host "  [INFO] $t" } }
function Warn($t) { Rec 'WARN' $t; $script:N.WARN++; Write-Host "  [WARN] $t" -ForegroundColor Yellow }
function Fail($t) { Rec 'FAIL' $t; $script:N.FAIL++; Write-Host "  [FAIL] $t" -ForegroundColor Red }
function Fix($t)  { Rec 'FIX' $t; $script:N.FIX++;  Write-Host "  [FIX ] $t" -ForegroundColor Cyan }
function Hint($t) {
    if ($script:Rec.Count -gt 0) { $l = $script:Rec[$script:Rec.Count - 1]; $l['hint'] = $(if ($l.Contains('hint')) { "$($l['hint']); $t" } else { "$t" }) }
    if (-not $Quiet) { Write-Host "         -> $t" -ForegroundColor DarkGray } }

function Test-Admin {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ProtocolValue([string]$Proto, [string]$Side, [string]$Name) {
    $k = Join-Path $SchannelProtocols "$Proto\$Side"
    $v = Get-ItemProperty -Path $k -Name $Name -ErrorAction SilentlyContinue
    if ($v) { return $v.$Name } else { return $null }
}

# --------------------------------------------------------------- checks ----
function Test-Platform {
    Section 'Platform'
    $os = Get-CimInstance Win32_OperatingSystem
    $ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR
    $script:Build = [int]$os.BuildNumber
    Info ("{0} - {1} build {2}.{3} - PowerShell {4} - pqc-check {5}, policy {6}, mode {7}" -f $env:COMPUTERNAME, $os.Caption, $os.BuildNumber, $ubr, $PSVersionTable.PSVersion, $Version, $Policy, $(if ($Apply) { 'apply' } else { 'audit' }))
    if ($script:Build -lt 26100) {
        Fail 'Schannel offers ML-KEM only on Windows 11 24H2 / Windows Server 2025 (build 26100) and later'
        Hint 'upgrade the OS; until then keep this host off untrusted networks and terminate TLS on a PQ-capable proxy'
    }
    if (-not (Test-Admin)) { Info 'not elevated: registry reads work, -Apply/-Rollback need an elevated prompt' }
}

function Test-Schannel {
    Section 'Schannel key exchange (TLS groups)'
    $curves = @(Get-TlsEccCurve | ForEach-Object { $_ })
    $script:Curves = $curves
    $gpo = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -Name EccCurves -ErrorAction SilentlyContinue)
    if ($gpo) {
        Info ("ECC curve order set by Group Policy: {0}" -f ($gpo.EccCurves -join ', '))
        $script:GpoCurves = $true
    } else { $script:GpoCurves = $false }
    $list = $curves -join ', '
    if ($curves.Count -gt 0 -and $curves[0] -eq $PqCurve) {
        Ok "hybrid $PqCurve offered first: $list"
    } elseif ($curves -contains $PqCurve) {
        Warn "hybrid $PqCurve enabled but not first: $list"
        $script:SchannelFix = $true
    } else {
        Fail "no post-quantum group: $list"
        Hint "Enable-TlsEccCurve -Name $PqCurve -Position 0; or GPO 'ECC Curve Order': $PqCurve, curve25519, NistP256, NistP384"
        $script:SchannelFix = $true
    }
    if ($Policy -eq 'cnsa') {
        $classic = @($curves | Where-Object { $_ -ne $PqCurve })
        if ($classic.Count -gt 0 -and $classic[0] -ne 'NistP384') { Warn "cnsa: classical fallback starts with $($classic[0]) (CNSA wants P-384)" }
    }
    # TLS 1.3 must be on: there is no hybrid key exchange in TLS 1.2
    $t13 = Get-ProtocolValue 'TLS 1.3' 'Server' 'Enabled'
    if ($null -ne $t13 -and $t13 -eq 0) { Fail 'TLS 1.3 server is disabled in the registry: hybrid key exchange impossible' }
    else { Ok 'TLS 1.3 server not disabled' }
    foreach ($p in 'TLS 1.0', 'TLS 1.1', 'SSL 3.0') {
        $en = Get-ProtocolValue $p 'Server' 'Enabled'
        if ($null -eq $en) {
            $state = if ($p -eq 'SSL 3.0') { 'off by default' } else { 'OS default (on for server, unless the OS disables it)' }
            if ($p -ne 'SSL 3.0') {
                Warn "$p server: not set in the registry, $state"
                Hint 'measure it from Linux (pqc-check.sh --probe) and disable with -Apply -DisableLegacyTls'
                $script:LegacyFix = $true
            }
        } elseif ($en -ne 0) { Warn "$p server explicitly enabled"; $script:LegacyFix = $true }
        else { Ok "$p server disabled" }
    }
    $fn = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -Name Functions -ErrorAction SilentlyContinue
    $suites = @(if ($fn) { $fn.Functions | Where-Object { $_ -like 'TLS_AES_*' -or $_ -like 'TLS_CHACHA20_*' } })
    if ($suites.Count -eq 0) { Fail 'no TLS 1.3 cipher suite enabled' }
    else { Info ("TLS 1.3 suites: {0}" -f ($suites -join ', ')) }
}

function Test-Rdp {
    Section 'RDP'
    $k = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
    $deny = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
    if ($deny -eq 1) { Info 'RDP disabled'; return }
    switch ($k.SecurityLayer) {
        0 { Fail 'RDP SecurityLayer = 0 (native RDP encryption, RSA key exchange)'; Hint 'set SecurityLayer = 2 (TLS) and keep NLA on' }
        1 { Warn 'RDP SecurityLayer = 1 (negotiate): old clients can still get native RDP encryption'; Hint 'SecurityLayer = 2 (TLS)' }
        2 { Ok 'RDP SecurityLayer = 2 (TLS via Schannel: follows the Schannel group order)' }
        default { Info "RDP SecurityLayer = $($k.SecurityLayer)" }
    }
    if ($k.UserAuthentication -ne 1) { Warn 'RDP Network Level Authentication is off' }
    Hint 'never expose RDP to the Internet, hybrid or not'
}

function Test-OpenSsh {
    Section 'OpenSSH'
    $ErrorActionPreference = 'Continue'   # ssh.exe writes its version to stderr
    $pqKex = 'mlkem768x25519-sha256', 'sntrup761x25519-sha512', 'sntrup761x25519-sha512@openssh.com'
    $clients = @(Get-Command ssh.exe -All -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -Unique)
    if ($clients.Count -eq 0) { Info 'no ssh client' }
    foreach ($c in $clients) {
        $ver = (& $c -V 2>&1 | ForEach-Object { "$_" } | Out-String).Trim()
        $kex = @(& $c -Q kex 2>$null)
        $pq = @($kex | Where-Object { $pqKex -contains $_ })
        if ($pq -contains 'mlkem768x25519-sha256') { Ok "$c ($ver): ML-KEM hybrid available" }
        elseif ($pq.Count -gt 0) { Warn "$c ($ver): only $($pq -join ', ') (not ML-KEM)" }
        else {
            Fail "$c ($ver): no post-quantum key exchange; SSH sessions from this host are classical"
            Hint 'install Win32-OpenSSH 10.x (e.g. winget install Microsoft.OpenSSH.Preview) and put it first in PATH'
        }
    }
    $svc = Get-Service sshd -ErrorAction SilentlyContinue
    if (-not $svc) { Info 'sshd not installed'; return }
    if ($svc.Status -ne 'Running') { Info "sshd installed, $($svc.Status)"; return }
    $sshd = (Get-CimInstance Win32_Service -Filter "Name='sshd'").PathName.Trim('"')
    $eff = (& $sshd -T 2>$null | Where-Object { $_ -like 'kexalgorithms *' }) -replace '^kexalgorithms ', ''
    if ($eff -match 'mlkem768x25519-sha256') { Ok "sshd key exchange: $eff" }
    elseif ($eff -match 'sntrup761') { Warn "sshd: only sntrup761x25519 (not ML-KEM): $eff" }
    else { Fail "sshd accepts no post-quantum key exchange: $eff"; Hint 'upgrade Win32-OpenSSH to 10.x' }
}

function Test-Certificates {
    Section 'Certificates (signatures: inventory only)'
    $certs = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) })
    if ($certs.Count -eq 0) { Info 'no valid certificate with a private key in LocalMachine\My'; return }
    $groups = @{}
    foreach ($c in $certs) {
        $alg = $c.PublicKey.Oid.FriendlyName
        $size = try { if ($alg -eq 'RSA') { $c.PublicKey.Key.KeySize } else { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c).KeySize } } catch { '?' }
        $key = "$alg $size bits, issuer $(($c.Issuer -split ',')[0])"
        if (-not $groups.ContainsKey($key)) { $groups[$key] = @() }
        $groups[$key] += $c.NotAfter
        if ($alg -eq 'RSA' -and $size -is [int] -and $size -lt 3072) {
            if ($Policy -eq 'cnsa') { Warn "  RSA ${size}: below the RSA-3072 / P-384 floor for new trust anchors" }
        }
        # CA keys of the chain: Chrome distrusts chains with a P-256 CA key from 2027-03-15
        $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        [void]$chain.Build($c)
        foreach ($e in @($chain.ChainElements | Select-Object -Skip 1)) {
            $ca = $e.Certificate
            if ($ca.PublicKey.Oid.FriendlyName -ne 'RSA') {
                $bits = try { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($ca).KeySize } catch { 0 }
                if ($bits -eq 256 -and $ca.Subject -ne $c.Subject) {
                    Warn "  chain CA $(($ca.Subject -split ',')[0]) has a P-256 key: Chrome distrusts such chains from $P256Deadline (public TLS only)"
                }
            }
        }
    }
    foreach ($k in ($groups.Keys | Sort-Object)) {
        $d = $groups[$k] | Sort-Object
        Info ("{0} x {1}, expiring {2} .. {3}" -f $groups[$k].Count, $k, $d[0].ToString('yyyy-MM-dd'), $d[-1].ToString('yyyy-MM-dd'))
    }
    Hint 'no public CA issues ML-DSA certificates yet: keep these, plan ML-DSA for internal PKI'
}

function Show-ProbeCommand {
    Section 'Live handshakes'
    $ip = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' -and $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -ExpandProperty IPAddress)[0]
    $ports = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1)' -and $_.LocalPort -lt 49152 } |
               Select-Object -ExpandProperty LocalPort -Unique | Sort-Object)
    Info 'Windows has no OpenSSL to measure handshakes. From a host with OpenSSL 3.5+, run:'
    Hint ("pqc-check.sh --no-local --probe {0}" -f (($ports | ForEach-Object { "${ip}:$_" }) -join ','))
}

# ---------------------------------------------------------------- apply ----
function Save-State {
    $script:RunDir = Join-Path $StateRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
    New-Item -ItemType Directory -Path $script:RunDir -Force | Out-Null
    $proto = @{}
    $parents = @{}
    foreach ($p in 'TLS 1.0', 'TLS 1.1') {
        $parents[$p] = (Test-Path (Join-Path $SchannelProtocols $p))
        foreach ($s in 'Server', 'Client') {
            $k = Join-Path $SchannelProtocols "$p\$s"
            $proto["$p\$s"] = @{
                Exists = (Test-Path $k)
                Enabled = (Get-ProtocolValue $p $s 'Enabled')
                DisabledByDefault = (Get-ProtocolValue $p $s 'DisabledByDefault')
            }
        }
    }
    @{ Curves = @($script:Curves); Protocols = $proto; Parents = $parents; Date = (Get-Date).ToString('s') } |
        ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $script:RunDir 'state.json') -Encoding UTF8
}

function Invoke-Apply {
    if (-not (Test-Admin)) { throw '-Apply needs an elevated prompt' }
    Section 'Apply'
    if (-not $script:SchannelFix -and -not ($DisableLegacyTls -and $script:LegacyFix)) { Info 'nothing to change'; return }
    if ($script:GpoCurves) { Fail 'the ECC curve order is set by Group Policy: change it in the GPO, not locally'; return }
    Save-State
    if ($script:SchannelFix) {
        try {
            if ($script:Curves -contains $PqCurve) { Disable-TlsEccCurve -Name $PqCurve }
            Enable-TlsEccCurve -Name $PqCurve -Position 0
            $now = @(Get-TlsEccCurve | ForEach-Object { $_ })
            if ($now[0] -eq $PqCurve) { Fix "Schannel group order: $($now -join ', ') (applies to new handshakes at once; restart long-running services if a probe still shows classical)" }
            else { Fail "Enable-TlsEccCurve did not put $PqCurve first: $($now -join ', ')" }
        } catch {
            Fail "this build does not accept $PqCurve ($($_.Exception.Message)): install the latest cumulative update"
        }
    }
    if ($DisableLegacyTls -and $script:LegacyFix) {
        foreach ($p in 'TLS 1.0', 'TLS 1.1') {
            foreach ($s in 'Server', 'Client') {
                $k = Join-Path $SchannelProtocols "$p\$s"
                New-Item -Path $k -Force | Out-Null
                New-ItemProperty -Path $k -Name Enabled -Value 0 -PropertyType DWord -Force | Out-Null
                New-ItemProperty -Path $k -Name DisabledByDefault -Value 1 -PropertyType DWord -Force | Out-Null
            }
        }
        Fix 'TLS 1.0 and 1.1 disabled (client and server, effective after restart)'
    }
    if ($DisableLegacyTls) { Hint 'TLS 1.0/1.1 protocol switches are read at boot: restart in a maintenance window' }
    Hint 're-measure from Linux/FreeBSD: pqc-check.sh --no-local --probe HOST:PORT,...'
}

function Invoke-Rollback {
    if (-not (Test-Admin)) { throw '-Rollback needs an elevated prompt' }
    $dir = if ($RunId) { Join-Path $StateRoot $RunId } else { Get-ChildItem $StateRoot -Directory -ErrorAction SilentlyContinue | Where-Object { -not (Test-Path (Join-Path $_.FullName 'rolled-back')) } | Sort-Object Name | Select-Object -Last 1 -ExpandProperty FullName }
    if (-not $dir -or -not (Test-Path (Join-Path $dir 'state.json'))) { throw "no saved state in $StateRoot" }
    if (Test-Path (Join-Path $dir 'rolled-back')) { throw "$dir was already rolled back" }
    $st = Get-Content (Join-Path $dir 'state.json') -Raw | ConvertFrom-Json
    # curve order: disable what was added, re-enable the saved list in order
    foreach ($c in @(Get-TlsEccCurve | ForEach-Object { $_ })) { if (@($st.Curves) -notcontains $c) { Disable-TlsEccCurve -Name $c } }
    $i = 0
    foreach ($c in @($st.Curves)) { Disable-TlsEccCurve -Name $c -ErrorAction SilentlyContinue; Enable-TlsEccCurve -Name $c -Position $i; $i++ }
    foreach ($prop in $st.Protocols.PSObject.Properties) {
        $k = Join-Path $SchannelProtocols $prop.Name
        $v = $prop.Value
        if (-not $v.Exists) { if (Test-Path $k) { Remove-Item $k -Recurse -Force } ; continue }
        foreach ($n in 'Enabled', 'DisabledByDefault') {
            if ($null -eq $v.$n) { Remove-ItemProperty -Path $k -Name $n -ErrorAction SilentlyContinue }
            else { New-ItemProperty -Path $k -Name $n -Value $v.$n -PropertyType DWord -Force | Out-Null }
        }
    }
    if ($st.PSObject.Properties.Name -contains 'Parents') {
        foreach ($prop in $st.Parents.PSObject.Properties) {
            $k = Join-Path $SchannelProtocols $prop.Name
            if (-not $prop.Value -and (Test-Path $k) -and -not (Get-ChildItem $k)) { Remove-Item $k -Force }
        }
    }
    Get-Date -Format s | Set-Content (Join-Path $dir 'rolled-back')
    Write-Host "rolled back $(Split-Path $dir -Leaf): curves $((Get-TlsEccCurve) -join ', '), TLS 1.0/1.1 keys restored (effective after restart)"
}

# ----------------------------------------------------------------- main ----
try {
    if ($Rollback) { Invoke-Rollback; exit 0 }
    $script:SchannelFix = $false; $script:LegacyFix = $false
    Test-Platform
    Test-Schannel
    Test-Rdp
    Test-OpenSsh
    Test-Certificates
    Show-ProbeCommand
    if ($Apply) { Invoke-Apply }
} catch {
    Write-Host "error: $($_.Exception.Message)" -ForegroundColor Red
    exit 3
}
Write-Host ''
$sum = "Summary: $($script:N.OK) OK, $($script:N.WARN) warning(s), $($script:N.FAIL) failure(s)"
if ($script:N.FIX -gt 0) { $sum += ", $($script:N.FIX) fix(es) applied - undo with: pqc-check.ps1 -Rollback -RunId $(Split-Path $script:RunDir -Leaf)" }
Write-Host $sum
$rc = 0
if ($script:N.WARN -gt 0) { $rc = 1 }
if ($script:N.FAIL -gt 0) { $rc = 2 }
if ($Json) {
    try {
        $host_ = try { [Net.Dns]::GetHostEntry('').HostName } catch { $env:COMPUTERNAME }
        $doc = [ordered]@{
            tool = 'pqc-check'; version = $Version; os = 'windows'; host = $host_
            date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            policy = $Policy; mode = $(if ($Apply) { 'apply' } else { 'audit' }); exit_code = $rc
            summary = [ordered]@{ ok = $script:N.OK; warnings = $script:N.WARN; failures = $script:N.FAIL; fixes = $script:N.FIX }
            checks = $script:Rec.ToArray()
        }
        $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Json)
        [IO.File]::WriteAllText($path, ($doc | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $false))
    } catch { Write-Host "error: cannot write $Json : $($_.Exception.Message)" -ForegroundColor Red }
}
if ($ExitZero) { exit 0 }
exit $rc
