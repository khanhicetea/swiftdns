#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Install swiftdns as a Windows service and point every active network
  adapter's DNS at it (127.0.0.1 and ::1).

.EXAMPLE
  # from the repo (after `make dist`), in an elevated PowerShell:
  powershell -ExecutionPolicy Bypass -File .\scripts\windows\install.ps1
#>
param(
    # Path to swiftdns.exe; default picks bin\swiftdns-windows-<arch>.exe.
    [string]$Binary = ""
)
$ErrorActionPreference = 'Stop'

$Repo        = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$InstallDir  = Join-Path $env:ProgramFiles 'swiftdns'
$DataDir     = Join-Path $env:ProgramData 'swiftdns'
$Exe         = Join-Path $InstallDir 'swiftdns.exe'
$Config      = Join-Path $DataDir 'swiftdns.json'
$Backup      = Join-Path $DataDir 'dns-backup.json'
$ServiceName = 'swiftdns'
# Adapters whose DNS is owned by VPN software; leave them alone.
$SkipAdapters = 'Tailscale|WireGuard|Wintun|OpenVPN|TAP-Windows|ZeroTier|Cloudflare WARP'

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

if (-not $Binary) {
    $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
    $Binary = Join-Path $Repo "bin\swiftdns-windows-$arch.exe"
}
if (-not (Test-Path $Binary)) { throw "binary not found: $Binary (run 'make dist' first)" }

$svc = Get-Service $ServiceName -ErrorAction SilentlyContinue

Write-Step 'Checking port 53 on loopback'
if (-not $svc -or $svc.Status -ne 'Running') {
    $busy = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -in '127.0.0.1', '0.0.0.0', '::1', '::' }
    if ($busy) {
        $names = ($busy | ForEach-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName }) -join ', '
        throw "UDP port 53 is already in use by: $names (Internet Connection Sharing / Hyper-V NAT / another DNS server). Stop it first."
    }
}

if ($svc -and $svc.Status -ne 'Stopped') {
    Write-Step 'Stopping existing swiftdns service'
    Stop-Service $ServiceName -Force
}

Write-Step "Installing $Exe"
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
Copy-Item $Binary $Exe -Force

Write-Step "Config in $DataDir (existing files are kept)"
if (-not (Test-Path $Config)) {
    $cfg = Get-Content (Join-Path $Repo 'etc\swiftdns.json') -Raw | ConvertFrom-Json
    $cfg.listen = @('127.0.0.1:53', '[::1]:53')  # Windows also queries the IPv6 DNS server
    # UTF-8 without BOM (Set-Content -Encoding UTF8 adds a BOM on Windows PowerShell 5.1).
    [IO.File]::WriteAllText($Config, ($cfg | ConvertTo-Json -Depth 10))
}
foreach ($f in 'cloaking-rules.txt', 'forwarding-rules.txt') {
    $dst = Join-Path $DataDir $f
    if (-not (Test-Path $dst)) { Copy-Item (Join-Path $Repo "etc\$f") $dst }
}
& $Exe -config $Config -check
if ($LASTEXITCODE -ne 0) { throw 'config check failed' }

Write-Step 'Registering Windows service'
$binPath = "`"$Exe`" -config `"$Config`""
if ($svc) {
    # Re-create rather than `sc.exe config binPath= ...`: Windows PowerShell 5.1
    # mangles embedded quotes when passing arguments to native programs.
    sc.exe delete $ServiceName | Out-Null
    foreach ($i in 1..20) {
        if (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 500
    }
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        throw 'old swiftdns service is still marked for deletion - close services.msc / Event Viewer and retry'
    }
}
New-Service -Name $ServiceName -BinaryPathName $binPath -DisplayName 'swiftdns DNS resolver' `
    -Description 'Local DNS-over-HTTPS resolver with cache and Cloudflare best-edge rewrite' `
    -StartupType Automatic | Out-Null
# Restart automatically if it ever exits with an error.
sc.exe failure $ServiceName reset= 86400 actions= restart/2000/restart/5000/restart/10000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null
Start-Service $ServiceName

$ok = $false
foreach ($i in 1..15) {
    try {
        Resolve-DnsName example.com -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null
        $ok = $true; break
    } catch { Start-Sleep -Seconds 1 }
}
if (-not $ok) {
    Write-Warning 'swiftdns is not answering; system DNS was NOT changed. Last log lines:'
    Get-Content (Join-Path $DataDir 'swiftdns.log') -Tail 20 -ErrorAction SilentlyContinue
    throw 'install failed - remove with scripts\windows\uninstall.ps1'
}

Write-Step 'Pointing adapter DNS at swiftdns'
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch $SkipAdapters -and $_.Name -notmatch $SkipAdapters }
if (-not (Test-Path $Backup)) {
    # Remember static DNS servers (registry NameServer) so uninstall can restore them;
    # adapters without static servers go back to DHCP.
    $saved = foreach ($a in $adapters) {
        $guid = $a.InterfaceGuid
        $v4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        $v6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        [pscustomobject]@{ Name = $a.Name; InterfaceIndex = $a.ifIndex; StaticV4 = "$v4"; StaticV6 = "$v6" }
    }
    [IO.File]::WriteAllText($Backup, (ConvertTo-Json @($saved) -Depth 4))
}
foreach ($a in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses '127.0.0.1', '::1'
    Write-Host "   $($a.Name): 127.0.0.1, ::1"
}
Clear-DnsClientCache

Write-Step 'Check'
Resolve-DnsName example.com -Type A -DnsOnly | Where-Object IPAddress | Select-Object -First 1 Name, IPAddress | Format-Table -HideTableHeaders
Resolve-DnsName google.com -Type A -DnsOnly | Where-Object IPAddress | Select-Object -First 1 Name, IPAddress | Format-Table -HideTableHeaders
Write-Host "Done. Log: $DataDir\swiftdns.log   Config: $Config"
Write-Host 'Adapters added later (new Wi-Fi card, USB tethering) need this script run again.'
