#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Restore adapter DNS settings and remove the swiftdns service.
  Config and logs in %ProgramData%\swiftdns are kept.
#>
$ErrorActionPreference = 'Stop'
$DataDir = Join-Path $env:ProgramData 'swiftdns'
$Backup  = Join-Path $DataDir 'dns-backup.json'
$Exe     = Join-Path $env:ProgramFiles 'swiftdns\swiftdns.exe'

# Restore DNS first, so no adapter points at a resolver that is gone.
$saved = @()
if (Test-Path $Backup) { $saved = @(Get-Content $Backup -Raw | ConvertFrom-Json) }
foreach ($a in Get-NetAdapter) {
    $servers = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue).ServerAddresses
    if ($servers -notcontains '127.0.0.1' -and $servers -notcontains '::1') { continue }
    $b = $saved | Where-Object { $_.Name -eq $a.Name } | Select-Object -First 1
    $static = @()
    if ($b) { $static = @(("$($b.StaticV4),$($b.StaticV6)" -split '[,\s]+') | Where-Object { $_ }) }
    if ($static.Count -gt 0) {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $static
        Write-Host "$($a.Name): restored static DNS $($static -join ', ')"
    } else {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
        Write-Host "$($a.Name): back to DHCP DNS"
    }
}
Remove-Item $Backup -ErrorAction SilentlyContinue
Clear-DnsClientCache

if (Get-Service swiftdns -ErrorAction SilentlyContinue) {
    Stop-Service swiftdns -Force -ErrorAction SilentlyContinue
    sc.exe delete swiftdns | Out-Null
}
Remove-Item $Exe -ErrorAction SilentlyContinue
Write-Host "swiftdns removed (config kept in $DataDir)"
