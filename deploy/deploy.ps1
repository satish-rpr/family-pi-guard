<#
.SYNOPSIS
  Windows deploy variant for Family Pi Guard.
.DESCRIPTION
  Builds the Angular frontend and the Rust release binary locally, then
  copies binary + frontend + config to the target over scp/ssh (OpenSSH
  ships with Windows 10/11). NOTE: a Windows .exe only runs on a Windows
  target. For a Linux / Raspberry Pi target (192.168.0.221) prefer
  deploy\deploy.sh via WSL, which builds natively on the target.
.PARAMETER HostName
  Target host. Default 192.168.0.221.
.PARAMETER User
  SSH user on the target. Default satish.
#>
param(
    [string]$HostName = '192.168.0.221',
    [string]$User = 'satish',
    [string]$RemoteDir = '/opt/family-pi-guard'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$target = "$User@$HostName"

Write-Host "==> Building Angular frontend..." -ForegroundColor Cyan
Push-Location "$root\frontend"
try { if (-not (Test-Path node_modules)) { npm install }; npm run build; if ($LASTEXITCODE -ne 0) { throw 'Angular build failed' } }
finally { Pop-Location }

Write-Host "==> Building Rust release binary..." -ForegroundColor Cyan
Push-Location "$root\backend"
try { cargo build --release; if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' } }
finally { Pop-Location }

Write-Host "==> Copying to $target`:$RemoteDir ..." -ForegroundColor Cyan
ssh $target "mkdir -p $RemoteDir/config $RemoteDir/frontend/dist/frontend/browser"
scp "$root\backend\target\release\family-pi-guard.exe" "${target}:$RemoteDir/"
scp -r "$root\frontend\dist\frontend\browser\*" "${target}:$RemoteDir/frontend/dist/frontend/browser/"
scp "$root\config\kids.json" "${target}:$RemoteDir/config/kids.json"
if (Test-Path "$root\.env") { scp "$root\.env" "${target}:$RemoteDir/.env" }
else { Write-Host "!! No local .env found - create $RemoteDir/.env on the server from .env.example (ADGUARD_USERNAME/PASSWORD)." -ForegroundColor Yellow }

Write-Host "==> Done. Configure the service (.env, kids.json) on $HostName and start the binary/unit there." -ForegroundColor Green
