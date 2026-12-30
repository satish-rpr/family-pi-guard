<#
.SYNOPSIS
  Family Pi Guard - LOCAL credential prompt.

.DESCRIPTION
  Asks for the AdGuard Home password (and optionally your SSH username)
  with HIDDEN input on THIS computer, writes them to the local .env file
  (gitignored, ACL-restricted to your account), refreshes config\kids.json
  with the known kid devices, and validates the AdGuard login against
  http://192.168.0.221/control/status.

  The password is never printed, never sent to any chat/AI tool, and is
  only ever sent from here to your own AdGuard Home during validation.

  Run it by double-clicking prompt-credentials.cmd, or:
      powershell -ExecutionPolicy Bypass -File .\prompt-credentials.ps1

  Afterwards just start/restart the backend (.\start.ps1). You only ever
  need to tell anyone "credentials saved" - never paste the password.
#>
param(
    [string]$AdGuardBaseUrl = 'http://192.168.0.221',
    [string]$EnvPath = '',
    [string]$KidsConfigPath = '',
    [string]$SshHost = '192.168.0.221'
)
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($EnvPath))        { $EnvPath = Join-Path $PSScriptRoot '.env' }
if ([string]::IsNullOrWhiteSpace($KidsConfigPath)) { $KidsConfigPath = Join-Path $PSScriptRoot 'config\kids.json' }

function Prompt-WithDefault {
    param([string]$Prompt, [string]$Default)
    $v = Read-Host "$Prompt [$Default]"
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    return $v.Trim()
}

function Convert-SecureToPlain {
    param([System.Security.SecureString]$Secure)
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Format-EnvValue {
    param([string]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -match '[\s#"]') {
        $esc = $Value -replace '\\', '\\' -replace '"', '\"'
        return "`"$esc`""
    }
    return $Value
}

Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ' Family Pi Guard - local credential prompt' -ForegroundColor Cyan
Write-Host ' The password below is hidden while you type, stored ONLY' -ForegroundColor Cyan
Write-Host ' in .env on this PC, and never printed. Do not paste it' -ForegroundColor Cyan
Write-Host ' into chat or any AI tool.' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host ''

# ---------- 1. AdGuard credentials (hidden password prompt) ----------
$base = (Prompt-WithDefault 'AdGuard Home URL' $AdGuardBaseUrl).TrimEnd('/')
$user = Prompt-WithDefault 'AdGuard username' 'admin'

$pass = ''
while ([string]::IsNullOrEmpty($pass)) {
    $secure = Read-Host 'AdGuard password (hidden - typing shows nothing)' -AsSecureString
    $pass = Convert-SecureToPlain $secure
    $secure.Dispose()
    if ([string]::IsNullOrEmpty($pass)) {
        $again = Read-Host 'Password is empty. Press Enter to keep trying, or type DEMO to run in demo mode'
        if ($again -eq 'DEMO') { break }
    }
}
$demoMode = [string]::IsNullOrEmpty($pass)

# ---------- 2. SSH username (optional, for the later deploy) ----------
Write-Host ''
Write-Host 'SSH is only needed later to deploy to 192.168.0.221. The deploy' -ForegroundColor DarkGray
Write-Host 'scripts use your SSH key/agent; if ssh needs a password it will' -ForegroundColor DarkGray
Write-Host 'prompt you directly at deploy time. Nothing SSH-related is stored here' -ForegroundColor DarkGray
Write-Host 'except the username below.' -ForegroundColor DarkGray
$sshUser = Prompt-WithDefault 'SSH username on 192.168.0.221' 'satish'

# ---------- 3. Write / update .env (preserve unrelated existing keys) ----------
$existing = @{}
if (Test-Path $EnvPath) {
    foreach ($line in (Get-Content $EnvPath)) {
        if ($line -match '^\s*([^#=\s][^=]*)=(.*)$') { $existing[$Matches[1].Trim()] = $Matches[2].Trim() }
    }
}
function Keep-OrDefault { param([string]$Key, [string]$Default) if ($existing.ContainsKey($Key) -and $existing[$Key] -ne '') { return $existing[$Key] } return $Default }

$values = [ordered]@{
    'BIND_ADDR'              = Keep-OrDefault 'BIND_ADDR' '0.0.0.0:8088'
    'ADGUARD_BASE_URL'       = $base
    'ADGUARD_USERNAME'       = $user
    'ADGUARD_PASSWORD'       = $pass
    'FORCE_DEMO'             = if ($demoMode) { 'true' } else { 'false' }
    'SSID'                   = Keep-OrDefault 'SSID' 'Family Pi Guard'
    'ACTIVE_WINDOW_MINUTES'  = Keep-OrDefault 'ACTIVE_WINDOW_MINUTES' '5'
    'SESSION_GAP_MINUTES'    = Keep-OrDefault 'SESSION_GAP_MINUTES' '10'
    'RECENT_WINDOW_HOURS'    = Keep-OrDefault 'RECENT_WINDOW_HOURS' '24'
    'QUERYLOG_LIMIT'         = Keep-OrDefault 'QUERYLOG_LIMIT' '1000'
    'KIDS_CONFIG'            = Keep-OrDefault 'KIDS_CONFIG' 'config/kids.json'
    'FRONTEND_DIR'           = Keep-OrDefault 'FRONTEND_DIR' ''
}
if (-not [string]::IsNullOrWhiteSpace($sshUser)) {
    $values['DEPLOY_HOST'] = $SshHost
    $values['DEPLOY_USER'] = $sshUser.Trim()
}

$lines = @(
    '# Family Pi Guard - local secrets. DO NOT share, commit, or paste into chat.',
    '# Written by prompt-credentials.ps1. Re-run that script to change values.'
)
foreach ($k in $values.Keys) { $lines += "$k=$(Format-EnvValue $values[$k])" }
[IO.File]::WriteAllText($EnvPath, (($lines -join "`r`n") + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))

# Restrict .env to the current Windows account (best effort, non-fatal).
try {
    $who = if ($env:USERDOMAIN) { "$env:USERDOMAIN\$env:USERNAME" } else { $env:USERNAME }
    & icacls $EnvPath /inheritance:r /grant:r "${who}:F" | Out-Null
} catch { Write-Warning "Could not tighten .env ACLs automatically; please keep $EnvPath private." }

# ---------- 4. Refresh kid devices in config\kids.json ----------
$kids = [PSCustomObject][ordered]@{
    profiles = @(
        [PSCustomObject][ordered]@{
            id = 'kid-one'; name = 'Kid One'; color = '#ec4899'
            identifiers = @('192.168.0.11', '192.168.50.11', 'KidOneTablet', 'kid-one')
            note = 'Family Pi Guard SSID device. Exact IP match wins.'
        },
        [PSCustomObject][ordered]@{
            id = 'kid-two'; name = 'Kid Two'; color = '#3b82f6'
            identifiers = @('192.168.0.22', '192.168.50.22', 'kid-two')
            note = 'Family Pi Guard SSID lease (192.168.0.22) of the shared laptop (hostname SharedLaptop). Exact IP match wins over hostname.'
        },
        [PSCustomObject][ordered]@{
            id = 'shared-laptop'; name = 'Shared laptop'; color = '#64748b'
            identifiers = @('SharedLaptop')
            note = 'Same physical laptop as Kid Two, used by a parent on a different SSID with a different IP. Hostname matches here only when the IP is not 192.168.0.22, so parent sessions are never Kid Two. If that SSID does not use AdGuard DNS, its queries never appear here.'
        }
    )
    limits = [PSCustomObject][ordered]@{
        kid-one = [PSCustomObject][ordered]@{ dailyMinutes = 60; quietStart = '21:00'; quietEnd = '07:00' }
        kid-two    = [PSCustomObject][ordered]@{ dailyMinutes = 60; quietStart = '21:00'; quietEnd = '07:00' }
    }
}
# Write BOM-free UTF-8: PowerShell 5.1's `-Encoding UTF8` emits a BOM that
# strict JSON parsers (Rust serde_json) reject at line 1, column 1.
[IO.File]::WriteAllText($KidsConfigPath, (($kids | ConvertTo-Json -Depth 6) + "`r`n"), (New-Object System.Text.UTF8Encoding($false)))

# ---------- 5. Validate against AdGuard (password never printed) ----------
Write-Host ''
if ($demoMode) {
    Write-Host 'Skipping validation: running in DEMO mode (empty password).' -ForegroundColor Yellow
} else {
    Write-Host "Validating login against $base/control/status ..." -ForegroundColor Cyan
    $token = $null
    try {
        $pair  = "${user}:$pass"
        $token = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
        $resp  = Invoke-WebRequest -Uri "$base/control/status" -Headers @{ Authorization = "Basic $token" } -TimeoutSec 6 -UseBasicParsing
        Write-Host "OK: AdGuard answered HTTP $($resp.StatusCode). Credentials are correct." -ForegroundColor Green
    } catch {
        $code = $null
        if ($_.Exception -and $_.Exception.Response) { try { $code = [int]$_.Exception.Response.StatusCode } catch {} }
        if ($code -eq 401) {
            Write-Warning "401 Unauthorized from $base - check the AdGuard username/password and re-run this script."
        } elseif ($code) {
            Write-Warning "AdGuard returned HTTP $code from $base/control/status - check the URL/port."
        } else {
            Write-Warning "Could not reach $base (host/port/network). Is AdGuard Home running there?"
        }
    } finally {
        $token = $null; $pair = $null
    }
}

# ---------- Summary (no secrets) ----------
$pass = $null
Write-Host ''
Write-Host '============================================================' -ForegroundColor Green
Write-Host ' Saved (password hidden):' -ForegroundColor Green
Write-Host "   .env            -> $EnvPath"
Write-Host "   AdGuard URL     -> $base"
Write-Host "   AdGuard user    -> $user"
Write-Host   '   AdGuard password-> ******** (stored only in .env above)'
if (-not [string]::IsNullOrWhiteSpace($sshUser)) { Write-Host "   SSH deploy user -> $($sshUser.Trim())@$SshHost" }
Write-Host '   Kids: Kid One 192.168.0.11 / KidOneTablet (Family Pi Guard)'
Write-Host '         Kid Two    192.168.0.22 (Family Pi Guard lease of shared laptop SharedLaptop)'
Write-Host '         Shared   SharedLaptop on any OTHER IP = parent/other SSID, not Kid Two'
Write-Host ''
Write-Host ' Next: start or restart the backend, then open http://localhost:8088' -ForegroundColor Green
Write-Host '   .\start.ps1'
Write-Host ' The amber DEMO badge should disappear once live data loads.'
Write-Host ' Tell any assistant only "credentials saved" - never the password.'
Write-Host '============================================================' -ForegroundColor Green
