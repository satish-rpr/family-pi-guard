<#
.SYNOPSIS
  Family Pi Guard - one-shot local run.
  Builds the Angular frontend + the Rust backend, then serves everything
  (UI + API) on http://localhost:8088 from the project root.
  Without backend/.env credentials it serves clearly-labelled DEMO data.
#>
param([switch]$SkipFrontendBuild)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

if (-not $SkipFrontendBuild) {
    Write-Host "==> Building Angular frontend..." -ForegroundColor Cyan
    Push-Location "$root\frontend"
    try {
        if (-not (Test-Path node_modules)) { npm install }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "Angular build failed" }
    } finally { Pop-Location }
}

Write-Host "==> Building Rust backend (debug)..." -ForegroundColor Cyan
Push-Location "$root\backend"
try {
    cargo build
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
} finally { Pop-Location }

Write-Host "==> Starting Family Pi Guard on http://localhost:8088  (Ctrl+C to stop)" -ForegroundColor Green
Push-Location $root
try {
    & .\backend\target\debug\family-pi-guard.exe
} finally { Pop-Location }
