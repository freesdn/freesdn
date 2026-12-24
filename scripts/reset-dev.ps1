# FreeSDN Development Reset Script (Windows PowerShell)
# Resets the development stack (.env.dev, made by ./install.sh --dev) to a fresh state:
# its containers and ALL its volumes are removed. No other stack is touched.
#
# Usage (from anywhere):
#   .\scripts\reset-dev.ps1

# Resolve freesdn/ root (parent of scripts/)
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$FreeSDNRoot = Split-Path -Parent $ScriptDir
Set-Location $FreeSDNRoot

# The files of the installer, each named with -f: without one, Docker Compose takes those of
# a COMPOSE_FILE set in the environment, and this stopped and started another stack.
if (-not (Test-Path .env.dev)) {
    Write-Host "ERROR: There is no .env.dev. ./install.sh --dev makes the development stack." -ForegroundColor Red
    exit 1
}
# The shell's value would win over the file's, and name another stack.
$env:COMPOSE_PROJECT_NAME = $null
$ComposeArgs = @()
$Project = ""
foreach ($cmd in @("python3", "python", "py")) {
    if (Get-Command $cmd -ErrorAction SilentlyContinue) {
        $ComposeArgs = @(& $cmd scripts/install_config.py --dev --compose-files | ForEach-Object { "-f"; $_ })
        $Project = & $cmd scripts/env_value.py .env.dev COMPOSE_PROJECT_NAME
        if ($ComposeArgs) { break }
    }
}
if (-not $ComposeArgs) {
    Write-Host "ERROR: Python not found. Install Python 3.10+ and try again." -ForegroundColor Red
    exit 1
}

# Without a name Compose takes the folder's, which can be another stack: its volumes, with
# its database backups, would go.
if (-not $Project) {
    Write-Host "ERROR: .env.dev has no COMPOSE_PROJECT_NAME. Nothing was removed." -ForegroundColor Red
    Write-Host "       Set the one of the development stack (COMPOSE_PROJECT_NAME=freesdn-dev)."
    exit 1
}

$ComposeArgs = @("--env-file", ".env.dev") + $ComposeArgs

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "FreeSDN Development Environment Reset" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan

# Stop any running services, and remove their volumes for a fresh start
Write-Host "`n[1/4] Stopping services and removing their volumes..." -ForegroundColor Yellow
docker compose @ComposeArgs down --volumes
if ($LASTEXITCODE -ne 0) { exit 1 }

# Pull latest images
Write-Host "`n[2/4] Pulling latest images..." -ForegroundColor Yellow
docker pull postgres:18.6-trixie
docker pull valkey/valkey:8.1.3-bookworm

# Start fresh containers
Write-Host "`n[3/4] Starting fresh containers..." -ForegroundColor Yellow
docker compose @ComposeArgs up -d

# Wait for postgres to be ready
Write-Host "`n[4/4] Waiting for PostgreSQL to be ready..." -ForegroundColor Yellow
$ready = $false
$attempts = 0
while (-not $ready -and $attempts -lt 30) {
    $result = docker compose @ComposeArgs exec -T postgres pg_isready -U freesdn 2>$null
    if ($LASTEXITCODE -eq 0) {
        $ready = $true
    } else {
        Write-Host "  Waiting for PostgreSQL..." -ForegroundColor Gray
        Start-Sleep -Seconds 2
        $attempts++
    }
}

if ($ready) {
    Write-Host "  PostgreSQL is ready!" -ForegroundColor Green
} else {
    Write-Host "  PostgreSQL did not start in time. Check docker logs." -ForegroundColor Red
    exit 1
}

Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "Infrastructure ready!" -ForegroundColor Green
Write-Host ""
Write-Host "Next steps:" -ForegroundColor White
Write-Host "  1. cd backend" -ForegroundColor Gray
Write-Host "  2. alembic upgrade head" -ForegroundColor Gray
Write-Host "  3. python -m scripts.seed_demo_data" -ForegroundColor Gray
Write-Host "  4. uvicorn app.main:app --reload --port 8000" -ForegroundColor Gray
Write-Host ""
Write-Host "Default login:" -ForegroundColor White
Write-Host "  Email: admin@example.com" -ForegroundColor Yellow
Write-Host "  Password: demo" -ForegroundColor Yellow
Write-Host "============================================" -ForegroundColor Cyan
