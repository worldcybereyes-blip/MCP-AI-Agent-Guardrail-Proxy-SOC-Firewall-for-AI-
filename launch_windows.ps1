<#
.SYNOPSIS
  Interactive PowerShell launcher for MCP & AI Agent Guardrail Proxy (SOC-Firewall for AI).
.DESCRIPTION
  Runs cleanly across Windows PowerShell 5.1 and PowerShell 7+ even when invoked
  from paths containing spaces, ampersands, or parentheses.
#>

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

function Find-Python {
    foreach ($cmd in @("py", "python", "python3")) {
        if (Get-Command $cmd -ErrorAction SilentlyContinue) {
            return $cmd
        }
    }
    return $null
}

$py = Find-Python

while ($true) {
    Write-Host ""
    Write-Host "============================================================================" -ForegroundColor Cyan
    Write-Host "  MCP & AI Agent Guardrail Proxy (SOC-Firewall for AI) — PowerShell Menu" -ForegroundColor Cyan
    Write-Host "============================================================================" -ForegroundColor Cyan
    Write-Host "  [1] Launch Standalone Web Dashboard (Port 8501 — ZERO Docker / ZERO pip)"
    Write-Host "  [2] Run CLI Attack Simulation Walkthrough (All 5 Scenarios + Audit Log)"
    Write-Host "  [3] Run Automated Verification Unit Test Suite"
    Write-Host "  [4] Start Full Docker Compose Lab (Ollama + MCP + FastAPI + Streamlit)"
    Write-Host "  [5] Start Docker Compose Lab + Pull Ollama Model (llama3.2:3b)"
    Write-Host "  [6] Stop Docker Compose Lab"
    Write-Host "  [0] Exit"
    Write-Host "============================================================================" -ForegroundColor Cyan

    $choice = Read-Host "Select an option [0-6]"
    switch ($choice) {
        "1" {
            if (-not $py) { Write-Warning "Python 3.8+ not found in PATH."; continue }
            if ($py -eq "py") { & py -3 "standalone_app.py" --host 127.0.0.1 --port 8501 }
            else { & $py "standalone_app.py" --host 127.0.0.1 --port 8501 }
        }
        "2" {
            if (-not $py) { Write-Warning "Python 3.8+ not found in PATH."; continue }
            if ($py -eq "py") { & py -3 "run_attack_walkthrough.py" }
            else { & $py "run_attack_walkthrough.py" }
        }
        "3" {
            if (-not $py) { Write-Warning "Python 3.8+ not found in PATH."; continue }
            if ($py -eq "py") { & py -3 -m unittest discover -s "tests" -v }
            else { & $py -m unittest discover -s "tests" -v }
        }
        "4" {
            if (-not (Test-Path -LiteralPath ".env")) { Copy-Item -LiteralPath ".env.example" -Destination ".env" }
            docker compose up --build -d
            Write-Host "Dashboard: http://127.0.0.1:8501 | Proxy Docs: http://127.0.0.1:8080/docs" -ForegroundColor Green
        }
        "5" {
            if (-not (Test-Path -LiteralPath ".env")) { Copy-Item -LiteralPath ".env.example" -Destination ".env" }
            docker compose --profile pull-model up --build
        }
        "6" {
            docker compose down
        }
        "0" { break }
        default { Write-Host "Invalid selection." -ForegroundColor Yellow }
    }
}
