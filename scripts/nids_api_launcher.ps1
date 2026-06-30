# AI-NIDS REST API Launcher for Windows (PowerShell)
# Standalone executable wrapper for the NIDS API
# Runs completely locally without external dependencies

param(
    [switch]$Help = $false
)

if ($Help) {
    Write-Host @"
AI-NIDS REST API Launcher

Usage: .\nids_api_launcher.ps1 [options]

Options:
  -Help    Show this help message
  
The API will run on http://localhost:8000
Swagger UI: http://localhost:8000/docs
ReDoc: http://localhost:8000/redoc

"@
    exit 0
}

# Get the directory where this script is located
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path "$ScriptDir\.."
$VenvDir = Join-Path $RepoRoot ".venv"
$PythonBin = Join-Path $VenvDir "Scripts\python.exe"

# Check if venv exists
if (-not (Test-Path $PythonBin)) {
    Write-Host "Error: Python virtual environment not found at $VenvDir" -ForegroundColor Red
    Write-Host "Please run: make install" -ForegroundColor Yellow
    exit 1
}

# Display banner
Write-Host @"

╔══════════════════════════════════════════════════════════════╗
║          AI-NIDS REST API — Local Standalone Server          ║
║          Running on: http://localhost:8000                    ║
║          Swagger UI: http://localhost:8000/docs               ║
║          ReDoc: http://localhost:8000/redoc                   ║
╚══════════════════════════════════════════════════════════════╝

"@ -ForegroundColor Cyan

# Launch the API
Set-Location $RepoRoot
& $PythonBin scripts\nids_api_launcher.py $args
