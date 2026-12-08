$ErrorActionPreference = "Stop"
$AgentDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $AgentDir ".venv"

if (Test-Path $VenvDir) {
    Remove-Item -Recurse -Force $VenvDir
    Write-Host "Removed Windows Local Agent virtual environment ($VenvDir)."
} else {
    Write-Host "No agent virtual environment found at $VenvDir."
}
Write-Host "Audit logs (if any) are preserved under $(Join-Path $AgentDir 'logs') for review."
