$ErrorActionPreference = "Stop"
$AgentDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $AgentDir ".venv"

Write-Host "Installing Threat Protection Windows Local Agent into $VenvDir..."
python -m venv $VenvDir
& (Join-Path $VenvDir "Scripts\python.exe") -m pip install --upgrade pip
& (Join-Path $VenvDir "Scripts\pip.exe") install -r (Join-Path $AgentDir "requirements.txt")
Write-Host "Installation complete."
