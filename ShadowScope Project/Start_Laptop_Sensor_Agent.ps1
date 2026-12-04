$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $projectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($pythonCommand) {
        $python = $pythonCommand.Source
    } else {
        throw "Python was not found. Install the project requirements or create its .venv first."
    }
}

$endpoint = Read-Host "Enter the public HTTPS dashboard URL"
if (-not $endpoint) {
    throw "A public dashboard URL is required."
}

& $python (Join-Path $projectRoot "scripts\local_sensor_agent.py") --endpoint $endpoint
exit $LASTEXITCODE
