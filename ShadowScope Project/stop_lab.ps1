$ErrorActionPreference = "Stop"

$stateDirectory = Join-Path $env:LOCALAPPDATA "EncryptedTrafficMetadataAnomalyLab"
$pidFile = Join-Path $stateDirectory "backend.pid"
$expectedScript = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "app.py"
$statusUrl = "http://127.0.0.1:5000/api/sensor/status"
$controlUrl = "http://127.0.0.1:5000/api/sensor/control"

function Show-LauncherError([string]$message) {
    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.MessageBox]::Show(
        $message,
        "Encrypted Traffic Metadata Anomaly Lab",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
}

try {
    if (-not (Test-Path $pidFile)) {
        throw "No app instance started by the launcher was found."
    }

    try {
        Invoke-RestMethod -Uri $controlUrl -Method Post -ContentType "application/json" -Body '{"action":"stop"}' -TimeoutSec 4 | Out-Null
    } catch {
    }

    $processId = [int](Get-Content -Path $pidFile -Raw)
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $processId"
    if (-not $process -or $process.Name -notin @("python.exe", "pythonw.exe")) {
        Remove-Item -LiteralPath $pidFile -Force
        throw "The recorded backend process is no longer running."
    }

    $commandLine = [string]$process.CommandLine
    if ($commandLine.IndexOf($expectedScript, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "The recorded process does not look like the dashboard backend. It was not stopped."
    }

    Stop-Process -Id $processId
    Remove-Item -LiteralPath $pidFile -Force
} catch {
    Show-LauncherError $_.Exception.Message
}
