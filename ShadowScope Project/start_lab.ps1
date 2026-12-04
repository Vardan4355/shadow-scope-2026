$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$dashboardUrl = "http://127.0.0.1:5000/"
$statusUrl = "http://127.0.0.1:5000/api/sensor/status"
$stateDirectory = Join-Path $env:LOCALAPPDATA "EncryptedTrafficMetadataAnomalyLab"
$pidFile = Join-Path $stateDirectory "backend.pid"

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
    $existing = $null
    try {
        $existing = Invoke-RestMethod -Uri $statusUrl -TimeoutSec 2
    } catch {
    }

    if ($existing) {
        if ($existing.auth_configured) {
            throw "The dashboard is already running. To load updated sensor code, double-click Stop_Anomaly_Lab.vbs, wait a few seconds, then double-click Start_Anomaly_Lab.vbs."
        }
        throw "An instance of the dashboard is already running without ZEEK_INGEST_TOKEN. Stop that instance before using this launcher."
    }

    $python = Join-Path $projectRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path $python)) {
        $python = Join-Path $projectRoot "venv\Scripts\python.exe"
    }
    if (-not (Test-Path $python)) {
        $pythonCommand = Get-Command python.exe -ErrorAction SilentlyContinue
        if ($pythonCommand) {
            $python = $pythonCommand.Source
        } else {
            throw "Python was not found. Install the project requirements or create its .venv first."
        }
    }

    $token = (& $python -c "import secrets; print(secrets.token_urlsafe(32))").Trim()
    if (-not $token) {
        throw "Could not create an ingestion token using the selected Python interpreter."
    }
    $env:ZEEK_INGEST_TOKEN = $token
    if (-not (Test-Path $stateDirectory)) {
        New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null
    }
    $logPath = Join-Path $stateDirectory "backend.log"
    $errorLogPath = Join-Path $stateDirectory "backend-error.log"
    $backend = Start-Process `
        -FilePath $python `
        -ArgumentList ('"{0}"' -f (Join-Path $projectRoot "app.py")) `
        -WorkingDirectory $projectRoot `
        -WindowStyle Hidden `
        -RedirectStandardOutput $logPath `
        -RedirectStandardError $errorLogPath `
        -PassThru
    Set-Content -Path $pidFile -Value $backend.Id -NoNewline

    $ready = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        Start-Sleep -Seconds 1
        $backend.Refresh()
        if ($backend.HasExited) {
            throw "The backend exited during startup. Check $errorLogPath for details."
        }
        try {
            $status = Invoke-RestMethod -Uri $statusUrl -TimeoutSec 2
            if ($status.auth_configured) {
                $ready = $true
                break
            }
        } catch {
        }
    }
    if (-not $ready) {
        throw "The backend did not become ready. Check $errorLogPath for details."
    }

    Start-Process $dashboardUrl
} catch {
    Show-LauncherError $_.Exception.Message
}
