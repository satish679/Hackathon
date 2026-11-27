$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

if (-not (Test-Path ".venv")) {
    Write-Host "Creating Python virtual environment (.venv)..."
    python -m venv .venv
}

$PythonExe = Join-Path $RootDir ".venv\Scripts\python.exe"
$PipExe = Join-Path $RootDir ".venv\Scripts\pip.exe"

Write-Host "Installing dependencies from requirements.txt..."
& $PipExe install --quiet -r requirements.txt

if (Test-Path ".env") {
    Get-Content ".env" | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $parts = $line.Split("=", 2)
            [System.Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), "Process")
        }
    }
} else {
    Write-Warning "No .env file found. Copy .env.example to .env and add your OPENAI_API_KEY."
}

$env:PYTHONPATH = $RootDir

Write-Host "Starting CAB Risk Agent backend on http://localhost:8088 ..."
$BackendProc = Start-Process -FilePath "azd" -ArgumentList "ai", "agent", "run" -PassThru -NoNewWindow

for ($i = 0; $i -lt 20; $i++) {
    try {
        $resp = Invoke-WebRequest -Uri "http://localhost:8088/responses" -Method Head -TimeoutSec 1 -ErrorAction SilentlyContinue
        if ($resp) { break }
    } catch { }
    Start-Sleep -Seconds 1
}

try {
    Write-Host "Starting Streamlit UI on http://localhost:8501 ..."
    & $PythonExe -m streamlit run app/streamlit_app.py --server.headless true
} finally {
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
}
