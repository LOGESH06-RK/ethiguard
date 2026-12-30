# One-command launcher for ETHIGUARD backend + responsive Web Dashboard
$ErrorActionPreference = "Stop"
Push-Location (Join-Path $PSScriptRoot "backend")

try {
    if (-not (Test-Path "app\ai_engine\artifacts\binary_model.joblib")) {
        Write-Host "Training ETHIGUARD Scikit-learn AI models..." -ForegroundColor Cyan
        python -m app.ai_engine.training.train_sklearn
    }

    Write-Host "Starting ETHIGUARD at http://127.0.0.1:8000 ..." -ForegroundColor Green
    python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
}
finally {
    Pop-Location
}
