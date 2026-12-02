# One-click launcher for HITD Teacher Demo (Backend :8000, Admin UI :5173, Employee Portal :5174)
$Root = Split-Path -Parent $PSScriptRoot

Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; python -m uvicorn backend.app.main:app --app-dir '$Root\backend' --host 127.0.0.1 --port 8000"
Start-Sleep -Seconds 2
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\frontend'; npm run dev"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; python demo_portal/server.py"

Write-Host ""
Write-Host "HITD Demo Started:" -ForegroundColor Green
Write-Host "  Employee Shared Drive (Normal User UI): http://localhost:5174" -ForegroundColor Cyan
Write-Host "  HITD Admin Panel (Security Dashboard) : http://localhost:5173  (admin / ChangeMeNow123!)" -ForegroundColor Yellow
Write-Host "  HITD Backend API                      : http://127.0.0.1:8000" -ForegroundColor Gray
