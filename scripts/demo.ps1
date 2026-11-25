$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Sandbox = Join-Path $Root "sandbox"
New-Item -ItemType Directory -Force -Path $Sandbox | Out-Null
$env:HITD_DB_URL = "sqlite+aiosqlite:///$($Root.Replace('\','/'))/sandbox/demo_hitd.db"
$env:HITD_SANDBOX_ROOTS = $Sandbox

Write-Host "[1/3] Starting HITD backend on http://127.0.0.1:8000 ..."
$proc = Start-Process -FilePath "python" -ArgumentList "-m", "uvicorn", "app.main:app", "--app-dir", "$Root\backend", "--host", "127.0.0.1", "--port", "8000" -PassThru -NoNewWindow
try {
    Start-Sleep -Seconds 2
    Write-Host "[2/3] Running live decoy deploy + touch demo..."
    python -c @"
import time
from pathlib import Path
import httpx

client = httpx.Client(base_url='http://127.0.0.1:8000', timeout=10.0)
tok = client.post('/api/v1/auth/login', json={'username': 'admin', 'password': 'ChangeMeNow123!'}).json()['access_token']
hdrs = {'Authorization': f'Bearer {tok}'}
ht = client.post('/api/v1/honeytokens', json={'name': 'Demo Secret Env', 'token_type': 'credential_file'}, headers=hdrs).json()
dep = client.post(f'/api/v1/honeytokens/{ht["id"]}/deploy', json={'target_path': 'demo/.env', 'assigned_identity': 'demo-insider'}, headers=hdrs).json()
p = Path(dep['target_path'])
time.sleep(0.3)
with p.open('a', encoding='utf-8') as fh:
    fh.write('\n# demo touch\n')
time.sleep(1.0)
alerts = client.get('/api/v1/alerts', headers=hdrs).json()
print(f'Demo alerts generated: {len(alerts)} ->', alerts[0]['title'] if alerts else 'none')
"@
    Write-Host "[3/3] Demo complete."
} finally {
    if ($proc -and !$proc.HasExited) {
        Stop-Process -Id $proc.Id -Force
    }
}
