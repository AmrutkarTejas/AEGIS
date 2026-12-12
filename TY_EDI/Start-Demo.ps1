param([switch]$RulesOnly, [switch]$LiveCapture)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$local = Join-Path $root '.aegis-local'
New-Item -ItemType Directory -Path $local -Force | Out-Null

function Read-LocalService($uri) {
    try {
        Invoke-RestMethod -Uri $uri -TimeoutSec 2
    } catch {
        $null
    }
}

function Wait-LocalService($uri, $name) {
    $end = [DateTime]::UtcNow.AddSeconds(35)
    do {
        $response = Read-LocalService $uri
        if ($response) { return $response }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $end)
    throw "$name did not respond. Check the logs in $local."
}

function Start-DemoService($file, $arguments, $workdir, $name) {
    Start-Process -FilePath $file -ArgumentList $arguments -WorkingDirectory $workdir -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $local "$name.log") -RedirectStandardError (Join-Path $local "$name-error.log")
}

$backend = 'http://127.0.0.1:5050/api/model'
if ($LiveCapture) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open PowerShell as administrator, then rerun Start-Demo.ps1 -LiveCapture.'
    }
    if (Read-LocalService $backend) {
        $capture = Read-LocalService 'http://127.0.0.1:5050/api/live-capture'
        if (-not $capture -or $capture.requires_admin -or $capture.alert_policy_version -ne 4) {
            $listener = Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 5050 -State Listen -ErrorAction Stop
            $process = Get-CimInstance Win32_Process -Filter "ProcessId = $($listener.OwningProcess)"
            if ($process.CommandLine -notmatch 'src[/\\]api\.py' -or
                $process.CommandLine -notmatch '--recorded-only' -or
                $process.CommandLine -match '--incident-db') {
                throw 'Port 5050 is occupied by another service.'
            }
            Stop-Process -Id $process.ProcessId -ErrorAction Stop
            Wait-Process -Id $process.ProcessId -Timeout 5 -ErrorAction SilentlyContinue
        }
    }
}
if (-not (Read-LocalService $backend)) {
    $python = Join-Path $root 'venv/Scripts/python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw "Python environment missing. See README.md for setup."
    }

    $backendArgs = @('-B', '-u', 'src/api.py', '--recorded-only')
    $runner = Join-Path $local 'llama/llama-server.exe'
    $weights = Join-Path $local 'investigator.gguf'
    $agentHealth = 'http://127.0.0.1:8089/health'
    if (-not $RulesOnly -and (Test-Path -LiteralPath $runner) -and (Test-Path -LiteralPath $weights)) {
        $keyFile = Join-Path $local 'agent.key'
        if (-not (Test-Path -LiteralPath $keyFile)) {
            $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try {
                $bytes = [byte[]]::new(32)
                $random.GetBytes($bytes)
                [System.IO.File]::WriteAllText($keyFile, [Convert]::ToBase64String($bytes))
            } finally {
                $random.Dispose()
            }
        }

        try {
            if (-not (Read-LocalService $agentHealth)) {
                Start-DemoService $runner @(
                    '--model', '.aegis-local/investigator.gguf', '--alias', 'aegis-local',
                    '--host', '127.0.0.1', '--port', '8089', '--ctx-size', '2048',
                    '--parallel', '1', '--threads', '2', '--no-ui', '--api-key-file', '.aegis-local/agent.key'
                ) $root 'agent'
                Wait-LocalService $agentHealth 'Local investigation model' | Out-Null
            }
            $backendArgs += @('--investigator-port', '8089', '--investigator-key-file', '.aegis-local/agent.key')
        } catch {
            Write-Warning 'The local language model is unavailable. The demo will use evidence rules.'
        }
    }
    Start-DemoService $python $backendArgs $root 'api'
}
$model = Wait-LocalService $backend 'AEGIS detection API'
if ($model.model_run -ne 'lsnm2024_final' -or $model.primary_model -ne 'LightGBM' -or
        $model.classes.Count -ne 16 -or -not $model.recorded_only) {
    throw 'Port 5050 is occupied by an app other than the finalized AEGIS recorded demo.'
}

$dashboard = 'http://127.0.0.1:5173'
$proxiedModel = Read-LocalService "$dashboard/api/model"
if (-not $proxiedModel) {
    $frontend = Join-Path $root 'frontend'
    if (-not (Test-Path -LiteralPath (Join-Path $frontend 'node_modules/vite'))) {
        throw 'Frontend dependencies missing. Run npm ci in frontend.'
    }
    $npm = Get-Command npm.cmd -ErrorAction Stop
    Start-DemoService $npm.Source @('run', 'dev', '--', '--host', '127.0.0.1', '--strictPort') $frontend 'frontend'
    $proxiedModel = Wait-LocalService "$dashboard/api/model" 'AEGIS dashboard'
}
if ($proxiedModel.model_run -ne $model.model_run -or $proxiedModel.classes.Count -ne 16 -or -not $proxiedModel.recorded_only) {
    throw 'Port 5173 is serving a different app or an earlier version of AEGIS.'
}
Write-Output "AEGIS demo ready at $dashboard/"
