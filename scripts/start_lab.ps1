<#
.SYNOPSIS
    Starts the local Purple Team lab (Docker check, Ollama, Juice Shop, Nginx Proxy, and Wazuh SIEM).
.PARAMETER WazuhDir
    Optional explicit path to wazuh-docker\single-node.
.PARAMETER SkipWazuh
    Skip starting and polling the Wazuh single-node stack.
#>
param(
    [string]$WazuhDir = "",
    [switch]$SkipWazuh
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

# Load .env values only when not already set in the current session
$EnvFile = Join-Path $RepoRoot ".env"
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        if ($_ -match '^\s*([^#=]+?)\s*=\s*(.*)\s*$') {
            $k = $Matches[1].Trim()
            $v = $Matches[2].Trim().Trim('"').Trim("'")
            if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($k, "Process"))) {
                [Environment]::SetEnvironmentVariable($k, $v, "Process")
            }
        }
    }
}

$OllamaBaseUrl = if ($env:OLLAMA_BASE_URL) { $env:OLLAMA_BASE_URL } else { "http://127.0.0.1:11434/v1" }
$OllamaRoot = ($OllamaBaseUrl -replace '/v1/?$', '').TrimEnd('/')
$FastModel = if ($env:FAST_MODEL) { $env:FAST_MODEL } else { "qwen3.5:4b" }
$ReasoningModel = if ($env:REASONING_MODEL) { $env:REASONING_MODEL } else { "gpt-oss:20b" }
$TargetWebUrl = if ($env:TARGET_WEB_URL) { $env:TARGET_WEB_URL } else { "http://127.0.0.1:8080" }
$WazuhUrl = if ($env:WAZUH_INDEXER_URL) { $env:WAZUH_INDEXER_URL } else { "https://127.0.0.1:9200" }
$WazuhUrl = $WazuhUrl.TrimEnd('/')
$WazuhUser = if ($env:WAZUH_INDEXER_USER) { $env:WAZUH_INDEXER_USER } else { "admin" }
$WazuhPass = if ($env:WAZUH_INDEXER_PASS) { $env:WAZUH_INDEXER_PASS } else { "SecretPassword" }
$WazuhVerifyTls = ($env:WAZUH_VERIFY_TLS -eq "1")

Write-Host "`n[1/5] Checking Docker Engine..." -ForegroundColor Cyan
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
docker info *> $null
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($dockerExit -ne 0) {
    throw "Docker Engine is not reachable. Open Docker Desktop and wait until it is running, then retry."
}
Write-Host "  OK: Docker Engine is running." -ForegroundColor Green

Write-Host "`n[2/5] Checking Ollama API ($OllamaRoot)..." -ForegroundColor Cyan
if ($env:OLLAMA_MODELS) {
    Write-Host "  INFO: OLLAMA_MODELS=$env:OLLAMA_MODELS" -ForegroundColor Gray
}
$tagsResp = $null
try {
    $tagsResp = Invoke-RestMethod -Uri "$OllamaRoot/api/tags" -TimeoutSec 5
    Write-Host "  OK: Ollama is running." -ForegroundColor Green
} catch {
    Write-Host "  Starting Ollama in background..." -ForegroundColor Yellow
    Start-Process ollama -ArgumentList "serve"
    for ($i = 1; $i -le 6; $i++) {
        Start-Sleep -Seconds 2
        try {
            $tagsResp = Invoke-RestMethod -Uri "$OllamaRoot/api/tags" -TimeoutSec 5
            Write-Host "  OK: Ollama is running." -ForegroundColor Green
            break
        } catch {
            Write-Host "  Waiting for Ollama ($i/6)..." -ForegroundColor Yellow
        }
    }
    if (-not $tagsResp) {
        Write-Warning "Ollama did not respond yet at $OllamaRoot. Start Ollama from the Start menu and verify."
    }
}
if ($tagsResp -and $tagsResp.models) {
    $installed = @($tagsResp.models | ForEach-Object { $_.name })
    foreach ($m in @($FastModel, $ReasoningModel)) {
        if ($installed -contains $m) {
            Write-Host "  OK: Model available -> $m" -ForegroundColor Green
        } else {
            Write-Warning "Model '$m' not found in Ollama. Run: ollama pull $m"
        }
    }
}

Write-Host "`n[3/5] Starting Juice Shop & Nginx Proxy containers..." -ForegroundColor Cyan
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
foreach ($cname in @("juice-shop", "juice-proxy")) {
    docker container inspect $cname *> $null
    if ($LASTEXITCODE -eq 0) {
        docker start $cname *> $null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "  OK: Started container '$cname'." -ForegroundColor Green
        } else {
            Write-Warning "Failed to start container '$cname' (exit $LASTEXITCODE)."
        }
    } else {
        Write-Warning "Container '$cname' does not exist yet. Create it before running live scans."
    }
}
$httpCode = (curl.exe -s -o NUL -w "%{http_code}" --max-time 5 $TargetWebUrl)
$ErrorActionPreference = $prevEap
if ($httpCode -eq "200") {
    Write-Host "  OK: Target web URL ($TargetWebUrl) responded with HTTP $httpCode." -ForegroundColor Green
} else {
    Write-Warning "Target web URL ($TargetWebUrl) responded with HTTP $httpCode (expected 200)."
}

if ($SkipWazuh) {
    Write-Host "`n[4/5] Skipping Wazuh startup (-SkipWazuh)." -ForegroundColor Yellow
    Write-Host "[5/5] Skipping Wazuh Indexer health check (-SkipWazuh)." -ForegroundColor Yellow
} else {
    Write-Host "`n[4/5] Checking Wazuh Single-Node SIEM..." -ForegroundColor Cyan
    $candidates = @(
        $WazuhDir,
        $env:WAZUH_DOCKER_DIR,
        (Join-Path $RepoRoot "..\wazuh-lab\wazuh-docker\single-node"),
        "D:\wazuh-lab\wazuh-docker\single-node",
        (Join-Path $env:USERPROFILE "wazuh-lab\wazuh-docker\single-node")
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

    $ResolvedWazuh = $null
    foreach ($dir in $candidates) {
        if (Test-Path (Join-Path $dir "docker-compose.yml")) {
            $ResolvedWazuh = $dir
            break
        }
    }

    if ($ResolvedWazuh) {
        Write-Host "  INFO: Using Wazuh stack at $ResolvedWazuh" -ForegroundColor Gray
        Push-Location $ResolvedWazuh
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        docker compose up -d *> $null
        $composeExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        Pop-Location
        if ($composeExit -eq 0) {
            Write-Host "  OK: Wazuh Compose services ensured running." -ForegroundColor Green
        } else {
            Write-Warning "'docker compose up -d' exited with code $composeExit in $ResolvedWazuh."
        }
    } else {
        Write-Warning "Wazuh docker-compose.yml not found. Pass -WazuhDir <path> or set `$env:WAZUH_DOCKER_DIR."
    }

    Write-Host "`n[5/5] Verifying Wazuh Indexer Health ($WazuhUrl)..." -ForegroundColor Cyan
    $curlArgs = @("-s", "--max-time", "5", "-u", "${WazuhUser}:${WazuhPass}", "$WazuhUrl/_cluster/health")
    if (-not $WazuhVerifyTls) {
        $curlArgs = @("-k") + $curlArgs
    }

    $healthy = $false
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    for ($i = 1; $i -le 12; $i++) {
        $resp = (& curl.exe @curlArgs 2>$null) -join ""
        if ($resp -match '"status"\s*:\s*"(green|yellow)"') {
            Write-Host "  OK: Wazuh Indexer is ready ($($Matches[1]))." -ForegroundColor Green
            $healthy = $true
            break
        }
        Write-Host "  Waiting for Wazuh Indexer ($i/12)..." -ForegroundColor Yellow
        Start-Sleep -Seconds 5
    }
    $ErrorActionPreference = $prevEap

    if (-not $healthy) {
        Write-Warning "Wazuh Indexer did not report green/yellow yet. Check 'docker ps' or give it 30 more seconds."
    }
}

Write-Host "`nLab ready. Run your live-telemetry routed Purple Team loop with:" -ForegroundColor Cyan
Write-Host "  Set-Location '$RepoRoot'" -ForegroundColor White
Write-Host '  .\.venv\Scripts\Activate.ps1' -ForegroundColor White
Write-Host '  $env:TELEMETRY_MODE = "live"' -ForegroundColor White
Write-Host "  `$env:TARGET_WEB_URL = `"$TargetWebUrl`"" -ForegroundColor White
Write-Host '  python -m agents.purple_loop' -ForegroundColor White

