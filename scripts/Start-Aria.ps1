# Start the existing Wazuh stack and the separate ARIA Compose project.
[CmdletBinding()]
param(
    [string] $WazuhCompose,
    [string] $KnowledgeDir,
    [switch] $Build,
    [switch] $CachedModels,
    [switch] $Collect
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compose = @('-f', (Join-Path $root 'compose.live.yaml'))
if ($CachedModels) {
    $compose += @('-f', (Join-Path $root 'compose.cached.yaml'))
}
if ($KnowledgeDir) {
    $env:ARIA_KNOWLEDGE_DIR = (Resolve-Path -LiteralPath $KnowledgeDir).Path
    $compose += @('-f', (Join-Path $root 'compose.knowledge.yaml'))
}
if ($WazuhCompose) {
    docker compose -f $WazuhCompose up -d --no-recreate
    if ($LASTEXITCODE -ne 0) { throw 'Could not start Wazuh.' }
}

$manager = $env:ARIA_WAZUH_CONTAINER
if (-not $manager) { $manager = 'single-node-wazuh.manager-1' }
$ready = $false
for ($attempt = 0; $attempt -lt 30; $attempt++) {
    docker exec $manager grep -q '<logall_json>yes</logall_json>' /var/ossec/etc/ossec.conf
    if ($LASTEXITCODE -ne 0) {
        throw 'Check the running Wazuh manager and enable logall_json. See docs/docker.md.'
    }
    docker exec $manager test -f /var/ossec/logs/archives/archives.json
    if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $ready) { throw 'Wazuh did not create archives.json.' }
if (-not $env:WAZUH_LOG_GID) {
    $env:WAZUH_LOG_GID = docker exec $manager stat -c '%g' /var/ossec/logs/archives/archives.json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read the Wazuh archive group.' }
}

$mode = if ($Build) { '--build' } else { '--no-build' }
docker compose @compose up -d --wait --wait-timeout 180 $mode
if ($LASTEXITCODE -ne 0) { throw 'Check docker compose -f compose.live.yaml logs.' }
$port = if ($env:ARIA_PORT) { $env:ARIA_PORT } else { '8000' }
Write-Host "ARIA console at http://127.0.0.1:$port"
if ($Collect) {
    if ((Get-Service WazuhSvc).Status -ne 'Running') { throw 'Start the Windows Wazuh agent first.' }
    $active = Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" |
        Where-Object { $_.CommandLine -match 'aria_telemetry_collector\.ps1' }
    if ($active) {
        Write-Host 'An ARIA telemetry collector is already running.'
    } else {
        Write-Host 'Collecting Windows telemetry. Press Ctrl+C to stop the collector.'
        & (Join-Path $root 'ML_Model\aria_telemetry_collector.ps1')
    }
}
