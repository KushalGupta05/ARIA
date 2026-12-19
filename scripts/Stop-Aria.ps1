# Stop only this project's ARIA containers and its standalone Windows collector.
[CmdletBinding(SupportsShouldProcess)]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$collector = Join-Path $root 'ML_Model\aria_telemetry_collector.ps1'
$pattern = '(?i)\s-File\s+"?' + [regex]::Escape($collector) + '"?\s*$'
$processes = Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" |
    Where-Object { $_.CommandLine -match $pattern }
foreach ($process in $processes) {
    if ($PSCmdlet.ShouldProcess("ARIA collector $($process.ProcessId)", "Stop")) {
        Stop-Process -Id $process.ProcessId
    }
}
if ($PSCmdlet.ShouldProcess('ARIA live console, classifier and worker', 'Stop')) {
    docker compose -f (Join-Path $root 'compose.live.yaml') stop console classifier worker
    if ($LASTEXITCODE -ne 0) { throw 'Could not stop the ARIA containers.' }
}
