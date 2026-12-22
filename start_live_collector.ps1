param(
    [string]$Config
)

$ErrorActionPreference = "Stop"
$ProjectFolder = Split-Path -Parent $PSCommandPath

if ([string]::IsNullOrWhiteSpace($Config)) {
    $Downloads = Join-Path ([Environment]::GetFolderPath("UserProfile")) "Downloads"
    $LatestSetup = Get-ChildItem -LiteralPath $Downloads -Filter "CyberDefenseAI-*-setup.json" -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($null -eq $LatestSetup) {
        Write-Host "No CyberDefenseAI setup file was found in Downloads. Enable live telemetry in the dashboard first." -ForegroundColor Red
        Read-Host "Press Enter to close"
        exit 1
    }
    $Config = $LatestSetup.FullName
}

$Config = (Resolve-Path -LiteralPath $Config).Path
$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)
$IsAdministrator = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $IsAdministrator) {
    $Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Config `"$Config`""
    Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $Arguments
    exit 0
}

if (-not (Test-Path -LiteralPath (Join-Path $ProjectFolder "live_collector.py"))) {
    Write-Host "The launcher must stay in the CyberDefenseAI project folder." -ForegroundColor Red
    Read-Host "Press Enter to close"
    exit 1
}

Write-Host "Starting the authorised CyberDefenseAI live-flow collector..." -ForegroundColor Cyan
Write-Host "It waits here until you choose Start capture in the dashboard." -ForegroundColor Yellow
Write-Host "Use Ctrl+C in this window to stop the local collector." -ForegroundColor Yellow

& python (Join-Path $ProjectFolder "live_collector.py") --config $Config
$ExitCode = $LASTEXITCODE
if ($ExitCode -ne 0) {
    Write-Host "The collector stopped with code $ExitCode. Check that Python, project requirements, and Npcap are installed." -ForegroundColor Red
    Read-Host "Press Enter to close"
}
exit $ExitCode
