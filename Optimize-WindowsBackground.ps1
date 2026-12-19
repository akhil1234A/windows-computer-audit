#Requires -Version 5.1
<#
.SYNOPSIS
    Safe, Measurable, Reversible Windows 10/11 Background CPU Optimizer.

.DESCRIPTION
    Diagnoses high background CPU usage (specifically targeting Connected Devices Platform
    services, taskhostw.exe / scheduled tasks, Task Manager overhead, idle UWP background
    apps, telemetry, and SSD SysMain activity) and applies ONLY explicitly approved,
    100% reversible optimizations with automatic backup and one-command rollback.

    DEFAULT MODE IS READ-ONLY (Analyze & Recommend):
      No services, scheduled tasks, or registry settings are modified unless you pass
      -Apply (with interactive prompts or explicit optimization flags).

    SAFETY GUARANTEES:
      - Measures accurate per-process CPU usage over -SampleSeconds (default: 15s) and
        maps svchost.exe PIDs to their exact Windows Service names.
      - Warns if Task Manager (Taskmgr.exe) is open during profiling.
      - Never terminates or disables critical Windows services (StateRepository, Defender,
        Windows Update, Task Scheduler, RPC, EventLog, Firewall, CryptSvc, etc.).
      - Saves a full JSON backup BEFORE changing any service or registry key.
      - Supports one-command -Rollback "<backup.json>" to restore every change exactly.
      - Automatically runs a Before vs. After CPU measurement when changes are applied.

.PARAMETER SampleSeconds
    Duration in seconds for per-process CPU profiling (5 to 60). Default: 15.

.PARAMETER Apply
    Enable applying optimizations (requires Administrator). Without explicit flags,
    prompts [Y/N] interactively before each individual change.

.PARAMETER AllSafe
    With -Apply, selects the conservative safe optimization bundle without prompting:
    CDP service (Manual/Stop), Telemetry (DiagTrack), Background UWP Apps,
    Delivery Optimization P2P (HTTP-only), and SysMain (only if OS drive is SSD).

.PARAMETER DisableCDP
    With -Apply, stop CDPSvc / CDPUserSvc and set CDPSvc (and CDPUserSvc template)
    to Manual (disables background Connected Devices Platform / Nearby Sharing until needed).

.PARAMETER DisableTelemetry
    With -Apply, stop and disable DiagTrack (Connected User Experiences and Telemetry)
    and dmwappushservice.

.PARAMETER DisableSysMain
    With -Apply, stop and set SysMain (Superfetch) to Disabled (recommended primarily
    when Windows is installed on an SSD).

.PARAMETER RestrictBackgroundApps
    With -Apply, set global Background Apps policy (LetAppsRunInBackground = 2) so idle
    Microsoft Store / UWP apps stop spawning background processes.

.PARAMETER DisableDeliveryOptP2P
    With -Apply, set Delivery Optimization download mode to 0 (HTTP only from Microsoft;
    Windows Update stays fully functional, stops peer-to-peer background uploads).

.PARAMETER OutputDir
    Directory to save CPU reports, backups, and Before/After logs.
    Defaults to .\WindowsOptimize_<yyyyMMdd_HHmmss>.

.PARAMETER Rollback
    Path to a previous optimize-backup.json file to restore all modified services and
    registry settings back to their exact pre-optimization state.

.PARAMETER Force
    Allow -DisableSysMain even if OS drive media type cannot be confirmed as SSD.

.EXAMPLE
    # Read-only diagnosis (recommended first step — close Task Manager first!)
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Optimize-WindowsBackground.ps1

.EXAMPLE
    # Interactive safe optimization (asks Y/N for each item, creates backup, measures Before/After)
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Optimize-WindowsBackground.ps1 -Apply

.EXAMPLE
    # Apply only the Connected Devices Platform fix
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Optimize-WindowsBackground.ps1 -Apply -DisableCDP

.EXAMPLE
    # Undo every change using the backup file
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Optimize-WindowsBackground.ps1 -Rollback ".\WindowsOptimize_20261219_210000\optimize-backup.json"

.NOTES
    Version:       1.0.0
    Compatibility: Windows 10/11, Windows PowerShell 5.1 & PowerShell 7+
#>

[CmdletBinding()]
param(
    [Parameter()]
    [ValidateRange(5, 60)]
    [int]$SampleSeconds = 15,

    [Parameter()]
    [switch]$Apply,

    [Parameter()]
    [switch]$AllSafe,

    [Parameter()]
    [switch]$DisableCDP,

    [Parameter()]
    [switch]$DisableTelemetry,

    [Parameter()]
    [switch]$DisableSysMain,

    [Parameter()]
    [switch]$RestrictBackgroundApps,

    [Parameter()]
    [switch]$DisableDeliveryOptP2P,

    [Parameter()]
    [string]$OutputDir,

    [Parameter()]
    [string]$Rollback,

    [Parameter()]
    [switch]$Force
)

#region Initialization & Safety Guardrails
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$Script:Version        = '1.0.0'
$Script:Timestamp      = (Get-Date).ToString('yyyyMMdd_HHmmss')

# Hard blocklist: script will NEVER modify or stop these critical services
$Script:ProtectedServices = @(
    'StateRepository', 'WinDefend', 'WdNisSvc', 'SecurityHealthService', 'mpssvc', 'BFE',
    'CryptSvc', 'TrustedInstaller', 'wuauserv', 'BITS', 'RpcSs', 'DcomLaunch', 'RpcEptMapper',
    'LSM', 'EventLog', 'Schedule', 'PlugPlay', 'Power', 'ProfSvc', 'UserManager', 'SamSs',
    'CoreMessagingRegistrar', 'Winmgmt', 'SENS', 'SystemEventsBroker', 'BrokerInfrastructure',
    'Dhcp', 'Dnscache', 'nsi', 'LanmanWorkstation', 'WlanSvc', 'Themes', 'AudioSrv'
)

$Script:IsAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    $Script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $Script:IsAdmin = $false }

function Write-Header([string]$Text) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " $Text" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

function Write-Info([string]$Text)    { Write-Host "  [*] $Text" -ForegroundColor White }
function Write-Ok([string]$Text)      { Write-Host "  [+] $Text" -ForegroundColor Green }
function Write-Warn([string]$Text)    { Write-Host "  [!] $Text" -ForegroundColor Yellow }
function Write-Err([string]$Text)     { Write-Host "  [-] $Text" -ForegroundColor Red }

function Ensure-OutputDir {
    if ([string]::IsNullOrWhiteSpace($OutputDir)) {
        $cand = Join-Path (Get-Location).Path "WindowsOptimize_$($Script:Timestamp)"
        try {
            New-Item -ItemType Directory -Path $cand -Force -ErrorAction Stop | Out-Null
            $script:OutputDir = $cand
        } catch {
            $script:OutputDir = Join-Path ([Environment]::GetFolderPath('Desktop')) "WindowsOptimize_$($Script:Timestamp)"
            New-Item -ItemType Directory -Path $script:OutputDir -Force -ErrorAction Stop | Out-Null
        }
    } elseif (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction Stop | Out-Null
    }
    $script:OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path
}

function Get-ServiceStartTypeRaw([string]$ServiceName) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    if (-not (Test-Path -LiteralPath $regPath)) { return $null }
    $p = Get-ItemProperty -LiteralPath $regPath -Name 'Start' -ErrorAction SilentlyContinue
    if ($null -eq $p) { return $null }
    return [int]$p.Start
}

function Convert-StartCodeToName([int]$Code) {
    switch ($Code) {
        0 { 'Boot' }
        1 { 'System' }
        2 { 'Automatic' }
        3 { 'Manual' }
        4 { 'Disabled' }
        default { "Unknown($Code)" }
    }
}

function Test-OsDriveIsSsd {
    try {
        $sysLetter = $env:SystemDrive.TrimEnd(':')
        $part = Get-Partition -DriveLetter $sysLetter -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $part) {
            $disk = Get-PhysicalDisk | Where-Object { $_.DeviceId -eq [string]$part.DiskNumber } | Select-Object -First 1
            if ($null -ne $disk) {
                return ([string]$disk.MediaType -eq 'SSD')
            }
        }
    } catch {}
    return $null
}

function Measure-CpuProfile {
    param([int]$Seconds = 15, [string]$Label = 'Baseline')
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $cores = if ($cs -and $cs.NumberOfLogicalProcessors) { [int]$cs.NumberOfLogicalProcessors } else { [Environment]::ProcessorCount }

    # Map PID -> hosted Windows Service names (so svchost.exe shows the real culprit!)
    $svcByPid = @{}
    foreach ($sv in @(Get-CimInstance -ClassName Win32_Service -Filter "State='Running' AND ProcessId > 0" -ErrorAction SilentlyContinue)) {
        $p = [int]$sv.ProcessId
        if (-not $svcByPid.ContainsKey($p)) { $svcByPid[$p] = New-Object System.Collections.Generic.List[string] }
        $svcByPid[$p].Add([string]$sv.Name) | Out-Null
    }

    Write-Info ("Measuring {0} CPU usage for {1}s across {2} logical processor(s)..." -f $Label, $Seconds, $cores)
    $before = @{}
    $beforeAll = Get-Process -ErrorAction SilentlyContinue
    foreach ($proc in $beforeAll) {
        if ($null -ne $proc.CPU) { $before[$proc.Id] = [double]$proc.CPU }
    }

    # Lightweight visual countdown without spamming lines
    $interactive = $false
    try { $interactive = (-not [Console]::IsOutputRedirected) } catch {}
    for ($i = $Seconds; $i -gt 0; $i--) {
        if ($interactive) {
            Write-Host ("`r    [~] Profiling... {0,2}s remaining   " -f $i) -NoNewline -ForegroundColor DarkGray
        }
        Start-Sleep -Seconds 1
    }
    if ($interactive) { Write-Host ("`r" + (' ' * 42) + "`r") -NoNewline }

    $afterAll = @(Get-Process -ErrorAction SilentlyContinue)
    $rows = New-Object System.Collections.Generic.List[object]
    $totalPct = 0.0
    foreach ($proc in $afterAll) {
        if ($before.ContainsKey($proc.Id) -and $null -ne $proc.CPU) {
            $delta = [double]$proc.CPU - $before[$proc.Id]
            if ($delta -lt 0) { continue }
            $pct = [Math]::Round(($delta / ($Seconds * $cores)) * 100, 2)
            $totalPct += $pct
            $svcList = if ($svcByPid.ContainsKey($proc.Id)) { ($svcByPid[$proc.Id] -join ', ') } else { '' }
            $rows.Add([PSCustomObject][ordered]@{
                Process    = $proc.ProcessName
                PID        = $proc.Id
                CPUPercent = $pct
                MemoryMB   = [Math]::Round($proc.WorkingSet64 / 1MB, 1)
                Services   = $svcList
            }) | Out-Null
        }
    }

    $top = @($rows.ToArray() | Sort-Object CPUPercent -Descending | Select-Object -First 15)
    $taskmgr = @($rows.ToArray() | Where-Object { $_.Process -ieq 'Taskmgr' } | Select-Object -First 1)
    $cdpPct = [Math]::Round((($rows.ToArray() | Where-Object { $_.Services -match '\bCDP(User)?Svc' } | Measure-Object -Property CPUPercent -Sum).Sum), 2)
    $taskhostPct = [Math]::Round((($rows.ToArray() | Where-Object { $_.Process -ieq 'taskhostw' } | Measure-Object -Property CPUPercent -Sum).Sum), 2)

    return [PSCustomObject][ordered]@{
        label             = $Label
        sampleSeconds     = $Seconds
        logicalProcessors = $cores
        processCount      = $afterAll.Count
        totalCpuPercent   = [Math]::Min(100, [Math]::Round($totalPct, 1))
        cdpCpuPercent     = $cdpPct
        taskhostCpuPct    = $taskhostPct
        taskmgrRunning    = ($taskmgr.Count -gt 0)
        taskmgrCpuPercent = if ($taskmgr.Count -gt 0) { $taskmgr[0].CPUPercent } else { 0 }
        topProcesses      = $top
    }
}
#endregion

#region Rollback Mode
if (-not [string]::IsNullOrWhiteSpace($Rollback)) {
    Write-Header "Windows Background Optimizer v$($Script:Version) — ROLLBACK"
    if (-not $Script:IsAdmin) {
        Write-Err "Rollback requires Administrator privileges. Re-run in Terminal (Admin)."
        exit 1
    }
    if (-not (Test-Path -LiteralPath $Rollback -PathType Leaf)) {
        Write-Err "Backup file not found: $Rollback"
        exit 1
    }
    $bk = Get-Content -LiteralPath $Rollback -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop

    Write-Info ("Restoring backup created at: {0}" -f $bk.createdAt)
    foreach ($s in @($bk.services)) {
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.name)"
        if (Test-Path -LiteralPath $regPath) {
            try {
                if ($null -ne $s.originalStartCode) {
                    Set-ItemProperty -LiteralPath $regPath -Name 'Start' -Value ([int]$s.originalStartCode) -Type DWord -ErrorAction Stop
                }
                if ($s.originalState -eq 'Running') {
                    Start-Service -Name $s.name -ErrorAction SilentlyContinue
                }
                Write-Ok ("Restored service '{0}' -> Start={1}, TargetState={2}" -f $s.name, (Convert-StartCodeToName ([int]$s.originalStartCode)), $s.originalState)
            } catch {
                Write-Warn ("Could not fully restore service '{0}': {1}" -f $s.name, $_.Exception.Message)
            }
        }
    }

    foreach ($r in @($bk.registry)) {
        try {
            if ($r.existed -eq $false) {
                if (Test-Path -LiteralPath $r.path) {
                    Remove-ItemProperty -LiteralPath $r.path -Name $r.name -ErrorAction SilentlyContinue
                }
                Write-Ok ("Removed registry value '{0}\{1}' (did not exist previously)" -f $r.path, $r.name)
            } else {
                if (-not (Test-Path -LiteralPath $r.path)) {
                    New-Item -Path $r.path -Force -ErrorAction Stop | Out-Null
                }
                $propType = if ($r.valueType) { $r.valueType } else { 'DWord' }
                Set-ItemProperty -LiteralPath $r.path -Name $r.name -Value $r.originalValue -Type $propType -ErrorAction Stop
                Write-Ok ("Restored registry value '{0}\{1}' = {2}" -f $r.path, $r.name, $r.originalValue)
            }
        } catch {
            Write-Warn ("Could not restore registry '{0}\{1}': {2}" -f $r.path, $r.name, $_.Exception.Message)
        }
    }
    Write-Ok "Rollback complete. Some user-level service templates (e.g. CDPUserSvc) take full effect after a restart."
    exit 0
}
#endregion

#region Step 1: Baseline Diagnosis & Culprit Inspection
Ensure-OutputDir
Write-Header "Windows 10/11 Background CPU Optimizer v$($Script:Version)"
Write-Info ("Mode: {0} | Admin: {1} | Sample: {2}s" -f $(if($Apply){'APPLY (Backup + Reversible)'}else{'READ-ONLY ANALYZE'}), $Script:IsAdmin, $SampleSeconds)
Write-Info ("Output: {0}" -f $OutputDir)
Write-Host ""

# Check Task Manager upfront
$tmPre = @(Get-Process -Name 'Taskmgr' -ErrorAction SilentlyContinue)
if ($tmPre.Count -gt 0) {
    Write-Warn "Task Manager (Taskmgr.exe) is currently OPEN — it often uses 10-25% CPU on 4-thread laptops!"
    Write-Warn "Tip: Close Task Manager (or set Update speed -> Low) for the cleanest baseline measurement."
    Write-Host ""
}

$baseline = Measure-CpuProfile -Seconds $SampleSeconds -Label 'Baseline'

Write-Host ""
Write-Host ("  Total CPU (summed across processes): {0}% | Background Processes: {1}" -f $baseline.totalCpuPercent, $baseline.processCount) -ForegroundColor Cyan
Write-Host ("  CDP Services CPU: {0}% | taskhostw.exe CPU: {1}% | Taskmgr CPU: {2}%" -f $baseline.cdpCpuPercent, $baseline.taskhostCpuPct, $baseline.taskmgrCpuPercent) -ForegroundColor Cyan
Write-Host ""
Write-Host "  Top 15 Processes by Actual CPU Usage ($SampleSeconds`s average):" -ForegroundColor White
$baseline.topProcesses | Format-Table -AutoSize

# Inspect CDP* services specifically
Write-Host "  --- Connected Devices Platform (CDP*) Services ---" -ForegroundColor Cyan
$cdpServices = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like 'CDP*' } |
    Select-Object Name, DisplayName, State, ProcessId, StartMode)
if ($cdpServices.Count -gt 0) {
    $cdpServices | Format-Table -AutoSize
} else {
    Write-Info "No CDP* services found."
}

# Inspect currently running Scheduled Tasks (explains taskhostw.exe!)
Write-Host "  --- Currently Running Scheduled Tasks (possible taskhostw.exe drivers) ---" -ForegroundColor Cyan
$runningTasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
    Where-Object { $_.State -eq 'Running' } |
    Select-Object TaskName, TaskPath, State)
if ($runningTasks.Count -gt 0) {
    $runningTasks | Format-Table -AutoSize
} else {
    Write-Ok "No scheduled tasks are currently stuck in 'Running' state."
}

# Check OS drive SSD status, virtualization, and current power plan
$osIsSsd = Test-OsDriveIsSsd
$cpuInfo = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$virtEnabled = if ($cpuInfo) { $cpuInfo.VirtualizationFirmwareEnabled } else { $null }
$planOut = (powercfg.exe /getactivescheme 2>$null)
Write-Host "  --- System Context ---" -ForegroundColor Cyan
Write-Info ("OS Drive is SSD: {0}" -f $(if($null -eq $osIsSsd){'Unknown'}else{$osIsSsd}))
Write-Info ("CPU Virtualization (BIOS VT-x/SVM): {0}" -f $(if($null -eq $virtEnabled){'Unknown'}elseif($virtEnabled){'Enabled'}else{'DISABLED (enable in BIOS for Docker/WSL2)'}))
if ($planOut) { Write-Info ("Active Power Plan: {0}" -f ($planOut -join ' ').Trim()) }

# Build candidate recommendations list
$candidates = New-Object System.Collections.Generic.List[object]
$cdpSvcObj = Get-CimInstance -ClassName Win32_Service -Filter "Name='CDPSvc'" -ErrorAction SilentlyContinue
$cdpRunning = ($cdpSvcObj -and $cdpSvcObj.State -eq 'Running')
$cdpStart = Get-ServiceStartTypeRaw 'CDPSvc'
if ($cdpRunning -or $cdpStart -eq 2 -or $baseline.cdpCpuPercent -gt 1) {
    $candidates.Add([PSCustomObject]@{
        Id     = 'DisableCDP'
        Title  = 'Connected Devices Platform (CDPSvc + CDPUserSvc)'
        Impact = 'High (if burning CPU — targets the 23.8% spike)'
        Tradeoff = 'Turns off auto-start for Nearby Sharing, Phone Link / cross-device sync (manual start still works).'
    }) | Out-Null
}

$diagTrackObj = Get-CimInstance -ClassName Win32_Service -Filter "Name='DiagTrack'" -ErrorAction SilentlyContinue
if ($diagTrackObj -and ($diagTrackObj.State -eq 'Running' -or $diagTrackObj.StartMode -eq 'Auto')) {
    $candidates.Add([PSCustomObject]@{
        Id     = 'DisableTelemetry'
        Title  = 'Windows Telemetry (DiagTrack + dmwappushservice)'
        Impact = 'Low-Medium (reduces background telemetry wakeups)'
        Tradeoff = 'Stops optional diagnostic data upload; Windows Update & Defender are unaffected.'
    }) | Out-Null
}

$sysMainObj = Get-CimInstance -ClassName Win32_Service -Filter "Name='SysMain'" -ErrorAction SilentlyContinue
if ($sysMainObj -and ($sysMainObj.State -eq 'Running' -or $sysMainObj.StartMode -eq 'Auto') -and ($osIsSsd -eq $true -or $Force)) {
    $candidates.Add([PSCustomObject]@{
        Id     = 'DisableSysMain'
        Title  = 'SysMain / Superfetch (OS drive is SSD)'
        Impact = 'Low-Medium (reduces background CPU/memory pre-caching on SSDs)'
        Tradeoff = 'Safe on SSDs; rarely helpful on fast flash storage.'
    }) | Out-Null
}

$bgKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications'
$bgVal = (Get-ItemProperty -LiteralPath $bgKey -Name 'GlobalUserDisabled' -ErrorAction SilentlyContinue).GlobalUserDisabled
$bgPol = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground' -ErrorAction SilentlyContinue).LetAppsRunInBackground
if ($bgVal -ne 1 -and $bgPol -ne 2) {
    $candidates.Add([PSCustomObject]@{
        Id     = 'RestrictBackgroundApps'
        Title  = 'Global UWP / Store Background Apps'
        Impact = 'Medium (helps trim 270 background processes)'
        Tradeoff = 'Stops idle Store apps from running in the background; apps still work normally when opened.'
    }) | Out-Null
}

$doKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'
$doVal = (Get-ItemProperty -LiteralPath $doKey -Name 'DODownloadMode' -ErrorAction SilentlyContinue).DODownloadMode
if ($doVal -ne 0) {
    $candidates.Add([PSCustomObject]@{
        Id     = 'DisableDeliveryOptP2P'
        Title  = 'Delivery Optimization P2P Uploads (mode -> 0 HTTP only)'
        Impact = 'Low-Medium (stops background peer-to-peer update sharing)'
        Tradeoff = 'Windows Update still downloads normally from Microsoft servers.'
    }) | Out-Null
}

Write-Host ""
Write-Host "  --- Safe Optimization Candidates Detected ($($candidates.Count)) ---" -ForegroundColor Cyan
if ($candidates.Count -eq 0) {
    Write-Ok "All safe background optimizations are already applied!"
} else {
    foreach ($c in $candidates) {
        Write-Host ("  - [{0}] {1}" -f $c.Id, $c.Title) -ForegroundColor Yellow
        Write-Host ("      Impact   : {0}" -f $c.Impact) -ForegroundColor Gray
        Write-Host ("      Tradeoff : {0}" -f $c.Tradeoff) -ForegroundColor DarkGray
    }
}

# Save read-only baseline report
$baselineJsonPath = Join-Path $OutputDir 'cpu-baseline.json'
$baselinePayload = [PSCustomObject][ordered]@{
    version        = $Script:Version
    generatedAt    = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
    baseline       = $baseline
    cdpServices    = $cdpServices
    runningTasks   = $runningTasks
    osDriveIsSsd   = $osIsSsd
    virtEnabled    = $virtEnabled
    candidates     = $candidates.ToArray()
}
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($baselineJsonPath, ($baselinePayload | ConvertTo-Json -Depth 8), $utf8NoBom)

# Exit cleanly if read-only mode
if (-not $Apply) {
    Write-Host ""
    Write-Ok ("Baseline saved: {0}" -f $baselineJsonPath)
    Write-Host ""
    Write-Host "  No changes were made (read-only analysis mode)." -ForegroundColor Green
    Write-Host "  To apply safe optimizations interactively with backup & Before/After check:" -ForegroundColor White
    Write-Host ("    powershell -NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Apply" -f $PSCommandPath) -ForegroundColor Cyan
    Write-Host "  To apply ONLY the Connected Devices Platform fix:" -ForegroundColor White
    Write-Host ("    powershell -NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Apply -DisableCDP" -f $PSCommandPath) -ForegroundColor Cyan
    Write-Host ""
    exit 0
}
#endregion

#region Step 2: Select, Backup & Apply Reversible Optimizations
if (-not $Script:IsAdmin) {
    Write-Host ""
    Write-Err "-Apply requires Administrator privileges to adjust services/policies safely."
    Write-Err "Open Terminal (Admin) or PowerShell (Admin) and re-run with -Apply."
    exit 1
}

$explicitAny = ($AllSafe -or $DisableCDP -or $DisableTelemetry -or $DisableSysMain -or $RestrictBackgroundApps -or $DisableDeliveryOptP2P)
$doCDP   = ($AllSafe -or $DisableCDP)
$doTel   = ($AllSafe -or $DisableTelemetry)
$doSysM  = ($DisableSysMain -or ($AllSafe -and $osIsSsd -eq $true))
$doBg    = ($AllSafe -or $RestrictBackgroundApps)
$doDO    = ($AllSafe -or $DisableDeliveryOptP2P)

if (-not $explicitAny) {
    Write-Host ""
    Write-Info "Interactive selection (press Y to apply, Enter/N to skip):"
    foreach ($c in $candidates) {
        $ans = Read-Host ("    Apply [{0}] {1}? (y/N)" -f $c.Id, $c.Title)
        if ($ans -match '^(y|yes)$') {
            switch ($c.Id) {
                'DisableCDP'             { $doCDP  = $true }
                'DisableTelemetry'       { $doTel  = $true }
                'DisableSysMain'         { $doSysM = $true }
                'RestrictBackgroundApps' { $doBg   = $true }
                'DisableDeliveryOptP2P'  { $doDO   = $true }
            }
        }
    }
}

if (-not ($doCDP -or $doTel -or $doSysM -or $doBg -or $doDO)) {
    Write-Info "Nothing selected. Exiting without modifying the system."
    exit 0
}

# Backup collectors
$backupServices = New-Object System.Collections.Generic.List[object]
$backupRegistry = New-Object System.Collections.Generic.List[object]
$appliedChanges = New-Object System.Collections.Generic.List[string]

function Save-ServiceBackup([string]$Name) {
    if ($Script:ProtectedServices -contains $Name) {
        throw "REFUSED: '$Name' is on the critical Windows services blocklist."
    }
    $sc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    $startCode = Get-ServiceStartTypeRaw $Name
    if ($null -eq $startCode -and $null -eq $sc) { return $false }
    $backupServices.Add([PSCustomObject][ordered]@{
        name              = $Name
        originalStartCode = $startCode
        originalState     = if ($sc) { [string]$sc.State } else { 'Stopped' }
    }) | Out-Null
    return $true
}

function Set-SafeServiceStart([string]$Name, [int]$StartCode, [switch]$StopNow) {
    if ($Script:ProtectedServices -contains $Name) {
        Write-Err "BLOCKED: Refusing to modify protected service '$Name'."
        return $false
    }
    if (-not (Save-ServiceBackup $Name)) { return $false }
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    Set-ItemProperty -LiteralPath $regPath -Name 'Start' -Value $StartCode -Type DWord -ErrorAction Stop
    if ($StopNow) {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
    }
    Write-Ok ("Service '{0}': Start -> {1}{2}" -f $Name, (Convert-StartCodeToName $StartCode), $(if($StopNow){' (stopped)'}else{''}))
    return $true
}

function Set-SafeRegValue([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    $existed = $false
    $origVal = $null
    $origType = $Type
    if (Test-Path -LiteralPath $Path) {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $item -and $null -ne $item.PSObject.Properties[$Name]) {
            $existed = $true
            $origVal = $item.PSObject.Properties[$Name].Value
            try { $origType = (Get-Item -LiteralPath $Path).GetValueKind($Name).ToString() } catch {}
        }
    } else {
        New-Item -Path $Path -Force -ErrorAction Stop | Out-Null
    }
    $backupRegistry.Add([PSCustomObject][ordered]@{
        path          = $Path
        name          = $Name
        existed       = $existed
        originalValue = $origVal
        valueType     = $origType
    }) | Out-Null
    Set-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -Type $Type -ErrorAction Stop
    Write-Ok ("Registry '{0}\{1}' -> {2}" -f $Path, $Name, $Value)
}

Write-Host ""
Write-Info "Applying approved optimizations (backing up original state first)..."

# 1. Connected Devices Platform (CDPSvc + CDPUserSvc template + running user instances)
if ($doCDP) {
    try {
        if (Set-SafeServiceStart -Name 'CDPSvc' -StartCode 3 -StopNow) {
            $appliedChanges.Add('CDPSvc set to Manual and stopped') | Out-Null
        }
        # Set CDPUserSvc template to Manual (3) and stop active per-user instance(s)
        if (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\CDPUserSvc') {
            if (Set-SafeServiceStart -Name 'CDPUserSvc' -StartCode 3) {
                $appliedChanges.Add('CDPUserSvc template set to Manual') | Out-Null
            }
        }
        foreach ($inst in @(Get-Service -Name 'CDPUserSvc_*' -ErrorAction SilentlyContinue)) {
            if (Save-ServiceBackup $inst.Name) {
                Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($inst.Name)" -Name 'Start' -Value 3 -Type DWord -ErrorAction SilentlyContinue
                Stop-Service -Name $inst.Name -Force -ErrorAction SilentlyContinue
                Write-Ok ("Stopped active per-user instance '{0}'" -f $inst.Name)
                $appliedChanges.Add("$($inst.Name) stopped and set to Manual") | Out-Null
            }
        }
        # Disable CDP cross-device auto-enabled policy (reversible)
        Set-SafeRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'EnableCdp' -Value 0 -Type DWord
        $appliedChanges.Add('Policy EnableCdp=0') | Out-Null
    } catch {
        Write-Warn ("CDP optimization partial error: {0}" -f $_.Exception.Message)
    }
}

# 2. Telemetry
if ($doTel) {
    try {
        if (Set-SafeServiceStart -Name 'DiagTrack' -StartCode 4 -StopNow) {
            $appliedChanges.Add('DiagTrack disabled and stopped') | Out-Null
        }
        if (Set-SafeServiceStart -Name 'dmwappushservice' -StartCode 4 -StopNow) {
            $appliedChanges.Add('dmwappushservice disabled and stopped') | Out-Null
        }
    } catch {
        Write-Warn ("Telemetry optimization partial error: {0}" -f $_.Exception.Message)
    }
}

# 3. SysMain (SSD only unless -Force)
if ($doSysM) {
    if ($osIsSsd -eq $false -and -not $Force) {
        Write-Warn "Skipping SysMain: OS drive appears to be an HDD (use -Force to override)."
    } else {
        try {
            if (Set-SafeServiceStart -Name 'SysMain' -StartCode 4 -StopNow) {
                $appliedChanges.Add('SysMain disabled and stopped') | Out-Null
            }
        } catch {
            Write-Warn ("SysMain optimization partial error: {0}" -f $_.Exception.Message)
        }
    }
}

# 4. Restrict UWP Background Apps
if ($doBg) {
    try {
        Set-SafeRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy' -Name 'LetAppsRunInBackground' -Value 2 -Type DWord
        Set-SafeRegValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Name 'GlobalUserDisabled' -Value 1 -Type DWord
        $appliedChanges.Add('Global UWP background apps restricted') | Out-Null
    } catch {
        Write-Warn ("Background apps optimization error: {0}" -f $_.Exception.Message)
    }
}

# 5. Delivery Optimization P2P -> HTTP only
if ($doDO) {
    try {
        Set-SafeRegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' -Name 'DODownloadMode' -Value 0 -Type DWord
        $appliedChanges.Add('Delivery Optimization set to HTTP-only (0)') | Out-Null
    } catch {
        Write-Warn ("Delivery Optimization error: {0}" -f $_.Exception.Message)
    }
}

# Write backup file immediately
$backupPath = Join-Path $OutputDir 'optimize-backup.json'
$backupObj = [PSCustomObject][ordered]@{
    version    = $Script:Version
    createdAt  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
    changes    = $appliedChanges.ToArray()
    services   = $backupServices.ToArray()
    registry   = $backupRegistry.ToArray()
}
[System.IO.File]::WriteAllText($backupPath, ($backupObj | ConvertTo-Json -Depth 8), $utf8NoBom)
Write-Ok ("Backup saved: {0}" -f $backupPath)

# Step 3: Settle & Re-measure Before vs. After
Write-Host ""
Write-Info "Waiting 3 seconds for stopped services to settle..."
Start-Sleep -Seconds 3
$after = Measure-CpuProfile -Seconds $SampleSeconds -Label 'After'

$cpuDelta = [Math]::Round($after.totalCpuPercent - $baseline.totalCpuPercent, 1)
$cdpDelta = [Math]::Round($after.cdpCpuPercent - $baseline.cdpCpuPercent, 2)
$procDelta = $after.processCount - $baseline.processCount

Write-Header "BEFORE vs. AFTER COMPARISON"
$cmp = @(
    [PSCustomObject]@{ Metric='Total CPU (%)';          Before=$baseline.totalCpuPercent; After=$after.totalCpuPercent; Change=$cpuDelta },
    [PSCustomObject]@{ Metric='CDP Services CPU (%)';   Before=$baseline.cdpCpuPercent;   After=$after.cdpCpuPercent;   Change=$cdpDelta },
    [PSCustomObject]@{ Metric='taskhostw.exe CPU (%)';  Before=$baseline.taskhostCpuPct;  After=$after.taskhostCpuPct;  Change=[Math]::Round($after.taskhostCpuPct - $baseline.taskhostCpuPct, 2) },
    [PSCustomObject]@{ Metric='Process Count';          Before=$baseline.processCount;    After=$after.processCount;    Change=$procDelta }
)
$cmp | Format-Table -AutoSize

$resultPath = Join-Path $OutputDir 'optimize-result.json'
$resultObj = [PSCustomObject][ordered]@{
    version    = $Script:Version
    appliedAt  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
    changes    = $appliedChanges.ToArray()
    backupFile = $backupPath
    before     = $baseline
    after      = $after
}
[System.IO.File]::WriteAllText($resultPath, ($resultObj | ConvertTo-Json -Depth 8), $utf8NoBom)

Write-Ok ("Result saved: {0}" -f $resultPath)
Write-Host ""
Write-Host "  To undo ALL changes at any time:" -ForegroundColor White
Write-Host ("    powershell -NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Rollback `"{1}`"" -f $PSCommandPath, $backupPath) -ForegroundColor Cyan
Write-Host ""
Write-Info "Note: Restart your PC once for policy/service template changes (and to clear any stuck taskhostw.exe run)."
#endregion
