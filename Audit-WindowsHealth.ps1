#Requires -Version 5.1
<#
.SYNOPSIS
    Comprehensive Read-Only Windows 10/11 Computer Health Auditor.

.DESCRIPTION
    Performs a strictly read-only diagnostic audit of a Windows 10 or Windows 11 PC and
    generates a self-contained, interactive HTML report plus a structured JSON report
    with severity ratings, evidence, limitations, and recommended fixes.

    Audit Coverage:
      1. Audit Metadata & Privilege Context
      2. Hardware Inventory & Firmware Summary
      3. Storage & SMART Health (where supported/elevated)
      4. CPU, RAM & Live Resource Usage
      5. Windows Integrity, Servicing & Pending Reboot
      6. Event Logs (System, Application, Hardware/BSOD/Storage/Update)
      7. Reliability & Crash History
      8. Startup Items, Scheduled Tasks & Auto-Start Services
      9. Security Posture (Defender, Firewall, UAC, Secure Boot, TPM, BitLocker, SMBv1, HVCI)
     10. Network Health, Wi-Fi Signal & DNS Reachability
     11. Battery & Power Health (Wear Level, Cycle Count, Power Plan)
     12. Docker & Container Environment
     13. WSL (Windows Subsystem for Linux)
     14. Node.js, Python & Developer Environment Diagnostics
     15. VS Code & Editor Environment

    SAFETY & PRIVACY GUARANTEES:
      - Strictly READ-ONLY: Never repairs, deletes, installs, modifies registry keys,
        changes services, alters firewall/security settings, or prunes caches/containers.
      - Never reads Windows product keys, saved Wi-Fi passwords, browser data,
        credential manager entries, SSH private keys, .env contents, or secret env values.
      - ALWAYS redacts detected credentials, tokens, API keys, and connection strings.
      - Redacts sensitive identifiers (username, hostname, domain, serials, UUIDs, SIDs,
        MAC addresses, IP addresses, Wi-Fi SSID/BSSID, emails) by default using consistent
        per-run placeholders (e.g., <HOST>, <USER>, <SERIAL-1>) so correlations remain intact.
      - Only writes output files to -OutputDir (and a temporary batteryreport XML cleaned
        up immediately after parsing).

.PARAMETER OutputDir
    Directory where health-audit-report.html and health-audit-report.json will be saved.
    Defaults to .\WindowsHealthAudit_<yyyyMMdd_HHmmss> (falls back to Desktop if not writable).

.PARAMETER DaysBack
    Number of days back to inspect Event Logs and Reliability Records (1 to 90). Default: 7.

.PARAMETER MaxEventsPerLog
    Maximum critical/error/warning events to inspect per Event Log. Default: 200.

.PARAMETER IncludeDeepIntegrity
    When elevated (Admin), also runs read-only 'sfc /verifyonly' as the final section
    (so fast diagnostics always complete and checkpoint first). DISM /CheckHealth runs
    automatically when elevated because it only reads the component store flag and finishes in seconds.

.PARAMETER DismTimeoutSeconds
    Maximum execution time in seconds for DISM /CheckHealth. Default: 45.

.PARAMETER SfcTimeoutSeconds
    Maximum execution time in seconds for read-only 'sfc /verifyonly'. Default: 300.

.PARAMETER CommandTimeoutSeconds
    Default maximum execution time in seconds for external CLI probes (docker, wsl, npm,
    python, git, code, netsh, powercfg). Default: 15.

.PARAMETER MaxRetries
    Maximum retry attempts for transient failures or timeouts per diagnostic section or
    eligible command. Default: 2.

.PARAMETER RetryDelaySeconds
    Base delay in seconds before retrying a transiently failed diagnostic (scales per attempt).
    Default: 2.

.PARAMETER RetryFailedFrom
    Path to a previous health-audit-report.json. Preserves all completed ('ok') sections
    and re-runs ONLY failed, timed-out, partial, or missing sections, updating both JSON and HTML.

.PARAMETER DisableIncrementalSave
    Disable automatic checkpoint saving of health-audit-report.json after each section.

.PARAMETER SkipDevTools
    Skip Docker, WSL, Node.js, Python, VS Code, and developer environment diagnostics.

.PARAMETER SkipNetworkProbe
    Skip read-only DNS resolution and TCP 443 connectivity reachability probes.

.PARAMETER SkipPowerCfgReport
    Skip running 'powercfg /batteryreport /xml' (use WMI/CIM battery classes only).

.PARAMETER DisableIdentifierRedaction
    Keep local identifiers (hostname, username, IPs, MACs, serials, etc.) unredacted.
    Credentials, tokens, passwords, and API keys remain ALWAYS redacted.

.PARAMETER OpenReport
    Automatically open the generated HTML report in the default web browser when complete.

.PARAMETER Quiet
    Suppress progress output (only print final summary paths and score).

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Audit-WindowsHealth.ps1

.EXAMPLE
    .\Audit-WindowsHealth.ps1 -DaysBack 14 -IncludeDeepIntegrity -SfcTimeoutSeconds 420 -OpenReport

.EXAMPLE
    .\Audit-WindowsHealth.ps1 -RetryFailedFrom ".\WindowsHealthAudit_20261219_200000\health-audit-report.json" -OpenReport

.NOTES
    Version:       1.1.0
    Schema:        1.1.0
    Compatibility: Windows 10/11, Windows PowerShell 5.1 & PowerShell 7+
    License:       MIT
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$OutputDir,

    [Parameter()]
    [ValidateRange(1, 90)]
    [int]$DaysBack = 7,

    [Parameter()]
    [ValidateRange(20, 1000)]
    [int]$MaxEventsPerLog = 200,

    [Parameter()]
    [switch]$IncludeDeepIntegrity,

    [Parameter()]
    [ValidateRange(10, 600)]
    [int]$DismTimeoutSeconds = 45,

    [Parameter()]
    [ValidateRange(30, 1800)]
    [int]$SfcTimeoutSeconds = 300,

    [Parameter()]
    [ValidateRange(5, 120)]
    [int]$CommandTimeoutSeconds = 15,

    [Parameter()]
    [ValidateRange(0, 5)]
    [int]$MaxRetries = 2,

    [Parameter()]
    [ValidateRange(1, 30)]
    [int]$RetryDelaySeconds = 2,

    [Parameter()]
    [string]$RetryFailedFrom,

    [Parameter()]
    [switch]$DisableIncrementalSave,

    [Parameter()]
    [switch]$SkipDevTools,

    [Parameter()]
    [switch]$SkipNetworkProbe,

    [Parameter()]
    [switch]$SkipPowerCfgReport,

    [Parameter()]
    [switch]$DisableIdentifierRedaction,

    [Parameter()]
    [switch]$OpenReport,

    [Parameter()]
    [switch]$Quiet
)

#region Script Initialization & Globals
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

$Script:AuditVersion  = '1.1.0'
$Script:SchemaVersion = '1.1.0'
$Script:StartTimeUtc  = [DateTime]::UtcNow
$Script:StartTimeLoc  = Get-Date
$Script:RedactIds     = -not $DisableIdentifierRedaction.IsPresent

$Script:IsAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    $Script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $Script:IsAdmin = $false
}

$Script:IsPS7 = ($PSVersionTable.PSVersion.Major -ge 7)

# Raw identity tokens captured strictly for redaction matching (never emitted directly)
$Script:RawUserName     = [string]$env:USERNAME
$Script:RawComputerName = [string]$env:COMPUTERNAME
$Script:RawUserDomain   = [string]$env:USERDOMAIN
$Script:RawUserProfile  = [string]$env:USERPROFILE
$Script:RawDnsHost      = ''
try { $Script:RawDnsHost = [System.Net.Dns]::GetHostName() } catch {}

# Deterministic redaction maps
$Script:RedactMaps = @{
    SERIAL   = @{}
    UUID     = @{}
    SID      = @{}
    MAC      = @{}
    LAN_IP   = @{}
    PUB_IP   = @{}
    LINK_IP  = @{}
    IPV6     = @{}
    EMAIL    = @{}
    SSID     = @{}
    BSSID    = @{}
    DOMAIN   = @{}
    SECRET_COUNT = 0
}
$Script:RedactCounters = @{
    SERIAL = 0; UUID = 0; SID = 0; MAC = 0; LAN_IP = 0; PUB_IP = 0
    LINK_IP = 0; IPV6 = 0; EMAIL = 0; SSID = 0; BSSID = 0; DOMAIN = 0
}

$Script:Findings         = New-Object System.Collections.Generic.List[object]
$Script:Limitations      = New-Object System.Collections.Generic.List[object]
$Script:Sections         = [ordered]@{}
$Script:FindingSeq       = @{}
$Script:RetryQueue       = New-Object System.Collections.Generic.List[object]
$Script:RetriedSections  = New-Object System.Collections.Generic.List[string]
$Script:TimedOutCommands = New-Object System.Collections.Generic.List[object]
$Script:ResumedFromPath  = $null
$Script:ResumedSections  = @{}
$Script:IncrementalOn    = -not $DisableIncrementalSave.IsPresent
$Script:PlannedSections  = if ($SkipDevTools) { 10 } else { 14 }
if ($IncludeDeepIntegrity) { $Script:PlannedSections++ }

$Script:SectionPrefixMap = @{
    hardware       = 'HW'
    storage        = 'STR'
    performance    = 'PRF'
    integrity      = 'WIN'
    eventLogs      = 'EVT'
    reliability    = 'REL'
    startup        = 'STP'
    security       = 'SEC'
    network        = 'NET'
    battery        = 'BAT'
    docker         = 'DCK'
    wsl            = 'WSL'
    devEnvironment = 'DEV'
    vscode         = 'VSC'
    deepIntegrity  = 'SFC'
}

$Script:IsInteractiveConsole = $false
try { $Script:IsInteractiveConsole = (-not [Console]::IsOutputRedirected) } catch { $Script:IsInteractiveConsole = $false }
#endregion

#region Helper & Redaction Functions
function Write-AuditStatus {
    param([string]$Message, [string]$Level = 'Info')
    if ($Quiet) { return }
    $color = switch ($Level) {
        'Header'  { 'Cyan' }
        'Step'    { 'White' }
        'Success' { 'Green' }
        'Warn'    { 'Yellow' }
        'Error'   { 'Red' }
        default   { 'Gray' }
    }
    $prefix = switch ($Level) {
        'Step'    { '  [*] ' }
        'Success' { '  [+] ' }
        'Warn'    { '  [!] ' }
        'Error'   { '  [-] ' }
        default   { '' }
    }
    Write-Host "$prefix$Message" -ForegroundColor $color
}

function Get-Prop {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -ne $p -and $null -ne $p.Value) { return $p.Value }
    return $Default
}

function Get-SafeNumber {
    param($Value, [double]$Default = 0, [int]$Decimals = 2)
    try {
        if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return $Default }
        return [Math]::Round([double]$Value, $Decimals)
    } catch { return $Default }
}

function Get-TokenPlaceholder {
    param([string]$Category, [string]$RawValue)
    if ([string]::IsNullOrWhiteSpace($RawValue)) { return $RawValue }
    if (-not $Script:RedactIds) { return $RawValue }
    $norm = $RawValue.Trim().ToLowerInvariant()
    $map = $Script:RedactMaps[$Category]
    if ($null -eq $map) { return "<$Category>" }
    if (-not $map.ContainsKey($norm)) {
        $Script:RedactCounters[$Category] = [int]$Script:RedactCounters[$Category] + 1
        $tag = $Category.Replace('_', '-')
        $map[$norm] = "<$tag-$($Script:RedactCounters[$Category])>"
    }
    return $map[$norm]
}

function Protect-SecretText {
    <# Always redacts passwords, tokens, keys, auth headers, and URL credentials regardless of flags. #>
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $s = $Text

    # PEM private keys
    if ($s -match '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----') {
        $Script:RedactMaps.SECRET_COUNT++
        $s = [regex]::Replace($s, '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)', '<REDACTED-PRIVATE-KEY>')
    }

    # URL embedded credentials (http://user:pass@host)
    $s = [regex]::Replace($s, '(?i)([a-z][a-z0-9+.\-]*://)([^:\s/@"'']+):([^@\s/"'']+)@', {
        param($m)
        $Script:RedactMaps.SECRET_COUNT++
        return "$($m.Groups[1].Value)<USER>:<REDACTED>@"
    })

    # Authorization / Bearer / Basic headers
    $s = [regex]::Replace($s, '(?i)(bearer|basic)\s+([A-Za-z0-9\-._~+/=]{8,})', {
        param($m)
        $Script:RedactMaps.SECRET_COUNT++
        return "$($m.Groups[1].Value) <REDACTED-TOKEN>"
    })

    # Known token prefixes (GitHub, GitLab, OpenAI/Anthropic, AWS, Slack, Google, npm, PyPI, Stripe, JWT)
    $tokenPatterns = @(
        '\b(gh[pousr]_[A-Za-z0-9]{20,})\b',
        '\b(github_pat_[A-Za-z0-9_]{20,})\b',
        '\b(glpat-[A-Za-z0-9\-_]{16,})\b',
        '\b(sk-[A-Za-z0-9\-_]{20,})\b',
        '\b(AKIA[0-9A-Z]{16})\b',
        '\b(ASIA[0-9A-Z]{16})\b',
        '\b(xox[baprs]-[A-Za-z0-9\-]{12,})\b',
        '\b(AIza[0-9A-Za-z\-_]{35})\b',
        '\b(npm_[A-Za-z0-9]{20,})\b',
        '\b(pypi-[A-Za-z0-9\-_]{20,})\b',
        '\b(eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,})\b'
    )
    foreach ($tp in $tokenPatterns) {
        if ($s -match $tp) {
            $s = [regex]::Replace($s, $tp, {
                $Script:RedactMaps.SECRET_COUNT++
                return '<REDACTED-TOKEN>'
            })
        }
    }

    # Key=value / Key:value sensitive assignments
    $kvPattern = '(?i)\b(password|passwd|pwd|secret|client_secret|clientsecret|api[_-]?key|access[_-]?key|auth[_-]?token|refresh[_-]?token|access[_-]?token|private[_-]?key|connectionstring|connection_string|accountkey|sharedaccesssignature|sas|token)\b(\s*[:=]\s*)("[^"]*"|''[^'']*''|[^\s;,&''"]+)'
    if ($s -match $kvPattern) {
        $s = [regex]::Replace($s, $kvPattern, {
            param($m)
            $val = $m.Groups[3].Value
            if ($val -match '^<REDACTED') { return $m.Value }
            $Script:RedactMaps.SECRET_COUNT++
            return "$($m.Groups[1].Value)$($m.Groups[2].Value)<REDACTED>"
        })
    }

    # CLI flags like --password xxx, --token xxx, --api-key xxx
    $cliPattern = '(?i)(--password|--passwd|--token|--api-key|--apikey|--secret|--auth-token|--access-token)(\s+|=)("[^"]*"|''[^'']*''|[^\s;&]+)'
    if ($s -match $cliPattern) {
        $s = [regex]::Replace($s, $cliPattern, {
            param($m)
            $val = $m.Groups[3].Value
            if ($val -match '^<REDACTED') { return $m.Value }
            $Script:RedactMaps.SECRET_COUNT++
            return "$($m.Groups[1].Value)$($m.Groups[2].Value)<REDACTED>"
        })
    }

    return $s
}

function Protect-IdentifierText {
    <# Redacts secrets ALWAYS, and PII/identifiers when -DisableIdentifierRedaction is NOT set. #>
    param(
        [string]$Text,
        [switch]$SkipIpRedaction
    )
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $s = Protect-SecretText -Text $Text
    if (-not $Script:RedactIds) { return $s }

    # 1. Replace full user profile path first (handles short usernames like 'hp' safely!)
    if (-not [string]::IsNullOrWhiteSpace($Script:RawUserProfile)) {
        $escProf = [regex]::Escape($Script:RawUserProfile)
        $s = [regex]::Replace($s, $escProf, 'C:\Users\<USER>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $escProfFwd = [regex]::Escape($Script:RawUserProfile.Replace('\', '/'))
        $s = [regex]::Replace($s, $escProfFwd, 'C:/Users/<USER>', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    # Replace any generic \Users\<name>\ path that matches username
    if (-not [string]::IsNullOrWhiteSpace($Script:RawUserName)) {
        $escUser = [regex]::Escape($Script:RawUserName)
        $s = [regex]::Replace($s, "(?i)(\\|/)Users(\\|/)$escUser(?=(\\|/|$|\s|""|'|;|:|,|\)))", '$1Users$2<USER>')
    }

    # 2. Replace computer name / DNS hostname
    foreach ($hn in @($Script:RawDnsHost, $Script:RawComputerName)) {
        if (-not [string]::IsNullOrWhiteSpace($hn) -and $hn.Length -ge 3) {
            $escHn = [regex]::Escape($hn)
            $s = [regex]::Replace($s, "(?i)(?<![A-Za-z0-9\-])$escHn(?![A-Za-z0-9\-])", '<HOST>')
        }
    }

    # 3. Replace domain name if non-generic
    $genericDomains = @('WORKGROUP', 'NT AUTHORITY', 'BUILTIN', 'LOCAL SERVICE', 'NETWORK SERVICE', 'IIS APPPOOL')
    if (-not [string]::IsNullOrWhiteSpace($Script:RawUserDomain) -and
        $Script:RawUserDomain -ne $Script:RawComputerName -and
        $Script:RawUserDomain.Length -ge 3 -and
        ($genericDomains -notcontains $Script:RawUserDomain.ToUpperInvariant())) {
        $escDom = [regex]::Escape($Script:RawUserDomain)
        $s = [regex]::Replace($s, "(?i)(?<![A-Za-z0-9\-])$escDom(?=(\\|@|\s|$))", '<DOMAIN>')
    }

    # 4. Replace bare username safely (avoid corrupting common tokens if username is short e.g. 'hp' or 'al')
    if (-not [string]::IsNullOrWhiteSpace($Script:RawUserName)) {
        $escUser = [regex]::Escape($Script:RawUserName)
        if ($Script:RawUserName.Length -ge 4) {
            $s = [regex]::Replace($s, "(?i)(?<![A-Za-z0-9_.\-])$escUser(?![A-Za-z0-9_.\-])", '<USER>')
        } else {
            # For short usernames (<=3 chars), only replace in explicit user contexts (DOMAIN\user, user@domain, user:)
            $s = [regex]::Replace($s, "(?i)(?<=(<DOMAIN>|NT AUTHORITY|AzureAD)\\)$escUser(?![A-Za-z0-9_])", '<USER>')
            $s = [regex]::Replace($s, "(?i)(?<=(user|username|account)\s*[:=]\s*)$escUser(?![A-Za-z0-9_])", '<USER>')
        }
    }

    # 5. User SIDs (S-1-5-21-...) — keep well-known SIDs like S-1-5-18
    $s = [regex]::Replace($s, '(?<![A-Za-z0-9])S-1-5-21-\d+-\d+-\d+(-\d+)?(?![A-Za-z0-9])', {
        param($m)
        return Get-TokenPlaceholder -Category 'SID' -RawValue $m.Value
    })

    # 6. Email addresses
    $s = [regex]::Replace($s, '\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b', {
        param($m)
        return Get-TokenPlaceholder -Category 'EMAIL' -RawValue $m.Value
    })

    # 7. MAC addresses
    $s = [regex]::Replace($s, '(?i)\b([0-9A-F]{2}[:-]){5}[0-9A-F]{2}\b', {
        param($m)
        if ($m.Value -eq '00-00-00-00-00-00' -or $m.Value -eq '00:00:00:00:00:00') { return $m.Value }
        return Get-TokenPlaceholder -Category 'MAC' -RawValue $m.Value
    })

    # 8. IPv4 / IPv6 addresses (skip when processing version strings / paths)
    if (-not $SkipIpRedaction) {
        $s = [regex]::Replace($s, '(?<![vV\d.])\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?![.\d])', {
            param($m)
            $ip = $m.Value
            # Keep loopback/unspecified/masks
            if ($ip -in @('127.0.0.1', '0.0.0.0', '255.255.255.255', '255.255.255.0', '255.255.0.0', '255.0.0.0')) {
                return $ip
            }
            # Avoid matching obvious version strings like v1.2.3.4 or 10.0.22631.x (already >255 so skipped)
            if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)') {
                return Get-TokenPlaceholder -Category 'LAN_IP' -RawValue $ip
            }
            if ($ip -match '^169\.254\.') {
                return Get-TokenPlaceholder -Category 'LINK_IP' -RawValue $ip
            }
            # Skip common Windows version prefixes like 10.0.x.x? Already handled: 10.0.* matches LAN_IP only if in text!
            return Get-TokenPlaceholder -Category 'PUB_IP' -RawValue $ip
        })

        # IPv6 addresses with at least two colons and hex segments
        $s = [regex]::Replace($s, '(?i)\b([0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(%\d+)?\b', {
            param($m)
            $v6 = $m.Value
            if ($v6 -eq '::1') { return $v6 }
            return Get-TokenPlaceholder -Category 'IPV6' -RawValue $v6
        })
        $s = [regex]::Replace($s, '(?i)\bfe80::[0-9a-f:%]+\b', {
            param($m)
            return Get-TokenPlaceholder -Category 'IPV6' -RawValue $m.Value
        })
    }

    return $s
}

function Protect-Serial {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $v = $Value.Trim()
    if ($v -match '^(To be filled|Default string|System Serial Number|None|Unknown|Not Applicable|0+|N/A)$') {
        return $v
    }
    if (-not $Script:RedactIds) { return $v }
    return Get-TokenPlaceholder -Category 'SERIAL' -RawValue $v
}

function Protect-Uuid {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    if (-not $Script:RedactIds) { return $Value.Trim() }
    return Get-TokenPlaceholder -Category 'UUID' -RawValue $Value.Trim()
}

function Protect-IpAddress {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $null }
    $ipClean = ($Ip -split '%')[0].Trim()
    if (-not $Script:RedactIds) { return $Ip.Trim() }
    if ($ipClean -in @('127.0.0.1', '::1', '0.0.0.0', '::')) { return $ipClean }
    if ($ipClean -match ':') {
        return Get-TokenPlaceholder -Category 'IPV6' -RawValue $ipClean
    }
    if ($ipClean -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.)') {
        return Get-TokenPlaceholder -Category 'LAN_IP' -RawValue $ipClean
    }
    if ($ipClean -match '^169\.254\.') {
        return Get-TokenPlaceholder -Category 'LINK_IP' -RawValue $ipClean
    }
    return Get-TokenPlaceholder -Category 'PUB_IP' -RawValue $ipClean
}

function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Prefix,
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][ValidateSet('critical','warning','info','pass')][string]$Severity,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Summary,
        [string[]]$Evidence = @(),
        [string]$Limitation = $null,
        [string]$RecommendedFix = $null
    )
    if (-not $Script:FindingSeq.ContainsKey($Prefix)) { $Script:FindingSeq[$Prefix] = 0 }
    $Script:FindingSeq[$Prefix]++
    $fid = '{0}-{1:D3}' -f $Prefix, $Script:FindingSeq[$Prefix]

    $cleanEv = @()
    foreach ($e in @($Evidence)) {
        if (-not [string]::IsNullOrWhiteSpace($e)) {
            $cleanEv += (Protect-IdentifierText -Text $e -SkipIpRedaction)
        }
    }

    $obj = [ordered]@{
        id             = $fid
        section        = $Section
        severity       = $Severity
        title          = $Title
        summary        = (Protect-IdentifierText -Text $Summary -SkipIpRedaction)
        evidence       = $cleanEv
        limitation     = if ($Limitation) { Protect-IdentifierText -Text $Limitation -SkipIpRedaction } else { $null }
        recommendedFix = if ($RecommendedFix) { $RecommendedFix } else { $null }
        readOnlySafe   = $true
    }
    $Script:Findings.Add([PSCustomObject]$obj) | Out-Null
}

function Add-Limitation {
    param(
        [Parameter(Mandatory)][string]$Section,
        [Parameter(Mandatory)][string]$Reason
    )
    $Script:Limitations.Add([PSCustomObject][ordered]@{
        section = $Section
        reason  = (Protect-IdentifierText -Text $Reason -SkipIpRedaction)
    }) | Out-Null
}

function Test-IsTransientError {
    <# Distinguishes transient/retriable failures (timeouts, busy/RPC locks) from deterministic ones (access denied, missing tool). #>
    param([string]$Message)
    if ([string]::IsNullOrWhiteSpace($Message)) { return $false }
    if ($Message -match '(?i)(access is denied|unauthorized|not elevated|requires administrator|not supported on this platform|not recognized|cannot find the file|no such file|not installed|0x80070005)') {
        return $false
    }
    return ($Message -match '(?i)(timed? ?out|busy|rpc server|0x800706ba|0x800706be|0x8001010a|0x800f0805|0x800f0906|0x800f081f|call was canceled|server execution failed|sharing violation|being used by another process|another servicing operation|could not perform the requested operation|temporary|transient|connection reset|name resolution|wmi.*fail|com exception)')
}

function Remove-SectionArtifacts {
    <# Removes findings and limitations emitted by a specific section before retrying it so duplicates never occur. #>
    param([string]$Key, [string]$Title)
    $pfx = $Script:SectionPrefixMap[$Key]
    if ($pfx) {
        for ($i = $Script:Findings.Count - 1; $i -ge 0; $i--) {
            if ([string]$Script:Findings[$i].id -like "$pfx-*") {
                $Script:Findings.RemoveAt($i)
            }
        }
        $Script:FindingSeq[$pfx] = 0
    }
    for ($i = $Script:Limitations.Count - 1; $i -ge 0; $i--) {
        $limSec = [string]$Script:Limitations[$i].section
        if ($limSec -eq $Title -or ($pfx -and $limSec -match [regex]::Escape($Title.Split(' ')[0]))) {
            if ($limSec -eq $Title -or $limSec -eq 'CPU & RAM Usage' -and $Key -eq 'performance' -or
                $limSec -eq 'Event Logs' -and $Key -eq 'eventLogs' -or
                $limSec -eq 'Reliability & Crashes' -and $Key -eq 'reliability' -or
                $limSec -eq 'Startup & Services' -and $Key -eq 'startup' -or
                $limSec -eq 'Network Health' -and $Key -eq 'network' -or
                $limSec -eq 'Battery & Power' -and $Key -eq 'battery' -or
                $limSec -eq 'Developer Environment' -and $Key -eq 'devEnvironment' -or
                $limSec -eq 'VS Code Environment' -and $Key -eq 'vscode' -or
                $limSec -eq 'WSL' -and $Key -eq 'wsl') {
                $Script:Limitations.RemoveAt($i)
            }
        }
    }
}

function Invoke-FastCommand {
    <# Runs an external read-only CLI command with live elapsed progress heartbeat, configurable timeout, and optional transient retry. #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string]$Arguments = '',
        [int]$TimeoutSeconds = 0,
        [switch]$CleanNullBytes,
        [string]$ProgressLabel = '',
        [switch]$AllowRetry,
        [int]$Retries = 0,
        [int]$RetryDelay = 0
    )
    if ($TimeoutSeconds -le 0) { $TimeoutSeconds = $CommandTimeoutSeconds }
    if ($Retries -le 0 -and $AllowRetry) { $Retries = $MaxRetries }
    if ($RetryDelay -le 0) { $RetryDelay = $RetryDelaySeconds }
    $label = if ($ProgressLabel) { $ProgressLabel } else { [System.IO.Path]::GetFileName($FilePath) }
    $maxAttempts = 1 + $(if ($AllowRetry) { $Retries } else { 0 })

    $totalSw = [System.Diagnostics.Stopwatch]::StartNew()
    $finalResult = $null

    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $result = [PSCustomObject]@{
            Success    = $false
            ExitCode   = -1
            StdOut     = ''
            StdErr     = ''
            TimedOut   = $false
            Error      = $null
            Attempts   = $attempt
            DurationMs = 0
        }
        $proc = $null
        $printedTicker = $false
        $attSw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $FilePath
            $psi.Arguments = $Arguments
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError  = $true

            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            [void]$proc.Start()

            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()

            $lastPrintedSec = -1
            while (-not $proc.WaitForExit(1000)) {
                $elapsedSec = [int]$attSw.Elapsed.TotalSeconds
                if ($elapsedSec -ge $TimeoutSeconds) {
                    $result.TimedOut = $true
                    try { $proc.Kill() } catch {}
                    $result.Error = "Timed out after ${TimeoutSeconds}s"
                    break
                }
                if (-not $Quiet -and $elapsedSec -ge 3 -and $elapsedSec -ne $lastPrintedSec) {
                    $lastPrintedSec = $elapsedSec
                    $eTs = [TimeSpan]::FromSeconds($elapsedSec).ToString('mm\:ss')
                    $tTs = [TimeSpan]::FromSeconds($TimeoutSeconds).ToString('mm\:ss')
                    $attTag = if ($maxAttempts -gt 1) { " [try $attempt/$maxAttempts]" } else { '' }
                    if ($Script:IsInteractiveConsole) {
                        Write-Host ("`r    [~] {0}{1} — elapsed {2} / {3}   " -f $label, $attTag, $eTs, $tTs) -NoNewline -ForegroundColor DarkGray
                        $printedTicker = $true
                    } elseif (($elapsedSec % 15) -eq 0) {
                        Write-Host ("    [~] {0}{1} — elapsed {2} / {3}" -f $label, $attTag, $eTs, $tTs) -ForegroundColor DarkGray
                    }
                }
            }
            if ($printedTicker) {
                Write-Host ("`r" + (' ' * 76) + "`r") -NoNewline
            }

            if ($result.TimedOut) {
                $Script:TimedOutCommands.Add([PSCustomObject][ordered]@{
                    command   = $label
                    timeoutS  = $TimeoutSeconds
                    attempt   = $attempt
                }) | Out-Null
            } else {
                [void][System.Threading.Tasks.Task]::WaitAll(@($outTask, $errTask), 2000)
                $so = if ($outTask.IsCompleted -and -not $outTask.IsFaulted) { [string]$outTask.Result } else { '' }
                $se = if ($errTask.IsCompleted -and -not $errTask.IsFaulted) { [string]$errTask.Result } else { '' }
                if ($CleanNullBytes) {
                    $so = $so.Replace("`0", '')
                    $se = $se.Replace("`0", '')
                }
                $result.ExitCode = $proc.ExitCode
                $result.Success  = ($proc.ExitCode -eq 0)
                $result.StdOut   = $so.Trim()
                $result.StdErr   = $se.Trim()
            }
        } catch {
            if ($printedTicker) { Write-Host ("`r" + (' ' * 76) + "`r") -NoNewline }
            $result.Error = $_.Exception.Message
        } finally {
            $attSw.Stop()
            $result.DurationMs = [int]$attSw.ElapsedMilliseconds
            if ($null -ne $proc) {
                try { $proc.Dispose() } catch {}
            }
        }

        $finalResult = $result
        if ($result.Success -or -not $AllowRetry -or $attempt -ge $maxAttempts) { break }

        $combinedErr = "$($result.Error) $($result.StdErr) $($result.StdOut)"
        $shouldRetry = ($result.TimedOut -or (Test-IsTransientError -Message $combinedErr))
        if (-not $shouldRetry) { break }

        $waitS = $RetryDelay * $attempt
        $reason = if ($result.TimedOut) { "timed out after ${TimeoutSeconds}s" } else { "transient error (exit $($result.ExitCode))" }
        Write-AuditStatus ("{0}: {1} — retrying in {2}s (attempt {3}/{4})..." -f $label, $reason, $waitS, ($attempt + 1), $maxAttempts) -Level 'Warn'
        Start-Sleep -Seconds $waitS
    }

    $totalSw.Stop()
    $finalResult.DurationMs = [int]$totalSw.ElapsedMilliseconds
    return $finalResult
}

function Find-ToolPath {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $cmd) { return $cmd.Source }
    return $null
}

function Get-BoundedFolderSize {
    <# Computes directory size with strict file-count & wall-clock bounds so large caches never hang. #>
    param(
        [string]$Path,
        [int]$MaxFiles = 20000,
        [int]$MaxSeconds = 3
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Container)) {
        return $null
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $bytes = [int64]0
    $files = 0
    $truncated = $false
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        if ($sw.Elapsed.TotalSeconds -ge $MaxSeconds -or $files -ge $MaxFiles) {
            $truncated = $true
            break
        }
        $dir = $stack.Pop()
        try {
            $di = New-Object System.IO.DirectoryInfo($dir)
            foreach ($fi in $di.EnumerateFiles()) {
                $bytes += $fi.Length
                $files++
                if ($files -ge $MaxFiles -or $sw.Elapsed.TotalSeconds -ge $MaxSeconds) {
                    $truncated = $true
                    break
                }
            }
            if ($truncated) { break }
            foreach ($sub in $di.EnumerateDirectories()) {
                if (($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) {
                    $stack.Push($sub.FullName)
                }
            }
        } catch {}
    }
    $sw.Stop()
    return [PSCustomObject]@{
        path      = (Protect-IdentifierText -Text $Path -SkipIpRedaction)
        sizeMB    = [Math]::Round($bytes / 1MB, 1)
        fileCount = $files
        truncated = $truncated
    }
}

function Build-ReportObject {
    param([string]$AuditState = 'complete')
    $nowUtc = [DateTime]::UtcNow
    $durSec = [Math]::Round(($nowUtc - $Script:StartTimeUtc).TotalSeconds, 1)

    $critCount = @($Script:Findings | Where-Object { $_.severity -eq 'critical' }).Count
    $warnCount = @($Script:Findings | Where-Object { $_.severity -eq 'warning' }).Count
    $infoCount = @($Script:Findings | Where-Object { $_.severity -eq 'info' }).Count
    $passCount = @($Script:Findings | Where-Object { $_.severity -eq 'pass' }).Count

    $penalty = [Math]::Min(65, $critCount * 16) + [Math]::Min(35, $warnCount * 5)
    $healthScore = [Math]::Max(5, 100 - $penalty)
    $healthGrade = if ($healthScore -ge 85 -and $critCount -eq 0) {
        'Healthy'
    } elseif ($healthScore -ge 65 -and $critCount -le 1) {
        'Fair'
    } elseif ($healthScore -ge 40) {
        'Degraded'
    } else {
        'Critical'
    }

    $totalSecCount = $Script:Sections.Count
    $okSecCount = @($Script:Sections.Values | Where-Object { $_.status -eq 'ok' }).Count
    $errSecCount = @($Script:Sections.Values | Where-Object { $_.status -in @('error','timeout') }).Count
    $confidencePct = if ($Script:PlannedSections -gt 0) {
        $base = ($okSecCount / [Math]::Max($Script:PlannedSections, $totalSecCount)) * 100
        if (-not $Script:IsAdmin) { $base -= 12 }
        if ($SkipDevTools) { $base -= 5 }
        [Math]::Max(15, [Math]::Min(100, [int][Math]::Round($base)))
    } else { 0 }

    $sortedFindings = [object[]]@($Script:Findings.ToArray() | Sort-Object @{ Expression = { switch ($_.severity) { 'critical'{0} 'warning'{1} 'info'{2} 'pass'{3} default{4} } } }, id)
    $limitationsArr = [object[]]$Script:Limitations.ToArray()
    $retriedArr     = [object[]]@($Script:RetriedSections.ToArray() | Select-Object -Unique)
    $timedOutArr    = [object[]]$Script:TimedOutCommands.ToArray()

    return [PSCustomObject][ordered]@{
        schemaVersion   = $Script:SchemaVersion
        toolVersion     = $Script:AuditVersion
        auditState      = $AuditState
        generatedAt     = [PSCustomObject][ordered]@{
            local = $Script:StartTimeLoc.ToString('yyyy-MM-dd HH:mm:ss zzz')
            utc   = $Script:StartTimeUtc.ToString('o')
        }
        durationSeconds = $durSec
        readOnlyMode    = $true
        privacy         = [PSCustomObject][ordered]@{
            secretsAlwaysRedacted  = $true
            identifiersRedacted    = $Script:RedactIds
            secretPatternsRedacted = [int]$Script:RedactMaps.SECRET_COUNT
            note = 'Deterministic placeholders (<HOST>, <USER>, <SERIAL-n>, <LAN-IP-n>, <MAC-n>, <SID-n>, <SSID-n>) preserve cross-references without exposing PII or credentials.'
        }
        executionContext = [PSCustomObject][ordered]@{
            isAdmin               = $Script:IsAdmin
            powerShellVersion     = $PSVersionTable.PSVersion.ToString()
            powerShellEdition     = [string]$PSVersionTable.PSEdition
            daysBack              = $DaysBack
            maxEventsPerLog       = $MaxEventsPerLog
            includeDeepIntegrity  = [bool]$IncludeDeepIntegrity
            dismTimeoutSeconds    = $DismTimeoutSeconds
            sfcTimeoutSeconds     = $SfcTimeoutSeconds
            commandTimeoutSeconds = $CommandTimeoutSeconds
            maxRetries            = $MaxRetries
            incrementalSave       = $Script:IncrementalOn
            resumedFromReport     = $Script:ResumedFromPath
            skipDevTools          = [bool]$SkipDevTools
            skipNetworkProbe      = [bool]$SkipNetworkProbe
        }
        summary = [PSCustomObject][ordered]@{
            healthScore      = $healthScore
            healthGrade      = $healthGrade
            confidencePct    = $confidencePct
            scoreNote        = 'Heuristic triage indicator (not a hardware warranty/certification). Starts at 100, deducts 16 pts/critical (max 65) and 5 pts/warning (max 35).'
            criticalCount    = $critCount
            warningCount     = $warnCount
            infoCount        = $infoCount
            passCount        = $passCount
            limitationCount  = $limitationsArr.Count
            sectionCount     = $totalSecCount
            plannedSections  = $Script:PlannedSections
            failedSections   = $errSecCount
            retriedSections  = $retriedArr
            timedOutCommands = $timedOutArr
        }
        findings    = $sortedFindings
        limitations = $limitationsArr
        sections    = $Script:Sections
    }
}

function Save-AuditCheckpoint {
    param([string]$State = 'in_progress')
    if (-not $Script:IncrementalOn -and $State -eq 'in_progress') { return $null }
    if ([string]::IsNullOrWhiteSpace($OutputDir)) { return $null }
    $jsonPath = Join-Path $OutputDir 'health-audit-report.json'
    $tmpPath  = Join-Path $OutputDir 'health-audit-report.json.tmp'
    $prevPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Stop'
        $obj = Build-ReportObject -AuditState $State
        $json = $obj | ConvertTo-Json -Depth 12
        if ([string]::IsNullOrWhiteSpace($json) -or $json.Length -lt 50) {
            throw 'Serialized JSON output was unexpectedly empty.'
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($tmpPath, $json, $utf8NoBom)
        if (Test-Path -LiteralPath $jsonPath) {
            Move-Item -LiteralPath $tmpPath -Destination $jsonPath -Force
        } else {
            Move-Item -LiteralPath $tmpPath -Destination $jsonPath
        }
        return [PSCustomObject]@{ Report = $obj; Json = $json; Path = $jsonPath }
    } catch {
        if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue }
        if ($State -eq 'complete') {
            Write-Host "ERROR serializing JSON report: $($_.Exception.Message)" -ForegroundColor Red
            exit 2
        }
        return $null
    } finally {
        $ErrorActionPreference = $prevPref
    }
}

function Measure-AuditSection {
    param(
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][scriptblock]$Body,
        [switch]$IsDeferredRetry
    )
    # In -RetryFailedFrom mode, skip sections that already completed cleanly ('ok')
    if (-not $IsDeferredRetry -and $Script:ResumedSections.ContainsKey($Key)) {
        $prev = $Script:ResumedSections[$Key]
        if ($prev.status -eq 'ok') {
            Write-AuditStatus ("Skipping {0} (kept 'ok' from previous report)" -f $Title) -Level 'Info'
            return
        }
        # Previous attempt failed/timed out/partial -> clear old artifacts and re-run fresh!
        Remove-SectionArtifacts -Key $Key -Title $Title
        $Script:RetriedSections.Add($Key) | Out-Null
        Write-AuditStatus ("Re-running {0} (previous status: {1})..." -f $Title, $prev.status) -Level 'Warn'
    }

    $tag = if ($IsDeferredRetry) { '[retry pass] ' } else { '' }
    Write-AuditStatus ("Auditing {0}{1}..." -f $tag, $Title) -Level 'Step'

    $maxInlineAttempts = if ($IsDeferredRetry) { 1 } else { 1 + [Math]::Min(1, $MaxRetries) }
    $swTotal = [System.Diagnostics.Stopwatch]::StartNew()
    $status = 'ok'
    $data = $null
    $secError = $null
    $attemptsUsed = 0
    $hadTransient = $false
    $retryReason = $null

    for ($attempt = 1; $attempt -le $maxInlineAttempts; $attempt++) {
        $attemptsUsed = $attempt
        if ($attempt -gt 1) {
            Remove-SectionArtifacts -Key $Key -Title $Title
            $Script:RetriedSections.Add($Key) | Out-Null
        }
        $status = 'ok'
        $secError = $null
        $data = $null
        $timedOutBefore = $Script:TimedOutCommands.Count
        try {
            $data = & $Body
            if ($Script:TimedOutCommands.Count -gt $timedOutBefore) {
                $status = 'partial'
                $hadTransient = $true
                $retryReason = 'Command timeout occurred inside section'
            }
        } catch {
            $secError = Protect-IdentifierText -Text $_.Exception.Message -SkipIpRedaction
            if ($secError -match '(?i)timed? ?out') { $status = 'timeout' } else { $status = 'error' }
            $hadTransient = Test-IsTransientError -Message $secError
            $retryReason = $secError
        }

        if ($status -eq 'ok') { break }
        if ($attempt -lt $maxInlineAttempts -and $hadTransient) {
            $waitS = $RetryDelaySeconds * $attempt
            Write-AuditStatus ("{0}: {1} — inline retry {2}/{3} in {4}s..." -f $Title, $status, ($attempt + 1), $maxInlineAttempts, $waitS) -Level 'Warn'
            Start-Sleep -Seconds $waitS
            continue
        }
        break
    }

    $swTotal.Stop()
    $durMs = [int]$swTotal.ElapsedMilliseconds
    $durSecFmt = [Math]::Round($durMs / 1000, 1)
    if ($null -eq $data -and $status -eq 'ok') { $status = 'unavailable' }

    if ($status -in @('error','timeout')) {
        Add-Limitation -Section $Title -Reason "Section finished with status '$status': $secError"
    }

    # Queue for deferred second-chance pass if transient/partial/error on first pass
    $prevAttempts = if ($IsDeferredRetry -and $Script:Sections.Contains($Key)) { [int]$Script:Sections[$Key].attempts } else { 0 }
    $totalAttempts = $prevAttempts + $attemptsUsed
    $Script:Sections[$Key] = [PSCustomObject][ordered]@{
        key         = $Key
        title       = $Title
        status      = $status
        durationMs  = $durMs
        attempts    = $totalAttempts
        retried     = ($totalAttempts -gt 1)
        retryReason = $retryReason
        error       = $secError
        data        = $data
    }

    if (-not $IsDeferredRetry -and $status -in @('error','timeout','partial') -and $hadTransient -and $MaxRetries -ge 1) {
        $Script:RetryQueue.Add([PSCustomObject]@{ Key = $Key; Title = $Title; Body = $Body; Reason = $retryReason }) | Out-Null
        Write-AuditStatus ("{0} ({1}s) — queued for deferred retry ({2})" -f $Title, $durSecFmt, $status) -Level 'Warn'
    } elseif ($status -eq 'ok') {
        $retryNote = if ($totalAttempts -gt 1) { " [recovered on try $totalAttempts]" } else { '' }
        Write-AuditStatus ("{0} ({1}s){2}" -f $Title, $durSecFmt, $retryNote) -Level 'Success'
    } else {
        Write-AuditStatus ("{0} ({1}s) — status: {2}" -f $Title, $durSecFmt, $status) -Level 'Warn'
    }

    # Incremental checkpoint save after every section!
    [void](Save-AuditCheckpoint -State 'in_progress')
}
#endregion

#region Output Directory Setup
$timestamp = $Script:StartTimeLoc.ToString('yyyyMMdd_HHmmss')
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $candidate = Join-Path (Get-Location).Path "WindowsHealthAudit_$timestamp"
    try {
        New-Item -ItemType Directory -Path $candidate -Force -ErrorAction Stop | Out-Null
        $OutputDir = $candidate
    } catch {
        $OutputDir = Join-Path ([Environment]::GetFolderPath('Desktop')) "WindowsHealthAudit_$timestamp"
        New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction Stop | Out-Null
    }
} else {
    if (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction Stop | Out-Null
    }
}
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path

Write-AuditStatus ""
Write-AuditStatus "============================================================" -Level 'Header'
Write-AuditStatus " Windows 10/11 Read-Only Computer Health Auditor v$($Script:AuditVersion)" -Level 'Header'
Write-AuditStatus "============================================================" -Level 'Header'
Write-AuditStatus (" Mode: READ-ONLY | Admin: {0} | Redact IDs: {1} | Secrets: ALWAYS REDACTED" -f $Script:IsAdmin, $Script:RedactIds) -Level 'Info'
Write-AuditStatus (" Lookback: {0}d | Timeouts: cmd={1}s DISM={2}s SFC={3}s | Retries: {4} | Checkpoint: {5}" -f $DaysBack, $CommandTimeoutSeconds, $DismTimeoutSeconds, $SfcTimeoutSeconds, $MaxRetries, $Script:IncrementalOn) -Level 'Info'
Write-AuditStatus (" Output: {0}" -f (Protect-IdentifierText -Text $OutputDir -SkipIpRedaction)) -Level 'Info'
Write-AuditStatus ""

# Optional Resume Mode: load previous report and preserve all 'ok' sections
if (-not [string]::IsNullOrWhiteSpace($RetryFailedFrom)) {
    if (-not (Test-Path -LiteralPath $RetryFailedFrom -PathType Leaf)) {
        Write-AuditStatus "ERROR: -RetryFailedFrom file not found: $RetryFailedFrom" -Level 'Error'
        exit 2
    }
    try {
        $prevRaw = Get-Content -LiteralPath $RetryFailedFrom -Raw -Encoding UTF8 -ErrorAction Stop
        $prevRep = $prevRaw | ConvertFrom-Json -ErrorAction Stop
        $Script:ResumedFromPath = Protect-IdentifierText -Text (Resolve-Path -LiteralPath $RetryFailedFrom).Path -SkipIpRedaction
        $keptCount = 0
        $rerunCount = 0
        if ($prevRep.sections) {
            foreach ($sp in $prevRep.sections.PSObject.Properties) {
                $sObj = $sp.Value
                $Script:ResumedSections[$sp.Name] = $sObj
                if ($sObj.status -eq 'ok') {
                    $Script:Sections[$sp.Name] = $sObj
                    $keptCount++
                } else {
                    $rerunCount++
                }
            }
        }
        # Preserve findings for kept 'ok' sections and seed ID counters to avoid collisions
        $keptPrefixes = @($Script:Sections.Keys | ForEach-Object { $Script:SectionPrefixMap[$_] } | Where-Object { $_ })
        if ($prevRep.findings) {
            foreach ($pf in $prevRep.findings) {
                $fpfx = ($pf.id -split '-')[0]
                if ($keptPrefixes -contains $fpfx) {
                    $Script:Findings.Add($pf) | Out-Null
                    $numPart = 0
                    if ([int]::TryParse(($pf.id -split '-')[1], [ref]$numPart)) {
                        if (-not $Script:FindingSeq.ContainsKey($fpfx) -or $numPart -gt $Script:FindingSeq[$fpfx]) {
                            $Script:FindingSeq[$fpfx] = $numPart
                        }
                    }
                }
            }
        }
        # Preserve limitations belonging to kept sections
        $keptTitles = @($Script:Sections.Values | ForEach-Object { $_.title })
        if ($prevRep.limitations) {
            foreach ($pl in $prevRep.limitations) {
                if ($pl.section -eq 'Audit Privileges' -or $keptTitles -contains $pl.section) {
                    $Script:Limitations.Add($pl) | Out-Null
                }
            }
        }
        Write-AuditStatus ("Resumed from previous report: keeping {0} 'ok' section(s), re-running {1} failed/partial + any missing." -f $keptCount, $rerunCount) -Level 'Warn'
    } catch {
        Write-AuditStatus "ERROR parsing -RetryFailedFrom JSON: $($_.Exception.Message)" -Level 'Error'
        exit 2
    }
}

if (-not $Script:IsAdmin) {
    $hasPrivLim = @($Script:Limitations | Where-Object { $_.section -eq 'Audit Privileges' }).Count -gt 0
    if (-not $hasPrivLim) {
        Add-Limitation -Section 'Audit Privileges' -Reason 'Not running as Administrator. Hardware SMART reliability counters, DISM /CheckHealth, BitLocker details, some security policies, and certain system event logs may be unavailable or partial.'
    }
}
#endregion

#region Section 1: Hardware Inventory & System Info
Measure-AuditSection -Key 'hardware' -Title 'Hardware Inventory & OS Info' -Body {
    $secName = 'Hardware Inventory'
    $cs   = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $os   = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $bb   = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction SilentlyContinue
    $cpus = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue)
    $mems = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue)
    $csProd = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
    $enc  = @(Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction SilentlyContinue)

    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $displayVersion = Get-Prop $cv 'DisplayVersion' (Get-Prop $cv 'ReleaseId' 'Unknown')
    $ubr = Get-Prop $cv 'UBR' $null
    $osBuildFull = if ($null -ne $ubr) { "$(Get-Prop $os 'BuildNumber').$ubr" } else { "$(Get-Prop $os 'BuildNumber')" }

    $lastBoot = Get-Prop $os 'LastBootUpTime' $null
    $uptimeHours = $null
    $uptimeStr = 'Unknown'
    if ($null -ne $lastBoot) {
        $span = (Get-Date) - $lastBoot
        $uptimeHours = [Math]::Round($span.TotalHours, 1)
        $uptimeStr = "{0}d {1}h {2}m" -f [int]$span.Days, $span.Hours, $span.Minutes
    }

    # Form factor / laptop detection
    $chassisTypes = @()
    foreach ($e in $enc) { $chassisTypes += @(Get-Prop $e 'ChassisTypes' @()) }
    $laptopCodes = @(8,9,10,11,12,14,18,21,30,31,32)
    $isPortable = ($chassisTypes | Where-Object { $laptopCodes -contains [int]$_ }).Count -gt 0

    # Firmware mode (UEFI vs Legacy BIOS)
    $firmwareMode = 'Unknown'
    try {
        $fwEnv = $env:firmware_type
        if ($fwEnv) { $firmwareMode = $fwEnv }
        else {
            $null = Confirm-SecureBootUEFI -ErrorAction Stop
            $firmwareMode = 'UEFI'
        }
    } catch {
        if ($_.Exception.Message -match 'not supported on this platform') {
            $firmwareMode = 'Legacy BIOS'
        }
    }

    # Memory sticks
    $memModules = @()
    $totalMemBytes = [int64]0
    foreach ($m in $mems) {
        $capGB = [Math]::Round(([double](Get-Prop $m 'Capacity' 0)) / 1GB, 2)
        $totalMemBytes += [int64](Get-Prop $m 'Capacity' 0)
        $memModules += [PSCustomObject][ordered]@{
            slot         = Get-Prop $m 'DeviceLocator' 'Unknown'
            manufacturer = (Get-Prop $m 'Manufacturer' 'Unknown').Trim()
            capacityGB   = $capGB
            speedMHz     = Get-Prop $m 'Speed' $null
            configuredMHz = Get-Prop $m 'ConfiguredClockSpeed' $null
            partNumber   = if ($Script:RedactIds) { Protect-Serial (Get-Prop $m 'PartNumber') } else { (Get-Prop $m 'PartNumber' '').Trim() }
        }
    }
    $memArray = Get-CimInstance -ClassName Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue | Select-Object -First 1
    $totalSlots = Get-Prop $memArray 'MemoryDevices' $null
    $usedSlots = $mems.Count

    # GPUs
    $gpuList = @()
    foreach ($g in $gpus) {
        $vramBytes = [double](Get-Prop $g 'AdapterRAM' 0)
        $driverDate = Get-Prop $g 'DriverDate' $null
        $driverAgeDays = if ($driverDate) { [int]((Get-Date) - $driverDate).TotalDays } else { $null }
        $gpuList += [PSCustomObject][ordered]@{
            name          = Get-Prop $g 'Name' 'Unknown'
            adapterRamGB  = if ($vramBytes -gt 0) { [Math]::Round($vramBytes / 1GB, 2) } else { $null }
            driverVersion = Get-Prop $g 'DriverVersion' 'Unknown'
            driverDate    = if ($driverDate) { $driverDate.ToString('yyyy-MM-dd') } else { $null }
            driverAgeDays = $driverAgeDays
            status        = Get-Prop $g 'Status' 'Unknown'
            resolution    = if ((Get-Prop $g 'CurrentHorizontalResolution') -and (Get-Prop $g 'CurrentVerticalResolution')) {
                "$(Get-Prop $g 'CurrentHorizontalResolution')x$(Get-Prop $g 'CurrentVerticalResolution')"
            } else { $null }
        }
        if ((Get-Prop $g 'Status') -and (Get-Prop $g 'Status') -ne 'OK') {
            Add-Finding -Prefix 'HW' -Section $secName -Severity 'warning' -Title "GPU status not OK: $(Get-Prop $g 'Name')" `
                -Summary "Display adapter reports status '$(Get-Prop $g 'Status')'." `
                -Evidence @("Adapter: $(Get-Prop $g 'Name')", "Status: $(Get-Prop $g 'Status')", "Driver: $(Get-Prop $g 'DriverVersion')") `
                -RecommendedFix 'Open Device Manager and inspect Display Adapters for error codes; update or cleanly reinstall the GPU driver from the vendor.'
        }
    }

    # CPU summary
    $cpuList = @()
    foreach ($c in $cpus) {
        $cpuList += [PSCustomObject][ordered]@{
            name              = (Get-Prop $c 'Name' 'Unknown').Trim()
            manufacturer      = Get-Prop $c 'Manufacturer' 'Unknown'
            cores             = Get-Prop $c 'NumberOfCores' $null
            logicalProcessors = Get-Prop $c 'NumberOfLogicalProcessors' $null
            maxClockMHz       = Get-Prop $c 'MaxClockSpeed' $null
            virtualization    = Get-Prop $c 'VirtualizationFirmwareEnabled' $null
            architecture      = switch ([int](Get-Prop $c 'Architecture' -1)) { 0{'x86'} 5{'ARM'} 9{'x64'} 12{'ARM64'} default{'Other'} }
        }
    }

    # BIOS age check
    $biosDate = Get-Prop $bios 'ReleaseDate' $null
    $biosAgeYears = if ($biosDate) { [Math]::Round(((Get-Date) - $biosDate).TotalDays / 365.25, 1) } else { $null }

    # Uptime findings
    if ($null -ne $uptimeHours) {
        if ($uptimeHours -ge 336) {
            Add-Finding -Prefix 'HW' -Section $secName -Severity 'warning' -Title "Very long system uptime ($uptimeStr)" `
                -Summary 'The system has not had a full restart in over 14 days, which can delay updates and accumulate memory/driver leaks.' `
                -Evidence @("Uptime: $uptimeStr", "Last boot: $($lastBoot.ToString('yyyy-MM-dd HH:mm'))") `
                -RecommendedFix 'Save your work and perform a full Restart (Start > Power > Restart) so pending updates and drivers reload cleanly.'
        } elseif ($uptimeHours -ge 168) {
            Add-Finding -Prefix 'HW' -Section $secName -Severity 'info' -Title "Extended system uptime ($uptimeStr)" `
                -Summary 'Over 7 days since the last full restart.' `
                -Evidence @("Uptime: $uptimeStr") `
                -RecommendedFix 'Consider restarting periodically (weekly) if experiencing slowdowns or after installing updates.'
        }
    }

    # Single-channel RAM hint
    if ($usedSlots -eq 1 -and $totalSlots -ge 2) {
        Add-Finding -Prefix 'HW' -Section $secName -Severity 'info' -Title 'Single RAM module detected (possible single-channel mode)' `
            -Summary "Only 1 of $totalSlots memory slots is populated, which may reduce memory bandwidth compared to dual-channel." `
            -Evidence @("Populated slots: $usedSlots / $totalSlots", "Installed RAM: $([Math]::Round($totalMemBytes / 1GB, 1)) GB") `
            -RecommendedFix 'If upgrading RAM later, matching a second DIMM enables dual-channel bandwidth (verify motherboard/laptop slot accessibility first).'
    }

    # Virtualization check
    $firstCpu = $cpuList | Select-Object -First 1
    if ($null -ne $firstCpu -and $firstCpu.virtualization -eq $false) {
        Add-Finding -Prefix 'HW' -Section $secName -Severity 'info' -Title 'CPU hardware virtualization disabled in firmware' `
            -Summary 'VirtualizationFirmwareEnabled is False, which prevents WSL2, Docker Desktop, and Hyper-V from running.' `
            -Evidence @("CPU: $($firstCpu.name)", "VirtualizationFirmwareEnabled: False") `
            -RecommendedFix 'If you plan to use WSL2 or Docker, enable Intel VT-x or AMD-V (SVM) in UEFI/BIOS settings.'
    }

    # OS EOL hint (basic)
    $buildNum = [int](Get-Prop $os 'BuildNumber' 0)
    if ($buildNum -gt 0 -and $buildNum -lt 19045) {
        Add-Finding -Prefix 'HW' -Section $secName -Severity 'warning' -Title "Older Windows build detected ($osBuildFull)" `
            -Summary 'This Windows build is older than Windows 10 22H2 (19045) and may no longer receive security updates.' `
            -Evidence @("OS: $(Get-Prop $os 'Caption')", "DisplayVersion: $displayVersion", "Build: $osBuildFull") `
            -RecommendedFix 'Check Windows Update for feature updates to ensure ongoing security support.'
    } elseif ($buildNum -ge 19045 -and $buildNum -lt 22000) {
        Add-Finding -Prefix 'HW' -Section $secName -Severity 'info' -Title "Windows 10 detected ($displayVersion, Build $osBuildFull)" `
            -Summary 'Windows 10 mainstream support ended in October 2025 unless enrolled in Extended Security Updates (ESU).' `
            -Evidence @("OS: $(Get-Prop $os 'Caption')", "Build: $osBuildFull") `
            -RecommendedFix 'Verify ESU enrollment status or plan an upgrade to Windows 11 if hardware supports it.'
    }

    # Driver age info
    foreach ($g in $gpuList) {
        if ($null -ne $g.driverAgeDays -and $g.driverAgeDays -gt 540 -and $g.name -notmatch 'Basic Display') {
            Add-Finding -Prefix 'HW' -Section $secName -Severity 'info' -Title "Aging GPU driver ($($g.name))" `
                -Summary "Display driver is $($g.driverAgeDays) days old ($($g.driverDate))." `
                -Evidence @("Driver version: $($g.driverVersion)", "Driver date: $($g.driverDate)") `
                -RecommendedFix 'Update GPU drivers from Intel, AMD, NVIDIA, or your PC manufacturer if experiencing graphics glitches or crashes.'
        }
    }

    # BIOS age info
    if ($null -ne $biosAgeYears -and $biosAgeYears -ge 4) {
        Add-Finding -Prefix 'HW' -Section $secName -Severity 'info' -Title "BIOS/UEFI firmware is $biosAgeYears years old" `
            -Summary "BIOS release date is $($biosDate.ToString('yyyy-MM-dd')). Older firmware can miss security mitigations and stability fixes." `
            -Evidence @("BIOS: $(Get-Prop $bios 'SMBIOSBIOSVersion')", "Date: $($biosDate.ToString('yyyy-MM-dd'))") `
            -RecommendedFix 'Review your manufacturer support page for BIOS release notes (only update when plugged into AC power and if fixes apply to your system).'
    }

    $installDate = Get-Prop $os 'InstallDate' $null
    [PSCustomObject][ordered]@{
        computer = [PSCustomObject][ordered]@{
            hostname     = if ($Script:RedactIds) { '<HOST>' } else { $Script:RawComputerName }
            domainOrGroup = if ($Script:RedactIds) {
                if ((Get-Prop $cs 'Domain') -eq 'WORKGROUP') { 'WORKGROUP' } else { '<DOMAIN>' }
            } else { Get-Prop $cs 'Domain' }
            partOfDomain = [bool](Get-Prop $cs 'PartOfDomain' $false)
            manufacturer = (Get-Prop $cs 'Manufacturer' 'Unknown').Trim()
            model        = (Get-Prop $cs 'Model' 'Unknown').Trim()
            systemFamily = (Get-Prop $cs 'SystemFamily' '').Trim()
            isPortable   = $isPortable
            uuid         = Protect-Uuid (Get-Prop $csProd 'UUID')
            hypervisorPresent = [bool](Get-Prop $cs 'HypervisorPresent' $false)
        }
        os = [PSCustomObject][ordered]@{
            caption        = (Get-Prop $os 'Caption' 'Unknown').Trim()
            displayVersion = $displayVersion
            build          = $osBuildFull
            buildNumber    = $buildNum
            architecture   = Get-Prop $os 'OSArchitecture' 'Unknown'
            installDate    = if ($installDate) { $installDate.ToString('yyyy-MM-dd') } else { $null }
            lastBoot       = if ($lastBoot) { $lastBoot.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
            uptime         = $uptimeStr
            uptimeHours    = $uptimeHours
            locale         = Get-Prop $os 'MUILanguages' @()
        }
        firmware = [PSCustomObject][ordered]@{
            mode         = $firmwareMode
            manufacturer = (Get-Prop $bios 'Manufacturer' 'Unknown').Trim()
            version      = (Get-Prop $bios 'SMBIOSBIOSVersion' 'Unknown').Trim()
            releaseDate  = if ($biosDate) { $biosDate.ToString('yyyy-MM-dd') } else { $null }
            ageYears     = $biosAgeYears
            serialNumber = Protect-Serial (Get-Prop $bios 'SerialNumber')
            baseboard    = "$(Get-Prop $bb 'Manufacturer' '') $(Get-Prop $bb 'Product' '')".Trim()
            boardSerial  = Protect-Serial (Get-Prop $bb 'SerialNumber')
        }
        memoryTotalGB = [Math]::Round($totalMemBytes / 1GB, 2)
        memorySlots   = [PSCustomObject][ordered]@{ used = $usedSlots; total = $totalSlots }
        memoryModules = $memModules
        gpus          = $gpuList
        cpuSummary    = $cpuList
    }
}
#endregion

#region Section 2: Storage & SMART Health
Measure-AuditSection -Key 'storage' -Title 'Storage & SMART Health' -Body {
    $secName = 'Storage & SMART Health'
    $physicalDisks = @()
    $smartCounters = @()
    $volumes = @()
    $trimStatus = 'Unknown'

    # Physical disks (Storage module)
    $pds = @(Get-PhysicalDisk -ErrorAction SilentlyContinue)
    if ($pds.Count -eq 0) {
        Add-Limitation -Section $secName -Reason 'Get-PhysicalDisk returned no results; falling back to Win32_DiskDrive (limited NVMe/SSD metadata).'
        $wmiDisks = @(Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction SilentlyContinue)
        foreach ($wd in $wmiDisks) {
            $sizeGB = [Math]::Round([double](Get-Prop $wd 'Size' 0) / 1GB, 1)
            $physicalDisks += [PSCustomObject][ordered]@{
                friendlyName      = Get-Prop $wd 'Model' 'Unknown'
                mediaType         = Get-Prop $wd 'MediaType' 'Unknown'
                busType           = Get-Prop $wd 'InterfaceType' 'Unknown'
                sizeGB            = $sizeGB
                healthStatus      = Get-Prop $wd 'Status' 'Unknown'
                operationalStatus = @((Get-Prop $wd 'Status' 'Unknown'))
                firmwareVersion   = Get-Prop $wd 'FirmwareRevision' $null
                serialNumber      = Protect-Serial (Get-Prop $wd 'SerialNumber')
                spindleSpeed      = $null
                source            = 'Win32_DiskDrive'
            }
        }
    } else {
        foreach ($pd in $pds) {
            $health = [string](Get-Prop $pd 'HealthStatus' 'Unknown')
            $opStat = @((Get-Prop $pd 'OperationalStatus' @()) | ForEach-Object { [string]$_ })
            $pdObj = [PSCustomObject][ordered]@{
                deviceId          = [string](Get-Prop $pd 'DeviceId' '')
                friendlyName      = Get-Prop $pd 'FriendlyName' 'Unknown'
                mediaType         = [string](Get-Prop $pd 'MediaType' 'Unknown')
                busType           = [string](Get-Prop $pd 'BusType' 'Unknown')
                sizeGB            = [Math]::Round([double](Get-Prop $pd 'Size' 0) / 1GB, 1)
                healthStatus      = $health
                operationalStatus = $opStat
                firmwareVersion   = Get-Prop $pd 'FirmwareVersion' $null
                serialNumber      = Protect-Serial (Get-Prop $pd 'SerialNumber')
                source            = 'MSFT_PhysicalDisk'
            }

            # Attempt SMART/Storage Reliability Counter (usually requires Admin on NVMe/SATA)
            $rel = $null
            try {
                $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop
                if ($null -ne $rc) {
                    $rel = [PSCustomObject][ordered]@{
                        diskName              = $pdObj.friendlyName
                        temperatureC          = Get-Prop $rc 'Temperature' $null
                        temperatureMaxC       = Get-Prop $rc 'TemperatureMax' $null
                        wearPercent           = Get-Prop $rc 'Wear' $null
                        powerOnHours          = Get-Prop $rc 'PowerOnHours' $null
                        readErrorsTotal       = Get-Prop $rc 'ReadErrorsTotal' $null
                        readErrorsUncorrected = Get-Prop $rc 'ReadErrorsUncorrected' $null
                        writeErrorsTotal      = Get-Prop $rc 'WriteErrorsTotal' $null
                        writeErrorsUncorrected = Get-Prop $rc 'WriteErrorsUncorrected' $null
                        readLatencyMaxMs      = Get-Prop $rc 'ReadLatencyMax' $null
                        writeLatencyMaxMs     = Get-Prop $rc 'WriteLatencyMax' $null
                    }
                    $smartCounters += $rel

                    # Evaluate SMART findings
                    if ($null -ne $rel.wearPercent) {
                        if ($rel.wearPercent -ge 90) {
                            Add-Finding -Prefix 'STR' -Section $secName -Severity 'critical' -Title "SSD wear critically high: $($pdObj.friendlyName) ($($rel.wearPercent)%)" `
                                -Summary "Storage reliability counter reports $($rel.wearPercent)% wear on this drive." `
                                -Evidence @("Drive: $($pdObj.friendlyName)", "Wear: $($rel.wearPercent)%", "Power-On Hours: $($rel.powerOnHours)") `
                                -RecommendedFix 'Back up all important data immediately and plan to replace this drive before failure.'
                        } elseif ($rel.wearPercent -ge 70) {
                            Add-Finding -Prefix 'STR' -Section $secName -Severity 'warning' -Title "SSD wear elevated: $($pdObj.friendlyName) ($($rel.wearPercent)%)" `
                                -Summary "Drive has consumed $($rel.wearPercent)% of its rated endurance." `
                                -Evidence @("Drive: $($pdObj.friendlyName)", "Wear: $($rel.wearPercent)%") `
                                -RecommendedFix 'Ensure automated backups are current and monitor wear percentage periodically.'
                        }
                    }
                    if ($null -ne $rel.temperatureC -and $rel.temperatureC -ge 70) {
                        Add-Finding -Prefix 'STR' -Section $secName -Severity 'warning' -Title "High storage temperature: $($pdObj.friendlyName) ($($rel.temperatureC) C)" `
                            -Summary 'Drive temperature is elevated and may cause thermal throttling or reduced lifespan.' `
                            -Evidence @("Temperature: $($rel.temperatureC) C", "Max recorded: $($rel.temperatureMaxC) C") `
                            -RecommendedFix 'Check case/laptop airflow, dust buildup, or NVMe heatsink contact.'
                    }
                    if (($rel.readErrorsUncorrected -gt 0) -or ($rel.writeErrorsUncorrected -gt 0)) {
                        Add-Finding -Prefix 'STR' -Section $secName -Severity 'critical' -Title "Uncorrected I/O errors reported on $($pdObj.friendlyName)" `
                            -Summary 'Drive SMART reliability counters show uncorrectable read or write errors.' `
                            -Evidence @("ReadErrorsUncorrected: $($rel.readErrorsUncorrected)", "WriteErrorsUncorrected: $($rel.writeErrorsUncorrected)") `
                            -RecommendedFix 'Back up critical files right away and inspect drive health with vendor diagnostics (Samsung Magician, WD Dashboard, CrystalDiskInfo, etc.).'
                    }
                }
            } catch {}

            if ($health -ne 'Healthy' -and $health -ne 'OK' -and $health -ne 'Unknown') {
                Add-Finding -Prefix 'STR' -Section $secName -Severity 'critical' -Title "Disk health is '$health': $($pdObj.friendlyName)" `
                    -Summary "Windows reports abnormal physical disk health status." `
                    -Evidence @("Drive: $($pdObj.friendlyName)", "HealthStatus: $health", "OperationalStatus: $($opStat -join ', ')") `
                    -RecommendedFix 'Back up your data immediately and check hardware cabling/controller or plan drive replacement.'
            }
            $pdObj | Add-Member -NotePropertyName 'smart' -NotePropertyValue $rel
            $physicalDisks += $pdObj
        }
    }

    if ($smartCounters.Count -eq 0 -and $physicalDisks.Count -gt 0) {
        $reason = if (-not $Script:IsAdmin) {
            'Detailed SMART reliability counters (temperature, wear %, power-on hours, error counts) require Administrator elevation.'
        } else {
            'Storage controller/driver did not expose MSFT_StorageReliabilityCounter SMART telemetry.'
        }
        Add-Limitation -Section $secName -Reason $reason
    }

    # Predictive failure check via root\wmi (Admin)
    $predFails = @()
    try {
        $pf = @(Get-CimInstance -Namespace 'root\wmi' -ClassName 'MSStorageDriver_FailurePredictStatus' -ErrorAction Stop)
        foreach ($p in $pf) {
            if ($p.PredictFailure -eq $true) {
                $predFails += [PSCustomObject]@{ instance = (Protect-IdentifierText $p.InstanceName -SkipIpRedaction); predictFailure = $true; reason = $p.Reason }
                Add-Finding -Prefix 'STR' -Section $secName -Severity 'critical' -Title 'SMART predictive failure flagged by drive' `
                    -Summary 'A storage device reports PredictFailure = True via SMART.' `
                    -Evidence @("Reason code: $($p.Reason)") `
                    -RecommendedFix 'Stop heavy writes, back up all important data immediately, and replace the failing drive.'
            }
        }
    } catch {}

    # Logical volumes / Disk free space
    $ldisks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)
    foreach ($ld in $ldisks) {
        $sizeGB = [Math]::Round([double](Get-Prop $ld 'Size' 0) / 1GB, 2)
        $freeGB = [Math]::Round([double](Get-Prop $ld 'FreeSpace' 0) / 1GB, 2)
        $usedGB = [Math]::Round($sizeGB - $freeGB, 2)
        $pctUsed = if ($sizeGB -gt 0) { [Math]::Round(($usedGB / $sizeGB) * 100, 1) } else { 0 }
        $pctFree = if ($sizeGB -gt 0) { [Math]::Round(($freeGB / $sizeGB) * 100, 1) } else { 0 }
        $dl = [string](Get-Prop $ld 'DeviceID' '')
        $volLabel = [string](Get-Prop $ld 'VolumeName' '')
        $volumes += [PSCustomObject][ordered]@{
            drive      = $dl
            label      = if ($Script:RedactIds -and $volLabel -and $volLabel -notin @('Windows','OS','System','Data','Recovery','Local Disk')) { '<LABEL>' } else { $volLabel }
            fileSystem = Get-Prop $ld 'FileSystem' 'Unknown'
            sizeGB     = $sizeGB
            usedGB     = $usedGB
            freeGB     = $freeGB
            usedPercent = $pctUsed
            freePercent = $pctFree
        }
        $isOsDrive = ($dl.ToUpperInvariant() -eq $env:SystemDrive.ToUpperInvariant())
        if ($sizeGB -gt 0) {
            if ($pctFree -lt 10 -or ($isOsDrive -and $freeGB -lt 15)) {
                Add-Finding -Prefix 'STR' -Section $secName -Severity 'critical' -Title "Critically low free space on $dl ($freeGB GB free, $pctFree%)" `
                    -Summary "Drive $dl is $pctUsed% full. Very low free space degrades SSD performance, slows Windows updates, and can cause crashes." `
                    -Evidence @("Drive: $dl", "Used: $usedGB GB / $sizeGB GB ($pctUsed%)", "Free: $freeGB GB ($pctFree%)") `
                    -RecommendedFix 'Use Windows Storage Settings (System > Storage) or a disk analyzer to clear temporary files, Downloads, old Windows updates, or unused Docker/WSL images.'
            } elseif ($pctFree -lt 18 -or ($isOsDrive -and $freeGB -lt 30)) {
                Add-Finding -Prefix 'STR' -Section $secName -Severity 'warning' -Title "Low free space on $dl ($freeGB GB free, $pctFree%)" `
                    -Summary "Drive $dl is $pctUsed% full. Aim to keep at least 15-20% free on SSDs for wear leveling and Windows updates." `
                    -Evidence @("Drive: $dl", "Used: $usedGB GB / $sizeGB GB ($pctUsed%)", "Free: $freeGB GB ($pctFree%)") `
                    -RecommendedFix 'Review System > Storage > Temporary files and large developer caches (npm, pip, Docker, WSL).'
            }
        }
    }

    # Check TRIM status (read-only)
    $fsutil = Invoke-FastCommand -FilePath 'fsutil.exe' -Arguments 'behavior query DisableDeleteNotify' -TimeoutSeconds 5
    if ($fsutil.Success -and $fsutil.StdOut) {
        $trimStatus = ($fsutil.StdOut -replace '\r?\n', ' | ')
        if ($fsutil.StdOut -match 'NTFS DisableDeleteNotify\s*=\s*1') {
            Add-Finding -Prefix 'STR' -Section $secName -Severity 'warning' -Title 'NTFS TRIM appears disabled' `
                -Summary 'DisableDeleteNotify is set to 1 for NTFS, which can reduce SSD write performance over time.' `
                -Evidence @($trimStatus) `
                -RecommendedFix 'If using an SSD, verify with vendor tools and consider enabling TRIM (requires admin: fsutil behavior set DisableDeleteNotify 0).'
        }
    }

    if ($physicalDisks.Count -gt 0 -and @($physicalDisks | Where-Object { $_.healthStatus -notin @('Healthy','OK') }).Count -eq 0) {
        Add-Finding -Prefix 'STR' -Section $secName -Severity 'pass' -Title 'All physical disks report Healthy status' `
            -Summary "All $($physicalDisks.Count) detected physical drive(s) report Healthy/OK at the OS level." `
            -Evidence @($physicalDisks | ForEach-Object { "$($_.friendlyName) ($($_.mediaType), $($_.sizeGB) GB): $($_.healthStatus)" })
    }

    [PSCustomObject][ordered]@{
        physicalDisks     = $physicalDisks
        volumes           = $volumes
        smartAvailable    = ($smartCounters.Count -gt 0)
        predictiveFailures = $predFails
        trimQuery         = $trimStatus
    }
}
#endregion

#region Section 3: CPU, RAM & Live Resource Usage
Measure-AuditSection -Key 'performance' -Title 'CPU, RAM & Resource Usage' -Body {
    $secName = 'CPU & RAM Usage'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue

    # Sample CPU load (try Performance Counter average across 2 quick samples, fallback to Win32_Processor)
    $cpuSamples = @()
    try {
        $cData = Get-Counter -Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 2 -ErrorAction Stop
        foreach ($s in $cData.CounterSamples) {
            $cpuSamples += [Math]::Round([double]$s.CookedValue, 1)
        }
    } catch {
        $lp = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | ForEach-Object { [double](Get-Prop $_ 'LoadPercentage' 0) })
        if ($lp.Count -gt 0) { $cpuSamples = $lp }
    }
    $cpuAvg = if ($cpuSamples.Count -gt 0) { [Math]::Round(($cpuSamples | Measure-Object -Average).Average, 1) } else { $null }

    # Memory stats (KB -> GB)
    $totalVisGB  = [Math]::Round(([double](Get-Prop $os 'TotalVisibleMemorySize' 0)) / 1MB, 2)
    $freeVisGB   = [Math]::Round(([double](Get-Prop $os 'FreePhysicalMemory' 0)) / 1MB, 2)
    $usedVisGB   = [Math]::Round($totalVisGB - $freeVisGB, 2)
    $ramUsedPct  = if ($totalVisGB -gt 0) { [Math]::Round(($usedVisGB / $totalVisGB) * 100, 1) } else { 0 }

    $totalCommitGB = [Math]::Round(([double](Get-Prop $os 'TotalVirtualMemorySize' 0)) / 1MB, 2)
    $freeCommitGB  = [Math]::Round(([double](Get-Prop $os 'FreeVirtualMemory' 0)) / 1MB, 2)
    $usedCommitGB  = [Math]::Round($totalCommitGB - $freeCommitGB, 2)
    $commitUsedPct = if ($totalCommitGB -gt 0) { [Math]::Round(($usedCommitGB / $totalCommitGB) * 100, 1) } else { 0 }

    # Page files
    $pageFiles = @()
    foreach ($pf in @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction SilentlyContinue)) {
        $allocMB = [double](Get-Prop $pf 'AllocatedBaseSize' 0)
        $currMB  = [double](Get-Prop $pf 'CurrentUsage' 0)
        $peakMB  = [double](Get-Prop $pf 'PeakUsage' 0)
        $pageFiles += [PSCustomObject][ordered]@{
            name        = Protect-IdentifierText (Get-Prop $pf 'Name' 'Unknown') -SkipIpRedaction
            allocatedMB = [int]$allocMB
            currentMB   = [int]$currMB
            peakMB      = [int]$peakMB
            usagePct    = if ($allocMB -gt 0) { [Math]::Round(($currMB / $allocMB) * 100, 1) } else { 0 }
        }
    }

    # Processes snapshot
    $allProcs = @(Get-Process -ErrorAction SilentlyContinue)
    $procCount = $allProcs.Count
    $totalHandles = 0
    $totalThreads = 0
    foreach ($p in $allProcs) {
        $totalHandles += [int](Get-Prop $p 'HandleCount' 0)
        if ($p.Threads) { $totalThreads += $p.Threads.Count }
    }

    $topRam = @($allProcs | Sort-Object WorkingSet64 -Descending | Select-Object -First 12 | ForEach-Object {
        [PSCustomObject][ordered]@{
            name        = $_.ProcessName
            pid         = $_.Id
            memoryMB    = [Math]::Round($_.WorkingSet64 / 1MB, 1)
            cpuSeconds  = if ($null -ne $_.CPU) { [Math]::Round($_.CPU, 1) } else { $null }
            threads     = if ($_.Threads) { $_.Threads.Count } else { 0 }
            handles     = $_.HandleCount
        }
    })

    $topCpu = @($allProcs | Where-Object { $null -ne $_.CPU } | Sort-Object CPU -Descending | Select-Object -First 12 | ForEach-Object {
        [PSCustomObject][ordered]@{
            name       = $_.ProcessName
            pid        = $_.Id
            cpuSeconds = [Math]::Round($_.CPU, 1)
            memoryMB   = [Math]::Round($_.WorkingSet64 / 1MB, 1)
            threads    = if ($_.Threads) { $_.Threads.Count } else { 0 }
        }
    })

    # Memory compression
    $memCompression = $null
    try {
        $mma = Get-MMAgent -ErrorAction Stop
        $memCompression = [bool]$mma.MemoryCompression
    } catch {}

    # Findings
    if ($null -ne $cpuAvg -and $cpuAvg -ge 85) {
        Add-Finding -Prefix 'PRF' -Section $secName -Severity 'warning' -Title "High CPU utilization snapshot ($cpuAvg%)" `
            -Summary 'Average CPU usage during the audit snapshot was very high.' `
            -Evidence @("Samples: $($cpuSamples -join '%, ')%", "Top CPU-time process: $(if($topCpu.Count -gt 0){"$($topCpu[0].name) ($($topCpu[0].cpuSeconds)s)"}else{'n/a'})") `
            -RecommendedFix 'Check Task Manager > Processes sorted by CPU to confirm if a build, indexer, browser tab, or background updater is sustained.'
    }

    if ($ramUsedPct -ge 90) {
        Add-Finding -Prefix 'PRF' -Section $secName -Severity 'critical' -Title "Critical RAM pressure ($ramUsedPct% used)" `
            -Summary "Physical memory usage is $usedVisGB GB of $totalVisGB GB ($ramUsedPct%). Heavy paging or freezes are likely." `
            -Evidence @("Used RAM: $usedVisGB GB / $totalVisGB GB ($ramUsedPct%)", "Commit charge: $usedCommitGB GB / $totalCommitGB GB ($commitUsedPct%)") `
            -RecommendedFix 'Close unused browsers/IDEs/containers or inspect top RAM consumers below. Consider upgrading physical RAM if consistently above 85%.'
    } elseif ($ramUsedPct -ge 80) {
        Add-Finding -Prefix 'PRF' -Section $secName -Severity 'warning' -Title "Elevated RAM usage ($ramUsedPct% used)" `
            -Summary "Physical memory usage is $usedVisGB GB of $totalVisGB GB." `
            -Evidence @("Used RAM: $usedVisGB GB / $totalVisGB GB ($ramUsedPct%)", "Top RAM consumer: $(if($topRam.Count -gt 0){"$($topRam[0].name) ($($topRam[0].memoryMB) MB)"}else{'n/a'})") `
            -RecommendedFix 'Review heavy browser tabs, Electron apps (VS Code/Teams/Slack), WSL2 memory limits, and Docker allocations.'
    } else {
        Add-Finding -Prefix 'PRF' -Section $secName -Severity 'pass' -Title "Healthy RAM headroom ($ramUsedPct% used)" `
            -Summary "$freeVisGB GB free out of $totalVisGB GB physical RAM at snapshot time." `
            -Evidence @("Used: $usedVisGB GB ($ramUsedPct%)", "Commit charge: $commitUsedPct%")
    }

    if ($commitUsedPct -ge 90) {
        Add-Finding -Prefix 'PRF' -Section $secName -Severity 'warning' -Title "High virtual memory commit charge ($commitUsedPct%)" `
            -Summary "System commit charge is $usedCommitGB GB of $totalCommitGB GB." `
            -Evidence @("Commit Used: $usedCommitGB GB / $totalCommitGB GB ($commitUsedPct%)") `
            -RecommendedFix 'Ensure Windows pagefile is system-managed and sufficient free disk space is available on the pagefile drive.'
    }

    [PSCustomObject][ordered]@{
        cpuUsagePercent     = $cpuAvg
        cpuSamples          = $cpuSamples
        ramTotalGB          = $totalVisGB
        ramUsedGB           = $usedVisGB
        ramFreeGB           = $freeVisGB
        ramUsedPercent      = $ramUsedPct
        commitTotalGB       = $totalCommitGB
        commitUsedGB        = $usedCommitGB
        commitUsedPercent   = $commitUsedPct
        memoryCompression   = $memCompression
        processCount        = $procCount
        totalHandles        = $totalHandles
        totalThreads        = $totalThreads
        pageFiles           = $pageFiles
        topProcessesByRam   = $topRam
        topProcessesByCpu   = $topCpu
    }
}
#endregion

#region Section 4: Windows Integrity & Servicing
Measure-AuditSection -Key 'integrity' -Title 'Windows Integrity & Servicing' -Body {
    $secName = 'Windows Integrity & Servicing'

    # Pending reboot indicators (read-only registry checks)
    $rebootReasons = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $rebootReasons += 'CBS RebootPending'
    }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $rebootReasons += 'Windows Update RebootRequired'
    }
    $pfro = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction SilentlyContinue
    if ($null -ne $pfro -and $pfro.PendingFileRenameOperations) {
        $countPfro = @($pfro.PendingFileRenameOperations).Count
        $rebootReasons += "PendingFileRenameOperations ($countPfro entries)"
    }
    $pendingReboot = ($rebootReasons.Count -gt 0)

    if ($pendingReboot) {
        Add-Finding -Prefix 'WIN' -Section $secName -Severity 'warning' -Title 'Pending system reboot detected' `
            -Summary 'Windows has pending update or file-rename operations awaiting a restart.' `
            -Evidence $rebootReasons `
            -RecommendedFix 'Perform a normal Restart when convenient so servicing transactions finish cleanly.'
    }

    # Activation status (generic status ONLY — NEVER read product key!)
    $activationStatus = 'Unknown'
    try {
        $lic = @(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" -ErrorAction Stop)
        if ($lic.Count -gt 0) {
            $ls = [int](Get-Prop $lic[0] 'LicenseStatus' 0)
            $activationStatus = switch ($ls) {
                0 { 'Unlicensed' }
                1 { 'Licensed' }
                2 { 'OOBGrace' }
                3 { 'OOTGrace' }
                4 { 'NonGenuineGrace' }
                5 { 'Notification' }
                6 { 'ExtendedGrace' }
                default { "Status-$ls" }
            }
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Could not query Windows activation status via SoftwareLicensingProduct.'
    }
    if ($activationStatus -notin @('Licensed','Unknown')) {
        Add-Finding -Prefix 'WIN' -Section $secName -Severity 'warning' -Title "Windows activation state: $activationStatus" `
            -Summary 'OS does not report a fully licensed activation state.' `
            -Evidence @("LicenseStatus: $activationStatus") `
            -RecommendedFix 'Check Settings > System > Activation for details.'
    }

    # Installed hotfixes
    $hotfixes = @()
    $daysSincePatch = $null
    try {
        $hfs = @(Get-HotFix -ErrorAction Stop | Where-Object { $null -ne $_.InstalledOn } | Sort-Object InstalledOn -Descending)
        foreach ($hf in ($hfs | Select-Object -First 15)) {
            $hotfixes += [PSCustomObject][ordered]@{
                id          = $hf.HotFixID
                description = $hf.Description
                installedOn = $hf.InstalledOn.ToString('yyyy-MM-dd')
            }
        }
        if ($hfs.Count -gt 0) {
            $daysSincePatch = [int]((Get-Date) - $hfs[0].InstalledOn).TotalDays
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Get-HotFix did not return patch history (may require elevation or WMI access).'
    }

    if ($null -ne $daysSincePatch) {
        if ($daysSincePatch -gt 90) {
            Add-Finding -Prefix 'WIN' -Section $secName -Severity 'warning' -Title "No Windows hotfix installed in $daysSincePatch days" `
                -Summary 'Last recorded Windows hotfix/cumulative update is over 90 days old.' `
                -Evidence @("Latest hotfix: $($hotfixes[0].id) on $($hotfixes[0].installedOn)") `
                -RecommendedFix 'Open Settings > Windows Update and check for security updates.'
        } elseif ($daysSincePatch -le 45) {
            Add-Finding -Prefix 'WIN' -Section $secName -Severity 'pass' -Title "Recent Windows patching ($daysSincePatch days ago)" `
                -Summary "Latest hotfix $($hotfixes[0].id) was installed on $($hotfixes[0].installedOn)." `
                -Evidence @("Total recent listed: $($hotfixes.Count)")
        }
    }

    # Key Windows servicing services
    $svcChecks = @('wuauserv','BITS','TrustedInstaller','CryptSvc','DoSvc')
    $servicingServices = @()
    foreach ($sn in $svcChecks) {
        $sv = Get-Service -Name $sn -ErrorAction SilentlyContinue
        if ($null -ne $sv) {
            $servicingServices += [PSCustomObject][ordered]@{
                name      = $sv.Name
                display   = $sv.DisplayName
                status    = [string]$sv.Status
                startType = [string]$sv.StartType
            }
            if ($sv.Name -eq 'wuauserv' -and [string]$sv.StartType -eq 'Disabled') {
                Add-Finding -Prefix 'WIN' -Section $secName -Severity 'warning' -Title 'Windows Update service (wuauserv) is Disabled' `
                    -Summary 'Security and reliability updates cannot install while wuauserv is disabled.' `
                    -Evidence @("Service: wuauserv", "StartType: Disabled", "Status: $($sv.Status)") `
                    -RecommendedFix 'Verify whether this was intentional (managed policy); otherwise restore to Manual in Services.'
            }
        }
    }

    # DISM /CheckHealth (fast read-only flag check when Admin)
    $dismResult = [PSCustomObject]@{ executed = $false; status = 'Skipped (not elevated)'; summary = $null; attempts = 0; durationMs = 0 }
    if ($Script:IsAdmin) {
        $dism = Invoke-FastCommand -FilePath 'dism.exe' -Arguments '/Online /Cleanup-Image /CheckHealth' -TimeoutSeconds $DismTimeoutSeconds -ProgressLabel 'DISM /CheckHealth' -AllowRetry
        $dismResult.executed = $true
        $dismResult.attempts = $dism.Attempts
        $dismResult.durationMs = $dism.DurationMs
        $dismResult.summary = ($dism.StdOut -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -Last 4) -join ' '
        if ($dism.StdOut -match 'No component store corruption detected') {
            $dismResult.status = 'Healthy'
            Add-Finding -Prefix 'WIN' -Section $secName -Severity 'pass' -Title 'DISM component store check passed' `
                -Summary 'No component store corruption flag detected.' `
                -Evidence @($dismResult.summary)
        } elseif ($dism.StdOut -match 'repairable') {
            $dismResult.status = 'Repairable'
            Add-Finding -Prefix 'WIN' -Section $secName -Severity 'warning' -Title 'DISM reports component store corruption is repairable' `
                -Summary 'The Windows component store has a corruption flag marked repairable.' `
                -Evidence @($dismResult.summary) `
                -RecommendedFix 'When ready to repair (outside this read-only audit), run as Admin: DISM /Online /Cleanup-Image /RestoreHealth followed by sfc /scannow.'
        } elseif ($dism.StdOut -match 'not repairable|corrupted') {
            $dismResult.status = 'Corrupted'
            Add-Finding -Prefix 'WIN' -Section $secName -Severity 'critical' -Title 'DISM reports component store corruption' `
                -Summary 'DISM flagged Windows component store issues.' `
                -Evidence @($dismResult.summary) `
                -RecommendedFix 'Review CBS.log and consider Windows Update in-place repair install after backing up data.'
        } else {
            $dismResult.status = if ($dism.TimedOut) { 'Timed Out' } else { 'Inconclusive' }
            if ($dism.TimedOut) {
                Add-Limitation -Section $secName -Reason "DISM /CheckHealth timed out after ${DismTimeoutSeconds}s ($($dism.Attempts) attempt(s))."
            }
        }
    } else {
        Add-Limitation -Section $secName -Reason 'DISM /CheckHealth requires Administrator privileges and was skipped.'
    }

    # Note: Deep read-only 'sfc /verifyonly' runs in its own final section ('deepIntegrity')
    # so all fast diagnostics complete and checkpoint first.
    $sfcResult = [PSCustomObject]@{
        executed = $false
        status   = if ($IncludeDeepIntegrity) { 'Scheduled as final section (deepIntegrity)' } else { 'Skipped (use -IncludeDeepIntegrity when Admin)' }
        summary  = $null
    }

    # Read-only tail of CBS.log (error counts only, safe)
    $cbsInfo = [PSCustomObject]@{ readable = $false; sizeMB = $null; recentErrorLines = 0; recentCorruptLines = 0 }
    $cbsPath = Join-Path $env:WINDIR 'Logs\CBS\CBS.log'
    if (Test-Path -LiteralPath $cbsPath) {
        try {
            $fi = Get-Item -LiteralPath $cbsPath -ErrorAction Stop
            $cbsInfo.sizeMB = [Math]::Round($fi.Length / 1MB, 1)
            $tailLines = @(Get-Content -LiteralPath $cbsPath -Tail 400 -ErrorAction Stop)
            $cbsInfo.readable = $true
            $cbsInfo.recentErrorLines = @($tailLines | Where-Object { $_ -match '\b(Error|FAILED|0x800[0-9a-fA-F]{5})\b' }).Count
            $cbsInfo.recentCorruptLines = @($tailLines | Where-Object { $_ -match 'Cannot repair|corrupt|hash mismatch' }).Count
        } catch {
            Add-Limitation -Section $secName -Reason 'CBS.log exists but could not be read (access denied or locked).'
        }
    }

    [PSCustomObject][ordered]@{
        pendingReboot      = $pendingReboot
        rebootReasons      = $rebootReasons
        activationStatus   = $activationStatus
        daysSinceLastPatch = $daysSincePatch
        recentHotfixes     = $hotfixes
        servicingServices  = $servicingServices
        dismCheckHealth    = $dismResult
        sfcVerifyOnly      = $sfcResult
        cbsLogSummary      = $cbsInfo
    }
}
#endregion

#region Section 5: Event Logs Analysis
Measure-AuditSection -Key 'eventLogs' -Title 'Event Logs Analysis' -Body {
    $secName = 'Event Logs'
    $since = (Get-Date).AddDays(-$DaysBack)

    function Read-LogSummary {
        param([string]$LogName, [int]$MaxEvents)
        $out = [ordered]@{
            logName       = $LogName
            accessible    = $false
            criticalCount = 0
            errorCount    = 0
            warningCount  = 0
            truncated     = $false
            topGroups     = @()
            recentSamples = @()
        }
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Level = @(1,2,3); StartTime = $since } -MaxEvents $MaxEvents -ErrorAction Stop)
            $out.accessible = $true
            if ($events.Count -ge $MaxEvents) { $out.truncated = $true }
            $out.criticalCount = @($events | Where-Object { $_.Level -eq 1 }).Count
            $out.errorCount    = @($events | Where-Object { $_.Level -eq 2 }).Count
            $out.warningCount  = @($events | Where-Object { $_.Level -eq 3 }).Count

            $groups = $events | Group-Object { "$($_.ProviderName)|$($_.Id)|$($_.Level)" } | Sort-Object Count -Descending | Select-Object -First 10
            $out.topGroups = @($groups | ForEach-Object {
                $parts = $_.Name -split '\|'
                $sampleMsg = [string]($_.Group[0].Message)
                $firstLine = ($sampleMsg -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -First 1)
                if ($firstLine -and $firstLine.Length -gt 200) { $firstLine = $firstLine.Substring(0, 200) + '...' }
                [PSCustomObject][ordered]@{
                    provider = $parts[0]
                    eventId  = [int]$parts[1]
                    level    = switch ([int]$parts[2]) { 1{'Critical'} 2{'Error'} 3{'Warning'} default{'Info'} }
                    count    = $_.Count
                    sample   = Protect-IdentifierText -Text $firstLine
                }
            })

            $samples = $events | Where-Object { $_.Level -le 2 } | Select-Object -First 8
            $out.recentSamples = @($samples | ForEach-Object {
                $msg = [string]$_.Message
                if ($msg.Length -gt 260) { $msg = $msg.Substring(0, 260) + '...' }
                [PSCustomObject][ordered]@{
                    time     = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                    level    = if ($_.Level -eq 1) { 'Critical' } else { 'Error' }
                    provider = $_.ProviderName
                    eventId  = $_.Id
                    message  = Protect-IdentifierText -Text ($msg -replace '\s+', ' ')
                }
            })
        } catch {
            if ($_.Exception.Message -match 'No events were found') {
                $out.accessible = $true
            } else {
                Add-Limitation -Section $secName -Reason "Could not read '$LogName' event log ($($_.Exception.Message))."
            }
        }
        return [PSCustomObject]$out
    }

    $sysLog = Read-LogSummary -LogName 'System' -MaxEvents $MaxEventsPerLog
    $appLog = Read-LogSummary -LogName 'Application' -MaxEvents $MaxEventsPerLog

    # Targeted high-signal System Event IDs
    $targeted = [ordered]@{
        unexpectedShutdown_41 = 0
        bugCheck_1001         = 0
        wheaHardwareErrors    = 0
        diskOrNtfsErrors      = 0
        windowsUpdateFailures = 0
    }
    try {
        $ev41 = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=41; ProviderName='Microsoft-Windows-Kernel-Power'; StartTime=$since } -MaxEvents 50 -ErrorAction SilentlyContinue)
        $targeted.unexpectedShutdown_41 = $ev41.Count

        $ev1001 = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Id=1001; ProviderName='Microsoft-Windows-WER-SystemErrorReporting'; StartTime=$since } -MaxEvents 50 -ErrorAction SilentlyContinue)
        $targeted.bugCheck_1001 = $ev1001.Count

        $evWhea = @(Get-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'; StartTime=$since } -MaxEvents 50 -ErrorAction SilentlyContinue)
        $targeted.wheaHardwareErrors = $evWhea.Count

        $evDisk = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Level=@(1,2); ProviderName=@('disk','Ntfs','stornvme','nvme','iaStorA','iaStorAC','iaStorV','StorAHCI'); StartTime=$since } -MaxEvents 50 -ErrorAction SilentlyContinue)
        $targeted.diskOrNtfsErrors = $evDisk.Count

        $evWu = @(Get-WinEvent -FilterHashtable @{ LogName='System'; Level=2; ProviderName='Microsoft-Windows-WindowsUpdateClient'; StartTime=$since } -MaxEvents 50 -ErrorAction SilentlyContinue)
        $targeted.windowsUpdateFailures = $evWu.Count
    } catch {}

    # High-signal findings
    if ($targeted.bugCheck_1001 -gt 0) {
        Add-Finding -Prefix 'EVT' -Section $secName -Severity 'critical' -Title "$($targeted.bugCheck_1001) Blue Screen (BugCheck) event(s) in last $DaysBack days" `
            -Summary 'Windows recorded unexpected kernel crash reboot(s).' `
            -Evidence @("Event ID 1001 count: $($targeted.bugCheck_1001)") `
            -RecommendedFix 'Check Reliability/Minidump section and inspect the BugCheck code with WinDbg or BlueScreenView to identify the faulting driver or hardware.'
    }
    if ($targeted.unexpectedShutdown_41 -gt 0) {
        $sev = if ($targeted.unexpectedShutdown_41 -ge 3) { 'critical' } else { 'warning' }
        Add-Finding -Prefix 'EVT' -Section $secName -Severity $sev -Title "$($targeted.unexpectedShutdown_41) unexpected shutdown(s) (Kernel-Power 41)" `
            -Summary 'The system lost power or restarted without a clean shutdown (can be power loss, forced hold-button reboot, overheating, or crash).' `
            -Evidence @("Kernel-Power Event 41 count: $($targeted.unexpectedShutdown_41) in $DaysBack days") `
            -RecommendedFix 'Check PSU/battery stability, thermal temperatures, recent driver updates, and whether freezes preceded the shutdown.'
    }
    if ($targeted.wheaHardwareErrors -gt 0) {
        Add-Finding -Prefix 'EVT' -Section $secName -Severity 'critical' -Title "$($targeted.wheaHardwareErrors) WHEA hardware error event(s)" `
            -Summary 'Windows Hardware Error Architecture logged CPU, memory, PCIe, or cache error(s).' `
            -Evidence @("WHEA-Logger count: $($targeted.wheaHardwareErrors) in $DaysBack days") `
            -RecommendedFix 'Disable any CPU/RAM overclocking or aggressive undervolting, update BIOS/chipset drivers, and run Windows Memory Diagnostic or MemTest86.'
    }
    if ($targeted.diskOrNtfsErrors -gt 0) {
        Add-Finding -Prefix 'EVT' -Section $secName -Severity 'critical' -Title "$($targeted.diskOrNtfsErrors) storage controller / disk / NTFS error(s)" `
            -Summary 'Low-level disk, NVMe, SATA, or filesystem errors were logged.' `
            -Evidence @("Storage/NTFS error count: $($targeted.diskOrNtfsErrors) in $DaysBack days") `
            -RecommendedFix 'Back up important files immediately, verify drive cables/seating, check SMART health, and consider running read-only chkdsk C: /scan when elevated.'
    }
    if ($targeted.windowsUpdateFailures -gt 0) {
        Add-Finding -Prefix 'EVT' -Section $secName -Severity 'warning' -Title "$($targeted.windowsUpdateFailures) Windows Update failure event(s)" `
            -Summary 'Windows Update logged installation errors during the lookback window.' `
            -Evidence @("WindowsUpdateClient error count: $($targeted.windowsUpdateFailures)") `
            -RecommendedFix 'Review Settings > Windows Update > Update history for specific KB/error codes.'
    }
    if ($targeted.bugCheck_1001 -eq 0 -and $targeted.wheaHardwareErrors -eq 0 -and $targeted.diskOrNtfsErrors -eq 0 -and $targeted.unexpectedShutdown_41 -eq 0) {
        Add-Finding -Prefix 'EVT' -Section $secName -Severity 'pass' -Title "No BSOD, WHEA, storage, or power-loss events ($DaysBack days)" `
            -Summary 'Zero critical hardware, storage, or unexpected-shutdown events were found in the System log.'
    }

    [PSCustomObject][ordered]@{
        lookbackDays   = $DaysBack
        systemLog      = $sysLog
        applicationLog = $appLog
        targetedCounts = [PSCustomObject]$targeted
    }
}
#endregion

#region Section 6: Reliability & Crash History
Measure-AuditSection -Key 'reliability' -Title 'Reliability & Crash History' -Body {
    $secName = 'Reliability & Crashes'
    $since = (Get-Date).AddDays(-$DaysBack)

    # Reliability Stability Metrics (1-10) — use WQL date filter for speed!
    $trend = @()
    $latestScore = $null
    try {
        $dmtf14 = [System.Management.ManagementDateTimeConverter]::ToDmtfDateTime((Get-Date).AddDays(-14))
        $metrics = @(Get-CimInstance -ClassName Win32_ReliabilityStabilityMetrics -Filter "TimeGenerated >= '$dmtf14'" -ErrorAction Stop |
            Sort-Object TimeGenerated)
        if ($metrics.Count -gt 0) {
            # Collapse to daily average for clean chart
            $byDay = $metrics | Group-Object { $_.TimeGenerated.ToString('yyyy-MM-dd') } | Sort-Object Name | Select-Object -Last 10
            foreach ($grp in $byDay) {
                $avg = [Math]::Round(($grp.Group | Measure-Object -Property SystemStabilityIndex -Average).Average, 2)
                $trend += [PSCustomObject][ordered]@{ date = $grp.Name; score = $avg }
            }
            $latestScore = $trend[-1].score
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Win32_ReliabilityStabilityMetrics is unavailable on this system.'
    }

    # Reliability records (app crashes, hangs, OS failures) — use WQL date filter for speed!
    $appCrashes = 0
    $appHangs   = 0
    $winFailures = 0
    $recentRecords = @()
    try {
        $dmtfSince = [System.Management.ManagementDateTimeConverter]::ToDmtfDateTime($since)
        $recs = @(Get-CimInstance -ClassName Win32_ReliabilityRecords -Filter "TimeGenerated >= '$dmtfSince'" -ErrorAction Stop |
            Sort-Object TimeGenerated -Descending |
            Select-Object -First 80)
        foreach ($r in $recs) {
            $src = [string](Get-Prop $r 'SourceName' '')
            $eid = [int](Get-Prop $r 'EventIdentifier' 0)
            $msg = [string](Get-Prop $r 'Message' '')
            $isCrash = ($eid -in @(1000,1001,1002,1026) -or $src -match 'Application Error|Application Hang|BugCheck|WER')
            if ($eid -eq 1000 -or $src -match 'Application Error') { $appCrashes++ }
            elseif ($eid -eq 1002 -or $src -match 'Application Hang') { $appHangs++ }
            elseif ($src -match 'WER-SystemErrorReporting|Kernel-Power' -or $eid -eq 1001) { $winFailures++ }

            if ($isCrash -and $recentRecords.Count -lt 15) {
                if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
                $recentRecords += [PSCustomObject][ordered]@{
                    time        = $r.TimeGenerated.ToString('yyyy-MM-dd HH:mm')
                    productName = Protect-IdentifierText (Get-Prop $r 'ProductName' '') -SkipIpRedaction
                    source      = $src
                    eventId     = $eid
                    message     = Protect-IdentifierText ($msg -replace '\s+', ' ')
                }
            }
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Win32_ReliabilityRecords could not be queried.'
    }

    # Minidump & MEMORY.DMP presence (metadata only — never read dump contents)
    $minidumps = @()
    $miniDir = Join-Path $env:WINDIR 'Minidump'
    if (Test-Path -LiteralPath $miniDir) {
        try {
            $dmps = @(Get-ChildItem -LiteralPath $miniDir -Filter '*.dmp' -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 10)
            foreach ($d in $dmps) {
                $minidumps += [PSCustomObject][ordered]@{
                    file   = $d.Name
                    date   = $d.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                    sizeKB = [Math]::Round($d.Length / 1KB, 1)
                }
            }
        } catch {
            Add-Limitation -Section $secName -Reason 'Minidump directory exists but requires Administrator access to list files.'
        }
    }

    $memDmpPath = Join-Path $env:WINDIR 'MEMORY.DMP'
    $memDmp = $null
    if (Test-Path -LiteralPath $memDmpPath) {
        try {
            $md = Get-Item -LiteralPath $memDmpPath -ErrorAction Stop
            $memDmp = [PSCustomObject][ordered]@{
                exists = $true
                date   = $md.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                sizeMB = [Math]::Round($md.Length / 1MB, 1)
            }
        } catch {}
    }

    # WER ReportArchive recent count
    $werCount = 0
    $werDir = 'C:\ProgramData\Microsoft\Windows\WER\ReportArchive'
    if (Test-Path -LiteralPath $werDir) {
        try {
            $werCount = @(Get-ChildItem -LiteralPath $werDir -Directory -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since }).Count
        } catch {}
    }

    if ($null -ne $latestScore) {
        if ($latestScore -lt 5.0) {
            Add-Finding -Prefix 'REL' -Section $secName -Severity 'warning' -Title "Low Windows Reliability Index ($latestScore / 10)" `
                -Summary 'Reliability Monitor reports degraded stability over recent days.' `
                -Evidence @("Latest index: $latestScore / 10", "App crashes ($DaysBack d): $appCrashes", "App hangs ($DaysBack d): $appHangs") `
                -RecommendedFix 'Open Reliability Monitor (perfmon /rel) to review the timeline of crashes, hangs, and recent installs.'
        } elseif ($latestScore -ge 8.0) {
            Add-Finding -Prefix 'REL' -Section $secName -Severity 'pass' -Title "Strong Windows Reliability Index ($latestScore / 10)" `
                -Summary 'System stability index indicates consistent reliability.' `
                -Evidence @("Latest index: $latestScore / 10")
        }
    }
    if ($appCrashes -ge 5) {
        Add-Finding -Prefix 'REL' -Section $secName -Severity 'warning' -Title "Frequent application crashes ($appCrashes in $DaysBack days)" `
            -Summary 'Multiple application crash events were recorded.' `
            -Evidence @($recentRecords | Select-Object -First 4 | ForEach-Object { "$($_.time): $($_.productName) (Event $($_.eventId))" }) `
            -RecommendedFix 'Update or reinstall the recurring crashing app(s); verify .NET/VC++ runtimes and GPU drivers.'
    }
    $recentDumps = @($minidumps | Where-Object { [DateTime]::ParseExact($_.date, 'yyyy-MM-dd HH:mm', $null) -ge $since })
    if ($recentDumps.Count -gt 0) {
        Add-Finding -Prefix 'REL' -Section $secName -Severity 'critical' -Title "$($recentDumps.Count) recent BSOD minidump(s) found" `
            -Summary 'Recent kernel crash dump files exist in C:\Windows\Minidump.' `
            -Evidence @($recentDumps | ForEach-Object { "$($_.file) ($($_.date), $($_.sizeKB) KB)" }) `
            -RecommendedFix 'Analyze the latest .dmp file with WinDbg (!analyze -v) to pinpoint the failing driver or subsystem.'
    }

    [PSCustomObject][ordered]@{
        latestStabilityIndex = $latestScore
        stabilityTrend       = $trend
        appCrashes           = $appCrashes
        appHangs             = $appHangs
        windowsFailures      = $winFailures
        werRecentArchiveCount = $werCount
        minidumps            = $minidumps
        memoryDump           = $memDmp
        recentCrashRecords   = $recentRecords
    }
}
#endregion

#region Section 7: Startup Items, Tasks & Services
Measure-AuditSection -Key 'startup' -Title 'Startup Items & Services' -Body {
    $secName = 'Startup & Services'
    $startupItems = @()
    $seenKeys = @{}

    # Win32_StartupCommand (covers Run keys + Startup folders)
    foreach ($sc in @(Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction SilentlyContinue)) {
        $cmd = Protect-IdentifierText ([string](Get-Prop $sc 'Command' '')) -SkipIpRedaction
        $loc = Protect-IdentifierText ([string](Get-Prop $sc 'Location' '')) -SkipIpRedaction
        $name = Protect-IdentifierText ([string](Get-Prop $sc 'Name' 'Unknown')) -SkipIpRedaction
        $key = "$name|$loc".ToLowerInvariant()
        if ($seenKeys.ContainsKey($key)) { continue }
        $seenKeys[$key] = $true

        $suspect = ($cmd -match '(?i)\\(AppData\\Local\\Temp|Users\\Public|ProgramData\\[^\\]+\.(exe|vbs|ps1|bat)|Temp\\)')
        $startupItems += [PSCustomObject][ordered]@{
            name       = $name
            command    = if ($cmd.Length -gt 220) { $cmd.Substring(0,220) + '...' } else { $cmd }
            location   = $loc
            suspicious = $suspect
        }
        if ($suspect) {
            Add-Finding -Prefix 'STP' -Section $secName -Severity 'warning' -Title "Startup item runs from unusual/temp path: $name" `
                -Summary 'An entry launches from Temp, Public, or a loose executable location.' `
                -Evidence @("Name: $name", "Command: $cmd") `
                -RecommendedFix 'Verify this item is legitimate in Task Manager > Startup apps; scan with Microsoft Defender if unrecognized.'
        }
    }

    # Non-Microsoft enabled Scheduled Tasks
    $nonMsTasks = @()
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object {
            $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled'
        })
        foreach ($t in ($tasks | Select-Object -First 40)) {
            $info = $null
            try { $info = $t | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue } catch {}
            $nonMsTasks += [PSCustomObject][ordered]@{
                name       = Protect-IdentifierText $t.TaskName -SkipIpRedaction
                path       = Protect-IdentifierText $t.TaskPath -SkipIpRedaction
                state      = [string]$t.State
                lastRun    = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') } else { $null }
                lastResult = if ($info) { $info.LastTaskResult } else { $null }
            }
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Scheduled tasks could not be enumerated completely.'
    }

    # Auto-start services that are currently Stopped (excluding known trigger-start MS services)
    $stoppedAuto = @()
    $knownTriggerStop = @('edgeupdate','GoogleUpdater','gupdate','sppsvc','MapsBroker','WbioSrvc','CDPSvc','cbdhsvc','BITS','DoSvc','RemoteRegistry','clr_optimization','wisvc','tiledatamodelsvc','IntelTelemetry','OneSyncSvc','gpsvc')
    try {
        $svcs = @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode='Auto' AND State!='Running'" -ErrorAction Stop)
        foreach ($s in $svcs) {
            $sn = [string](Get-Prop $s 'Name' '')
            if ($knownTriggerStop | Where-Object { $sn -like "$_*" }) { continue }
            $stoppedAuto += [PSCustomObject][ordered]@{
                name        = $sn
                displayName = Get-Prop $s 'DisplayName' ''
                state       = Get-Prop $s 'State' ''
                exitCode    = Get-Prop $s 'ExitCode' 0
            }
        }
    } catch {}

    if ($startupItems.Count -ge 18) {
        Add-Finding -Prefix 'STP' -Section $secName -Severity 'warning' -Title "High startup item count ($($startupItems.Count) entries)" `
            -Summary 'Many startup entries can slow down sign-in times and consume background RAM/CPU.' `
            -Evidence @("Startup entries: $($startupItems.Count)") `
            -RecommendedFix 'Open Task Manager > Startup apps and disable non-essential auto-launchers.'
    } elseif ($startupItems.Count -le 10) {
        Add-Finding -Prefix 'STP' -Section $secName -Severity 'pass' -Title "Lean startup profile ($($startupItems.Count) items)" `
            -Summary 'Startup entry count is modest.'
    }

    if ($stoppedAuto.Count -gt 0) {
        $failedAuto = @($stoppedAuto | Where-Object { $_.exitCode -ne 0 })
        if ($failedAuto.Count -gt 0) {
            Add-Finding -Prefix 'STP' -Section $secName -Severity 'warning' -Title "$($failedAuto.Count) auto-start service(s) stopped with non-zero exit code" `
                -Summary 'One or more Automatic services failed to stay running.' `
                -Evidence @($failedAuto | Select-Object -First 6 | ForEach-Object { "$($_.name) ($($_.displayName)) ExitCode=$($_.exitCode)" }) `
                -RecommendedFix 'Inspect Event Viewer (System log) for Service Control Manager errors referencing these services.'
        }
    }

    [PSCustomObject][ordered]@{
        startupItems        = $startupItems
        startupCount        = $startupItems.Count
        nonMicrosoftTasks   = $nonMsTasks
        nonMsTaskCount      = $nonMsTasks.Count
        stoppedAutoServices = @($stoppedAuto | Select-Object -First 20)
    }
}
#endregion

#region Section 8: Security Posture
Measure-AuditSection -Key 'security' -Title 'Security Posture' -Body {
    $secName = 'Security Posture'

    # Microsoft Defender
    $defender = [PSCustomObject][ordered]@{
        available          = $false
        antivirusEnabled   = $null
        realTimeEnabled    = $null
        tamperProtected    = $null
        signatureAgeDays   = $null
        quickScanAgeDays   = $null
        engineVersion      = $null
        thirdPartyAvCount  = 0
        thirdPartyAvNames  = @()
    }
    try {
        $avProducts = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction SilentlyContinue)
        $otherAv = @($avProducts | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' })
        $defender.thirdPartyAvCount = $otherAv.Count
        $defender.thirdPartyAvNames = @($otherAv | ForEach-Object { $_.displayName })
    } catch {}

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $defender.available        = $true
        $defender.antivirusEnabled = [bool](Get-Prop $mp 'AntivirusEnabled' $false)
        $defender.realTimeEnabled  = [bool](Get-Prop $mp 'RealTimeProtectionEnabled' $false)
        $defender.tamperProtected  = Get-Prop $mp 'IsTamperProtected' $null
        $defender.signatureAgeDays = Get-Prop $mp 'AntivirusSignatureAge' $null
        $defender.quickScanAgeDays = Get-Prop $mp 'QuickScanAge' $null
        $defender.engineVersion    = Get-Prop $mp 'AMEngineVersion' $null

        if (-not $defender.realTimeEnabled -and $defender.thirdPartyAvCount -eq 0) {
            Add-Finding -Prefix 'SEC' -Section $secName -Severity 'critical' -Title 'Microsoft Defender real-time protection is OFF' `
                -Summary 'No third-party antivirus was detected and Defender real-time protection is disabled.' `
                -Evidence @("RealTimeProtectionEnabled: False", "Third-party AV count: 0") `
                -RecommendedFix 'Open Windows Security > Virus & threat protection and re-enable Real-time protection.'
        } elseif ($defender.realTimeEnabled) {
            if ($null -ne $defender.signatureAgeDays -and $defender.signatureAgeDays -gt 7) {
                Add-Finding -Prefix 'SEC' -Section $secName -Severity 'warning' -Title "Defender definitions are $($defender.signatureAgeDays) days old" `
                    -Summary 'Antivirus signatures have not updated in over a week.' `
                    -Evidence @("AntivirusSignatureAge: $($defender.signatureAgeDays) days") `
                    -RecommendedFix 'Open Windows Security > Virus & threat protection > Check for updates.'
            } else {
                Add-Finding -Prefix 'SEC' -Section $secName -Severity 'pass' -Title 'Defender real-time protection active & up to date' `
                    -Summary "Signatures are $($defender.signatureAgeDays) day(s) old."
            }
        }
        if ($defender.tamperProtected -eq $false -and $defender.realTimeEnabled) {
            Add-Finding -Prefix 'SEC' -Section $secName -Severity 'info' -Title 'Defender Tamper Protection is disabled' `
                -Summary 'Tamper Protection helps prevent unauthorized apps from altering security settings.' `
                -RecommendedFix 'Consider enabling Tamper Protection in Windows Security > Virus & threat protection settings.'
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Get-MpComputerStatus unavailable (may be disabled, managed, or replaced by third-party AV).'
    }

    # Windows Firewall
    $fwProfiles = @()
    try {
        foreach ($fp in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            $enabled = [bool]$fp.Enabled
            $fwProfiles += [PSCustomObject][ordered]@{
                name              = $fp.Name
                enabled           = $enabled
                defaultInbound    = [string]$fp.DefaultInboundAction
                defaultOutbound   = [string]$fp.DefaultOutboundAction
            }
            if (-not $enabled) {
                Add-Finding -Prefix 'SEC' -Section $secName -Severity 'critical' -Title "Windows Firewall profile '$($fp.Name)' is disabled" `
                    -Summary "Inbound network filtering is off for the $($fp.Name) profile." `
                    -Evidence @("Profile: $($fp.Name)", "Enabled: False") `
                    -RecommendedFix 'Enable the firewall profile in Windows Security > Firewall & network protection (unless managed by a third-party firewall).'
            }
        }
        if ($fwProfiles.Count -gt 0 -and @($fwProfiles | Where-Object { -not $_.enabled }).Count -eq 0) {
            Add-Finding -Prefix 'SEC' -Section $secName -Severity 'pass' -Title 'All Windows Firewall profiles enabled' `
                -Summary 'Domain, Private, and Public firewall profiles are active.'
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Could not query Windows Firewall profiles.'
    }

    # UAC
    $uacKey = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    $uacEnabled = ($null -ne $uacKey -and [int](Get-Prop $uacKey 'EnableLUA' 0) -eq 1)
    if (-not $uacEnabled) {
        Add-Finding -Prefix 'SEC' -Section $secName -Severity 'critical' -Title 'User Account Control (UAC) is disabled' `
            -Summary 'Disabling UAC allows apps to silently elevate or weakens process isolation.' `
            -RecommendedFix 'Re-enable UAC in Control Panel > Change User Account Control settings.'
    }

    # Secure Boot
    $secureBoot = 'Unknown'
    try {
        $sb = Confirm-SecureBootUEFI -ErrorAction Stop
        $secureBoot = if ($sb) { 'Enabled' } else { 'Disabled' }
        if (-not $sb) {
            Add-Finding -Prefix 'SEC' -Section $secName -Severity 'warning' -Title 'Secure Boot is disabled' `
                -Summary 'UEFI Secure Boot helps block unsigned bootloaders and rootkits.' `
                -RecommendedFix 'Consider enabling Secure Boot in UEFI/BIOS if your OS and dual-boot setup support it.'
        }
    } catch {
        $secureBoot = if (-not $Script:IsAdmin) { 'Unknown (requires Admin)' } else { 'Unsupported / Legacy BIOS' }
        Add-Limitation -Section $secName -Reason "Secure Boot status: $secureBoot."
    }

    # TPM
    $tpmInfo = [PSCustomObject][ordered]@{ status = 'Unknown'; present = $null; ready = $null; enabled = $null }
    try {
        $t = Get-Tpm -ErrorAction Stop
        $tpmInfo.present = [bool]$t.TpmPresent
        $tpmInfo.ready   = [bool]$t.TpmReady
        $tpmInfo.enabled = [bool]$t.TpmEnabled
        $tpmInfo.status  = if ($t.TpmReady) { 'Ready' } elseif ($t.TpmPresent) { 'Present (Not Ready)' } else { 'Not Present' }
    } catch {
        $tpmInfo.status = if (-not $Script:IsAdmin) { 'Unknown (requires Admin)' } else { 'Unavailable' }
    }

    # BitLocker / Device Encryption
    $bitlocker = @()
    $blAvailable = $false
    try {
        $blvs = @(Get-BitLockerVolume -ErrorAction Stop)
        $blAvailable = $true
        foreach ($bv in $blvs) {
            $bitlocker += [PSCustomObject][ordered]@{
                mountPoint       = $bv.MountPoint
                protectionStatus = [string]$bv.ProtectionStatus
                volumeStatus     = [string]$bv.VolumeStatus
                encryptionPct    = $bv.EncryptionPercentage
                encryptionMethod = [string]$bv.EncryptionMethod
            }
            if ($bv.MountPoint -eq $env:SystemDrive -and [string]$bv.ProtectionStatus -ne 'On') {
                Add-Finding -Prefix 'SEC' -Section $secName -Severity 'warning' -Title "OS drive ($($bv.MountPoint)) BitLocker protection is not On" `
                    -Summary "System volume reports ProtectionStatus=$($bv.ProtectionStatus)." `
                    -Evidence @("Volume: $($bv.MountPoint)", "Status: $($bv.VolumeStatus)") `
                    -RecommendedFix 'For laptops or portable PCs, consider enabling BitLocker/Device Encryption (safely back up your recovery key first!).'
            }
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'BitLocker status could not be queried (requires Admin on most systems or Windows Home edition).'
    }

    # SMBv1
    $smb1Enabled = $null
    try {
        $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop
        $smb1Enabled = [bool]$smbCfg.EnableSMB1Protocol
        if ($smb1Enabled) {
            Add-Finding -Prefix 'SEC' -Section $secName -Severity 'critical' -Title 'SMBv1 legacy protocol is enabled' `
                -Summary 'SMBv1 is deprecated and exposed to severe ransomware/worm vulnerabilities.' `
                -RecommendedFix 'Unless strictly required by legacy hardware/NAS, disable SMBv1 via Windows Features.'
        }
    } catch {}

    # RDP
    $rdpKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -ErrorAction SilentlyContinue
    $rdpEnabled = ($null -ne $rdpKey -and [int]$rdpKey.fDenyTSConnections -eq 0)
    if ($rdpEnabled) {
        Add-Finding -Prefix 'SEC' -Section $secName -Severity 'info' -Title 'Remote Desktop (RDP) is enabled' `
            -Summary 'Incoming Remote Desktop connections are permitted by system configuration.' `
            -RecommendedFix 'Confirm RDP is required, keep Network Level Authentication (NLA) enabled, and never expose port 3389 directly to the internet.'
    }

    # HVCI / Memory Integrity
    $hvciKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue
    $hvciEnabled = if ($null -ne $hvciKey -and $null -ne $hvciKey.Enabled) { [int]$hvciKey.Enabled -eq 1 } else { $null }

    # Local Admins count (names NOT exported for privacy)
    $localAdminCount = $null
    try {
        $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop)
        $localAdminCount = $admins.Count
        if ($localAdminCount -ge 4) {
            Add-Finding -Prefix 'SEC' -Section $secName -Severity 'info' -Title "Multiple local Administrator accounts ($localAdminCount)" `
                -Summary 'Verify all accounts in the local Administrators group are expected and actively used.'
        }
    } catch {}

    [PSCustomObject][ordered]@{
        defender          = $defender
        firewallProfiles  = $fwProfiles
        uacEnabled        = $uacEnabled
        secureBoot        = $secureBoot
        tpm               = $tpmInfo
        bitlockerAvailable = $blAvailable
        bitlockerVolumes  = $bitlocker
        smbv1Enabled      = $smb1Enabled
        rdpEnabled        = $rdpEnabled
        hvciMemoryIntegrity = $hvciEnabled
        localAdminCount   = $localAdminCount
    }
}
#endregion

#region Section 9: Network Health & Connectivity
Measure-AuditSection -Key 'network' -Title 'Network & Connectivity' -Body {
    $secName = 'Network Health'
    $adapters = @()
    try {
        $statsMap = @{}
        foreach ($st in @(Get-NetAdapterStatistics -ErrorAction SilentlyContinue)) {
            $statsMap[$st.Name] = $st
        }
        $ipMap = @{}
        foreach ($ipc in @(Get-NetIPConfiguration -ErrorAction SilentlyContinue)) {
            $ipMap[$ipc.InterfaceAlias] = $ipc
        }

        foreach ($na in @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -or -not $_.Virtual })) {
            $st = $statsMap[$na.Name]
            $ipc = $ipMap[$na.Name]
            $ips = @()
            $dnsList = @()
            $hasGateway = $false
            if ($ipc) {
                foreach ($a in @($ipc.IPv4Address)) { $ips += (Protect-IpAddress $a.IPAddress) }
                foreach ($a in @($ipc.IPv6Address)) { if ($a.IPAddress -notmatch '^fe80') { $ips += (Protect-IpAddress $a.IPAddress) } }
                $hasGateway = ($null -ne $ipc.IPv4DefaultGateway -or $null -ne $ipc.IPv6DefaultGateway)
                if ($ipc.DNSServer) {
                    $dnsList = @($ipc.DNSServer.ServerAddresses | Select-Object -First 4 | ForEach-Object { Protect-IpAddress $_ })
                }
            }
            $rxErr = if ($st) { [int64](Get-Prop $st 'ReceivedPacketErrors' 0) } else { 0 }
            $txErr = if ($st) { [int64](Get-Prop $st 'OutboundPacketErrors' 0) } else { 0 }
            $rxDrop = if ($st) { [int64](Get-Prop $st 'ReceivedDiscardedPackets' 0) } else { 0 }

            $adapters += [PSCustomObject][ordered]@{
                name        = $na.Name
                description = $na.InterfaceDescription
                status      = [string]$na.Status
                linkSpeed   = [string]$na.LinkSpeed
                mediaType   = [string]$na.MediaType
                macAddress  = if ($Script:RedactIds -and $na.MacAddress) { Get-TokenPlaceholder -Category 'MAC' -RawValue $na.MacAddress } else { $na.MacAddress }
                virtual     = [bool]$na.Virtual
                hasGateway  = $hasGateway
                ips         = $ips
                dnsServers  = $dnsList
                driverDate  = if ($na.DriverDate) { [string]$na.DriverDate } else { $null }
                rxErrors    = $rxErr
                txErrors    = $txErr
                rxDiscards  = $rxDrop
            }

            if (($rxErr + $txErr) -gt 100 -and $na.Status -eq 'Up') {
                Add-Finding -Prefix 'NET' -Section $secName -Severity 'warning' -Title "Elevated packet errors on $($na.Name)" `
                    -Summary "Adapter reports $rxErr receive and $txErr transmit packet errors." `
                    -Evidence @("RxErrors: $rxErr", "TxErrors: $txErr", "RxDiscards: $rxDrop") `
                    -RecommendedFix 'Check Ethernet cable/port, Wi-Fi interference, or update the network adapter driver.'
            }
        }
    } catch {
        Add-Limitation -Section $secName -Reason 'Could not query Get-NetAdapter network interfaces.'
    }

    # Wi-Fi signal/link metrics (NEVER query saved passwords or key=clear!)
    $wifi = $null
    $wlanRes = Invoke-FastCommand -FilePath 'netsh.exe' -Arguments 'wlan show interfaces' -TimeoutSeconds 6
    if ($wlanRes.Success -and $wlanRes.StdOut -and $wlanRes.StdOut -notmatch 'no wireless interface') {
        $txt = $wlanRes.StdOut
        $state = if ($txt -match '(?m)^\s*State\s*:\s*(.+)$') { $Matches[1].Trim() } else { 'Unknown' }
        $signal = if ($txt -match '(?m)^\s*Signal\s*:\s*(\d+)%') { [int]$Matches[1] } else { $null }
        $radio  = if ($txt -match '(?m)^\s*Radio type\s*:\s*(.+)$') { $Matches[1].Trim() } else { $null }
        $band   = if ($txt -match '(?m)^\s*Band\s*:\s*(.+)$') { $Matches[1].Trim() } else { $null }
        $chan   = if ($txt -match '(?m)^\s*Channel\s*:\s*(\d+)') { [int]$Matches[1] } else { $null }
        $rxRate = if ($txt -match '(?m)^\s*Receive rate \(Mbps\)\s*:\s*([\d.]+)') { [double]$Matches[1] } else { $null }
        $txRate = if ($txt -match '(?m)^\s*Transmit rate \(Mbps\)\s*:\s*([\d.]+)') { [double]$Matches[1] } else { $null }
        $rawSsid  = if ($txt -match '(?m)^\s*SSID\s*:\s*(.+)$') { $Matches[1].Trim() } else { $null }
        $rawBssid = if ($txt -match '(?m)^\s*(?:AP )?BSSID\s*:\s*(.+)$') { $Matches[1].Trim() } else { $null }
        $wifi = [PSCustomObject][ordered]@{
            state       = $state
            ssid        = if ($rawSsid) { if ($Script:RedactIds) { Get-TokenPlaceholder -Category 'SSID' -RawValue $rawSsid } else { $rawSsid } } else { $null }
            bssid       = if ($rawBssid) { if ($Script:RedactIds) { Get-TokenPlaceholder -Category 'BSSID' -RawValue $rawBssid } else { $rawBssid } } else { $null }
            radioType   = $radio
            band        = $band
            channel     = $chan
            signalPct   = $signal
            rxRateMbps  = $rxRate
            txRateMbps  = $txRate
        }
        if ($null -ne $signal -and $signal -lt 45 -and $state -eq 'connected') {
            Add-Finding -Prefix 'NET' -Section $secName -Severity 'warning' -Title "Weak Wi-Fi signal ($signal%)" `
                -Summary 'Low wireless signal strength can cause packet loss, latency spikes, and dropouts.' `
                -Evidence @("Signal: $signal%", "Band: $band", "Rx/Tx: $rxRate / $txRate Mbps") `
                -RecommendedFix 'Move closer to the access point, switch between 2.4 GHz and 5 GHz, or use Ethernet for stability.'
        }
    }

    # Proxy configuration (read-only, redact credentials)
    $winhttpProxy = Invoke-FastCommand -FilePath 'netsh.exe' -Arguments 'winhttp show proxy' -TimeoutSeconds 5
    $inetSettings = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    $userProxyEnabled = ($null -ne $inetSettings -and [int](Get-Prop $inetSettings 'ProxyEnable' 0) -eq 1)

    # Hosts file custom entries count (do not dump hostnames for privacy)
    $hostsCustomCount = 0
    $hostsPath = Join-Path $env:WINDIR 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hostsPath) {
        try {
            $hostsCustomCount = @(Get-Content -LiteralPath $hostsPath -ErrorAction Stop | Where-Object { $_ -match '^\s*[^#\s]' }).Count
        } catch {}
    }

    # Listening TCP ports count & notable dev ports
    $listeningCount = 0
    $notablePorts = @()
    try {
        $conns = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        $listeningCount = $conns.Count
        $interesting = @(22, 80, 443, 1433, 2375, 2376, 3000, 3306, 3389, 5000, 5173, 5432, 6379, 8000, 8080, 27017)
        $notablePorts = @($conns | Where-Object { $interesting -contains [int]$_.LocalPort } |
            Sort-Object LocalPort -Unique | ForEach-Object {
                [PSCustomObject][ordered]@{
                    port    = $_.LocalPort
                    bind    = if ($_.LocalAddress -in @('0.0.0.0','::')) { 'All interfaces' } else { 'Loopback/Specific' }
                    exposed = ($_.LocalAddress -in @('0.0.0.0','::'))
                }
            })
        $dockerExposed = @($notablePorts | Where-Object { $_.port -eq 2375 -and $_.exposed })
        if ($dockerExposed.Count -gt 0) {
            Add-Finding -Prefix 'NET' -Section $secName -Severity 'critical' -Title 'Unencrypted Docker TCP port 2375 exposed on all interfaces' `
                -Summary 'Port 2375 grants unauthenticated remote root-equivalent access to Docker daemon.' `
                -RecommendedFix 'Disable "Expose daemon on tcp://localhost:2375 without TLS" in Docker Desktop settings.'
        }
    } catch {}

    # Read-only DNS & HTTPS reachability probe
    $probe = [PSCustomObject][ordered]@{ skipped = [bool]$SkipNetworkProbe; dnsOk = $null; dnsLatencyMs = $null; httpsPort443Ok = $null }
    if (-not $SkipNetworkProbe) {
        try {
            $swDns = [System.Diagnostics.Stopwatch]::StartNew()
            $dnsRes = Resolve-DnsName -Name 'www.microsoft.com' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
            $swDns.Stop()
            $probe.dnsOk = ($null -ne $dnsRes)
            $probe.dnsLatencyMs = [int]$swDns.ElapsedMilliseconds
        } catch {
            $probe.dnsOk = $false
            Add-Finding -Prefix 'NET' -Section $secName -Severity 'warning' -Title 'DNS resolution check failed for www.microsoft.com' `
                -Summary 'The system could not resolve a standard public domain during the audit.' `
                -RecommendedFix 'Check internet connection, VPN/proxy settings, or DNS server configuration.'
        }
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ar = $tcp.BeginConnect('www.microsoft.com', 443, $null, $null)
            $ok = $ar.AsyncWaitHandle.WaitOne(2500, $false)
            if ($ok -and $tcp.Connected) { $probe.httpsPort443Ok = $true } else { $probe.httpsPort443Ok = $false }
            $tcp.Close()
        } catch { $probe.httpsPort443Ok = $false }

        if ($probe.dnsOk -eq $true -and $probe.httpsPort443Ok -eq $true) {
            Add-Finding -Prefix 'NET' -Section $secName -Severity 'pass' -Title "DNS & outbound HTTPS connectivity OK ($($probe.dnsLatencyMs) ms)" `
                -Summary 'Name resolution and TCP port 443 reachability succeeded.'
        }
    } else {
        Add-Limitation -Section $secName -Reason 'Network DNS/TCP probe skipped by -SkipNetworkProbe.'
    }

    [PSCustomObject][ordered]@{
        adapters          = $adapters
        wifi              = $wifi
        winHttpProxy      = Protect-IdentifierText ($winhttpProxy.StdOut -replace '\r?\n', ' ')
        userProxyEnabled  = $userProxyEnabled
        hostsCustomCount  = $hostsCustomCount
        listeningTcpCount = $listeningCount
        notableOpenPorts  = $notablePorts
        connectivityProbe = $probe
    }
}
#endregion

#region Section 10: Battery & Power Health
Measure-AuditSection -Key 'battery' -Title 'Battery & Power Health' -Body {
    $secName = 'Battery & Power'
    $batteries = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue)
    $hasBattery = ($batteries.Count -gt 0)

    # Power plan & sleep capabilities
    $planOut = Invoke-FastCommand -FilePath 'powercfg.exe' -Arguments '/getactivescheme' -TimeoutSeconds 5
    $activePlan = if ($planOut.Success) { Protect-IdentifierText $planOut.StdOut -SkipIpRedaction } else { 'Unknown' }

    $fastStartKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -ErrorAction SilentlyContinue
    $fastStartup = if ($null -ne $fastStartKey) { [int]$fastStartKey.HiberbootEnabled -eq 1 } else { $null }

    $sleepOut = Invoke-FastCommand -FilePath 'powercfg.exe' -Arguments '/availablesleepstates' -TimeoutSeconds 5
    $sleepStates = if ($sleepOut.Success) {
        @($sleepOut.StdOut -split "`r?`n" | Where-Object { $_ -match '^\s*(Standby|Hibernate|Hybrid Sleep|Fast Startup)' } | ForEach-Object { $_.Trim() })
    } else { @() }

    if (-not $hasBattery) {
        Add-Finding -Prefix 'BAT' -Section $secName -Severity 'info' -Title 'No battery detected (desktop or AC-only system)' `
            -Summary 'Win32_Battery returned no installed battery.'
        return [PSCustomObject][ordered]@{
            present          = $false
            activePowerPlan  = $activePlan
            fastStartup      = $fastStartup
            sleepStates      = $sleepStates
            batteries        = @()
        }
    }

    # Try powercfg /batteryreport /xml (writes one temp XML inside OutputDir, parsed and immediately removed)
    $reportBatteries = @()
    $xmlSource = $false
    if (-not $SkipPowerCfgReport) {
        $tmpXml = Join-Path $OutputDir '.batteryreport.tmp.xml'
        try {
            $pcfg = Invoke-FastCommand -FilePath 'powercfg.exe' -Arguments "/batteryreport /xml /output `"$tmpXml`"" -TimeoutSeconds 15
            if ($pcfg.Success -and (Test-Path -LiteralPath $tmpXml)) {
                [xml]$bx = Get-Content -LiteralPath $tmpXml -Raw -ErrorAction Stop
                $nsMgr = New-Object System.Xml.XmlNamespaceManager($bx.NameTable)
                $nsMgr.AddNamespace('b', 'http://schemas.microsoft.com/battery/2012')
                $nodes = $bx.SelectNodes('//b:Batteries/b:Battery', $nsMgr)
                foreach ($n in $nodes) {
                    $dc = Get-SafeNumber ($n.SelectSingleNode('b:DesignCapacity', $nsMgr).InnerText) 0 0
                    $fc = Get-SafeNumber ($n.SelectSingleNode('b:FullChargeCapacity', $nsMgr).InnerText) 0 0
                    $cc = $null
                    $ccNode = $n.SelectSingleNode('b:CycleCount', $nsMgr)
                    if ($ccNode -and $ccNode.InnerText -match '^\d+$') { $cc = [int]$ccNode.InnerText }
                    $wearPct = if ($dc -gt 0 -and $fc -gt 0) {
                        [Math]::Max(0, [Math]::Round((1 - ($fc / $dc)) * 100, 1))
                    } else { $null }
                    $healthPct = if ($dc -gt 0 -and $fc -gt 0) {
                        [Math]::Min(100, [Math]::Round(($fc / $dc) * 100, 1))
                    } else { $null }
                    $reportBatteries += [PSCustomObject][ordered]@{
                        id                   = $n.SelectSingleNode('b:Id', $nsMgr).InnerText
                        manufacturer         = $n.SelectSingleNode('b:Manufacturer', $nsMgr).InnerText
                        chemistry            = $n.SelectSingleNode('b:Chemistry', $nsMgr).InnerText
                        designCapacityMWh    = $dc
                        fullChargeCapacityMWh = $fc
                        cycleCount           = $cc
                        healthPercent        = $healthPct
                        wearPercent          = $wearPct
                        source               = 'powercfg'
                    }
                    $xmlSource = $true
                }
            }
        } catch {
            Add-Limitation -Section $secName -Reason 'powercfg /batteryreport XML could not be parsed; falling back to WMI battery status.'
        } finally {
            if (Test-Path -LiteralPath $tmpXml) {
                Remove-Item -LiteralPath $tmpXml -Force -ErrorAction SilentlyContinue
            }
        }
    }

    # Merge WMI live charge info
    $batOut = @()
    $idx = 0
    foreach ($wb in $batteries) {
        $livePct = Get-Prop $wb 'EstimatedChargeRemaining' $null
        $bStatus = switch ([int](Get-Prop $wb 'BatteryStatus' 0)) {
            1{'Discharging'} 2{'AC Connected / Charging or Full'} 3{'Fully Charged'} 4{'Low'} 5{'Critical'} 6{'Charging'} 7{'Charging (High)'} 8{'Charging (Low)'} 9{'Charging (Critical)'} default{'Other'}
        }
        $rep = if ($idx -lt $reportBatteries.Count) { $reportBatteries[$idx] } else { $null }
        $wearPct = if ($rep) { $rep.wearPercent } else { $null }
        $healthPct = if ($rep) { $rep.healthPercent } else { $null }

        $batObj = [PSCustomObject][ordered]@{
            name                  = Get-Prop $wb 'Name' "Battery $($idx + 1)"
            manufacturer          = if ($rep) { $rep.manufacturer } else { $null }
            chemistry             = if ($rep) { $rep.chemistry } else { [string](Get-Prop $wb 'Chemistry' 'Unknown') }
            status                = $bStatus
            chargePercent         = $livePct
            designCapacityMWh     = if ($rep) { $rep.designCapacityMWh } else { $null }
            fullChargeCapacityMWh = if ($rep) { $rep.fullChargeCapacityMWh } else { $null }
            cycleCount            = if ($rep) { $rep.cycleCount } else { $null }
            healthPercent         = $healthPct
            wearPercent           = $wearPct
            source                = if ($xmlSource) { 'powercfg+WMI' } else { 'Win32_Battery' }
        }
        $batOut += $batObj

        if ($null -ne $wearPct) {
            if ($wearPct -ge 35) {
                Add-Finding -Prefix 'BAT' -Section $secName -Severity 'critical' -Title "Severe battery wear detected ($wearPct% degraded)" `
                    -Summary "Battery retains only $healthPct% of its original design capacity." `
                    -Evidence @("Design: $($batObj.designCapacityMWh) mWh", "Full Charge: $($batObj.fullChargeCapacityMWh) mWh", "Cycle Count: $($batObj.cycleCount)") `
                    -RecommendedFix 'Consider battery replacement if unplugged runtime is unsatisfactory or the battery swells/powers off abruptly.'
            } elseif ($wearPct -ge 20) {
                Add-Finding -Prefix 'BAT' -Section $secName -Severity 'warning' -Title "Moderate battery wear ($wearPct% degraded)" `
                    -Summary "Battery retains $healthPct% of its original design capacity." `
                    -Evidence @("Design: $($batObj.designCapacityMWh) mWh", "Full Charge: $($batObj.fullChargeCapacityMWh) mWh", "Cycle Count: $($batObj.cycleCount)") `
                    -RecommendedFix 'Using OEM battery charge limit features (e.g., 80% cap when docked) helps slow further wear.'
            } else {
                Add-Finding -Prefix 'BAT' -Section $secName -Severity 'pass' -Title "Good battery health ($healthPct% capacity retained)" `
                    -Summary "Battery wear is only $wearPct%." `
                    -Evidence @("Design: $($batObj.designCapacityMWh) mWh", "Full Charge: $($batObj.fullChargeCapacityMWh) mWh", "Cycles: $($batObj.cycleCount)")
            }
        } elseif (-not $xmlSource) {
            Add-Limitation -Section $secName -Reason 'Battery design/full-charge capacity wear stats were unavailable without powercfg /batteryreport.'
        }
        $idx++
    }

    [PSCustomObject][ordered]@{
        present         = $true
        activePowerPlan = $activePlan
        fastStartup     = $fastStartup
        sleepStates     = $sleepStates
        batteries       = $batOut
    }
}
#endregion

#region Section 11: Docker & Container Environment
if (-not $SkipDevTools) {
Measure-AuditSection -Key 'docker' -Title 'Docker & Containers' -Body {
    $secName = 'Docker & Containers'
    $dockerPath = Find-ToolPath 'docker'
    $dockerDesktopExe = @(
        (Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Docker\Docker\Docker Desktop.exe')
    ) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

    if (-not $dockerPath -and -not $dockerDesktopExe) {
        return [PSCustomObject][ordered]@{ installed = $false; status = 'Not Installed' }
    }

    $clientVersion = $null
    $daemonRunning = $false
    $serverInfo = $null
    $diskUsage = $null
    if ($dockerPath) {
        $dv = Invoke-FastCommand -FilePath $dockerPath -Arguments '--version' -TimeoutSeconds 8
        if ($dv.Success) { $clientVersion = $dv.StdOut }

        $di = Invoke-FastCommand -FilePath $dockerPath -Arguments 'info --format "{{json .}}"' -TimeoutSeconds 12
        if ($di.Success -and $di.StdOut -match '^\{') {
            $daemonRunning = $true
            try {
                $dj = $di.StdOut | ConvertFrom-Json
                $serverInfo = [PSCustomObject][ordered]@{
                    serverVersion     = Get-Prop $dj 'ServerVersion' $null
                    driver            = Get-Prop $dj 'Driver' $null
                    operatingSystem   = Get-Prop $dj 'OperatingSystem' $null
                    cpus              = Get-Prop $dj 'NCPU' $null
                    memTotalGB        = [Math]::Round([double](Get-Prop $dj 'MemTotal' 0) / 1GB, 2)
                    containersTotal   = Get-Prop $dj 'Containers' 0
                    containersRunning = Get-Prop $dj 'ContainersRunning' 0
                    containersStopped = Get-Prop $dj 'ContainersStopped' 0
                    images            = Get-Prop $dj 'Images' 0
                }
            } catch {}

            # Read-only disk usage
            $df = Invoke-FastCommand -FilePath $dockerPath -Arguments 'system df --format "{{json .}}"' -TimeoutSeconds 15
            if ($df.Success -and $df.StdOut) {
                $diskUsage = @($df.StdOut -split "`r?`n" | Where-Object { $_ -match '^\{' } | ForEach-Object {
                    try {
                        $row = $_ | ConvertFrom-Json
                        [PSCustomObject][ordered]@{
                            type        = $row.Type
                            totalCount  = $row.TotalCount
                            active      = $row.Active
                            size        = $row.Size
                            reclaimable = $row.Reclaimable
                        }
                    } catch {}
                })
            }
        } else {
            Add-Limitation -Section $secName -Reason 'Docker CLI is installed, but the Docker daemon is not running or unreachable.'
            Add-Finding -Prefix 'DCK' -Section $secName -Severity 'info' -Title 'Docker installed but daemon not currently running' `
                -Summary 'Docker Desktop/engine is stopped; container and disk usage stats could not be queried.'
        }
    }

    # Check Docker Desktop VHDX file size (no deletion/modification!)
    $vhdxSizes = @()
    $vhdxCandidates = @(
        (Join-Path $env:LOCALAPPDATA 'Docker\wsl\data\ext4.vhdx'),
        (Join-Path $env:LOCALAPPDATA 'Docker\wsl\disk\docker_data.vhdx'),
        (Join-Path $env:LOCALAPPDATA 'Docker\wsl\main\ext4.vhdx')
    )
    foreach ($vp in $vhdxCandidates) {
        if (Test-Path -LiteralPath $vp) {
            try {
                $fi = Get-Item -LiteralPath $vp -ErrorAction Stop
                $gb = [Math]::Round($fi.Length / 1GB, 2)
                $vhdxSizes += [PSCustomObject][ordered]@{
                    path   = Protect-IdentifierText $vp -SkipIpRedaction
                    sizeGB = $gb
                }
                if ($gb -ge 40) {
                    Add-Finding -Prefix 'DCK' -Section $secName -Severity 'warning' -Title "Large Docker virtual disk ($gb GB)" `
                        -Summary 'Docker WSL2 VHDX file has grown very large (WSL2 disks do not auto-shrink on Windows).' `
                        -Evidence @("File: $(Split-Path $vp -Leaf)", "Size: $gb GB") `
                        -RecommendedFix 'Inspect usage with "docker system df" first; after manually cleaning unused images/volumes, the VHDX can optionally be compacted with Optimize-VHD or diskpart.'
                }
            } catch {}
        }
    }

    $ddRunning = (@(Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue).Count -gt 0)
    if ($daemonRunning) {
        Add-Finding -Prefix 'DCK' -Section $secName -Severity 'pass' -Title "Docker engine running ($($serverInfo.containersRunning) running / $($serverInfo.containersTotal) total)" `
            -Summary "Docker server $($serverInfo.serverVersion) is healthy and responsive."
    }

    [PSCustomObject][ordered]@{
        installed            = $true
        clientVersion        = $clientVersion
        dockerDesktopPresent = [bool]$dockerDesktopExe
        dockerDesktopRunning = $ddRunning
        daemonRunning        = $daemonRunning
        serverInfo           = $serverInfo
        diskUsage            = $diskUsage
        vhdxFiles            = $vhdxSizes
    }
}
#endregion

#region Section 12: WSL (Windows Subsystem for Linux)
Measure-AuditSection -Key 'wsl' -Title 'WSL (Linux Subsystem)' -Body {
    $secName = 'WSL'
    $wslPath = Find-ToolPath 'wsl'
    if (-not $wslPath) {
        return [PSCustomObject][ordered]@{ installed = $false; status = 'Not Installed' }
    }

    $wslVer = Invoke-FastCommand -FilePath $wslPath -Arguments '--version' -TimeoutSeconds 8 -CleanNullBytes
    $wslStatus = Invoke-FastCommand -FilePath $wslPath -Arguments '--status' -TimeoutSeconds 8 -CleanNullBytes
    $wslList = Invoke-FastCommand -FilePath $wslPath -Arguments '--list --verbose' -TimeoutSeconds 10 -CleanNullBytes

    $versionSummary = if ($wslVer.Success -and $wslVer.StdOut) {
        ($wslVer.StdOut -split "`r?`n" | Where-Object { $_ -match '\S' } | Select-Object -First 4) -join ' | '
    } else { $null }

    $distros = @()
    if ($wslList.Success -and $wslList.StdOut) {
        $lines = @($wslList.StdOut -split "`r?`n" | Where-Object { $_ -match '\S' })
        foreach ($line in ($lines | Select-Object -Skip 1)) {
            $isDef = $line.TrimStart().StartsWith('*')
            $clean = ($line.TrimStart('*').Trim()) -replace '\s+', ' '
            if ($clean -match '^(\S+)\s+(\S+)\s+(\d+)$') {
                $dName = $Matches[1]
                $dState = $Matches[2]
                $dVer = [int]$Matches[3]
                $distros += [PSCustomObject][ordered]@{
                    name    = $dName
                    state   = $dState
                    version = $dVer
                    default = $isDef
                }
                if ($dVer -eq 1) {
                    Add-Finding -Prefix 'WSL' -Section $secName -Severity 'info' -Title "WSL1 distribution detected: $dName" `
                        -Summary 'WSL1 uses a translation layer instead of a Linux kernel and has lower compatibility with Docker/modern Linux tools.' `
                        -RecommendedFix "If needed, consider converting to WSL2 (wsl --set-version $dName 2) after confirming virtualization is enabled."
                }
            }
        }
    }

    # Parse safe .wslconfig keys ONLY (never dump arbitrary lines!)
    $wslCfgPath = Join-Path $env:USERPROFILE '.wslconfig'
    $wslCfg = [PSCustomObject][ordered]@{ exists = $false; memory = $null; processors = $null; swap = $null; autoMemoryReclaim = $null; sparseVhd = $null }
    if (Test-Path -LiteralPath $wslCfgPath) {
        $wslCfg.exists = $true
        try {
            $cfgLines = Get-Content -LiteralPath $wslCfgPath -ErrorAction Stop
            foreach ($cl in $cfgLines) {
                if ($cl -match '^\s*(memory|processors|swap|autoMemoryReclaim|sparseVhd)\s*=\s*(.+)$') {
                    $k = $Matches[1].Trim()
                    $v = $Matches[2].Trim()
                    switch ($k.ToLowerInvariant()) {
                        'memory'            { $wslCfg.memory = $v }
                        'processors'        { $wslCfg.processors = $v }
                        'swap'              { $wslCfg.swap = $v }
                        'automemoryreclaim' { $wslCfg.autoMemoryReclaim = $v }
                        'sparsevhd'         { $wslCfg.sparseVhd = $v }
                    }
                }
            }
        } catch {}
    }

    # Check distro vhdx sizes under %LOCALAPPDATA%\Packages
    $distroVhdx = @()
    $pkgRoot = Join-Path $env:LOCALAPPDATA 'Packages'
    if (Test-Path -LiteralPath $pkgRoot) {
        try {
            $found = @(Get-ChildItem -LiteralPath $pkgRoot -Filter 'ext4.vhdx' -Recurse -Depth 3 -ErrorAction SilentlyContinue)
            foreach ($f in $found) {
                $distroVhdx += [PSCustomObject][ordered]@{
                    path   = Protect-IdentifierText $f.FullName -SkipIpRedaction
                    sizeGB = [Math]::Round($f.Length / 1GB, 2)
                }
            }
        } catch {}
    }

    if ($distros.Count -gt 0 -and -not $wslCfg.exists) {
        Add-Finding -Prefix 'WSL' -Section $secName -Severity 'info' -Title 'No .wslconfig resource cap configured' `
            -Summary 'Without a .wslconfig file, WSL2 defaults to consuming up to 50% of host RAM (which can starve Windows during heavy builds).' `
            -RecommendedFix 'Optionally create %USERPROFILE%\.wslconfig with [wsl2] memory=8GB (adjust to your PC) and autoMemoryReclaim=gradual.'
    } elseif ($distros.Count -gt 0) {
        Add-Finding -Prefix 'WSL' -Section $secName -Severity 'pass' -Title "WSL active with $($distros.Count) distro(s)" `
            -Summary "Detected distributions: $(($distros | ForEach-Object { "$($_.name) (v$($_.version))" }) -join ', ')."
    }

    [PSCustomObject][ordered]@{
        installed      = $true
        versionSummary = $versionSummary
        defaultVersion = if ($wslStatus.StdOut -match 'Default Version:\s*(\d+)') { [int]$Matches[1] } else { $null }
        distributions  = $distros
        wslConfig      = $wslCfg
        vhdxFiles      = $distroVhdx
    }
}
#endregion

#region Section 13: Node.js, Python & Developer Environment
Measure-AuditSection -Key 'devEnvironment' -Title 'Node.js, Python & Dev Environment' -Body {
    $secName = 'Developer Environment'

    # --- Node.js ---
    $nodePath = Find-ToolPath 'node'
    $allNodes = @(Get-Command -Name 'node' -All -ErrorAction SilentlyContinue | ForEach-Object { Protect-IdentifierText $_.Source -SkipIpRedaction })
    $nodeVersion = $null
    $npmVersion  = $null
    $pnpmVersion = $null
    $yarnVersion = $null
    $bunVersion  = $null
    $npmGlobals  = @()
    $npmGlobalCount = 0
    if ($nodePath) {
        $nv = Invoke-FastCommand -FilePath $nodePath -Arguments '-v' -TimeoutSeconds 5
        if ($nv.Success) { $nodeVersion = $nv.StdOut }
        $npmP = Find-ToolPath 'npm'
        if ($npmP) {
            $npv = Invoke-FastCommand -FilePath $npmP -Arguments '-v' -TimeoutSeconds 8
            if ($npv.Success) { $npmVersion = $npv.StdOut }
            $ng = Invoke-FastCommand -FilePath $npmP -Arguments 'list -g --depth=0 --json' -TimeoutSeconds 12
            if ($ng.Success -and $ng.StdOut -match '^\{') {
                try {
                    $ngj = $ng.StdOut | ConvertFrom-Json
                    if ($ngj.dependencies) {
                        $props = @($ngj.dependencies.PSObject.Properties)
                        $npmGlobalCount = $props.Count
                        $npmGlobals = @($props | Select-Object -First 25 | ForEach-Object {
                            "$($_.Name)@$(Get-Prop $_.Value 'version' '?')"
                        })
                    }
                } catch {}
            }
        }
        foreach ($pm in @(@('pnpm','pnpmVersion'), @('yarn','yarnVersion'), @('bun','bunVersion'))) {
            $pmP = Find-ToolPath $pm[0]
            if ($pmP) {
                $r = Invoke-FastCommand -FilePath $pmP -Arguments '-v' -TimeoutSeconds 6
                if ($r.Success) { Set-Variable -Name $pm[1] -Value $r.StdOut }
            }
        }
        if ($allNodes.Count -gt 1) {
            Add-Finding -Prefix 'DEV' -Section $secName -Severity 'warning' -Title "Multiple Node.js binaries found on PATH ($($allNodes.Count))" `
                -Summary 'Having multiple node.exe installations on PATH can cause confusing version mismatches.' `
                -Evidence $allNodes `
                -RecommendedFix 'Standardize on one version manager (nvm-windows, fnm, or volta) and remove stale entries from PATH.'
        }
    }
    $nvmPresent  = [bool](Find-ToolPath 'nvm') -or (Test-Path -LiteralPath (Join-Path $env:APPDATA 'nvm'))
    $fnmPresent  = [bool](Find-ToolPath 'fnm')
    $voltaPresent = [bool](Find-ToolPath 'volta')

    # --- Python ---
    $pyCmds = @(Get-Command -Name 'python' -All -ErrorAction SilentlyContinue)
    $pyPaths = @($pyCmds | ForEach-Object { $_.Source })
    $pyStubFirst = ($pyPaths.Count -gt 0 -and $pyPaths[0] -match '\\Microsoft\\WindowsApps\\python\.exe$')
    $pyVersion = $null
    $pipVersion = $null
    $pyLauncherList = @()

    if ($pyCmds.Count -gt 0 -and -not $pyStubFirst) {
        $pv = Invoke-FastCommand -FilePath $pyPaths[0] -Arguments '--version' -TimeoutSeconds 5
        if ($pv.Success) { $pyVersion = $pv.StdOut } elseif ($pv.StdErr) { $pyVersion = $pv.StdErr }
        $pipPath = Find-ToolPath 'pip'
        if ($pipPath) {
            $ppv = Invoke-FastCommand -FilePath $pipPath -Arguments '--version' -TimeoutSeconds 8
            if ($ppv.Success) { $pipVersion = Protect-IdentifierText ($ppv.StdOut -split ' from ')[0] -SkipIpRedaction }
        }
    } elseif ($pyStubFirst) {
        Add-Finding -Prefix 'DEV' -Section $secName -Severity 'warning' -Title 'Python resolves to Microsoft Store alias stub first' `
            -Summary 'WindowsApps\python.exe appears before any real Python installation on PATH.' `
            -Evidence @($pyPaths | ForEach-Object { Protect-IdentifierText $_ -SkipIpRedaction }) `
            -RecommendedFix 'Install Python from python.org/uv/winget, or disable "python.exe" under Settings > Apps > Advanced app settings > App execution aliases.'
    }

    $pyExe = Find-ToolPath 'py'
    if ($pyExe) {
        $pl = Invoke-FastCommand -FilePath $pyExe -Arguments '-0p' -TimeoutSeconds 6
        if ($pl.Success -and $pl.StdOut) {
            $pyLauncherList = @($pl.StdOut -split "`r?`n" | Where-Object { $_ -match '\S' } | ForEach-Object {
                Protect-IdentifierText $_.Trim() -SkipIpRedaction
            })
        }
    }
    $pyManagers = @()
    foreach ($t in @('conda','mamba','uv','poetry','pipenv','pipx')) {
        $tp = Find-ToolPath $t
        if ($tp) {
            $tv = Invoke-FastCommand -FilePath $tp -Arguments '--version' -TimeoutSeconds 6
            $pyManagers += [PSCustomObject][ordered]@{ name = $t; version = if ($tv.Success) { ($tv.StdOut -split "`r?`n")[0] } else { 'Installed' } }
        }
    }

    # --- Other Dev Tools ---
    $otherTools = @()
    $toolSpecs = @(
        @{ name='git';     args='--version' },
        @{ name='pwsh';    args='--version' },
        @{ name='dotnet';  args='--version' },
        @{ name='java';    args='-version' },
        @{ name='go';      args='version' },
        @{ name='rustc';   args='--version' },
        @{ name='cargo';   args='--version' },
        @{ name='winget';  args='--version' },
        @{ name='choco';   args='--version' },
        @{ name='scoop';   args='--version' },
        @{ name='gh';      args='--version' }
    )
    foreach ($spec in $toolSpecs) {
        $tp = Find-ToolPath $spec.name
        if ($tp) {
            $r = Invoke-FastCommand -FilePath $tp -Arguments $spec.args -TimeoutSeconds 6
            $outLine = if ($r.StdOut) { ($r.StdOut -split "`r?`n")[0] } elseif ($r.StdErr) { ($r.StdErr -split "`r?`n")[0] } else { 'Detected' }
            $otherTools += [PSCustomObject][ordered]@{
                name    = $spec.name
                version = Protect-IdentifierText $outLine.Trim() -SkipIpRedaction
            }
        }
    }

    # Safe Git config keys ONLY (never user.email, user.name, credentials, or remote URLs!)
    $gitConfig = $null
    $gitPath = Find-ToolPath 'git'
    if ($gitPath) {
        $gc = [ordered]@{}
        foreach ($gk in @('core.autocrlf','core.longpaths','init.defaultbranch','core.editor','credential.helper')) {
            $gv = Invoke-FastCommand -FilePath $gitPath -Arguments "config --global --get $gk" -TimeoutSeconds 4
            $gc[$gk] = if ($gv.Success -and $gv.StdOut) { Protect-IdentifierText $gv.StdOut -SkipIpRedaction } else { $null }
        }
        $gitConfig = [PSCustomObject]$gc
    }

    # --- PATH Hygiene ---
    $userPathRaw = [string][Environment]::GetEnvironmentVariable('Path', 'User')
    $machPathRaw = [string][Environment]::GetEnvironmentVariable('Path', 'Machine')
    $userPathLen = $userPathRaw.Length
    $machPathLen = $machPathRaw.Length
    $allEntries  = @(($machPathRaw + ';' + $userPathRaw) -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
    $normSeen = @{}
    $dupCount = 0
    $missingEntries = @()
    foreach ($pe in $allEntries) {
        $k = $pe.TrimEnd('\').ToLowerInvariant()
        if ($normSeen.ContainsKey($k)) { $dupCount++ } else { $normSeen[$k] = $true }
        try {
            $expanded = [Environment]::ExpandEnvironmentVariables($pe)
            if (-not (Test-Path -LiteralPath $expanded -ErrorAction SilentlyContinue)) {
                $missingEntries += (Protect-IdentifierText $pe -SkipIpRedaction)
            }
        } catch {}
    }

    if ($userPathLen -gt 1800 -or $machPathLen -gt 1800) {
        Add-Finding -Prefix 'DEV' -Section $secName -Severity 'warning' -Title 'PATH environment variable approaching Windows limit' `
            -Summary "User PATH length=$userPathLen chars, Machine PATH length=$machPathLen chars." `
            -RecommendedFix 'Remove duplicate or stale PATH entries to prevent truncation by legacy installers/shells.'
    }
    if ($missingEntries.Count -ge 5) {
        Add-Finding -Prefix 'DEV' -Section $secName -Severity 'info' -Title "$($missingEntries.Count) stale/missing directories found on PATH" `
            -Summary 'Entries pointing to deleted folders slow down command resolution slightly.' `
            -Evidence @($missingEntries | Select-Object -First 8) `
            -RecommendedFix 'Review System Properties > Environment Variables > Path and prune removed tools.'
    }

    # Long paths & Developer Mode
    $lpKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -ErrorAction SilentlyContinue
    $longPathsEnabled = ($null -ne $lpKey -and [int]$lpKey.LongPathsEnabled -eq 1)
    $dmKey = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -Name 'AllowDevelopmentWithoutDevLicense' -ErrorAction SilentlyContinue
    $devModeEnabled = ($null -ne $dmKey -and [int]$dmKey.AllowDevelopmentWithoutDevLicense -eq 1)

    if (-not $longPathsEnabled -and ($nodePath -or $pyCmds.Count -gt 0)) {
        Add-Finding -Prefix 'DEV' -Section $secName -Severity 'info' -Title 'Windows Win32 Long Paths (LongPathsEnabled) is disabled' `
            -Summary 'Deep node_modules or Python venv paths exceeding 260 characters can fail in older tools.' `
            -RecommendedFix 'Consider enabling LongPathsEnabled in Group Policy/registry if you hit path-length errors.'
    }

    # Presence-only check for sensitive env vars (NEVER read or export values!)
    $sensitiveEnvKeys = @()
    foreach ($ev in (Get-ChildItem Env: -ErrorAction SilentlyContinue)) {
        if ($ev.Name -match '(?i)(TOKEN|SECRET|API[_-]?KEY|PASSWORD|PASSWD|PRIVATE[_-]?KEY|AWS_SECRET|OPENAI|ANTHROPIC|GITHUB_TOKEN|NPM_TOKEN|CONN.*STR)') {
            $sensitiveEnvKeys += $ev.Name
        }
    }

    # Bounded dev cache sizes (read-only)
    $caches = @()
    $cacheTargets = @(
        @{ label='npm cache';   path=(Join-Path $env:LOCALAPPDATA 'npm-cache') },
        @{ label='pip cache';   path=(Join-Path $env:LOCALAPPDATA 'pip\Cache') },
        @{ label='uv cache';    path=(Join-Path $env:LOCALAPPDATA 'uv\cache') },
        @{ label='NuGet cache'; path=(Join-Path $env:USERPROFILE '.nuget\packages') },
        @{ label='Cargo cache'; path=(Join-Path $env:USERPROFILE '.cargo\registry') },
        @{ label='Gradle cache'; path=(Join-Path $env:USERPROFILE '.gradle\caches') },
        @{ label='Maven repo';  path=(Join-Path $env:USERPROFILE '.m2\repository') }
    )
    foreach ($ct in $cacheTargets) {
        $sz = Get-BoundedFolderSize -Path $ct.path -MaxFiles 12000 -MaxSeconds 2
        if ($null -ne $sz -and $sz.sizeMB -ge 10) {
            $caches += [PSCustomObject][ordered]@{
                label     = $ct.label
                sizeMB    = $sz.sizeMB
                fileCount = $sz.fileCount
                truncated = $sz.truncated
            }
        }
    }

    [PSCustomObject][ordered]@{
        node = [PSCustomObject][ordered]@{
            installed        = [bool]$nodePath
            version          = $nodeVersion
            npmVersion       = $npmVersion
            pnpmVersion      = $pnpmVersion
            yarnVersion      = $yarnVersion
            bunVersion       = $bunVersion
            versionManagers  = @(@(if($nvmPresent){'nvm'}; if($fnmPresent){'fnm'}; if($voltaPresent){'volta'}) | Where-Object { $_ })
            binaryLocations  = $allNodes
            globalPackageCount = $npmGlobalCount
            globalPackagesSample = $npmGlobals
        }
        python = [PSCustomObject][ordered]@{
            installed         = ($pyCmds.Count -gt 0 -and -not $pyStubFirst) -or ($pyLauncherList.Count -gt 0)
            storeStubFirst    = $pyStubFirst
            version           = $pyVersion
            pipVersion        = $pipVersion
            launcherVersions  = $pyLauncherList
            managers          = $pyManagers
            virtualEnvActive  = [bool]$env:VIRTUAL_ENV
        }
        otherTools       = $otherTools
        gitGlobalConfig  = $gitConfig
        pathHygiene = [PSCustomObject][ordered]@{
            userPathLength   = $userPathLen
            machinePathLength = $machPathLen
            totalEntries     = $allEntries.Count
            duplicateCount   = $dupCount
            missingCount     = $missingEntries.Count
            missingSample    = @($missingEntries | Select-Object -First 10)
        }
        longPathsEnabled       = $longPathsEnabled
        developerModeEnabled   = $devModeEnabled
        sensitiveEnvVarCount   = $sensitiveEnvKeys.Count
        sensitiveEnvVarNames   = @($sensitiveEnvKeys | Sort-Object | Select-Object -First 15)
        caches                 = $caches
    }
}
#endregion

#region Section 14: VS Code & Editor Environment
Measure-AuditSection -Key 'vscode' -Title 'VS Code & Editor Environment' -Body {
    $secName = 'VS Code Environment'
    $codeCmd = Find-ToolPath 'code'
    $codeInsiders = Find-ToolPath 'code-insiders'
    $cursorCmd = Find-ToolPath 'cursor'

    if (-not $codeCmd -and -not $codeInsiders -and -not $cursorCmd) {
        return [PSCustomObject][ordered]@{ installed = $false; status = 'Not Installed' }
    }

    $version = $null
    $commit = $null
    $arch = $null
    $extensions = @()
    $extCount = 0
    if ($codeCmd) {
        $cv = Invoke-FastCommand -FilePath $codeCmd -Arguments '--version' -TimeoutSeconds 8
        if ($cv.Success -and $cv.StdOut) {
            $vl = @($cv.StdOut -split "`r?`n" | Where-Object { $_ -match '\S' })
            if ($vl.Count -ge 1) { $version = $vl[0].Trim() }
            if ($vl.Count -ge 2) { $commit  = $vl[1].Trim() }
            if ($vl.Count -ge 3) { $arch    = $vl[2].Trim() }
        }
        $ex = Invoke-FastCommand -FilePath $codeCmd -Arguments '--list-extensions --show-versions' -TimeoutSeconds 12
        if ($ex.Success -and $ex.StdOut) {
            $allExts = @($ex.StdOut -split "`r?`n" | Where-Object { $_ -match '\S' })
            $extCount = $allExts.Count
            $extensions = @($allExts | Select-Object -First 60)
        }
    }

    # Safe VS Code settings summary (allowlist keys ONLY — never dump tokens/proxies/secrets!)
    $safeSettings = [ordered]@{}
    $settingsPath = Join-Path $env:APPDATA 'Code\User\settings.json'
    if (Test-Path -LiteralPath $settingsPath) {
        try {
            $rawSet = Get-Content -LiteralPath $settingsPath -Raw -ErrorAction Stop
            # Strip simple JSONC // comments cautiously for parsing
            $jsonClean = [regex]::Replace($rawSet, '(?m)^\s*//.*$', '')
            $jsonClean = [regex]::Replace($jsonClean, ',\s*([}\]])', '$1')
            $parsed = $jsonClean | ConvertFrom-Json -ErrorAction Stop
            $allowKeys = @(
                'telemetry.telemetryLevel', 'update.mode', 'editor.fontSize',
                'editor.formatOnSave', 'terminal.integrated.defaultProfile.windows',
                'files.autoSave', 'remote.WSL.useWsl', 'extensions.autoUpdate'
            )
            foreach ($ak in $allowKeys) {
                $p = $parsed.PSObject.Properties[$ak]
                if ($null -ne $p) { $safeSettings[$ak] = $p.Value }
            }
            $safeSettings['hasHttpProxyConfigured'] = ($null -ne $parsed.PSObject.Properties['http.proxy'])
            $safeSettings['hasWatcherExclude']      = ($null -ne $parsed.PSObject.Properties['files.watcherExclude'])
        } catch {
            Add-Limitation -Section $secName -Reason 'VS Code settings.json uses comments/JSONC syntax that could not be parsed cleanly.'
        }
    }

    # Active Code processes RAM usage
    $codeProcs = @(Get-Process -Name 'Code' -ErrorAction SilentlyContinue)
    $codeRamMB = if ($codeProcs.Count -gt 0) {
        [Math]::Round((($codeProcs | Measure-Object -Property WorkingSet64 -Sum).Sum) / 1MB, 1)
    } else { 0 }

    $logsSize = Get-BoundedFolderSize -Path (Join-Path $env:APPDATA 'Code\logs') -MaxFiles 5000 -MaxSeconds 2
    $wsStorageSize = Get-BoundedFolderSize -Path (Join-Path $env:APPDATA 'Code\User\workspaceStorage') -MaxFiles 10000 -MaxSeconds 2

    if ($extCount -ge 45) {
        Add-Finding -Prefix 'VSC' -Section $secName -Severity 'info' -Title "Large VS Code extension count ($extCount installed)" `
            -Summary 'Many extensions can increase startup latency and background Extension Host memory usage.' `
            -RecommendedFix 'Use VS Code "Developer: Show Running Extensions" to identify slow or unused extensions.'
    } elseif ($codeCmd) {
        Add-Finding -Prefix 'VSC' -Section $secName -Severity 'pass' -Title "VS Code $version detected ($extCount extensions)" `
            -Summary 'Editor CLI is accessible and extension list queried cleanly.'
    }

    [PSCustomObject][ordered]@{
        installed            = $true
        version              = $version
        commit               = $commit
        architecture         = $arch
        codeInsidersPresent  = [bool]$codeInsiders
        cursorPresent        = [bool]$cursorCmd
        extensionCount       = $extCount
        extensionsSample     = $extensions
        runningProcessCount  = $codeProcs.Count
        runningRamMB         = $codeRamMB
        safeSettings         = [PSCustomObject]$safeSettings
        logsFolderMB         = if ($logsSize) { $logsSize.sizeMB } else { $null }
        workspaceStorageMB   = if ($wsStorageSize) { $wsStorageSize.sizeMB } else { $null }
    }
}
} # end if -not $SkipDevTools
#endregion

#region Deferred Retry Pass (Second Chance for Failed/Timed-Out/Partial Sections)
if ($Script:RetryQueue.Count -gt 0) {
    Write-AuditStatus ""
    Write-AuditStatus ("--- Deferred Retry Pass: {0} section(s) queued ---" -f $Script:RetryQueue.Count) -Level 'Header'
    Start-Sleep -Seconds $RetryDelaySeconds
    $pendingRetries = @($Script:RetryQueue.ToArray())
    $Script:RetryQueue.Clear()
    foreach ($rq in $pendingRetries) {
        Remove-SectionArtifacts -Key $rq.Key -Title $rq.Title
        Measure-AuditSection -Key $rq.Key -Title $rq.Title -Body $rq.Body -IsDeferredRetry
    }
    Write-AuditStatus ""
}
#endregion

#region Optional Final Section 15: Deep System File Check (SFC /verifyonly)
# Runs LAST so every fast diagnostic completes and checkpoints before a potentially slow scan.
if ($IncludeDeepIntegrity) {
    Measure-AuditSection -Key 'deepIntegrity' -Title 'Deep System File Check (SFC)' -Body {
        $secName = 'Deep Integrity (SFC)'
        if (-not $Script:IsAdmin) {
            Add-Limitation -Section $secName -Reason '-IncludeDeepIntegrity was requested, but script is not running as Administrator.'
            return [PSCustomObject][ordered]@{
                executed   = $false
                status     = 'Skipped (requires Admin)'
                timeoutSec = $SfcTimeoutSeconds
                attempts   = 0
                summary    = $null
            }
        }
        $sfc = Invoke-FastCommand -FilePath 'sfc.exe' -Arguments '/verifyonly' -TimeoutSeconds $SfcTimeoutSeconds -CleanNullBytes -ProgressLabel 'SFC /verifyonly' -AllowRetry
        $sfcOut = ($sfc.StdOut -replace '\s+', ' ').Trim()
        $sfcSum = if ($sfcOut.Length -gt 400) { $sfcOut.Substring($sfcOut.Length - 400) } else { $sfcOut }
        $sfcStatus = 'Inconclusive'
        if ($sfcOut -match 'did not find any integrity violations') {
            $sfcStatus = 'Healthy'
            Add-Finding -Prefix 'SFC' -Section $secName -Severity 'pass' -Title 'SFC /verifyonly found no integrity violations' `
                -Summary 'Protected Windows system files passed read-only integrity verification.'
        } elseif ($sfcOut -match 'found integrity violations') {
            $sfcStatus = 'Violations Found'
            Add-Finding -Prefix 'SFC' -Section $secName -Severity 'warning' -Title 'SFC /verifyonly found integrity violations' `
                -Summary 'One or more protected Windows system files failed integrity checks (no changes were made).' `
                -Evidence @($sfcSum) `
                -RecommendedFix 'Inspect C:\Windows\Logs\CBS\CBS.log ([SR] entries) and run DISM /RestoreHealth + sfc /scannow in an elevated prompt when ready.'
        } elseif ($sfc.TimedOut) {
            $sfcStatus = 'Timed Out'
            Add-Limitation -Section $secName -Reason "sfc /verifyonly timed out after ${SfcTimeoutSeconds}s ($($sfc.Attempts) attempt(s)). Re-run with -SfcTimeoutSeconds 600 -RetryFailedFrom <report.json> to retry only SFC."
            throw "SFC /verifyonly timed out after ${SfcTimeoutSeconds}s"
        } else {
            Add-Limitation -Section $secName -Reason "sfc /verifyonly returned status: $sfcStatus."
        }
        [PSCustomObject][ordered]@{
            executed   = $true
            status     = $sfcStatus
            timeoutSec = $SfcTimeoutSeconds
            attempts   = $sfc.Attempts
            durationMs = $sfc.DurationMs
            summary    = $sfcSum
        }
    }
}
#endregion

#region Health Score & Report Assembly
$saved = Save-AuditCheckpoint -State 'complete'
$reportObj  = $saved.Report
$jsonString = $saved.Json
$jsonPath   = $saved.Path
$htmlPath   = Join-Path $OutputDir 'health-audit-report.html'

$durationSec   = $reportObj.durationSeconds
$healthScore   = $reportObj.summary.healthScore
$healthGrade   = $reportObj.summary.healthGrade
$confidencePct = $reportObj.summary.confidencePct
$critCount     = $reportObj.summary.criticalCount
$warnCount     = $reportObj.summary.warningCount
$infoCount     = $reportObj.summary.infoCount
$passCount     = $reportObj.summary.passCount
$failedCount   = $reportObj.summary.failedSections
$retriedCount  = @($reportObj.summary.retriedSections).Count
$timeoutCount  = @($reportObj.summary.timedOutCommands).Count
$utf8NoBom     = New-Object System.Text.UTF8Encoding($false)

# Safely embed JSON inside HTML <script type="application/json"> (neutralize </script> and <!--)
$embeddedJson = $jsonString.Replace('</', '<\/').Replace('<!--', '<\!--')

$htmlTemplate = @'
<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Windows Health Audit Report</title>
<style>
  :root {
    --bg: #f4f6f9;
    --surface: #ffffff;
    --surface-2: #f8fafc;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --accent: #2563eb;
    --accent-soft: #dbeafe;
    --crit: #dc2626;
    --crit-bg: #fef2f2;
    --crit-bd: #fecaca;
    --warn: #d97706;
    --warn-bg: #fffbeb;
    --warn-bd: #fde68a;
    --info: #0284c7;
    --info-bg: #f0f9ff;
    --info-bd: #bae6fd;
    --pass: #16a34a;
    --pass-bg: #f0fdf4;
    --pass-bd: #bbf7d0;
    --shadow: 0 1px 3px rgba(15,23,42,.06), 0 1px 2px rgba(15,23,42,.04);
    --radius: 12px;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
  }
  [data-theme="dark"] {
    --bg: #0b1120;
    --surface: #111827;
    --surface-2: #1f2937;
    --border: #2b3544;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #60a5fa;
    --accent-soft: rgba(59,130,246,.16);
    --crit: #f87171;
    --crit-bg: rgba(239,68,68,.12);
    --crit-bd: rgba(239,68,68,.35);
    --warn: #fbbf24;
    --warn-bg: rgba(245,158,11,.12);
    --warn-bd: rgba(245,158,11,.35);
    --info: #38bdf8;
    --info-bg: rgba(14,165,233,.12);
    --info-bd: rgba(14,165,233,.35);
    --pass: #4ade80;
    --pass-bg: rgba(34,197,94,.12);
    --pass-bd: rgba(34,197,94,.35);
    --shadow: 0 2px 8px rgba(0,0,0,.35);
  }
  * { box-sizing: border-box; }
  html { scroll-behavior: smooth; }
  body {
    margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text);
    line-height: 1.5; font-size: 14px;
  }
  .layout { display: grid; grid-template-columns: 260px 1fr; min-height: 100vh; }
  aside.sidebar {
    position: sticky; top: 0; height: 100vh; overflow-y: auto;
    background: var(--surface); border-right: 1px solid var(--border);
    padding: 18px 14px; display: flex; flex-direction: column; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 10px; padding: 4px 6px 12px; border-bottom: 1px solid var(--border); }
  .brand-logo {
    width: 34px; height: 34px; border-radius: 9px;
    background: linear-gradient(135deg, #2563eb, #0ea5e9);
    display: grid; place-items: center; color: #fff; font-weight: 800; font-size: 15px; flex-shrink: 0;
  }
  .brand h1 { margin: 0; font-size: 14px; font-weight: 700; line-height: 1.2; }
  .brand p { margin: 2px 0 0; font-size: 11px; color: var(--muted); }
  nav.side-nav { display: flex; flex-direction: column; gap: 2px; }
  nav.side-nav a {
    display: flex; align-items: center; justify-content: space-between;
    padding: 7px 10px; border-radius: 8px; text-decoration: none; color: var(--text);
    font-size: 12.5px; font-weight: 500; transition: background .12s;
  }
  nav.side-nav a:hover { background: var(--surface-2); }
  nav.side-nav .dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; margin-right: 8px; }
  nav.side-nav .nav-lbl { display: flex; align-items: center; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  nav.side-nav .nav-badge {
    font-size: 11px; font-weight: 600; padding: 1px 6px; border-radius: 999px;
    background: var(--surface-2); color: var(--muted);
  }
  .side-actions { margin-top: auto; padding-top: 12px; border-top: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px; }
  .btn {
    border: 1px solid var(--border); background: var(--surface); color: var(--text);
    padding: 7px 12px; border-radius: 8px; font-size: 12.5px; font-weight: 600;
    cursor: pointer; display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    transition: all .12s;
  }
  .btn:hover { background: var(--surface-2); border-color: var(--accent); }
  .btn-primary { background: var(--accent); border-color: var(--accent); color: #fff; }
  .btn-primary:hover { filter: brightness(1.08); background: var(--accent); }

  main { padding: 24px 28px 60px; max-width: 1260px; width: 100%; margin: 0 auto; }
  .hero {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 22px; box-shadow: var(--shadow); display: grid;
    grid-template-columns: 165px 1fr; gap: 22px; align-items: center; margin-bottom: 18px;
  }
  .gauge-wrap { display: flex; flex-direction: column; align-items: center; justify-content: center; }
  .gauge-label { font-size: 12px; color: var(--muted); margin-top: 4px; font-weight: 600; }
  .hero-title { margin: 0 0 6px; font-size: 21px; font-weight: 800; letter-spacing: -.01em; }
  .hero-sub { margin: 0 0 12px; color: var(--muted); font-size: 13px; }
  .pill-row { display: flex; flex-wrap: wrap; gap: 7px; }
  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text);
  }
  .pill.pass { background: var(--pass-bg); color: var(--pass); border-color: var(--pass-bd); }
  .pill.warn { background: var(--warn-bg); color: var(--warn); border-color: var(--warn-bd); }
  .pill.crit { background: var(--crit-bg); color: var(--crit); border-color: var(--crit-bd); }
  .pill.info { background: var(--info-bg); color: var(--info); border-color: var(--info-bd); }

  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .kpi {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 14px 16px; box-shadow: var(--shadow);
  }
  .kpi .k-lbl { font-size: 11.5px; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .kpi .k-val { font-size: 22px; font-weight: 800; margin: 4px 0 2px; line-height: 1.15; }
  .kpi .k-sub { font-size: 11.5px; color: var(--muted); }

  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
    box-shadow: var(--shadow); margin-bottom: 18px; overflow: hidden;
  }
  .card-head {
    padding: 14px 18px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    background: var(--surface); cursor: pointer; user-select: none;
  }
  .card-head h2 { margin: 0; font-size: 15px; font-weight: 700; display: flex; align-items: center; gap: 8px; }
  .card-body { padding: 16px 18px; }
  .card.collapsed .card-body { display: none; }
  .card-meta { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--muted); }

  .filters { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; align-items: center; }
  .filters input, .filters select {
    padding: 7px 10px; border: 1px solid var(--border); border-radius: 8px;
    background: var(--surface-2); color: var(--text); font-size: 13px;
  }
  .filters input { flex: 1; min-width: 200px; }
  .sev-tabs { display: flex; flex-wrap: wrap; gap: 6px; }
  .sev-tab {
    padding: 5px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
    border: 1px solid var(--border); background: var(--surface-2); color: var(--text); cursor: pointer;
  }
  .sev-tab.active { background: var(--accent); border-color: var(--accent); color: #fff; }

  .finding {
    border: 1px solid var(--border); border-left: 4px solid var(--border);
    border-radius: 9px; padding: 12px 14px; margin-bottom: 10px; background: var(--surface-2);
  }
  .finding.critical { border-left-color: var(--crit); background: var(--crit-bg); border-color: var(--crit-bd); }
  .finding.warning  { border-left-color: var(--warn); background: var(--warn-bg); border-color: var(--warn-bd); }
  .finding.info     { border-left-color: var(--info); background: var(--info-bg); border-color: var(--info-bd); }
  .finding.pass     { border-left-color: var(--pass); background: var(--pass-bg); border-color: var(--pass-bd); }
  .finding-top { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; margin-bottom: 4px; }
  .finding-title { font-weight: 700; font-size: 13.5px; }
  .finding-id { font-family: var(--mono); font-size: 11px; color: var(--muted); white-space: nowrap; }
  .finding-summary { font-size: 12.5px; margin: 4px 0 8px; }
  .finding-ev { margin: 6px 0 0; padding-left: 18px; font-family: var(--mono); font-size: 11.5px; color: var(--text); }
  .finding-fix {
    margin-top: 8px; padding: 8px 10px; border-radius: 7px;
    background: var(--surface); border: 1px solid var(--border); font-size: 12px;
  }
  .finding-fix strong { color: var(--accent); }

  .kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-bottom: 14px; }
  .kv-box { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
  .kv-box .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; font-weight: 600; }
  .kv-box .val { font-size: 13.5px; font-weight: 700; margin-top: 2px; word-break: break-word; }

  .bar-track { width: 100%; height: 9px; border-radius: 999px; background: var(--border); overflow: hidden; margin-top: 5px; }
  .bar-fill { height: 100%; border-radius: 999px; background: var(--accent); }
  .bar-fill.ok { background: var(--pass); }
  .bar-fill.warn { background: var(--warn); }
  .bar-fill.crit { background: var(--crit); }

  table { width: 100%; border-collapse: collapse; font-size: 12.5px; margin-top: 8px; }
  .tbl-wrap { overflow-x: auto; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); background: var(--surface-2); font-weight: 700; }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: var(--mono); font-size: 11.5px; }
  .sub-h { margin: 14px 0 6px; font-size: 13px; font-weight: 700; color: var(--text); }
  .muted { color: var(--muted); }
  .tag-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .tag { font-family: var(--mono); font-size: 11px; padding: 2px 7px; border-radius: 6px; background: var(--surface-2); border: 1px solid var(--border); }

  footer { margin-top: 28px; padding-top: 14px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); text-align: center; }
  .mobile-bar { display: none; }

  @media (max-width: 900px) {
    .layout { grid-template-columns: 1fr; }
    aside.sidebar { display: none; }
    .mobile-bar { display: flex; justify-content: space-between; align-items: center; padding: 10px 14px; background: var(--surface); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 20; }
    .hero { grid-template-columns: 1fr; text-align: center; }
    .pill-row { justify-content: center; }
    main { padding: 14px; }
  }
  @media print {
    aside.sidebar, .mobile-bar, .filters, .btn { display: none !important; }
    .layout { grid-template-columns: 1fr; }
    .card.collapsed .card-body { display: block !important; }
    body { background: #fff; color: #000; }
    .card, .hero, .kpi { box-shadow: none; break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="mobile-bar">
  <strong>Windows Health Audit</strong>
  <div style="display:flex;gap:6px;">
    <button class="btn" onclick="toggleTheme()">Theme</button>
    <button class="btn btn-primary" onclick="downloadJson()">JSON</button>
  </div>
</div>
<div class="layout">
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-logo">WH</div>
      <div>
        <h1>Windows Health Audit</h1>
        <p id="side-meta">Read-Only Report</p>
      </div>
    </div>
    <nav class="side-nav" id="side-nav"></nav>
    <div class="side-actions">
      <button class="btn btn-primary" onclick="downloadJson()">Download JSON Report</button>
      <button class="btn" onclick="toggleAllSections()">Expand / Collapse All</button>
      <button class="btn" onclick="toggleTheme()">Toggle Light / Dark</button>
      <button class="btn" onclick="window.print()">Print / Save PDF</button>
    </div>
  </aside>
  <main>
    <div id="hero-slot"></div>
    <div class="kpi-grid" id="kpi-slot"></div>
    <section class="card" id="sec-findings">
      <div class="card-head" onclick="this.parentElement.classList.toggle('collapsed')">
        <h2>Findings & Recommended Fixes</h2>
        <div class="card-meta" id="findings-meta"></div>
      </div>
      <div class="card-body">
        <div class="filters">
          <div class="sev-tabs" id="sev-tabs"></div>
          <select id="section-filter"><option value="all">All Sections</option></select>
          <input id="search-filter" type="search" placeholder="Search findings, evidence, IDs, fixes..." />
        </div>
        <div id="findings-list"></div>
      </div>
    </section>
    <div id="sections-slot"></div>
    <section class="card" id="sec-limitations">
      <div class="card-head" onclick="this.parentElement.classList.toggle('collapsed')">
        <h2>Limitations & Blind Spots</h2>
        <div class="card-meta" id="lim-meta"></div>
      </div>
      <div class="card-body" id="lim-body"></div>
    </section>
    <footer id="footer-slot"></footer>
  </main>
</div>

<script id="report-data" type="application/json">__EMBEDDED_JSON__</script>
<script>
(function() {
  "use strict";
  const raw = document.getElementById("report-data").textContent;
  const R = JSON.parse(raw);

  function esc(v) {
    if (v === null || v === undefined) return "";
    return String(v).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
  }
  function fmt(v, suffix) {
    if (v === null || v === undefined || v === "") return "—";
    return esc(v) + (suffix || "");
  }
  function barColor(pct, invert) {
    const p = Number(pct) || 0;
    if (invert) return p < 12 ? "crit" : (p < 20 ? "warn" : "ok");
    return p >= 90 ? "crit" : (p >= 78 ? "warn" : "ok");
  }
  function barHtml(pct, invert) {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    return `<div class="bar-track"><div class="bar-fill ${barColor(clamped, invert)}" style="width:${clamped}%"></div></div>`;
  }
  function kv(label, val, extra) {
    return `<div class="kv-box"><div class="lbl">${esc(label)}</div><div class="val">${val}</div>${extra || ""}</div>`;
  }
  function table(headers, rows) {
    if (!rows || !rows.length) return `<p class="muted">No entries recorded.</p>`;
    const th = headers.map(h => `<th>${esc(h)}</th>`).join("");
    const tr = rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join("")}</tr>`).join("");
    return `<div class="tbl-wrap"><table><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table></div>`;
  }
  function scoreColor(s) {
    if (s >= 85) return "var(--pass)";
    if (s >= 65) return "var(--warn)";
    return "var(--crit)";
  }
  function buildGauge(score) {
    const r = 52, c = 2 * Math.PI * r;
    const off = c * (1 - Math.max(0, Math.min(100, score)) / 100);
    const col = scoreColor(score);
    return `<svg width="132" height="132" viewBox="0 0 132 132" role="img" aria-label="Health score ${score} of 100">
      <circle cx="66" cy="66" r="${r}" fill="none" stroke="var(--border)" stroke-width="11"/>
      <circle cx="66" cy="66" r="${r}" fill="none" stroke="${col}" stroke-width="11"
        stroke-linecap="round" stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${off.toFixed(1)}"
        transform="rotate(-90 66 66)"/>
      <text x="66" y="64" text-anchor="middle" font-size="30" font-weight="800" fill="var(--text)">${esc(score)}</text>
      <text x="66" y="83" text-anchor="middle" font-size="11" font-weight="600" fill="var(--muted)">/ 100</text>
    </svg>`;
  }
  function buildSparkline(trend) {
    if (!trend || trend.length < 2) return "";
    const w = 320, h = 70, pad = 10;
    const pts = trend.map((t, i) => {
      const x = pad + (i / (trend.length - 1)) * (w - pad * 2);
      const y = h - pad - ((Math.max(0, Math.min(10, t.score)) / 10) * (h - pad * 2));
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(" ");
    const dots = trend.map((t, i) => {
      const x = pad + (i / (trend.length - 1)) * (w - pad * 2);
      const y = h - pad - ((Math.max(0, Math.min(10, t.score)) / 10) * (h - pad * 2));
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="var(--accent)"><title>${esc(t.date)}: ${esc(t.score)}/10</title></circle>`;
    }).join("");
    return `<div style="margin:8px 0"><div class="muted" style="font-size:11px;margin-bottom:4px">Daily Reliability Index Trend (${esc(trend[0].date)} → ${esc(trend[trend.length-1].date)})</div>
      <svg width="100%" viewBox="0 0 ${w} ${h}" style="max-width:420px;background:var(--surface-2);border:1px solid var(--border);border-radius:8px;">
        <polyline fill="none" stroke="var(--accent)" stroke-width="2" points="${pts}"/>${dots}
      </svg></div>`;
  }

  // Hero & Metadata
  const hw = R.sections.hardware && R.sections.hardware.data;
  const prf = R.sections.performance && R.sections.performance.data;
  const str = R.sections.storage && R.sections.storage.data;
  const bat = R.sections.battery && R.sections.battery.data;
  const sm = R.summary;
  const gradePill = sm.healthGrade === "Healthy" ? "pass" : (sm.healthGrade === "Fair" ? "warn" : "crit");
  document.getElementById("side-meta").textContent = `v${R.toolVersion} · ${R.durationSeconds}s`;

  document.getElementById("hero-slot").innerHTML = `
    <div class="hero">
      <div class="gauge-wrap">
        ${buildGauge(sm.healthScore)}
        <div class="gauge-label"><span class="pill ${gradePill}">${esc(sm.healthGrade)}</span></div>
      </div>
      <div>
        <h1 class="hero-title">${esc(hw && hw.os ? hw.os.caption : "Windows Computer")} Health Audit</h1>
        <p class="hero-sub">
          ${hw && hw.computer ? `${esc(hw.computer.manufacturer)} ${esc(hw.computer.model)} · ` : ""}
          Build ${hw && hw.os ? esc(hw.os.build) : "—"} (${hw && hw.os ? esc(hw.os.displayVersion) : "—"}) ·
          Generated ${esc(R.generatedAt.local)} in ${esc(R.durationSeconds)}s
        </p>
        <div class="pill-row">
          <span class="pill pass">Read-Only Verified</span>
          <span class="pill info">Secrets Redacted (${esc(R.privacy.secretPatternsRedacted)} hits)</span>
          <span class="pill ${R.privacy.identifiersRedacted ? "info" : "warn"}">${R.privacy.identifiersRedacted ? "Identifiers Redacted" : "Identifiers Visible"}</span>
          <span class="pill ${R.executionContext.isAdmin ? "pass" : "warn"}">${R.executionContext.isAdmin ? "Admin Elevation" : "Standard User"}</span>
          <span class="pill ${R.auditState === "complete" ? "pass" : "warn"}">${R.auditState === "complete" ? "Audit Complete" : "Partial / Checkpoint"}</span>
          ${sm.retriedSections && sm.retriedSections.length ? `<span class="pill info">Auto-Retried: ${esc(sm.retriedSections.length)}</span>` : ""}
          <span class="pill">Coverage Confidence: ${esc(sm.confidencePct)}%</span>
        </div>
      </div>
    </div>`;

  const osVol = str && str.volumes ? str.volumes.find(v => (v.drive || "").toUpperCase().startsWith("C:")) || str.volumes[0] : null;
  const bat0 = bat && bat.present && bat.batteries && bat.batteries[0] ? bat.batteries[0] : null;
  document.getElementById("kpi-slot").innerHTML = [
    { l: "Critical Issues", v: sm.criticalCount, s: "Immediate attention", c: sm.criticalCount > 0 ? "var(--crit)" : "var(--pass)" },
    { l: "Warnings", v: sm.warningCount, s: "Review recommended", c: sm.warningCount > 0 ? "var(--warn)" : "var(--pass)" },
    { l: "Passed Checks", v: sm.passCount, s: `${sm.infoCount} informational`, c: "var(--pass)" },
    { l: "RAM Usage", v: prf ? `${prf.ramUsedPercent}%` : "—", s: prf ? `${prf.ramUsedGB} / ${prf.ramTotalGB} GB` : "" },
    { l: osVol ? `Disk ${osVol.drive} Free` : "Storage", v: osVol ? `${osVol.freeGB} GB` : "—", s: osVol ? `${osVol.freePercent}% free of ${osVol.sizeGB} GB` : "" },
    { l: bat0 ? "Battery Health" : "Uptime", v: bat0 ? (bat0.healthPercent !== null ? `${bat0.healthPercent}%` : `${bat0.chargePercent}%`) : (hw && hw.os ? hw.os.uptime : "—"), s: bat0 ? (bat0.wearPercent !== null ? `${bat0.wearPercent}% wear · ${bat0.cycleCount ?? "—"} cycles` : bat0.status) : "Since last restart" }
  ].map(k => `<div class="kpi"><div class="k-lbl">${esc(k.l)}</div><div class="k-val" style="${k.c ? `color:${k.c}` : ""}">${esc(k.v)}</div><div class="k-sub">${esc(k.s)}</div></div>`).join("");

  // Findings Explorer
  const sevCounts = { all: R.findings.length, critical: sm.criticalCount, warning: sm.warningCount, info: sm.infoCount, pass: sm.passCount };
  let activeSev = "all";
  const sevTabsEl = document.getElementById("sev-tabs");
  const secFilterEl = document.getElementById("section-filter");
  const searchEl = document.getElementById("search-filter");

  const uniqueSecs = [...new Set(R.findings.map(f => f.section))];
  uniqueSecs.forEach(s => {
    const opt = document.createElement("option");
    opt.value = s; opt.textContent = s; secFilterEl.appendChild(opt);
  });

  function renderSevTabs() {
    sevTabsEl.innerHTML = ["all","critical","warning","info","pass"].map(s =>
      `<button class="sev-tab ${activeSev === s ? "active" : ""}" data-sev="${s}">${s.toUpperCase()} (${sevCounts[s]})</button>`
    ).join("");
    sevTabsEl.querySelectorAll("button").forEach(btn => {
      btn.onclick = () => { activeSev = btn.dataset.sev; renderSevTabs(); renderFindings(); };
    });
  }

  function renderFindings() {
    const secVal = secFilterEl.value;
    const q = searchEl.value.trim().toLowerCase();
    const list = R.findings.filter(f => {
      if (activeSev !== "all" && f.severity !== activeSev) return false;
      if (secVal !== "all" && f.section !== secVal) return false;
      if (q) {
        const hay = `${f.id} ${f.section} ${f.title} ${f.summary} ${(f.evidence||[]).join(" ")} ${f.recommendedFix||""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    document.getElementById("findings-meta").textContent = `${list.length} of ${R.findings.length} shown`;
    if (!list.length) {
      document.getElementById("findings-list").innerHTML = `<p class="muted">No findings match the selected filters.</p>`;
      return;
    }
    document.getElementById("findings-list").innerHTML = list.map(f => `
      <div class="finding ${esc(f.severity)}">
        <div class="finding-top">
          <div class="finding-title">${esc(f.title)}</div>
          <div class="finding-id">${esc(f.id)} · ${esc(f.severity.toUpperCase())}</div>
        </div>
        <div class="muted" style="font-size:11.5px">${esc(f.section)}</div>
        <div class="finding-summary">${esc(f.summary)}</div>
        ${f.evidence && f.evidence.length ? `<ul class="finding-ev">${f.evidence.map(e => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}
        ${f.limitation ? `<div class="muted" style="font-size:11.5px;margin-top:6px"><em>Limitation:</em> ${esc(f.limitation)}</div>` : ""}
        ${f.recommendedFix ? `<div class="finding-fix"><strong>Recommended Fix:</strong> ${esc(f.recommendedFix)}</div>` : ""}
      </div>`).join("");
  }
  secFilterEl.onchange = renderFindings;
  searchEl.oninput = renderFindings;
  renderSevTabs();
  renderFindings();

  // Section renderers
  function renderSectionContent(key, d) {
    if (!d) return `<p class="muted">Section data unavailable.</p>`;
    switch (key) {
      case "hardware":
        return `<div class="kv-grid">
          ${kv("Manufacturer / Model", fmt(d.computer.manufacturer + " " + d.computer.model))}
          ${kv("Hostname / Domain", `${fmt(d.computer.hostname)} / ${fmt(d.computer.domainOrGroup)}`)}
          ${kv("OS / Build", `${fmt(d.os.caption)}<br><span class="muted" style="font-size:12px">${fmt(d.os.displayVersion)} · Build ${fmt(d.os.build)} · ${fmt(d.os.architecture)}</span>`)}
          ${kv("Uptime / Last Boot", `${fmt(d.os.uptime)}<br><span class="muted" style="font-size:12px">${fmt(d.os.lastBoot)}</span>`)}
          ${kv("Firmware / BIOS", `${fmt(d.firmware.mode)} · ${fmt(d.firmware.version)}<br><span class="muted" style="font-size:12px">Date: ${fmt(d.firmware.releaseDate)} (${fmt(d.firmware.ageYears, " yrs")})</span>`)}
          ${kv("Memory", `${fmt(d.memoryTotalGB, " GB")} (${fmt(d.memorySlots.used)} / ${fmt(d.memorySlots.total)} slots)`)}
          ${kv("Hypervisor / Portable", `${d.computer.hypervisorPresent ? "Yes" : "No"} / ${d.computer.isPortable ? "Laptop/Portable" : "Desktop/Other"}`)}
          ${kv("System UUID / BIOS Serial", `<span class="mono">${fmt(d.computer.uuid)}<br>${fmt(d.firmware.serialNumber)}</span>`)}
        </div>
        <div class="sub-h">CPU(s)</div>
        ${table(["Name","Cores / Threads","Max Clock","Arch","Virtualization"], (d.cpuSummary||[]).map(c => [esc(c.name), `${fmt(c.cores)} / ${fmt(c.logicalProcessors)}`, fmt(c.maxClockMHz, " MHz"), esc(c.architecture), c.virtualization===null?"—":(c.virtualization?"Enabled":"Disabled")]))}
        <div class="sub-h">Memory Modules</div>
        ${table(["Slot","Manufacturer","Capacity","Speed","Configured"], (d.memoryModules||[]).map(m => [esc(m.slot), esc(m.manufacturer), fmt(m.capacityGB, " GB"), fmt(m.speedMHz, " MHz"), fmt(m.configuredMHz, " MHz")]))}
        <div class="sub-h">Graphics Adapters</div>
        ${table(["GPU","Driver","Driver Date","Age (days)","Status"], (d.gpus||[]).map(g => [esc(g.name), `<span class="mono">${esc(g.driverVersion)}</span>`, fmt(g.driverDate), fmt(g.driverAgeDays), esc(g.status)]))}`;

      case "storage":
        return `<div class="kv-grid">
          ${kv("SMART Counters Available", d.smartAvailable ? "Yes" : "Limited / Unavailable")}
          ${kv("TRIM Query", `<span class="mono" style="font-size:11.5px">${fmt(d.trimQuery)}</span>`)}
          ${kv("Predictive Failures", (d.predictiveFailures||[]).length)}
        </div>
        <div class="sub-h">Physical Disks & SMART</div>
        ${table(["Drive","Type / Bus","Size","Health","Temp","Wear","Power-On Hrs","Serial"], (d.physicalDisks||[]).map(p => [
          esc(p.friendlyName), `${esc(p.mediaType)} / ${esc(p.busType)}`, fmt(p.sizeGB," GB"),
          `<span class="pill ${p.healthStatus==="Healthy"||p.healthStatus==="OK"?"pass":"crit"}">${esc(p.healthStatus)}</span>`,
          p.smart && p.smart.temperatureC!==null ? `${esc(p.smart.temperatureC)} °C` : "—",
          p.smart && p.smart.wearPercent!==null ? `${esc(p.smart.wearPercent)}%` : "—",
          p.smart && p.smart.powerOnHours!==null ? esc(p.smart.powerOnHours) : "—",
          `<span class="mono">${fmt(p.serialNumber)}</span>`
        ]))}
        <div class="sub-h">Logical Volumes</div>
        ${table(["Drive","Label","FS","Used / Total","Free","Usage"], (d.volumes||[]).map(v => [
          `<strong>${esc(v.drive)}</strong>`, esc(v.label||"—"), esc(v.fileSystem),
          `${esc(v.usedGB)} / ${esc(v.sizeGB)} GB`, `${esc(v.freeGB)} GB (${esc(v.freePercent)}%)`,
          `<div style="min-width:120px">${esc(v.usedPercent)}%${barHtml(v.usedPercent)}</div>`
        ]))}`;

      case "performance":
        return `<div class="kv-grid">
          ${kv("CPU Snapshot Avg", fmt(d.cpuUsagePercent, "%"), barHtml(d.cpuUsagePercent))}
          ${kv("Physical RAM Used", `${fmt(d.ramUsedGB," GB")} / ${fmt(d.ramTotalGB," GB")} (${fmt(d.ramUsedPercent,"%")})`, barHtml(d.ramUsedPercent))}
          ${kv("Commit Charge", `${fmt(d.commitUsedGB," GB")} / ${fmt(d.commitTotalGB," GB")} (${fmt(d.commitUsedPercent,"%")})`, barHtml(d.commitUsedPercent))}
          ${kv("Processes / Threads / Handles", `${fmt(d.processCount)} / ${fmt(d.totalThreads)} / ${fmt(d.totalHandles)}`)}
          ${kv("Memory Compression", d.memoryCompression===null?"—":(d.memoryCompression?"Enabled":"Disabled"))}
        </div>
        ${d.pageFiles && d.pageFiles.length ? `<div class="sub-h">Page Files</div>` + table(["File","Allocated","Current","Peak","Usage"], d.pageFiles.map(p => [`<span class="mono">${esc(p.name)}</span>`, `${esc(p.allocatedMB)} MB`, `${esc(p.currentMB)} MB`, `${esc(p.peakMB)} MB`, `${esc(p.usagePct)}%`])) : ""}
        <div class="sub-h">Top Processes by RAM</div>
        ${table(["Process","PID","RAM (MB)","CPU (s)","Threads","Handles"], (d.topProcessesByRam||[]).map(p => [esc(p.name), esc(p.pid), `<strong>${esc(p.memoryMB)}</strong>`, fmt(p.cpuSeconds), esc(p.threads), esc(p.handles)]))}
        <div class="sub-h">Top Processes by Cumulative CPU Time</div>
        ${table(["Process","PID","CPU (s)","RAM (MB)","Threads"], (d.topProcessesByCpu||[]).map(p => [esc(p.name), esc(p.pid), `<strong>${esc(p.cpuSeconds)}</strong>`, esc(p.memoryMB), esc(p.threads)]))}`;

      case "integrity":
        return `<div class="kv-grid">
          ${kv("Pending Reboot", d.pendingReboot ? `<span class="pill warn">Yes</span>` : `<span class="pill pass">No</span>`)}
          ${kv("Windows Activation", fmt(d.activationStatus))}
          ${kv("Days Since Last Hotfix", fmt(d.daysSinceLastPatch, " days"))}
          ${kv("DISM /CheckHealth", fmt(d.dismCheckHealth && d.dismCheckHealth.status))}
          ${kv("SFC /verifyonly", fmt(d.sfcVerifyOnly && d.sfcVerifyOnly.status))}
          ${kv("CBS.log Summary", d.cbsLogSummary && d.cbsLogSummary.readable ? `${d.cbsLogSummary.sizeMB} MB · ${d.cbsLogSummary.recentErrorLines} err / ${d.cbsLogSummary.recentCorruptLines} corrupt (tail 400)` : "Not readable")}
        </div>
        ${d.rebootReasons && d.rebootReasons.length ? `<div class="sub-h">Pending Reboot Reasons</div><div class="tag-list">${d.rebootReasons.map(r => `<span class="tag">${esc(r)}</span>`).join("")}</div>` : ""}
        <div class="sub-h">Servicing Services</div>
        ${table(["Service","Display Name","Status","Start Type"], (d.servicingServices||[]).map(s => [`<span class="mono">${esc(s.name)}</span>`, esc(s.display), esc(s.status), esc(s.startType)]))}
        <div class="sub-h">Recent Hotfixes</div>
        ${table(["KB ID","Description","Installed On"], (d.recentHotfixes||[]).map(h => [`<span class="mono">${esc(h.id)}</span>`, esc(h.description), esc(h.installedOn)]))}`;

      case "eventLogs":
        const tc = d.targetedCounts || {};
        return `<div class="kv-grid">
          ${kv("System Log (C / E / W)", `${d.systemLog.criticalCount} / ${d.systemLog.errorCount} / ${d.systemLog.warningCount}${d.systemLog.truncated?" (capped)":""}`)}
          ${kv("App Log (C / E / W)", `${d.applicationLog.criticalCount} / ${d.applicationLog.errorCount} / ${d.applicationLog.warningCount}${d.applicationLog.truncated?" (capped)":""}`)}
          ${kv("BugCheck BSOD (1001)", tc.bugCheck_1001)}
          ${kv("Kernel-Power (41)", tc.unexpectedShutdown_41)}
          ${kv("WHEA Hardware Errors", tc.wheaHardwareErrors)}
          ${kv("Disk / NTFS Errors", tc.diskOrNtfsErrors)}
          ${kv("Windows Update Failures", tc.windowsUpdateFailures)}
        </div>
        <div class="sub-h">Top Recurring System Events (${esc(d.lookbackDays)} days)</div>
        ${table(["Count","Level","Provider","Event ID","Sample Message"], (d.systemLog.topGroups||[]).map(g => [`<strong>${esc(g.count)}</strong>`, esc(g.level), `<span class="mono">${esc(g.provider)}</span>`, esc(g.eventId), esc(g.sample)]))}
        <div class="sub-h">Top Recurring Application Events (${esc(d.lookbackDays)} days)</div>
        ${table(["Count","Level","Provider","Event ID","Sample Message"], (d.applicationLog.topGroups||[]).map(g => [`<strong>${esc(g.count)}</strong>`, esc(g.level), `<span class="mono">${esc(g.provider)}</span>`, esc(g.eventId), esc(g.sample)]))}`;

      case "reliability":
        return `<div class="kv-grid">
          ${kv("Latest Stability Index", fmt(d.latestStabilityIndex, " / 10"))}
          ${kv("App Crashes", fmt(d.appCrashes))}
          ${kv("App Hangs", fmt(d.appHangs))}
          ${kv("WER Recent Archives", fmt(d.werRecentArchiveCount))}
          ${kv("MEMORY.DMP", d.memoryDump && d.memoryDump.exists ? `${esc(d.memoryDump.sizeMB)} MB (${esc(d.memoryDump.date)})` : "None found")}
        </div>
        ${buildSparkline(d.stabilityTrend)}
        ${d.minidumps && d.minidumps.length ? `<div class="sub-h">Minidump Files</div>` + table(["File","Date","Size"], d.minidumps.map(m => [`<span class="mono">${esc(m.file)}</span>`, esc(m.date), `${esc(m.sizeKB)} KB`])) : ""}
        <div class="sub-h">Recent Crash / Hang Records</div>
        ${table(["Time","Product","Source","Event ID","Summary"], (d.recentCrashRecords||[]).map(r => [esc(r.time), esc(r.productName), esc(r.source), esc(r.eventId), esc(r.message)]))}`;

      case "startup":
        return `<div class="kv-grid">
          ${kv("Startup Entries", d.startupCount)}
          ${kv("Non-MS Active Tasks", d.nonMsTaskCount)}
          ${kv("Stopped Auto Services", (d.stoppedAutoServices||[]).length)}
        </div>
        <div class="sub-h">Startup Commands</div>
        ${table(["Name","Command (Redacted)","Location","Flag"], (d.startupItems||[]).map(s => [esc(s.name), `<span class="mono">${esc(s.command)}</span>`, `<span class="mono">${esc(s.location)}</span>`, s.suspicious?`<span class="pill warn">Check</span>`:""]))}
        <div class="sub-h">Non-Microsoft Enabled Scheduled Tasks (top 40)</div>
        ${table(["Task","Path","State","Last Run","Last Result"], (d.nonMicrosoftTasks||[]).map(t => [esc(t.name), `<span class="mono">${esc(t.path)}</span>`, esc(t.state), fmt(t.lastRun), fmt(t.lastResult)]))}
        ${d.stoppedAutoServices && d.stoppedAutoServices.length ? `<div class="sub-h">Stopped Automatic Services</div>` + table(["Name","Display Name","State","Exit Code"], d.stoppedAutoServices.map(s => [`<span class="mono">${esc(s.name)}</span>`, esc(s.displayName), esc(s.state), esc(s.exitCode)])) : ""}`;

      case "security":
        const df = d.defender || {};
        return `<div class="kv-grid">
          ${kv("Defender Real-Time", df.available ? (df.realTimeEnabled ? `<span class="pill pass">Enabled</span>` : `<span class="pill crit">Disabled</span>`) : "Unavailable")}
          ${kv("Defender Sig Age", fmt(df.signatureAgeDays, " days"))}
          ${kv("Tamper Protection", df.tamperProtected===null?"—":(df.tamperProtected?"Enabled":"Disabled"))}
          ${kv("Third-Party AV", df.thirdPartyAvCount > 0 ? esc(df.thirdPartyAvNames.join(", ")) : "None detected")}
          ${kv("UAC", d.uacEnabled ? `<span class="pill pass">Enabled</span>` : `<span class="pill crit">Disabled</span>`)}
          ${kv("Secure Boot", fmt(d.secureBoot))}
          ${kv("TPM", fmt(d.tpm && d.tpm.status))}
          ${kv("SMBv1", d.smbv1Enabled===null?"—":(d.smbv1Enabled?`<span class="pill crit">Enabled</span>`:`<span class="pill pass">Disabled</span>`))}
          ${kv("RDP", d.rdpEnabled ? `<span class="pill warn">Enabled</span>` : "Disabled")}
          ${kv("Memory Integrity (HVCI)", d.hvciMemoryIntegrity===null?"—":(d.hvciMemoryIntegrity?"Enabled":"Disabled"))}
          ${kv("Local Admin Count", fmt(d.localAdminCount))}
        </div>
        <div class="sub-h">Windows Firewall Profiles</div>
        ${table(["Profile","Enabled","Inbound Default","Outbound Default"], (d.firewallProfiles||[]).map(f => [esc(f.name), f.enabled?`<span class="pill pass">On</span>`:`<span class="pill crit">Off</span>`, esc(f.defaultInbound), esc(f.defaultOutbound)]))}
        ${d.bitlockerVolumes && d.bitlockerVolumes.length ? `<div class="sub-h">BitLocker Volumes</div>` + table(["Mount","Protection","Status","Encrypted","Method"], d.bitlockerVolumes.map(b => [esc(b.mountPoint), esc(b.protectionStatus), esc(b.volumeStatus), `${esc(b.encryptionPct)}%`, esc(b.encryptionMethod)])) : ""}`;

      case "network":
        const cp = d.connectivityProbe || {};
        return `<div class="kv-grid">
          ${kv("DNS Probe", cp.skipped?"Skipped":(cp.dnsOk?`OK (${cp.dnsLatencyMs} ms)`:"Failed"))}
          ${kv("HTTPS 443 Probe", cp.skipped?"Skipped":(cp.httpsPort443Ok?"Reachable":"Failed"))}
          ${kv("User Proxy Enabled", d.userProxyEnabled ? "Yes" : "No")}
          ${kv("Custom hosts Entries", d.hostsCustomCount)}
          ${kv("Listening TCP Ports", d.listeningTcpCount)}
          ${d.wifi ? kv("Wi-Fi Signal / Band", `${fmt(d.wifi.signalPct,"%")} · ${fmt(d.wifi.band)} · ${fmt(d.wifi.radioType)}<br><span class="muted" style="font-size:11.5px">SSID: ${fmt(d.wifi.ssid)} · Rx/Tx: ${fmt(d.wifi.rxRateMbps)}/${fmt(d.wifi.txRateMbps)} Mbps</span>`) : ""}
        </div>
        <div class="sub-h">Network Adapters</div>
        ${table(["Name","Status","Speed","MAC","IPs","Rx/Tx Err"], (d.adapters||[]).map(a => [esc(a.name), esc(a.status), esc(a.linkSpeed), `<span class="mono">${fmt(a.macAddress)}</span>`, `<span class="mono">${(a.ips||[]).map(esc).join("<br>")||"—"}</span>`, `${esc(a.rxErrors)} / ${esc(a.txErrors)}`]))}
        ${d.notableOpenPorts && d.notableOpenPorts.length ? `<div class="sub-h">Notable Listening Ports</div>` + table(["Port","Bind Scope"], d.notableOpenPorts.map(p => [`<span class="mono">${esc(p.port)}</span>`, esc(p.bind)])) : ""}`;

      case "battery":
        return `<div class="kv-grid">
          ${kv("Battery Present", d.present ? "Yes" : "No (Desktop / AC)")}
          ${kv("Active Power Plan", fmt(d.activePowerPlan))}
          ${kv("Fast Startup", d.fastStartup===null?"—":(d.fastStartup?"Enabled":"Disabled"))}
        </div>
        ${d.batteries && d.batteries.length ? table(["Battery","Status","Charge","Design mWh","Full mWh","Health","Wear","Cycles"], d.batteries.map(b => [
          esc(b.name), esc(b.status), fmt(b.chargePercent,"%"), fmt(b.designCapacityMWh), fmt(b.fullChargeCapacityMWh),
          b.healthPercent!==null?`<strong>${esc(b.healthPercent)}%</strong>`:"—",
          b.wearPercent!==null?`${esc(b.wearPercent)}%`:"—", fmt(b.cycleCount)
        ])) : ""}
        ${d.sleepStates && d.sleepStates.length ? `<div class="sub-h">Sleep States</div><div class="tag-list">${d.sleepStates.map(s => `<span class="tag">${esc(s)}</span>`).join("")}</div>` : ""}`;

      case "docker":
        if (!d.installed) return `<p class="muted">Docker CLI / Docker Desktop not detected.</p>`;
        const si = d.serverInfo || {};
        return `<div class="kv-grid">
          ${kv("Client Version", fmt(d.clientVersion))}
          ${kv("Daemon Running", d.daemonRunning ? `<span class="pill pass">Running</span>` : `<span class="pill warn">Stopped</span>`)}
          ${kv("Server Version", fmt(si.serverVersion))}
          ${kv("Allocated CPU / RAM", d.daemonRunning ? `${fmt(si.cpus)} vCPU / ${fmt(si.memTotalGB," GB")}` : "—")}
          ${kv("Containers (Run / Total)", d.daemonRunning ? `${fmt(si.containersRunning)} / ${fmt(si.containersTotal)}` : "—")}
          ${kv("Images", fmt(si.images))}
        </div>
        ${d.diskUsage && d.diskUsage.length ? `<div class="sub-h">Docker Disk Usage</div>` + table(["Type","Total","Active","Size","Reclaimable"], d.diskUsage.map(u => [esc(u.type), esc(u.totalCount), esc(u.active), esc(u.size), esc(u.reclaimable)])) : ""}
        ${d.vhdxFiles && d.vhdxFiles.length ? `<div class="sub-h">Docker VHDX Files</div>` + table(["Path","Size"], d.vhdxFiles.map(v => [`<span class="mono">${esc(v.path)}</span>`, `${esc(v.sizeGB)} GB`])) : ""}`;

      case "wsl":
        if (!d.installed) return `<p class="muted">WSL is not installed.</p>`;
        return `<div class="kv-grid">
          ${kv("Version Summary", fmt(d.versionSummary))}
          ${kv("Default Version", fmt(d.defaultVersion))}
          ${kv(".wslconfig", d.wslConfig && d.wslConfig.exists ? `mem=${fmt(d.wslConfig.memory)}, cpu=${fmt(d.wslConfig.processors)}, swap=${fmt(d.wslConfig.swap)}` : "Not configured")}
        </div>
        <div class="sub-h">Installed Distributions</div>
        ${table(["Name","State","Version","Default"], (d.distributions||[]).map(x => [esc(x.name), esc(x.state), `WSL ${esc(x.version)}`, x.default?"Yes":"No"]))}
        ${d.vhdxFiles && d.vhdxFiles.length ? `<div class="sub-h">Distro Virtual Disks</div>` + table(["Path","Size"], d.vhdxFiles.map(v => [`<span class="mono">${esc(v.path)}</span>`, `${esc(v.sizeGB)} GB`])) : ""}`;

      case "devEnvironment":
        const nd = d.node || {}, py = d.python || {}, ph = d.pathHygiene || {};
        return `<div class="kv-grid">
          ${kv("Node.js / npm", nd.installed ? `${fmt(nd.version)} / npm ${fmt(nd.npmVersion)}` : "Not installed")}
          ${kv("Other JS Managers", [nd.pnpmVersion?`pnpm ${nd.pnpmVersion}`:"", nd.yarnVersion?`yarn ${nd.yarnVersion}`:"", nd.bunVersion?`bun ${nd.bunVersion}`:""].filter(Boolean).join(", ") || "—")}
          ${kv("Python / pip", py.installed ? `${fmt(py.version)}<br><span class="muted" style="font-size:11.5px">${fmt(py.pipVersion)}</span>` : (py.storeStubFirst ? "Store Stub Only" : "Not installed"))}
          ${kv("PATH Length (User / Sys)", `${fmt(ph.userPathLength)} / ${fmt(ph.machinePathLength)} chars`)}
          ${kv("PATH Issues", `${fmt(ph.duplicateCount)} duplicates · ${fmt(ph.missingCount)} missing`)}
          ${kv("Long Paths / Dev Mode", `${d.longPathsEnabled?"Enabled":"Disabled"} / ${d.developerModeEnabled?"Enabled":"Disabled"}`)}
          ${kv("Sensitive Env Vars (names only)", fmt(d.sensitiveEnvVarCount))}
        </div>
        ${d.otherTools && d.otherTools.length ? `<div class="sub-h">Detected Developer Tools</div>` + table(["Tool","Version"], d.otherTools.map(t => [`<strong>${esc(t.name)}</strong>`, `<span class="mono">${esc(t.version)}</span>`])) : ""}
        ${nd.globalPackagesSample && nd.globalPackagesSample.length ? `<div class="sub-h">Global npm Packages (${esc(nd.globalPackageCount)} total)</div><div class="tag-list">${nd.globalPackagesSample.map(p => `<span class="tag">${esc(p)}</span>`).join("")}</div>` : ""}
        ${py.launcherVersions && py.launcherVersions.length ? `<div class="sub-h">Python Launcher Versions</div><div class="tag-list">${py.launcherVersions.map(p => `<span class="tag">${esc(p)}</span>`).join("")}</div>` : ""}
        ${d.caches && d.caches.length ? `<div class="sub-h">Developer Caches (bounded scan)</div>` + table(["Cache","Size","Files Scanned"], d.caches.map(c => [esc(c.label), `${esc(c.sizeMB)} MB${c.truncated?"+": ""}`, `${esc(c.fileCount)}${c.truncated?" (cap)":""}`])) : ""}`;

      case "vscode":
        if (!d.installed) return `<p class="muted">VS Code not detected.</p>`;
        const ss = d.safeSettings || {};
        return `<div class="kv-grid">
          ${kv("VS Code Version", `${fmt(d.version)} (${fmt(d.architecture)})`)}
          ${kv("Extensions", fmt(d.extensionCount))}
          ${kv("Active Code Processes", `${fmt(d.runningProcessCount)} (${fmt(d.runningRamMB," MB")})`)}
          ${kv("Logs / Workspace Storage", `${fmt(d.logsFolderMB," MB")} / ${fmt(d.workspaceStorageMB," MB")}`)}
          ${kv("Other Editors", [d.codeInsidersPresent?"VS Code Insiders":"", d.cursorPresent?"Cursor":""].filter(Boolean).join(", ") || "—")}
        </div>
        ${Object.keys(ss).length ? `<div class="sub-h">Safe Settings Snapshot</div><div class="tag-list">${Object.keys(ss).map(k => `<span class="tag">${esc(k)}: ${esc(ss[k])}</span>`).join("")}</div>` : ""}
        ${d.extensionsSample && d.extensionsSample.length ? `<div class="sub-h">Installed Extensions (${esc(d.extensionCount)} total)</div><div class="tag-list">${d.extensionsSample.map(e => `<span class="tag">${esc(e)}</span>`).join("")}</div>` : ""}`;

      case "deepIntegrity":
        return `<div class="kv-grid">
          ${kv("Executed", d.executed ? "Yes" : "No")}
          ${kv("Status", fmt(d.status))}
          ${kv("Timeout Budget", fmt(d.timeoutSec, " s"))}
          ${kv("Attempts", fmt(d.attempts))}
        </div>
        ${d.summary ? `<div class="sub-h">SFC Output Summary</div><div class="kv-box"><span class="mono" style="font-size:11.5px">${esc(d.summary)}</span></div>` : ""}`;

      default:
        return `<pre class="mono" style="white-space:pre-wrap;font-size:11px">${esc(JSON.stringify(d, null, 2))}</pre>`;
    }
  }

  // Render sections & sidebar nav
  const navEl = document.getElementById("side-nav");
  const secSlot = document.getElementById("sections-slot");
  const navItems = [{ href: "#sec-findings", label: "Findings", dot: sm.criticalCount>0?"var(--crit)":(sm.warningCount>0?"var(--warn)":"var(--pass)"), badge: R.findings.length }];

  const secPrefixMap = {
    hardware: "HW-", storage: "STR-", performance: "PRF-", integrity: "WIN-",
    eventLogs: "EVT-", reliability: "REL-", startup: "STP-", security: "SEC-",
    network: "NET-", battery: "BAT-", docker: "DCK-", wsl: "WSL-",
    devEnvironment: "DEV-", vscode: "VSC-", deepIntegrity: "SFC-"
  };
  Object.keys(R.sections).forEach(key => {
    const s = R.sections[key];
    const pfx = secPrefixMap[key] || "__NONE__";
    const secFindings = R.findings.filter(f => (f.id || "").startsWith(pfx));
    const hasCrit = secFindings.some(f => f.severity === "critical");
    const hasWarn = secFindings.some(f => f.severity === "warning");
    const dot = s.status === "error" || s.status === "timeout" ? "var(--crit)" : (hasCrit ? "var(--crit)" : (hasWarn ? "var(--warn)" : "var(--pass)"));
    navItems.push({ href: `#sec-${key}`, label: s.title, dot, badge: `${s.durationMs}ms` });

    const card = document.createElement("section");
    card.className = "card";
    card.id = `sec-${key}`;
    card.innerHTML = `
      <div class="card-head" onclick="this.parentElement.classList.toggle('collapsed')">
        <h2><span style="width:9px;height:9px;border-radius:50%;background:${dot};display:inline-block"></span>${esc(s.title)}</h2>
        <div class="card-meta">${s.retried ? `<span class="pill info">retried (${esc(s.attempts)}x)</span>` : ""}<span class="pill ${s.status==="ok"?"pass":"warn"}">${esc(s.status)}</span><span>${esc(s.durationMs)} ms</span></div>
      </div>
      <div class="card-body">${renderSectionContent(key, s.data)}</div>`;
    secSlot.appendChild(card);
  });

  navItems.push({ href: "#sec-limitations", label: "Limitations", dot: R.limitations.length ? "var(--warn)" : "var(--pass)", badge: R.limitations.length });
  navEl.innerHTML = navItems.map(n => `<a href="${n.href}"><span class="nav-lbl"><span class="dot" style="background:${n.dot}"></span>${esc(n.label)}</span><span class="nav-badge">${esc(n.badge)}</span></a>`).join("");

  // Limitations
  document.getElementById("lim-meta").textContent = `${R.limitations.length} noted`;
  document.getElementById("lim-body").innerHTML = R.limitations.length
    ? table(["Section","Limitation / Reason"], R.limitations.map(l => [`<strong>${esc(l.section)}</strong>`, esc(l.reason)]))
    : `<p class="muted">No audit limitations were recorded.</p>`;

  // Footer
  document.getElementById("footer-slot").innerHTML =
    `Windows Read-Only Health Auditor v${esc(R.toolVersion)} · Schema v${esc(R.schemaVersion)} · ${esc(R.summary.scoreNote)}<br>
     No system settings, files, services, or developer environments were modified. Attach <strong>health-audit-report.json</strong> (or this HTML file) when requesting diagnosis.`;

  // Actions
  let allCollapsed = false;
  window.toggleAllSections = function() {
    allCollapsed = !allCollapsed;
    document.querySelectorAll("section.card").forEach(c => c.classList.toggle("collapsed", allCollapsed));
  };
  window.toggleTheme = function() {
    const el = document.documentElement;
    el.dataset.theme = el.dataset.theme === "dark" ? "light" : "dark";
  };
  window.downloadJson = function() {
    const blob = new Blob([JSON.stringify(R, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "health-audit-report.json";
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 200);
  };
})();
</script>
</body>
</html>
'@

$htmlString = $htmlTemplate.Replace('__EMBEDDED_JSON__', $embeddedJson)
[System.IO.File]::WriteAllText($htmlPath, $htmlString, $utf8NoBom)

# Console executive summary
Write-AuditStatus ""
Write-AuditStatus "============================================================" -Level 'Header'
$gradeColor = switch ($healthGrade) { 'Healthy'{'Success'} 'Fair'{'Warn'} default{'Error'} }
Write-AuditStatus (" Audit Complete in {0}s | Score: {1}/100 ({2}) | Confidence: {3}%" -f $durationSec, $healthScore, $healthGrade, $confidencePct) -Level $gradeColor
Write-AuditStatus (" Findings: {0} critical | {1} warning | {2} info | {3} pass" -f $critCount, $warnCount, $infoCount, $passCount) -Level 'Info'
Write-AuditStatus (" Reliability: {0} failed/timed-out section(s) | {1} retried section(s) | {2} command timeout(s)" -f $failedCount, $retriedCount, $timeoutCount) -Level 'Info'
Write-AuditStatus (" Redaction: {0} secret pattern(s) masked | Identifiers redacted: {1}" -f $Script:RedactMaps.SECRET_COUNT, $Script:RedactIds) -Level 'Info'
Write-AuditStatus " HTML Report : $htmlPath" -Level 'Success'
Write-AuditStatus " JSON Report : $jsonPath" -Level 'Success'
if ($failedCount -gt 0 -or $timeoutCount -gt 0) {
    Write-AuditStatus ""
    Write-AuditStatus " TIP: Re-run ONLY failed/partial sections later with:" -Level 'Warn'
    Write-AuditStatus ("   .\Audit-WindowsHealth.ps1 -RetryFailedFrom `"{0}`" -OpenReport" -f $jsonPath) -Level 'Info'
}
Write-AuditStatus "============================================================" -Level 'Header'
Write-AuditStatus " Upload 'health-audit-report.json' (best for AI/automated diagnosis)" -Level 'Info'
Write-AuditStatus " or 'health-audit-report.html' (best for visual review)." -Level 'Info'
Write-AuditStatus ""

if ($OpenReport) {
    try { Start-Process -FilePath $htmlPath } catch {}
}
#endregion
