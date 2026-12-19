# Windows 10/11 Computer Audit & Background Optimizer

A self-contained Windows PowerShell toolkit for diagnosing computer health and safely reducing high Windows background CPU usage.

## Scripts in This Folder

| File | Version | Default Mode | Purpose |
|---|---:|---|---|
| [Audit-WindowsHealth.ps1](./Audit-WindowsHealth.ps1) | `1.1.0` | **Read-only** | Comprehensive 15-section Windows 10/11 health audit generating an interactive HTML dashboard (`health-audit-report.html`) and structured JSON (`health-audit-report.json`, `schemaVersion: 1.1.0`). |
| [Optimize-WindowsBackground.ps1](./Optimize-WindowsBackground.ps1) | `1.0.0` | **Read-only** | Profiles live per-process CPU usage (mapping `svchost.exe` PIDs to Windows services) and applies optional, reversible background CPU optimizations with backup and `-Rollback`. |
| [README.md](./README.md) | — | Docs | Usage instructions, parameters, privacy/safety guarantees, and upload guide. |

> **Compatibility:** Windows 10 / 11 · Windows PowerShell 5.1 and PowerShell 7+ (no external modules required).

---

## 1. `Audit-WindowsHealth.ps1` — Read-Only Health Auditor

A single, self-contained, strictly **read-only** PowerShell script that audits your Windows 10/11 PC and generates:

- **`health-audit-report.html`** — Interactive, offline-ready visual dashboard (light/dark mode, SVG health gauge, searchable findings explorer, reliability trend chart, collapsible section tables, print/PDF-ready).
- **`health-audit-report.json`** — Structured JSON (`schemaVersion: 1.1.0`) designed for automated analysis, archiving, or uploading for diagnosis.

---

## Safety & Privacy Guarantees

- **Read-Only by Design:** Never modifies registry keys, services, startup items, firewall/security settings, files outside the output folder, Docker containers, WSL distros, or developer packages. Never repairs or deletes system data.
- **Credentials Always Redacted:** Automatically masks passwords, tokens, API keys, bearer/basic headers, PEM private keys, connection strings, CLI `--password`/`--token` flags, and URL credentials (`user:pass@host`). No flag can turn off secret redaction.
- **Identifiers Redacted by Default:** Replaces your username, hostname, domain, user SIDs, hardware serial numbers, UUIDs, MAC addresses, IP addresses, Wi-Fi SSID/BSSID, and emails with consistent per-run placeholders (e.g., `<HOST>`, `<USER>`, `<SERIAL-1>`, `<LAN-IP-1>`) so relationships stay debuggable without exposing personal identifiers.
- **Never Collected:** Windows product keys, saved Wi-Fi passwords (`key=clear`), browser passwords/cookies, Credential Manager secrets, `.env` file contents, SSH private keys, or secret environment variable values (only variable *names* are counted/listed).

> Note: When generating battery wear data, `powercfg /batteryreport /xml` writes one temporary XML file inside the output folder and deletes it immediately after parsing. Pass `-SkipPowerCfgReport` to avoid even that temporary file.

---

## What It Audits

1. **Hardware Inventory & Firmware** — Manufacturer/model, CPU, virtualization flag, RAM slots/speeds/modules, GPUs & driver age, BIOS/UEFI mode & age, OS build, uptime.
2. **Storage & SMART Health** — Physical disks, health status, SMART reliability counters (temperature, wear %, power-on hours, uncorrected read/write errors when elevated), predictive failure flags, volume free space, TRIM status.
3. **CPU, RAM & Resource Usage** — CPU load snapshot, physical RAM & commit charge, page files, memory compression, top 12 processes by RAM and CPU time.
4. **Windows Integrity & Servicing** — Pending reboot indicators, activation state (no key read), recent hotfixes, servicing services, `DISM /CheckHealth` (Admin), optional `sfc /verifyonly` (Admin + `-IncludeDeepIntegrity`), `CBS.log` error counts.
5. **Event Logs** — Last `N` days of System & Application Critical/Error/Warning groups plus targeted checks for BSOD (`1001`), Kernel-Power (`41`), WHEA hardware errors, Disk/NTFS/NVMe errors, and Windows Update failures.
6. **Reliability & Crash History** — Daily stability index trend, app crashes/hangs, WER archives, minidump & `MEMORY.DMP` metadata.
7. **Startup Items, Tasks & Services** — Startup commands, non-Microsoft enabled scheduled tasks, stopped Automatic services with non-zero exit codes.
8. **Security Posture** — Microsoft Defender status/signature age/tamper protection, third-party AV presence, Firewall profiles, UAC, Secure Boot, TPM, BitLocker, SMBv1, RDP, HVCI/Memory Integrity, local Admin count.
9. **Network & Connectivity** — Active adapters, link speeds, error/discard counts, Wi-Fi signal/band/rates (no passwords), proxy config, custom `hosts` count, notable listening TCP ports, optional DNS & HTTPS 443 probe.
10. **Battery & Power Health** — Battery wear %, design vs. full-charge capacity, cycle count, active power plan, sleep states, Fast Startup.
11. **Docker & Containers** — CLI/daemon status, server resources, container/image counts, read-only `docker system df`, VHDX disk sizes.
12. **WSL** — WSL version, default version, installed distros (WSL1/WSL2), `.wslconfig` resource limits, `ext4.vhdx` sizes.
13. **Node.js, Python & Dev Environment** — Node/npm/pnpm/yarn/bun & multiple-binary detection, Python/pip/`py -0p`/Store stub check/venv managers, Git safe config keys, other tools (Go, Rust, .NET, Java, pwsh, winget, choco, scoop), PATH hygiene, LongPathsEnabled, Developer Mode, bounded dev cache sizes.
14. **VS Code & Editors** — Version, extensions list/count, active RAM usage, safe settings allowlist, logs/workspace storage sizes, Cursor/Insiders detection.

---

## How to Run

### Option 1: Recommended (Full Coverage — Run as Administrator)

Running elevated allows Windows to expose hardware SMART reliability counters, `DISM /CheckHealth`, BitLocker, Secure Boot, TPM, and Minidump metadata.

1. Open a terminal in this folder (e.g., `d:\Projects\computer-audit`).
2. Press **`Win + X`** → click **Terminal (Admin)** or **Windows PowerShell (Admin)**.
3. Run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Audit-WindowsHealth.ps1" -OpenReport
```

*(Using `-ExecutionPolicy Bypass` applies **only** to this single command and does not permanently change your system's execution policy.)*

### Option 2: Standard User (No Admin Required)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Audit-WindowsHealth.ps1" -OpenReport
```

*Sections requiring elevation will gracefully continue and list the limitation clearly in the report.*

### Useful Optional Flags

| Flag | Purpose |
|---|---|
| `-OutputDir "C:\Path\To\Folder"` | Save reports to a custom folder |
| `-DaysBack 14` | Inspect the last 14 days of Event Logs & Reliability (default: `7`, max: `90`) |
| `-MaxEventsPerLog 400` | Inspect more events per log (default: `200`, max: `1000`) |
| `-IncludeDeepIntegrity` | Also run read-only `sfc /verifyonly` as the final section when elevated |
| `-DismTimeoutSeconds 60` | Timeout in seconds for `DISM /CheckHealth` (default: `45`, range: `10–600`) |
| `-SfcTimeoutSeconds 420` | Timeout in seconds for `sfc /verifyonly` (default: `300`, range: `30–1800`) |
| `-CommandTimeoutSeconds 20` | Default timeout for external CLI probes (default: `15`, range: `5–120`) |
| `-MaxRetries 2` | Max retries for transient failures/timeouts (default: `2`, range: `0–5`) |
| `-RetryDelaySeconds 3` | Base backoff delay in seconds before retrying (default: `2`, range: `1–30`) |
| `-RetryFailedFrom "<path.json>"` | Keep all `'ok'` sections from a prior report and re-run **only** failed/timed-out/partial sections |
| `-DisableIncrementalSave` | Turn off automatic JSON checkpointing after each section |
| `-SkipDevTools` | Skip Docker, WSL, Node.js, Python, VS Code & dev checks |
| `-SkipNetworkProbe` | Skip DNS/HTTPS reachability test (fully offline mode) |
| `-SkipPowerCfgReport` | Skip `powercfg /batteryreport` (use WMI battery data only) |
| `-DisableIdentifierRedaction` | Keep hostname/username/IP/MAC/serials visible (secrets remain **always** redacted) |
| `-OpenReport` | Automatically open the HTML report in your browser when done |
| `-Quiet` | Minimal console output |

**Example (14-day deep audit with custom timeouts):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Audit-WindowsHealth.ps1" -DaysBack 14 -IncludeDeepIntegrity -DismTimeoutSeconds 60 -SfcTimeoutSeconds 480 -OutputDir "$env:USERPROFILE\Desktop\PC-Audit" -OpenReport
```

**Example (resume & re-run ONLY failed/timed-out sections from a previous report):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Audit-WindowsHealth.ps1" -RetryFailedFrom "$env:USERPROFILE\Desktop\PC-Audit\health-audit-report.json" -OutputDir "$env:USERPROFILE\Desktop\PC-Audit" -OpenReport
```

### Resilience Features (v1.1.0)
- **Live Elapsed Heartbeat:** Long-running commands display a live `[~] <label> — elapsed 00:08 / 05:00` timer so you can tell progress is alive.
- **Per-Section Timing:** Prints elapsed seconds to the console as soon as each section finishes.
- **Intelligent Auto-Retry:** Automatically distinguishes **transient** failures (timeouts, RPC/WMI busy, CBS lock) from deterministic ones (`Access denied`, missing tool, not elevated). Retries eligible failures inline with backoff, rolls back partial findings to prevent duplicates, and runs a **Deferred Retry Pass** at the end for anything still flaky.
- **Incremental Checkpointing:** Atomically writes `health-audit-report.json` after every section finishes (`auditState: "in_progress"` → `"complete"`), so even an aborted run preserves completed results.
- **SFC Runs Last:** When `-IncludeDeepIntegrity` is passed, `sfc /verifyonly` executes as its own final section (`deepIntegrity`) after every fast diagnostic completes and saves.

---

## How to Upload the Results for Diagnosis

When the script finishes, it prints the exact folder path containing two files:

- **`health-audit-report.json`** *(Best for AI / chat diagnosis — compact, complete, structured)*
- **`health-audit-report.html`** *(Best for human visual review — open directly in any browser)*

### Before Uploading
1. Open `health-audit-report.html` to verify your comfort level and confirm the **Identifiers Redacted** and **Secrets Redacted** badges appear in the header.
2. *(Optional)* Quickly search `health-audit-report.json` in a text editor for any personal word/domain you'd still prefer to remove.

### Sharing for Diagnosis
Attach **`health-audit-report.json`** (or copy its contents if size allows) into your chat/support ticket along with a brief note describing:
- Any symptoms you're noticing (e.g., slow boot, BSODs, battery drain, high RAM, Docker/WSL lag, fan noise)
- When the issue started or if anything changed recently (Windows update, driver update, new app/hardware)
- Whether you ran the script as **Administrator** or **Standard User**

> Note: The script calculates a heuristic 0–100 **Health Score** purely for quick triage (starting at 100, deducting 16 per critical up to 65 and 5 per warning up to 35). Always review the individual findings, evidence, and limitations.

---

## 2. `Optimize-WindowsBackground.ps1` — Background CPU Optimizer

A safe, measurable, **reversible** background CPU optimizer targeting Windows background overhead (`CDPSvc` / `CDPUserSvc`, `taskhostw.exe` / scheduled tasks, Task Manager overhead, idle Store background apps, telemetry, Delivery Optimization P2P, and SSD `SysMain`).

### Safety Guardrails

- **Default mode is read-only** — never modifies services or registry settings unless `-Apply` is passed (and `-Apply` requires Administrator privileges).
- **Accurate CPU profiling** — measures delta CPU% over `-SampleSeconds` (default: `15s`) across all logical processors, maps `svchost.exe` PIDs to their hosted Windows service names, and warns if `Taskmgr.exe` is open during sampling.
- **Hard-blocked critical services** — refuses to modify or stop: `StateRepository`, `WinDefend`, `WdNisSvc`, `SecurityHealthService`, `mpssvc`, `BFE`, `CryptSvc`, `TrustedInstaller`, `wuauserv`, `BITS`, `RpcSs`, `DcomLaunch`, `RpcEptMapper`, `LSM`, `EventLog`, `Schedule`, `PlugPlay`, `Power`, `ProfSvc`, `UserManager`, `SamSs`, `CoreMessagingRegistrar`, `Winmgmt`, `SENS`, `SystemEventsBroker`, `BrokerInfrastructure`, `Dhcp`, `Dnscache`, `nsi`, `LanmanWorkstation`, `WlanSvc`, `Themes`, and `AudioSrv`.
- **Automatic backup & rollback** — snapshots each modified service's original start code/state and each registry key's prior value into `optimize-backup.json` and runs a **Before vs. After** CPU comparison (`optimize-result.json`).

### Parameters

| Flag | Purpose |
|---|---|
| `-SampleSeconds 15` | Duration in seconds for per-process CPU profiling (`5–60`, default: `15`) |
| `-Apply` | Enable applying optimizations (requires Administrator; prompts `Y/N` per item if no specific flag is set) |
| `-AllSafe` | With `-Apply`, apply the full conservative bundle without prompting (`SysMain` only if OS drive is SSD) |
| `-DisableCDP` | Stop `CDPSvc` / `CDPUserSvc_*`, set `CDPSvc` and `CDPUserSvc` template to `Manual`, and set policy `EnableCdp=0` |
| `-DisableTelemetry` | Stop and disable `DiagTrack` and `dmwappushservice` |
| `-DisableSysMain` | Stop and disable `SysMain` (Superfetch); skips HDDs unless `-Force` is passed |
| `-RestrictBackgroundApps` | Restrict idle UWP/Store background apps (`LetAppsRunInBackground=2`, `GlobalUserDisabled=1`) |
| `-DisableDeliveryOptP2P` | Set Delivery Optimization to HTTP-only (`DODownloadMode=0`; Windows Update keeps working) |
| `-OutputDir "C:\Path"` | Save JSON outputs to a custom folder (default: `.\WindowsOptimize_<timestamp>`) |
| `-Rollback "<backup.json>"` | Restore all modified services and registry values from a saved `optimize-backup.json` |
| `-Force` | Allow `-DisableSysMain` even if OS drive is not confirmed as SSD |

### What Each Optimization Changes

| Flag | Services / Registry Keys Modified | Tradeoff |
|---|---|---|
| `-DisableCDP` | `CDPSvc`, `CDPUserSvc`, `CDPUserSvc_*` → `Manual` (stopped); `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\EnableCdp = 0` | Turns off auto-start for Nearby Sharing / Phone Link cross-device sync (manual start still works). |
| `-DisableTelemetry` | `DiagTrack`, `dmwappushservice` → `Disabled` (stopped) | Stops optional diagnostic telemetry uploads; Defender and Windows Update are unaffected. |
| `-DisableSysMain` | `SysMain` → `Disabled` (stopped) | Recommended on SSDs only; reduces pre-caching CPU/RAM overhead. |
| `-RestrictBackgroundApps` | `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy\LetAppsRunInBackground = 2`; `HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\GlobalUserDisabled = 1` | Stops idle Store/UWP apps from running in the background; apps still work normally when opened. |
| `-DisableDeliveryOptP2P` | `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\DODownloadMode = 0` | Disables peer-to-peer update sharing; Windows Update downloads normally from Microsoft servers. |

### Output Files

- **`cpu-baseline.json`** — Initial per-process CPU snapshot, `svchost` service map, OS drive SSD check, active running scheduled tasks, and detected optimization candidates.
- **`optimize-backup.json`** — Exact pre-change snapshot of every modified service and registry value (used by `-Rollback`).
- **`optimize-result.json`** — Before vs. After CPU and process-count comparison after applying optimizations.

### Usage

```powershell
# 1. Read-only CPU diagnosis (close Task Manager first!)
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Optimize-WindowsBackground.ps1"

# 2. Interactive safe optimization (Admin; asks Y/N for each item)
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Optimize-WindowsBackground.ps1" -Apply

# 3. Apply only the Connected Devices Platform fix (Admin)
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Optimize-WindowsBackground.ps1" -Apply -DisableCDP

# 4. Apply full conservative safe bundle (Admin)
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Optimize-WindowsBackground.ps1" -Apply -AllSafe

# 5. Undo every change from the saved backup (Admin)
powershell -NoProfile -ExecutionPolicy Bypass -File ".\Optimize-WindowsBackground.ps1" -Rollback ".\WindowsOptimize_<timestamp>\optimize-backup.json"
```

> Note: Restart your PC once after applying service template or policy changes so Windows cleanly picks up every setting.
