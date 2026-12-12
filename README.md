# PowerGuard

A Windows utility that shuts down, restarts or logs off the computer on demand or on triggers,
logs users off after a session limit (default 60 minutes), and keeps a tamper-evident record of
when the machine and each account is used. Exactly one Windows user, the owner, controls it.

See [docs/DESIGN.md](docs/DESIGN.md) for the IPC contract, security model and assumptions.

```mermaid
flowchart LR
    subgraph User["Owner's interactive session (unprivileged)"]
        Tray["PowerGuard.Tray<br/>WPF tray app<br/>(MVVM, CommunityToolkit.Mvvm)"]
        Cli["PowerGuard.Cli<br/>pg.exe"]
    end

    subgraph Other["Any user session (incl. non-owners)"]
        Helper["Session helper<br/>(PowerGuard.Tray.exe --session-helper)<br/>GetLastInputInfo, toasts,<br/>foreground-app sampling"]
    end

    subgraph Svc["PowerGuard.Service (Windows Service, LocalSystem)"]
        Pipe["PipeServer<br/>\\\\.\\pipe\\PowerGuard<br/>DACL: owner + SYSTEM"]
        Auth["ClientIdentityResolver<br/>+ OwnerAuthorizer"]
        Disp["RequestDispatcher<br/>(command handlers)"]
        Cfg["ConfigStore<br/>config.json"]
        Trig["TriggerEngine<br/>(ITrigger plug-ins)"]
        Sess["SessionLimitTracker"]
        Act["ActionCoordinator<br/>(one pending system action)"]
        Usage["UsageRecorder<br/>+ heartbeat"]
        Audit["AuditLog"]
        Rep["ReportService<br/>(daily / weekly)"]
        W32["Win32 adapters<br/>ISessionManager · IPowerManager<br/>IIdleMonitor · IFileAclManager"]
    end

    subgraph Data["%ProgramData%\\PowerGuard (ACL: SYSTEM + owner)"]
        CfgFile[("config.json")]
        Db[("usage.db<br/>SQLite WAL<br/>hash-chained RawEvents")]
        Logs[("logs\\*.log")]
        Reports[("Reports\\*.pdf / *.csv")]
    end

    EventLog[("Windows Event Log<br/>source: PowerGuard")]
    SCM["Service Control Manager<br/>SESSIONCHANGE / POWEREVENT"]

    Tray -- "JSON over named pipe" --> Pipe
    Cli -- "JSON over named pipe" --> Pipe
    Pipe --> Auth --> Disp
    Disp --> Cfg & Act & Usage & Sess & Audit
    Trig --> Act
    Sess --> Act
    Act --> W32
    SCM --> Usage & Sess & Trig
    Helper -- "inherited anonymous pipe<br/>(launched via CreateProcessAsUser)" --> Usage
    W32 -. "CreateProcessAsUser(WTSQueryUserToken)" .-> Helper
    Cfg --> CfgFile
    Usage --> Db
    Audit --> Logs & EventLog & Db
    Rep --> Reports
```

## Status

| Phase | Scope | State |
|---|---|---|
| 1 | Solution skeleton, Core models, config + validation + ACLs, service with named-pipe IPC and owner auth | **Done** |
| 2 | Session enumeration, logoff (single/all), shutdown/restart with countdown and cancel, CLI | **Done** |
| 3 | Tray app, pending actions, settings shell, warnings/toasts | **Done** |
| 4 | Session-time logoff, daily allowance, scheduled logoff, extend/cancel | **Done** |
| 5 | Usage logging: events, SQLite, heartbeat, session reconstruction, `pg usage` | **Done** |
| 6 | Trigger engine and all triggers | **Done** |
| 7 | Usage and Audit UI, CSV/PDF exports, scheduled reports, hotkey, password re-prompt, WiX installer, build/sign script | **Done** |

## Layout

```
src/PowerGuard.Core      net8.0   config, validation, IPC contract + dispatcher, owner authorization, abstractions
src/PowerGuard.Service   Windows  Windows Service: pipe server, token checks, ACLs, Event Log
src/PowerGuard.Cli       Windows  pg.exe
src/PowerGuard.Tray      Windows  WPF tray app; also the per-session helper (--session-helper)
tests/PowerGuard.Tests            xUnit + Moq
installer/                        WiX v4 MSI (Package.wxs)
scripts/build.ps1                 build, test, publish, sign (signtool), MSI
scripts/Install-Dev.ps1           developer install without an MSI (elevated)
```

## Build and test

```powershell
dotnet build PowerGuard.sln
dotnet test tests/PowerGuard.Tests
```

On Windows all tests run. On Linux/macOS everything builds with `EnableWindowsTargeting` (the WPF
tray needs an SDK that ships the WindowsDesktop targets, i.e. Microsoft's own build), and the tests
that need real pipes, tokens and ACLs are skipped.

## Install

```powershell
./scripts/build.ps1 -CertThumbprint <code-signing cert thumbprint>   # or -PfxPath/-PfxPassword; omit to build unsigned
msiexec /i artifacts\msi\PowerGuard.msi                              # owner = the user running setup
msiexec /i artifacts\msi\PowerGuard.msi OWNERSID=S-1-5-21-… /qn      # silent, someone else as owner
msiexec /x artifacts\msi\PowerGuard.msi KEEPLOGS=1                   # uninstall but keep %ProgramData%\PowerGuard
```

The MSI installs the service (LocalSystem, delayed auto-start, restart on failure, locked-down service
DACL), registers the `PowerGuard` Event Log source, records the owner SID in HKLM, puts `pg` on PATH, and
starts the tray at sign-in for the owner only. Uninstall removes the service, the event source
registration, the Run entry and, unless `KEEPLOGS=1`, `%ProgramData%\PowerGuard`. The MSI is built on
Windows only (CI uploads it as an artifact); signing needs the Windows SDK's `signtool`.

## Try it

From an elevated PowerShell prompt in the repository root:

```powershell
./scripts/Install-Dev.ps1            # owner = you; use -Owner PC\name to choose someone else
& "$env:ProgramFiles\PowerGuard\pg.exe" status
& "$env:ProgramFiles\PowerGuard\pg.exe" config get
pg sessions                      # who is signed in
pg shutdown --in 10m             # warnings at T-5 and T-1, then shutdown
pg cancel
pg logoff --user kid --in 2m     # graceful: warns, waits gracePeriodSeconds, then signs out
pg logoff --all --force
pg lock                          # locks your own sessions
```

Notes on Phase 2 behaviour:
- Only one action can be pending; a second request gets `Conflict` until `pg cancel`.
- Countdowns are wall-clock deadlines re-checked every 15 s, so a countdown that spans sleep fires right
  after resume instead of drifting.

Phase 3 adds:
- The tray app (owner only): Shut down / Restart (Now, 5, 15, 30, 60 min, Custom), Sleep/Lock, Log off
  (Me, each signed-in user, All), Pending action (Cancel, Extend +15/+30/+60), Usage today, Settings, Exit.
  A countdown banner with Cancel and +15 shows while an action is pending. Light/dark follows Windows.
- Settings window with the eight tabs; General, Users & Session Limits, Notifications and About are live,
  the rest fill in with later phases.
- A session helper the service starts in every signed-in session (`PowerGuard.Tray.exe --session-helper`,
  via `CreateProcessAsUser`). It reports idle time from `GetLastInputInfo`, shows toast-style warnings,
  locks with `LockWorkStation`, and (only if enabled) samples the foreground app. If it isn't running,
  warnings fall back to `WTSSendMessage`.
- `SERVICE_CONTROL_SESSIONCHANGE` and power events are now handled by the service host.

Phase 4 adds:
- Session limits: default 60 min (off until enabled in Settings), per-user overrides, `limitBasis`
  LoggedIn or Active (Active = unlocked with input within the idle threshold). Warnings at T-10/5/1.
- Daily allowances per user across all sessions, split at local midnight and saved to
  `limits-state.json` so a reboot doesn't reset them. Sleep and service downtime are never counted.
- The owner can be exempted. Extend (+15/+30/+60) or cancel a session's limit from the tray's
  Session limits menu or with `pg limits extend <session> <minutes>` / `pg limits cancel <session>`.
- Clock-time schedules (e.g. log everyone off at 22:30 on school nights) on the Schedule tab. They are
  DST-safe: a time in the spring-forward gap runs at the first valid minute; a repeated fall-back time
  runs once.

Phase 5 adds usage logging to `%ProgramData%\PowerGuard\usage.db` (SQLite, WAL, inside the
SYSTEM + owner folder):
- **RawEvents** (append-only; UPDATE/DELETE blocked by triggers): boot, shutdown, restart, sleep,
  hibernate, resume, unexpected shutdown (no clean-shutdown marker; Event ID 6008 noted), logon, logoff,
  lock, unlock, remote/console connect and disconnect, idle/active transitions (idle threshold, default
  5 min), every warning shown, and PowerGuard's audit trail (who or which trigger caused each action,
  extensions, cancellations, rejected callers). Each row stores UTC, the local offset, user SID/name,
  session id, and `SHA-256(previous hash ‖ row)`.
- A heartbeat every 60 s. After a crash, open sessions are closed at the last heartbeat and flagged
  "estimated end".
- **UsageSessions** and **DailySummary** are derived nightly and stored as new revisions (never edited).
  **AppUsage** is filled only when foreground-app tracking is switched on.
- Completed months are archived to `archive\usage-YYYY-MM.csv.gz`; rows older than `retentionDays`
  (default 365) are then removed, and the chain stays verifiable from the archive point.

```powershell
pg usage today
pg usage --from 2026-12-01 --to 2026-12-12 --user kid
pg usage export --format csv --out C:\Reports\usage.csv
pg usage verify        # "Integrity verified (N rows)" or "Integrity broken at row N"
```

Phase 6 adds the trigger engine (`ITrigger` with Start/Stop/Evaluate and a `TriggerFired` event;
new types plug in through `TriggerFactory.Register`). Triggers are edited on the Triggers tab:

| Trigger | Parameters |
|---|---|
| Countdown | `minutes` |
| Scheduled | `time=HH:mm`, optional `days=Mon,Tue`, `onceOn=yyyy-MM-dd` |
| SessionDuration / DailyAllowance | `minutes` |
| SystemIdle | `minutes` (every signed-in session idle, locked or disconnected) |
| BatteryLow | `percent` (only while on battery) |
| CpuLow | `percent`, `minutes` (e.g. when a render finishes) |
| ProcessExit | `process` (e.g. `setup.exe`, `ffmpeg.exe`; must have been seen running) |
| NetworkDisconnected | `minutes` |
| NetworkSlow | `kbps`, `minutes` (e.g. when a download finishes) |
| RemoteDisconnected | `minutes` (logs that RDP session off) |
| WorkstationLocked | `minutes` (logs that user off) |

All triggers also take `warnSeconds` (default 60) and `debounceMinutes` (default 5). Safety rules: a
trigger never acts without the visible countdown unless it is marked Silent; only one action can be
pending (a trigger that fires while another action is pending is skipped and audited); and
`pg pause --for 2h` (or the tray's Pause menu) suspends triggers, schedules and automatic logoffs.

Signed in as any other user, `pg status` prints "PowerGuard is managed by another user." and the
attempt shows up in the Application Event Log (source PowerGuard) and in
`%ProgramData%\PowerGuard\logs`.

To change ownership: `pg set-owner PC\newowner` from the owner's elevated prompt. If the owner
account is lost, an administrator runs `PowerGuard.Service.exe --reset-owner PC\newowner` and
restarts the service.

Phase 7 adds:
- **Usage tab**: date range (with This week / This month / Last 90 days), user filter, "active time only";
  cards for today, this week, this month, average and longest session; a calendar heatmap; a
  day-by-day timeline (active / idle / locked / disconnected, hover for times, zoom slider or Ctrl+wheel);
  Export CSV and Export PDF (the tray writes the file with your own rights).
- **Audit Log tab**: last 500 audit events (read from the hash-chained log, so they survive restarts),
  filters by category, severity and text, CSV export, and hash-chain integrity status with "Verify now".
  CLI: `pg audit --severity warning --max 50`.
- **PDF reports** (no third-party library): totals, a daily table with stacked active/idle/locked bars,
  machine powered-on time, estimated-end markers.
- **Scheduled reports**: daily and/or weekly, PDF or CSV, saved to `%ProgramData%\PowerGuard\Reports`
  and pruned after `keepDays` (Notifications tab, or `usageLogging.reports` in config).
- **Global hotkey** (default Ctrl+Alt+Shift+S, configurable on the General tab) opens the tray menu at
  the mouse pointer.
- **Password re-prompt** (General tab, "Ask for my Windows password…"): "Log off ALL" and ownership
  transfer then need your Windows password, checked by the service with `LogonUser`.
- The service re-applies its own DACL at start-up and after an ownership change.
