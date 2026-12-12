# PowerGuard

A Windows utility that shuts down, restarts or logs off the computer on demand or on triggers,
logs users off after a session limit (default 60 minutes), and keeps a tamper-evident record of
when the machine and each account is used. Exactly one Windows user, the owner, controls it.

See [docs/DESIGN.md](docs/DESIGN.md) for the component diagram, IPC contract, security model and
assumptions.

## Status

| Phase | Scope | State |
|---|---|---|
| 1 | Solution skeleton, Core models, config + validation + ACLs, service with named-pipe IPC and owner auth | **Done** |
| 2 | Session enumeration, logoff (single/all), shutdown/restart with countdown and cancel, CLI | **Done** |
| 3 | Tray app, pending actions, settings shell, warnings/toasts | Next |
| 4 | Session-time logoff, daily allowance, scheduled logoff, extend/cancel | |
| 5 | Usage logging: events, SQLite, heartbeat, session reconstruction, `pg usage` | |
| 6 | Trigger engine and all triggers | |
| 7 | Usage and Audit UI, exports, hotkeys, WiX installer, full tests | |

## Layout

```
src/PowerGuard.Core      net8.0   config, validation, IPC contract + dispatcher, owner authorization, abstractions
src/PowerGuard.Service   Windows  Windows Service: pipe server, token checks, ACLs, Event Log
src/PowerGuard.Cli       Windows  pg.exe
src/PowerGuard.Tray      Windows  WPF tray app (skeleton until Phase 3)
tests/PowerGuard.Tests            xUnit + Moq
scripts/Install-Dev.ps1           developer install (elevated)
```

## Build and test

```powershell
dotnet build PowerGuard.sln
dotnet test tests/PowerGuard.Tests
```

On Windows all tests run. On Linux/macOS the projects other than the WPF tray app build with
`EnableWindowsTargeting`, and the 4 tests that need real pipes, tokens and ACLs are skipped.

## Try Phase 1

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
- Warnings use `WTSSendMessage` boxes for now; Phase 3 switches to toasts via the session helper.
- `pg lock` disconnects the session (which shows the lock screen) until the session helper can call
  `LockWorkStation` in Phase 3.

Signed in as any other user, `pg status` prints "PowerGuard is managed by another user." and the
attempt shows up in the Application Event Log (source PowerGuard) and in
`%ProgramData%\PowerGuard\logs`.

To change ownership: `pg set-owner PC\newowner` from the owner's elevated prompt. If the owner
account is lost, an administrator runs `PowerGuard.Service.exe --reset-owner PC\newowner` and
restarts the service.
