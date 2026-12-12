# PowerGuard design

This document covers the four items requested before code: the component diagram, the IPC
message contract, the security model, and the assumptions. It is kept in step with the code.

## 1. Component diagram

```mermaid
flowchart LR
    subgraph User["Owner's interactive session (unprivileged)"]
        Tray["PowerGuard.Tray<br/>WPF tray app<br/>(MVVM, CommunityToolkit.Mvvm)"]
        Cli["PowerGuard.Cli<br/>pg.exe"]
    end

    subgraph Other["Any user session (incl. non-owners)"]
        Helper["Session helper<br/>(PowerGuard.Service.exe --session-helper)<br/>GetLastInputInfo, toasts,<br/>foreground-app sampling"]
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
        W32["Win32 adapters<br/>ISessionManager · IPowerManager<br/>IIdleMonitor · IFileAclManager"]
    end

    subgraph Data["%ProgramData%\\PowerGuard (ACL: SYSTEM + owner)"]
        CfgFile[("config.json")]
        Db[("usage.db<br/>SQLite WAL<br/>hash-chained RawEvents")]
        Logs[("logs\\*.log")]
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
```

Project responsibilities:

| Project | Target | Role |
|---|---|---|
| `PowerGuard.Core` | `net8.0` | Config model, validation, serializer, IPC contract and framing, request dispatcher and owner authorization, Win32-free abstractions (`ISessionManager`, `IPowerManager`, `IIdleMonitor`, `IUsageStore`, `IFileAclManager`, `IAuditLog`), trigger engine (Phase 6), usage reconstruction (Phase 5). Everything here is unit-testable on any OS. |
| `PowerGuard.Service` | `net8.0-windows` | Windows Service host, named-pipe server, Win32 adapters (CsWin32), ACLs, Event Log, SQLite. All privileged work. |
| `PowerGuard.Cli` | `net8.0-windows` | `pg` console client. |
| `PowerGuard.Tray` | `net8.0-windows` (WPF) | Tray icon, settings window, warnings. Unprivileged. |
| `PowerGuard.Tests` | `net8.0-windows` | xUnit + Moq. Windows-only tests (real pipe, real ACLs) skip on other OSes. |

## 2. IPC message contract

Transport: named pipe `\\.\pipe\PowerGuard`, byte mode, local clients only.

Framing: each message is a 4-byte little-endian unsigned length followed by that many bytes of
UTF-8 JSON. Maximum frame is 1 MiB; larger frames close the connection. One request gets exactly
one response; a client may send several requests on one connection. Idle connections are closed
after 30 s; a request must arrive in full within 10 s.

Request:

```json
{ "v": 1, "id": "7f0c…", "command": "action.schedule", "args": { "action": "Shutdown", "delaySeconds": 600, "force": false } }
```

Response:

```json
{ "v": 1, "id": "7f0c…", "ok": true, "result": { … } }
{ "v": 1, "id": "7f0c…", "ok": false, "error": { "code": "Unauthorized", "message": "PowerGuard is managed by another user." } }
```

Error codes: `BadRequest`, `UnsupportedVersion`, `UnknownCommand`, `Unauthorized`,
`ElevationRequired`, `ValidationFailed`, `Conflict` (another system action is pending),
`NotFound`, `Internal`.

Server-to-client events (Phase 3) use a second connection opened with `events.subscribe`;
the server then writes frames shaped `{ "v":1, "event":"action.pending", "data":{…} }`.

| Command | Phase | Args | Result |
|---|---|---|---|
| `ping` | 1 | – | `{ serverTimeUtc, version }` |
| `status` | 1 | – | `{ version, ownerSid, ownerName, caller, uptime, paused, pendingAction }` |
| `config.get` | 1 | – | full config |
| `config.set` | 1 | `{ config }` | `{ applied: true }` or `ValidationFailed` with `details[]` |
| `owner.set` | 1 | `{ account }` (`DOMAIN\user` or SID) | `{ ownerSid, ownerName }`; caller must be elevated |
| `sessions.list` | 2 | – | `[{ sessionId, userSid, userName, domain, state, logonTimeUtc, isRemote }]` |
| `action.schedule` | 2 | `{ action, delaySeconds, force, target? { sessionId \| userName \| all } }` | `{ pendingAction }` |
| `action.cancel` | 2 | `{ id? }` | `{ cancelled }` |
| `action.extend` | 4 | `{ sessionId, minutes }` | `{ newDeadlineUtc }` |
| `pause.set` | 6 | `{ minutes }` (0 = resume) | `{ pausedUntilUtc }` |
| `events.subscribe` | 3 | – | event stream |
| `usage.query` | 5 | `{ fromDate, toDate, user?, activeOnly? }` | `{ days[], sessions[] }` |
| `usage.today` | 5 | – | per-user summary |
| `usage.export` | 5/7 | `{ format: csv\|pdf, from, to, user? }` | `{ fileName, contentBase64 }` (client writes the file, so the file lands with the caller's rights) |
| `usage.verify` | 5 | – | `{ verified, rowCount, brokenAtRow? }` |
| `audit.list` | 7 | `{ limit ≤ 500, filter? }` | `[{ … }]` |

## 3. Security model

1. **Owner identity.** Exactly one owner, stored as a SID in `config.json`. The installer writes the
   installing user's SID to `HKLM\SOFTWARE\PowerGuard\InstallOwnerSid` (key ACL: SYSTEM + Administrators).
   On first start the service creates `config.json` from it. Without an owner the service runs but
   answers nothing except `ping`.
2. **Pipe DACL (first gate).** The pipe is created by the service with a protected DACL:
   *Allow* SYSTEM full control, *Allow* owner SID read/write, *Deny* NETWORK (S-1-5-2) everything.
   Nobody else can open it, and the NETWORK deny ACE blocks remote (SMB) clients even if they
   authenticate as the owner. Each new pipe instance is created with the current owner's DACL, and
   the waiting instance is replaced as soon as ownership changes.
3. **Per-request verification (second gate).** For each request the service:
   - calls `ImpersonateNamedPipeClient` (via `RunAsClient`) and reads the thread token's user SID;
   - calls `GetNamedPipeClientProcessId`, opens that process's primary token, reads its user SID
     and `TokenElevation`;
   - requires both SIDs to match each other and the owner (or be SYSTEM).
   Any mismatch returns `Unauthorized` and is audited (Event Log warning + audit row) with the
   caller SID, process id and command.
4. **Elevation-gated commands.** `owner.set` requires the owner's token to be elevated. An optional
   Windows credential re-prompt (`CredUIPromptForWindowsCredentials`) is done client-side before
   `action.schedule` with target `all` and before `owner.set`, then verified service-side with
   `LogonUser` (Phase 7, setting `requireCredentialPrompt`).
5. **Data at rest.** `%ProgramData%\PowerGuard` and everything in it gets a protected DACL with
   only SYSTEM and the owner (full control); inheritance from ProgramData is removed. The service
   re-applies this at every start and after ownership transfer. Config is only written by the
   service (atomic temp-file + replace).
6. **Service DACL.** The installer sets the service security descriptor so only SYSTEM and the
   owner can stop, pause or reconfigure it (Administrators keep READ_CONTROL/WRITE_DAC so an admin
   can recover). Recovery actions: restart after 5 s, 3 times.
7. **Client-side gate.** Tray and CLI check, before showing controls, that the current user SID
   equals the owner SID returned by `status`; on access denied at connect they show
   "PowerGuard is managed by another user".
8. **Session helper.** Helpers run as each logged-on user (needed for `GetLastInputInfo` and
   toasts) and never touch the owner pipe; they talk to the service over an anonymous pipe whose
   handle the service passes at `CreateProcessAsUser`. Helpers can only report (idle seconds,
   foreground app) and display notifications; they can't request actions.
9. **Tamper evidence.** `RawEvents` rows carry `SHA-256(prevHash ‖ canonical row)`; `pg usage verify`
   and the Audit tab recompute the chain.

## 4. Assumptions

- Administrators are not a defended boundary. A local admin can take ownership of files or stop
  the service; PowerGuard makes that detectable (hash chain, Event Log, unexpected-shutdown
  detection) but cannot prevent it. The owner is expected to be an administrator for
  installation and `pg set-owner`.
- If the owner account is lost, an elevated administrator recovers with
  `PowerGuard.Service.exe --reset-owner DOMAIN\user` while the service is stopped.
- Local accounts and domain/Azure AD accounts are all identified by SID; names are resolved only for display.
- The tray app runs only for the owner (installed to the owner's Run key). Other users see
  warnings through the session helper (toast) or `WTSSendMessage` as a fallback.
- Times are stored in UTC with the local offset recorded per row, so DST is resolved at read time.
- `usage.export` returns file contents to the client so exports are written with the caller's
  rights, never by SYSTEM into arbitrary paths.
- Email delivery of reports is out of scope; scheduled reports are saved to an owner-chosen folder.
- Build/test runs on Linux CI for Core and the cross-platform tests; Windows-only tests (real pipe
  and ACL behaviour) run on a Windows agent.
