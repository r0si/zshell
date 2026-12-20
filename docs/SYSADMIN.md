# System Administration Tasks (`sysadmin` module)

This page describes the 12 system-administration additions: the optional `sysadmin` agent module (11 tasks) and the core `remote_message` task. It is the first milestone of the [parity plan](PARITY_PLAN.md).

## Task catalogue

| task type | module | approval-gated | platforms | notes |
|---|---|---|---|---|
| `service_manage` | `sysadmin` | yes | Windows (SCM) / Linux `systemctl` / macOS `launchctl` subset | `command="action\|service[|start_type|binary_path]"`; actions `start, stop, restart, pause, resume, config, delete`. Windows passes SCM constants directly (status polling up to 10 s); Linux maps to `systemctl start/stop/restart/pause/resume/enable/disable` (config/delete return an explicit "not supported" note); macOS supports start/stop/restart only. |
| `proxy_set` | `sysadmin` | yes | Windows only | `command="host:port"`, optional `data` is the `ProxyOverride` string. Writes `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` `ProxyEnable=1` / `ProxyServer` / `ProxyOverride` and calls `InternetSetOption(SETTINGS_CHANGED)` + `InternetSetOption(REFRESH)`. |
| `proxy_clear` | `sysadmin` | yes | Windows only | Sets `ProxyEnable=0` and refreshes WinINET; leaves the stored `ProxyServer` value intact for inspection. |
| `hosts_get` | `sysadmin` | no | Windows / Linux / macOS | Read-only dump of the hosts file (`%SystemRoot%\System32\drivers\etc\hosts` or `/etc/hosts`). |
| `hosts_add` | `sysadmin` | yes | Windows / Linux / macOS | `command="ip|hostname"`. IP and hostname are validated server- and agent-side; newlines/NUL/pipes are refused so a mapping can never inject a new line or task field. Duplicate mappings are no-ops; existing bytes are preserved (CRLF/LF kept). |
| `hosts_remove` | `sysadmin` | yes | Windows / Linux / macOS | `command="hostname[|ip]"`; removes lines whose first hostname matches (case-insensitive) and optionally whose address also matches. Comments are untouched. |
| `reg_list` | `sysadmin` | no | Windows only | Read-only bounded registry viewer: `command` = `HKCU|HKLM|HKU|HKCR|HKCC` path; `data` = `depth=0..3`, `max_entries=1..1000`, `values=true|false`. Returns an indented tree with types and previews (strings/DWORD/QWORD/binary truncated at 512 bytes). |
| `lock_screen` | `sysadmin` | no | Windows / Linux / macOS | Windows `LockWorkStation`; Linux `loginctl lock-session` then `xdg-screensaver lock`; macOS `CGSession -suspend`. |
| `logoff` | `sysadmin` | yes | Windows only | `ExitWindowsEx(EWX_LOGOFF, 0)`. |
| `sleep` | `sysadmin` | yes | Windows / Linux / macOS | `SetSuspendState(FALSE)` after enabling `SeShutdownPrivilege`; `systemctl suspend`; `pmset sleepnow`. |
| `hibernate` | `sysadmin` | yes | Windows / Linux only | `SetSuspendState(TRUE)`; `systemctl hibernate`; macOS returns "not supported". |
| `remote_message` | core (not `webrtc`) | no | Windows / Linux / macOS | One-way operator notice. `command` = text (≤1024 bytes after the shared sanitiser strips NULs/control characters), `data` = optional title (≤128 bytes, defaults to "Operator message"). Uses the existing per-OS `showRemoteMessage` implementation; also remains reachable through a live WebRTC session's `message` frame. |

State-changing tasks (`service_manage`, `proxy_set`, `proxy_clear`, `hosts_add`, `hosts_remove`, `logoff`, `sleep`, `hibernate`) are in `dangerousTaskTypes`: with `security.require_approval: true` they are created as `pending_approval` and need a second operator. Read-only tasks (`hosts_get`, `reg_list`, `lock_screen`, `remote_message`) are not gated.

## HTTP endpoints

All six live on the `agentCmd` group (`/agents/:id`, `agents:write` middleware) and also call `requireOperator()` in the handler. Every one routes through `issueAgentTask` → `createTask` → `dispatchTask`, so tenant scoping, RoE, adaptive OSPEC, capability, kill switch, approval, pending capacity, collaboration lock and audit (`task_create`) behave exactly like every other task.

| endpoint | body (JSON or form) | task |
|---|---|---|
| `POST /agents/:id/service_manage` | `{action, service, start_type?, binary_path?}` | `service_manage` |
| `POST /agents/:id/proxy` | `{enable: bool, server?, override?}` — `enable:false` dispatches `proxy_clear` | `proxy_set` / `proxy_clear` |
| `POST /agents/:id/hosts` | `{op: "get"\|"add"\|"remove", ip?, hostname?}` | `hosts_get` / `hosts_add` / `hosts_remove` |
| `POST /agents/:id/power` | `{action: "lock_screen"\|"logoff"\|"sleep"\|"hibernate"}` | matching task |
| `POST /agents/:id/reg_list` | `{path, depth?, max_entries?, values?}` | `reg_list` |
| `POST /agents/:id/remote_message` | `{text, title?}` (or `command`/`data`) | `remote_message` |

Validation happens before `issueAgentTask`: invalid action, service name, proxy `host:port`/port, IP, hostname, registry hive/depth/max_entries, or oversized message returns `400` and queues nothing. The server re-validates the same rules the agent enforces, so the user sees the error immediately.

## Agent module

`sysadmin` is a selectable build-time module in `internal/payload/agent_modules.go`:

- registry: `task_registry_sysadmin.go`
- exclusive files: `sysadmin.go` (pure parsers + handlers), `sysadmin_windows.go` (SCM, WinINET registry, user32/powrprof, `reg_list`), `sysadmin_other.go` (Linux/macOS command-line implementations), `sysadmin_test.go`

An agent built without `sysadmin` answers these 11 task types with the standard `task type "X" is not compiled into this build: agent module "sysadmin" was excluded at generation time` error. `remote_message` stays in core (`task_registry.go`) and is unaffected by module selection.

## Qt client

`BeaconManageWorkspace` has four tabs (配置 / 持久化 / Token / 系统管理); **系统管理** (`manageSysadminTab`) holds cards for service control, WinINET proxy, hosts file, power/session, registry browse, and operator message, plus an output pane (`manageSysadminOutput`) that shows queued task ids and later appends results/status updates when `AppState::taskUpdated` fires for those task types. Widgets carry `manageSysadmin*` object names for tests (`test_remote_desktop.cpp` checks all six endpoints are POSTed and that the tab count is 4; the P2 interaction/media actions were moved onto the beacon right-click menu, see [INTERACTION_MEDIA.md](INTERACTION_MEDIA.md)).

## Verification

- `go build ./...`, `go vet ./internal/server/ ./internal/payload/ ./pkg/protocol/`, `gofmt` clean.
- Agent cross-compiled for `linux/amd64` and `darwin/arm64` (`CGO_ENABLED=0`); Windows/amd64 is the local host target.
- Qt: `cmake --build --preset windows-mingw-release`, `ctest --preset windows-mingw-release --output-on-failure` → 12/12 passed.
- Go unit tests (`internal/payload/agent/sysadmin_test.go`, `internal/server/handlers_sysadmin_test.go`) are compiled by `go vet` locally; execution happens in CI per `AGENTS.md`.
- Windows-only paths (SCM, WinINET refresh, `LockWorkStation`, `SetSuspendState`, registry) still need a Windows 10/11 VM smoke run before relying on them operationally.
