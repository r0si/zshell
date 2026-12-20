# 👑 Zshell

**Self-hosted C2 framework with a native Qt 6 Windows console.** The Go Teamserver (`zshell-server.exe`) with embedded pure-Go SQLite and payload factory pairs with a native Windows Qt 6 Widgets desktop client (`dist/zshell-qt/zshell-qt.exe`): no separate server setup, no account and no password locally. Open the app and the console is ready to operate: <!--fact:tasks-->284<!--/fact--> implant task specs, 9 transports, a server-side payload factory and an AI copilot.

[![CI](https://github.com/r0si/zshell/actions/workflows/ci.yml/badge.svg)](https://github.com/r0si/zshell/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**English** · [中文](README.zh.md)

> ⚠️ **Authorized security testing only.** Hold explicit written permission from the system owner before using Zshell against anything. See [LICENSE](LICENSE).

![Zshell operations dashboard](docs/assets/screens/dashboard.png)

## Quick start

Build the Windows Qt 6 Widgets client and bundled Teamserver into `dist/zshell-qt/`:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-qt-client.ps1
```

- **Run:** launch `dist/zshell-qt/zshell-qt.exe`. There is no login locally: the client auto-starts the bundled `zshell-server.exe` on loopback (`127.0.0.1:0` with `-local-loopback-noauth`), so opening the app goes straight to the dashboard.
- **Remote access (optional):** a headless server is still available for VPS deployments with login (`go build -o zshell-server ./cmd/server`), and the Qt client can connect to remote teamservers from the connection dialog.
- **State:** SQLite database, payloads, plugins and logs live under `%APPDATA%\Zshell\data`.
- **TLS:** the loopback console uses a self-signed certificate; beacon listeners honor `server.tls_enabled` and the Qt client supports SHA-256 certificate pinning (TOFU) for remote teamservers.

## What's inside

| | |
|---|---|
| 🚀 **Native Qt 6 desktop, zero external DB** | Native C++20 / Qt 6.8 Widgets client (`client-qt/`) paired with the Go Teamserver and pure-Go SQLite; loopback-only local mode with no account or password (TLS TOFU pinning & native dialogs). |
| 🧬 **Payload factory** | EXE / DLL / PowerShell / ELF, XOR stagers, shellcode, Donut and one-liners, cross-compiled server-side. |
| 📡 **Transports** | HTTP(S), WSS, gRPC, mTLS, H2C, TCP, DNS, ICMP, SSH and **MQTT** (embedded broker or external), plus SMB/TCP P2P and external C2. |
| 🤖 **AI copilot** | DeepSeek, OpenAI, Claude, Command Code or any OpenAI-compatible gateway, with tool calling. Optional event-driven read-only autopilot (`ai.auto_summarize_on_connect`, `ai.auto_triage_alerts`) writes host-onboarding and alert-triage briefings to the notification feed without firing commands. |
| 🛡️ **OPSEC** | Pre-flight rule engine and read-only task dry run (`POST /api/tasks/preflight`), AMSI/ETW evasion and sleep masks, plus build-time static footprint scrubbing (Go build-info/version erasure) with an honest `evasion_selfcheck` report on every build. |
| 🧩 **Extensible** | <!--fact:plugins-->0<!--/fact--> drop-in plugins, a scripting engine, workflow automation, a full OpenAPI surface, an external **MCP** tool listener, on-demand runtime memory modules (`exec_module`), and a dedicated read-only payload hosting port. |
| 📦 **Fleet rollouts** | Signed agent release registry and cohort-by-cohort upgrades with observation windows, automatic pause/rollback on failure, and version-confirmed success (see [docs/RELEASES_ROLLOUTS.md](docs/RELEASES_ROLLOUTS.md)). |

<!--fact:tasks-->284<!--/fact--> task specs live in one registry consumed by both server and agent: access (shell, BOF, execute-assembly, token and credential operations), lateral movement (WMI, WinRM, PsExec, PTH, SOCKS5), persistence, evasion, collection and recon. The registry is exposed at `GET /api/tasks/specs`.

## Configuration

One YAML file: [config.example.yaml](config.example.yaml) is the reference; copy it to `config.yaml` (or let the Teamserver initialize it on first start) — the server fills in missing secrets and preserves the file across restarts. You can edit `config.yaml` directly or override values via `FORGEC2_*` environment variables (`FORGEC2_HOST`, `FORGEC2_PORT`, `FORGEC2_AI_API_KEY`, `FORGEC2_BEACON_KEY`, …). The knobs that matter on day one are `server.port` / `server.tls_enabled`, `implant.default_interval` / `default_jitter`, `ai.provider` / `api_key` / `model`, and `rate_limit.beacon.*`.

## Requirements

Go <!--fact:go-->1.26<!--/fact--> (pure Go, no CGO) for the Teamserver and implants, plus Qt 6.8.3 (`win64_mingw` + `qtwebsockets`), MinGW 13.1, CMake 3.24+, and Ninja on Windows 10/11 for the desktop client (`scripts/install-qt6.ps1` provisions the Qt toolchain). `scripts/build-qt-client.ps1` builds and packages `dist/zshell-qt/`, and the test suites, gates and formatting rules are listed in the repository's agent instructions.

## Legal

Zshell is for **authorized security testing only**. You must hold explicit written permission from the owner before using it against any system. See [LICENSE](LICENSE).
