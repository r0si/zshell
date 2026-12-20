# Zshell

Zshell is a self-hosted C2 framework. The server is a single Go binary with an embedded SQLite database; the operator console is a native Windows app built with Qt 6 Widgets. The build script compiles both and packages them together, and the packaged client starts its own server on loopback, so a local run needs no setup or login.

[![CI](https://github.com/r0si/zshell/actions/workflows/ci.yml/badge.svg)](https://github.com/r0si/zshell/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**English** · [中文](README.zh.md)

> Only use Zshell on systems you own or have written permission to test. See [LICENSE](LICENSE).

## Build and run

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-qt-client.ps1
```

The script builds `zshell-server.exe`, compiles the Qt client, runs its tests, and writes the result to `dist/zshell-qt/`. Start `dist/zshell-qt/zshell-qt.exe`.

- The client starts the bundled `zshell-server.exe` on `127.0.0.1` with `-local-loopback-noauth` and opens the console. Local mode has no login.
- To use a remote teamserver, build the headless server with `go build -o zshell-server ./cmd/server` and connect from the client's connection dialog. Remote servers keep the normal login flow.
- Local state lives in `%APPDATA%\Zshell\data`: the SQLite database, generated payloads and logs.
- Loopback traffic uses a self-signed certificate. Beacon listeners follow `server.tls_enabled`. For remote servers the client pins the certificate by SHA-256 on first connection.

## What it does

The server and agent share one task registry in `pkg/protocol`: <!--fact:tasks-->284<!--/fact--> specs covering shell, BOF, execute-assembly, token and credential operations, WMI/WinRM/PsExec/PTH/SOCKS5, persistence, evasion, collection and recon. `GET /api/tasks/specs` returns the list.

Beacons can talk HTTP(S), WSS, gRPC, mTLS, H2C, TCP, UDP, QUIC, DNS, ICMP, SSH and MQTT (embedded or external broker), with SMB/TCP P2P and external C2 for relays. The payload factory builds EXE, DLL, PowerShell and ELF artifacts on the server, including stagers, shellcode, Donut and one-liners.

HTTP beacon traffic can be shaped with Malleable C2 profiles: Cobalt Strike `.profile` files can be imported, and JSON profiles describe request and response transforms, headers, status codes and placement copies. The Qt client also has a live remote desktop view with clipboard sync.

The AI copilot works with OpenAI, DeepSeek, Anthropic (Claude), Command Code or any OpenAI-compatible endpoint, and can call tools. Two optional read-only jobs (`ai.auto_summarize_on_connect`, `ai.auto_triage_alerts`) write onboarding and alert-triage briefings to the notification feed; they never dispatch commands.

OPSEC checks run before a task is queued, and `POST /api/tasks/preflight` performs the same checks as a dry run. Builds can enable AMSI/ETW evasion and sleep masks, and the build-time hardening step erases Go build-info and version strings and reports what it actually did in `evasion_selfcheck`.

Other pieces: signed agent releases with phased rollouts and rollback ([docs/RELEASES_ROLLOUTS.md](docs/RELEASES_ROLLOUTS.md)), runtime memory modules (`exec_module`), an external MCP listener, a dedicated payload hosting port, automation rules and webhooks, and an OpenAPI description in `api/openapi.yaml`.

## Configuration

`config.example.yaml` is the reference. Copy it to `config.yaml`, or let the server create it on first start; missing secrets are filled in and the file is kept across restarts. Edit `config.yaml` directly or override values with `FORGEC2_*` environment variables such as `FORGEC2_HOST`, `FORGEC2_PORT`, `FORGEC2_AI_API_KEY` and `FORGEC2_BEACON_KEY`. The settings most people touch first are `server.port`, `server.tls_enabled`, `implant.default_interval`, `implant.default_jitter`, `ai.provider`, `ai.api_key`, `ai.model` and `rate_limit.beacon.*`.

## Requirements

Go <!--fact:go-->1.26<!--/fact--> (pure Go, no CGO) for the server and implants. The Windows client needs Qt 6.8.3 (`win64_mingw` with `qtwebsockets`), MinGW 13.1, CMake 3.24+ and Ninja on Windows 10/11; `scripts/install-qt6.ps1` installs the Qt toolchain. `scripts/build-qt-client.ps1` builds and packages `dist/zshell-qt/`. Tests, gates and formatting rules are listed in the repository's agent instructions.

## Legal

Zshell is for authorized security testing only. You must hold explicit written permission from the owner before using it against any system. See [LICENSE](LICENSE).
