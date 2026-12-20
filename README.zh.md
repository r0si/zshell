# Zshell

Zshell 是一个自托管的 C2 框架。服务端是单个 Go 程序，数据存在内嵌的 SQLite 里；操作端是 Windows 上的原生 Qt 6 Widgets 应用。构建脚本会把两者一起编译打包，客户端启动时自己在回环地址拉起服务端，所以本地运行不用配置，也不用登录。

[![CI](https://github.com/r0si/zshell/actions/workflows/ci.yml/badge.svg)](https://github.com/r0si/zshell/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English](README.md) · **中文**

> 只在你自己拥有或已取得书面许可的系统上使用 Zshell。见 [LICENSE](LICENSE)。

## 构建与运行

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-qt-client.ps1
```

脚本会编译 `zshell-server.exe` 和 Qt 客户端，跑一遍客户端测试，把产物放到 `dist/zshell-qt/`。启动 `dist/zshell-qt/zshell-qt.exe` 即可。

- 客户端用 `-local-loopback-noauth` 在 `127.0.0.1` 拉起同目录的 `zshell-server.exe`，然后打开控制台。本地模式没有登录。
- 要连远程 Teamserver，用 `go build -o zshell-server ./cmd/server` 构建无头服务端，再从客户端的连接对话框接入。远程服务端仍走正常的登录流程。
- 本地数据在 `%APPDATA%\Zshell\data`：SQLite 数据库、生成的载荷和日志。
- 回环流量使用自签名证书。Beacon 监听器遵循 `server.tls_enabled`。连接远程服务端时，客户端首次连接会按 SHA-256 固定证书指纹。

## 能做什么

服务端和植入体共用 `pkg/protocol` 里的一份任务注册表，目前有 <!--fact:tasks-->284<!--/fact--> 个任务规格，覆盖 shell、BOF、execute-assembly、令牌与凭据操作、WMI/WinRM/PsExec/PTH/SOCKS5、持久化、规避、采集和侦察。`GET /api/tasks/specs` 返回这份列表。

Beacon 支持 HTTP(S)、WSS、gRPC、mTLS、H2C、TCP、UDP、QUIC、DNS、ICMP、SSH 和 MQTT（内嵌或外部 broker），另有 SMB/TCP P2P 和外部 C2 做中转。载荷工厂在服务端生成 EXE、DLL、PowerShell 和 ELF，包括 stager、shellcode、Donut 和单行命令。

HTTP Beacon 流量可以用 Malleable C2 配置改写：支持导入 Cobalt Strike 的 `.profile`，也可以用 JSON 配置描述请求和响应的变换、请求头、状态码和副本位置。Qt 客户端还带实时远程桌面和剪贴板同步。

AI 副驾可以接 OpenAI、DeepSeek、Anthropic（Claude）、Command Code 或任意 OpenAI 兼容接口，支持工具调用。两个可选的只读任务（`ai.auto_summarize_on_connect`、`ai.auto_triage_alerts`）会把上线简报和告警研判写进通知栏，不会派发命令。

任务入队前会跑 OPSEC 检查，`POST /api/tasks/preflight` 可以只做预演不真正下发。构建时可以启用 AMSI/ETW 规避和 sleep mask；构建期的静态处理会擦掉 Go build-info 和版本串，并在 `evasion_selfcheck` 里报告实际做了哪些。

其他还有：签名植入体版本和分波次灰度升级，失败可回滚（见 [docs/RELEASES_ROLLOUTS.md](docs/RELEASES_ROLLOUTS.md)）；运行时内存模块（`exec_module`）；外部 MCP 监听；独立的载荷托管端口；自动化规则和 Webhook；以及 `api/openapi.yaml` 里的 OpenAPI 描述。

## 配置

`config.example.yaml` 是参考配置。复制成 `config.yaml`，或者让服务端首次启动时自己生成；缺失的密钥会自动补齐，重启时保留原文件。可以直接改 `config.yaml`，也可以用 `FORGEC2_*` 环境变量覆盖，比如 `FORGEC2_HOST`、`FORGEC2_PORT`、`FORGEC2_AI_API_KEY`、`FORGEC2_BEACON_KEY`。最先会动的几项通常是 `server.port`、`server.tls_enabled`、`implant.default_interval`、`implant.default_jitter`、`ai.provider`、`ai.api_key`、`ai.model` 和 `rate_limit.beacon.*`。

## 环境要求

服务端和植入体需要 Go <!--fact:go-->1.26<!--/fact-->（纯 Go，不用 CGO）。Windows 客户端需要 Qt 6.8.3（`win64_mingw`，带 `qtwebsockets`）、MinGW 13.1、CMake 3.24+ 和 Ninja，系统为 Windows 10/11；`scripts/install-qt6.ps1` 会装好 Qt 工具链。`scripts/build-qt-client.ps1` 负责构建并打包 `dist/zshell-qt/`。测试、门禁和格式要求写在仓库的 agent 说明里。

## 法律声明

Zshell 仅用于授权的安全测试。对任何系统使用前，必须取得所有者的明确书面许可。见 [LICENSE](LICENSE)。
