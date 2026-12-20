# 👑 Zshell

**自托管、原生 Qt 6 桌面端的 C2 框架。** Go Teamserver（`zshell-server.exe`，内嵌纯 Go SQLite 与载荷工厂）搭配原生 Windows Qt 6 Widgets 桌面客户端（`dist/zshell-qt/zshell-qt.exe`）：本地无需单独部署服务端，也无需账号和密码，打开即作战：<!--fact:tasks-->284<!--/fact--> 个植入体任务规格、9 种传输、服务端载荷工厂与 AI 副驾。

[![CI](https://github.com/r0si/zshell/actions/workflows/ci.yml/badge.svg)](https://github.com/r0si/zshell/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[English](README.md) · **中文**

> ⚠️ **仅限授权安全测试。** 对任何系统使用前，必须持有目标所有者的明确书面许可。见 [LICENSE](LICENSE)。

![Zshell 作战仪表盘](docs/assets/screens/dashboard.png)

## 快速开始

构建 Windows Qt 6 Widgets 客户端与打包 Teamserver 到 `dist/zshell-qt/`：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/build-qt-client.ps1
```

- **运行：** 启动 `dist/zshell-qt/zshell-qt.exe`。本地模式无需登录：客户端会自动以 `-local-loopback-noauth` 在回环地址（`127.0.0.1:0`）拉起同目录的 `zshell-server.exe`，打开即进入仪表盘。
- **远程访问（可选）：** 仍可用 `go build -o zshell-server ./cmd/server` 构建无头服务端用于 VPS 部署（带登录流程），Qt 客户端可通过连接弹窗接入远程 Teamserver。
- **状态：** SQLite 数据库、载荷、插件与日志保存在 `%APPDATA%\Zshell\data` 下。
- **TLS：** 回环控制台使用自签名证书；Beacon 监听器遵循 `server.tls_enabled`，Qt 客户端支持远程 Teamserver 的 SHA-256 证书指纹钉扎（TOFU）。

## 里面有什么

| | |
|---|---|
| 🚀 **原生 Qt 6 桌面端、零外部数据库** | 原生 C++20 / Qt 6.8 Widgets 客户端（`client-qt/`）搭配 Go Teamserver 与纯 Go SQLite；本地模式仅回环可访问，无账号无密码（支持 TLS TOFU 指纹钉扎与原生文件对话框）。 |
| 🧬 **载荷工厂** | EXE / DLL / PowerShell / ELF、XOR Stager、shellcode、Donut 与单行命令，服务端交叉编译。 |
| 📡 **传输** | HTTP(S)、WSS、gRPC、mTLS、H2C、TCP、DNS、ICMP、SSH 与 **MQTT**（内嵌 broker 或外部 broker），另有 SMB/TCP P2P 与外部 C2。 |
| 🤖 **AI 副驾** | DeepSeek、OpenAI、Claude、Command Code 或任意 OpenAI 兼容网关，支持工具调用。可选的事件驱动只读值守（`ai.auto_summarize_on_connect`、`ai.auto_triage_alerts`）会在新主机上线或告警触发时把简报写入通知栏，不派发任何命令。 |
| 🛡️ **OPSEC** | 预检规则引擎与只读任务预演（`POST /api/tasks/preflight`）、AMSI/ETW 规避、sleep mask，以及构建期静态降特征（擦除 Go build-info/版本串）与每次构建如实回传的 `evasion_selfcheck` 报告。 |
| 🧩 **可扩展** | <!--fact:plugins-->0<!--/fact--> 个插件、脚本引擎、工作流自动化、完整的 OpenAPI 接口、对外 **MCP** 工具监听、按需下发的内存模块（`exec_module`），以及独立的只读载荷托管端口。 |
| 📦 **舰队灰度升级** | 签名植入体版本登记与分波次升级：观察窗口、失败自动暂停/回滚、以版本回连确认升级成功（详见 [docs/RELEASES_ROLLOUTS.md](docs/RELEASES_ROLLOUTS.md)）。 |

<!--fact:tasks-->284<!--/fact--> 个任务规格集中在一份注册表，服务端与植入体共用：访问（shell、BOF、execute-assembly、令牌与凭据操作）、横向（WMI、WinRM、PsExec、PTH、SOCKS5）、持久化、规避、采集与侦察。注册表通过 `GET /api/tasks/specs` 对外提供。

## 配置

单个 YAML 文件：[config.example.yaml](config.example.yaml) 即参考，复制为 `config.yaml`（或由 Teamserver 首次启动自动初始化）——服务端会自动补齐缺失密钥并在重启之间保留该文件。可直接编辑 `config.yaml`，或通过 `FORGEC2_*` 环境变量覆盖（`FORGEC2_HOST`、`FORGEC2_PORT`、`FORGEC2_AI_API_KEY`、`FORGEC2_BEACON_KEY` 等）。第一天最常用的配置项是 `server.port` / `server.tls_enabled`、`implant.default_interval` / `default_jitter`、`ai.provider` / `api_key` / `model`，以及 `rate_limit.beacon.*`。

## 环境要求

构建 Teamserver 与植入体需要 Go <!--fact:go-->1.26<!--/fact-->（纯 Go 无 CGO）；构建桌面客户端需要 Windows 10/11 上的 Qt 6.8.3（`win64_mingw` + `qtwebsockets`）、MinGW 13.1、CMake 3.24+ 与 Ninja（可运行 `scripts/install-qt6.ps1` 自动配置）。`scripts/build-qt-client.ps1` 生成并打包 `dist/zshell-qt/`，本地测试、门禁与格式化规则见仓库的 agent 说明。

## 法律声明

Zshell 仅用于**授权的安全测试**。对任何系统使用前，必须取得所有者的明确书面许可。见 [LICENSE](LICENSE)。
