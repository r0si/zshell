# AGENTS.md

Instructions for AI coding agents working in this repository.

## Environment & Execution Rules (Windows PowerShell 5.1)

- Shell is **Windows PowerShell 5.1**, not bash: `head`, `grep`, `rm`, `&&` do not work. Use `Select-Object -First N`, `Select-String`, `Remove-Item`, and `if ($?) { ... }`.
- Use `-LiteralPath` for paths containing brackets/spaces; prefer full cmdlet names over aliases.
- **Do not author Go/Markdown source through the shell** (`Set-Content`/`Get-Content`/`[IO.File]::WriteAllLines` corrupt UTF-8 or emit CRLF). Use the dedicated read/edit/write tools, keep LF line endings, and run `gofmt -l`.
- **No local Windows backend test executables**: do not run `go test` or `*.test.exe` on this workstation (they trigger interactive security confirmations). Run backend tests in CI or an isolated environment; report unexecuted backend tests as pending, not passed. Local static checks (`node scripts/check-backend-gates.mjs`, `ctest --preset windows-mingw-release --output-on-failure` in `client-qt/`, `gofmt`, `go vet`, `go build ./...`) remain available. Do not weaken tests/gates or bypass system protection.

## Completion Contract & Acceptance Criteria

"Done" for an optimization round requires every applicable criterion green (recheck tip SHA and deployment before declaring done):

1. **CI on tip**: `completed/success` (only Fuzz skipped).
2. **`node scripts/check-backend-gates.mjs`**: green (all 23 Go backend, OpenAPI, README, and CI static gates).
3. **Lint / gosec debt**: `windows=0`, `linux=0` (`scripts/lint-backlog.txt`).
4. **Go coverage**: ≥ **58%** (`.github/workflows/ci.yml`).
5. **Windows Qt 6 desktop client**: `windows-qt-client` CI job green (`client-qt/` CMake Release build, `ctest --output-on-failure` 100%, and `dist/zshell-qt/` packaging).
6. **Docs**: `TestDocsIndexListsEveryPage` green and every documented path resolves to a registered route (GitHub Pages landing retired).
7. **Knowledge search**: `TestSearchRerankerLiftsPhraseRecall` green in CI (200-chunk SQLite corpus).

Coverage floors are **ratchets**: raise them in the same commit that improves them; never lower a floor to make a regression pass.

## Project Overview

Zshell (version in `VERSION`: `2.7.1`) is a single-operator C/S Go (`net/http` + Gin + pure-Go SQLite) C2 framework: a headless cross-platform Teamserver (`cmd/server`, Linux/Windows) paired with a native Windows Qt 6 Widgets desktop client (`client-qt/`, C++20 / Qt 6.8.3 / MinGW 13.1).

- Headless Teamserver binary: `zshell-server` / `zshell-server.exe` (`go build ./cmd/server`), default port **8000**, config `config.yaml`.
- Windows Desktop client: `dist/zshell-qt/zshell-qt.exe` + bundled `zshell-server.exe` (`powershell -ExecutionPolicy Bypass -File scripts/build-qt-client.ps1`).
- Database: pure-Go SQLite (`github.com/glebarez/sqlite`, no cgo, single-writer pool clamped to 1/1).
- Go version: `go.mod` specifies `1.26.0` with `toolchain go1.26.12`.
- Node version: **24.15+** floor (used for `scripts/check-backend-gates.mjs` and CI shard helpers).

## Qt 6 Windows Desktop Build

- Client source lives in `client-qt/` (`CMakeLists.txt` + `CMakePresets.json`, Qt 6.8.3 `C:\Qt\6.8.3\mingw_64`, MinGW 13.1 `C:\Qt\Tools\mingw1310_64`, CMake >= 3.24, Ninja).
- Provision toolchain: `powershell -ExecutionPolicy Bypass -File scripts/install-qt6.ps1`.
- Build, test & package: `powershell -ExecutionPolicy Bypass -File scripts/build-qt-client.ps1` builds `zshell-server.exe`, configures/builds `client-qt` (`windows-mingw-release`), runs `ctest`, and deploys Qt/MinGW runtimes via `windeployqt` into `dist/zshell-qt/` (never commit `client-qt/build/` or `dist/`).
- Verification commands (from `client-qt/`): `cmake --preset windows-mingw-release`, `cmake --build --preset windows-mingw-release`, `ctest --preset windows-mingw-release --output-on-failure`.

## Static Gates (`node scripts/check-backend-gates.mjs`)

When adding a gate, wire it into `scripts/check-backend-gates.mjs`. Never weaken a gate to pass a change.

| Gate | Enforces |
|---|---|
| `check:route-auth` | Every mutating route across all server files has `RequirePermission`/`RequireRole` or an explicit authorizer (identity/scoping helpers alone do not count). |
| `check:context-keys` | Every Gin `c.Get*` key is written by production code. |
| `check:error-sanitization` | 5xx responses return literals or `sanitizeError(...)`, never raw `err.Error()`. |
| `check:tx-queries` | No outer pool queries inside `Transaction(...)` blocks (prevents SQLite single-conn deadlock). |
| `check:command-separators` | Task commands joined with `"|"` validate fields first (`validateCommandArg` / `credentialCommandHasSeparator`). |
| `check:tenant-scope` | `tenantScope`/`auditTenantScope` only target models with a `tenant_id` column (exceptions: `// check:tenant-scope-ok`). |
| `check:owner-scope` | Handlers accessing tenantless tables by id scope through the owning relationship. |
| `check:mitre-coverage` | Every task type in `attackTacticMap` is a dispatchable spec in `pkg/protocol`. |
| `check:runtime-paths` | Server file ops do not use CWD-relative paths (implants exempt). |
| `check:discarded-results` | Delivery/notification/webhook errors are never discarded (`_ =` or bare calls). |
| `check:http-status` | Outbound HTTP calls check `StatusCode` within 45 lines. |
| `check:guarded-clients` | Outbound SSRF-guarded client lives solely in `guarded_client.go`. |
| `check:goroutine-recovery` | Request-path goroutines include `defer recover()`. |
| `check:test-stdio` | Tests never close `os.Stdout`/`os.Stderr` when cleaning up sinks. |
| `check:etag-impl` | `If-None-Match` parsing lives solely in `etag.go` (`etagMatches` / `ifNoneMatch`). |
| `check:config-drivers` | Database driver checks remain SQLite-only without stale driver branches. |
| `check:win7shim` | Win7 shim mirror stays synced with the primary template. |
| `check:persistence-methods` | Persistence methods match the backend dispatch table. |
| `check:audit-writes` | Sensitive mutations emit audit log entries. |
| `check:binary-size` | Server binary size profiling script and tests remain valid. |
| `check:openapi-envelope` | `api/openapi.yaml` response envelopes match backend schema expectations. |
| `check:readme` | `README.md` and `README.zh.md` facts and skeleton parity match code. |
| `check:ci-diagnostics` | CI lint diagnostics and artifact retention remain intact. |

## Core Backend Invariants

- **Tables without `tenant_id`**: `findOrFail` does not scope by tenant. Scope `agent_status_events`/`one_shot_tasks` through `implants`; `scripts`/`bof_files`/`phishing_templates`/`phishing_campaigns`/`workflows` through `creatorScope`; `ai_attachments`/`ai_chat_sessions` through owner + tenant; `custom_roles` is global admin-only. (`agent_tags`, `agent_groups`, `auto_tag_rules` have `tenant_id`.)
- **In-memory registries**: Always evict lazily on the read path (not only in the 24h `runPeriodicCleanup` sweep). Single-flight reservations must carry expirations (`screenMonitorImplants` / `screenMonitorOps`: 2m, `ntlmRelayStore`: 12h, backup `.fbk.tmp`: 1h, `socksRelayEngine`: 5m, `login_geos`: 7d TTL). Drop payload buffers when sessions end.
- **Audit chain**: Legacy hash is unkeyed; Ed25519 signing via `crypto.audit_signing_key` (`FORGEC2_AUDIT_SIGNING_KEY`) authenticates new rows and `/audit/chain/anchor`. Any deletion must write an `audit_purge` marker first. `/ready` reports chain warnings but stays ready.
- **CSRF**: `POST /api/login` sets `zshell_csrf` to `DeriveCSRFToken(session, csrf_key)`. `CSRFProtect` validates both cookie and `X-CSRF-Token` header on mutations and rotates the cookie on GET/HEAD. E2E flows must login → authenticated GET → mutate with `X-CSRF-Token`.
- **Plane separation**:
  - `server.console_enabled: false` runs beacon-only (no `/api/login`, `/ws`, or operator API — all 404).
  - `server.console_listen` splits the operator plane onto a second Gin engine + listener in the same process (bind failure is fatal).
- **CI test notes**:
  - `go vet ./internal/... ./pkg/... ./cmd/...` excludes `internal/payload/agent` (intentional `unsafe.Pointer` usage; Windows `-race` also trips `checkptr` there, so race tests run on Linux CI).
  - `gofmt` is required on all changed Go files.

## Plugins, Handover Bundles & CLI Utilities

- **Plugin authoring**: Packages contain `manifest.yaml` + entry file (`docs/schemas/plugin-manifest.schema.json`, `docs/PLUGIN_TIERS.md`, `examples/wasm/hello-report`).
  - Scaffold: `go run ./cmd/plugin-init -name <name> -type <command|hook|report> -interpreter <interp> -dir <dir>`
  - Validate & dry-run: `go run ./cmd/plugin-check <dir> -run` (exit code 1 on errors; warnings pass).
  - Sign: `PLUGIN_SIGNING_KEY=<seed> go run ./cmd/sign-plugin <dir>` (`-gen` to generate key). Only `wasm` is sandboxed.
- **AI plugin tools** (`create_plugin`, `run_plugin`, `update_plugin`, `delete_plugin`): stdout ABI is one JSON object (`{"success":true,"output":"..."}` or `{"success":false,"error":"..."}`). Creating/updating never executes; AI may only modify/delete `author == "zshell-ai"` plugins; failed creation cleans up only what it created.
- **Handover bundles** (bundle HTTP routes retired): zips summary, timeline, audit, agents, metadata-only credentials, IOCs, plugins, and `MANIFEST.json` (SHA-256 per member; always included). Optional Ed25519 signing via `FORGEC2_BUNDLE_SIGNING_KEY`; `signature.valid` is distinct from `trusted`.
- **Utilities**:
  - Reset password: `go run ./cmd/reset-password -db data/db/zshell.db -user <user> -pass <newpass>`
  - Mint registration secret: `go run ./cmd/mint-reg-secret -config config.yaml` (`-tenant <n>` optional)
  - C-Implant E2E: `scripts/e2e-c-implant.bat <HOST> <PORT> <USER> <PASS> <AGENT_ID> [TASK_TYPE] [COMMAND]` (builds in `proto/c-implant/`).

## Deploying & Releasing

- Local deploy script: `powershell -ExecutionPolicy Bypass -File scripts/deploy.ps1` (Windows) or `bash scripts/deploy.sh` (Linux/macOS) — handles the headless Go build, detached restart, health/API probes, and `.prev` rollback. The Teamserver serves API/WS only; the Windows Qt 6 desktop client launches `zshell-server.exe` locally or connects to a remote Teamserver.
- Manual detached start on Windows must redirect stdout/stderr (`-RedirectStandardOutput logs\stdout.log -RedirectStandardError logs\stderr.log`) so the process does not hold caller console handles.
- GitHub Release and Docker/container image builds are retired; pushing `v*` tags must not publish binaries or containers.
