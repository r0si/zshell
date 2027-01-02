# Zshell AI Assistant End-to-End Upgrade Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Upgrade Zshell's AI assistant end-to-end across the Go Teamserver engine (real-time `tool_start`, multi-profile one-shot assist & Autopilot config, single-step human approval closed-loop with persistent tool messages & context injection, bound-Beacon live snapshot, expanded quiet recon tools) and the Windows Qt 6 desktop client (full `AiConsoleView` rebuild with profiles, reasoning/tokens, tool progress, approval continuation, session rename/branch, active-run SSE reconnect, collapsible Attachments/RAG drawer, tactical quick actions, `SettingsView` multi-profile & Autopilot management, and cross-workspace AI assist from `TerminalWorkspace` and `SessionsView`).

**Architecture:** Deliver in 3 independently verifiable phases matching the approved spec: Phase 1 hardens the Go backend (`internal/server/`) with zero new HTTP routes and full OpenAPI/gate compliance; Phase 2 upgrades `client-qt`'s `AiConsoleView` and `core::AiSession`/`AiMessage` models while preserving lazy loading and Paper-Light QSS discipline; Phase 3 adds multi-profile + Autopilot management to `SettingsView` and wires contextual one-click AI actions from `TerminalWorkspace` and `SessionsView` through `MainWindow`.

**Tech Stack:** Go 1.26 (`net/http`, Gin, GORM, pure-Go SQLite `glebarez/sqlite`), C++20 / Qt 6.8.3 Widgets (MinGW 13.1, CMake/Ninja, `ctest`, QSS).

**Spec:** `docs/superpowers/specs/2027-01-02-ai-assistant-upgrade-design.md`

---

## Global Constraints

- **Shell & file authoring (`AGENTS.md`)**: Windows PowerShell 5.1 only (no `&&`, `||`, `head`, `grep`, `rm -rf`). Use dedicated file tools for all Go/C++/QSS/Markdown edits with LF line endings and `gofmt -l` clean.
- **No local Windows `go test` (`AGENTS.md`)**: Never execute `go test` or `*.test.exe` locally on Windows. Verify Go locally with `gofmt -l`, `go vet`, `go build ./...` (Windows + Linux), `golangci-lint run --new-from-rev=HEAD` (`windows=0`, `linux=0`), and `node scripts/check-backend-gates.mjs` (23/23); verify Go unit/race/smoke tests on GitHub Actions CI (`completed/success`, only Fuzz skipped).
- **Headless Qt testing ALWAYS**: Set `$env:QT_QPA_PLATFORM = 'offscreen'` for every `ctest`, Qt build script, and `git push` (pre-push hook runs Qt tests) so foreground windows never steal focus.
- **Zero inline stylesheets**: Never call `setStyleSheet(...)` on Qt widgets; style all new UI roles/variants via dynamic properties in `client-qt/resources/styles/light.qss`.
- **Security & approval invariants**: Keep single-admin RBAC (`check:route-auth`), tenant isolation (`check:tenant-scope`, `check:owner-scope`), `aiApprovalAutoReadOnly` strictly read-only, server-wide two-man `RequireApproval` intact, and user-data collectors (`clipboard_get`, `browser_history`, `qq_contacts`, `wechat_history`) outside `low_risk_auto`.
- **Lazy-load & OpenAPI invariants**: `MainWindow` must not trigger AI requests before visiting `AiConsole` (or explicitly invoking a contextual AI action). OpenAPI coverage stays 100%, Go coverage >= 58%, `TestDocsIndexListsEveryPage` green.

---

## Review Focus

1. **Stale async callbacks on rapid session / server switch**: In-flight Qt replies (`/api/ai/profiles`, `/api/ai/runs?status=active`, `/attachments`, `/knowledge/collections`, `/approve`, `/suggest-next-steps`) returning after switching sessions or servers must be discarded via `m_viewGen`/`m_sessionGen` guards (pinned in Task 7 & Task 8 tests).
2. **Multi-profile deployments with empty legacy `cfg.AI.APIKey`**: `/api/ai/status`, all 5 one-shot assist handlers, and `POST /ai/config` enabling Autopilot must work cleanly when only an enabled `AIProviderProfile` has a key, while keeping Autopilot gated by `cfg.AI.Enabled` (pinned in Task 2 tests).
3. **Approval boundary under `allow_execute == false` + `RequireApproval == true`**: Approving an `AIExecutionIntent` (`ApprovedIntent: true`) satisfies `allow_execute == false` for normal tasks, yet MUST STILL enforce `isSensitiveCommand` and server-wide `cfg.Security.RequireApproval` so dangerous/sensitive actions remain human/two-man gated (pinned in Task 3 tests).
4. **Cross-tenant isolation of bound-Beacon snapshot & session intent history**: `buildAgentFocusSnapshotFor` and recent-intent prompt injection must strictly scope by `tenant_id` and `session_id`/`owner_id`, returning empty string when targeting a foreign tenant's agent (pinned in Task 3 & Task 4 tests).
5. **CJK UTF-8 truncation, malformed/empty SSE frames, and oversized/invalid attachments**: Truncating Chinese tool results or task outputs must preserve valid UTF-8 boundaries; SSE streams lacking `usage`/`reasoning` or returning non-JSON tool payloads must render cleanly without crashing; uploading invalid attachments shows the error banner without mutating list state (pinned in Task 4, Task 7, and Task 8 tests).

---

## File Structure Map

### Phase 1 (Go Backend)
- Modify: `internal/server/ai_stream.go` — emit `tool_start` prior to goroutine launch.
- Modify: `internal/server/handlers_ai_assist.go` — `aiAssistReadyFor(c)`, `aiOneShotFor(...)` using `resolveAIRunProfile`, `/api/ai/status` additive `profile_count`.
- Modify: `internal/server/ai_chat.go` — `aiConfigPublicView` & `handleAIConfig` Autopilot fields + profile-aware empty-key validation.
- Modify: `internal/server/handlers_ai_tools_policy.go` — persist durable `tool` `AIChatMessage` on approve/reject, return `tool_name`, `session_id`, `task_id`.
- Modify: `internal/server/ai_tools_exec.go` — honor `reqCtx.ApprovedIntent` for `allow_execute` (keeping `isSensitiveCommand` + `resolveInitialTaskStatus`), update `queue_collection` error copy.
- Modify: `internal/server/ai_tools_context.go` — add `buildAgentFocusSnapshotFor` and `buildRecentIntentsSnapshotFor`.
- Modify: `internal/server/handlers_ai_runs.go` — inject focused Beacon snapshot and recent decided intents into `executeAIBackgroundRun`.
- Modify: `internal/server/handlers_ai_json.go`, `internal/server/ai_tools_defs.go`, `internal/server/handlers_ai_prompt.go` — add `hostinfo`, `window_list`, `privesc_check` to `aiCollectionTypes` and update tool schema & default prompt.
- Test: `internal/server/ai_stream_tool_event_test.go`, `internal/server/handlers_ai_assist_test.go`, `internal/server/handlers_ai_test.go`, `internal/server/ai_intents_policy_test.go`, `internal/server/ai_tools_exec_write_test.go`.

### Phase 2 (Qt `AiConsoleView`)
- Modify: `client-qt/src/core/models.h`, `client-qt/src/core/models.cpp` — parse `profileId`, `contextAgentId`, `writePolicy` on `AiSession`, and `toolName`/`reasoning` on `AiMessage`.
- Modify: `client-qt/resources/styles/light.qss` — QSS rules for compact AI control chips, reasoning callout, continue banner, and collapsible context drawer.
- Modify: `client-qt/src/ui/views/ai_console_view.h`, `client-qt/src/ui/views/ai_console_view.cpp` — control bar, reasoning/token/tool rendering, approval result + async task tracking bar, active-run SSE reconnect, session search/rename/branch, collapsible Attachments & RAG drawer, tactical quick actions, public `focusBeaconContext` / `analyzeTaskById`.
- Test: `client-qt/src/tests/test_ai_console.cpp`.

### Phase 3 (Qt `SettingsView` + Cross-Workspace AI Assist)
- Modify: `client-qt/src/ui/views/settings_view.h`, `client-qt/src/ui/views/settings_view.cpp` — System Prompt, Engagement Notes, Autopilot controls, and Multi-Profile CRUD + connectivity test card/dialog.
- Modify: `client-qt/src/ui/workspaces/terminal_workspace.h`, `client-qt/src/ui/workspaces/terminal_workspace.cpp` — track `m_lastCompletedTaskId`, add `AI 分析最近输出` and `问 AI` toolbar actions + `askAiRequested` signal.
- Modify: `client-qt/src/ui/views/sessions_view.h`, `client-qt/src/ui/views/sessions_view.cpp` — add Beacon context-menu AI actions (`askAiForBeaconRequested`, `suggestNextStepsRequested`).
- Modify: `client-qt/src/ui/main_window.h`, `client-qt/src/ui/main_window.cpp` — wire `openAiConsoleForBeacon`, `openAiAnalyzeTask`, and `aiConsoleView()` accessor.
- Test: `client-qt/src/tests/test_domain_views.cpp`, `client-qt/src/tests/test_terminal_workspace.cpp`, `client-qt/src/tests/test_main_window.cpp`.

---

## Phase 1: Backend AI Engine, Context & Closed-Loop

### Task 1: Emit `tool_start` Before Tool Execution in `converse()`

**Files:**
- Modify: `internal/server/ai_stream.go:240-295`
- Test: `internal/server/ai_stream_tool_event_test.go`

**Interfaces:**
- Consumes: `converse()` SSE event channel (`tool_start`, `tool`, `text`, `done`).
- Produces: Real-time `tool_start` events emitted on `ch` for every call in `newCalls` prior to spawning execution goroutines, while keeping `tool` result events emitted in deterministic `newCalls` order after `wg.Wait()`.

- [ ] **Step 1: Add blocking-barrier test in `internal/server/ai_stream_tool_event_test.go`**
  Add `TestConverseEmitsToolStartBeforeToolFinishes(t *testing.T)`: stub an upstream OpenAI SSE response requesting `get_situation` (or an MCP/hookable tool) and use a synchronization channel or observable ordering check verifying that `tool_start` is received from the `converse()` channel BEFORE the tool finishes executing (e.g., via a test-hooked custom tool or `web_search` mock HTTP server holding the response until the test reads `tool_start` from `ch`, then releases the mock server and verifies `tool` arrives afterward).

- [ ] **Step 2: Move `tool_start` emission before goroutine fan-out in `internal/server/ai_stream.go`**
  In `converse()`, right after `messages = append(messages, assistMsg)` and before spawning the `wg` goroutines, loop over `newCalls` and emit `sseEvent{"tool_start", payload}` (respecting `send(...)` cancellation). Remove the duplicate `tool_start` block from the post-`wg.Wait()` loop while keeping `tool` event emission and `messages = append(..., Role: "tool")` in `outcomes` order.

- [ ] **Step 3: Static verification**
  Run: `gofmt -l internal/server/ai_stream.go internal/server/ai_stream_tool_event_test.go`, `go vet ./internal/server/...`, `golangci-lint run --new-from-rev=HEAD ./internal/server`.
  Expected: 0 issues, exit 0.

- [ ] **Step 4: Commit Task 1**
  Commit message: `fix(ai): emit tool_start SSE events before executing tools`

---

### Task 2: Multi-Profile Resolution for One-Shot Assist, `/api/ai/status` & `/ai/config` Autopilot

**Files:**
- Modify: `internal/server/handlers_ai_assist.go:30-240,340-480,550-760`
- Modify: `internal/server/ai_chat.go:25-170`
- Test: `internal/server/handlers_ai_assist_test.go`
- Test: `internal/server/handlers_ai_test.go`

**Interfaces:**
- Consumes: `Server.resolveAIRunProfile(principal aiPrincipal, profileID *uint) (aiResolvedProfile, error)`, `Server.currentAIPrincipal(c *gin.Context) (aiPrincipal, bool)`.
- Produces:
  - `Server.aiAssistReadyFor(c *gin.Context) (aiPrincipal, bool)` — returns true when either an enabled tenant `AIProviderProfile` with a non-empty `APIKey` exists OR legacy `cfg.AI.Enabled && (cfg.AI.APIKey != "" || env)`.
  - `Server.aiOneShotFor(parent context.Context, principal aiPrincipal, system, user string, maxTokens int) (string, error)` — resolves provider via `resolveAIRunProfile(principal, nil)` when `s.db != nil`, falling back to `aiProviderRequestConfigSnapshot()`. Keeps `aiOneShot(parent, system, user, maxTokens)` as a wrapper calling `aiOneShotFor(parent, aiPrincipal{}, ...)`.
  - `/api/ai/status` adds `profile_count` (int) and reflects enabled DB profiles in `enabled`/`has_api_key`.
  - `aiConfigPublicView()` exposes `auto_summarize_on_connect`, `auto_triage_alerts`, `auto_run_cooldown_seconds`, `auto_run_daily_limit`.
  - `POST /ai/config` accepts optional `*bool`/`*int` for those 4 Autopilot fields (validated: cooldown `0..86400`, daily limit `0..10000`) and allows `enabled: true` with blank legacy `api_key` when an enabled `AIProviderProfile` with a key exists in DB.

- [ ] **Step 1: Add unit tests in `internal/server/handlers_ai_assist_test.go` and `internal/server/handlers_ai_test.go`**
  - `TestAIAssistStatusAndOneShotUseEnabledProfileWithoutLegacyKey`: leave `cfg.AI.Enabled = false, cfg.AI.APIKey = ""`, seed an enabled `db.AIProviderProfile` pointing at an `httptest.Server`, assert `GET /api/ai/status` returns `enabled: true, has_api_key: true, profile_count: 1` and `POST /api/ai/suggest-next-steps` succeeds via the profile's endpoint and model.
  - `TestAIConfigAutopilotFieldsAndProfileOnlyEnable`: verify `POST /ai/config` rejects out-of-range cooldown/daily limit (400), allows `enabled: true` with blank `api_key` when an enabled DB profile has a key, persists `auto_summarize_on_connect`/`auto_triage_alerts`/`auto_run_cooldown_seconds`/`auto_run_daily_limit`, and returns them from `aiConfigPublicView()`. Also assert `POST /ai/config` with `enabled: true` and NO legacy key AND NO DB profile still returns 400.

- [ ] **Step 2: Implement `aiAssistReadyFor`, `aiOneShotFor`, and updated `handleAIStatus` in `internal/server/handlers_ai_assist.go`**
  Wire all 5 assist handlers (`handleAIAnalyzeResult`, `handleAISuggestNextSteps`, `handleAINLQuery`, `handleAIGeneratePlaybook`, `handleAIRunReview`) to `aiAssistReadyFor(c)` and `aiOneShotFor(c.Request.Context(), principal, ...)`. Preserve legacy `aiAssistReady()` / `aiOneShot()` signatures for any direct callers.

- [ ] **Step 3: Implement Autopilot fields and profile-aware enable check in `internal/server/ai_chat.go`**
  Extend `aiConfigPublicView()` and `handleAIConfig` request struct with optional pointer fields so existing callers omitting them keep existing values intact.

- [ ] **Step 4: Static verification & commit**
  Run: `gofmt -l`, `go vet ./internal/server/...`, `golangci-lint run --new-from-rev=HEAD ./internal/server`, `node scripts/check-backend-gates.mjs`.
  Commit message: `feat(ai): resolve multi-profiles in assist endpoints and expose autopilot config`

---

### Task 3: Approval Closed-Loop — Single-Step Human Approval, Durable Tool Messages & Intent Context Injection

**Files:**
- Modify: `internal/server/handlers_ai_tools_policy.go:255-345`
- Modify: `internal/server/ai_tools_exec.go:145-185,1455-1475` (plus `execute_command_bulk` and `set_sleep` `allowExec` checks)
- Modify: `internal/server/ai_tools_context.go`
- Modify: `internal/server/handlers_ai_runs.go:560-585`
- Test: `internal/server/ai_intents_policy_test.go`
- Test: `internal/server/ai_tools_exec_write_test.go`

**Interfaces:**
- Consumes: `aiReqCtx.ApprovedIntent`, `db.AIExecutionIntent`, `db.AIChatMessage`.
- Produces:
  - Helper `func (s *Server) aiCanExecuteTask(reqCtx *aiReqCtx) bool` returning `s.aiExecutionEnabled() || (reqCtx != nil && reqCtx.ApprovedIntent)` — used by `execute_command`, `execute_command_bulk`, `queue_collection`, `set_sleep` while still enforcing `isSensitiveCommand` and `s.resolveInitialTaskStatus(taskType) == "pending"` (so two-man `RequireApproval` and sensitive commands stay strictly gated!).
  - `handleAIIntentApprove` and `handleAIIntentReject` persist a durable `db.AIChatMessage{SessionID, RunID, Role: "tool", ToolName, Content: compactJSON}` when `intent.SessionID != 0`, and return `tool_name`, `session_id`, and optional `task_id` alongside `id`, `status`, `result`.
  - `func (s *Server) buildRecentIntentsSnapshotFor(principal aiPrincipal, sessionID uint) string` — loads the last 5 decided `AIExecutionIntent` rows (`status IN ('executed','failed','rejected')`) for `(session_id, tenant_id, owner_id)` and formats a bounded (`<= 2048` bytes, UTF-8 safe via `truncateStr`) `## Recent operator-decided tool intents` prompt section injected by `executeAIBackgroundRun`.

- [ ] **Step 1: Add unit tests in `internal/server/ai_intents_policy_test.go` and `internal/server/ai_tools_exec_write_test.go`**
  - `TestAIIntentApproveQueuesNonSensitiveTaskWhenAllowExecuteFalse`: with `cfg.AI.AllowExecute = false` and `cfg.Security.RequireApproval = false`, approving an `execute_command` intent (`whoami`, `wait_for_result: false`) queues the `db.Task` with status `"pending"` (not `"pending_approval"`), persists a `Role: "tool"` `db.AIChatMessage` in the session, and returns `tool_name`, `session_id`, `task_id` in response JSON.
  - `TestAIIntentApproveStillEnforcesSensitiveAndTwoManRule`: verify (a) `isSensitiveCommand` (`mimikatz`) stays `"pending_approval"` even when `ApprovedIntent == true`, and (b) when `cfg.Security.RequireApproval = true`, approval-flagged task types still start `"pending_approval"`.
  - `TestAIIntentRejectPersistsToolMessageAndInjectsContext`: reject an intent, assert a `Role: "tool"` message with `"status":"rejected"` is stored in the session, assert `buildRecentIntentsSnapshotFor(owner, sessionID)` includes the decision while `buildRecentIntentsSnapshotFor(otherTenant, sessionID)` returns `""` (cross-tenant isolation).

- [ ] **Step 2: Implement `aiCanExecuteTask`, durable tool messages, and `buildRecentIntentsSnapshotFor`**
  - Add `aiCanExecuteTask(reqCtx)` in `internal/server/ai_tools_exec.go` and update `execute_command`, `execute_command_bulk`, `queue_collection`, and `set_sleep` to use it without loosening `isSensitiveCommand` or `resolveInitialTaskStatus`.
  - Update `handleAIIntentApprove` and `handleAIIntentReject` in `internal/server/handlers_ai_tools_policy.go` to save the `db.AIChatMessage` (best-effort log warning if encrypted storage unavailable so the approval response still reflects executed state) and return `tool_name`, `session_id`, `task_id`.
  - Implement `buildRecentIntentsSnapshotFor` in `internal/server/ai_tools_context.go` and call it in `executeAIBackgroundRun` (`internal/server/handlers_ai_runs.go`).

- [ ] **Step 3: Static verification & commit**
  Run: `gofmt -l`, `go vet ./internal/server/...`, `golangci-lint run --new-from-rev=HEAD ./internal/server`, `node scripts/check-backend-gates.mjs`.
  Commit message: `feat(ai): close intent approval loop with durable tool messages and context injection`

---

### Task 4: Bound-Beacon Live Snapshot Injection & Expanded Quiet Recon Tools

**Files:**
- Modify: `internal/server/ai_tools_context.go`
- Modify: `internal/server/handlers_ai_runs.go:565-580`
- Modify: `internal/server/handlers_ai_json.go:160-173`
- Modify: `internal/server/ai_tools_defs.go:688-705`
- Modify: `internal/server/ai_tools_exec.go:1455-1460`
- Modify: `internal/server/handlers_ai_prompt.go`
- Test: `internal/server/handlers_ai_test.go`
- Test: `internal/server/ai_tools_exec_write_test.go`

**Interfaces:**
- Consumes: `db.Implant`, `db.Task`, `db.Alert`, `redactSensitiveResultForAuxiliary`, `implantIsStale`, `truncateStr`.
- Produces:
  - `func (s *Server) buildAgentFocusSnapshotFor(reqCtx *aiReqCtx, agentID string) string` — tenant-scoped & permission-checked (`PermAgentsRead`, `PermTasksRead`, `PermOpsecRead`) Markdown summary (`<= 2048` bytes, UTF-8 safe) of the focused Beacon (identity, OS/arch, user/domain, elevated/integrity, status/stale, sleep/jitter, active alerts on host, last 5 tasks with redacted output/error excerpt). Returns `""` if agent missing or belongs to another tenant.
  - `aiCollectionTypes` adds `"hostinfo": protocol.TaskTypeHostInfo`, `"window_list": protocol.TaskTypeWindowList`, `"privesc_check": protocol.TaskTypePrivescCheck` alongside all 11 existing entries.

- [ ] **Step 1: Add unit tests in `internal/server/handlers_ai_test.go` and `internal/server/ai_tools_exec_write_test.go`**
  - `TestBuildAgentFocusSnapshotScopedAndUTF8Safe`: seed tenant-1 Beacon with CJK hostname/task output + active alert and tenant-2 Beacon; verify tenant-1 snapshot includes hostname, elevated status, active alert count, last 5 tasks, is `<= 2048` bytes, and `utf8.ValidString(snap)`; verify requesting tenant-2 Beacon returns `""`.
  - `TestQueueCollectionSupportsNewQuietReconActions`: verify `hostinfo`, `window_list`, and `privesc_check` succeed through `queue_collection`, while `clipboard_get` and `browser_history` are rejected (outside `low_risk_auto`).

- [ ] **Step 2: Implement `buildAgentFocusSnapshotFor` and wire into `executeAIBackgroundRun`**
  Add `buildAgentFocusSnapshotFor` in `internal/server/ai_tools_context.go` and invoke it in `handlers_ai_runs.go` whenever `req.Context.AgentID != ""`.

- [ ] **Step 3: Expand `aiCollectionTypes`, `ai_tools_defs.go`, `ai_tools_exec.go`, and `handlers_ai_prompt.go`**
  Add `hostinfo`, `window_list`, `privesc_check` to `aiCollectionTypes`, update tool description/enum/error text, and update `defaultAISystemPrompt`.

- [ ] **Step 4: Static verification & commit**
  Run: `gofmt -l`, `go vet`, `go build ./...` (Windows + Linux), `golangci-lint run --new-from-rev=HEAD ./internal/server`, `node scripts/check-backend-gates.mjs`.
  Commit message: `feat(ai): inject bound beacon snapshot and add quiet recon collection tools`

---

### Task 5: Phase 1 Verification & GitHub Actions CI Gate

- [ ] **Step 1: Run full local verification suite**
  Run: `gofmt -l` on all changed Go files, `go vet`, Windows & Linux `go build ./...`, `golangci-lint` (win + linux = 0), `node scripts/check-backend-gates.mjs` (23/23).
- [ ] **Step 2: Push Phase 1 with `$env:QT_QPA_PLATFORM = 'offscreen'` and verify GitHub Actions CI**
  Verify all CI jobs `completed/success` (only Fuzz skipped), coverage >= 58%, OpenAPI 100%, lint debt 0/0.

---

## Phase 2: Qt 6 `AiConsoleView` Comprehensive Upgrade

### Task 6: Extend `AiSession` / `AiMessage` Models & Paper-Light QSS Selectors

**Files:**
- Modify: `client-qt/src/core/models.h:165-205`
- Modify: `client-qt/src/core/models.cpp` (in `AiSession::fromJson` / `AiMessage::fromJson`)
- Modify: `client-qt/resources/styles/light.qss`
- Test: `client-qt/src/tests/test_theme.cpp`, `client-qt/src/tests/test_ai_console.cpp`

**Interfaces:**
- Produces:
  - `core::AiSession` adds `QString profileId`, `QString contextAgentId`, `QString writePolicy` (parsed from `profile_id`, `context_agent_id`, `write_policy`, defaulting safely to empty/`"approval"`).
  - `core::AiMessage` adds `QString toolName` (parsed from `tool_name`) and `QString reasoning` (in-memory per-turn reasoning trace).
  - `light.qss` adds selectors for `QFrame[role="continueBanner"]`, `QFrame[panel="drawer"]`, and compact AI toolbar toggles without breaking existing selectors.

- [ ] **Step 1: Add model parsing & QSS assertions to `test_ai_console.cpp` and `test_theme.cpp`**
  Assert `AiSession::fromJson` reads `profile_id`, `context_agent_id`, `write_policy` and `AiMessage::fromJson` reads `tool_name`; assert `light.qss` contains `role="continueBanner"` and `panel="drawer"`.
- [ ] **Step 2: Implement model field parsing in `models.{h,cpp}` and add QSS rules in `light.qss`**
- [ ] **Step 3: Build & run headless Qt tests (`QT_QPA_PLATFORM=offscreen`)**
  Run: `cmake --build --preset windows-mingw-release; ctest --preset windows-mingw-release -R "test_theme|test_ai_console" --output-on-failure`
  Expected: 100% PASS.
- [ ] **Step 4: Commit Task 6**
  Commit message: `feat(client-qt): extend AI session/message models and add AI console QSS roles`

---

### Task 7: `AiConsoleView` Control Bar, Live Reasoning/Tools/Tokens, Approval Continuation & Active-Run Reconnect

**Files:**
- Modify: `client-qt/src/ui/views/ai_console_view.h`
- Modify: `client-qt/src/ui/views/ai_console_view.cpp`
- Test: `client-qt/src/tests/test_ai_console.cpp`

**Interfaces:**
- Consumes: `core::AiSession`, `core::AiMessage`, `core::AppState::taskUpdated`, `GET /api/ai/profiles`, `PUT /ai/sessions/:id`, `GET /api/ai/runs?session_id=...&status=active`, `POST /api/ai/runs`, `POST /api/ai/intents/:id/{approve,reject}`.
- Produces:
  - Top control bar widgets: `m_profileCombo` (`aiProfileCombo`), `m_lowRiskAutoCheck` (`aiLowRiskAutoCheck`), `m_disableToolsCheck` (`aiDisableToolsCheck`), `m_showReasoningCheck` (`aiShowReasoningCheck`), `m_tokenUsageLabel` (`aiTokenUsageLabel`), `m_drawerToggleBtn` (`aiDrawerToggleBtn`).
  - Inline post-approval continuation banner `m_continueBar` (`aiContinueBanner`) with `m_continueStatusLabel`, `m_continueAskBtn` (`aiContinueAskBtn`), `m_continueDismissBtn` — subscribes to `AppState::taskUpdated` to track async `m_trackedApprovalTaskId`.
  - Live tool step tracker `m_liveToolSteps` rendered during streaming and finalized on `tool`/`tool_result` without losing prior reasoning on `done`.
  - Active-run SSE reconnect on `selectSession(sessionId)` (guarded by `m_sessionGen`).
  - Preserve existing lazy-load invariant: `loadSessions()` loads `/ai/sessions`, `/api/ai/intents?status=pending`, and `/api/ai/profiles` ONLY when AI Console is visited.

- [ ] **Step 1: Add unit tests in `client-qt/src/tests/test_ai_console.cpp`**
  - `profileAndModeTogglesFlowIntoRunPayload`: verify selecting a profile sends integer `profile_id` in `POST /api/ai/runs`; toggling `aiLowRiskAutoCheck` sends `PUT /ai/sessions/:id` with `write_policy: "low_risk_auto"` and `context.allow_low_risk_writes: true`; toggling `aiDisableToolsCheck` sends `context.disable_tools: true`.
  - `reasoningTokensAndLiveToolTimelinePersistAcrossDone`: feed SSE `progress`, `tool_start`, `tool`, `reasoning`, `usage` (`prompt_tokens: 120, completion_tokens: 45`), `text`, `done`; assert token label displays `120 / 45`, reasoning remains visible when `aiShowReasoningCheck` is checked and hidden when unchecked, and non-JSON tool payloads render safely.
  - `approvalDisplaysResultTracksAsyncTaskAndOffersContinue`: mock `POST /api/ai/intents/intent-1/approve` returning `{"id":"intent-1","status":"executed","tool_name":"queue_collection","task_id":42,"result":"{\"task_id\":42,\"status\":\"pending\"}"}`; assert result is appended to conversation, `aiContinueBanner` becomes visible in waiting state, emitting `AppState::taskUpdated` for task `42` (`completed`) switches banner to completed state, and clicking `aiContinueAskBtn` triggers a follow-up run.
  - `selectSessionReconnectsActiveRunAndDropsStaleCallbacks`: mock `GET /api/ai/runs?session_id=10&status=active` returning a `running` run; assert `openRunEventStream` opens `/api/ai/runs/<id>/events`; verify switching to session 11 before the reply returns drops the stale reconnect.

- [ ] **Step 2: Implement control bar, streaming/reasoning/tool/token upgrades, approval continuation & reconnect in `ai_console_view.{h,cpp}`**
  Ensure zero `setStyleSheet(...)` calls and keep `AiConsoleView` minimum width comfortable (`<= 900px`).

- [ ] **Step 3: Build & run headless Qt tests (`QT_QPA_PLATFORM=offscreen`)**
  Run: `cmake --build --preset windows-mingw-release; ctest --preset windows-mingw-release --output-on-failure`
  Expected: 13/13 PASS (check existing `test_ai_console` lazy-load test stays green!).

- [ ] **Step 4: Commit Task 7**
  Commit message: `feat(client-qt): upgrade AI console control bar, live reasoning/tools/tokens, approval loop, and SSE reconnect`

---

### Task 8: `AiConsoleView` Session Search/Rename/Branch, Collapsible Attachments & RAG Drawer, Tactical Quick Actions & Public Entry Points

**Files:**
- Modify: `client-qt/src/ui/views/ai_console_view.h`
- Modify: `client-qt/src/ui/views/ai_console_view.cpp`
- Test: `client-qt/src/tests/test_ai_console.cpp`

**Interfaces:**
- Consumes: `PUT /ai/sessions/:id`, `POST /ai/sessions/:id/branch`, `GET/POST /api/ai/sessions/:id/attachments`, `DELETE /api/ai/attachments/:attachmentID`, `GET/POST/DELETE /api/ai/knowledge/collections`, `POST /api/ai/knowledge/collections/:cid/attachments/:aid`, `POST /api/ai/suggest-next-steps`, `POST /api/ai/generate-playbook`, `POST /api/ai/save-playbook`, `POST /api/ai/nl-query`, `POST /api/ai/analyze-result`.
- Produces (consumed by Phase 3 `MainWindow`):
  - `void AiConsoleView::focusBeaconContext(const QString& beaconId, const QString& prefillPrompt = {}, bool autoSend = false);`
  - `void AiConsoleView::analyzeTaskById(const QString& taskId, const QString& beaconId = {});`
  - `void AiConsoleView::suggestNextStepsForBeacon(const QString& beaconId = {});`
  - Collapsible right drawer `aiContextDrawer` (hidden by default; lazy-loads attachments & collections only when toggled visible) with `selectedAttachmentIds()` and `selectedKnowledgeCollectionIds()` wired into `POST /api/ai/runs`.

- [ ] **Step 1: Add unit tests in `client-qt/src/tests/test_ai_console.cpp`**
  - `sessionSearchRenameAndBranchFlow`: filter session list by substring, rename active session (`PUT /ai/sessions/:id`), branch from last persisted message (`POST /ai/sessions/:id/branch` with numeric `message_id`), and confirm new branched session is prepended and selected.
  - `attachmentsAndKnowledgeDrawerLazyLoadsAndInjectsIntoRuns`: confirm closed drawer makes zero `/attachments` or `/knowledge` requests; opening drawer loads both; uploading a file sends `multipart/form-data` via `postRaw`; error upload displays `aiErrorBanner` without corrupting list; promoting an attachment calls `/api/ai/knowledge/collections/<cid>/attachments/<aid>`; checked attachment/collection IDs appear in `POST /api/ai/runs` (`attachment_ids`, `knowledge_collection_ids`).
  - `tacticalQuickActionsAndPublicEntryPoints`: test `suggestNextStepsForBeacon` (`POST /api/ai/suggest-next-steps`), `analyzeTaskById` (`POST /api/ai/analyze-result`), `runNlQuery` (`POST /api/ai/nl-query`), and `focusBeaconContext` selecting the Beacon and pre-filling prompt.

- [ ] **Step 2: Implement session search/rename/branch, collapsible drawer, tactical quick actions, and public entry points in `ai_console_view.{h,cpp}`**
  Build multipart body cleanly with unique boundary for `postRaw`; guard all async drawer & quick-action callbacks with `m_viewGen`/`m_sessionGen`.

- [ ] **Step 3: Build, run full headless Qt test suite (`QT_QPA_PLATFORM=offscreen`), commit & push Phase 2 CI check**
  Run: `cmake --build --preset windows-mingw-release; ctest --preset windows-mingw-release --output-on-failure`
  Expected: 13/13 PASS, zero inline stylesheets, layout regression tests PASS; push with `QT_QPA_PLATFORM=offscreen` and confirm GitHub Actions CI green.

---

## Phase 3: `SettingsView` Multi-Profile & Autopilot + Cross-Workspace AI Assist

### Task 9: `SettingsView` System Prompt, Engagement Notes, Autopilot & Multi-Profile CRUD + Test

**Files:**
- Modify: `client-qt/src/ui/views/settings_view.h`
- Modify: `client-qt/src/ui/views/settings_view.cpp`
- Test: `client-qt/src/tests/test_domain_views.cpp`

**Interfaces:**
- Consumes: `GET /ai`, `POST /ai/config`, `GET/POST /api/ai/profiles`, `PUT/DELETE /api/ai/profiles/:id`, `POST /api/ai/profiles/:id/test`.
- Produces:
  - Visible `QPlainTextEdit` editors for `system_prompt` (`settingsAiSystemPromptEdit`) and `engagement_notes` (`settingsAiNotesEdit`), plus Autopilot controls (`settingsAiAutoSummarizeCheck`, `settingsAiAutoTriageCheck`, `settingsAiAutoCooldownSpin`, `settingsAiAutoDailyLimitSpin`) hydrated from `GET /ai` and persisted via `POST /ai/config`.
  - New `settingsAiProfilesCard` containing `QTableWidget` (`settingsAiProfilesTable`) + buttons (`新建`, `编辑`, `设为默认`, `测试连通`, `删除`) + compact modal profile dialog (internal helper in `settings_view.cpp`).

- [ ] **Step 1: Add unit tests in `client-qt/src/tests/test_domain_views.cpp`**
  - Verify `SettingsView::refreshSettings()` hydrates `system_prompt`, `engagement_notes`, Autopilot switches/spinners, and populates `settingsAiProfilesTable` from `GET /api/ai/profiles`.
  - Verify `saveAiConfig()` posts the edited `system_prompt`, `engagement_notes`, and all 4 Autopilot fields to `POST /ai/config`.
  - Verify clicking test button posts `POST /api/ai/profiles/<id>/test` and updates health status/latency feedback; clicking delete sends `DELETE /api/ai/profiles/<id>`; clicking set-default sends `PUT /api/ai/profiles/<id>` with `is_default: true`.
  - Verify `styleSheet().isEmpty()` holds for all newly added widgets.

- [ ] **Step 2: Implement System Prompt / Notes / Autopilot editors and `settingsAiProfilesCard` in `settings_view.{h,cpp}`**
  Guard all async profile callbacks with `m_refreshGeneration`; degrade cleanly if `/api/ai/profiles` returns 403/404.

- [ ] **Step 3: Build & run headless Qt tests (`QT_QPA_PLATFORM=offscreen`)**
  Run: `cmake --build --preset windows-mingw-release; ctest --preset windows-mingw-release -R "test_domain_views|test_ai_console" --output-on-failure`
  Expected: PASS.

- [ ] **Step 4: Commit Task 9**
  Commit message: `feat(client-qt): add multi-profile AI management, connectivity testing, and autopilot controls to SettingsView`

---

### Task 10: Cross-Workspace AI Assist (`TerminalWorkspace`, `SessionsView`, `MainWindow`) & Final Full CI Gate

**Files:**
- Modify: `client-qt/src/ui/workspaces/terminal_workspace.h`, `client-qt/src/ui/workspaces/terminal_workspace.cpp`
- Modify: `client-qt/src/ui/views/sessions_view.h`, `client-qt/src/ui/views/sessions_view.cpp`
- Modify: `client-qt/src/ui/main_window.h`, `client-qt/src/ui/main_window.cpp`
- Test: `client-qt/src/tests/test_terminal_workspace.cpp`, `client-qt/src/tests/test_main_window.cpp`, `client-qt/src/tests/test_domain_views.cpp`

**Interfaces:**
- Consumes: `AiConsoleView::focusBeaconContext`, `AiConsoleView::suggestNextStepsForBeacon`, `AiConsoleView::analyzeTaskById`, `POST /api/ai/analyze-result`.
- Produces:
  - `TerminalWorkspace`: tracks `m_lastCompletedTaskId` on completed/failed tasks for `m_beacon.id`; adds `analyzeLastOutputWithAi()` slot (toolbar button `terminalAiAnalyzeBtn` -> calls `POST /api/ai/analyze-result` and appends `[AI 分析]` summary/highlights/next steps inline) and `askAiRequested(QString beaconId, QString prefillPrompt)` signal (toolbar button `terminalAskAiBtn`). Keeps `TerminalWorkspace` minimum width `<= 760px`!
  - `SessionsView`: adds Beacon context-menu actions emitting `askAiForBeaconRequested(QString beaconId)` and `suggestNextStepsRequested(QString beaconId)`.
  - `MainWindow`: adds `AiConsoleView* aiConsoleView() const`, `openAiConsoleForBeacon(beaconId, prefillPrompt, autoSend)`, `openAiAnalyzeTask(taskId, beaconId)`, and wires `SessionsView` and spawned `TerminalWorkspace` signals to `MainWindow` without breaking lazy-load when `AiConsole` has not been visited yet.

- [ ] **Step 1: Add unit tests in `test_terminal_workspace.cpp`, `test_main_window.cpp`, and `test_domain_views.cpp`**
  - `TerminalWorkspace`: emit a completed task for the beacon, click `terminalAiAnalyzeBtn`, assert `POST /api/ai/analyze-result` with numeric `task_id` and formatted `[AI 分析]` summary + highlights appear in output; verify clicking `terminalAskAiBtn` emits `askAiRequested(beacon.id, ...)`; verify `minimumSizeHint().width() <= 760`.
  - `MainWindow`: trigger `openAiConsoleForBeacon("b-1", "analyze", false)` and verify `currentDomain() == WorkDomain::AiConsole`, `aiConsoleView()` initializes and selects `"b-1"` with prefill `"analyze"`; verify lazy-load test in `test_ai_console.cpp` still passes when `AiConsole` is untouched.

- [ ] **Step 2: Implement cross-workspace AI buttons and `MainWindow` routing**
  Keep `TerminalWorkspace` Row 1/Row 2 toolbar widths compact so `minimumSizeHint().width() <= 760` remains green.

- [ ] **Step 3: Full local verification & push for final CI green gate**
  - Run local: `node scripts/check-backend-gates.mjs` (23/23), `cmake --build --preset windows-mingw-release`, `$env:QT_QPA_PLATFORM = 'offscreen'; ctest --preset windows-mingw-release --output-on-failure` (100% pass).
  - Commit & push with `$env:QT_QPA_PLATFORM = 'offscreen'`, wait for GitHub Actions CI run on final tip SHA, and verify `completed/success` (all executed jobs green, only Fuzz skipped).
