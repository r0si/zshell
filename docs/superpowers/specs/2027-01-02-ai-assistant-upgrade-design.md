# Zshell AI Assistant End-to-End Upgrade Design

**Date**: 2027-01-02  
**Status**: Approved — Ready for Implementation Planning  
**Scope**: Go Teamserver AI Engine (`internal/server/`) + Native Windows Qt 6 Desktop Client (`client-qt/`)

---

## 1. Intent & Why

Zshell's Go Teamserver already includes a substantial AI backend (35+ endpoints, 33 built-in C2 tools, durable SSE runs, multi-provider profiles, approval intents, session branching, attachments, SQLite knowledge-base RAG with phrase reranker, one-shot tactical helpers, and event-driven autopilot). However, in day-to-day operation through the Windows Qt 6 desktop client, the AI assistant feels severely underpowered and disjointed for two compounding reasons:

1. **Severe Client–Backend Capability Gap**: `AiConsoleView` currently wires only 7 basic endpoints (list/create/delete sessions, start/cancel/stream run, list/approve/reject intents) and `SettingsView` only exposes the legacy single-provider `/ai/config` form. Multi-model switching, connectivity testing, reasoning/token visibility, session rename/branch, attachments/RAG, autopilot toggles, and contextual one-click AI actions from Beacon workspaces are completely inaccessible from the desktop client.
2. **Backend Execution & Closed-Loop Gaps**:
   - `converse()` in `internal/server/ai_stream.go` emits `tool_start` **after** `wg.Wait()` completes tool execution, leaving the UI blind during slow tools (`task_chain`, `web_search`, `execute_command`, MCP).
   - `aiOneShot` and `/api/ai/status` in `internal/server/handlers_ai_assist.go` check only legacy `config.AI.APIKey` and ignore enabled `AIProviderProfile` records, breaking one-shot assist endpoints for multi-profile setups.
   - Approving or rejecting an `AIExecutionIntent` executes the tool and saves `intent.Result`, but neither persists a session message nor injects recent intent outcomes into subsequent runs, breaking the conversation loop right after approval.
   - Binding a `context_agent_id` does not automatically inject that Beacon's live host/task/alert snapshot into the prompt, forcing 2–3 redundant tool calls on every turn.
   - Typed AI collection tools (`queue_collection`) lag behind recent C2 capabilities (`hostinfo`, `window_list`, `privesc_check`, `browser_history`, `clipboard_get`).

Upgrading both the backend agent loop and the Qt desktop experience together turns the AI assistant from a bare chat box into a cohesive, approval-safe, context-aware C2 copilot integrated into the operator's live workflow.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Real-time operational transparency**: Operators see live stage updates, real-time `tool_start` before execution, structured tool results, collapsible reasoning traces, and cumulative token usage.
- **Closed-loop approval workflow**: Approving or rejecting a tool intent immediately records and renders the outcome, injects recent intent outcomes into the AI's context, and provides a one-click prompt to have the AI analyze/continue from the result.
- **Full desktop access to existing AI capabilities**: Multi-profile model selection & testing, session search/rename/branch, active-run SSE reconnection, execution mode switches (`low_risk_auto`, `disable_tools`), attachments & knowledge-base RAG drawer, Autopilot configuration, and quick tactical actions.
- **Zero-friction contextual AI assist**: Operators can analyze a terminal/task output, request prioritized next steps for a host, or jump into the AI Console pre-bound to a Beacon directly from `TerminalWorkspace` and `SessionsView`.
- **Smarter, faster backend context**: Automatic bound-Beacon snapshot injection and expanded typed collection tools reduce wasted turns and freeform shell usage.

### Non-Goals
- Replacing Zshell's approval/permission security model or allowing AI to bypass human approval on `write`, `destructive`, or `sensitive` tools.
- Adding new outbound LLM wire protocols beyond the existing OpenAI-compatible and Anthropic/Claude providers in `internal/config`.
- Building a rich-text WYSIWYG editor or custom HTML/WebEngine browser renderer in Qt (stay on Qt Widgets + `QTextBrowser` / QSS).
- Introducing new database drivers or breaking existing HTTP API envelopes (`api/openapi.yaml` coverage must remain 100%).

### Anti-Goals (Failure Conditions Even If Technically Working)
- **Silent safety regressions**: AI must never auto-execute sensitive commands (`execute_command`, credential dumping, lateral movement, persistence, `task_chain`) or bypass tenant/RBAC gates.
- **Focus-stealing or flaky Qt tests**: Every Qt test must pass headlessly under `QT_QPA_PLATFORM=offscreen` with deterministic fake transports.
- **Inline stylesheet drift**: No `setStyleSheet(...)` calls on widgets; all visual tokens and roles must live in `client-qt/resources/styles/light.qss`.
- **Eager network fan-out on launch**: Visiting `MainWindow` must preserve lazy loading — AI endpoints only load when visiting `AiConsole` (or explicitly invoking a contextual AI action).

---

## 3. Approaches Considered

### Approach A (Selected): Full-Stack End-to-End Upgrade in 3 Independently Verifiable Phases
- **Phase 1 (Backend AI Engine, Context & Closed-Loop)**: Fix `tool_start` ordering, unify `aiOneShot`/`/api/ai/status` with `AIProviderProfile` resolution, persist & inject approval intent outcomes, inject bound-Beacon live snapshots, expand `queue_collection` typed actions, and expose Autopilot fields on `/ai/config` & `aiConfigPublicView`.
- **Phase 2 (Qt `AiConsoleView` Comprehensive Upgrade)**: Top control bar (profile selector, `low_risk_auto` toggle, `disable_tools` toggle, token badge), upgraded conversation rendering (persistent reasoning block, structured tool call cards, post-approval result rendering + one-click continue button), session search/rename/branch + active-run SSE reconnect, collapsible right-hand Attachments & Knowledge Base (RAG) drawer, and tactical quick-action bar.
- **Phase 3 (`SettingsView` Multi-Profile & Autopilot + Cross-Workspace AI Assist)**: Multi-profile CRUD + connectivity test table, System Prompt / Engagement Notes & Autopilot settings in `SettingsView`; one-click "AI 分析输出 / 建议下一步 / 带此 Beacon 问 AI" integration in `TerminalWorkspace`, `SessionsView`, and `MainWindow`.
- **Trade-off**: Larger total scope, cleanly bounded into 3 shippable, CI-verified milestones with zero mega-patch risk.

### Approach B (Rejected): Minimal High-Frequency Core Subset Only
- Fix backend bugs + minimal `AiConsoleView` polish; skip RAG/attachments drawer, multi-profile Settings management, Autopilot UI, and workspace AI actions.
- **Why rejected**: Leaves most of the already-built backend AI capabilities unreachable from the desktop client and does not fulfill the operator's goal of a comprehensive AI upgrade.

### Approach C (Rejected): UI-Only Parity Wiring Without Backend Loop Fixes
- Wire all 35+ backend endpoints into Qt while leaving `tool_start` timing, approval loop discontinuity, bound-Beacon context blindness, and collection tool gaps untouched.
- **Why rejected**: Produces a feature-dense UI backed by sluggish tool feedback and broken post-approval continuity.

---

## 4. Technical Constraints & Invariants

1. **Single-Admin Auth & RBAC (`AGENTS.md`)**: Every mutating route keeps `RequirePermission`/`RequireRole` or explicit authorizer (`check:route-auth`). No changes to approval boundaries: `aiApprovalAutoReadOnly` remains strictly read-only.
2. **Backend Static Gates & Lint Debt**: `node scripts/check-backend-gates.mjs` (23/23), `lint-backlog.txt` (`windows=0`, `linux=0`), Go coverage >= 58% (currently 60.7%), OpenAPI coverage 100%, `TestDocsIndexListsEveryPage` green.
3. **No Local Windows `go test`**: Go tests are verified in GitHub Actions CI; locally run `gofmt`, `go vet`, `go build ./...`, `golangci-lint`, `check-backend-gates.mjs`, and Qt `ctest` with `QT_QPA_PLATFORM=offscreen`.
4. **Existing Qt Contracts**:
   - `test_ai_console.cpp` checks lazy load behavior, optimistic user message rollback on `/api/ai/runs` failure, generation guards (`m_viewGen`/`m_sessionGen`) against stale callbacks, and approval card visibility/queueing.
   - `test_domain_views.cpp` checks `styleSheet().isEmpty()` on styled widgets and responsive minimum widths.
   - `TransportIface` already provides `get`, `postJson`, `putJson`, `deleteReq`, `postRaw`, `getStream` — no breaking changes required.

---

## 5. Detailed Design

### Phase 1: Backend AI Engine, Context & Closed-Loop (`internal/server/`)

#### 1.1 Real-Time `tool_start` Emission (`ai_stream.go`)
- In `converse()`, emit `tool_start` (`{"id": tc.ID, "name": tc.Function.Name}`) **before** spawning the tool execution goroutines for `newCalls`, instead of inside the post-`wg.Wait()` outcome loop.
- Keep `tool` (`{"id", "name", "result"}`) emission in deterministic order after `wg.Wait()` completes so `messages` order and test expectations stay deterministic.
- Preserve panic recovery and `ctx.Done()` cancellation safety.

#### 1.2 Multi-Profile Resolution for One-Shot Assist, Status & Config (`handlers_ai_assist.go`, `ai_chat.go`)
- **Design call (builder-settled)**: Mirror `/api/ai/runs` (`resolveAIRunProfile`) for one-shot assist and status so profile-only setups work seamlessly while Autopilot stays explicitly opt-in under `cfg.AI.Enabled`:
  - Update `aiOneShot` (and introduce a principal-aware helper `aiOneShotFor(ctx, principal, system, user, maxTokens)` with fallback when `principal.UserID == 0`) so it resolves provider credentials through `resolveAIRunProfile(principal, nil)` first (enabled default `AIProviderProfile` for the tenant), falling back to legacy `s.aiProviderRequestConfigSnapshot()` when no DB profile exists.
  - Update `aiAssistReadyFor(c)` and `handleAIStatus(c)` to report `enabled: true, has_api_key: true` whenever EITHER legacy config (`cfg.AI.Enabled && (cfg.AI.APIKey != "" || env)`) OR at least one enabled tenant `AIProviderProfile` with a non-empty `APIKey` exists. Expose additive `profile_count` in `/api/ai/status`.
  - In `handleAIConfig` (`ai_chat.go`), allow saving `enabled: true` with an empty legacy `api_key` whenever at least one enabled `AIProviderProfile` with a non-empty `APIKey` exists in the DB — so profile-only admins can toggle `enabled`, `allow_execute`, `system_prompt`, and Autopilot switches in `SettingsView` without entering a duplicate legacy key.
  - Keep `cfg.AI.Enabled` as the Autopilot master switch (`ai_autopilot.go`) so headless background runs never fire unexpectedly unless explicitly enabled.
  - Ensure `handleAIAnalyzeResult`, `handleAISuggestNextSteps`, `handleAINLQuery`, `handleAIGeneratePlaybook`, and `handleAIRunReview` all use `aiAssistReadyFor(c)` and `aiOneShotFor(...)`.

#### 1.3 Approval Closed-Loop Persistence & Context Continuity (`handlers_ai_tools_policy.go`, `handlers_ai_runs.go`, `ai_tools_exec.go`)
- **Approved operator decision**: When an operator explicitly approves an `AIExecutionIntent` via `POST /api/ai/intents/:id/approve` (`reqCtx.ApprovedIntent == true`), treat that human approval as satisfying the AI-level `cfg.AI.AllowExecute` gate for non-sensitive tasks (still enforcing `s.resolveInitialTaskStatus(taskType)` / server-wide `RequireApproval` two-man rule and `isSensitiveCommand` guards), so the operator does not have to approve the same command twice (once in AI Console, once in Tasks).
- In `handleAIIntentApprove`:
  - After saving the executed `AIExecutionIntent` (`status` = `"executed"` or `"failed"`, `Result`, `ResultDigest`), if `intent.SessionID != 0`, insert a durable `db.AIChatMessage` with `SessionID: intent.SessionID`, `RunID: intent.RunID`, `Role: "tool"`, `ToolName: intent.ToolName`, and `Content` set to compact JSON: `{"intent_id": intent.ID, "tool": intent.ToolName, "status": finalStatus, "arguments": intent.ArgumentsDigest, "result": summary}` (keeping secrets redacted and output bounded).
  - Return `tool_name`, `session_id`, and `task_id` (when present) alongside existing `id`, `status`, `result` in the HTTP 200 response.
- In `handleAIIntentReject`:
  - Similarly persist a `db.AIChatMessage` (`Role: "tool"`, `ToolName: intent.ToolName`, `Content`: `{"intent_id": intent.ID, "tool": intent.ToolName, "status": "rejected", "arguments": intent.ArgumentsDigest}`) when `intent.SessionID != 0`.
- In `executeAIBackgroundRun` / `buildAIRunContext`:
  - Query the last 5 decided `AIExecutionIntent` rows (`status IN ('executed','failed','rejected')`) for `run.SessionID` and append a concise `## Recent operator-decided tool intents` block (bounded to 2048 bytes) into the system prompt so the model immediately sees what the operator just approved/rejected and its exact result without re-proposing the same action.

#### 1.4 Bound-Beacon Live Snapshot Injection (`ai_tools_context.go`, `handlers_ai_runs.go`)
- Add `buildAgentFocusSnapshotFor(reqCtx *aiReqCtx, agentID string) string`:
  - Tenant-scoped lookup of `db.Implant` (respecting `PermAgentsRead`).
  - Renders a compact Markdown block (`## Focused Beacon Snapshot (<id>)`): hostname, IP, OS/arch, username/domain, elevated/integrity, status + last_seen + stale indicator, sleep interval/jitter, active alert count on this host, and the latest 5 tasks (`id`, `type`, `status`, short command/error excerpt; redacted via `redactSensitiveResultForAuxiliary`).
  - Bounded to <= 2048 bytes so prompt token budgets stay predictable.
- Call `buildAgentFocusSnapshotFor` in `executeAIBackgroundRun` whenever `req.Context.AgentID != ""` (in addition to fleet-wide `buildSituationSnapshotFor`).

#### 1.5 Expanded Typed AI Collection Tools (`ai_tools_defs.go`, `ai_tools_exec.go`, `handlers_ai_json.go`, `handlers_ai_prompt.go`)
- **Design call (builder-settled, safety boundary)**: Keep all 11 existing entries in `aiCollectionTypes` (`screenshot`, `ps`, `netstat`, `av`, `users`, `drives`, `services`, `beacon_now`, `wallet_collect`, `messaging_token_collect`, `client_exposure_collect`) unchanged for backwards compatibility, and add **only quiet host-recon read-only actions** to `queue_collection` (`low_risk_write`, `PermTasksWrite`):
  - Added: `hostinfo` (`protocol.TaskTypeHostInfo`), `window_list` (`protocol.TaskTypeWindowList`), `privesc_check` (`protocol.TaskTypePrivescCheck`).
- Keep user-data / secret-bearing collectors (`clipboard_get`, `browser_history`, `mimikatz`, `browser_steal`, `cookie_export`, `qq_contacts`, `wechat_history`, `dpapi_*`) **out** of `low_risk_auto` (`queue_collection`) so `low_risk_auto` never silently collects user clipboard/history/credentials without human review.
- Update `ai_tools_defs.go` enum/description, `ai_tools_exec.go` error message, and `defaultAISystemPrompt` in `handlers_ai_prompt.go` to document the full typed recon set and prefer them over freeform `execute_command`.

#### 1.6 Autopilot Fields on `/ai/config` & `aiConfigPublicView` (`ai_chat.go`)
- Extend `aiConfigPublicView()` to include:
  - `auto_summarize_on_connect`, `auto_triage_alerts`, `auto_run_cooldown_seconds`, `auto_run_daily_limit`.
- Extend `handleAIConfig` request struct with optional pointer fields (`*bool` / `*int`) for those 4 Autopilot settings (validating `auto_run_cooldown_seconds` in `0..86400` and `auto_run_daily_limit` in `0..10000`). Omitting them preserves current values for 100% backwards compatibility.

---

### Phase 2: Qt 6 `AiConsoleView` Comprehensive Upgrade (`client-qt/src/ui/views/ai_console_view.{h,cpp}`)

#### 2.1 Layout & Visual Structure (Paper-Light QSS, Zero Inline Styles)
```
+-------------------------------------------------------------------------------------+
| PageHeader: AI · CONSOLE — AI 控制台                                                 |
+-------------------------------------------------------------------------------------+
| [Error Banner (hidden unless error)]                                                |
+--------------------+--------------------------------------------+-------------------+
| 会话侧边栏          | 顶部控制栏 (surface card)                    | 附件与知识库抽屉    |
| [搜索会话...]       | 模型:[Profile下拉] [低危自动放行] [纯对话]   | (可折叠, 默认收起)  |
| [+ 新建] [重命名]   | [展开推理] [知识库/附件(N)]  Tokens: 0      | --- 会话附件 ---   |
| [分支]   [删除]     +--------------------------------------------+ [上传文件]         |
|                    | 对话流 (QTextBrowser + 折叠推理 + 工具条)     | - report.log [晋升]|
| - 战况排查          |                                            | --- 知识库 RAG --- |
| - DC01 提权分析     | [待审批工具卡片 (风险徽章+参数+批准/拒绝)]    | [+ 新建集合]       |
| - Auto: host...    | [审批结果条: 已执行 + "让 AI 继续分析"]      | [x] 内网SOP        |
|                    +--------------------------------------------+ [ ] 漏洞备忘       |
|                    | 快捷战术栏: [战况总览][下一步建议][生成剧本][查历史] |                 |
|                    | 上下文 Beacon:[下拉选择]           状态: 就绪 |                   |
|                    | [多行输入框 (Ctrl+Enter 发送)]   [发送][停止] |                   |
+--------------------+--------------------------------------------+-------------------+
```

- Maintain `QSplitter` (`aiBodySplitter`) between sidebar and center; add an optional collapsible right panel (`aiContextDrawer`, hidden by default so narrow windows stay clean and existing min-width tests stay green) toggled by a toolbar chip (`知识库 / 附件`).
- Add required QSS rules in `client-qt/resources/styles/light.qss` using dynamic properties (zero `setStyleSheet`).

#### 2.2 Top AI Run Control Bar
- **Profile Selector (`m_profileCombo`)**: Lazily loaded via `GET /api/ai/profiles` when `loadSessions()` runs (only when AI Console is visited, preserving MainWindow lazy-load contract; gracefully displays `"默认配置"` if no profiles exist or endpoint returns empty). Passing selected `profile_id` in `POST /api/ai/runs` (and optionally persisting to session via `PUT /ai/sessions/:id`).
- **Execution Mode Toggles**:
  - `m_lowRiskAutoCheck` (`低危自动放行`): Syncs session `write_policy` (`"low_risk_auto"` / `"approval"`) via `PUT /ai/sessions/:id` and sends `context.allow_low_risk_writes: true` in `POST /api/ai/runs`.
  - `m_disableToolsCheck` (`纯对话模式`): Sends `context.disable_tools: true` in `POST /api/ai/runs` for fast, zero-tool chat.
- **Reasoning Toggle (`m_showReasoningCheck`)** & **Token Meter (`m_tokenUsageLabel`)**:
  - Accumulates `prompt_tokens` / `completion_tokens` from SSE `usage` events (`Tokens: in / out`), resetting on session switch.
  - Preserves each assistant turn's `reasoning` text (not discarded on `done`!) and toggles displaying it inside styled quote blocks.

#### 2.3 Enhanced Streaming, Tool Activity & Approval Closed-Loop
- **Live Tool Execution Status**:
  - On `tool_start`, append/update an active tool badge entry (`调用中: <name>`) in `m_liveToolSteps` and update `m_streamStatusLabel`.
  - On `tool` / `tool_result`, mark that step completed/failed with a concise summary and render it cleanly in the conversation (compact formatted snippet instead of raw single-line JSON dump).
- **Approval Result Feedback & Async Task Tracking (`m_continueBar`)**:
  - **Design call (builder-settled)**: When `approvePendingTool(true)` succeeds, parse `body.data` (`status`, `result`, `tool_name`, `task_id`), append a local `tool` message showing `[已批准执行 · <tool>] <result>`, and display `m_continueBar`:
    - If `result` carries an async `task_id` still in `pending`/`running` state, show `任务 #<id> 已下发，等待 Beacon 回传…` alongside a manual **「立即让 AI 跟进」** button; subscribe to `AppState::taskUpdated` so when `task.id == trackedTaskId` reaches `completed`/`failed`, `m_continueBar` automatically updates to `任务 #<id> 已完成 · [让 AI 分析执行结果]`!
    - If the tool already completed synchronously (non-task tool or `wait_for_result=true`), show **「让 AI 继续分析执行结果」** immediately.
  - When `approvePendingTool(false)` succeeds, append `[已拒绝执行 · <tool>]` to the conversation.
- **Active Run Reconnect on Session Switch**:
  - In `selectSession(sessionId)`, after loading `/ai/sessions/:id/messages`, query `GET /api/ai/runs?session_id=<id>&status=active`. If an active `running` / `queued` run exists (guarded by `m_sessionGen`), set `m_activeRunId`, enter streaming state, and call `openRunEventStream(runId)` so switching tabs or sessions never loses an in-progress generation.
  - Also sync `m_beaconCombo` and `m_lowRiskAutoCheck` from the selected session's `context_agent_id` and `write_policy` metadata when available.

#### 2.4 Session Management (Search, Rename, Branch)
- **Filter Box (`m_sessionFilterEdit`)**: Instant client-side substring filter on session titles.
- **Rename (`m_renameSessionBtn`)**: Opens `QInputDialog::getText` (or inline edit) and sends `PUT /ai/sessions/:id` with `{"title": newTitle}`, updating `m_sessions` and `m_sessionList` in place.
- **Branch (`m_branchSessionBtn`)**: Finds the latest persisted numeric message ID in the active session (captured during `selectSession` / message reload) and calls `POST /ai/sessions/:id/branch`, prepending and selecting the new branched session. Disabled cleanly when the session has no persisted messages yet.

#### 2.5 Collapsible Attachments & Knowledge Base (RAG) Drawer
- Only fetches `/api/ai/sessions/:id/attachments` and `/api/ai/knowledge/collections` when the drawer is opened (or when switching sessions while the drawer is already open) — zero extra startup traffic when closed.
- **Session Attachments**:
  - Upload local text/log/code/markdown files via `QFileDialog` -> `multipart/form-data` over `m_api->postRaw("/api/ai/sessions/" + sid + "/attachments", ...)`.
  - List attached files with size, checkbox selection (selected `attachment_ids` sent in `POST /api/ai/runs`), delete (`DELETE /api/ai/attachments/:attachmentID`), and **「晋升至知识库」** button (`POST /api/ai/knowledge/collections/:cid/attachments/:aid`).
- **Knowledge Collections**:
  - List collections with checkboxes; checked collection IDs are sent as `knowledge_collection_ids` in `POST /api/ai/runs` (automatically activating the backend's `search_knowledge` tool and inline RAG injection).
  - Create new collection (`POST /api/ai/knowledge/collections`) and delete owned collection (`DELETE /api/ai/knowledge/collections/:id`).

#### 2.6 Tactical Quick Actions & Public Cross-Workspace Entry Point
- Compact row of chip buttons above the composer:
  - `战况总览` (sends operational situation prompt into active chat)
  - `推荐下一步` (calls `POST /api/ai/suggest-next-steps` for the bound Beacon and renders ranked action cards with risk badges and command hints directly into the conversation — or prompts to select a Beacon if global)
  - `生成剧本` (prompts for goal via input dialog, calls `POST /api/ai/generate-playbook`, renders the drafted steps in conversation with an option to save via `POST /api/ai/save-playbook`)
  - `自然语言查历史` (calls `POST /api/ai/nl-query` and renders matched historical tasks neatly in conversation)
- Add public slot/methods on `AiConsoleView`:
  - `focusBeaconContext(const QString& beaconId, const QString& prefillPrompt = {}, bool autoSend = false)` — selects the Beacon in `m_beaconCombo`, optionally fills `m_promptEdit`, and optionally sends immediately.
  - `analyzeTaskById(const QString& taskId, const QString& beaconId = {})` — switches context to `beaconId` and runs `POST /api/ai/analyze-result` displaying structured summary, severity highlights, and next steps directly in the console.

---

### Phase 3: `SettingsView` Multi-Profile & Autopilot + Cross-Workspace AI Assist (`client-qt/`)

#### 3.1 `SettingsView` AI Management Upgrade (`settings_view.{h,cpp}`)
- Enhance the existing AI settings card (`settingsAiCard`):
  - Add **System Prompt** (`QPlainTextEdit`, compact 3-row height, placeholder explaining blank = default red-team prompt) and **行动备忘 / Engagement Notes** (`QPlainTextEdit`).
  - Add **Autopilot 自动化开关**:
    - `新 Beacon 上线自动生成只读简报` (`auto_summarize_on_connect`)
    - `告警触发自动 AI 分诊` (`auto_triage_alerts`)
    - `冷却秒数` (`auto_run_cooldown_seconds`) & `每日上限` (`auto_run_daily_limit`)
  - Save all fields atomically through existing `POST /ai/config` and hydrate from `GET /ai`.
- Add a new **多模型 Profile 管理卡片 (`settingsAiProfilesCard`)** inside `SettingsView`:
  - Table listing profiles (`名称`, `提供方`, `模型`, `能力`, `健康状态/延迟`, `默认`).
  - Actions: `新建 Profile`、`编辑`、`设为默认`、`测试连通性` (`POST /api/ai/profiles/:id/test` showing pass/fail + `latency_ms`)、`删除` (`DELETE /api/ai/profiles/:id`).
  - Compact modal `QDialog` for Profile create/edit (`name`, `provider`, `model`, `endpoint`, `api_key`, `supports_reasoning`, `supports_tools`, `enabled`, `is_default`).
  - Refresh profiles lazily when `SettingsView::loadSettings()` runs (graceful degradation if `/api/ai/profiles` returns 403/404).

#### 3.2 Cross-Workspace Contextual AI Assist (`terminal_workspace.{h,cpp}`, `sessions_view.{h,cpp}`, `main_window.{h,cpp}`)
- **`MainWindow`**:
  - Add helper slot `openAiConsoleForBeacon(const QString& beaconId, const QString& prefillPrompt = {}, bool autoSend = false)` and `openAiAnalyzeTask(const QString& taskId, const QString& beaconId = {})` that switches to `WorkDomain::AiConsole`, ensures `AiConsoleView` is initialized, brings the main window forward, and forwards the request to `AiConsoleView`.
  - Expose `AiConsoleView* aiConsoleView() const` accessor (mirroring `sessionsView()`, `topologyView()`, `screenWallView()`).
- **`TerminalWorkspace`**:
  - Track the latest completed/failed `m_lastCompletedTaskId` observed for `m_beacon.id` in `onTaskUpdated`.
  - Add two compact toolbar chips on the action row:
    - `AI 分析最近输出`: Calls `POST /api/ai/analyze-result` for `m_lastCompletedTaskId` and appends a concise formatted `[AI 分析]` block right into the terminal output (summary + highlights + next steps) — works standalone even without leaving the terminal window! Shows a friendly muted message if no task output exists yet or AI is not configured.
    - `问 AI`: Emits `askAiRequested(beaconId, prefillPrompt)` -> `MainWindow::openAiConsoleForBeacon(beaconId, ...)` so the operator can seamlessly escalate a terminal investigation to the full AI Console with the current Beacon pre-selected.
- **`SessionsView`**:
  - Add context-menu actions on a selected Beacon row:
    - `AI 协作分析 (打开 AI 控制台)` -> emits `askAiForBeaconRequested(beaconId)` -> opens AI Console bound to that Beacon.
    - `AI 推荐下一步` -> opens AI Console bound to that Beacon and triggers `suggestNextStepsForBeacon`.

---

## 6. Verification & Acceptance Criteria

Each phase must independently satisfy:
1. **Phase 1 (Go Backend)**:
   - Unit tests for: `tool_start` emitted prior to tool completion (blocking tool barrier test), `aiOneShot` + `/api/ai/status` resolving enabled `AIProviderProfile` when legacy `cfg.AI.APIKey` is blank, `handleAIIntentApprove` / `Reject` persisting `AIChatMessage` and injecting into subsequent run context, `buildAgentFocusSnapshotFor` tenant isolation & content, expanded `queue_collection` actions, and `/ai/config` autopilot field persistence + validation.
   - Local: `gofmt -l`, `go vet`, `go build ./...` (Windows + Linux), `golangci-lint` (`windows=0`, `linux=0`), `node scripts/check-backend-gates.mjs` (23/23).
   - CI: Full GitHub Actions CI `completed/success` (only Fuzz skipped).
2. **Phase 2 (Qt `AiConsoleView`)**:
   - Unit tests in `client-qt/src/tests/test_ai_console.cpp` covering: profile switching & `profile_id` payload, `low_risk_auto` (`PUT /ai/sessions/:id` + `allow_low_risk_writes`) & `disable_tools` toggles, token usage accumulation, persistent reasoning toggle, live `tool_start` -> `tool` result rendering, approval result rendering + continue-analysis action, session filter/rename/branch, active-run SSE reconnect on session switch, attachments/knowledge collection selection in `/api/ai/runs`, tactical quick actions, and preserving existing lazy-load / zero-inline-stylesheet / min-width contracts.
   - Local headless build + `ctest --preset windows-mingw-release --output-on-failure` under `QT_QPA_PLATFORM=offscreen` (100% pass).
   - CI: Full GitHub Actions CI green.
3. **Phase 3 (`SettingsView` + Cross-Workspace Assist)**:
   - Unit tests in `test_domain_views.cpp`, `test_terminal_workspace.cpp`, and `test_main_window.cpp` covering: `SettingsView` multi-profile list/create/test/delete + autopilot & system prompt save, `TerminalWorkspace` AI output analysis & `askAiRequested` signal, and `MainWindow` Beacon-to-AI-Console routing.
   - Local headless Qt `ctest` 100% pass + full GitHub Actions CI green.

---

## 7. Left to the Builder

- Exact C++ helper decomposition inside `client-qt/src/ui/views/` (e.g. whether the Profile edit dialog is an internal helper class in `settings_view.cpp` or a small dedicated dialog file under `client-qt/src/ui/dialogs/`).
- Exact Markdown formatting templates for tool results, reasoning callouts, and one-shot analysis cards (as long as they remain scannable, avoid raw JSON dumps, and respect Paper-Light QSS tokens).
- Exact wording of preset tactical prompts and Chinese UI labels matching Zshell's existing terminology (`Beacon`, `监听器`, `载荷`, `知识库`).
- Helper refactoring to keep functions concise and `golangci-lint` clean.
