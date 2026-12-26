# Interaction, Media and Browser Automation (P2 modules)

This page documents the ten task types added in milestone **M2 (P2)** of the
[parity plan](PARITY_PLAN.md): two-way remote chat, screen recording, hidden
desktops and browser automation. Two new optional agent modules were added
(`interaction`, `browser_automation`); screen recording and hidden desktops
live in the existing `screen` module. Task specs live in
[`pkg/protocol/taskspec_data.go`](../pkg/protocol/taskspec_data.go) (259 specs at
the end of M2; 267 after M3) and every module is selectable at generation time
through `modules` (see [AGENT_MODULES.md](AGENT_MODULES.md)).

None of these ten task types is approval-gated: they are interactive
operator-facing features on the same footing as `screenshot`, `screen_stream_*`
and `remote_message`. All of them still pass through the standard task path:
tenant scope, RoE, OPSEC, agent capability, kill-switch, approval posture,
capacity, collaboration lock and the `task_create` audit row.

## Task catalogue

| task type | module | approval | platforms | notes |
|---|---|---|---|---|
| `remote_chat_open` | `interaction` | no | Windows (Win32 dialogs) | `command="lock=true\|false"` (or empty → false). Creates a topmost window with a read-only transcript (`EDIT`), a single-line reply box and a Send button. `lock=true` makes it a full-screen topmost popup — **not** a Winlogon lock screen; `Alt+F4` or `remote_chat_close` still closes it. Returns `chat open: id=chat-…` immediately (the window runs on its own goroutine and never blocks a task worker). A second `remote_chat_open` while one is open is allowed (each has its own id) but at most one Send dialog is expected on screen. |
| `remote_chat_send` | `interaction` | no | Windows | `command="<session_id>\|<text>"`: only the first `\|` splits the fields, so the operator's text may contain pipes. Text is sanitised (`\r\n\t` → space, control chars/NUL stripped, UTF-8 repaired, ≤1024 bytes) and **displayed, never executed**. Appends `Operator: <text>` to the transcript, then returns every `User: <reply>` line typed since the previous call. No new replies → `delivered …; no new user replies`. Unknown/closed session → explicit error. |
| `remote_chat_close` | `interaction` | no | Windows | `command="<session_id>"`. Posts `WM_CLOSE`, waits for the window goroutine (≤6 s), returns `closed_by=` and the bounded transcript (`transcript (N lines): Operator: … / User: …`). Already-closed/session-not-found is an explicit error. |
| `screen_record_start` | `screen` | no | Windows (`gdigrab`), Linux X11 (`x11grab`), macOS (`avfoundation`) | `command` optional `display=0..8` (0 or absent = whole virtual desktop); `data` optional `fps=1..30` (default 15), `max_seconds=1..3600` (default 600), `fmt=mp4` (only mp4). Locates `ffmpeg` (env `FORGEC2_FFMPEG`, `PATH`, `ffmpeg.exe` beside the agent). Starts one background ffmpeg encoding H.264 (`libx264 -preset veryfast -pix_fmt yuv420p`, no audio) into a temporary `fc2-rec-*.mp4`. Only one active recording per agent; a second start reports the active id. Returns `recording started: id=rec-… fps=… max_seconds=… path=…`. The file is not uploaded by the task; use `download` to fetch it. |
| `screen_record_stop` | `screen` | no | same | Sends `q` on ffmpeg's stdin so the MP4 `moov` trailer is flushed and the encoder exits cleanly; waits up to 8 s, then kills the process and waits up to 3 s more. Returns `recording stopped: id path bytes duration`; a non-zero ffmpeg exit is surfaced as a `warning:` line with its bounded stderr, and an empty/missing output file is an error. If no recording is active → explicit error. |
| `hidden_desktop_start` | `screen` | no | Windows (explicit error elsewhere) | `command` optional executable (default `explorer.exe`; must be a single path/name without shell metacharacters or quotes; resolved via `LookPath`/`filepath.Abs` and must exist), `data` optional arguments (≤4096 bytes, no NUL/CR/LF; never passed through a shell). Calls `CreateDesktopW`, starts the process with `STARTUPINFO.lpDesktop` on that desktop (`CreateProcess`, `SW_HIDE`, `CREATE_UNICODE_ENVIRONMENT\|CREATE_NEW_CONSOLE`), places it in a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, and returns `hidden_desktop started: id=hd-N pid=… program=… desktop=ZshellHD-hd-N`. One active hidden desktop per agent: starting another stops the previous. |
| `hidden_desktop_stop` | `screen` | no | Windows | `command="hd-N"` optional (empty = the active one). Closes the Job Object (which terminates the whole child tree), closes the process handle and calls `CloseDesktop`. Returns `hidden_desktop stopped: id=… pid=… (job closed, desktop released)`. No active desktop or mismatched id → explicit error. |
| `browser_automation_start` | `browser_automation` | no | Windows / Linux / macOS | `command` optional browser executable (path or PATH name; empty = auto-detect Chrome/Chromium/Edge per OS). `data` optional `headless=true\|false` and `proxy=host:port` (optional scheme). Launches a **separate** browser process with `--remote-debugging-port=0`, a fresh `--user-data-dir=<temp>`, `--no-first-run`, `--disable-extensions`, etc.; reads the chosen port from `<temp>/DevToolsActivePort`; reads `http://127.0.0.1:<port>/json/list`; requires the first page target's `webSocketDebuggerUrl` to be `ws://` on `127.0.0.1`/`localhost`/`[::1]`; dials it with `gorilla/websocket` (no proxy). Returns `browser session started: id=br-… pid=… port=… executable=… profile=… headless=…`. At most 2 concurrent sessions. The operator's own browser profile is never touched. |
| `browser_automation_cmd` | `browser_automation` | no | same | `command="br-…"`; `data` = JSON `{"method":"<whitelisted>","params":{…}}` (params optional, object, ≤64 KiB; any other top-level key refused). Sends one CDP request over the session's websocket and returns `session=… method=…` followed by the bounded JSON `result` (≤512 KiB). Asynchronous CDP events and non-matching ids are skipped. CDP errors are returned as task errors. The method whitelist is closed and mirrored server-side (see below). |
| `browser_automation_stop` | `browser_automation` | no | same | `command="br-…"`. Closes the websocket, kills the browser process if it is still running (wait ≤4 s), removes the dedicated temporary profile (`os.MkdirTemp("", "fc2-browser-*")`), returns `browser session stopped: id=… (browser terminated, temporary profile removed)`. Unknown session → explicit error. |

### CDP method whitelist

`Browser.getVersion`, `Page.enable`, `Page.navigate`, `Page.reload`,
`Page.captureScreenshot`, `Page.printToPDF`, `Page.getNavigationHistory`,
`Runtime.enable`, `Runtime.evaluate`, `Input.dispatchKeyEvent`,
`Input.dispatchMouseEvent`, `Input.insertText`, `Network.enable`,
`Network.getCookies`, `Network.getAllCookies`, `Network.clearBrowserCache`,
`DOM.getDocument`, `DOM.querySelector`, `DOM.getOuterHTML`, `DOM.getBoxModel`,
`Emulation.setDeviceMetricsOverride`, `Emulation.clearDeviceMetricsOverride`,
`Target.getTargets`, `Target.activateTarget`.

Anything outside this list (for example `System.exec`, `Browser.close`,
`Target.createTarget`) is refused on the server with `400` (no task queued) and
again on the agent. The server list (`p2BrowserMethods` in
[`internal/server/handlers_p2.go`](../internal/server/handlers_p2.go)) and the
agent list (`browserAutomationMethods` in
[`internal/payload/agent/browser_automation.go`](../internal/payload/agent/browser_automation.go))
are pinned to one literal list by their package tests.

## HTTP endpoints

All four live on the `agentCmd` group (`/agents/:id`, `agents:write`) and also
call `requireOperator()` in the handler. JSON and form bodies are both
accepted; the form whitelist is `op, session_id, text, lock, display, fps,
max_seconds, program, args, desktop_id, executable, headless, proxy, method,
params, format, device_index` (`params` as a JSON string in a form body).

| endpoint | body | tasks dispatched |
|---|---|---|
| `POST /agents/:id/remote_chat` | `{"op":"open","lock":bool}` / `{"op":"send","session_id":"chat-…","text":"…"}` / `{"op":"close","session_id":"chat-…"}` | `remote_chat_open` / `_send` / `_close` |
| `POST /agents/:id/screen_record` | `{"op":"start","display":0-8,"fps":1-30,"max_seconds":1-3600,"format":"mp4"}` / `{"op":"stop"}` | `screen_record_start` / `_stop` |
| `POST /agents/:id/hidden_desktop` | `{"op":"start","program":"explorer.exe","args":"…"}` / `{"op":"stop","desktop_id":"hd-N"}` | `hidden_desktop_start` / `_stop` |
| `POST /agents/:id/browser_automation` | `{"op":"start","executable":"…","headless":bool,"proxy":"host:port"}` / `{"op":"cmd","session_id":"br-…","method":"Page.navigate","params":{…}}` / `{"op":"stop","session_id":"br-…"}` | `browser_automation_start` / `_cmd` / `_stop` |
| `POST /agents/:id/browser_history` | `{"browser":"all"}` or `chrome` / `chromium` / `edge` / `brave` / `firefox` / `safari`; `command` accepted as legacy alias; unknown filter → 400 before a task is queued | `browser_history` |
| `POST /agents/:id/media_devices` | `{"kind":"all"}` (also `cameras` / `microphones`; currently both lists are always returned) | `media_devices` (JSON result) |
| `POST /agents/:id/webcam` | `{"device_index":0-15}` or explicit `{"device":"…"}`; omitted selector = first enumerated camera | `webcam` (base64 JPEG) |
| `POST /agents/:id/mic` | `{"device_index":0-15,"duration":1-60}` (default 5 s) or explicit `{"device":"…"}` | `mic` (base64 16 kHz mono PCM WAV) |

Validation runs before `issueAgentTask`, so malformed requests return `400`
and queue nothing. Session ids must be `chat-…` (≤40 chars) or `br-…` (≤40
chars) with alphanumeric/hyphen/underscore bodies — pipes, spaces and path
separators are refused. `remote_chat_send` text is checked for valid UTF-8,
no NUL and ≤1024 bytes; pipes are allowed inside the text because the agent
splits on the first one only.

### 摄像头与麦克风采集（本轮新增）

- **可用性修复**：此前 `webcam`/`mic` 在 Windows 上硬编码 `dshow video=Integrated Camera` / `audio=Microphone`，在多数机器上（包括本机 `ASUS FHD webcam` 与中文名的麦克风阵列）必定失败；`mic` 还把数字时长当成了设备名。现在 agent 先通过 `media_devices`（Windows/macOS 用 ffmpeg 的 `-list_devices true` 探测，Linux 列出 `/dev/video*` 并把 ALSA `default` 作为唯一麦克风）枚举真实设备，`device_index` 是返回列表中的**位置**（0–15），由 agent 解析为所选平台的具体选择器；macOS 内部使用该条目的原生 AVFoundation 索引。不在设备列表里的索引会被拒绝，而不会退回到“第一个摄像头”。Windows 的 `@device_pnp…` 别名行被忽略，`Stereo Mix` 等回环端点不出现在麦克风列表里。
- **Agent 实现**：`internal/payload/agent/agent_media_capture.go`（新增，自包含，随可选 `collection` 模块一起裁剪）负责设备探测、严格 JSON 选项解析、带超时的 ffmpeg 执行和有界 stderr/输出检查；`agent_webcam.go` 的 `handleWebcam`/`handleMic` 使用它，`handleMediaDevices` 返回 `{"cameras":[{"index":0,"name":"…"}],"microphones":[…]}` 纯 JSON。旧的纯文本 `webcam` 命令（设备名）和 `mic` 命令（`<秒数>` 或 `<秒数> <设备名>`，也兼容仅设备名）仍可用。ffmpeg 查找顺序：`FORGEC2_FFMPEG` → `PATH` 的 `ffmpeg`/`ffmpeg.exe` → Windows 上 agent 同目录的 `ffmpeg.exe`。
- **捕获参数与限制**：`webcam` 拍摄一帧 JPEG（不带 `-q:v`，保留相机原始质量）；`mic` 录制 16 kHz 单声道 16-bit PCM WAV，时长 1–60 秒（默认 5 秒，单次 60 秒约 1.92 MB 原始、约 2.56 MB base64）。拍照超时 25 秒，录音超时为时长 + 10 秒；临时文件在 `%TEMP%`（或 `$TMPDIR`）下以 0600 创建并在结束后删除；原始输出超过 4 MiB 或为空时返回明确错误。设备名作为一个 argv 元素传递，不经过 shell。识别的采集上限是 16 个设备（索引 0–15）。
- **服务端**：三个新端点位于 `agentCmd` 组（`agents:write`），处理函数在 `internal/server/handlers_media_capture.go`。先 `requireOperator()`（当前仅 admin 角色），再校验请求并确认目标 beacon 在当前租户内可见（未知/跨租户 → 404），之后才通过 `issueAgentTask`/`dispatchTask` 入队；格式错误的 `device_index`/`device`/`duration`/`kind` 返回 400 且不创建任务，写审计沿用 `task_create`。webcam 命令编码为 `{}` / `{"device_index":0}` 等（显式 0 保留）；mic 为 `{"duration":5}` 或 `{"device_index":2,"duration":12}`。任务类型：新增 `media_devices`（`pkg/protocol/tasks.go`、`taskspec_data.go`、win7shim 镜像、agent 注册表与 collection 模块目录），总任务规格 284 → 285。三个端点已补入 `api/openapi.yaml`。
- **结果传递**：沿用现有 `/agents/:id/tasks/:taskId`；“webcam”“mic”的 base64 结果被服务端保留，不按普通文本解码。WebSocket `task_update` 对非 shell 任务只推 200 字节预览，因此控制台轮询任务详情 REST 获取完整结果。
- **Qt 工作区**：`client-qt/src/ui/workspaces/media_capture_workspace.{h,cpp}`（在 `zshell_qt_core` 中）。会话列表与拓扑图的「互动与媒体」区新增两个直接动作「摄像头拍照…」「麦克风录音…」，它们**只打开**该 beacon 的独立工作区（`openBeaconWorkspace("camera"/"microphone")`，标题分别为「摄像头」「麦克风」），不会自动拍照或录音。工作区打开后下发一次 `media_devices` 并轮询，把摄像头和麦克风填入各自的下拉框；「刷新设备」可重新枚举。
  - **摄像头页**：选择设备后点「拍照」→ `POST /agents/:id/webcam {device_index}`，任务完成后从结果解码 base64（校验字符集、填充与上限 8 MiB）并用 `QImage::fromData` 校验后预览，保留原始字节供「保存图片…」（`QFileDialog`，默认 `.jpg`）；失败、空结果、非 base64、非图像都会在错误横幅和状态行说明，不显示空白预览。
  - **麦克风页**：选择设备与 1–60 秒时长后点「开始录音」→ `POST /agents/:id/mic {device_index,duration}`，完成后解码 base64（上限 8 MiB）、校验 `RIFF…WAVE` 头，保留字节供「保存录音…」（`.wav`）与「播放录音」（写临时文件后交给系统默认播放器；不依赖 QtMultimedia，该模块未安装在本机 Qt 套件）。无录音时不会调用播放器。
  - **任务生命周期**：每个动作同一时间只允许一个在途任务；用 `QPointer` 防回调悬空，并用任务 ID 核对轮询响应，避免切换到别的任务/会话后误用结果；`pending_approval` 在状态行明确提示等待审批并继续轮询，`failed`/`cancelled`/`timeout` 或 HTTP 错误显示横幅并恢复按钮；设备枚举超时 45 秒，拍照 60 秒，录音为时长 + 30 秒。设备列表为空时对应动作按钮禁用并提示刷新；不选设备不会发送采集请求。
- **测试**：Qt 新增 `client-qt/src/tests/test_media_capture.cpp`（`test_media_capture`，测试目标总数 12 → 13）覆盖设备列表解析（合法/缺字段/类型错误/越界/小数索引/空列表）、设备枚举 POST 与轮询、任务错误与畸形结果、按 `device_index` 拍照并解码 JPEG 预览与保存字节一致、无摄像头/结果为空/非 base64 的失败处理、按所选麦克风与时长录音并校验保存 WAV 字节一致、非 WAV 结果拒绝、403 拒绝、`MainWindow.openBeaconWorkspace("camera"/"microphone")` 挂载独立窗口、会话右键菜单包含「摄像头拍照…」「麦克风录音…」且选择只开工作区不提前发送采集任务。`test_beacon_table.cpp` 更新为 13 个直接叶子动作（其中 2 个打开工作区、不 POST），其余 11 个操作仍直接 POST，总计仍是 13 次 POST/提示。Go 侧新增 `internal/server/handlers_media_capture_test.go` 与 `internal/payload/agent/agent_media_capture_test.go`（**未在本机运行，按 AGENTS.md 仅经 go vet 编译，待 CI**）。
- **边界**：这是按需的单帧照片与限时录音；实时视频/音频流仍由既有 `webrtc` 可选模块负责，本轮未改。目标机需可用的 ffmpeg 与未被其他程序独占的设备；Linux 仅枚举 `/dev/video*` 与 ALSA `default`，不解析 PulseAudio/PipeWire 的具体源名；macOS 的选择器映射按 AVFoundation 列表格式实现，未在真机验证。

## Agent modules and generator

| module | tasks | exclusive files |
|---|---|---|
| `interaction` (new) | `remote_chat_open`, `remote_chat_send`, `remote_chat_close` | `interaction.go`, `interaction_windows.go`, `interaction_other.go` |
| `browser_automation` (new) | `browser_automation_start`, `browser_automation_cmd`, `browser_automation_stop` | `browser_automation.go` |
| `screen` (extended, now 13 tasks) | adds `screen_record_start`, `screen_record_stop`, `hidden_desktop_start`, `hidden_desktop_stop` | adds `task_screen_record.go`, `task_hidden_desktop.go`, `hidden_desktop_windows.go`, `hidden_desktop_other.go` |

`interaction_other.go` (linux/darwin) answers `remote_chat_open` with
`remote_chat_open is Windows-only` and finishes the session cleanly;
`hidden_desktop_other.go` does the same for both hidden-desktop tasks. The
chat window needs the Win32 common controls, while browser automation is
cross-platform (pure Go CDP client over `gorilla/websocket`).

The `browser_automation` module adds `github.com/gorilla/websocket` to the
generated `go.mod` when it is compiled in (and no Pion dependency). Legacy
Win7 builds exclude `browser_automation` alongside `webrtc`, because their
pinned `go.mod` intentionally has no gorilla/websocket. `buildGoMod` takes
two optional flags (`webrtc`, `browser_automation`); older single-flag callers
keep working.

## Qt client

### Screen wall (P2 §4.5, 本轮新增)

`client-qt/src/ui/views/screen_wall_view.{h,cpp}` + 图标 `client-qt/resources/icons/wall.svg`：

- **入口**：`WorkDomain::ScreenWall`（左侧导航「屏幕墙」，`navItem_domain:wall`，位于「后渗透」分区；`kWorkDomainCount` 11→**12**，`domainMetas` 中插入在 Opsec 之后、AiConsole 之前）。`pageIndexFor` 增加独立页面索引 5（`kDomainPageCount` 5→**6**）。首次切换到该域时 `switchDomain` 调 `refreshAll()` 拉取所有 beacon 的最新截屏。
- **数据来源**：`ScreenWallView` 构造时连接 `AppState::screenFrameReceived`（WebSocket `screenshot`/`screen_frame` 广播，由 `AppState::handleWsFrame` 发出）；每张卡片的「刷新」按钮走现有的 `GET /agents/:id/screenshot?format=json`（属于 `agentCmd` 组，需 `agents:write`；GET 本身只读取最新截屏，不创建任务；`data:` base64 解码为 `QPixmap`）。首屏加载与「刷新全部」按钮走聚合读 `GET /api/screens/latest?limit=64`（`agentsRead` 组，需 `agents:read`）：一次请求返回至多 64 个可见 Beacon 的最新帧（实时监视缓存优先，否则磁盘最新图片），带图条目直接解码填充、显式 `has_image:false` 的条目显示占位且不再发逐条 GET；响应未覆盖的 Beacon（超过上限/旧服务端）或聚合请求失败时，对缺失卡片回退逐条 `GET /agents/:id/screenshot?format=json`，聚合失败本身不弹横幅。
- **卡片**：`QFrame` `screenWallTile_<id>`（`panel=surface`），含 `screenWallTileCaption_<id>`（hostname）、`screenWallTileImage_<id>`（236×132 缩略图，`KeepAspectRatio`）、`screenWallTileMeta_<id>`（OS · 状态）、`screenWallTileState_<id>`（「已更新 / 暂无截屏 / 获取失败：… / 加载中…」）、`screenWallTileRefresh_<id>`（单卡刷新）。`QGridLayout` 固定 3 列，外层 `QScrollArea`（`screenWallRefreshBtn`、`screenWallStatus`、`screenWallErrorBanner`、`screenWallEmptyHint`）。
- **行为**：beacon 集合变化（`beaconsReset`/`beaconUpserted`/`beaconRemoved`）时 `reconcileTiles()` 增删卡片并重排网格（移除的卡片 `hide()` 后 `deleteLater()`，对应缩略图缓存一并清除）；404 只标记「暂无截屏」，不弹错误横幅；其它 HTTP 错误也只体现在该卡片状态；实时帧到达时若 beacon 仍在 state 中则更新缩略图并取消失败标记，不额外发 GET（测试断言 GET 次数不变）。不会发送任何输入或控制任务。
- **聚合接口**（`internal/server/handlers_screen_wall.go`，`GET /api/screens/latest?limit=1..64`，默认 24）：按调用者租户作用域（`tenantScope`）返回 `{screens:[{agent_id,hostname,os,status,has_image,image,mime,width,height,source(live|file),capture_id,captured_at}],count,total,generated_at}`，按 `last_seen desc` 排序；实时监视缓存（`latestScreenFrame` 且 `IsScreenMonitoring`）优先，过期监视条目被丢弃并回退磁盘上 `mtime` 最新的图片；每帧上限 16 MiB，空文件/非图片扩展/目录/超限文件视为无帧；只读：不建任务、不写审计、`total` 是租户可见总数。`limit` 非 1..64 整数返回 400。
- **测试**：`test_domain_views.cpp` 新增 `screenWallViewUsesAggregateFirstLoad()`（两 Beacon 首屏只发一次 `/api/screens/latest?limit=64`、`has_image:false` 占位且无逐条 GET、单卡刷新仍走 `/agents/b2/screenshot`、「刷新全部」再发一次聚合；聚合只覆盖一个 Beacon 时另一个回退逐条 GET；聚合 404 时两 Beacon 全部回退逐条 GET 且不弹错误横幅）。Go 侧新增 `internal/server/handlers_screen_wall_test.go`（CI 执行：最新文件按 mtime 选取、非图片/空文件被忽略、实时缓存 `source=live`、无帧占位、`status` 由 `last_seen` 判定、`limit` 截断与 `total`、过期监视条目回退磁盘、非法 `limit` 400、租户作用域、路径穿越/超限文件拒绝）。**隔离验证实例**（`.beacon-build\verify\verify.yaml`，127.0.0.1:48101 控制台/48100 beacon/48082 载荷端口，`go build -o .beacon-build/verify/wall-verify-server.exe ./cmd/server` 后以隐藏窗口启动，验证后停止并删除临时 exe 与种入的 PNG）：登录后 `GET /api/screens/latest` → 200 `count=1 total=1`，`source=file`、`mime=image/png`、`width=1 height=1`、`capture_id=screenshot_900_1.png`，`data:image/png;base64,` 解码 67 字节 PNG 头 `89 50 4E 47 0D 0A 1A 0A`；`limit=1` → `count=1 total=1`；`limit=0/65/abc/-1` 全部 400；无会话 401；调用前后 `/agents/{id}/tasks` 与 `/audit/logs?limit=200` 响应长度不变（62847、21543 字节）。**待 CI/VM**：Go 单测未在本机运行（AGENTS.md 禁止），Qt 用 `MockTransport` 验证请求/响应路径、未对真实服务做窗口级联调。
- **持久化迁移**：切换域保存键从 `MainWindow/currentDomainV3` 改为 `currentDomainV4`；读取旧 V3 时 `9→AiConsole`、`10→Settings`（因新域插入到索引 9），其余保持；V2/旧版迁移逻辑不变。
- **测试**：`test_domain_views.cpp` 新增 `screenWallViewTilesBeaconsAndFetchesThumbnails()`（空墙提示；两个 beacon 按顺序生成卡片与 hostname；b1 的 200 `image` data URL 解码出非空 pixmap 且状态「已更新」；b2 的 404 只显示「暂无截屏」不弹横幅；WS `screenshot` 帧直接填充 b2 且不增加 GET 次数；单卡刷新只重取 b2；移除 b2 后卡片隐藏、缩略图被清、`tileCount()==1`；`MainWindow.switchDomain(ScreenWall)` 后 `screenWallView()` 非空、stack 有 6 页且当前页为该视图）。`test_main_window.cpp` 同步改为 12 个目的地、stack 6 页。`ctest` **12/12** 全过。

### 尚未实现（P2 §4.5 的其余项）

- **双向语音对讲**（`talk_start/talk_stop` 信令 + agent 播放）与 **WASAPI 原生回环采集**未做；现有 WebRTC 音频为 agent → operator 单向采集（`audio_mode=mic|speaker`，后者依赖 Stereo Mix/virtual-audio-capturer）。
- **Qt 原生实时桌面（变块流，已落地）**：本机 Qt 6.8.3 只装了 `mingw_64` 套件且不含 `Qt6WebEngineWidgets`/`Qt6Multimedia` 模块，因此没有走 `QtWebEngineWidgets` 内嵌网页，而是用**原生 Qt WebSockets 直连 `/ws/rd/operator`** 驱动 agent 已有的 `region`（change-only 64 px JPEG tile）模式：`client-qt/src/net/live_desktop_client.{h,cpp}` 发起 `POST /agents/:id/webrtc/start`（`region=true, source=screen`）→ 连信令 socket → 解析/转发 `tiles` 帧；`ScreenCanvasWidget::applyTileSignal` 在画布上按坐标合成（`full=true` 整帧重绘，`full=false` 只覆盖变更块；没有基线整帧的 delta 被丢弃）；`remote_desktop_workspace` 工具栏的「实时桌面」开关（`screenLiveBtn`、状态 `screenLiveStatus`）在轮询截屏与实时模式间切换，实时模式下的键鼠输入改走同一信令 socket 的 `input` 事件（沿用服务端限流、独占控制租约与校验），不再为每个指针事件建任务；坐标映射用 `mapTileCanvasPointToCapture`（letterbox 之外的点击丢弃，块坐标与采集像素 1:1，不做视频缩放）。agent 侧 `region` 启动**不再要求 ffmpeg / PeerConnection / TURN**：`screen_webrtc_start` 在 `region=true` 时跳过媒体协商直接进入 tile 循环，输入坐标由 `mapTileInput` 只补显示器原点、不做缩放，`input_release` 走 held-input 释放路径。本机 Qt `ctest` 的 `test_remote_desktop` 覆盖解析、整帧/增量合成与输入走信令的端到端路径（mock transport 模拟 socket 已连接）；**未**在真实 Teamserver + 在线 agent 上做窗口级联调。仍**未做**：Qt 内嵌 WebEngine 播放 H.264/音频、Qt 多媒体语音对讲、系统浏览器 fallback、显示器/画质切换 UI（服务端与 agent 的 `display`/`quality`/`region` 信令仍在，只是原生 Qt 面板暂未暴露）。
- **实时剪贴板（Qt 面板，本轮新增）**：`remote_desktop_workspace` 在远程交谈面板下方新增 `screenClipboardPanel`（控件：`screenClipboardSyncBtn`「实时同步：开/关」→ `clipboard_watch {enabled}`；`screenClipboardSendBtn`「发送到目标」→ `clipboard_set {text}`；`screenClipboardGetBtn`「读取目标」→ `clipboard_get`；`screenClipboardPasteBtn`「粘贴本机」把操作员本机剪贴板填入编辑框；`screenClipboardCopyBtn`「复制目标内容到本机」把最近收到的目标文本写入本机剪贴板；`screenClipboardHistoryBtn`「历史」→ `clipboard_history {limit:20}`；`screenClipboardHistoryCombo` 列出预览，选中条目 → `clipboard_history_get {index}` 后由 agent 回传完整文本；`screenClipboardEdit` 只读/编辑框显示最近的目标剪贴板值；`screenClipboardStatus` 状态行）。`LiveDesktopClient` 新增 `sendClipboardGet/sendClipboardSet/sendClipboardWatch/requestClipboardHistory/requestClipboardHistoryGet` 与 `clipboardReceived(text, source, truncated)`/`clipboardHistoryReceived(items, total)`/`clipboardError(reason)` 信号，全部走同一条信令 socket：**不创建 HTTP 任务**；`clipboard_set` 仍由服务端校验 UTF-8/NUL/≤64 KiB、限流（10 次/10 秒）、要求控制权并写 `clipboard_sync` 审计（仅字节数），`clipboard_history(_get)` 受 20 次/10 秒限流与索引校验，agent→operator 的 `clipboard`/`clipboard_error`/`clipboard_history` 帧仍受服务端大小上限转发。在线（实时会话已连接）时目标相关控件才启用；空闲时点击不会发任何信令；实时桌面连接时客户端按同步开关向 agent 发一次 `clipboard_watch`（默认开）；目标侧变化（`source=agent`）自动填入编辑框并提示字节数/是否截断，操作员写入确认（`source=operator`）与历史条目载入（`source=history`）各自更新状态；`clipboard_error`（超限、限流、控制权冲突、写入失败）只显示横幅与状态，不结束实时会话；停止/失败/会话结束时清空编辑框、历史与最近值并禁用目标控件，同步开关的选择保留到下一次会话。本机校验：发送前去掉 NUL、空文本或 >65536 字节拒发；本机粘贴 >65536 字节拒载入。测试：`test_remote_desktop` 新增 `remoteDesktopWorkspaceLiveClipboardSyncEndToEnd`（离线控件禁用且无信令；启动后首次 `clipboard_watch enabled=true`；agent→operator 帧两参数与截断状态；历史列表/选中/完整值回传；同步开关发 `enabled=false`；`clipboard_set` 文本逐字节；空/超限本地拒发；`clipboard_get`；`clipboard_history limit=20`；`clipboard_error` 不拆会话；全程无 `/clipboard`、`/input` HTTP 请求；停止后状态复位）。**未做**：真实 Teamserver + 在线目标机剪贴板往返联调（本机仅 mock socket + offscreen），以及非文本剪贴板格式（图片/文件）。
- **`remote_message` 发送框已补**（本轮新增，见下面「Remote message composer」一节）：它只覆盖 P2 §4.5 中的单向通知一项；`remote_chat_open/send/close`（双向交谈窗口）仍由右击菜单的 `互动与媒体` 动作经 `/remote_chat` 派发，未在会话面板内嵌独立聊天视图。
- **屏幕墙**已按上面「Screen wall」一节落地（本轮新增）；首屏与「刷新全部」走 `GET /api/screens/latest?limit=64` 聚合读（`agentsRead` 组 / `agents:read`，只读）；未覆盖/失败时回退现有 `GET /agents/:id/screenshot?format=json`（`agentCmd` 组 / `agents:write`），单卡刷新仍用逐条路由。

### Remote message composer（P2 §4.5 的 `remote_message` 发送框，本轮新增）

`client-qt/src/ui/workspaces/remote_desktop_workspace.{h,cpp}` 在画布下方新增一个 `QFrame`（`screenMessagePanel`）：

- **控件**：`screenMessageTitleEdit`（`QLineEdit`，可选标题）、`screenMessageTextEdit`（`QPlainTextEdit`，正文，提示 ≤1024 字节）、`screenMessageSendBtn`（「发送消息」）→ `RemoteDesktopWorkspace::sendRemoteMessage()`、`screenMessageStatus`（状态行：`未发送` / `发送中...` / `已提交消息` / `发送失败：…` / `消息正文为空` / `消息正文超限` / `消息标题超限`）。
- **本地校验**（不发请求）：正文经 `trimmed()` 后为空 → 错误横幅「消息正文不能为空」；正文 UTF-8 >1024 字节或含 NUL → 「消息正文过长或包含非法字符（最多 1024 字节）」；标题 UTF-8 >128 字节或含 NUL → 「消息标题过长（最多 128 字节）」。这些阈值对齐服务端 `handleSysadminRemoteMessage`（正文上限 1024+256 余量、agent 侧 1024 字节裁剪；标题服务端只拒 >256，agent 截到 128，本客户端直接按 128 拒绝而不是静默截断）。
- **发送**：`POST_JSON /agents/<encoded id>/remote_message`（`agentCmd` 组 `requireOperator()` + `agents:write`，与右击菜单/`handleSysadminRemoteMessage` 同一路由），正文 `{text, title?}`（标题为空时不带 `title`）。点发送后禁用按钮；HTTP 2xx：状态改「已提交消息」、清空正文输入框（标题保留）、按钮恢复启用；HTTP ≥400 或传输错误：显示错误横幅「发送消息失败: …」、状态「发送失败：…」、**保留草稿**并恢复按钮便于重发。UI 线程同步回调语义与工作区其它 POST 处理一致，用 `QPointer` 守卫对象生命周期。
- **不耦合截屏路径**：发送消息不会调用 `startMonitoring`/`stopMonitoring` 或轮询截屏，也不发送任何输入事件。
- **Qt 测试**（`client-qt/src/tests/test_remote_desktop.cpp` 新增 `remoteDesktopWorkspaceSendsRemoteMessage`）：空正文点击本地拒绝（无 POST、横幅可见、状态含「为空」）；填标题 + 正文（含 `|` 字符）后 POST 到 `/agents/b1/remote_message` 且 `text`/`title` 与输入一致，状态含「已提交」、正文框清空、横幅隐藏；无标题时只发送 `text`；1100 字符正文本地拒绝不再发请求；140 字符标题本地拒绝并提示标题超限；`nextPostStatus=403` 时显示错误横幅、状态含「发送失败」、草稿保留且按钮恢复启用（`MockRemoteDesktopTransport` 新增 `nextPostStatus`/`nextPostError` 一次性注入）。`ctest --preset windows-mingw-release --output-on-failure` **12/12**（`test_remote_desktop` 全部用例通过）。

### Screen recording controls（P2 §4.2 的 Qt 录屏启停，本轮新增）

`client-qt/src/ui/workspaces/remote_desktop_workspace.{h,cpp}` 的工具栏新增三件套（在「保存截屏」之后）：

- **控件**：`screenRecordStartBtn`（「开始录屏」）→ `startScreenRecording()`、`screenRecordStopBtn`（「停止录屏」，初始禁用）→ `stopScreenRecording()`、`screenRecordStatus`（状态标签：`未录制` / `正在开始录屏...` / `录制中（任务已提交）` / `正在停止录屏...` / `已停止（等待 MP4 尾写入）` / `开始录屏失败：…` / `停止录屏失败：…`）；公有访问 `isRecording()`、`recordStatusText()`。
- **开始**：`POST_JSON /agents/<id>/screen_record`，正文 `{op:"start", display:0, fps:15, max_seconds:600, format:"mp4"}`（与 `handleP2ScreenRecord` 的边界一致：display 0..8，0=整个虚拟桌面；fps 1..30 默认 15；max_seconds 1..3600 默认 600；format 只能 `mp4`）。请求期间开始/停止按钮都禁用；2xx → `m_recording=true`、开始禁用/停止启用、状态「录制中（任务已提交）」；HTTP ≥400 或传输错误 → 显示错误横幅「开始录屏失败: …」、状态「开始录屏失败：…」、恢复开始按钮且保持未录制。`m_recording` 为真时再次点开始被本地忽略，不发请求。
- **停止**：仅在 `m_recording` 为真时发请求，正文 `{op:"stop"}`（不带 fps/max_seconds）；2xx → `m_recording=false`、开始启用/停止禁用、状态「已停止（等待 MP4 尾写入）」；失败 → 横幅「停止录屏失败: …」、状态「停止录屏失败：…」，**保留 `m_recording=true` 和停止按钮可用**便于重试（agent 侧录制仍在进行）。未录制时点停止是本地空操作。
- **与其它路径的关系**：录屏启停不调用 `startMonitoring`/`stopMonitoring`，不改变截屏轮询状态，也不发送输入事件；agent 侧异步任务失败（如目标机没有 ffmpeg）体现在任务结果/会话面板，不在本工具栏同步显示。
- **Qt 测试**（`test_remote_desktop.cpp` 新增 `remoteDesktopWorkspaceRecordsScreen`）：初始按钮/状态；未录制时点停止 0 POST；点开始后 `/agents/b1/screen_record` POST 正文逐字段等于 `{op:"start", display:0, fps:15, max_seconds:600, format:"mp4"}`，`isRecording()==true`、开始禁用/停止启用、状态含「录制中」、`isMonitoring()==false`、横幅隐藏；录制中再点开始不新增请求；点停止后 POST 正文仅 `{op:"stop"}`，回到未录制/开始可用状态、状态含「已停止」；`nextPostStatus=400` 开始失败 → 横幅可见、仍 `!isRecording()`、开始可用、状态含「开始录屏失败」；停止时 `nextPostStatus=500` → 横幅可见、仍 `isRecording()`、停止按钮保持可用、状态含「停止录屏失败」，重试成功后回到空闲。`ctest` **12/12**。

### Hidden desktop session controls（P2 §4.3 的 Qt 隐藏桌面会话，本轮新增）

`client-qt/src/ui/workspaces/remote_desktop_workspace.{h,cpp}` 在消息面板下方新增 `QFrame`（`screenHiddenDesktopPanel`）：

- **控件**：`screenHiddenProgramEdit`（`QLineEdit`，可执行文件，留空默认 `explorer.exe`）、`screenHiddenArgsEdit`（参数，可选，不经 shell）、`screenHiddenDesktopIdEdit`（停止时的桌面 ID，可选 `hd-N`）、`screenHiddenStartBtn`（「启动隐藏桌面」）→ `startHiddenDesktop()`、`screenHiddenStopBtn`（「停止隐藏桌面」，初始禁用）→ `stopHiddenDesktop()`、`screenHiddenStatus`（状态：`未启动` / `正在启动隐藏桌面...` / `隐藏桌面已启动（任务已提交）` / `正在停止隐藏桌面...` / `已停止隐藏桌面` / `程序无效` / `参数无效` / `桌面 ID 无效` / `启动隐藏桌面失败：…` / `停止隐藏桌面失败：…`）；公有访问 `isHiddenDesktopActive()`、`hiddenDesktopStatusText()`。
- **本地校验**（不发请求）：程序名沿用服务端 `p2HiddenProgramOK` 的规则（UTF-8 ≤1024 字节，不含 `\x00 \r \n " ' | & ; < > % ^ \``）→ 否则横幅「程序名含非法字符或超过 1024 字节」、状态「程序无效」；参数 UTF-8 >4096 字节或含 CR/LF/NUL → 横幅「参数含非法控制字符或超过 4096 字节」、状态「参数无效」；停止时的桌面 ID 非空时必须匹配 `hd-` + 数字且长度 4..24（与服务端 `p2HiddenDesktopIDOK`、agent 侧 `hiddenDesktopIdOk` 一致）→ 否则横幅「桌面 ID 必须形如 hd-1」、状态「桌面 ID 无效」。
- **启动**：`POST_JSON /agents/<id>/hidden_desktop`，正文 `{op:"start", program:<输入或 explorer.exe>, args:<原样（可为空串）>}`（对应服务端 `handleP2HiddenDesktop` 的 `op=start|""` 分支与 `hidden_desktop_start` 任务）。请求期间开始按钮禁用；2xx → `m_hiddenActive=true`、开始禁用/停止启用、状态「隐藏桌面已启动（任务已提交）」；HTTP ≥400 或传输错误 → 横幅「启动隐藏桌面失败: …」、状态「启动隐藏桌面失败：…」、恢复开始按钮并保持未启动。`m_hiddenActive` 为真时再次点启动被本地忽略。
- **停止**：仅在 `m_hiddenActive` 为真时发请求，正文 `{op:"stop"}`（`desktop_id` 输入非空时附带）；2xx → `m_hiddenActive=false`、开始启用/停止禁用、状态「已停止隐藏桌面」；失败 → 横幅「停止隐藏桌面失败: …」、**保留 `m_hiddenActive=true` 与停止按钮可用**便于重试（隐藏桌面可能仍在目标机运行）。未启动时点停止为本地空操作。
- **与其它路径的关系**：隐藏桌面启停不触碰截屏轮询/录屏控件，也不发送输入事件；agent 侧 `hidden_desktop_start` 返回的 `hd-N` 由任务结果带回（服务端异步），本工具栏的桌面 ID 框用于让操作员在停止时指定要释放的会话（留空 = 当前活动的一个）。Windows 之外 agent 返回明确错误，条目状态在任务结果/会话面板可见。
- **Qt 测试**（`test_remote_desktop.cpp` 新增 `remoteDesktopWorkspaceHiddenDesktopSession`）：初始状态与按钮；空闲时点停止 0 POST；含 `|` 的程序名本地拒绝且不发请求；含换行的参数本地拒绝；合法 `explorer.exe` + `/root,C:\Work` 的 POST 正文按字段断言，`isHiddenDesktopActive()==true`、开始禁用/停止启用、状态含「已启动」、横幅隐藏、`isMonitoring()==false`；活动时再点启动不新增请求；不带 ID 停止的正文仅 `{op:"stop"}` 且回到空闲；空程序启动的 payload 回退为 `explorer.exe`；`hd-x` 非法 ID 本地拒绝且保持活动态；`hd-12` 合法 ID 随 `desktop_id` 发送；`nextPostStatus=409` 启动失败 → 横幅/状态/空闲态断言；启动后再以 `nextPostStatus=500` 停止失败 → 保持活动态且可重试，重试成功回到空闲；全程未出现 `/agents/b1/screen/start` 请求。`ctest` **12/12**。

### Remote chat session panel（P2 §4.1 / §4.5 的 Qt 双向交谈会话，本轮新增）

`client-qt/src/ui/workspaces/remote_desktop_workspace.{h,cpp}` 在隐藏桌面面板下方新增 `QFrame`（`screenChatPanel`），把此前只存在于右击菜单对话框的 `remote_chat_*` 接进常驻面板并带上任务轮询与只读记录：

- **控件**：`screenChatLockCheck`（「锁屏模式」复选框，对应 `lock`：全屏置顶窗口，不是系统锁屏，Alt+F4 仍可关闭）、`screenChatOpenBtn`（「打开交谈窗口」）→ `openRemoteChat()`、`screenChatSessionEdit`（会话 ID `chat-…`，open 成功后自动填入）、`screenChatStatus`（状态：`未打开` / `正在打开交谈窗口...` / `等待目标机打开窗口（任务 N）...` / `交谈窗口已打开（chat-…）` / `正在发送交谈消息...` / `等待目标机送达消息（任务 N）...` / `消息已送达（N）` / `正在关闭交谈窗口...` / `交谈窗口已关闭` / `会话 ID 无效` / `交谈内容为空` / `交谈内容超限` / `打开交谈窗口失败：…` 等）、`screenChatTranscript`（只读 `QPlainTextEdit`，追加任务输出）、`screenChatInputEdit`、`screenChatSendBtn`（「发送」，初始禁用）→ `sendRemoteChat()`、`screenChatCloseBtn`（「关闭交谈」，初始禁用）→ `closeRemoteChat()`；私有 `m_chatPollTimer`（700 ms）→ `pollChatTask()`；公有 `isChatActive()`、`chatSessionId()`、`chatTranscript()`、`chatStatusText()`。
- **open**：`POST_JSON /agents/<id>/remote_chat`，正文 `{op:"open", lock:<复选框>}`。成功响应解出 `task_id`（字符串或数字）后进入轮询并在状态行显示任务号；`m_chatPendingTaskId` 非空时 open/send/close 按钮、会话 ID 与锁屏复选框都被 `updateChatControls()` 禁用，防止并发派发。失败（≥400/传输错误/无 `task_id`）→ 横幅「打开交谈窗口失败: …」、恢复空闲控件。
- **轮询与结果处理**：`GET /agents/:id/tasks/:taskId`（客户端把已保存的 taskId 做 URL 百分号编码后拼路径；`agentCmd` 只读路由 `handleGetTaskStatus`，响应外层 `data` 内含 `status`/`result`/`error`）。`pending`/`running` 继续等；`completed`/`success`/`succeeded`：
  - `open`：从 `result` 的 `chat opened: id=chat-…` 行解析会话 ID（`chatOpenSessionId()`，按服务端 `p2SessionIDOK` 规则校验 `chat-` + 1..36 个字母数字/`-`/`_`，总长 ≤40）；找到则 `m_chatActive=true`、`m_chatSessionId=id`、回填会话 ID 框、原文追加到记录、状态「交谈窗口已打开（chat-…）」；找不到则报「任务结果里没有会话 ID」并保留原文。
  - `send`：把本次发送的文本以 `[我方] <text>` 追加到记录，再把任务输出的回复行原文追加；清空输入框；状态「消息已送达（任务号）」。
  - `close`：`m_chatActive=false`、原文输出（`closed_by=…` 与 `transcript (N lines):`）追加到记录、状态「交谈窗口已关闭」，控件回到空闲（可再次打开）。
  - `failed`/`error`：停表、清 pending、状态「交谈任务失败：<error>」、横幅显示错误、并把 `[失败] <error>` 追加到记录（会话保持活动态由操作员决定是否显式关闭）；404 状态查询 → 状态「交谈任务 N 不存在」并回到空闲态；其它查询错误保留 pending 并显示横幅，定时器继续重试。
- **send 本地校验**（不发请求）：`chatSessionIdOk(会话 ID 框)` 不通过 → 横幅「会话 ID 无效：必须是 remote_chat_open 返回的 chat-… id」；文本 `trimmed()` 为空 → 「交谈内容不能为空」；UTF-8 >1024 字节或含 NUL → 「交谈内容过长（最多 1024 字节）或含非法字符」。合法时 `POST_JSON /agents/<id>/remote_chat` 正文 `{op:"send", session_id, text}`（`|` 允许出现在 text 内，服务端按首个 `|` 拆分）；否则 `{op:"send"}` 不会被发送。
- **close**：按同样的会话 ID 校验后发 `{op:"close", session_id}`。未打开时点发送/关闭为本地空操作，不发请求。
- **与其它路径解耦**：交谈面板不调用截屏监控、录屏或隐藏桌面接口，也不发送输入事件；打开/发送/关闭各产生一个 `agentCmd` 任务（需 `agents:write`），若是 Windows 之外的 agent 会在任务结果里返回明确错误（如 `remote_chat_open is Windows-only`）并以 `failed` 形式显示在面板。
- **Qt 测试**（`test_remote_desktop.cpp` 新增 `remoteDesktopWorkspaceRemoteChatSession`；`MockRemoteDesktopTransport` 新增 `queuedPosts`/`queuedGets` 按路径的队列响应，供 700 ms 轮询在测试内 QTRY 等待）：初始状态与按钮；空闲时点发送/关闭 0 POST；勾选锁屏后 open 的 POST 正文 `{op:"open", lock:true}`、响应 `task_id=21`；`/agents/b1/tasks/21` 先 `running` 后 `completed` 带 `id=chat-0123456789abcdef`，`isChatActive()` 变真、会话 ID 自动回填、记录含 `chat opened`、发送/关闭启用、GET 至少 2 次；空文本与 1100 字符文本均本地拒绝不再发 POST；含 `|` 的发送 POST 正文 `{op:"send", session_id, text}`，任务 22 完成后输入框清空、记录含 `[我方] hello | there` 与 `user: hi back`、状态「已送达」并恢复按钮；任务 23 `failed` 带 `chat session is closed` 时横幅/状态/记录 `[失败]` 断言且仍活动；关闭 POST `{op:"close", session_id}`，任务 24 完成后 `isChatActive()==false`、监听控件回到空闲、记录含 `closed_by=operator_closed`；服务端 403 时横幅可见、空闲可重试、未触发 `/agents/b1/screen/start`。`ctest` **12/12**（`test_remote_desktop` 全过）。

### 原有 P2 右击菜单

The P2/collection actions live **directly on the beacon right-click menu** (both the
sessions table and topology beacon nodes), as a labeled **互动与媒体** section
with direct leaf actions (eleven POST-driven ops, two contact collectors under a
「联系人采集」submenu, and two capture entries that open the media workspace) — no
tab switch or nested submenu is required for the POST ops. The shared implementation is
[`client-qt/src/ui/beacon_interaction_actions.h`](../client-qt/src/ui/beacon_interaction_actions.h)
(`addInteractionActions` builds the menu entries, `runInteractionMenuAction`
prompts for the op's minimal input and POSTs the same endpoint the server
documents above):

- **双向远程交谈**: 打开远程交谈窗口… (`lock` checkbox), 发送交谈消息… (session id + text), 关闭交谈窗口并取回记录… (session id).
- **屏幕录制**: 开始屏幕录制… (display / fps / max_seconds) , 停止屏幕录制 (immediate).
- **隐藏桌面**: 启动隐藏桌面… (program / args), 停止隐藏桌面… (optional `hd-N`).
- **浏览器自动化**: 启动浏览器自动化… (executable / headless / proxy), 执行 CDP 命令… (session id, method picker from
  `browserAutomationMethods()`, JSON object params validated client-side),
  停止浏览器自动化并清理 Profile… (session id).
- **浏览器历史**: 获取浏览器历史 (`interactionActBrowserHistory`) 直接下发 `browser_history` 任务，`browser=all`，无需填写会话；会话列表工具栏 (`sessionsBrowserHistoryBtn`) 与交互终端工具栏 (`terminalBrowserHistoryBtn`) 同步提供同一按钮，前者对所选 Beacon 逐个下发并显示任务号/审批状态，后者在终端回显提示。
- **摄像头 / 麦克风**: 「摄像头拍照…」(`interactionActCamera`) 与「麦克风录音…」(`interactionActMicrophone`) 打开所选 beacon 的 `MediaCaptureWorkspace`（`kind="camera"` / `"microphone"`）；打开时不发送 `webcam`/`mic` 任务，仅枚举设备，采集要由操作者点击「拍照」或「开始录音」触发。实现走 `runInteractionMenuAction` 的可选 `onWorkspaceRequested` 回调，会话列表与拓扑视图分别转发为各自的 `openWorkspaceRequested` 信号到 `MainWindow::openBeaconWorkspace`。

### 浏览器历史采集（`browser_history`）

- **目标端**：agent 的 `browser_history`（`collection` 模块，`internal/payload/agent/browser_history.go`）在 Windows / Linux / macOS 上枚举 Chromium 系（Chrome、Chromium、Edge、Brave）**每个 profile 目录**（Default、Profile 1…）的 `History`，以及 Firefox 每个配置目录的 `places.sqlite`；macOS 额外读取 Safari 的 `History.db`。`browser`/`command` 支持 `all`（默认）、`chrome`、`chromium`、`edge`、`brave`、`firefox`、`safari` 及常见别名（如 `msedge`、`google-chrome`），服务端在入队前规范化，未知过滤器返回 `400` 且不创建任务。
- **快照**：先把主库复制到 `0600` 临时文件（≤64 MiB），若同目录存在非空 `-wal` 且 ≤32 MiB 一并复制为 `<tmp>-wal`，再交给 SQLite 只读查询；因此运行中的浏览器尚未 checkpoint 的近期访问也能被看到，也不会碰原库或 `-shm`。临时主库/WAL 在每次查询后删除；过大或不可读的 profile 仅在输出中报告，不影响其它 profile。
- **输出**：纯文本 TSV，最新访问在前，每个数据库最多 200 行，列为 `RFC3339时间<TAB>访问次数<TAB>URL<TAB>标题`（Safari 读取 visit 标题并在旧库缺失该列时回退）；标题和 URL 中的制表符/换行/NUL/控制字符折叠为空格，超长字段按 UTF-8 边界截断，避免伪造输出行。总输出预算 900 KiB，超出时只整行省略并在末尾追加 `# truncated: output budget reached; ...`；每个库带 `# rows=N`。无任何已安装库时该过滤器的响应明确说明未找到。
- **回传**：`browser_history` 与 `shell` 一样通过 `/ws/operator` 的 `task_update`/`task_output` 分片按完整文本下发（≤4 KiB 单帧并标 `result_complete=true`；更大时分片并在尾部补状态帧），Qt 交互终端即可显示完整的 URL/标题列表而不是 200 字节预览；其它非 shell 任务仍保持原有预览契约。HTTP `GET /agents/:id/tasks/:taskId` 始终可取完整结果。

Session ids, length limits, the JSON params object and the CDP method list are
validated client-side before any request is sent. Success or failure is shown
inline on the sessions page (`sessionsActionNotice` / `sessionsErrorBanner`).

`BeaconManageWorkspace` keeps four tabs (配置 / 持久化 / Token / 系统管理); the
former "流量" timeline tab was removed (its `manageTrafficTab` / `manageTrafficTable`
UI and the workspace's own `/api/agents/{id}/timeline` load are gone), and the
former sixth "互动与媒体" tab (`manageP2Tab`, `manageP2Output`) was removed so the
features are not buried behind workspace → tab navigation.
`test_beacon_table` asserts the 13 direct leaf actions, that the eleven interaction
ops are posted directly (the two capture entries only request a workspace and
post nothing), and that the sessions right-click menu dispatches without opening a
workspace for POST ops; `test_remote_desktop` asserts the four-tab workspace;
`test_media_capture` covers the camera/microphone workspace and its menu entry.

## MITRE mapping

| technique | task types |
|---|---|
| T1113 Screen Capture (Collection) | adds `screen_record_start`, `screen_record_stop` |
| T1564.003 Hidden Window (Defense Evasion) | `hidden_desktop_start`, `hidden_desktop_stop` |
| T1056 Input Capture (Collection) | adds `browser_automation_cmd` |

`check:mitre-coverage` passes (all referenced task types are registered specs).

## Verification

| check | result |
|---|---|
| `go build ./...` | passed |
| `go vet ./internal/server/ ./internal/payload/ ./pkg/protocol/ ./cmd/server/` | passed (compiles the new tests too) |
| `go vet ./internal/payload/agent/` (GOOS=windows) | only the pre-existing `possible misuse of unsafe.Pointer` warnings that `AGENTS.md` documents; no new findings in the P2 files |
| agent cross-compile windows/amd64, linux/amd64, darwin/arm64 (`CGO_ENABLED=0`) | passed |
| staged exclusion builds (all, core-only, no-screen, no-interaction, no-browser_automation, no-webrtc, no-sysadmin, no-collection, no-evasion, no-runtime_modules) | passed (ad-hoc `.beacon-build\tmp\exclbuild` replica of `TestAgentModuleExclusionBuilds`) |
| `node scripts/check-backend-gates.mjs` | 23/23 passed (after `sync-win7shim` and `gen-readme-facts`) |
| `gofmt -l` / `git diff --check` | clean |
| Qt `cmake --build --preset windows-mingw-release` + `ctest --preset windows-mingw-release --output-on-failure` | passed, 12/12 |
| Go unit tests (`interaction_test.go`, `browser_automation_test.go`, `task_screen_record_test.go`, `handlers_p2_test.go`) | written and compiled by `go vet`; **not executed on this workstation (AGENTS.md prohibits local backend test binaries) — pending CI** |

Not yet verified: real Windows desktop actions (chat window rendering and
reply round-trip, ffmpeg recording, `CreateDesktopW` hidden desktop and job
cleanup) and a live browser CDP round-trip need a real agent on a Windows VM;
the isolated verification instance only has an offline fixture agent. This
page records the implementation and static checks, not a VM acceptance run.

### Isolated verification instance (HTTP layer only)

Note (screen wall, superseded by the 2026-12-19 aggregate read): the wall's
first load and full refresh now use `GET /api/screens/latest?limit=64`, with
the existing `GET /agents/:id/screenshot?format=json` route kept for per-tile
refresh and as the fallback for uncovered beacons. The OpenAPI entry
(`getScreensLatest`) was added for the aggregate route.

Built with `go build -o .beacon-build\verify\zshell-server-rollout.exe ./cmd/server`
(128,172,032 bytes) and started against `.beacon-build\verify\verify.yaml`
(console `127.0.0.1:48101`, beacon `48100`, payload host `48082`; stopped after
the run; the production `dist\zshell-qt` instance was not touched).

- `GET /api/tasks/specs` returned **259** specs, with the 10 new types present
  and `requires_approval` absent on all of them.
- Every valid op returned `200 {"data":{"task_id":N},"success":true}` and the
  stored row matched the documented wire format (tasks 21–35: e.g. task 22
  `remote_chat_open cmd="lock=true"`; task 23 `remote_chat_send
  cmd="chat-0123456789abcdef|Hello | there"`; task 25 `screen_record_start
  cmd="" data="fps=15,max_seconds=600,fmt=mp4"`; task 29 `hidden_desktop_start
  cmd="C:\Windows\System32\cmd.exe" data="/c whoami"`; task 33
  `browser_automation_cmd cmd="br-0123456789abcdef"
  data={"method":"Page.navigate","params":{"url":"https://example.test/"}}`;
  task 34 without `params`; task 35 `browser_automation_stop`).
- All 19 invalid requests returned `400` (unknown ops, bad booleans, invalid
  session ids with a pipe, empty/over-long chat text, display/fps/max_seconds/
  format out of range, shell metacharacters in program/executable, disallowed
  CDP method, non-object or oversized params) and wrote no task rows beyond
  the valid ones.
- A form-urlencoded `remote_chat` send returned `200` (task 36
  `cmd="chat-0123456789abcdef|from form"`).
- `/audit/logs?limit=60` showed the `task_create` rows for the new tasks.
- With `security.require_approval: true` active on that instance the valid P2
  tasks were created as `pending`, not `pending_approval` — the approval
  posture described above.
- The verification DB `.beacon-build\verify\data\verify.db` now additionally
  contains tasks 21–36 from this run.
