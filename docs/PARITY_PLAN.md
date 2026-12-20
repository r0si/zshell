# Silver Fox (ValleyRAT / Winos) 能力对齐路线图

> 状态：**M1–M5 的任务层已实施（2026-12-19）**。当前基线：284 个任务规格（237 + P1 的 12 个 + P2 的 10 个 + P3 的 8 个 + P4 的 14 个 + P5 的 3 个）、26 个可选 agent 模块（新增 `sysadmin`、`interaction`、`browser_automation`、`fast_search`、`kernel_rootkit`、`plugin_host`、`stress`；`screen` 由 9 扩到 13 个任务）；`driver/rootkit/` 参考驱动工程已入库（真实 minifilter/注册表回调/APC 注入需操作员在测试 VM 补全，见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md)）。载荷工厂已补 sideload（`POST /api/payloads/sideload`）、CHM（`format=chm`）、投递素材包（`POST /api/payloads/delivery-kit`）与纯 Go 二维码（`GET /api/payloads/qr`，kit 响应内嵌 `qr_svg`），并补了投递事件埋点（`GET /api/payloads/events`：独立载荷端口 200 落地页 = 打开、成功下载 = 下载；面板下载路由仅记成功 GET/206；内存有界环形缓冲 512 条 / 24h 惰性淘汰；Qt 战果页新增投递事件面板与「复制落地页链接 / 复制二维码 SVG」），Qt 载荷对话框补了 `build_version`/模块勾选/Rollouts 标签页/「投递素材包」标签页（含二维码预览 + 封装格式下拉 `chm`/`lnk`/`iso`/`iso_lnk`/`zip` → `POST /generate/delivery` + 封装保存）/「白加黑」标签页（`POST /api/payloads/sideload`），Qt 客户端新增左侧导航第 12 个目的地「屏幕墙」（`ScreenWallView`，多 Beacon 截屏缩略图平铺 + WebSocket 实时帧 + 按需拉取）。P3 加固项 `uac_bypass` 方法注册表已实施（8 个可执行方法 + 1 个已退役说明，见 [SYSTEM_DEPTH_DATA.md](SYSTEM_DEPTH_DATA.md) §11）。`module_host.watch_dir` 目录热加载已实施（见 §4）。ZIP 伪装封装 `format=zip` 已实施（见 §6.4）。屏幕墙首屏聚合读 `GET /api/screens/latest`（`screens[]` + `count`/`total`/`generated_at`，`limit=1..64`，仅 `agents.read` 只读，实时监视帧优先、否则磁盘最新帧；Qt `ScreenWallView` 首屏与「刷新全部」一次聚合、未覆盖的 Beacon 回退逐条 Per-beacon GET）已实施（见 §4.5）。仍待做：P2 的“双向语音对讲 / WASAPI 回环 / Qt 内嵌 WebEngine”，P4 §6.4 的 Windows 安装包/MSI 封装；短链服务与群发自动化（原计划要求单独评审）未做。M1 实现说明见 [SYSADMIN.md](SYSADMIN.md)，P2 任务层与屏幕墙见 [INTERACTION_MEDIA.md](INTERACTION_MEDIA.md)，P3 见 [SYSTEM_DEPTH_DATA.md](SYSTEM_DEPTH_DATA.md)，P4/P5 见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md)。
>
> 目标：把《银狐有的功能，这个没有的》里列出的全部缺口纳入可执行计划：预计新增 **47 个任务规格（237 → 284）**、**7 个可选 agent 模块**（`sysadmin`、`interaction`、`browser_automation`、`fast_search`、`kernel_rootkit`、`plugin_host`、`stress`）、1 个内核驱动工程，以及若干载荷格式、服务端接口与 Qt 视图。

## 0. 范围基线

已覆盖、本计划不重复投入的部分：

- 屏幕：`screenshot`、`screenshot_window`、`screen_stream_start/stop`、`screen_trigger_start/stop`、`remote_input`、WebRTC H.264 实时流（`screen_webrtc_start/stop`，需目标机 ffmpeg）、`screen_webrtc` 内麦克风/回环音频单向采集。
- 系统：注册表 `reg_get/reg_set/reg_delete`、`services`（只读）、`ps`、`window_list/window_close`、文件操作、计划任务/自启动持久化、`reboot/shutdown/keep_awake`、`net`（Windows 为 `net.exe` 透传）。
- 采集：`keylogger_*`、`clipboard_get/set`、`webcam`、`mic`、`browser_steal/cookie_export/browser_history`、`dpapi_browser`、`qq_contacts`、`wechat_history`（SQLCipher 解密）、`messaging_token_collect`（只做脱敏曝光评估）。
- 规避：`uac_bypass`、`fodhelper/slui/eventvwr/computerdefaults`、AMSI/ETW/硬件断点/sleep mask、`edr_blind/edr_kill/byovd_load/ppl_check`。
- 执行：`inject/shinject/shspawn/reflectdll_inject/peloader/execute_assembly/exec_module`（一次性导出调用）。

## 1. 设计原则（所有新增项共同遵守）

1. **一个能力必须走完整链路**：`pkg/protocol/tasks.go` 常量 → `taskspec_data.go` 的 `TaskSpec` → agent handler → `taskHandlers` 注册 →（如可裁剪）`internal/payload/agent_modules.go` 注册新模块 → 服务端 `dangerousTaskTypes`（如适用）→ MITRE 映射（如适用）→ 文档与 README fact 数字。
2. **高风险默认双人规则**：会中断服务、改系统配置、清凭据、跑内核代码、打流量的任务全部加进 `dangerousTaskTypes`；`security.require_approval` 开启时进入 `pending_approval`，预演接口同步返回 `pending_approval`。
3. **既有门禁不绕过**：所有任务仍经 `createTask` 的 RoE、自适应 OPSEC、agent capability、kill switch、engagement window、审批、容量检查；长跑任务（录屏、压力测试、隐藏桌面）要响应 abort / kill switch 并可释放资源。
4. **平台差异显式报错**：Windows-only 任务在非 Windows 上返回 `xxx is Windows-only`（沿用 `byovd_load` / `exec_module_other.go` 的风格），不静默假装成功。
5. **不捆绑第三方二进制**：白加黑宿主、签名驱动、漏洞驱动、ffmpeg、浏览器一律由操作员提供或现场探测，仓库只放接口与校验逻辑。
6. **命令分隔符安全**：使用 `|` 的命令型任务在服务端校验字段（`validateCommandArg` 或等价规则），通过 `check:command-separators`。
7. **测试诚实**：按 `AGENTS.md` 本机不跑 `go test`；新 Go 单测在 CI 跑，本地只做 `go build`、`go vet`、`gofmt`、`node scripts/check-backend-gates.mjs`；Qt 跑 `ctest --preset windows-mingw-release --output-on-failure`。

## 2. 任务总表

| 阶段 | 主题 | 新增任务规格 | 数量 | 新 agent 模块 |
|---|---|---|---:|---|
| P1 | 系统管理快赢 + 单向消息任务化 | `service_manage`、`proxy_set`、`proxy_clear`、`hosts_get`、`hosts_add`、`hosts_remove`、`lock_screen`、`logoff`、`sleep`、`hibernate`、`reg_list`、`remote_message` | 12 | `sysadmin` |
| P2 | 互动、媒体与浏览器 | `remote_chat_open/send/close`、`screen_record_start/stop`、`hidden_desktop_start/stop`、`browser_automation_start/cmd/stop` | 10 | `interaction`、`browser_automation` |
| P3 | 系统深度与客户端数据 | `file_fast_search`、`defender_exclude_list/add/remove`、`credential_purge`、`telegram_pack`、`qq_key_extract`、`qq_decrypt` | 8 | `fast_search`；其余进现有 `evasion` / `collection` |
| P4 | 内核、驱动与插件宿主 | `rootkit_load/unload/status/hide/unhide/protect/unprotect/inject`、`driver_ioctl`、`driver_unload`、`module_load/call/list/unload` | 14 | `kernel_rootkit`、`plugin_host` |
| P5 | 压力测试与投递链 | `stress_test_start/stop/status` | 3 | `stress` |
| **合计** | | | **47** | **7 个新增模块** |

不新增任务规格、但与缺口对应的能力：双向语音对讲（WebRTC 信令）、Windows WASAPI 原生回环采集、Qt WebRTC 内嵌播放/采集、屏幕墙、注册表树浏览、UACME 方法扩充、白加黑 / LNK / CHM / 安装包 / 投递素材包。

---

## 3. P1 —— 系统管理快赢（目标：3–5 人日）

新增可选 agent 模块 `sysadmin`（`task_registry_sysadmin.go` + 独占实现文件），`remote_message` 放 `task_registry_screen.go` 或 core 注册。

| 任务类型 | 行为 / 参数 | 模块 | 审批 | 平台 |
|---|---|---|---|---|
| `service_manage` | `command="<action>\|<service>[ \|extra]"`；action：`start`、`stop`、`restart`、`pause`、`resume`、`config`（启动类型/二进制路径）、`delete`。Windows 走 SCM API（`OpenSCManager`/`ChangeServiceConfig`/`StartService`/`ControlService`/`DeleteService`）；Linux 走 `systemctl`（不存在则报错）。只读列表继续用 `services` | sysadmin | 是 | win 完整 / linux 尽力 |
| `proxy_set` | 写 WinINET 设置 `HKCU\...\Internet Settings` 的 `ProxyEnable=1`、`ProxyServer=<host:port>`，必要时写 `ProxyOverride`，然后 `InternetSetOption` 刷新；参数非法拒绝 | sysadmin | 是 | win |
| `proxy_clear` | `ProxyEnable=0` 并刷新（不清除已保存的 `ProxyServer` 值，方便复查） | sysadmin | 是 | win |
| `hosts_get` | 读取 `%SystemRoot%\System32\drivers\etc\hosts` / `/etc/hosts` | sysadmin | 否 | win / linux / darwin |
| `hosts_add` | `command="<ip>\|<hostname>"`，校验 IP 与主机名，追加一行，保留原文件与注释；拒绝换行注入 | sysadmin | 是 | win / linux / darwin |
| `hosts_remove` | `command="<hostname>\|<ip 可选>"`，只移除匹配的映射行 | sysadmin | 是 | win / linux / darwin |
| `lock_screen` | Windows `LockWorkStation()`；Linux `loginctl lock-session`；非 Windows GUI 环境失败即报错 | sysadmin | 否 | win 完整 / linux 尽力 |
| `logoff` | Windows `ExitWindowsEx(EWX_LOGOFF, ...)`（需权限时返回明确错误）；Linux `loginctl terminate-session`/`pkill -u` 需谨慎，先只做 Windows | sysadmin | 是 | win |
| `sleep` | Windows `SetSuspendState(FALSE,...)`；Linux `systemctl suspend` | sysadmin | 是 | win / linux |
| `hibernate` | Windows `SetSuspendState(TRUE,...)`；Linux `systemctl hibernate` | sysadmin | 是 | win / linux |
| `reg_list` | 枚举某 hive 路径下的子键与值（名称、类型、数据摘要），`data` 里限制递归深度与返回条数上限；只读，供 Qt 注册表树 | sysadmin | 否 | win（其余可返回不支持） |
| `remote_message` | 把现有 `showRemoteMessage`（`internal/payload/agent/remote_message_windows.go`）从“仅 WebRTC 信令”提升为一等任务：`command` 为正文，`data` 为可选标题，复用 `sanitizeRemoteMessage*` 的 1024/128 字节约束；Windows MessageBox，Unix 用 zenity/notify 或返回不支持 | core（或 webrtc 模块？选 core，去掉对 WebRTC 会话的依赖） | 否 | win 优先 / unix 尽力 |

**服务端/客户端**：`dangerousTaskTypes` 加 `service_manage`、`proxy_set`、`proxy_clear`、`hosts_add`、`hosts_remove`、`hosts_get` 是否加？`hosts_get`/`reg_list`/`lock_screen`/`remote_message`/`service_manage` 的只读分支不必审批，但同一任务含写动作时统一按危险类型处理——把 `service_manage` 加入；`remote_message` 不入。Qt `beacon_manage_workspace` 增加“系统管理”任务面板：服务操作、代理、hosts、电源、发消息按钮，构造 `command` 时对 `|` 字段做校验。

**测试**：`service_manage` 参数解析与动作白名单、`hosts_add` 注入拒绝、`proxy_set` 参数校验的纯函数单测；Windows VM 上验证 SCM/WinINET/电源/锁屏；非 Windows 返回平台错误；审批开启时 `hosts_add` 等进入 `pending_approval`，`/api/tasks/preflight` 返回 `pending_approval`。

---

## 4. P2 —— 互动、媒体与浏览器（目标：2–3 周）

### 4.1 双向远程交谈与锁屏（新模块 `interaction`）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `remote_chat_open` | Windows 上创建置顶窗口（可选 `lock=true` 为全屏置顶锁屏样式）：历史记录只读区 + 输入框 + 发送按钮；返回内部会话 id 与初始窗口尺寸；不阻塞 beacon 循环（goroutine + 任务立即返回） | 否 | win 完整 / unix 尽力 |
| `remote_chat_send` | `command="<session_id>\|<文字>"`（用 `validateCommandArg` 校验），把操作员消息追加到窗口；同时把目标用户自上次调用以来的回复行作为任务输出返回；文字与记录有长度上限 | 否 | win 完整 / unix 尽力 |
| `remote_chat_close` | 关闭会话窗口并返回完整对话记录（有上限） | 否 | win 完成 |

实现要点：`remote_chat_windows.go` 用 `CreateWindowExW` (`EDIT`/`BUTTON`/`STATIC` 子控件，`WS_EX_TOPMOST`) 或自绘对话框；锁屏模式先用全屏 TopMost + 隐藏任务栏不替代系统锁屏（不做 Winlogon 桌面注入）；消息与现有 `remote_message` 共用 sanitize；会话表在 agent 内惰性清理（过期/断连后回收）。`remote_message` 仍保留作为“单向通知”。

### 4.2 屏幕录制（`screen` 模块）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `screen_record_start` | `command` 可选 `display=N`；`data` 可选 `fps=15,max_seconds=600,fmt=mp4`。后台启动 ffmpeg（Windows `gdigrab` 或 `ddagrab`，Linux `x11grab`），编码 H.264 写临时文件；返回输出路径与 `recording_id`；同一 agent 只允许一个录制；达到 `max_seconds` 自动停止 | 否 | win 完整 / linux x11 尽力；目标机无 ffmpeg 时明确报错 |
| `screen_record_stop` | 停止 ffmpeg、等待 MP4 尾写好、把录像随任务结果分块上传或留在目标机供 `download`；返回文件路径、大小、时长 | 否 | 同上 |

实现要点：复用现有 ffmpeg 探测/路径逻辑；临时文件落在受控临时目录并在任务结束/失败时清理；长跑任务监听 abort 与 kill switch；分块上传复用现有结果分块通道，避免超大任务结果。

### 4.3 隐藏桌面（`screen` 模块）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `hidden_desktop_start` | `CreateDesktopW` 新建不可见桌面，按 `command` 启动指定程序（默认 `explorer.exe`，可传完整路径与参数），记录窗口/进程与桌面句柄；返回 `desktop_id` | 否 | win |
| `hidden_desktop_stop` | 结束隐藏桌面内子进程、释放资源；即使 agent 崩溃也不在系统里留持久化项 | 否 | win |

实现要点：MVP 只覆盖“隐藏桌面内启动 + 截图（该桌面的 `GetDC`/`BitBlt` 或 `PrintWindow`）+ 定向 `remote_input`”；是否把隐藏桌面画面并入 WebRTC 作为后续增量。为浏览器自动化提供 `hidden_desktop` 选项。

### 4.4 浏览器自动化（新可选模块 `browser_automation`）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `browser_automation_start` | 启动 Chrome/Edge（`command` 可给可执行路径；默认自动探测），参数含 `--remote-debugging-port=0`、独立临时 `--user-data-dir`、可选 `headless=new`、可选代理；从 DevToolsActivePort/日志拿到 CDP WebSocket URL 并返回会话 id | 否 | win / linux / darwin |
| `browser_automation_cmd` | `command` 为会话 id；`data` 为 JSON `{method, params}`（限制方法白名单与参数大小：navigate、Runtime.evaluate、Input.dispatch*、Page.captureScreenshot、Page.printToPDF、Network.getCookies、DOM/Screenshot 等）；单次响应有大小上限 | 否 | 同上 |
| `browser_automation_stop` | 结束浏览器并删除临时 profile | 否 | 同上 |

实现要点：agent 侧纯 Go CDP WebSocket 客户端，复用现有 WebSocket 库；每次会话独立进程/Profile，支持并发上限与惰性回收；默认不在浏览器的持久化用户 Profile 上操作（`data` 里的 `profile=user` 才允许，且提示需审批？保持 plan 可后续决定）。原有 `browser_steal/cookie_export` 不依赖本模块。

### 4.5 媒体与 UI 的跨层改造（无新任务规格，但计入 P2 验收）

- **双向语音对讲**：扩展 WebRTC 信令（`internal/server/webrtc.go`）：操作员 → agent 的 `talk_start` / `talk_stop` 与 Opus RTP 音频轨；agent 新增 `task_screen_webrtc_talkback.go`，解码 Opus（ffmpeg `libopus` 解码到 PCM 子进程）后经 winmm `waveOut` / ALSA / AVFoundation 播放；与现有麦克风采集（agent → operator）同时存在时互不抢占。Qt 侧用 Qt Multimedia（`QAudioSink`）播放远端音频，并用 WebRTC 页面的 `getUserMedia` 或 Qt `QAudioSource` 回传操作员麦克风。
- **Windows 原生回环采集**：新增 agent `audio_loopback_windows.go`，用 WASAPI COM（`IMMDeviceEnumerator` / `IAudioClient` loopback）采集系统正在播放的声音，经 ffmpeg 编码 Opus；取代当前 `audio_mode=speaker` 必须依赖 Stereo Mix / virtual-audio-capturer 的限制（无设备时回退现有 dshow 探测）。
- **Qt 原生实时桌面（已落地，变块流）**：本机 MinGW Qt 发行版没有 `QtWebEngineWidgets`/`QtMultimedia`，因此用纯 Qt WebSockets 直连 `/ws/rd/operator` 驱动 agent 已有的 `region` 模式（无 ffmpeg / PeerConnection / TURN）：`client-qt/src/net/live_desktop_client.*` 发起 `POST /agents/:id/webrtc/start`（`region=true, source=screen`），`ScreenCanvasWidget::applyTileSignal` 合成 change-only 64 px JPEG 块（`full=true` 整帧重绘，`full=false` 只覆写变更块），`remote_desktop_workspace` 的 `screenLiveBtn` 在轮询截屏与实时桌面之间切换，实时输入走信令 `input` 事件（沿用服务端校验/限流/控制租约）。agent 的 `region` 启动跳过媒体协商与 ffmpeg 检查，`mapTileInput` 只加显示器原点不做视频缩放。**实时剪贴板（已落地）**：`remote_desktop_workspace` 的 `screenClipboardPanel` 经同一条信令 socket 收发 `clipboard_watch`/`clipboard_get`/`clipboard_set`/`clipboard_history`/`clipboard_history_get`，接收 `clipboard`/`clipboard_history`/`clipboard_error`（`LiveDesktopClient::sendClipboard*` + `clipboardReceived` 等信号，不建 HTTP 任务；服务端校验/限流/审计不变），含实时同步开关、本机复制/粘贴按钮与历史下拉。**仍待做**：`QtWebEngineWidgets` 内嵌 H.264/Opus 播放与麦克风推流、系统浏览器 fallback、显示器/画质选择 UI、非文本剪贴板格式。
- **屏幕墙（已实施）**：`client-qt/src/ui/views/screen_wall_view.*` 为左侧导航第 12 个目的地「屏幕墙」（`WorkDomain::ScreenWall`，`navItem_domain:wall`，位于「后渗透」分区）；订阅 `AppState::screenFrameReceived`（WebSocket `screenshot`/`screen_frame` 广播）并按 beacon 平铺 236×132 缩略图。首屏与「刷新全部」走聚合读 `GET /api/screens/latest?limit=64`（`agentsRead` 组，需 `agents:read`；服务端 `internal/server/handlers_screen_wall.go`，返回可见 Beacon 的最新帧：实时监视缓存优先、否则磁盘上最新图片，最多 64 个、按 `last_seen` 降序、单图 ≤16 MiB、跳过空/非图/目录/超限文件，`total` 为可见总数）；聚合失败/截断/旧服务端未覆盖的 Beacon 自动回退原有 `GET /agents/:id/screenshot?format=json`（`agentCmd` 组，需 `agents:write`），单卡刷新仍用逐条路由。见 [INTERACTION_MEDIA.md](INTERACTION_MEDIA.md)「Screen wall」一节。
- **Qt 聊天/消息**：**已落地**远程桌面的 `remote_message` 单向通知发送框（`remote_desktop_workspace` 的 `screenMessagePanel`：`screenMessageTitleEdit` / `screenMessageTextEdit` / `screenMessageSendBtn` → `sendRemoteMessage()` → `POST /agents/:id/remote_message`，本地校验 1024/128 字节上限，成功清空正文，失败保留草稿并显示错误横幅，见 [INTERACTION_MEDIA.md](INTERACTION_MEDIA.md)「Remote message composer」）；`remote_chat_*` 双向交谈**也已落地**为常驻的 `screenChatPanel`（锁屏复选框 + `screenChatOpenBtn`/`screenChatSendBtn`/`screenChatCloseBtn` → `POST /agents/:id/remote_chat` 的 `op=open|send|close`，按 `task_id` 轮询 `GET /agents/:id/tasks/:taskId` 从 `chat opened: id=chat-…` 自动回填会话 ID 并把输出追加到只读记录；右击菜单动作仍保留，见 [INTERACTION_MEDIA.md](INTERACTION_MEDIA.md)「Remote chat session panel」）。

---

## 5. P3 —— 系统深度与客户端数据（目标：1–2 周）

> **已实施（M3）**：以下 8 个任务、`fast_search` 模块、6 个服务端入口、OpenAPI 条目与测试均已落地；实现说明、平台差异与验证方式见 [SYSTEM_DEPTH_DATA.md](SYSTEM_DEPTH_DATA.md)。

| 任务类型 | 行为 / 参数 | 模块 | 审批 | 平台 |
|---|---|---|---|---|
| `file_fast_search` | 基于 NTFS USN 日志（`FSCTL_ENUM_USN_DATA` 读卷）枚举文件记录并重建父路径，按 glob/扩展名匹配；`command=pattern`，`path=卷根如 C:\`，`data=max_results,timeout`；只读；失败（无权限/非 NTFS）降级为 `file_search` 并如实报告；Linux 可选走 `locate`/`find` 受限版 | `fast_search`（新） | 否 | win 完整 |
| `defender_exclude_list` | 读取 Defender 排除路径/进程（`Get-MpPreference` 的 `ExclusionPath`/`ExclusionProcess` 或等价查询），只读 | `evasion` | 否 | win |
| `defender_exclude_add` | 把指定路径/进程加入 Defender 排除项（`Add-MpPreference`），校验参数与长度；Tamper Protection 开启时明确返回失败原因 | `evasion` | 是 | win |
| `defender_exclude_remove` | 移除指定排除项（`Remove-MpPreference`） | `evasion` | 是 | win |
| `credential_purge` | `command="<target>"`：`360`、`chrome`、`ie`、`qq`、`skype`、`sogou`、`telegram`、`all`；删除对应客户端保存的账号密码（不是删 cookie/聊天记录）；执行前快照计数并在输出里报告清理条数；关闭中的客户端数据库写入失败时如实报错 | `collection` | 是 | win |
| `telegram_pack` | 定位 Telegram Desktop `tdata`（`%APPDATA%\Telegram Desktop\tdata` 等），在有上限的磁盘/内存预算内打包为 zip，并把归档以链式 HMAC 的 upload 分块流式自动回传到服务端 `<data_dir>/uploads/<agent>/`（默认开启，上限 32 MiB；`keep`/`exfil=false` 则留在目标机手动拉取），输出路径、大小、条目数；回传文件经 `GET /agents/:id/uploads` 列表与 `GET /agents/:id/uploads/:filename` 下载（已实施，见 [SYSTEM_DEPTH_DATA.md](SYSTEM_DEPTH_DATA.md) §5） | `collection` | 是 | win / linux / darwin |
| `qq_key_extract` | 在已登录 QQ / NTQQ 进程上提取 QQKey / 会话票据（`command` 可选 pid；输出脱敏上下文或完整值由服务端消费），只读进程内存、需要目标进程同架构 | `collection` | 是 | win |
| `qq_decrypt` | 使用 `qq_key_extract` 得到的密钥/票据解密 QQ 本地消息数据库并导出会话（有上限、返回文件或摘要） | `collection` | 是 | win |

**已有项加固**：
- `wechat_history`：微信 4.x / Weixin.exe 已适配（`wechat_key_windows.go`、`wechat_sqlcipher_v4.go`、`wechat4_profile.go`、`messaging_key_windows.go`、`messaging_key_other.go`、`messaging_contacts.go`）：`filter=contacts` 导出联系人（`wxid`、`alias` 即微信号、`nickname`、`remark` 备注、`description`、`kind`、`account`）；4.x 的 `xwechat_files/<account>/db_storage/contact/contact.db` 用运行中 `Weixin.exe` 进程里的 raw `enc_key`（`x'<64hex><32hex salt>'`，HMAC-SHA512 校验页 1）解密；3.x 沿用 SQLCipher 3；密钥不可得时明确报 `# decrypt_error` 而不报空地址簿。新增单测 `messaging_contacts_test.go`（WCDB 页解密往返、错密钥拒绝、路径/账号缓存、注入密钥的端到端联系人导出）。
- `uac_bypass`：**已实施（方法注册表）**。`internal/payload/agent/uac_methods.go` 是唯一的方法注册表（每个方法的 Windows 构建号下限/修复上限、`Implemented` 标志与说明，数值取自 UACME README 与 `ntbuilds.h`）；`uac_bypass_windows.go` 在运行前调用 `uacMethodPlan` 做可用性判定并返回实际结果/具体原因。可执行 8 个方法：`eventvwr`、`fodhelper`、`computerdefaults`、`sdclt`、`cmstp`、`cmstplua`（ICMLuaUtil::ShellExec 提权 COM）、`wsreset`（AppX 协议壳劫持）、`disk_cleanup`（HKCU\Environment\windir + DiskCleanup SilentCleanup 计划任务）；`wusa` 保留为**显式不可用**（已退役的 DLL 劫持/联接竞态方法需要操作员自备代理 DLL 且 `/extract` 与联接竞态已在现代 Windows 修复），返回原因而不是假装成功。服务端 `handleUACBypass` 白名单只接受这 8 个方法（大小写不敏感、`disk-cleanup` 为 `disk_cleanup` 的拼写别名），`wusa` 返回明确的 not implemented 原因；不再允许任意 method 进入 wire 命令。注册表劫持类方法改为直接写注册表并**保存/恢复原值**（替换原先 `reg add` / `reg delete`（强制删除）的做法）。详见 [SYSTEM_DEPTH_DATA.md](SYSTEM_DEPTH_DATA.md) §11。
- `messaging_token_collect` 保持“只读脱敏曝光评估”定位不变；真正的打包/取证由 `telegram_pack` 等显式审批任务承担。

---

## 6. P4 —— 内核、驱动与插件宿主（目标：4–8 周，依赖最多）

> **任务层已实施（M4）**：`driver_ioctl`/`driver_unload`、`rootkit_*` 8 任务 + `driver/rootkit/` 参考驱动工程、`module_load/call/list/unload` 已落地；§6.4 的 sideload（`POST /api/payloads/sideload`）、CHM（`format=chm`）、`POST /generate/delivery` 的 `lnk`/`iso`/`iso_lnk`/`zip` 封装与 Qt 载荷对话框的 `build_version`/模块勾选/Rollouts 标签页/「投递素材包」封装格式下拉（`chm`/`lnk`/`iso`/`iso_lnk`/`zip`）已落地，`infra_payloads_view` 载荷页新增快速构建栏（监听器/格式/架构/文件名/`build_version` → 生成路由 `POST /generate/exe`、`POST /generate/dll`、`POST /generate/shellcode`、`POST /generate/ps1` 或 `POST /generate/linux` → 轮询 `GET /generate/builds/:id` → 下载 `GET /generate/builds/:id/download` 保存）；Windows 安装包/MSI 伪装仍待做。实现说明、驱动诚实的限制与验证见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md)。

### 6.1 通用 BYOVD 控制面（`evasion` 模块扩展现有 `edr_pack_windows.go`）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `driver_ioctl` | 对已加载驱动设备发任意 IOCTL：`command="<device_path>\|<ioctl_code>\|<input_hex>"`，`data` 限制输入/输出字节数；返回输出 hex/错误码；用于把 `byovd_load` 从“只加载”补成可控操作面 | 是 | win |
| `driver_unload` | 停止并删除 `byovd_load` 创建的服务与驱动（服务名从任务参数取，带存在性校验） | 是 | win |

### 6.2 内核 rootkit 驱动插件（新可选模块 `kernel_rootkit` + 独立驱动工程）

驱动工程放在 `driver/rootkit/`（C + WDK 工程，不进 Go 构建；`scripts/build-rootkit-driver.ps1` 可选，产物不入库；操作员可在测试签名 VM 里用测试签名加载；正式环境需操作员自备有效签名的同接口驱动）。用户态客户端复用 `byovd` 的服务安装/卸载逻辑，不内置任何驱动字节。

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `rootkit_load` | `command="<driver_path>[|<service_name>]"`，安装并启动驱动服务；输出驱动版本/状态/隐藏与服务配置初始值 | 是 | win x64 |
| `rootkit_unload` | 清空隐藏/保护列表，停止并删除服务 | 是 | win x64 |
| `rootkit_status` | 查询驱动开关、隐藏列表计数、保护镜像计数（只读） | 否 | win x64 |
| `rootkit_hide` | `command="<file\|dir\|regkey\|regvalue\|process>\|<target>"`；加入对应隐藏列表（文件系统过滤/注册表回调/进程枚举过滤） | 是 | win x64 |
| `rootkit_unhide` | 同上，移出隐藏列表 | 是 | win x64 |
| `rootkit_protect` | `command="<process_image>"`，把镜像加入保护列表（阻止结束/打开） | 是 | win x64 |
| `rootkit_unprotect` | 移出保护列表 | 是 | win x64 |
| `rootkit_inject` | `command="<pid>"`，`data` 为上限受控的 shellcode（base64），由驱动触发 APC 注入到目标用户态进程 | 是 | win x64 |

覆盖的银狐驱动插件能力映射：文件/目录隐藏（minifilter）、注册表键/值隐藏（registry callback）、进程保护列表、驱动触发用户态注入、隐藏自身服务；“强制删任意文件”用驱动 IOCTL 或现有提权/文件任务组合，不新增任务名。开发验收必须在隔离测试 VM 上跑（启用驱动测试签名/DVCI），Win11 HVCI 开启与更新后的真实驱动行为另行记录；**驱动签名与 HVCI 兼容性不由本计划保证**。

### 6.3 常驻插件宿主（新可选模块 `plugin_host`）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `module_load` | `data` 为模块二进制 base64（PE DLL 或 ELF），`command` 为入口/导出名与可选参数；校验头部、架构、导出，加载后常驻并登记；成功返回 module_id | 是 | win 完整；linux 先做 memfd_create + fexecve 的独立 ELF，so 加载另列 |
| `module_call` | `command="<module_id>\|<export>[|<args>]"`，调用常驻模块导出并返回结果；单次结果有上限 | 是 | 同上 |
| `module_list` | 列出当前已加载常驻模块（id、导出、加载时间、位数） | 否 | 同上 |
| `module_unload` | 卸载/释放常驻模块并清理 | 是 | 同上 |

- 复用并扩展现有 `exec_module` 静态契约 `exec_module_contract.go`：PE 导出校验已有，补 ELF64 头/架构/导出解析；`exec_module` 保持一次性调用不变。
- **“OtherPlugins 目录热加载”已实施**：`module_host.watch_dir` 作为构建期 agent 配置（`ImplantConfig.ModuleHostWatchDir` → config blob `module_host_watch_dir`，默认空=关闭；相对路径相对 Agent 可执行文件目录）；`plugin_host` 的 `task_module_host.go` 每 5 秒扫描目录中的 `.dll`，热加载/重载/卸载并登记 `source_path`，`module_list` 同步扫描并返回 `watch_dir`/`watch_errors`/`watch_last_scan`；Qt 载荷对话框「构建载荷」页新增 `payloadModuleHostWatchDirEdit`。不写磁盘、不设持久化自启动。
- 导出 ABI 文档化：明确导出函数签名与参数传递约定，写进 `docs/AGENT_MODULES.md` 或新 doc，避免调用方靠猜。

### 6.4 白加黑与投递封装（服务端载荷工厂，无新任务规格）

- 新格式 `sideload`：`POST /api/payloads/sideload`（或并入现有载荷生成参数）：操作员上传**已有签名的宿主 EXE** + 编好的代理 DLL，服务端校验 PE 架构/位数匹配、按宿主导入表提示命名 DLL，输出 zip/安装包；不做签名伪造、不内置带签名的第三方宿主。
- 新封装格式：`lnk`（快捷方式目标/参数/图标配置）、`chm`（宿主 HTML+载荷）、Windows 安装包/ISO/ZIP 伪装封装，落在载荷工厂/打包器层；由 Qt 载荷对话框暴露格式选项。**已落地**：`POST /generate/delivery` 支持 `chm`/`lnk`/`iso`/`iso_lnk`/`zip`（`iso` 为单文件 ISO 9660，`iso_lnk` 为可见 PDF 图标快捷方式 + 隐藏 exe 的 ISO，ISO 名称必须是 A-Z/0-9/点/横线/下划线且 1–64 字符；`zip` 为可读 ZIP 归档：首位是带系统 ZIP 图标 `zipfldr.dll` 的可见 `.lnk`（`lnk_name`，默认 `Report.zip.lnk`），随后是它启动的隐藏 exe（`filename`，默认 `Report.pdf.exe`），成员名拒绝路径分隔符/控制字符/保留字符/同名、载荷 ≤64 MiB、默认文件名 `Report.zip`、MIME `application/zip`，纯内存构建，不签名不执行），Qt 投递素材包页的 `payloadKitFormatCombo` 暴露这五种格式（`lnk` 用 `payloadKitLnkCommandEdit` 的命令行）。未做：Windows 安装包/MSI（OLE/CFB 写入器未实现）。
- `payload_dialog` / `infra_payloads_view`：补 `build_version` 字段（上一轮遗留，服务端已支持）与新格式选择；如继续上一轮第一梯队，把 Rollouts 标签页一并纳入本阶段交付。**已落地**：`payload_dialog` 有 `build_version`/模块勾选/Rollouts/投递素材包（含 `chm`/`lnk`/`iso`/`iso_lnk`/`zip` 格式下拉）/白加黑四页；`infra_payloads_view` 的 `Section::Payloads` 页有快速构建栏（`infraQuickBuildBtn`、`infraQuickListenerCombo`、`infraQuickFormatCombo`、`infraQuickBuildVersionEdit`、`infraQuickSaveBtn`），见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md) §6.2.1。未做：MSI 封装、`infra_payloads_view` 的 Profile 编辑器其它增强。

---

## 7. P5 —— 压力测试与投递素材链（目标：1–2 周）

> **已实施（M5 部分）**：`stress_test_start/stop/status` 3 任务与 `stress` 模块已落地；§7.2 的投递素材包 API `POST /api/payloads/delivery-kit`（zip + 清单 + 内嵌 `qr_svg`）、独立二维码接口 `GET /api/payloads/qr`（纯 Go 编码器，`format=svg` 可取裸文档）与投递事件埋点 `GET /api/payloads/events`（落地页打开 / 载荷下载，内存环形缓冲 + 惰性淘汰）已落地；Qt 战果页新增投递事件面板与「复制落地页链接 / 复制二维码 SVG」（见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md) §6.3）。未做：短链服务、群发自动化（原计划要求单独评审、默认关闭）。

### 7.1 压力测试（新可选模块 `stress`）

| 任务类型 | 行为 / 参数 | 审批 | 平台 |
|---|---|---|---|
| `stress_test_start` | `command="<mode>\|<host>\|<port>"`；mode：`tcp`、`udp`、`http`、`https`、`icmp`、`rawip`；`data` 里 `duration=…,workers=…,rate=…` 硬上限（如最长 300 秒、最大并发 256，超出拒绝）；raw/icmp 需管理员权限否则报错；返回 `test_id` | 是 | win / linux |
| `stress_test_stop` | 立即停止指定 `test_id`（或空=全部）并释放连接/socket | 是 | 同上 |
| `stress_test_status` | 返回进行中的 test_id、模式、已发字节/包数、剩余时间；只读 | 否 | 同上 |

实现要点：任务类型加入 `dangerousTaskTypes`；目标在 `command`/`data` 中，`evaluateRoE` 的 IP/域名提取会覆盖（需补单测确认 `stress_test_start` 取到 host）；长跑期间响应 abort、kill switch、agent 退出；不持久化、不随开机启动；限流与 DoS 安全边界仅以 RoE/授权范围为界（按项目规则，不额外拒绝）。

### 7.2 投递素材与传播链

- **投递素材包**：服务端新 API `POST /api/payloads/delivery-kit`（写权限、审计）把“载荷 + 主题化诱饵文档 + 快捷方式/安装器 + 话术模板 + 落地页链接/二维码”组合成 zip；复用现有载荷托管，不重复建库表。**已落地**：没有 `phishing_campaigns` 数据模型，二维码作为独立只读接口 `GET /api/payloads/qr` 提供，同时内嵌在 kit 响应的 `qr_svg` 中；下载/打开事件埋点已落地为 `GET /api/payloads/events` + 内存 `payloadEventLog`（独立载荷端口 `serveHTTP`：根 / 前缀根 GET 返回 200 诱饵页并记 `open`，实际返回载荷字节的 GET 记 `download`；面板下载路由仅对完成 200/206 的 GET 记 `download`；探针/404/HEAD/POST 不记录；512 条上限、24h 保留、记录与读取路径都惰性淘汰；不落库、不写审计行）。
- **聊天渠道传播**：输出可直接分享的素材包（短链、二维码、图文话术）；群发/自动加群自动化作为独立可选的桌面工具（单独评审，默认关闭），不混入核心 agent。
- **Qt**：载荷对话框第三页「投递素材包」已落地（`generateDeliveryKit`/`saveDeliveryKit`/`refreshLandingQR` + `QSvgRenderer` 预览；同一页的 `payloadKitFormatCombo` 支持 `chm`/`lnk`/`iso`/`iso_lnk`/`zip` 五种封装导出 → `POST /generate/delivery`）；`ops_loot_view` 战果页新增投递事件面板（`opsDeliveryCard`：`refreshDeliveryEvents()` → `GET /api/payloads/events?limit=100` 表格 + 计数/保留时间/独立端口运行状态；`copyLandingLink()` 本地校验 http/https 单行 ≤271 字节后写剪贴板；`copyLandingQR()` → `GET /api/payloads/qr?url=…&format=svg` 后把 SVG 写剪贴板）**已落地**；短链复制与活动视图未做（无活动数据模型）。

---

## 8. Qt 6 客户端改动汇总

| 视图 / 文件 | 改动 | 阶段 |
|---|---|---|
| `beacon_manage_workspace` | 新任务面板：系统管理（服务/代理/hosts/电源/注册表树/发消息）；新任务分组按钮 | P1 |
| `remote_desktop_workspace` | **原生实时桌面（变块流）已落地**：`screenLiveBtn`/`screenLiveStatus` 驱动 `LiveDesktopClient`（`POST /agents/:id/webrtc/start` `region=true` → `/ws/rd/operator` → `tiles` 整帧/增量合成到 `ScreenCanvasWidget`，输入改走信令 `input` 事件）；**实时剪贴板已落地**（`screenClipboardPanel`：同步开关 + 发送到目标/读取目标/粘贴本机/复制目标内容到本机/历史按钮 + 历史下拉 + 编辑框 + 状态行；`LiveDesktopClient` 收发 `clipboard_watch`/`clipboard_set`/`clipboard_get`/`clipboard_history(_get)` 与 `clipboard`/`clipboard_history`/`clipboard_error`，同一条信令 socket、不建 HTTP 任务）；`QtWebEngineWidgets` 内嵌 H.264/Opus 播放与语音对讲（播放/采集）**未做**（本机 Qt 6.8.3 MinGW 无该模块）；`remote_message` 单向通知发送框**已落地**（`screenMessagePanel`：标题 + 正文 + 发送按钮 + 状态行，`POST /agents/:id/remote_message`）；录屏启停**已落地**（工具栏 `screenRecordStartBtn`/`screenRecordStopBtn`/`screenRecordStatus` → `POST /agents/:id/screen_record` 的 `op=start|stop`）；隐藏桌面会话**已落地**（`screenHiddenDesktopPanel`：`screenHiddenProgramEdit`/`screenHiddenArgsEdit`/`screenHiddenDesktopIdEdit` + `screenHiddenStartBtn`/`screenHiddenStopBtn`/`screenHiddenStatus` → `POST /agents/:id/hidden_desktop` 的 `op=start|stop`）；远程交谈会话**已落地**（`screenChatPanel`：锁屏复选框 + 打开/发送/关闭按钮 + 会话 ID 框 + 只读记录 + 700 ms 任务轮询，`POST /agents/:id/remote_chat` 的 `op=open|send|close` + `GET /agents/:id/tasks/:taskId`） | P2 |
| 新 `screen_wall_view` | 多 agent 截图墙平铺与刷新（已落地：`WorkDomain::ScreenWall`，第 12 个左侧导航目的地） | P2 |
| `payload_dialog`、`infra_payloads_view`、`ops_loot_view` | `payload_dialog`：`build_version`、模块勾选、Rollouts 标签页（`GET /api/rollouts` 列表 + 按状态门控的暂停/继续/取消/回滚 → `POST /api/rollouts/:id/<verb>` + `GET /api/rollouts/:id` 逐波次分配明细，见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md) §6.2）、投递素材包标签页（zip + 话术 + 落地页二维码预览 + 封装导出：格式下拉 `chm`/`lnk`/`iso`/`iso_lnk`/`zip` → `POST /generate/delivery` → 保存封装）、「白加黑」标签页（选宿主 EXE + 代理 DLL → `POST /api/payloads/sideload` → 保存 zip）已落地；投递素材包与封装导出在未手动选载荷时自动复用最近一次已完成构建的产物（`GET /generate/builds/:id/download`，新构建清空旧产物、迟到的旧下载丢弃，`payloadKitUseBuildBtn` 可随时手动重取）已落地；`infra_payloads_view`：载荷页快速构建栏（监听器/格式 `exe`/`dll`/`shellcode`/`ps1`/`linux`/架构/文件名/`build_version` → 生成路由 `POST /generate/exe`、`POST /generate/dll`、`POST /generate/shellcode`、`POST /generate/ps1` 或 `POST /generate/linux` → 轮询 `GET /generate/builds/:id` → 下载 `GET /generate/builds/:id/download` 保存构建产物）已落地；`ops_loot_view` 战果页投递事件面板（`GET /api/payloads/events?limit=100` → 类型/来源/载荷 ID/文件/时间表格 + `3 打开 / 1 下载` 计数行；`copyLandingLink`/`copyLandingQR` 写剪贴板，QR 走 `GET /api/payloads/qr` `format=svg`）已落地；战果页「已回传文件」面板（`opsUploadsCard`：Beacon 下拉 → `GET /agents/:id/uploads` 列表；`opsUploadsSaveBtn` 保存选中 → `GET /agents/:id/uploads/:filename` 写本地；`opsUploadsDeleteBtn` → `POST /loot/bulk-delete` 的 `upload:<agent>:<filename>`）已落地（见 [SYSTEM_DEPTH_DATA.md](SYSTEM_DEPTH_DATA.md) §5）；MSI 封装未做 | P4 / P5 |
| `payload_dialog` / 模块选择 | 模块勾选在 `payload_dialog` 的 `payloadModuleList`（`GET /api/generate/modules`）；`module_host.watch_dir` 在「构建载荷」页 `payloadModuleHostWatchDirEdit`（`settings_view` 未加模块勾选/该配置） | 各阶段 |
| 新 Qt 测试 | `test_remote_talkback`、`test_screen_wall`（已并入 `test_domain_views.cpp` 的 `screenWallViewTilesBeaconsAndFetchesThumbnails`）、`test_payload_kit`（已并入 `payloadDialogDeliveryKitAndQR`） 等 | P1–P5 |

---

## 9. 服务端接口、审计与文档清单

- **新增/变更 HTTP 接口**（全部挂正确权限组并写审计；`check:route-auth`、`check:audit-writes`）：
  - P2 屏幕墙首屏：新增 `GET /api/screens/latest`（`agentsRead` 组 / `agents:read`，只读、无审计/无任务）聚合读；每卡刷新与聚合失败/截断回退仍用现有 `GET /agents/:id/screenshot?format=json`（`agents:write` 组）。
  - P2 WebRTC 对讲：沿用 `/ws/rd/agent`、`/ws/rd/operator` 信令，增加消息类型文档说明与输入限流。
  - P4 `POST /api/payloads/sideload`（agents:write / operator）。
  - P5 `POST /api/payloads/delivery-kit`（agents:write / operator）、`GET /api/payloads/qr` 与 `GET /api/payloads/events`（agents:read）；二维码路由替代不存在的钓鱼活动二维码路由（`api/phishing/campaigns/:id/qr` 形态，OpenAPI 已加 delivery-kit、qr、events、sideload 四条）。
- **OpenAPI**：每条新路径补 `api/openapi.yaml`，通过 `node scripts/apply-openapi-envelope.mjs --check`。
- **文档**：每个阶段完成后更新 `docs/` 对应页面（新页 `REMOTE_CHAT.md`、`MEDIA_AND_TALKBACK.md`、`ROOTKIT_DRIVER.md`、`PLUGIN_HOST.md`、`STRESS_TESTING.md` 等），并加入 `docs/README.md` 索引；同步 `README.md` / `README.zh.md` 的任务规格 fact 数字（237 → 每阶段累计最终 284）与 OPSEC/能力行。
- **MITRE**：新增任务能落到 ATT&CK 的补进 `internal/server/handlers_mitre.go` 的 `attackTacticMap`；`check:mitre-coverage` 只要求映射到的类型可派发，不强制全部映射。

---

## 10. 验证与验收（每阶段通用 Definition of Done）

| 检查 | 说明 |
|---|---|
| 本地静态 | `gofmt -l`（改动 Go 文件）、`git diff --check`、`go vet ./internal/... ./pkg/... ./cmd/...`（排除 `internal/payload/agent` 的 `unsafe` 说明）、`go build ./...`、`node scripts/check-backend-gates.mjs` **23/23** |
| Go 单测（**仅 CI**，本机不跑） | 新任务 spec/常量一致性、handler 纯逻辑（参数解析、白名单、拒绝注入）、模块排除构建、审批门控与 `/api/tasks/preflight` 预演、RoE 对新任务目标提取、新 payload 校验；覆盖率 ≥ 58%；lint/gosec windows=0、linux=0 |
| 交叉编译 | agent `GOOS=windows/linux/darwin` 多架构 `CGO_ENABLED=0`；含新模块与排除新模块两种构建 |
| Qt | `cmake --preset windows-mingw-release` + `cmake --build` + `ctest --preset windows-mingw-release --output-on-failure` 全绿（现有 12 个 + 新增测试） |
| 真机/VM 手测 | Windows 10 x64、Windows 11 x64（含 HVCI 开启）、Linux x64；每个新任务：成功路径、错误参数、非支持平台明确报错、`require_approval` 下 pending + 第二操作员批准、abort/kill switch |
| 文档/接口门禁 | `docs/README.md` 双向索引、OpenAPI envelope、README fact 同步 |
| 部署 | 阶段完成后按 `scripts/deploy.ps1` 部署到测试/生产实例并保留回滚；不在未授权环境实测 |

---

## 11. 里程碑与粗略工作量

| 里程碑 | 内容 | 粗估 |
|---|---|---|
| M1 | P1 全部 12 个任务 + `sysadmin` 模块 + Qt 系统管理面板 | 3–5 人日 |
| M2 | P2 聊天/录屏/隐藏桌面/浏览器自动化 + Qt WebEngine 实时桌面 + 双向对讲 + WASAPI 回环 + 屏幕墙 | 2–3 周 |
| M3 | P3 急速搜索、Defender 排除项、凭据清理、Telegram 打包、QQKey/解密、UACME/微信加固 | 1–2 周 |
| M4 | P4 BYOVD 控制面、内核 rootkit 驱动与 8 任务、常驻插件宿主、白加黑与封装格式 | 4–8 周（驱动开发与 VM 测试为主） |
| M5 | P5 压力测试 3 任务、投递素材包与二维码/埋点、Qt 收尾与全量回归 | 1–2 周 |

**关键依赖与风险**

- QtWebEngine 模块在当前 MinGW Qt 发行版中的可用性与体积（回退系统浏览器方案）。
- 驱动需要 WDK 环境、测试签名 VM、Win11 HVCI/驱动黑名单兼容性；不在本机直接加载测试。
- Defender Tamper Protection、EDR 产品差异会让排除/终止类任务部分失败——任务必须报告真实错误，不谎报成功。
- QQ / Telegram / 微信客户端频繁更新，P3 需维护版本适配矩阵。
- 大文件（录屏、聊天记录打包）走分块上传，避免撑爆任务结果通道与 SQLite。
- 压力测试与内核任务只应在授权测试环境运行；审批、RoE、kill switch 与审计是强约束。

## 12. 建议执行顺序

先做 M1（低成本、直接补齐“系统管理”体感差距并引入新模块/新任务完整链路样板），然后 M2（互动与媒体，Qt 端收益最大），再做 M3；M4 单独立项、按测试 VM 驱动逐步验收；M5 收尾并与 P1 的 RoE 目标提取补测联动。每完成一个阶段跑一次全部静态门禁与 Qt 测试，并更新本文件的状态。
