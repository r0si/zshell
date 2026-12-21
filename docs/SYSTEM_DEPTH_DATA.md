# P3：系统深度与客户端数据（银狐对齐 · 阶段说明）

> 对应路线图 [PARITY_PLAN.md](PARITY_PLAN.md) 的 P3 / M3。本页记录已实施的 8 个任务规格、1 个新可选模块 `fast_search`，以及各自的服务端入口、审批姿态、平台差异与验证方式。

## 1. 总览

| 任务类型 | 模块 | 审批 | 平台 | 服务端入口 |
|---|---|---|---|---|
| `file_fast_search` | `fast_search`（新） | 否（只读） | Windows 完整；Linux/macOS 降级为 `file_search` | `POST /agents/:id/fast_search` |
| `defender_exclude_list` | `evasion` | 否（只读） | Windows only | `POST /agents/:id/defender_exclude` (`op=list`) |
| `defender_exclude_add` | `evasion` | 是 | Windows only | `POST /agents/:id/defender_exclude` (`op=add`) |
| `defender_exclude_remove` | `evasion` | 是 | Windows only | `POST /agents/:id/defender_exclude` (`op=remove`) |
| `credential_purge` | `collection` | 是 | Windows only | `POST /agents/:id/credential_purge` |
| `telegram_pack` | `collection` | 是 | win / linux / darwin | `POST /agents/:id/telegram_pack` |
| `qq_key_extract` | `collection` | 是 | Windows only | `POST /agents/:id/qq_key` |
| `qq_decrypt` | `collection` | 是 | Windows only | `POST /agents/:id/qq_decrypt` |

新增 1 个可选模块 → agent 可选模块目录从 22 增至 **23**；任务规格从 259 增至 **267**。审批门控在 `internal/server/tasktypes.go` 的 `dangerousTaskTypes`（RequiresApproval 也会在 TaskSpec 中标注并通过 `GET /api/tasks/specs` 暴露）；`/api/tasks/preflight` 会同步返回 `pending_approval`。

## 2. `file_fast_search`（新模块 `fast_search`）

- **命令**：`command` 为 glob（`*.docx`、`report*`，最多 32 个逗号分隔），`path` 为卷根（默认 `SystemDrive:\`，必须是 `C:\` 形式），`data` 可选 `max_results=1..5000`、`timeout=1..60`。
- **实现**：`internal/payload/agent/fast_search_windows.go` 以只读句柄打开 `\\.\C:`，循环 `FSCTL_ENUM_USN_DATA` 读取 `USN_RECORD_V2`（64 KiB 输出缓冲区、60 字节记录头、Unicode 文件名），在内存中建 `FileReferenceNumber → 父引用 + 名称` 表并重建父路径（深度上限 64）；`task_fast_search.go` 用与 `file_search` 相同的 `matchHuntName` 过滤、按 `max_results`/900 KiB 上限截断，输出 `method=usn` 的统一 JSON。
- **降级**：非 NTFS（FAT/exFAT）、USN 日志不可读、没有权限、非 Windows 平台时返回真实原因并自动改走现有 `file_search` 目录遍历，结果信封标注 `method=fallback_file_search` 与 `fallback_reason`；不会伪装成 USN 结果。
- **只读**：不写卷、不改日志；递归、记录数与字节预算均有硬上限。

## 3. Defender 排除项（模块 `evasion`）

- **读取**：`defender_exclude_list` 用固定 PowerShell 脚本调用 `Get-MpPreference`，返回 `ExclusionPath` / `ExclusionProcess` / `ExclusionExtension` 及 Tamper Protection 状态（`Get-MpComputerStatus` 的 `TamperProtectionSource`）。
- **增删**：`defender_exclude_add` / `defender_exclude_remove` 调用 `Add-MpPreference` / `Remove-MpPreference`，`command` 为 `path|value` 或 `process|value`（裸值按 `path`）。
- **注入防护**：值只通过环境变量 `ZSHELL_DEFENDER_EXCLUDE` 传入固定脚本（不拼进命令行），两端（server `p3DefenderValueOK` + agent `defenderExcludeTargetOK`）都拒绝控制字符、引号、`|`、`$`、`;`、`&` 等；进程名必须 `.exe` 结尾。
- **失败如实**：Tamper Protection、组策略或缺少 Defender 模块时返回 PowerShell 的原始错误，不谎报成功。

## 4. `credential_purge`（模块 `collection`）

- **目标表**：`360`、`chrome`、`ie`、`qq`、`skype`、`sogou`、`telegram`、`all`；其他值在 agent 与 server 两端都被拒绝。
- **删除范围**：仅删除**保存的登录数据**——
  - chrome / 360 / sogou：各用户 Profile 的 Chromium `Login Data` 表 `logins`（删除有用户名或密码的行并 `VACUUM`）；不触碰 Cookies、History；
  - ie：`HKCU\...\Internet Explorer\IntelliForm Values` 的保存值（当前用户 hive）；
  - qq / skype / telegram：报告没有已知的可枚举"保存登录"存储，不删聊天记录；
- **审计计数**：JSON 结果逐目标给出 `before`（清理前条数）/ `removed` / `failed` / `notes` 与合计；数据库被运行中的客户端锁定或表不存在时如实记入失败与错误，不撒谎。
- **只读其他用户**：只处理本地用户目录中实际存在的文件，不加载其他用户的注册表 hive。

> 注意：浏览器登录数据由 Chrome 加密保存（DPAPI），本任务不尝试解密，只按行删除；若要回收凭据请用既有 `browser_steal` 等任务。计划书中"删浏览器保存的账号密码"的意图由本任务承担，聊天记录与 cookie 不在其列（与计划书一致）。

## 5. `telegram_pack`（模块 `collection`）

- **定位**：`command` 为空时自动探测 `%APPDATA%\Telegram Desktop\tdata` 以及各本地用户 profile 的 `AppData\Roaming\Telegram Desktop\tdata`（Linux：`~/.local/share/TelegramDesktop/tdata`；macOS：`~/Library/Application Support/Telegram Desktop/tdata`）；也接受显式目录。
- **打包**：用 Go 标准库 `archive/zip` 在目标机本地 `Temp\zshell-telegram-pack\tdata-<unix>.zip` 生成归档（默认上限 256 MiB，可 `max=<bytes>` 调整），逐文件统计条目数、大小、不可读文件（客户端运行时被锁住的 `tdata\map*` 等）并把错误保留在结果里；到达字节上限时 `truncated=true`。
- **自动回传（`exfil`，默认开启）**：`runTelegramPack` 的清单 JSON 带 `"exfil":true`；打包完成后 agent 以 **upload 分块结果**（`type:"upload"`、base64、`offset`=已回传字节数、`size`=块长、`filename`=归档基名、`mac`=链式 HMAC）把归档流式回传，块长 256 KiB，自动回传上限 **32 MiB**（超出或 `keep`/`exfil=false` 则留在目标机由操作员用 `download`/`pull` 取回）。流式发送在待发结果队列超过高水位（`maxPendingResultBytes/2`）时等待背压，总等待上限 5 分钟，超时/中止会如实报错并保留目标机归档、不谎称完整。服务端 `internal/server/telegram_pack_stage.go` 在内存里按任务暂存并逐块校验链式 MAC（严格连续 offset、首块 0、基名不变、总大小 ≤64 MiB、暂存 TTL 10 分钟）；任务终态清单是提交点：`exfil:true` 且 `size`/`archive_path` 与暂存一致时才原子写入 `<data_dir>/uploads/<agent>/<filename>`，并把 `stored_path`/`stored_bytes` 加回清单结果；无暂存块却声称 `exfil`、或有暂存块但清单不一致/未标 `exfil`、或任一块缺口/篡改/缺 MAC，都会让任务以 `failed` 终结并丢弃已暂存字节（不留半成品）。同一块的重试是幂等 no-op。`keep` 模式（`POST /agents/:id/telegram_pack` 的 `{"keep":true}` 或 `{"exfil":false}`，agent 命令串 `keep`）不要求任何回传块，原样保留目标机归档。
- **取回接口**：`GET /agents/:id/uploads`（`files.read`，按 agent 可见性与租户作用域）列出已落盘的 uploads 文件（`filename`/`size`/`created_at`，跳过 `.tmp` 与点前缀暂存文件）；`GET /agents/:id/uploads/:filename` 以附件下载（支持 Range，仅安全基名）；`/loot/bulk-delete` 接受 `upload:<agent>:<filename>` 删除单个已回传文件（同样经 agent 可见性闸门）。OpenAPI 已登记这两条路由；清单里的 `stored_path` 是相对 `data_dir` 的标签。
- **Qt 战果页（`client-qt/src/ui/views/ops_loot_view.cpp`）**：`createLootPage()` 在投递事件卡片上方新增 `opsUploadsCard`——`opsUploadsAgentCombo` 由 `AppState::beacons()` 填充（`refreshLoot()` 成功取到战果后调用 `syncUploadAgents()`，保留当前选择；无 Beacon 时清空表格并显示「暂无可用 Beacon」且不发请求）；切换 Beacon 或点 `opsUploadsRefreshBtn` 时 `onUploadsAgentChanged()` 发 `GET /agents/:id/uploads`，填 `opsUploadsTable`（文件名/大小/时间，首列携带 `upload:<agent>:<filename>` 复合 ID）并把数量与合计字节写入 `opsUploadsStatus`；非 2xx/解析失败显示错误横幅与状态行并保留旧行。`opsUploadsSaveBtn`（`onSaveUploadClicked()` → `QFileDialog` → `saveSelectedUploadTo(path)`，测试可直调）对选中行发 `GET /agents/:id/uploads/<percent-encoded filename>`，字节完整写入选定路径（写入不完整/失败/非 2xx 报错且不记 `lastSavedUploadPath()`，旧值保留）。`opsUploadsDeleteBtn`（`onDeleteUploadClicked()`）把选中行的复合 ID 数组 POST 到 `/loot/bulk-delete`，成功后重载当前 Beacon 列表。公开访问器：`uploadCount()`、`uploadsStatusText()`、`lastSavedUploadPath()`、`saveSelectedUploadTo()`。
- **诚实性**：找不到 tdata、显式路径不存在、读文件失败都会返回明确错误或 `unreadable` 计数，不虚构"全部打包成功"；自动回传只负责传输归档本身，不改变 `unreadable`/`truncated` 计数。

## 6. `qq_key_extract` 与 `qq_decrypt`（模块 `collection`）

- **`qq_key_extract`**：`command` 为空时自动找 `QQNT.exe` / `QQ.exe`；也可给 pid 或进程名。Windows 上以只读权限 `OpenProcess`，校验与 agent 同架构（32 位 agent 读 64 位 QQ 直接报"architecture mismatch"），用 `VirtualQueryEx` 遍历已提交且可读的区域（单区域 ≤16 MiB、总量 ≤256 MiB），`ReadProcessMemory` 后定位 `nt_qq` 标记附近的 32 字节高熵候选；**结果里只输出脱敏预览**（首尾各 4 位十六进制），并给出 `scan_bytes` / `candidates` / `verified` 与说明。找不到进程、打开失败、架构不符都会如实报错。
- **`qq_decrypt`**：`command` 为 `key:<64 hex>|dir:<profile dir>|max:<1..50>`（`dir`/`max` 可选；不写 `dir` 时自动扫 `Tencent Files` 下各账号 `nt_qq\nt_db\*.db`）。对每个 shard：已是明文 SQLite 的直接以只读打开统计表/行；否则按 SQLCipher 页格式（16 字节 salt、4096 字节 AES-256-CBC 页、保留尾含 IV）解密到 `Temp\zshell-telegram-pack\qq-decrypt-<ts>\<name>.plain.sqlite`，解码后检查 SQLite 页大小字段判断密钥是否正确（错密钥报 `wrong key`，不留误导性明文），并统计可读的表与行数。存在 512 字节 NTQQ 前缀时在解密前剥离。
- **定位与限制**：QQ/NTQQ 版本迭代频繁，密钥候选为启发式布局（`nt_qq` 标记后 896 字节窗口）；不同版本的真实偏移需在测试机标定后再更新 `qq_key_windows.go`。本任务不会在结果中交还完整密钥，完整密钥由操作员显式提供给 `qq_decrypt`。

### 6.1 QQ 与微信联系人解密采集（`qq_contacts` / `wechat_history` filter=contacts，模块 `collection`）

- **QQ（NTQQ 9.x）**：`qq_contacts` 发现 `nt_qq/nt_db`（或旧版）存在加密库时，走 `exportQQContactsDecrypted`：`messaging_key_windows.go` 的 `qqNTQQExtractPassphrases` 以只读 `OpenProcess(VM_READ|QUERY_INFORMATION)` 扫描运行中的 `QQ.exe`/`QQNT.exe` 已提交可读内存（`VirtualQueryEx`/`ReadProcessMemory`，分块 2 MiB、重叠 160 B、进程上限 2 GiB、候选 3 万），提取 12..32 字节可打印 ASCII 口令候选，再用 `qqNTPageKey`（PBKDF2-HMAC-SHA512，口令+页 1 盐，4000 轮，32 字节）与 `qqNTVerifyPage1`（页 1 解密后 SQLite 头/页大小/页类型校验，及提示的 HMAC 校验）验证，只有真正能打开库的口令才被返回；`qqNTQQOpen` 按 NTQQ 私有头（`SQLite header 3\0` + `QQ_NT DB`，1024 字节；`HMAC_SHA1`→reserve 48、`HMAC_SHA512`→80）逐页 AES-256-CBC 解密（第 1 页跳过 16 字节盐），尾保留区清零。`exportQQContactsDecrypted` 在独立临时目录 `fc2-wx/qqnt-*` 写出短时明文、读取后立即删除；`qqNTQQReadDBContacts` 合并 `buddy_list`（QID/uin）、`profile_info_v6`（uin/昵称/备注/签名/QID）、`group_detail_info_ver1`/`group_list`（群号/群名/群备注），输出与旧版相同的 JSON Lines：`{"uin":"10001","nickname":"…","remark":"…","alias":"…","kind":"friend","source":"profile_info.db/profile_info_v6"}`。会话已关闭/口令正则扫描无命中时输出 `# decrypt_error: QQ.exe is not running…` 和 `# ntqq_decrypt: 0 ok, N encrypted`，不伪造空地址簿；纯明文旧库不需要进程。同一任务命中多组口令时逐一尝试打开各库。非 Windows 走 `messaging_key_other.go` 明确报错。`qq_key_extract`/`qq_decrypt` 旧任务行文不变，未改其解析。
- **微信 4.x（Weixin.exe / `xwechat_files`）**：`wechat_history` 的 `filter=contacts` 发现 `xwechat_files/<account>/db_storage` 库时走 `exportWeChat4Contacts`：`messaging_key_windows.go` 的 `wechat4ExtractKeys` 从 `weixinV4ScanBuffer` 在运行中 `Weixin.exe` 堆里查找 `x'<64hex enc_key><32hex salt>'`，盐与磁盘库页 1 前 16 字节匹配且 `weChatKeyVerifiesV4`（PBKDF2-HMAC-SHA512(enc_key, salt^0x3a, 2 轮, 32) → HMAC-SHA512 覆盖页 1 密文+IV+页号）通过才采用；`weChatDecryptDatabaseV4` 按 `[16B salt 仅第 1 页][密文至 4016][IV 16][HMAC 64]` 逐页解密，第 1 页盐位写回 `SQLite format 3\0`、尾保留区清零。`exportWeChat4Contacts` 在 `fc2-wx/v4-<随机>` 下为每个 4.x 账号（路径含账号）生成不冲突缓存名，`queryWeChatContacts` 读取 `contact`/`rcontact`（列 `username`/`local_type`/`alias`/`remark`/`nick_name`/`description`）并输出 `wxid`、`alias`（未设微信号时回退为 wxid，群/公众号为空）、`nickname`、`remark`、`description`、`type`、`kind`、`account`；结束后 `wechatDecrypted.cleanup()` 删除整个临时目录。3.x 路径继续使用 `wechatDecryptAll`/`weChatKeyVerifies`（`wechat_key_windows.go` + `wechat_key_offsets.go` 版本表）；混合环境由 `exportWeChatContacts4From` 合并去重。`alias` 是微信号，前端已有“微信号”列直接显示（`agents.wechat_col_alias`）。
- **微信 3.9 联系人分类与实时验证（WeChat 3.9.12.51 / `WeChat Files/<account>/Msg/MicroMsg.db`）**：旧版 `Contact` 表是全量本地缓存（好友、群、公众号、只同群的陌生人、系统号都在一张表），原实现把所有非 `gh_`/`@chatroom` 行都标成 `person`，实测 2666 行里 2333 行只是同群成员、真正好友仅 162 人。`wechat_history` 现走 `wechatFindContactTable`（按实际表名，保留 `Contact` 大小写回退）+ `queryWeChatLegacyContacts`（要求数值 `Type` 列；读取 `Type`/`VerifyFlag`/`DelFlag`/`Description`），由 `wechatLegacyContactKind` 分类：`@chatroom`→`group`；`gh_` 前缀或 `VerifyFlag!=0` 或本机已确认的系统号（`weixin`/`filehelper`/`fmessage`/`mphelper`/`jinsuiqqcard`/`exmail_tool` 等）→`official`；`Type&1`→`friend`（低两位是关系位，`Type&3` 保留 65539、8388611、8454147、524291 等隐藏朋友圈/仅聊天好友）；仅 `Type&4`→`group_member`；其余→`stranger`。登录账号自身（由 `WeChat Files/<wxid>` 目录名识别）与 `DelFlag!=0` 墓碑行不输出；语音/消息派生出的 id 也跳过自身。`wechat_sqlcipher.go` 的 `weChatDecryptDatabase` 在逐页解密后调用 `wechatMergeWALPages`：读取 `<db>-wal`，按 SQLCipher 3 WAL 帧格式校验 salt、对每帧用 HMAC-SHA1（`密文+IV+小端页号`）验证，仅重放最后一次提交（`dbsize>0`）内的帧并合并到解密页；无 WAL/损坏/未提交帧则保留主库内容。输出改为先解密收集再按 `friend → group → official → group_member → stranger` 顺序写 JSON Lines，900 KiB 预算内只丢整行并输出 `# truncated: N row(s) omitted...`，`# total_contacts` 为实际写出数。实测任务 #79（WeChat 3.9.12.51，WAL 合并校验 `PRAGMA integrity_check=ok`）：共 2662 行（162 好友、29 群、105 公众号、33 陌生人、2333 同群成员），并输出 `# total_contacts=2662` 与 `# decrypted_dbs=32 of 32 (WeChat 3.9.12.51)`；按 friend → group → official → stranger → group_member 的起始行号为 0 / 162 / 191 / 296 / 329，好友 139 条带备注、145 条带真实微信号，全部行 `account=wxid_x3rv9dkxksml21`，登录账号自身不出现、无重复 wxid、无截断。单测 `wechat_history_test.go`（`TestWeChatLegacyContactKindFromTypeBits`、`TestQueryWeChatLegacyContactsClassifiesRows`、`TestExportWeChatContactsOrdersKindsAndBoundsOutput`）与 `wechat_sqlcipher_test.go`（`TestSQLCipherDecryptMergesCommittedWALFrames`，含篡改帧拒绝）已编译通过（本机按规则不执行 `go test`，待在 CI 运行）。
- **共享页解密代码**：`wechat_sqlcipher_v4.go`（WCDB）与 `qq_sqlcipher4.go`（NTQQ 私有头解析、KDF、校验、逐页解密）在三个平台编译；`messaging_contacts.go` 定义 `wechat4KeyExtractor`/`qqNTKeyExtractor` 变量便于测试注入不依附真实客户端；`internal/payload/agent_modules.go` 的 `collection.ExclusiveFiles` 已登记新文件，core-only / no-collection 构建仍可编译（已手工核对 staged 变体）。
- **验证**：本机不能跑仓库内 `go test`，在隔离脚手架（`.beacon-build/tmp/wxverify`，独立 `go.mod`）实跑：`TestWeChat4DecryptsAndVerifiesWCDBFixture`、`TestNTQQDecryptsFixtureAndRejectsWrongPassphrase`、`TestNTQQNumericTableContactsMergesProfileInfo`、`TestWeChat4PathHelpersAndContactFields`、`TestExportWeChat4ContactsWithInjectedKeys`、`TestNTQQExportReportsMissingPassphrase` 全部 PASS；并用独立 Node 实现（WCDB/`UnluckyNinja/wechat-decrypt` 与 NTQQ/`powercess/qq-mcp` 的参考格式）写出的夹具交叉验证 Go 解密器（`TestWx4CrossImplementation`、`TestNTQQCrossImplementation` PASS）。**未**在真实在线 QQ/微信客户端上联调（无运行中的客户端），实际 key 扫描路径（Windows `messaging_key_windows.go`）只经过编译与 vet，未在真机上执行。

## 7. 服务端接口与其校验

全部挂 `RequirePermission(db.PermAgentsWrite)` 的 `/agents/:id` 路由组，处理函数内先 `requireOperator`、再 `getAgentOrFail`，校验失败直接 400 且不产生任务行：

- `POST /agents/:id/fast_search`：`pattern`（或 `command`）必须是合法 glob 列表；`path` 不得含控制字符；`max_results` 1..5000、`timeout` 1..60。
- `POST /agents/:id/defender_exclude`：`op=list|add|remove`；add/remove 校验 `kind`（path/process）与 `value`（无控制字符/引号/管道），并对拼成 `kind|value` 的字段显式调用 `validateCommandArg`。
- `POST /agents/:id/credential_purge`：`target` 必须属于闭集。
- `POST /agents/:id/telegram_pack`：`path`（可空）不得含逗号/换行；`max_bytes` 1 MiB..2 GiB-1（与 `path` 互斥）。
- `POST /agents/:id/qq_key`：`pid` 或 `process`（`.exe` 名、不含路径分隔符），二者互斥。
- `POST /agents/:id/qq_decrypt`：`key` 必须 64 位十六进制（32 字节）、`dir` 不含 `|`、`max` 1..50；对 `key`/`dir` 显式调用 `validateCommandArg`。

OpenAPI 已为以上 6 条路径补齐条目；MITRE 映射已把新任务挂到 T1562 / T1070 / T1003 / T1083 / T1005（`check:mitre-coverage` 校验每个引用可派发）。

## 8. 模块选择

- `fast_search` 是新的可选模块：`internal/payload/agent_modules.go` 的 `agentModuleCatalog` 增加条目（Tasks=`file_fast_search`；RegistryFiles=`task_registry_fast_search.go`；ExclusiveFiles=`task_fast_search.go`、`fast_search_windows.go`、`fast_search_other.go`）。被排除时任务返回 "module excluded at generation time" 的诚实错误。
- `defender_exclude_*` 归入 `evasion` 的独占文件（`task_defender_exclude.go`、`defender_exclude_windows.go`、`defender_exclude_other.go`）。
- `credential_purge`、`telegram_pack`、`qq_key_extract`、`qq_decrypt` 归入 `collection` 的独占文件（`task_purge_creds.go`、`purge_creds_windows.go`、`purge_creds_other.go`、`task_telegram_pack.go`、`task_qq_key.go`、`qq_key_windows.go`、`qq_key_other.go`）。
- `win7shim` 已同步（`pkg/protocol` 的 tasks.go / taskspec_data.go 镜像）。

## 9. 测试与验证

- **agent 纯函数（新 `*_test.go`，CI 执行）**：`task_fast_search_test.go`（选项校验、glob 匹配语义、USN 父路径重建、max_results 截断、900 KiB 字节预算）、`fast_search_windows_test.go`（卷根 → `\\.\C:` 校验，仅 Windows 构建）、`task_defender_exclude_test.go`（kind/value 合法值、注入与非法值拒绝）、`task_purge_creds_test.go`（目标闭集、`all` 展开、用户目录枚举过滤 Public/Default、Chrome 各 Profile 的 `Login Data` 路径）、`task_telegram_pack_test.go`（选项、各平台 tdata 候选路径、zip 归档条目与 tight budget 截断、显式缺失路径报错）、`task_qq_key_test.go`（pid/进程名解析、`key|dir|max` 解析与拒绝、脱敏预览、32 字节候选过滤）。
- **server（新 `handlers_p3_test.go`，CI 执行）**：六个 handler 的合法请求生成精确 wire command、非法输入 400 且不建任务、viewer 角色 403、`require_approval` 下危险任务进入 `pending_approval` 且不可被 beacon 领取、只读任务保持 `pending`。
- **server（`telegram_pack_stage_test.go`，CI 执行）**：自动回传分块暂存后由终态清单原子提交到 `uploads/<agent>/`（`stored_path`/`stored_bytes`、暂存清空、块期间任务保持 `running`、重复块幂等）；`keep` 清单无需块；`exfil:true` 无块、offset 缺口、篡改 MAC、缺 MAC、清单大小/路径不一致、有块但清单未标 `exfil` 全部 `failed` 且不落盘；暂存 TTL 惰性淘汰与非法文件名拒绝；uploads 路由列表/下载/跨租户 404/Range；`/loot/bulk-delete` 的 `upload:<agent>:<filename>` 删除。本机未运行（AGENTS.md 禁止），仅过 `go vet`/编译。
- **Qt（`test_domain_views.cpp`，本机已跑）**：`opsLootUploadsListSaveDelete`（Beacon 下拉、列表两行与合计字节、空选择不请求、无空格/带空格文件名保存并经 `GET .../uploads/<encoded>` 取回字节、删除发 `upload:b1:...` 复合 ID 并重载、切换 Beacon 加载空列表、刷新按钮、无 Beacon 不发请求）与 `opsLootUploadsErrorsSurface`（列表 403 横幅/状态、非 JSON 响应、单文件 404 保存失败不写盘不记路径）。
- **本地（按 AGENTS.md 不跑 `go test`）**：`go vet ./internal/server ./pkg/protocol ./internal/payload`、`go build`（agent 三平台交叉编译）、`gofmt -l`、`node scripts/check-backend-gates.mjs` 23/23、`node scripts/sync-win7shim.mjs --check`、`node scripts/gen-readme-facts.mjs --check`。

## 10. 剩余（M4–M5）

- P4：`driver_ioctl`、`driver_unload`、`rootkit_*` 8 任务 + `driver/rootkit/` 驱动工程（`kernel_rootkit` 模块）、`module_load/call/list/unload`（`plugin_host` 模块）、sideload / CHM 与 Qt 载荷对话框补齐均已落地；Windows 安装包 MSI 伪装仍未做（见 [KERNEL_PLUGINS_STRESS.md](KERNEL_PLUGINS_STRESS.md) §6.4）。
- P5：`stress_test_start/stop/status`（`stress` 模块）、投递素材包与二维码。
- P2 的非任务规格项：双向语音对讲、WASAPI 原生回环、Qt 内嵌 WebRTC（均未做）；屏幕墙已实施（见 [INTERACTION_MEDIA.md](INTERACTION_MEDIA.md)「Screen wall」）。

## 11. 加固：`uac_bypass` 方法注册表（本轮新增，不新增任务规格）

对应路线图 §5「已有项加固」的 `uac_bypass` 条目。只改 `uac_bypass` 一个任务类型（模块 `privesc`），不新增任务规格，不改 `pkg/protocol` / OpenAPI。

- **方法注册表**：`internal/payload/agent/uac_methods.go`（平台中立，任何平台可编译，单测可跑）。每行有 `Name`、`MinBuild`（首次可用构建号，0=无下限）、`FixedBuild`（文档记载的修复构建号，0=未修）、`Implemented`、`Note`。构建号取自 UACME 的 `ntbuilds.h` 与 README 方法表：`7600` Win7 RTM、`9600` Win8.1、`10240` Win10 TH1、`15031` Win10 RS2（EventVwr 重构）、`16215` Win10 RS3（App Paths shell 更新）、`17134` Win10 RS4、`19044` Win10 21H2、`22000` Win11 21H2。

| 方法 | 可用构建范围 | 实现 | 说明 |
|---|---|---|---|
| `eventvwr` | 7600–15030 | 是 | `HKCU\Software\Classes\mscfile\shell\open\command` 劫持 + 隐藏启动 `eventvwr.exe`；UACME #25，15031 起修复 |
| `fodhelper` | ≥ 10240 | 是 | `HKCU\Software\Classes\ms-settings\shell\open\command`（`DelegateExecute` 空值）+ `fodhelper.exe`；UACME #33 |
| `computerdefaults` | ≥ 17134 | 是 | 同一 `ms-settings` 劫持 + `computerdefaults.exe`；UACME #62 |
| `sdclt` | 10240–16214 | 是 | `HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\control.exe` 劫持 + `sdclt.exe /KickOffElevation`；UACME #29，16215 起修复 |
| `cmstp` | ≥ 7600 | 是 | 临时 `%TEMP%\forgeuac.inf`（`DefaultInstall`+`RunPreSetupCommands`）+ `cmstp.exe /au`；MSITPros 研究 |
| `cmstplua` | ≥ 7600 | 是 | 提权 COM `ICMLuaUtil::ShellExec`（`CoGetObject("Elevation:Administrator!new:{3E5FC7F9-9A51-4367-9063-A120244FBEC7}")`，IID `{6EDD6D74-C007-4E75-B76A-E5740995E24C}`，vtable 槽 9）；UACME #41 |
| `wsreset` | 17134–21999 | 是 | `HKCU\Software\Classes\AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\shell\open\command` 劫持（`DelegateExecute` 空值，命令为 `cmd.exe /c start "" "<payload>"`）+ 隐藏 `WSReset.exe`；UACME #56（在 UACME v3.7.0 标为移除），Win11 22000 起修复 |
| `disk_cleanup` | ≥ 9600 | 是 | 写 `HKCU\Environment\windir` 为带引号的 payload → `schtasks /Run /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"` → 恢复 `windir` 并广播 `WM_SETTINGCHANGE`；Win10 21H2（19044）起按 UACME #34 的 `quoteFix` 去掉前导引号 |
| `wusa` | —（显式不可用） | 否 | 已退役的 UACME DLL 劫持/联接竞态方法（#6/#7/#9/#10/#36/#37）需要操作员自备代理 DLL + cab/解压竞态，`/extract` 在 Win10 TH1（10147）移除、联接竞态在 Win11 24H2 修复；调用返回带原因的错误，不执行 |

- **可用性判定与真实结果**：`uacWindowsBuildNumber()` 用 `ntdll!RtlGetVersion` 取真实构建号（不受 manifest 影响；失败返回 0，仅跳过版本闸门）。`uacMethodPlan(method, build)` 在启动任何触发器前判定：未知方法 → 列出当前构建可用的方法；`Implemented=false` → 返回该行 `Note`；超出 `[MinBuild, FixedBuild)` → 返回含具体构建号的错误。方法名大小写不敏感。
- **注册表劫持的保存/恢复**：`uacRegBackup`（`uac_bypass_windows.go`）以 `registry.CreateKey`（`ALL_ACCESS|WOW64_64KEY`）打开目标键，记录本次新建的键层级与每个被触碰值的原始类型/字节（`remember`）；触发后 `restore()` 逐值恢复原类型数据、删除本次新增的值、删除本次新建的键。取代原先 `reg add` / `reg delete`（强制删除）的做法——后者会连带删除操作员配置文件里已有的 `mscfile`/`ms-settings` 键。触发器以 `newHiddenCmd` 隐藏启动，等待后结束残留进程。清理失败时结果里明确写 `hijack cleanup failed`，不谎报。
- **payload 校验**：`uacPayloadSafe` 拒绝含 NUL/CR/LF 或超过 1024 字节的 payload（这些字符会破坏 REG_SZ 或 `wsreset` 拼出的命令行）；`wsreset` 另外拒绝 payload 中的双引号。
- **相邻任务的统一**：`agent_creds.go` 的 `tryUACBypass(method, cmd)` 中 `fodhelper`/`eventvwr`/`computerdefaults` 改为委托 `uacBypass`（与独立任务 `fodhelper`/`eventvwr`/`computerdefaults` 及 `elevate` 共用同一注册表与构建号判定）；`slui` 保留原有 `Launcher.SystemSettings` + `runas` 路径不动。
- **服务端白名单**：`internal/server/commands_privesc.go` 的 `uacBypassMethods` 闭合集合为上述 8 个可执行方法，`handleUACBypass` 先做长度/分隔符校验（保留 `validateCommandArg` 以通过 `check:command-separators`），再经 `uacCanonicalMethod` 规范化为小写 wire 名（`disk-cleanup` → `disk_cleanup`），未知方法 400 并列出可接受集合；`wusa` 命中 `uacRetiredMethods` 返回明确的 “not implemented + 原因” 400。空 method 的 400 消息动态列出白名单。所有拒绝都在 `issueAgentTask` / 审计之前返回，不产生任务行或审计行。
- **测试（CI 执行，本机只 vet 编译）**：
  - `internal/payload/agent/uac_methods_test.go`：注册表名称唯一且规范化；覆盖服务端白名单 9 个名字（8 可执行 + `wusa`）；约 40 个 `(method, build)` 可用性判定（Win7 / 8.1 / 各 Win10 版本 / Win11 21H2 / 24H2 / build 0）；`uacMethodPlan` 对未知方法、未实现 `wusa`、超范围 `wsreset`/`eventvwr`/`fodhelper` 的具体错误；各构建可用方法清单不含已修复/未实现方法；`uacDiskCleanupEnvValue` 在 19041 与 19044+ 的引号差异；`uacPayloadSafe` 拒绝/放行边界。
  - `internal/server/persistence_separator_test.go` 新增 `TestHandleUACBypassMethodWhitelist`：白名单恰好 8 项且逐个入队 `method|payload` wire 命令；大小写与 `disk-cleanup` 别名规范化；`winrm`/`wusa2`/`shellexec`/换行/控制字符/含 `|` 方法全部 400 且不建任务；`wusa` 返回带 10147 的 not implemented 原因；空 method 的错误含白名单。

- **本地验证（按 AGENTS.md 不跑 `go test`）**：`gofmt -l internal/payload/agent internal/server` 无输出；`go vet -unsafeptr=false ./internal/payload/agent/` 在 windows/linux/darwin 三平台 exit 0；`go build ./internal/payload/agent/` 在 windows/linux/darwin 以及 windows/386、windows/arm64 cross 编译 exit 0；`go vet ./internal/server/` exit 0；`go build ./...` exit 0；`git diff --check` 干净；`node scripts/check-backend-gates.mjs` 23/23。
- **未在本机执行**：`uac_methods_test.go` 与 `TestHandleUACBypassMethodWhitelist` 的真实运行（CI）；以及在 Windows VM 上实际触发各方法（需要管理员 + UAC 默认设置的目标机，不在本机对当前账户做真实提权测试）。
