# 客户端接入

新的 SQLite 导出、V2 设备配对、密钥材料和迁移见 [不透明 V2 合同](opaque-v2.md)。V1 客户端继续使用原接口；新客户端须显式迁移并保存版本、套件和 revision 高水位，不能自动回退。

本文定义 OpenLess 应用接入 `1.0-draft.1` 时的本地接口、数据导出和恢复要求。[加密 Usage](service-usage.md)另行定义账本的同意、合并和混合版本兼容要求。

## 1. 服务配置与迁移

### 服务连接

指定账号联调使用 `https://apic.openless.top:9443`。沿用 OpenLess OAuth App 的公开 Client ID `Ov23liyv3nEucG7oMHNE`。OAuth Client Secret 仅写入服务端环境文件。测试前由运行方根据 GitHub numeric ID 确认当前白名单和目标提交。

1. 独立配置同步 HTTPS origin，使用 `GET /v1/capabilities` 核对 `protocolVersion=1`、`cryptoProfile=argon2id-xchacha20poly1305-v1` 和 `githubClientId`。从 `/revision` 核对运行提交。
2. 原生层用现有 OpenLess GitHub 令牌调用 `POST /v1/auth/github` 换取 900 秒会话。已有有效登录时直接交换会话。
3. 使用同步令牌读取 `GET /v1/me/vault`，保存当前状态和 ETag。按 [HTTP API](http-api.md)、[OpenAPI](openapi.yaml) 和[加密协议](encryption-protocol.md)决定创建、解锁或恢复。

### 旧备份迁移与设置兼容

旧 `/me/sync` 的手动快照沿用原有接口与用途。导入旧备份时，先按旧合同校验，在本地与当前数据合并，经用户确认后再加密创建新库。旧服务器数据是否删除要单独确认。

`cursorContextEnabled`、`polishContextWindowMinutes`、`polishSkipMaxChars`、`streamingInsert`、`windowsCompositionInput`、`selectionVoice*` 及可移植的布局、历史和更新设置属于密文中的 `preferences` 文档。字段登记由客户端维护。新增此类字段时沿用 V1 `SnapshotUpload`、`payloadSchemaVersion`、codec 和现有限额。需要与旧版应用互操作时，按 [Usage 合同](service-usage.md)保留旧客户端可读取的设置表示。

## 2. 本地 IPC 合同

登录命令委托现有 OpenLess 登录流程。GitHub device code 和 access/refresh token 留在原生层，UI 只接收用户码、验证地址、期限和状态。客户端按 GitHub 返回的 `interval`、`slow_down` 和过期状态结束本次授权。退出账号时停止同步、撤销会话并清理本机解锁材料。

加密同步命令统一使用 `cloud_sync_e2ee_*` 前缀，旧 `cloud_sync_*` 命令保留原语义。异步网络或磁盘操作返回任务 ID 或状态，UI 等待最终结果后再显示成功。

| 命令 | 输入 | 输出与约束 |
| --- | --- | --- |
| `cloud_sync_e2ee_status` | 无 | `EncryptedSyncStatus`；不包含密码、密钥、令牌或密文全文 |
| `cloud_sync_e2ee_begin_sign_in` | 无 | authorizationSessionId、userCode、verificationUri、expiresAt、intervalSeconds；GitHub device code 不返回 UI |
| `cloud_sync_e2ee_poll_sign_in` | authorizationSessionId | pending/signed_in/denied/expired 与公开账号信息；遵守 interval，无后台长期轮询 |
| `cloud_sync_e2ee_cancel_sign_in` | authorizationSessionId | 终止该次登录，丢弃迟到结果 |
| `cloud_sync_e2ee_sign_out` | 无 | 停止自动同步，撤销会话，清理解锁材料；账号隔离的待核对操作保持受保护 |
| `cloud_sync_e2ee_prepare_enable` | consentVersion | 读取新服务能力及元信息，返回 create/unlock/restore_review 所需步骤；不上传 |
| `cloud_sync_e2ee_create` | password、passwordConfirmation、rememberKey、consentVersion、observedRevision | 创建密码并加密首份快照，返回任务 ID；仅在明确允许新建的元信息基线上执行 |
| `cloud_sync_e2ee_unlock` | password、rememberKey | 必须成功验证一份当前密文的 AEAD 标签才返回 unlocked；仅派生密钥成功不算解锁 |
| `cloud_sync_e2ee_lock` | 无 | 清除内存与记住的同步解密密钥，停止自动同步到再次解锁；不删除用户配置 |
| `cloud_sync_e2ee_set_enabled` | enabled | true 要求已完成本机范围确认和解锁/创建流程；false 不删除云端 |
| `cloud_sync_e2ee_sync_now` | 无 | taskId 与当前状态；按统一版本、幂等与冲突流程执行 |
| `cloud_sync_e2ee_cancel` | taskId | 仅取消该任务；上传可能已提交，本地 apply 已开始时必须完成提交或回滚才能返回最终状态 |
| `cloud_sync_e2ee_preview_restore` | observedRevision | previewId、云端版本、本地变更代次、分类数量、需重选的设备设置及脱敏冲突；不返回服务密钥值 |
| `cloud_sync_e2ee_apply_restore` | previewId、mode=replace/merge、conflictChoices | 校验预览仍对应当前账号/云端版本/本地代次；过期返回 stale_preview，不强制应用 |
| `cloud_sync_e2ee_change_password` | currentPassword、newPassword、confirmation、rememberKey | 先处理未确认写入，再按原子 password_change 上传；失败保留恢复所需材料 |
| `cloud_sync_e2ee_delete_remote` | expectedVaultId、observedRevision、confirmed | 用户独立确认删除；使用服务器 CAS 和操作 ID；不删除本机数据 |

`password` 等是一次性 `SecretInput`：普通日志、Debug、遥测和通用错误序列化必须屏蔽；不能纳入命令录制或自动重放。JS 只能持有当前输入框所需的短期字符串，不能保存到 localStorage/sessionStorage。

GitHub 验证地址须由原生层核对为官方 device flow 地址后再交给 UI 打开，不能接受服务端任意 URL。已有 GitHub 授权过期时，仅在实际同步触发中按官方协议续期或要求登录；登录令牌始终排除在同步数据外。

这些本地命令仅允许主窗口/设置窗口的受限能力，不开放给手机输入网页、外部 WebView 或浏览器预览。浏览器 mock 必须返回 unavailable，不能生成“同步成功”假状态。

### 状态与事件 DTO

`EncryptedSyncStatus` 至少包含：

- enabled、authState、keyState、syncState；状态值按需求第 7 节映射。
- account（githubId/login）、vaultId、keyId；未读取时为 null，不用空字符串代替未知。
- localGeneration、lastSyncedLocalGeneration、remoteRevision：十进制字符串。
- lastSuccessfulSyncAt、pendingOperationId、lastError（稳定 code 与脱敏说明）、recoveryRequired。
- hasCloudSnapshot：true/false/null；服务不可用或未读取不能写成 false。

Core 发布 `CloudSyncStateChanged`、`CloudSyncConflictDetected`、`CloudSyncRestoreCompleted` 语义事件，由 Tauri 转译为 `cloud-sync-e2ee:state`、`:conflict`、`:restored`。事件携带 sequence、account/vault 归属及 taskId；注销、换账号、取消后的旧事件必须丢弃。新增事件须同步 Core 事件定义、Tauri 桥接、类型化封装和应用的 IPC 合同清单。

冲突 UI 只拿 conflictSetId 和脱敏项目。凭据冲突显示“本机/云端的密钥不同”，选择 local/cloud，不把两把完整密钥回传给 React。服务不提供秘密值差异。

UI 使用稳定 code 对应的本地化错误文本；不能直接显示或记录服务器整段响应。换账号、取消、错误恢复后的诊断也不能泄露密码、令牌或私有数据。

## 3. Core 内部接口

以下为职责明确的函数合同名；返回类型均留在 Core，不是新增 HTTP 明文接口。

| 接口合同 | 输入 → 输出 | 必须保证 |
| --- | --- | --- |
| `export_sync_documents` | repositories + credentialStore + UI preferences + device profile → SecretSyncDocumentSet | 受控登记、同一逻辑版本、覆盖全部纳入项、不打开客户端提供的任意文件路径 |
| `export_provider_credentials_for_sync` | 受控命名空间/账户登记 → SecretCredentialDocuments | 导出真实密钥而非遮罩；读取失败中止整份导出；排除 OAuth/同步/设备私钥 |
| `validate_sync_documents` | 解密文档 + supportedSchemas → ValidatedSyncDocuments | 类型、限额、引用、未知字段/版本与平台分类校验 |
| `diff_sync_documents` | baseline + local + remote → MergePreview | 稳定 ID 与三方合并；凭据和渠道等依赖按一个单元处理 |
| `prepare_sync_restore` | validated documents + choices + localGeneration → RestorePlan | 预览和目标路径可核验，跨系统档案不直接执行 |
| `apply_sync_restore` | RestorePlan → RestoreReceipt | 凭据库和文件一起取得明确结果；失败保留恢复材料；事件只在最终结果后发出 |
| `recover_sync_restore` | 未完成恢复记录 → completed/rolled_back/recovery_required | 覆盖进程中断，不能靠“删除临时文件”假装恢复完成 |
| `encrypt_sync_snapshot` / `decrypt_sync_snapshot` | secret documents/key + protocol header ↔ SnapshotUpload | 严格按照加密协议；不给 UI 返回密钥或完整凭据明文 |
| `record_sync_change` | origin + logical document IDs + persisted generation → pending status | 保存成功才标脏；恢复来源和无变化写入不再次触发上传 |
| `run_sync_once` | trigger + account/vault scope → task/receipt | 串行提交、冲突处理、幂等核对及上传中新增变更保留 |

`CredentialStore` 按明确登记的服务账户导出。批次导入应支持备份、恢复及失效验证，并覆盖目标平台的安全存储实现。禁止直接序列化操作系统 keyring/Keystore 数据文件。

## 4. 数据源登记与应用动作

下表中的文件名用于定位相应职责，具体路径以接入的应用版本为准。

| 逻辑文档 kind | 应用侧接口和仓储定位 | 导出与恢复要求 |
| --- | --- | --- |
| preferences / device_profile | `shared_types.rs`、`preferences.rs`、`settings.rs` | 所有 UserPreferences 字段的三类归属表，保留未知键；经 settings effect plan 应用 |
| ui_preferences | `src/i18n/index.ts`、`src/lib/fontScale.ts` | UI 存储导入/导出接口和成功后统一更新事件 |
| channels / provider_credentials | `credentials.rs`、`credentials_legacy.rs`、`provider_resolution.rs`、Host `persistence/credentials.rs` | 同一渠道 ID 的元数据/密钥一致导出；允许账户覆盖、排除令牌列表、失败回滚 |
| dictionary / vocabulary_presets | `vocabulary.rs` 与对应仓储 | 稳定 ID、启用状态、命中/自定义预设的合并及删除标记 |
| corrections | `correction.rs` | 全字段、稳定 ID、删除与修改冲突 |
| style_packs | `style_pack_store.rs`、`style_pack_archive.rs` | 内容、图标与关联 ID；受控资源读取和重新分配本地路径 |
| history | `history.rs`、`types.rs` | 听写/速记全部逻辑字段，音频本机可用性单独计算，避免重复和删除复活 |
| activity | `activity.rs` | 统计的来源 ID/增量去重，不将两设备累计值直接相加 |

把 `PreferencesChanged`、`CredentialsChanged`、`HistoryChanged`、`VocabularyChanged`、`StylePacksChanged` 和纠错、活动等仓储的持久化成功事件纳入变更登记。缺少成功事件的仓储应补充事件，React 根据实际完成状态更新界面。

## 5. 首次引导和界面间距

- 复用现有服务配置就绪状态，但须区分“配置可读取”“凭据完整”“模型可实际使用”，不以输入框有字符串作为全部就绪。
- 同步询问的本机提示标记、用户范围确认与 enabled 状态不进入远端快照；恢复配置不得替另一台设备自动同意。
- 卡片标题/说明保持明确行距，图标与标题间距 12px、标题与说明 8px、段落与操作区 16px、按钮间距 12px。账号标签和用户名相邻，间距 8px，不用 margin-left:auto 拉到两端。
- 在小屏、长用户名、全部支持语言及 125% 字号下检查换行与按钮可达性。行距和间距调整限定在同步卡片。

## 6. 客户端验收

接入时一起更新调用点、Tauri command 注册、窗口 capabilities、IPC facade、语义事件及合同测试。使用 OpenAPI 和固定向量校验互操作，按[联调步骤](server-acceptance.md)和[需求 A01–A13](requirements.md#8-验收条件)记录真实设备的结果。
