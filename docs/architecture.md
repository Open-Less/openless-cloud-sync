# 服务端架构

## 进程与存储

请求经专用 HTTPS nginx 虚拟主机进入回环地址上的 Axum 服务，密文和元数据保存在本机 SQLite。市场服务和旧 `/me/sync` 使用独立的接口和存储。解密与恢复在客户端执行，服务器仅在互操作测试中使用客户端密码学实现。

| 文件 | 职责 |
| --- | --- |
| `src/server.rs` | 认证前后边界、HTTPS 代理、Origin 白名单、体积/超时/并发限制、HTTP 路由、脱敏日志 |
| `src/auth.rs` | 现有 OpenLess GitHub OAuth App 核验、numeric ID、900 秒随机同步令牌 |
| `src/protocol.rs` | 严格 DTO、uint64 十进制版本、UUIDv4、固定 cryptoProfile、规范 base64url、密文哈希和长度 |
| `src/store.rs` | V1 快照、CAS、重放、墓碑、反重用记录、会话、持久化限流和启动迁移 |
| `src/opaque.rs`、`src/store/opaque.rs` | V2 固定传输头、blob 持久化、V1/Usage 原子升级、V2 版本锁定 |
| `src/usage.rs`、`src/store/usage.rs` | Usage 封装、独立 ETag、快照和回执，以及与 V1 的原子配对改密 |
| `src/config.rs` | 环境配置和启动时校验；生产只绑定回环地址 |
| `migrations/` | 启动事务将空库、schema v1/v2 迁移到 schema v3。高于 v3 的库拒绝打开 |
| `scripts/`、`deploy/` | 验证、备份与清理、版本化部署、systemd 与 nginx 配置 |

每个账号最多保留一份可读的 V1 快照和一份 Usage 快照。V1 库状态为 `empty`、`active` 或 `deleted`。V1 从版本 `"0"` 开始，删除和重建后继续递增。Usage 在当前 vault 内独立计版本，重建 vault 后从 `"0"` 开始。版本按十进制文本存储并以 Rust `u64` 校验。

用户显式升级后只保留一份 [V2 blob](opaque-v2.md)；V1 与 Usage 的既有回执继续留存。升级在同一事务中 CAS 两个 legacy 头、切换协议并删除旧正文；墓碑也保留已升级协议。V2 不读取 codec、套件、明文分段长度或 SQLite 客户端 schema。schema v3 新增独立盐缓存；已有行只在下一次成功写入时填充，之后核对代次不必读取上一份大 BLOB。HTTP 上传复用 `Bytes`；V1 以固定缓冲做严格 Base64url 解码与 SHA-256，V2 对二进制段计算一次摘要并借用原正文存储。SQLite 写入仍使用安全的参数绑定，读取使用一个受额度约束的拥有式缓冲；下载缓冲的最后一份引用释放时才归还并发额度。等待 SQLite 的请求不占用阻塞线程。

快照写入使用 `BEGIN IMMEDIATE`，在同一事务中检查回执、比较版本、记录 nonce 并提交快照或墓碑。V1 和 Usage 共享账号内的操作 ID，以及同一 key 的 nonce 重用检查。[配对改密](service-usage.md#key-epochs-rotation-and-deletion)同时提交两份快照和回执。旧版删除入口也会清除关联 Usage 密文。SQLite 操作在阻塞线程池中运行，HTTP 取消后已开始的事务仍可能完成。客户端按[回执规则](http-api.md#6-操作回执与结果未知)核对结果。

服务同步提交。回执查询当前返回 `200 committed` 或 `404 operation_not_found`。合同预留了异步处理的 `202`。

## 认证与数据边界

GitHub `POST /applications/{client_id}/token` 使用现有 OpenLess OAuth App 的 client ID/secret 和固定 `2026-03-10` API 版本，禁止重定向。只使用核验响应中的 numeric user ID，额外核对 app.client_id 和有效期。上游 404 不能区分无效令牌与其他应用令牌，统一返回 401；成功响应中应用不一致返回 403 wrong_oauth_app。上游应用凭据失效或限流返回 503，不冒充用户登录失败。

GitHub 用户令牌不入库。同步令牌来自操作系统随机数，32 字节，仅保存 SHA-256 和 900 秒期限。注销删除当前 hash。生产二进制没有开发身份头、假登录、上游 URL 覆盖或服务端密码接口。默认 restricted 模式只允许显式列出的 GitHub ID；没有名单时无人可登录，public 模式须显式配置。

JSON 直接反序列化到严格 DTO，拒绝重复字段、未知字段、错误类型和不符合协议的数字。校验前不执行 KDF。服务器只能验证加密封装，不能证明恶意客户端所传字节确实经过正确加密，也不能确认密码正确。

日志只含请求随机 ID、状态、耗时及固定故障事件，不含 URI、账号、IP、Authorization、请求体或上游响应。nginx 禁用访问日志、关闭请求与响应磁盘缓冲，覆盖而非追加客户端提供的代理身份头。错误 body 的 requestId 与应用 X-Request-Id 一致；代理拒绝请求时单独生成 UUIDv4 格式诊断 ID。

## 限额与生命周期

V1 和配对改密请求体上限为 24 MiB，控制接口为 8 KiB，普通 Usage 上传采用[独立体积上限](service-usage.md#cryptography-and-bounds)。服务最多同时处理 8 个请求。nginx 每 IP 允许 8 条并发连接，该服务合计 32 条。应用请求时限 60 秒，GitHub 上游的连接和请求超时分别为 10 秒和 30 秒。systemd 单元的内存上限为 1 GiB，扩容前应使用有代表性的快照分布验证容量。

认证每 IP 20 次/滚动 60 秒，私有读取每账号 120 次，写/删每账号 30 次。限流记录在 SQLite 中，重启不清零；不信任客户端传入的 IP。幂等结果至少保留 7 天；后台维护只清理服务自身过期记录，不发起客户端同步任务。

SQLite 使用 FULL synchronous、DELETE journal、secure_delete，避免 WAL 和空闲页长留旧密文。删除后的在线 API 即刻不可读，回执和墓碑无正文。只保存盐/库 ID/密码代次/nonce 的不可逆承诺用于防重用，无历史快照读取接口。

灾备通过 SQLite backup API 获取一致视图，清除副本内的登录会话和限流记录。调度、7 天清除上限和灾难恢复见[部署政策](deployment.md#备份到期与恢复)。

参考：[GitHub token 核验](https://docs.github.com/en/rest/apps/oauth-applications#check-a-token)、[RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html)、[libsodium XChaCha20-Poly1305](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)。
