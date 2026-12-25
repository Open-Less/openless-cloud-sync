# 服务端架构

更新：2026-12-25；服务端实现 V2 协议（`protocolVersion=2`，`openless-hybrid-v2`）。

## 进程与存储

专用 HTTPS nginx 虚拟主机 → 回环地址上的 Axum 服务 → 本机 SQLite（默认 `data/sync-v2.db`）。独立于市场服务，没有 `/me/sync` 和 `/v1/*` 路由。服务运行依赖不包含 Argon2、HKDF、X-Wing、ML-DSA、Ed25519 或 XChaCha20 实现。

| 文件 | 职责 |
| --- | --- |
| `src/main.rs` | 单一组装根：加载 `Config`、打开绑定 `auth_mode` 的 `Store`、注入 `GithubVerifier` 或 `StaticTokenVerifier`、启动维护任务与 HTTP 服务 |
| `src/config.rs` | 环境变量解析与互斥 `AuthConfig`（`Github` / `Token`），禁止混配、开发身份或任意上游；默认数据库 `data/sync-v2.db` |
| `src/protocol.rs` | 纯协议校验：V2 常量、PQ 字段与长度、可选非 null `parentSha256`、增量约束、uint64 十进制版本、UUIDv4、强 ETag、SHA-256 hex |
| `src/auth.rs` | `IdentityVerifier` 端口、`GithubVerifier` 适配器、`StaticTokenVerifier` 适配器（SHA-256 + 常量时间比较 + ≥32 字节校验）、900 秒随机同步会话签发 |
| `src/store.rs` | V2 SQLite 事务迁移与模式绑定、CAS、保留链存储与回收、不可复用承诺、原子回执、会话与持久化滑动窗口限流 |
| `src/server.rs` | Axum 分发、HTTPS 代理边界、Origin 白名单、体积/超时/并发限制、`/v2/*` 路由、脱敏日志 |
| `src/error.rs` | 结构化 JSON 错误响应与安全错误映射 |
| `migrations/002_v2.sql` | V2 独立表 schema，原子事务迁移并写入 `PRAGMA user_version = 2` |
| `migrations/001_initial.sql` | 仅作历史 V1 表结构测试夹具保留，运行代码不执行 |

## 数据库隔离与模式绑定

V2 使用独立表：`service_meta_v2`、`vaults_v2`、`vault_revisions_v2`、`operations_v2`、`sessions_v2`、`rate_events_v2`、`used_values_v2`。

- 新建数据库（`user_version = 0`）执行 `migrations/002_v2.sql`，在 `service_meta_v2` 写入 `auth_mode`（`github` 或 `token`）与 `protocol_version = 2`。
- 若打开既有 V1 数据库（`user_version = 1`）：`token` 模式直接拒绝启动；`github` 模式仅在同一事务中新增 `*_v2` 表并绑定 `auth_mode = 'github'`，不读取、不迁移、不修改、不删除任何旧 V1 表，V1 会话/快照/回执在 V2 运行路径完全不可访问。
- 已为 V2 的数据库（`user_version = 2`）每次启动校验 `service_meta_v2.auth_mode` 与当前配置严格一致，不一致拒绝启动；`sessions_v2` 行级同时记录并校验 `auth_mode`。
- 拒绝读取 `user_version > 2` 的未来数据库版本。

## 增量链与事务语义

- `vaults_v2` 保存最新元信息与最新快照字节；`vault_revisions_v2` 保存当前保留链（1 个全量检查点 + 最多 7 层加密增量，外键绑定 `vaults_v2(owner)`）。
- 任意全量提交（`create`、`password_change`、省略 `parentSha256` 的 `snapshot`）原子清除该账户旧链后写入新检查点；`DELETE` 原子清除该账户全部链行并写入 `deleted` 墓碑。`operations_v2` 回执不受链回收影响，按 7 天窗口保留。
- `used_values_v2` 永久记录 `vault`、`key`、`salt`、`nonce:{key_id}` 和 `op` 的 SHA-256 承诺，防止密码切换、删除重建或回执过期后复用旧值。
- `GET /v2/me/vault/revisions/{revision}` 在读事务内先校验最新 `If-Match` 与 `active` 状态，再按 `(owner, revision)` 返回原始快照 JSON，响应头附同一最新 `ETag`。
- 所有写入在 `BEGIN IMMEDIATE` 中执行并由 `spawn_blocking` 隔离，HTTP 取消不会中断已开始提交的事务。

## 认证、限额与日志

- `github` 模式使用固定 `https://api.github.com/applications/{client_id}/token`（`x-github-api-version: 2026-03-10`），禁止重定向，仅按 numeric ID 隔离数据，支持 `restricted`/`public`。
- `token` 模式仅接受预配置 `SYNC_SELF_HOSTED_TOKEN_SHA256`（64 位小写 hex，拒绝全零及空串摘要）与正整数 `SYNC_SELF_HOSTED_USER_ID`；只允许 `SYNC_ACCESS_MODE=restricted` 且禁止混配 GitHub 变量。
- HTTP 体 24 MiB、控制体 8 KiB、全量密文最大 16,777,232 字节、增量密文最大 524,304 字节；并发上限 8、总超时 60 秒；滑动窗口限流持久化在 `rate_events_v2`（公共/无效认证 120/min/IP，交换 20/min/IP，私有读取 120/min/owner，写/删 30/min/owner）。
- 日志仅含 `request_id`、`status`、`elapsed_ms` 及固定事件名，不含 URI、IP、账号、Authorization、令牌或摘要。
- 备份脚本 `scripts/backup.py` 使用 SQLite backup API 复制到 `sync-v2-*.sqlite3`，仅清空 `sessions_v2` 和 `rate_events_v2` 并校验完整性，保留期上限 7 天。
