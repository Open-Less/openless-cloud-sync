# 云同步 HTTP API v2

状态：服务端 V2 合同已实现，已删除全部 `/v1/*` 运行路径（返回 `404 invalid_request`）。字段定义以 [openapi.yaml](openapi.yaml) 为机器来源，信封字段与加密边界见 [加密协议](encryption-protocol.md)。

示例基地址为保留域名 `https://sync.openless.example`，**不是已部署地址**。

## 1. 通用约束

- 正式环境只接受 HTTPS。客户端不跟随重定向，不把 Authorization 转发到其他地址。
- JSON 使用 UTF-8、camelCase，拒绝重复 key、未知顶层/嵌套字段和非法类型；可选 `parentSha256` 在全量检查点时必须省略，不允许传 `null`。错误也返回 JSON；`204`、`304` 没有响应体。
- 所有私有响应带 `Cache-Control: no-store`；日志不得记录 URI、IP、Authorization、静态令牌/摘要、请求/响应密文全文或解密信息。
- 账号只能从经验证的令牌取得。路径和 query 不接受用户指定的账号；请求中的 `ownerGithubId` 只用于与认证身份核对，不决定数据归属。
- revision 是规范十进制字符串，范围为 `0..18446744073709551615`（无前导 `0`）；客户端用整数/BigInt 处理。
- `ETag` 是强实体标签，客户端按原样保存并发送，不能去掉引号、自行拼接或解释内部结构。
- HTTP 请求体最大 24 MiB（`25,165,824` 字节），控制接口体最大 8 KiB（`8,192` 字节）。全量密文解码最大 `16,777,232` 字节（16 MiB + 16 标签）；增量密文解码最大 `524,304` 字节（512 KiB + 16 标签）。
- 默认单次连接超时 10 秒、请求总时限 60 秒；网络请求取消不等于服务器没有提交。
- 限速（持久化滑动 60 秒窗口）：公共能力每 IP 120 次；认证交换每 IP 20 次；无效认证每 IP 120 次；私有读取（含 `GET /v2/me/vault/revisions/{revision}`）每账号 120 次；写/删每账号 30 次。超额返回 `429` 和 `Retry-After`。
- 原生客户端使用 Bearer，不使用浏览器 Cookie 作为认证。浏览器 Origin 仅接受明确白名单；CORS 不能替代账号认证。

## 2. 身份模式与会话交换

服务器通过启动配置 `SYNC_AUTH_MODE` 在两种互斥模式中二选一，数据库在首次初始化时永久绑定该模式：

- `github`（默认）：启用 `POST /v2/auth/github`，关闭 `POST /v2/auth/token`（返回 `404`）。`GET /v2/capabilities` 返回 `authMode: "github"` 与配置的 `githubClientId`。复用 OpenLess GitHub OAuth App，经 `POST https://api.github.com/applications/{client_id}/token`（`x-github-api-version: 2026-03-10`）核验，支持 `SYNC_ACCESS_MODE=restricted|public` 与 `SYNC_ALLOWED_GITHUB_IDS`。
- `token`（自托管单账户模式）：启用 `POST /v2/auth/token`，关闭 `POST /v2/auth/github`（返回 `404`）。`GET /v2/capabilities` 返回 `authMode: "token"` 与 `githubClientId: "self-hosted"`。请求必须携带空 body 和 `Authorization: Bearer <static-token>`；静态令牌至少 32 字节高熵随机值，服务器仅保存 SHA-256 摘要（`SYNC_SELF_HOSTED_TOKEN_SHA256`）并做常量时间比较，不记录原始令牌或摘要。

两种模式签发完全相同的短期会话结构（有效期 900 秒）：

```json
{
  "protocolVersion": 2,
  "accessToken": "OPAQUE_SYNC_TOKEN",
  "tokenType": "Bearer",
  "expiresIn": 900,
  "account": {"githubId": "12345", "login": "example-user"}
}
```

在 `token` 模式下，`account.githubId` 为管理员预配置的稳定正整数十进制字符串（`SYNC_SELF_HOSTED_USER_ID`），`account.login` 为预配置标识（默认 `"self-hosted"`）。不同 `authMode` 之间不得互换令牌或共用同一数据库。

`DELETE /v2/auth/session` 立即使当前同步令牌失效，返回 `204`（不撤销自托管静态令牌本身）。重复注销返回 `401`。

## 3. 接口总表

| 方法与路径 | 认证 | 输入 | 成功结果 |
| --- | --- | --- | --- |
| `GET /v2/capabilities` | 无 | 无 | `200 Capabilities`（含 `authMode`） |
| `POST /v2/auth/github` | GitHub Bearer（仅 `github` 模式） | 无 JSON 体 | `200 AuthSession` |
| `POST /v2/auth/token` | Static Bearer（仅 `token` 模式） | 无 JSON 体 | `200 AuthSession` |
| `DELETE /v2/auth/session` | Sync Bearer | 无 | `204` |
| `GET /v2/me/vault` | Sync Bearer | 可选 `If-None-Match` | `200 VaultMetadata` 或 `304` |
| `GET /v2/me/vault/snapshot` | Sync Bearer | 必需 `If-Match` | `200 SnapshotUpload`（最新快照 JSON 与 ETag） |
| `GET /v2/me/vault/revisions/{revision}` | Sync Bearer | 必需 `If-Match`（最新元信息 ETag） | `200 SnapshotUpload`（保留链原快照 JSON 与同一最新 ETag） |
| `PUT /v2/me/vault/snapshot` | Sync Bearer | `If-Match`、`Idempotency-Key`、`SnapshotUpload` | `200 OperationReceipt` |
| `DELETE /v2/me/vault` | Sync Bearer | `If-Match`、`Idempotency-Key`、`DeleteVaultRequest` | `200 OperationReceipt` |
| `GET /v2/me/operations/{operationId}` | Sync Bearer | UUIDv4 操作 ID | `200` 已提交回执或 `404`（OpenAPI 预留 `202`） |

所有 `/v1/*` 路径已删除并统一返回 `404 invalid_request`。

## 4. 能力、元信息与保留链读取

`Capabilities` 在原字段外必加 `authMode`（`"github"` 或 `"token"`），`protocolVersion=2`，`cryptoProfile="openless-hybrid-v2"`。

`GET /v2/me/vault` 始终返回 `200` 与 `ETag`（命中 `If-None-Match` 时返回 `304`），`protocolVersion=2`，`state` 为 `empty` / `active` / `deleted`。

`GET /v2/me/vault/snapshot` 必须携带刚读取的强 `ETag`：匹配且 `active` 返回最新版本的完整原始信封 JSON；版本变化返回 `412 revision_conflict`；`empty`/`deleted` 返回 `404 vault_empty` / `vault_deleted`。

`GET /v2/me/vault/revisions/{revision}` 用于客户端回取当前保留链中的检查点或增量父记录：

- `{revision}` 必须是规范正十进制 uint64 字符串（无前导 `0`，`>= 1`），否则返回 `400 invalid_request`。
- 必须携带 `If-Match`，且严格匹配当前最新元信息的强 `ETag`（缺失 `428`，不匹配 `412 revision_conflict`）。
- 仅查询当前认证账号的保留链；响应头 `ETag` 与同一最新元信息 `ETag` 相同，响应体为该版本提交时的原始快照 JSON。
- 库为 `empty`/`deleted` 时分别返回 `404 vault_empty`/`vault_deleted`；目标版本越界或已被全量检查点/改密码/删除回收时返回 `404 revision_not_found`。
- 计入账号 `read` 限速桶（120 次/分钟），保证拉取完整 8 层链（1 全量 + 7 增量）有充足余量。

## 5. 上传、增量链与原子前置条件

`SnapshotUpload` 在 V1 字段基础上必增 3 个无填充规范 URL-safe base64 字符串字段，并增加 1 个可选字段：

- `kemCiphertext`：X-Wing 密文，解码 1,120 字节（base64url 长 1,494）。
- `mlDsaSignature`：ML-DSA-65 签名，解码 3,309 字节（base64url 长 4,412）。
- `ed25519Signature`：Ed25519 签名，解码 64 字节（base64url 长 86）。
- `parentSha256`（可选，全量时省略，不得传 `null`）：小写 64 位十六进制 SHA-256。

| 模式 | 触发条件 | 约束 |
| --- | --- | --- |
| 全量检查点 | 省略 `parentSha256` | `create`/`password_change` 必须全量；`snapshot` 可在任意版本全量。密文 `65,552..=16,777,232` 字节且 `(len - 16) % 65536 == 0`。提交后回收当前账户旧增量链，保留操作回执。 |
| 加密增量 | 存在 `parentSha256` | 仅 `kind=snapshot`、`baseRevision > 0`、`revision % 8 != 0`；当前保留链增量层数 `< 7`；`parentSha256` 严格等于上一版 `ciphertextSha256`；同 `vaultId`/`keyId`/`salt`；密文 `65,552..=524,304` 字节且 `(len - 16) % 65536 == 0`。 |

处理次序：

1. 认证、限速与体积检查。
2. 在当前账号范围查询 `operations_v2`；7 天内同一 `operationId` 且请求指纹相同（方法、路径、`If-Match`、原始请求体字节，不含 Authorization）直接重放原回执并设 `Idempotency-Replayed: true`，**优先于 CAS**；指纹不同返回 `409 idempotency_key_reused`。
3. 校验 `If-Match`、DTO/密码学封装与增量规则、`key_epoch_changed`、`revision_conflict`、状态机和 `vaultId`/`keyId`/`salt`/`nonce`/`operationId` 不可复用约束（`used_values_v2` 永久记录承诺，即使 7 天回执过期后也拒绝复用旧 `operationId`）。
4. 在 `BEGIN IMMEDIATE` 事务中原子写入 `vaults_v2`、更新/回收 `vault_revisions_v2`、写入 `operations_v2` 与 `used_values_v2`。

服务端不解密、不验证 X-Wing/ML-DSA-65/Ed25519 签名或密码正确性，仅校验结构、长度、摘要和状态不变量。

## 6. 操作回执与删除语义

`OperationReceipt` 结构与 V1 相同，保留期至少 7 天（`604,800` 秒）。全量检查点或删除回收旧增量链时 **不** 删除操作回执。

`DELETE /v2/me/vault` 要求 `protocolVersion=2`、`baseRevision`、`operationId`、`expectedVaultId`；原子清除 `vault_revisions_v2` 与在线 `vaults_v2.snapshot`，写入 `deleted` 墓碑并保留回执与 `used_values_v2` 承诺。

## 7. 错误合同

格式：`{"error":{"code":"...","message":"...","requestId":"UUID","currentRevision":"..."}}`。

| HTTP | code | 语义 |
| --- | --- | --- |
| 400 | `invalid_request` / `unsupported_protocol` / `invalid_crypto_header` | 请求非法、协议版本不支持、封装/PQ 字段/增量规则不合法 |
| 401 | `unauthenticated` / `session_expired` | 缺失或无效凭据、会话过期、模式不匹配或未在白名单内 |
| 403 | `wrong_oauth_app` / `owner_mismatch` | OAuth 应用不匹配或 `ownerGithubId` 与认证账号不一致 |
| 404 | `vault_empty` / `vault_deleted` / `revision_not_found` / `operation_not_found` | 对应资源不存在；未知路由（含 `/v1/*` 和非当前模式认证路由）返回 `404 invalid_request` |
| 409 | `idempotency_key_reused` / `key_epoch_changed` / `vault_exists` / `vault_deleted` / `vault_empty` / `revision_exhausted` | 冲突或不可复用 |
| 412 | `revision_conflict` | `If-Match` 或 `baseRevision` 与当前最新元信息不符 |
| 413 | `payload_too_large` | 请求体超过 24 MiB、全量密文超过 16 MiB+16 或增量密文超过 512 KiB+16 |
| 415 | `unsupported_media_type` | 非 `application/json` 或非 `identity` 编码 |
| 428 | `precondition_required` | 缺失必需的 `If-Match` |
| 429 | `rate_limited` | 超额，带 `Retry-After` |
| 500 / 503 | `internal_error` / `service_unavailable` | 服务端故障、并发上限、数据库模式不匹配 |
