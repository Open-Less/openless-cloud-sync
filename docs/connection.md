# 客户端连接信息（V2）

内置客户端 V2 地址为 `https://apic.openless.top:9444`，使用 `/v2/*`、`protocolVersion=2` 和 `openless-hybrid-v2`。旧客户端使用的 `https://apic.openless.top:9443` 保留在 V1。两个实例的会话、存储和备份彼此独立。指定地址只说明连接配置，部署状态须以实际能力响应和版本号为准。

| 项目 | V2 合同值 |
| --- | --- |
| 能力探测 | `GET {origin}/v2/capabilities` |
| 协议版本 | `protocolVersion=2`，`payloadSchemaVersion=1` |
| 加密配置 | `openless-hybrid-v2`，`codec=ol-json-pad64k-v2`，`aead=xchacha20poly1305-ietf` |
| 认证模式 | `capabilities.authMode` 为 `"github"`（默认）或 `"token"`（自托管） |
| GitHub 模式 Client ID | 现有 `OpenLess` OAuth App（Client ID `Ov23liyv3nEucG7oMHNE`，仅客户端公开标识） |
| Token 模式 Client ID | 固定 `"self-hosted"` |
| 同步会话有效期 | 900 秒，由原生层按需要交换 |

客户端不能包含 OAuth Client Secret；自托管静态令牌与用户同步密码/派生密钥/签名私钥均仅保存在受控端，不写入日志或服务器数据库。

## 接入顺序

1. 读取 `GET /v2/capabilities`，核对 `protocolVersion=2`、`cryptoProfile="openless-hybrid-v2"`、`authMode` 与 `githubClientId`。
2. `authMode="github"` 时复用 OpenLess GitHub 令牌调用 `POST /v2/auth/github`；`authMode="token"` 时用预配置高熵静态 Bearer 调用 `POST /v2/auth/token`（空 body）。
3. 后续调用使用返回的短期同步令牌；先 `GET /v2/me/vault` 获取当前状态与强 `ETag`。
4. 按 [HTTP API](http-api.md)、[加密协议](encryption-protocol.md) 和 [OpenAPI](openapi.yaml) 读写最新快照、保留增量链或删除云端库。

| 操作 | 路径 |
| --- | --- |
| 读取库元信息 | `GET /v2/me/vault` |
| 下载最新快照（全量或增量） | `GET /v2/me/vault/snapshot`（必需 `If-Match`） |
| 回取保留链中的历史版本 | `GET /v2/me/vault/revisions/{revision}`（必需最新 `If-Match`，响应头同最新 `ETag`） |
| 上传全量检查点或加密增量 | `PUT /v2/me/vault/snapshot`（必需 `If-Match`、`Idempotency-Key`） |
| 删除云端快照与增量链 | `DELETE /v2/me/vault`（需要用户确认、`If-Match`、`Idempotency-Key`） |
| 核对未知写入结果 | `GET /v2/me/operations/{operationId}` |
| 注销同步会话 | `DELETE /v2/auth/session` |

所有 `/v1/*` 路径已移除并返回 `404 invalid_request`。
