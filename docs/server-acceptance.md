# 服务端验收与联调（V2）

更新：2026-12-25。本页记录 V2 服务端分支的验证范围与未完成项；历史 V1 部署证据不代表 V2 已部署。

## V2 测试覆盖

| 验证 | 覆盖内容 |
| --- | --- |
| 认证 | `src/auth.rs`：`GithubVerifier` 上游合同、`StaticTokenVerifier` SHA-256 摘要/常量时间比较/≥32 字节长度校验 |
| 配置与模式绑定 | `tests/http_contract.rs` 与 `tests/store_contract.rs`：`SYNC_AUTH_MODE=github|token`、禁混配、禁 token 模式 `public`、数据库绑定模式、拒绝两种模式打开旧 V1 数据库 |
| HTTP 与 V1 移除 | `tests/http_contract.rs`：全部 `/v1/*` 返回 `404 invalid_request`；`/v2/capabilities` 含 `authMode`；`github` 与 `token` 交换路由互斥 |
| PQ 信封校验 | `kemCiphertext`（1120B）、`mlDsaSignature`（3309B）、`ed25519Signature`（64B）、缺字段、错长度、填充位、非规范 base64url 尾位拒绝 |
| 增量链与回收 | `parentSha256` 省略 vs `null` vs 错格式/不匹配、`revision % 8 == 0` 拒绝增量、1 全量 + 7 增量成功、第 8 层拒绝、增量 524,304B 边界与超限 413、全量/改密码/删除回收旧链且保留操作回执、`GET /v2/me/vault/revisions/{revision}` 最新 ETag 校验与跨账号隔离 |
| V1 表保留与隔离 | `tests/store_contract.rs`：两种模式均拒绝 V1 文件，前后逐字节核对，并在独立 V2 空库中验证旧会话、快照和回执不可访问 |
| 原子性与不可复用 | 回执写入失败回滚快照/链/`used_values_v2`；迁移失败回滚；`operationId` 在 7 天回执过期后仍不可复用；uint64 上限与滑动窗口限流 |
| 真实进程 | `scripts/smoke_local.py`：`github` 模式（含 V1 库拒绝启动及文件隔离、丢响应查回执重试、增量、重启回取父版本、注销）与 `token` 模式端到端、日志/库脱敏 |
| 灾备 | `tests/test_backup.py`：备份清空 `sessions_v2`/`rate_events_v2`，保留 V2 密文与既有未触碰 V1 表，清理过期 `sync-v2-*.sqlite3` |
| OpenAPI 契约 | `tests/openapi_samples.rs`（18 份样本）+ `scripts/check_contract.py`（需安装 `scripts/requirements-test.lock` 中的 Python 依赖） |
| TLS 代理 | `scripts/check_nginx.py`（需安装 `nginx`）：验证 `/v2/capabilities`、`/v2/me/vault` 401、413 JSON 与 `/v1/capabilities` 404 |

## 独立端口与回滚演练

在一次性 Ubuntu 云主机中，`scripts/verify_parallel_install.sh` 设置旧端口响应夹具，执行首次安装失败、正常安装和升级失败。证书主机名不匹配时检查原路由、V2 启用状态、链接、定时器和保留的数据库。这个夹具不接触真实 V1。生产机须另外核对 V1 进程、站点与配置摘要、服务版本和能力响应，比较切换前后实际结果。

## 本地验证和发布前缺口

2026-12-25 在 macOS ARM64 运行服务端 23 项 Rust 测试、Python 备份、18 份实际响应对照 OpenAPI、独立 release 服务双认证模式、nginx 本地 HTTPS 转发、格式和严格 Clippy 检查。Rust 1.89.0 最低版本对服务库和可执行文件完成编译检查。`cargo audit --deny warnings` 通过。

[主仓互操作](client-integration.md)覆盖 Python 固定向量、Rust 解密和两个客户端接入真实本机服务。公开启用前仍需在对应宿主验证真实 GitHub OAuth 与自托管登录、跨设备断网恢复和全部 [A01–A13](requirements.md) 验收，并完成独立安全审查。生产备份、部署、切换和清理均未执行。
