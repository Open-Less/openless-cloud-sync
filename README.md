# OpenLess Cloud Sync

独立的 V2 端到端加密云同步后端。客户端先用混合抗量子密码学方案加密配置、服务 API 密钥与历史，服务器只保存不透明密文信封和必要元数据，不接收同步密码、不派生解密密钥、不执行双验签或解密。

**当前：本分支实现 V2 服务端合同（`protocolVersion=2`，`openless-hybrid-v2`），已移除全部 `/v1/*` 运行路径。** 历史 V1 部署尚未切换或清理；V2 客户端与跨实现加密固定向量由主仓集成。

从 [文档入口](docs/index.md) 开始；[HTTP API](docs/http-api.md)、[OpenAPI](docs/openapi.yaml)、[加密协议](docs/encryption-protocol.md)、[架构](docs/architecture.md)、[部署](docs/deployment.md)、[验收](docs/server-acceptance.md) 描述实现与操作。

## 获取与构建

官方仓库：[Open-Less/openless-cloud-sync](https://github.com/Open-Less/openless-cloud-sync)。

```bash
git clone https://github.com/Open-Less/openless-cloud-sync.git
cd openless-cloud-sync
cargo build --release --locked
```

生产部署从这个仓库检出指定提交，在服务器上测试并构建；完整步骤见 [部署](docs/deployment.md)。

## 已实现

- 10 个 V2 合同操作（每种认证模式启用 9 个）：能力（含 `authMode`）、GitHub 换令牌、自托管静态 Bearer 换令牌、注销、库元信息、最新快照下载、保留链历史版本下载、上传、删除、回执查询（`/v2/auth/github` 与 `/v2/auth/token` 按 `SYNC_AUTH_MODE` 互斥启用）。
- `openless-hybrid-v2` / `ol-json-pad64k-v2` 封装校验：`kemCiphertext`（1120B）、`mlDsaSignature`（3309B）、`ed25519Signature`（64B）、规范无填充 base64url、密文长度/块对齐与 SHA-256。
- 加密增量链：可选 `parentSha256`，`revision % 8 == 0` 必须全量，最长 7 层增量，增量密文最大 524,304 字节（512 KiB + 16）；全量检查点/改密码/删除回收旧链并保留 7 天操作回执。
- 独立 V2 SQLite 表（默认 `data/sync-v2.db`）并绑定 `auth_mode`；打开旧 V1 数据库时仅在 `github` 模式下新增 `*_v2` 表，不迁移、不清理、不暴露 V1 表。
- 900 秒随机会话、账号隔离、严格 JSON、原子 CAS、`If-Match`、幂等回执与不可复用 ID/盐/nonce/操作 ID、HTTPS 代理、Origin 白名单、持久化滑动窗口限流与脱敏日志。

## 认证模式

- 默认 `SYNC_AUTH_MODE=github`：复用 OpenLess GitHub OAuth App 核验身份，支持 `restricted` 白名单与 `public` 模式。
- 可选 `SYNC_AUTH_MODE=token`：单账户自托管模式，仅配置 `SYNC_SELF_HOSTED_TOKEN_SHA256`（≥32 字节高熵令牌的 SHA-256 摘要，常量时间比较）、`SYNC_SELF_HOSTED_USER_ID` 与可选 `SYNC_SELF_HOSTED_LOGIN`，`capabilities.githubClientId` 返回 `"self-hosted"`。不允许混配两种模式或配置任意上游/开发身份。

## 开发与验证

需要 Rust ≥ 1.89、C 编译器和 CMake。Python 验证环境建议 3.14；生产备份脚本只需系统 Python 3.9+。

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
python3 -m venv .venv
.venv/bin/python -m pip install --requirement scripts/requirements-test.lock
.venv/bin/python -m pip check
.venv/bin/python scripts/check_contract.py
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
.venv/bin/python scripts/smoke_local.py
# 已安装 nginx 时验证真实 TLS 代理
.venv/bin/python scripts/check_nginx.py
cargo audit --deny warnings
```

V2 跨实现加密固定向量（Argon2id、HKDF-SHA3-256、X-Wing ML-KEM-768+X25519、ML-DSA-65+Ed25519、XChaCha20-Poly1305）由主仓客户端与协议整合交付；本服务不另造算法或向量。

## 开源与许可

Copyright (C) 2026 OpenLess contributors.

源码、协议、迁移、部署模板和测试以 **GNU Affero General Public License v3.0 only（AGPL-3.0-only）** 发布，完整条款见 [LICENSE](LICENSE)。本程序不提供担保，详见许可证。第三方依赖保留各自许可证，见 [许可清单](THIRD_PARTY_NOTICES.md)。

部署后的服务首页提供许可证和该运行版本的完整项目源码下载；修改后部署时，同样保留对应源码入口。`publish=false` 仅表示不发布到 crates.io，不影响 GitHub 源码公开。对所有账号开放前仍须完成需求要求的独立安全审查。
