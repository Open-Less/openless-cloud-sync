# 服务端验收与客户端联调

对照待交付的提交和目标环境记录验收结果。仓库测试、部署验证和实际应用联调分别提供证据。应用的完整功能验收见[需求 A01–A13](requirements.md#8-验收条件)。

## V2 验收

- 本地运行共用 V2 向量、原 V1 和 Usage V1 向量、OpenAPI 响应样本、真实服务进程、三种 TLS 入口政策和 SQLite schema 迁移/事务回滚检查。
- 在独立获准环境，用真实客户端验证 SQLite 逻辑导出、凭据隔离、Usage 与旧 `activity` 的等价迁移、跨设备恢复、密钥换代、离线设备回归、压缩失败时保留本地数据和旧库、从可信配对状态恢复 pin。模拟迁移途中 Usage 变化和丢响应；切换后验证旧版拒绝同步该账号，未迁移账号继续兼容。
- 发布前审查套件组合、设备配对/恢复材料、崩溃及日志路径、恶意服务端对高水位的影响，以及平台 TLS 能力。在实际入口验证 [`hybrid-required`](deployment.md#混合后量子-tls) 拒绝仅传统群组和 TLS 1.2。

## 仓库检查

按 [README](../README.md#开发与验证)和 [CI 工作流](../.github/workflows/check.yml)运行锁定构建与检查。以下用例用临时数据验证服务行为。

| 范围 | 入口和检查内容 |
| --- | --- |
| 认证和 HTTP | [`src/auth.rs`](../src/auth.rs)、[`tests/http_contract.rs`](../tests/http_contract.rs)验证 OAuth 应用归属、过期、上游故障、数字账号隔离、条件读取、注销和结构化错误 |
| 存储与 Usage | [`tests/store_contract.rs`](../tests/store_contract.rs)、[`tests/usage_contract.rs`](../tests/usage_contract.rs)验证并发 CAS、原样重放、事务回滚、幂等冲突、密码代次、迁移、墓碑和救援 |
| 加密与 OpenAPI | [`tests/crypto_vectors.rs`](../tests/crypto_vectors.rs)、[`scripts/interop_vectors.py`](../scripts/interop_vectors.py)验证公开向量和篡改拒绝。[`scripts/check_contract.py`](../scripts/check_contract.py)按 schema 检查真实路由样本及响应头 |
| 真实进程和 TLS | [`scripts/smoke_local.py`](../scripts/smoke_local.py)验证丢响应、重启、注销和日志脱敏。[`scripts/check_nginx.py`](../scripts/check_nginx.py)验证 HTTPS 代理、入口错误、公开源码和许可证 |
| 备份 | [`tests/test_backup.py`](../tests/test_backup.py)验证副本一致性、清除会话和限流记录、到期清理及在线数据库保持原状 |

路由和互操作测试使用合成测试数据。实际客户端、部署主机和供应商快照需要各自的验收结果。

## 部署后 V1 联调

1. 完成[部署后验证](deployment.md#部署后验证)。核对 TLS、审查提交、本地健康、外网无法直连所配置的回环端口、代理覆盖转发头、目录权限和备份调度。
2. 用获准测试账号执行应用内的 GitHub 登录。验证现有 OAuth App、其他应用令牌拒绝、numeric ID 隔离、受限名单、900 秒期限和注销。
3. 从 `empty` 库创建测试快照，按同一版本下载并解密。由两台客户端基于同一版本写入，检查只有一个 CAS 成功，失败方保留未同步变化。模拟响应丢失并通过回执或原样重试核对结果。
4. 验证改密码后新密码能解密、旧代次停止写入。删除后在线密文立即不可读，离线旧设备不得自动复活备份，用户确认后方可基于新墓碑版本重建。
5. 检查最大和超额封装、未知加密配置、错误哈希、服务限流、GitHub 暂不可用及重启时的数据保留。在隔离环境演练[灾备恢复和清理](deployment.md#备份到期与恢复)，包含运行方控制的额外副本。
6. 用真实应用完成 [A01–A13](requirements.md#8-验收条件)，含 Windows/macOS 互操作和凭据、文件恢复故障。向所有账号开放前完成独立安全审查。

## Usage 验收

使用固定版本的旧版和新版应用，在[隔离环境](deployment.md#usage-分阶段启用与救援)验证同一个目标提交。按 [Usage 合同](service-usage.md)检查以下场景：

- 执行功能探测，确认原 V1 能力、设置和历史读写仍兼容。用两个获准客户端验证独立同意、numeric ID 隔离和持久恢复。观察真实请求、日志和界面，检查历史和 Usage 隐私边界。
- 用两设备样本验证合并：`10 + 7 = 17`，随后各新增 `4` 和 `2` 后收敛到 `23`。相同记录集合不生成新上传，同 UUID 的不同内容留待处理。用有代表性的数据验证容量、超额后保留已提交快照和本地未同步记录。
- 分别验证有无 Usage 时旧版改密的结果、新版配对改密及丢响应后回执、删除两个密文头及明确重建。按部署文档在同一 v2 数据库演练 `rescue` 和恢复 `enabled`，核对已接受的写入、回执和墓碑。
