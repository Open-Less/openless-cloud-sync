# V2 客户端接入

应用代码位于 OpenLess 主仓。服务可以独立构建。生产应用只连接已配置的 HTTPS 地址。测试仅使用本地回环、临时数据库和合成身份。

## 职责与数据

| 位置 | 主要职责 |
| --- | --- |
| `crates/sync-protocol` | [密码、AAD、双签和密文帧](encryption-protocol.md)，规范 wire 类型和跨实现向量 |
| `crates/sync-client` | 严格 JSON 文档、检查点与增量、版本协商、鉴权、强 ETag、变更回执 |
| `crates/core/src/cloud_sync_e2ee` | 用户确认、账户与记住密钥、同步状态、自动同步、冲突预览与恢复 |
| `crates/core/src/cloud_sync_e2ee_documents` | [登记的数据范围](requirements.md)、设备档案、三方合并、墓碑、移动端范围 |
| `crates/core/src/cloud_sync_e2ee_store` | 存储快照、互斥、凭据事务、回读核对及掉电恢复 |
| `shared/sync-disclosure.json` | 桌面端告知内容，设置页使用 Core 的确认版本与状态事件 |

## 开启、变更与恢复

- 首次启用必须明确确认 V2 范围。先读 `/v2/capabilities`，内置服务通过 GitHub 应用核验取得短期会话，自托管服务单独使用配置的令牌，两者不得混用。数字账号、服务器、认证方式共同隔离本地缓存。自托管注销不会撤销市场登录。
- 空库需确认口令才能创建。已有库要在客户端成功验证并解密后预览。确认时再次核对云端版本、本地代次和账号，发生变化就重新审阅。桌面和移动端共享产品数据。移动端保留桌面专属偏好和设备档案，不在手机上应用。
- 本机先持久化加密的提案和请求，再以强 ETag 与操作 ID 提交。提交后断线先查同一操作的回执。重发必须保持原始字节。无回执且云端已经变化时让用户审阅，不自动重新创建已删除的库。
- 自动同步由本地变更与生命周期驱动。网络或口令问题不影响本地录音。真正的恢复事务必须完成提交或回滚，确认状态来自读回结果。改密、关闭同步、退出账号、重置本机同步缓存、删除远程库均为独立操作。
- V1 云端没有导入、双写或回退入口。保留旧本机数据和未完成的本地恢复证据。生产切换、备份与历史云端清理需独立授权。

## 本机复现

从主仓根目录执行。独立服务必须在 `services/cloud-sync` 对应版本，使用默认的 Cargo 目标目录。进程测试自行分配回环端口，结束时停止服务并删除自己的临时目录。

```sh
(cd services/cloud-sync && cargo build --release --locked)
cargo test --locked -p openless-sync-protocol -p openless-sync-client
cargo test --locked -p openless-sync-client --lib service_tests:: -- --ignored
cargo test --locked -p openless-core --lib cloud_sync_e2ee
(cd crates/sync-protocol/interop && uv run --isolated --no-project --with-requirements requirements.txt python v2_interop.py verify)
```

两份客户端会话使用固定向量，从空库完成检查点写入、回执恢复、增量传输、过时版本拒绝、密钥轮换、删除和注销。服务端校验命令见 [README](../README.md)。真实 OAuth、跨操作系统设备、系统安全存储和部署验收仍需对应环境。
