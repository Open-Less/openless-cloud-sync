# 文档入口

更新：2026-12-25。服务端实现 V2 合同（`protocolVersion=2`，`openless-hybrid-v2`，`ol-json-pad64k-v2`），已移除全部 `/v1/*` 运行路径；历史 V1 部署切换与 V2 跨实现加密固定向量由主仓集成验收。

| 阅读顺序 | 文档 | 用途 |
| --- | --- | --- |
| 1 | [需求](requirements.md) | 同步范围、开启流程、触发时机、冲突和验收条件 |
| 2 | [HTTP API](http-api.md) | V2 身份模式、增量链、资源、请求、返回、幂等和错误处理 |
| 3 | [OpenAPI](openapi.yaml) | 供接口生成器、模拟服务和合同测试使用的机器可读定义 |
| 4 | [加密协议](encryption-protocol.md) | V2 混合加密信封格式、尺寸与增量约束；密码学向量由主仓整合 |
| 5 | [客户端接口交接](client-integration.md) | 应用接入边界与客户端待配合项 |

## 实现与交付

| 文档 | 用途 |
| --- | --- |
| [架构](architecture.md) | V2 服务边界、双认证模式、数据库绑定、增量链与 V1 隔离 |
| [部署](deployment.md) | 配置变量（含 `SYNC_AUTH_MODE`）、版本化安装、TLS、灾备 |
| [客户端连接信息](connection.md) | V2 接口路径、认证模式及历史部署说明 |
| [服务端验收](server-acceptance.md) | V2 自动验证证据和部署后逐项测试 |
| [第三方许可](../THIRD_PARTY_NOTICES.md) | 锁定依赖与公开发布边界 |

服务端验证不等于 A01–A13 全链路验收，也不替代跨实现密码学固定向量和独立安全审查。
