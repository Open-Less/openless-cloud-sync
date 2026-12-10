# 文档入口

V1 合同版本为 `1.0-draft.1`。Usage 使用同一 HTTPS origin 上的独立功能探测和密文快照。

| 阅读顺序 | 文档 | 用途 |
| --- | --- | --- |
| 1 | [需求](requirements.md) | 同步范围、开启流程、触发时机、冲突和验收条件 |
| 2 | [HTTP API](http-api.md) | 身份、资源、请求、返回、幂等和错误处理 |
| 3 | [OpenAPI](openapi.yaml) | 供接口生成器、模拟服务和合同测试使用的机器可读定义 |
| 4 | [加密协议](encryption-protocol.md) | 密码规则、KDF、密文字节格式、AAD 与密码变更 |
| 5 | [客户端接入](client-integration.md) | 联调入口、OAuth 配置、Core/Tauri/React 接口与恢复流程 |
| 6 | [加密 Usage](service-usage.md) | 独立探测、版本、AAD、原子改密与新旧客户端兼容 |
| 7 | [后量子加密 V2](encryption-protocol-v2.md) | 独立版本、ML-KEM、恢复包、AAD、轮换与威胁模型 |

## 实现与交付

| 文档 | 用途 |
| --- | --- |
| [架构](architecture.md) | 服务边界、身份、存储与事务 |
| [部署](deployment.md) | 版本化安装、TLS、灾备恢复与 Usage 分阶段启用 |
| [服务端验收](server-acceptance.md) | 自动检查覆盖范围、真实客户端联调与发布条件 |
| [V1 向量](../tests/vectors/v1.json)和 [Usage 向量](../tests/vectors/service-usage-v1.json) | 用于不同密码学实现相互校验的公开测试值 |
| [第三方许可](../THIRD_PARTY_NOTICES.md) | 锁定依赖与公开发布边界 |

[A01–A13](requirements.md#8-验收条件)由 OpenLess 应用端与服务端共同验收。判断目标服务支持哪些功能时，应针对该环境核对 `/revision` 和能力接口。
