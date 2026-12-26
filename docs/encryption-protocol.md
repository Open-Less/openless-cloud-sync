# 加密数据协议 v2（服务端信封边界）

V2 客户端与服务端按下述契约互操作。主仓的 `openless-sync-protocol` 负责密码、密钥与信封，`openless-sync-client` 负责文档与传输。本服务只验证信封和提交条件。

HTTP 字段与状态机见 [HTTP API](http-api.md)，机器定义见 [OpenAPI](openapi.yaml)。

## 1. 服务端校验的固定配置

| 项 | v2 唯一接受值 |
| --- | --- |
| `protocolVersion` | `2` |
| `payloadSchemaVersion` | `1`（独立文档语义向前兼容） |
| `cryptoProfile` | `openless-hybrid-v2` |
| `codec` | `ol-json-pad64k-v2` |
| `aead` | `xchacha20poly1305-ietf`（32B 密钥、24B nonce、16B 标签） |
| KDF | `argon2id`，版本 `19`（`0x13`），`memoryKiB=65536`、`iterations=3`、`parallelism=4` |
| `salt` | 16 字节，规范无填充 base64url（长度 22） |
| `nonce` | 24 字节，规范无填充 base64url（长度 32） |
| `kemCiphertext` | X-Wing（ML-KEM-768 + X25519）密文，1,120 字节，规范无填充 base64url（长度 1,494） |
| `mlDsaSignature` | ML-DSA-65 签名，3,309 字节，规范无填充 base64url（长度 4,412） |
| `ed25519Signature` | Ed25519 签名，64 字节，规范无填充 base64url（长度 86） |

所有 base64url 字段采用 RFC 4648 无 `=` 填充形式，服务端解码后重新编码逐字节比对，拒绝非零尾位或非规范字符。

## 2. 密文尺寸与增量约束

| 类别 | `parentSha256` | 允许密文字节长度 | 其他约束 |
| --- | --- | --- | --- |
| 全量检查点 | 必须省略（不允许 `null`） | `65,552..=16,777,232` 且 `(len - 16) % 65536 == 0` | 允许 `create`、`snapshot`、`password_change`；提交后回收当前账户旧增量链 |
| 加密增量 | 必需，小写 64 位十六进制 SHA-256 | `65,552..=524,304`（512 KiB + 16）且 `(len - 16) % 65536 == 0` | 仅 `kind=snapshot`、`baseRevision > 0`、`revision % 8 != 0`、当前链增量层数 `< 7`、同 `vaultId`/`keyId`/`salt`、严格等于上版 `ciphertextSha256` |

- HTTP 请求/响应 JSON 体最大 `25,165,824` 字节（24 MiB）。
- 解密前明文 JSON 预算上限维持 `15,728,640` 字节（15 MiB）。
- `ciphertextSha256` 是解码后 `ciphertext` 字节的小写 64 位十六进制 SHA-256；服务端仅做传输和链式一致性核对，不解析密文内容。

## 3. 密码学职责边界

- 客户端负责：Argon2id、HKDF-SHA3-256、X-Wing（ML-KEM-768 + X25519）、ML-DSA-65 + Ed25519 双签与双验签、XChaCha20-Poly1305 加解密、规范 AAD 绑定和解密后文档合并。
- 服务端负责：不透明信封结构、长度、规范 base64url、摘要、增量链深度/检查点间隔、`vaultId`/`keyId`/`salt`/`nonce`/`operationId` 不可复用、CAS、原子回执与账号隔离。
- 服务端不接收密码、不持有任何私钥/公钥或派生密钥，因此不能证明客户端的密码强度、签名有效性或明文真实性。

## 4. 跨实现字节格式

下文 `JSON` 表示无空白的 UTF-8 JSON 数组。字段按列出的顺序取值。账号与版本序号使用规范十进制字符串。协议号、载荷模式号和 KDF 参数使用数字。UUID 使用小写带连字符的形式。`HKDF` 均按 RFC 5869 使用 HMAC-SHA3-256，输出 32 字节。

1. 口令按 Unicode NFC 规范化，保留空格和大小写，以 UTF-8 编码。使用 [Argon2id](https://www.rfc-editor.org/rfc/rfc9106) 和第 1 节参数得到 32 字节根密钥。创建或改密使用随机新盐，用户确认口令的比较也在 NFC 规范化之后进行。
2. 用根密钥做 HKDF 的输入，盐为 `JSON(["openless-cloud-sync",2,"epoch",ownerGithubId,vaultId,keyId,kdf.salt])`。三个独立的 info 字符串 `openless/v2/x-wing`、`openless/v2/ml-dsa-65` 与 `openless/v2/ed25519` 分别派生 X-Wing 私钥种子、ML-DSA-65 种子、Ed25519 种子。字符串按 ASCII 编码，不含末尾 NUL。
3. 使用 [X-Wing draft-06](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/06/) 的 ML-KEM-768 与 X25519 混合封装，Rust 实现固定为 `x-wing 0.1.1`。每次独立获取 64 字节随机数，生成 `kemCiphertext` 和共享秘密。解封拒绝无贡献的 X25519 输出。若未来草案改变字节格式，需要新协议协商。
4. 生成独立的 24 字节随机 nonce。AAD 为以下数组的 JSON 编码。全量在数组末尾使用 `null`，对应信封对象中省略该可选字段。

```text
["openless-cloud-sync",2,"snapshot",ownerGithubId,vaultId,keyId,baseRevision,revision,operationId,kind,payloadSchemaVersion,cryptoProfile,kdf.name,kdf.version,kdf.memoryKiB,kdf.iterations,kdf.parallelism,kdf.salt,aead,codec,nonce,kemCiphertext,parentSha256]
```

5. 消息密钥使用共享秘密、`SHA3-256(AAD)` 作为盐和 `openless/v2/payload` 作为 info 派生。明文为 4 字节大端 JSON 长度、非空 JSON 原文和随机填充，长度向上取整至最近的 65,536 字节整倍数。以 XChaCha20-Poly1305 加密，标签附在密文末尾。`ciphertextSha256` 覆盖密文及标签。解密时必须验证长度、最小填充块数和所有上限。
6. 对 ASCII 域字符串 `openless/v2/signature`、一个零字节、AAD、64 字节小写 ASCII `ciphertextSha256` 顺序拼接，求 SHA3-256。对这 32 字节分别进行 ML-DSA-65 和 Ed25519 签名，均使用标准消息签名接口和空上下文。接收端检查身份与版本、封装字段与摘要，两种签名都验证成功才可解封和解密。密钥由持有密码的设备共享，这些签名无法证明哪台设备操作。密钥轮换总是全量写入新的密钥代次。

## 5. 检查点、增量与恢复

全量文档集含 `schemaVersion`、`exportedAt`、`sourceDevice`、`documents`、`tombstones`。增量具有同样的五个顶层字段，后两个数组逐项使用 `{"keep":n}` 或 `{"put":row}`。`n` 是同名父数组从 0 起的索引，每行最多引用一次。新数组顺序就是目标顺序，删除由业务层明确生成墓碑。合成结果重新校验文档数量、唯一性、深度与明文长度。只有减少填充块数且不超过限额才选择增量。

客户端用相同的顶端强 ETag 下载各父版本。每个父版本必须与子版本声明的基线、密文摘要、账号、库、密钥和 KDF 相符。先验证并打开最早的检查点，再依序验证和应用增量。缺失版本、签名或认证失败时保留本机原文与待处理操作。版本推进使旧 ETag 失效后重新读取元数据。

## 6. 可复现向量

OpenLess 主仓 `crates/sync-protocol/interop/v2.json` 是独立 Python 实现生成的合成固定向量。`v2_interop.py verify` 校验原语、信封与明文。Rust 协议测试独立读取该文件，客户端进程测试通过本服务传输同一份信封。服务只收到 `snapshot` 对象。复现步骤见[客户端联调](client-integration.md)。
