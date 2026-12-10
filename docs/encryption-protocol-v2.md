# 加密数据协议 V2

V2 使用固定套件 `ml-kem-1024-hkdf-sha512-xchacha20poly1305-v2`，由客户端显式选择。接口见 [HTTP API](http-api.md#10-v2-独立加密库)和 [OpenAPI](openapi.yaml)。V1 设置和 [Usage V1](service-usage.md) 的格式、历史密文、密钥和读写独立保留。

## 密钥与设备接入

客户端用系统 CSPRNG 分别生成 32 字节共享认证根 `R`、64 字节 ML-KEM-1024 种子 `d || z`。按 [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) 从种子生成封装公钥和解封私钥。恢复包包含这 96 字节以及绑定的 HTTPS origin、numeric GitHub ID、vault ID、key ID 和套件标识。通过客户端经认证的设备配对或离线恢复包交付，设备须核对绑定。同一套秘密只用于一个绑定和代次；服务端不接收恢复包或它的秘密，OAuth 无法找回。V1 密码不能生成 V2 恢复包；若本地用密码加密恢复包，离线攻击强度仍受密码和本地保护方案限制。

每份新上传对当前代次的本地公钥执行一次 ML-KEM-1024 `Encaps`，使用新 CSPRNG 随机数，产生共享秘密 `S`（32 字节）和 `kemCiphertext`（1568 字节）。设置与可选 Usage 共用此次封装，各自使用独立 KDF 域和新生成的 24 字节 nonce。原样重试沿用完整请求，不重新封装。客户端只使用本地经认证的恢复包和套件，禁止由服务器选择未知公钥、代次或可退回的参数。

## 密钥派生、AAD 和 framing

对每个密文对象，`AAD` 是如下紧凑有序 JSON 数组的 UTF-8 字节，无 BOM、附加空白或换行。常量区分大小写；UUIDv4 使用小写，revision/数字账号使用规范十进制字符串，nonce/KEM 密文使用 RFC 4648 base64url，无 `=`，未使用位必须为零。`ORIGIN` 是已核验的 HTTPS origin 的 ASCII 序列化（无末尾 `/`，省略默认端口 443）。`DOMAIN` 只能为 `snapshot` 或 `service-usage`。两个域同时绑定两份 nonce；缺省或显式 `null` 的 Usage 均使用 JSON `null`，其余占位符为字符串。

```text
["openless-cloud-sync",2,"DOMAIN","ORIGIN","OWNER_GITHUB_ID","VAULT_ID","KEY_ID","BASE_REVISION","REVISION","OPERATION_ID","KIND",1,"ml-kem-1024-hkdf-sha512-xchacha20poly1305-v2","xchacha20poly1305-ietf","json-pad64k-v1","KEM_CIPHERTEXT","SETTINGS_NONCE",USAGE_NONCE_OR_NULL]
```

- 按 [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) 做 `PRK = HKDF-Extract(SHA-512, salt=R, IKM=S)`，然后 `K = HKDF-Expand(SHA-512, PRK, info=AAD, L=32)`。只持有公钥的人也能为该公钥封装自己的共享秘密，不能据此认证写入；`R` 必须保密、独立且随机生成。
- 明文是 `uint32_be(jsonLength) || jsonUtf8 || randomPadding`，填充至至少一块且总长为 65,536 字节整数倍。设置与 Usage 分别继承 V1 的逻辑 schema 及明文限额：设置最大 15 MiB JSON、16 MiB padded frame；Usage 最大 1,048,572 字节 JSON、1 MiB padded frame。不得压缩。除原样重试外每次加密均使用新随机值。
- XChaCha20-Poly1305-ietf 使用 32 字节 `K`、解码后的 24 字节 nonce，以及上述 AAD。存储 `ciphertext || tag[16]` 的规范 base64url，并保留 combined 字节的 SHA-256 小写十六进制。客户端先核对请求上下文、版本、预期代次、结构和限额，验证所有密文的 AEAD，再检查 framing、UTF-8、重复 key、深度和逻辑 schema。ML-KEM 隐式拒绝返回的秘密仍须通过同一 AEAD 验证。任何验证失败保留本地状态，且不向远端透露中间结果。
- 原地解密可避免额外明文缓冲。使用完成或失败后清除临时明文、恢复包、派生密钥和共享秘密；语言和运行时仍可能保留不可控副本。服务端只校验编码、长度和密文摘要；不执行 KEM、KDF、签名或解密。

## 轮换、迁移和防降级

`create` 创建新 vault 和 key ID；`snapshot` 保留当前 vault/key ID；`key_rotation` 保留 vault ID 并创建新 key ID、认证根和 KEM 种子，按 CAS 同时提交设置和 Usage。已有 Usage 时每次提交都必须带上它。轮换后须安全交付新恢复包；回执无法证明新包可用，轮换结果未核对前保留受保护的旧、新操作状态。

迁移由客户端显式发起：认证 V1 设置及用户同意迁移的 Usage，转换为独立 V2 库并验证下载。旧设备继续使用原 V1 库。两条历史不自动合并，禁止双写或因 V2 失败回退写入 V1。选择 V2 后持久保存 protocol/profile、origin/account/vault/key 绑定和最高已认证 revision。旧云备份不会因迁移变成抗量子；用户可在验证迁移后分别删除不再使用的库。

## 威胁模型

- V2 面向先收集密文、以后尝试量子解密的威胁。ML-KEM-1024 属 NIST 安全类别 5；256 位随机对称密钥的理想 Grover 穷举约需 `2^128` 次量子查询。该数字不是整个协议的安全位数：认证标签只有 128 位，还存在多目标、设备、凭据、实现和侧信道风险。
- AEAD 认证数据和头部；共享秘密不能识别具体作者，也不提供签名回执或不可抵赖。SHA-256 用于检测损坏和核对回执。TLS 混合组只升级会话密钥交换，通常仍使用经典 X.509 签名；GitHub OAuth 及 GitHub 对端 TLS 能力不由此服务控制。参见[混合 TLS 部署](deployment.md#混合后量子-tls)。
- 同代次恢复包泄露后，持有该包的一方能解密该代次历史快照；新封装不提供对长期解封密钥泄露的前向保密。云仍能观察账号、时间、近似大小和 Usage 是否存在。服务器或被盗同步令牌仍可能删除、阻断或重放数据。已持久化的高水位可检测已知回滚；新设备没有带外可信状态时无法证明最新性。

[固定 V2 向量](../tests/vectors/v2.json)由 Python FIPS 203 实现、标准库 HMAC 和 libsodium 生成，Rust 独立验证公钥、封装、解封、AAD、密钥与两个域的 AEAD。种子、明文和秘密均为公开测试值；互操作参考代码不用于部署或真实设备配对。
