# V2：不透明快照与后量子加密

V2 的 HTTP 版本只规定存储和并发语义。客户端在本机从 SQLite 导出、打包、压缩、加密、解包和恢复。SQLite 表结构和业务 schema 只存在于密文内；传输层不会检查以下密码套件、分段、codec 或业务版本。客户端可在保持传输头不变的前提下引入新套件和业务格式。未知套件或内容必须停止恢复和回写，保留本地数据。

## HTTP 合同

继续用同源 `/v1/auth/github` 交换短期同步 Bearer。复用 [V1 通用限制、错误和回执语义](http-api.md)，包括 7 天留存、账号内跨入口幂等冲突与原字节重放优先于 CAS。查询回执仍按各自版本入口隔离。V2 不接受 HTTP 压缩或重定向。

| 请求 | 结果 |
| --- | --- |
| `GET /v2/capabilities` | 公开，`{"protocolVersion":2,"maxBlobBytes":16777232,"maxBodyBytes":16777333}`。只表示认识存储协议。 |
| `GET /v2/me/vault` | 当前头和强 `ETag`，支持 `If-None-Match`/`304`。空账号或 V1 账号返回原样 V1 元数据与 ETag；V2 头的 `protocolVersion=2`、`payloadSchemaVersion=null`。 |
| `GET /v2/me/vault/snapshot` | `If-Match` 绑定 V2 头；成功为 `application/octet-stream`（原请求的 transport header + blob）和同一 `ETag`。活跃 V1 库只能从 V1 入口取正文。 |
| `PUT /v2/me/vault/snapshot` | `If-Match`、`Idempotency-Key`、`application/octet-stream`。成功返回 JSON 回执与 `Idempotency-Replayed`。 |
| `DELETE /v2/me/vault` | V1 DELETE 形状、但 `protocolVersion=2`；需 V2 active 头。原子删除正文并保留单调递增 V2 墓碑。 |
| `GET /v2/me/operations/{operationId}` | V2 原回执。`kind` 为 `create`、`snapshot`、`password_change`、`upgrade` 或 `delete`。 |

V2 沿用 `ciphertextBytes` 和 `ciphertextSha256` 字段名，指整个 blob（**头后**的字节，包括密码套件信封）字节数与 SHA-256。哈希由服务器计算，仅供核对和发现意外损坏，不能替代客户端认证。每账号只保存一份当前 V2 blob。新版仍可访问**未迁移**的 V1/Usage；已迁移的账号（包括 V2 墓碑）在 V1 数据读写入口收到 `400 unsupported_protocol`，旧回执查询与精确重放保持可用。`400` 也不表示账号无库、可以自动新建。`412 revision_conflict` 返回失败资源的 `currentRevision`，`409 key_epoch_changed` 表示普通 V2 更新使用了不同代次，修复前停止回写。

### 101 字节传输头

所有整数为无符号大端；UUID 为 RFC 9562 网络字节序的 16 字节 RFC variant UUIDv4。不得将 uint64 转成 JS 浮点数。

| 偏移 | 字节 | 含义 |
| ---: | ---: | --- |
| 0 | 4 | ASCII `OLS2` |
| 4 | 1 | `0` 创建、`1` 普通替换、`2` 换钥、`3` 从活跃 V1 升级 |
| 5 | 8 | 正数 GitHub numeric ID，与已认证账号相同 |
| 13 | 16 | vault ID |
| 29 | 16 | key ID |
| 45 | 8 | base revision；提交版本为 base + 1，不允许回绕 |
| 53 | 16 | operation ID，与 `Idempotency-Key` 一致 |
| 69 | 32 | `upgrade` 时为当前**带引号**的 V1 Usage ETag ASCII 的 SHA-256 原始字节；其他操作为 32 个零 |
| 101 | 1..16,777,232 | opaque blob，长度为 HTTP 正文剩余字节 |

创建要求空库或用户明确同意从墓碑新建，同步版本继续递增，使用未用过的 vault/key ID。替换和换钥要求当前 V2 active、当前 vault；普通替换沿用 key，换钥必须使用新 key。服务器用认证账号寻址；客户端还必须把 origin、账号、vault/key、operation、revision、套件与预期状态核对，拒绝移植和重放。

### 从 V1 / Usage 转换

1. 由用户明确授权，确认所有需同步设备支持 V2、已准备独立恢复材料和可用的本地副本。V2 能力探测失败、未知版本或解密失败时保持原状态，不能默认切换或回退。Usage 仍须取得用户同意。
2. 获取并验证 V1 与 Usage 两份头（即使 Usage 为 empty 也要保存其 ETag），逐一按原协议下载、认证解密并合并本地未上传变更。找不到活动库、解密/迁移不完整或任何必需字段/记录超过 V2 预算时拒绝转换，不能丢弃数据凑限额。旧版 `activity` 与 Usage 的含义保持区分。
3. `upgrade` 保留 vault ID、引入全新 key ID，绑定 V1 `If-Match` 和 Usage ETag 摘要。在同一事务中验证两份头、写 V2、删除旧 Usage 正文及旧活跃盐缓存，写 V2 回执。并发写导致 412，重读两份头并重新验证；确认回执前保留原请求和两代解锁材料。若仅有 V1 墓碑，应由用户显式走 V2 创建。
4. 后续只写 V2。已启用 V2 的设备为每个可信 origin/账号保留最低传输版本和套件要求、最高已接受 revision 与其 vault/key/哈希承诺（相同 revision 出现不同头也要拒绝）。强 ETag 与服务端 CAS 不提供对恶意服务器的全局最新性证明。新设备使用受保护的可信配对状态或备份传递这些 pin，不根据服务端自报能力下调。`404`、异常的 V1 头或未知套件都不能触发自动降级。

## 客户端加密套件 1

套件标识 `01`：FIPS 203 ML-KEM-1024、RFC 5869 HKDF-SHA-256（含预共享认证秘密）、XChaCha20-Poly1305-IETF（32 字节密钥、24 字节 nonce、16 字节认证标签）。不改变历史 V1 原语或参数。

**代次材料**：新 vault、升级或换钥时 CSPRNG 生成 FIPS 203 的 64 字节 seed `d || z` 与独立的 32 字节随机 PSK，放在绑定 `origin + owner + vault + key` 的本地系统安全存储中。用经过认证和加密的设备配对或独立的高熵离线恢复材料传递；服务器不参与分发、也不接收公钥登记、seed、PSK、密码或派生密钥。不能从 V1 用户密码派生这些字节，不能只用低熵密码保护网络可见的恢复材料。新设备仅用 GitHub 登录无法解锁。关键材料丢失时没有服务端密码重置。设备离开时轮换全部代次材料；此举不撤销该设备已获得的旧数据。处理完成后尽可能清理派生密钥、密文解密缓冲和临时明文，无明文 crash/telemetry。

每个**新**操作用该代次的封装公钥做一次 ML-KEM-1024 `Encaps`，用 CSPRNG 生成其 32 随机字节，得到 32 字节 `ss` 与 1568 字节 `kem_ct`。即使之前提交失败也重新封装，操作重试则使用完全相同的请求字节。仅 KEM 公钥不能认证发送者（任何持有公钥的人都能封装），所以 `HKDF-Extract(salt=PSK, IKM=ss)`；拥有合法 GitHub 会话但没有本机秘密的人能写坏云端数据，却不能伪造可被正常客户端接受的 AEAD。V2 不是签名、也不把写入归因到单个设备。

```
prefix = 0x01 || kem_ct[1568]
blob = prefix || section[0] || section[1] || section[2]
section[i] = nonce[24] || uint32_be(combined_length) || combined_ciphertext

aad_i = "openless-cloud-sync/v2/section\0" || uint16_be(len(origin)) || origin
        || transport_header[101] || prefix || uint8(i) || nonce[24]
        || uint32_be(combined_length)
key_i = HKDF-Expand(PRK, "openless-cloud-sync/v2/key\0" || aad_i, 32)
combined_ciphertext = XChaCha20-Poly1305-IETF(key_i, nonce, aad_i, framed_plaintext)
```

字符串是 ASCII 原始字节，`\0` 为一个零字节。`origin` 是已配置且独立验证的 HTTPS origin 的 ASCII 序列化（小写 IDNA/DNS 名、默认 443 省略、非默认端口保留、无尾 `/`；不得从响应临时重取），要求 1..1024 字节。保存和校验整个传输头；nonce 为独立 CSPRNG 取样。接收方按固定 slot 顺序检查 framing，并由受信任的对应 seed 计算 ML-KEM decap；错误的 KEM 密文也可能产生一个秘密，只有 AEAD 验证能决定成功。三个段必须全齐，不能应用部分结果；拒绝尾随数据。

### 分段、压缩与恢复限额

每段明文为 `u8 codec || u32be(encoded_bytes) || u32be(decoded_bytes) || encoded || CSPRNG padding`，最小一块、总长度是能容纳这些字节的最小 65,536 字节倍数。16 字节标签不含在该长度内。

| Slot | 内容 | codec | 解码后最大 |
| ---: | --- | --- | ---: |
| 0 | 可移植的 SQLite/逻辑数据导出，任何新 schema 都在这里管理 | `0` 原样；`1` 单个 raw RFC 1951 DEFLATE 流 | 15 MiB |
| 1 | 凭据及私密字段，含其私下关联的本地记录 | 仅 `0`，固定为一个 65,536 字节明文块，即使为空 | 65,527 B |
| 2 | Usage 与其私有版本信息，即使为空也发一段 | `0` 或 `1` | 1 MiB |

对所有段先验证传输总上限与每段长度，不为新头宣称的大小盲目分配。AEAD 成功后才读取内部长度、codec 或解压。`codec=0` 必须 `encoded_bytes == decoded_bytes`；`codec=1` 必须一条完整流、恰好消耗所声明输入并恰好产出所声明长度，不允许尾随数据、额外压缩成员、字典或溢出。用有界输出（最多 `decoded_bytes + 1` 用于探测超限）和解压时限。全包最多 16,777,232 字节；各段单独限额均通过仍可能超过全包限额。失败保留当前可用快照与本地数据。SQLite 导入要限制行数、字段/对象大小和深度，只经应用定义的 schema 和参数化 SQL 在本地事务恢复；不可执行包内 SQL、加载扩展、直接替换当前 DB/WAL 或信任包内路径。

**长度侧信道**：密码、API 密钥、包含秘密的 URL/提示词等不得进入压缩段；凭据段不压缩且固定单块，不使用跨段字典。可被外部诱导变化的文本与需要隐藏的其他内容若无法证明已分离，整个相关段必须选择 `codec=0`；Usage 同理，不能在其中记录敏感标签或用户内容。每次写复用固定的段布局。65,536 字节分桶会泄露跨桶变化，时间、写频率和由事件驱动的更新仍可能泄露信息；应用应避免让外部输入触发可反复探测的即时写。全包固定到最大长度可进一步隐藏大小，但当前合同选取成本较低的分段策略。

## 威胁与证据

- 记录密文等待未来破解：ML-KEM-1024 是 NIST 类别 5 参数集，256 位 AEAD/PSK 对理想化 Grover 密钥搜索的估算约为 128 位量级。认证标签仍为 128 位；不能将参数类别表述为系统整体或量子认证的 256 位保证。方案使用标准原语；组合、部署与客户端实现仍需独立审查。
- 本方案不提供历史快照前向保密。泄露代次秘密、解锁设备被攻陷、低熵恢复保护、恶意客户端/供应链和被捕获的 V1 数据都不因升级自动得到保护。捕获过两套数据的观察者仍可能针对旧副本；运维保留期限见[部署](deployment.md)。服务器可删除、阻断或向不同设备提供不一致的历史，客户端的高水位只能检测其已有依据覆盖的回退。TLS 混合 KEX 保护传输密钥协商，传统 X.509 签名不自动获得后量子认证。
- [共用向量](../tests/vectors/v2.json)保存固定合成输入、KEM/密文/AAD 的 SHA-256 字节级承诺。RustCrypto 与 Python kyber-py/libsodium 两套实现各自重建并验证所有字节，再检查篡改与畸形输入。确定性 seed、填充和 nonce 仅用于向量。Python 与 Rust 参考代码均为测试实现，不作为应用密钥存储或生产入口。
