# 部署与运维

本页用于安装、验证及恢复同一经审核提交构建的服务。指定账号联调的 origin 和 OAuth 配置见[客户端接入](client-integration.md#服务连接)。用目标服务的 `/revision` 核对运行提交。

## 部署输入

- Ubuntu/Debian 主机，配有 systemd、Git、Rust ≥ 1.89、C 编译器、CMake、nginx、curl、Python 3.9+ 和 CA 证书。`deploy.sh` 使用 SSH `BatchMode=yes`，远端安装命令需以 root 执行。
- 独立同步 HTTPS origin 及其有效 TLS 证书、私钥路径；可以是独立子域名，或现有域名的独立 HTTPS 端口。DNS 指向目标主机，配置的 TLS 端口可达。客户端使用 HTTPS origin，不带旧服务的 `/me/sync` 路径。
- 复用现有 OpenLess GitHub OAuth App 和设备登录态，仅使用身份 scope；client secret 仅进入服务器配置，客户端凭据库继续保存已有 GitHub 登录令牌。
- 用于逐项测试的 GitHub numeric ID。默认 `restricted`，空白名单拒绝所有会话交换。

从官方仓库取得待部署的已发布提交。本机部署脚本和服务器首次配置均使用同一提交。

```bash
git clone https://github.com/Open-Less/openless-cloud-sync.git
cd openless-cloud-sync
git checkout --detach COMMIT_SHA
git rev-parse HEAD
```

首次安装时，从该提交的服务器源码目录配置环境文件。

```bash
sudo install -d -m 0700 -o root -g root /etc/openless-cloud-sync
sudo install -m 0600 -o root -g root deploy/sync.env.example /etc/openless-cloud-sync/sync.env
sudoedit /etc/openless-cloud-sync/sync.env
```

在环境文件内填写 `SYNC_GITHUB_CLIENT_ID`、`SYNC_GITHUB_CLIENT_SECRET` 和 `SYNC_ALLOWED_GITHUB_IDS`，保持 `SYNC_ALLOW_LOCAL_HTTP=false`。OAuth 密钥仅保存在受限的服务器环境文件中。使用随仓库安装的 systemd 单元时，保留模板内的数据库路径。变更数据库路径时需同步调整备份命令和单元的文件访问权限。公开启用前须完成[验收](server-acceptance.md)和独立安全审查。

在本机执行部署。替换示例主机、域名和服务器上的证书路径。

```bash
bash scripts/deploy.sh SSH_HOST sync.example.com /etc/letsencrypt/live/sync.example.com/fullchain.pem /etc/letsencrypt/live/sync.example.com/privkey.pem
```

脚本要求本地检出同一完整 SHA 且 Git 工作树干净。服务器直接从官方 GitHub 仓库检出该提交，执行 `cargo test --locked` 和 `cargo build --release --locked`。第五个参数可显式指定 SHA。

第六、七个参数分别是 HTTPS 和内部端口，例如 `COMMIT_SHA 9443 8788`，对应 `SYNC_BIND=127.0.0.1:8788`。默认端口为 443 和 8787。端口必须不同、未被其他服务占用，且环境文件中的回环端口与脚本参数匹配。防火墙只对外开放 HTTPS 端口。

安装创建独立用户、目录和 systemd 单元，检查 nginx 并启用 HTTPS 虚拟主机。发布目录名含时间和二进制 SHA-256 前缀，目录内保留完整 Git 提交号和对应源码归档。服务在接收请求前创建数据库或事务迁移到 schema v2。安装失败时脚本尝试恢复上个发布链接、主单元和 nginx 配置。数据库保留迁移后的状态，旧程序可能无法启动。按 [Usage 救援流程](#usage-分阶段启用与救援)处理跨 schema 的失败。

| 位置 | 内容 |
| --- | --- |
| `/opt/openless-cloud-sync/source/` | 从官方 GitHub 仓库检出的指定提交，无生产凭据 |
| `/opt/openless-cloud-sync/releases/`、`current` | 二进制、对应项目源码归档、许可证和当前链接 |
| `/etc/openless-cloud-sync/sync.env` | root:root 0600 配置 |
| `/var/lib/openless-cloud-sync/sync.db` | 每账号的 V1 和 Usage 密文头、V1 墓碑、回执、会话摘要。文件模式 0600 |
| `/var/backups/openless-cloud-sync/` | 一致性灾备副本，最长 7 天 |
| `/etc/nginx/sites-available/openless-cloud-sync` | 独立 TLS 虚拟主机 |

## 部署后验证

下列命令使用默认端口和示例域名。执行时替换为实际监听端口和 HTTPS origin。

```bash
systemctl is-active openless-cloud-sync
curl --fail http://127.0.0.1:8787/healthz
curl --fail https://sync.example.com/v1/capabilities
curl --fail https://sync.example.com/revision
systemctl list-timers 'openless-cloud-sync-*'
systemctl show -p Result openless-cloud-sync-backup.service openless-cloud-sync-prune.service
```

`/healthz` 在主机回环地址检查数据库，公网 HTTPS 应返回 `404`。确认 `/revision` 等于已审核提交、能力里的 `githubClientId` 与应用一致，并核对两个定时器最近执行结果及后续调度。再按[服务端验收](server-acceptance.md)使用测试账号联调。

HTTPS 首页提供 `/license`、`/source.tar.gz`、`/revision` 和 `/third-party-notices`。源码归档从同一干净 Git 提交生成，包含构建所需清单、锁文件、源码、迁移、测试和部署脚本。生产配置和数据库放在工作树外。发布修改版时保留这些入口和与当前二进制对应的源码。

HTTPS 在本机 nginx 终止，服务仅允许回环连接和符合 HTTPS 代理约束的请求，本地健康检查除外。保持内网端口关闭公网访问，按需配置精确的 HTTPS Origin，并使可信 nginx 覆盖 `X-Real-IP`。证书由已有证书管理器续期，之后 reload nginx。DNS 和其他虚拟主机由各自运行方管理。

## 混合后量子 TLS

`deploy.sh` 的第八个参数和 `install_server.sh` 的第六个参数均为 TLS 模式。在直接渲染时使用 `render_nginx.py --tls-mode MODE`。

| 模式 | 协商策略 |
| --- | --- |
| `legacy`（默认） | 保留既有 TLS 1.2 / 1.3 与 nginx/OpenSSL 默认组策略。 |
| `hybrid` | 显式列出 `X25519MLKEM768` 和 `SecP384r1MLKEM1024`，同时允许经典组和 TLS 1.2。兼容旧端；一次成功握手不能证明选中了混合组。 |
| `hybrid-required` | 专用监听，仅 TLS 1.3 两个混合组；关闭会话票据、会话缓存和 early data。经典客户端的握手失败。 |

后两种模式要求 nginx 实际链接支持两组的 OpenSSL 3.5+；部署探测需要支持 `--curves` 的 OpenSSL curl，以及支持这两组的 `openssl` 命令。使用专用监听地址/端口，避免与别的虚拟主机共享默认监听配置（TLS 版本可在 SNI 选取虚拟主机之前由默认主机决定）。执行 `nginx -V`、`nginx -t`，并在每个入口/终止点验证实际组；安装器验证两组可用且经典握手按配置允许或拒绝，失败走原部署回滚流程。严格客户端应在发送令牌前限制 TLS 1.3 和批准混合组，禁用恢复或验证其依赖已核验的会话，且不得因连接失败改用经典端点。

```bash
python3 scripts/check_nginx.py --tls-mode hybrid
python3 scripts/check_nginx.py --tls-mode hybrid-required
```

混合密钥交换针对先收集流量后尝试破解会话密钥。X.509 证书与 GitHub OAuth 未升级为抗量子身份认证；TLS 策略与应用 V1/V2 选择彼此独立。严格模式不能原地替代仍依赖经典 TLS 的旧客户端入口。

## 备份、到期与恢复

每日 UTC 03:00 生成一致性备份，每小时清理达到 6 天 23 小时的备份文件，公开上限为 7 天。上线说明应原样公开：“删除云端备份后，在线接口立即不可读，灾备副本最迟 7 天清除。”额外副本和供应商快照也须配置同等或更短的保留期。

```bash
sudo -u openless-sync python3 /opt/openless-cloud-sync/current/backup.py
sudo -u openless-sync python3 /opt/openless-cloud-sync/current/backup.py --prune-only
```

备份脚本通过 SQLite backup API 复制一致视图，并从副本清除同步会话和限流记录。发生清理失败或服务停机时，运行方仍须按原到期时间清理剩余副本。

灾难恢复先停止 API 写入，将候选备份复制到隔离目录并执行 `PRAGMA integrity_check`。核对 `PRAGMA user_version` 与恢复程序兼容，并与保留下来的最新墓碑和回执比对，避免退回已删除内容、旧密钥或已确认的写入。无法重建状态的账号保持受限，并请用户用本机数据重新确认。恢复前核对数据库由 `openless-sync` 持有、模式为 0600。故障现场副本同样受 7 天清理期约束。

## Usage 分阶段启用与救援

在获准的隔离环境验证。准备独立运行账号、单元、域名或 HTTPS 路由、证书、非生产 OAuth App、测试账号 numeric ID、数据和备份路径、运行权限以及获准时段。使用合成数据和已批准的资源。`scripts/install_server.sh` 使用固定路径和单元名，共享主机上需另行隔离，现有联调入口继续提供原服务。

1. 独立审核将要发布的 SHA，检查发布 CI 和依赖审计。在干净检出上执行 `cargo build --release --locked`，配套保留匹配的源码归档、代理模板、许可证及第三方通知。准备同平台的 `enabled` 包和经过验证的 schema-v2 `rescue` 包及配置。记录 SHA、模式、主机及包标识。
2. 在获准环境从合成 schema v1 库开始，按回环和 HTTPS 代理要求启动 `restricted` 服务，设置 `SYNC_SERVICE_USAGE_MODE=enabled`。默认 `rescue` 保留功能探测、读取、已有回执和原样重放、配对改密，以及 V1 同步与删除。新的普通 Usage PUT 返回 `503 service_unavailable`。探测只说明协议支持。
3. 核对健康、HTTPS、`/revision`、原有 V1 能力和 Usage 探测，确认公网 `/healthz` 返回 `404`。按 [Usage 验收](server-acceptance.md#usage-验收)使用两个受控客户端测试。验收记录只保留脱敏结果和错误码。
4. 两种快照均有已确认写入后，记录两份密文头、回执和 schema 版本。用 v2 救援包和 `SYNC_SERVICE_USAGE_MODE=rescue` 对**同一数据库**重启，核对版本和密文哈希、读和回执、丢响应后的原样重放、暂停期间拒绝新的普通 Usage 写入、旧版改密保护、配对改密、V1 写入和删除。再用 `enabled` 重启同一库，验证已接受的写入和墓碑均保留。发布前演练实际使用留存包重启。
5. schema v2 迁移是增量且事务化的，schema v1 二进制拒绝打开 v2 数据库。仅在能够证明新环境尚未接受写入、服务已停止写入、迁移前副本已核验且获得明确批准时，才可用迁移前副本回退。接受写入后，在当前库使用 v2 救援暂停普通 Usage 写入，审核并采用前向修复。库完整性或 schema 存疑时，暂停公网写入并保留现状供排查。准备救援包本身受影响时的独立召回方案，继续执行安全删除和备份期限。

生产切换由运行方单独决定。开始接受新的 Usage 写入前，确认审核提交、发布 CI、独立安全与逻辑审查、实际新旧客户端联调、同意与容量验收、保留数据的救援演练均已完成。

V2 发布的首次启动会原子升级到 schema v3；V1/V1 Usage 原始密文和回执原样保留。旧二进制拒绝打开 schema v3。已接受写入后使用支持 v3 的前向修复，不能直接把数据库或运行二进制回退到 v2。备份和七天清理政策也适用于 V2。生产放行前还须在隔离环境验证真实 V2 客户端恢复包、迁移、轮换和双版本删除。
