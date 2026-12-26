# 部署与运维

更新：2026-12-25。本分支实现 V2 服务端（默认新数据库 `/var/lib/openless-cloud-sync-v2/sync-v2.db`，`/v2/*` 路由，支持 `SYNC_AUTH_MODE=github|token`）。**既有线上 V1 实例不在本任务切换或清理范围。** 下文示例域名和默认端口用于通用部署说明。

## 部署输入

- Ubuntu/Debian 主机，root 或有等效安装权限的 SSH 账号；已安装 Git、Rust ≥ 1.89、C 编译器、CMake、nginx、Python 3、CA 证书。
- 独立同步 HTTPS origin 及其有效 TLS 证书、私钥路径；可以是独立子域名，或现有域名的独立 HTTPS 端口。DNS 指向目标主机，配置的 TLS 端口可达。客户端使用 HTTPS origin，不带旧服务的 `/me/sync` 路径。
- 认证配置（二选一，启动时互斥校验，数据库首次打开时永久绑定 `auth_mode`，禁止混配或切换）：
  - **默认 GitHub OAuth 模式（`SYNC_AUTH_MODE=github`）**：复用现有 OpenLess GitHub OAuth App 和设备登录态，仅使用身份 scope；`SYNC_GITHUB_CLIENT_ID`、`SYNC_GITHUB_CLIENT_SECRET` 仅进入服务器配置，`SYNC_ACCESS_MODE=restricted|public`，`SYNC_ALLOWED_GITHUB_IDS` 指定允许的 GitHub numeric ID（空白名单关闭登录）。
  - **自托管 token-only 模式（`SYNC_AUTH_MODE=token`）**：单账户模式，仅允许 `SYNC_ACCESS_MODE=restricted`（默认），禁止同时配置 GitHub 变量或 `SYNC_ALLOWED_GITHUB_IDS`。必须配置：
    - `SYNC_SELF_HOSTED_TOKEN_SHA256`：高熵随机静态令牌（至少 32 字节）的 64 位小写十六进制 SHA-256 摘要；服务器仅保存摘要并常量时间比较，**不得把原始令牌写入环境变量文件、日志或仓库**。
    - `SYNC_SELF_HOSTED_USER_ID`：预配置稳定正整数十进制字符串（作为会话 `account.githubId` 返回并隔离账户数据）。
    - `SYNC_SELF_HOSTED_LOGIN`（可选，默认 `self-hosted`）：1–100 个 ASCII 可见非空白字符，作为 `account.login` 返回。
    - 生成示例（在安全终端中操作，勿将明文写入共享历史）：`TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"`，然后 `printf '%s' "$TOKEN" | sha256sum` 取前 64 位小写 hex 填入 `SYNC_SELF_HOSTED_TOKEN_SHA256`。
  - 不允许配置任意上游认证 URL 或开发身份头；两种模式均保持 `SYNC_ALLOW_LOCAL_HTTP=false`（生产要求受信任回环 HTTPS 代理与 `X-Forwarded-Proto: https`、`X-Real-IP`）和持久化限流。

服务器上首次配置：

```bash
sudo install -d -m 0700 /etc/openless-cloud-sync-v2
sudo install -m 0600 deploy/sync.env.example /etc/openless-cloud-sync-v2/sync.env
sudoedit /etc/openless-cloud-sync-v2/sync.env
```

替换所选模式的认证配置（`github` 或 `token`），不要把秘密写入命令参数、Git、聊天或构建输出。项目采用 [AGPL-3.0-only](../LICENSE)，向所有账号开放前完成独立安全审查。

先从官方仓库获取已发布源码：

```bash
git clone https://github.com/Open-Less/openless-cloud-sync.git
cd openless-cloud-sync
git rev-parse HEAD
```

从管理端发起云端验证和部署（按实际值替换参数）：

```bash
bash scripts/deploy.sh SSH_HOST sync.example.com /etc/letsencrypt/live/sync.example.com/fullchain.pem /etc/letsencrypt/live/sync.example.com/privkey.pem
```

本地工作树须已提交且干净，并已推送到官方仓库。脚本将本地 HEAD 的完整 SHA 交给服务器，由服务器直接从 GitHub 检出该提交，执行 locked 测试与 release 构建，不上传本机数据或凭据。可以用第五个参数指定完整 SHA，但本地也须检出同一提交。

默认 HTTPS 端口为 9444，回环上游为 8789。第六、七个参数指定其他端口时，环境文件中的 `SYNC_BIND` 必须与上游完全匹配。原 V1 使用的 9443 和 8788 保留。只向公网开放新 HTTPS 端口。安装前核对监听、证书、配置权限，并备份 V1 的单元、站点与配置；全程不要重启 V1 或改动其数据库。

V2 使用独立账号 `openless-sync-v2`，程序、配置、状态、备份、定时器、nginx 站点与限流区均独立。安装器要求 `SYNC_DATABASE=/var/lib/openless-cloud-sync-v2/sync-v2.db`，禁止本地明文模式。两个认证模式都会在变更日志模式前拒绝 V1 库，绝不把旧库作为新库使用。切换前将当前配置、单元、链接与启用状态保存在仅 root 可读的 `/var/backups/openless-cloud-sync-v2-config/`。安装器不改环境文件。升级失败恢复原 V2 链接、代理与单元，首次安装失败只撤下 V2，保留数据库供排查。变更环境文件前另存受限备份，并在恢复时核对认证模式。

| 位置 | 内容 |
| --- | --- |
| `/opt/openless-cloud-sync-v2/source/` | 从官方 GitHub 仓库检出的指定提交，无生产凭据 |
| `/opt/openless-cloud-sync-v2/releases/`、`current` | 二进制、对应项目源码归档、许可证和当前链接 |
| `/etc/openless-cloud-sync-v2/sync.env` | root:root 0600 配置 |
| `/var/lib/openless-cloud-sync-v2/sync-v2.db` | V2 独立库：最新快照、保留增量链、墓碑、回执、会话摘要、`auth_mode` 绑定 |
| `/var/backups/openless-cloud-sync-v2/` | 一致性灾备副本（`sync-v2-*.sqlite3`），最长 7 天 |
| `/etc/nginx/sites-available/openless-cloud-sync-v2` | 独立 TLS 虚拟主机 |

## 部署后验证

```bash
systemctl is-active openless-cloud-sync-v2
curl --fail http://127.0.0.1:8789/healthz
curl --fail https://sync.example.com:9444/v2/capabilities
curl --fail https://sync.example.com:9444/revision
systemctl list-timers 'openless-cloud-sync-v2-*'
systemctl status openless-cloud-sync-v2-backup.service openless-cloud-sync-v2-prune.service
```

`/healthz` 仅用于主机本地检查数据库；代理不暴露它。检查能力返回 `protocolVersion: 2`、`cryptoProfile: "openless-hybrid-v2"`、预期的 `authMode`（`github` 模式核对 `githubClientId`，`token` 模式为 `"self-hosted"`）。随后执行 [服务端验收](server-acceptance.md)。

HTTPS 首页提供 `/license`、`/source.tar.gz`、`/revision` 和 `/third-party-notices`。源码归档从同一干净 Git 提交生成，包含构建所需清单、锁文件、源码、迁移、测试和部署脚本，不包含生产配置、数据库或 `.git`。维护修改版时保留这个入口并更新对应源码；它是服务运行版本的源码交付入口。

HTTPS 只在受信任的本机 nginx 终止，服务拒绝非回环连接及缺失 HTTPS 代理头的私有流量。不得对公网开放 8789，不添加跨域通配符，不让额外 CDN 未经核验地覆盖 X-Real-IP。证书续期由已有证书管理器执行并 reload nginx；部署脚本不擅自修改 DNS 或其他站点。

## 备份、到期与恢复

每日 UTC 03:00 一致性备份，每小时清理超过 6 天 23 小时的备份文件；公开上限为 7 天。上线说明应原样公开：“删除云端备份后，在线接口立即不可读，灾备副本最迟 7 天清除。”若供应商还有快照，必须配置同等或更短保留期，不能仅靠本服务的定时器宣称满足。

```bash
sudo -u openless-sync-v2 python3 /opt/openless-cloud-sync-v2/current/backup.py
sudo -u openless-sync-v2 python3 /opt/openless-cloud-sync-v2/current/backup.py --prune-only
```

备份清空 `sessions_v2` 和 `rate_events_v2`，不接触或删除任何历史 V1 表。到期任务失败须修复；停机仍存在磁盘副本时，同样要清理。不要复制运行中的数据库文件代替 backup API。

灾难恢复必须先停止 API 写入，把候选备份复制到隔离目录执行 `PRAGMA integrity_check`。**不能直接把旧备份当成最新云端状态**：它可能回退版本、丢失删除墓碑或撤销记录。先比对保留下来的最新墓碑/回执或人工确认受影响账号，在解决回退与删除语义后再恢复服务；无法重建的账号保持受限，通知用户用本机数据重新确认。保存故障现场也受 7 天清理期约束。当前没有自动回退数据库的脚本。

## 历史 V1 部署记录

V1 继续监听 9443，使用回环端口 8788 和独立的原环境文件、数据库及定时器。V2 上线前后比对旧版本号、单元、站点和程序摘要，验证 V1 能力端点和认证边界。V2 需要撤回时仅停用 V2 服务与定时器、移除 V2 站点的启用链接，校验配置并平滑重载 nginx。切勿回退数据库文件。
