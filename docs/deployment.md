# 单机部署

目标为 Ubuntu 22.04 上现有的 apic.openless.top HTTPS 站点。只增加三个同步路径。保持商城首页和证书配置不变。默认回环端口 8790。

1. 从干净的服务仓库检出构建版本，以非特权用户执行 README 中的构建和测试。核对二进制与当前源码一致。安装机需要 bash、git、curl、systemd、nginx。安装脚本须在可信、由管理员控制的干净检出目录中运行。
2. 在 GitHub OAuth 应用登记固定回调 `https://apic.openless.top/auth/sync/pkce/callback`。设备登录使用同一应用。应用无需仓库权限。
3. 首次部署时，把 `deploy/sync.env.example` 复制到 `/etc/openless-webdav/sync.env`，仅 root 可读写。填写应用 ID 和密钥，将密码管理器生成的 32 个随机字节以 64 个十六进制字符填入 `STORAGE_KEY_HEX`。单独备份密钥。不要在升级时重新生成。选用独立空库，路径所在目录仅服务账号可访问。
4. 以 root 运行 `bash scripts/install_server.sh`。脚本安装二进制、当前 Git 提交的源码包、systemd 服务和清理计时器。安装器检查本机健康状态，不修改站点或重新加载 nginx。演练可以使用 `--stage` 并指定独立的空目录绝对路径。
5. 在 nginx 的 `http` 块中仅加入一次 `include /etc/nginx/snippets/openless-webdav-limits.conf;`。在现有 443 TLS server 内加入 `include /etc/nginx/snippets/openless-webdav.conf;`。保留 `/etc/letsencrypt/live/apic.openless.top/fullchain.pem` 和对应私钥。检查外围网关以及站点级日志，尤其是 nginx 在路由前拒绝的畸形 URL。禁止记录同步请求的 URI、请求头和请求体。提升对象限制时同步调整 DAV 的 client_max_body_size。
6. 执行 `nginx -t`，通过后执行 `systemctl reload nginx`。检查商城首页、能力接口、许可、源码包和真实登录回跳。确认公网无法通过同步代理访问 `/healthz`。只在回环接口使用 `/revision`、`/license`、`/third-party-notices`。对外公开 `/sync-meta/revision`、`/sync-meta/license`、`/sync-meta/third-party-notices` 和 `/sync-meta/source.tar.gz`。

## 数据保护

登录映射只保存数字账号、随机租户和时间。会话只存令牌 SHA-256 摘要、随机会话 ID、租户和时间。文件路径和内容使用 XChaCha20-Poly1305 加密保存，每次随机生成 24 字节 nonce。路径索引用独立的 HMAC-SHA256 密钥，二者通过 HKDF-SHA256 从存储密钥分离。数据库仍包含对象大小、关系、时间及内容摘要。客户端应在上传前单独加密数据。

只运行一个服务进程。浏览器登录在内存中保存短期状态。每 15 分钟执行一次 prune，仅删除过期会话和旧限流计数。备份使用 SQLite 一致性备份，密钥与数据库分开保存。在隔离环境演练恢复、检查文件可读性并清空已恢复的会话后再开放访问。密钥丢失将导致文件无法读取。新版本启动前验证数据库格式和密钥，不认识的库拒绝载入。

自托管静态方式须使用独立数据库，显式设置 `AUTH_MODE=static`、32 字符随机 `STATIC_TENANT_ID` 和至少 32 字符的高熵 `STATIC_TOKEN`，使用 Base64url 无填充格式。客户端直接访问该租户根。官方环境始终使用 github 模式。
