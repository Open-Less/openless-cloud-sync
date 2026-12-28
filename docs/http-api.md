# HTTP 接口

官方来源为 `https://apic.openless.top`。只在该来源和返回的租户目录发送 DAV 凭据。不要跟随携带凭据的跨来源跳转。时间字段均为 Unix 秒。认证请求为 JSON，最大 8192 字节。

## 登录

`GET /auth/sync/capabilities` 返回如下结构。客户端应读取实际的应用 ID 和限制。

```json
{
  "protocol": "openless-webdav-e2ee-v1",
  "davBasePath": "/dav/",
  "authMethods": ["github_token", "github_pkce"],
  "githubClientId": "<configured-client-id>",
  "maxObjectBytes": 16777216,
  "tokenTtlSeconds": 900
}
```

设备登录完成后，用 `POST /auth/sync/github` 发送 `{"githubAccessToken":"<token>","deviceLabelHash":"<optional-opaque-id>"}`。可省略标签。`githubAccessToken` 长度为 1 至 4096 字节，仅接受可见 ASCII 字符，不允许空格、其他空白或控制字符。服务端用应用凭据向 GitHub 检查令牌、所属应用、账号数字 ID 和上游返回的过期时间。标签、用户名和 GitHub 令牌均不保存。返回示例如下。

```json
{
  "session_id": "5151616181818181ababababccccdddd",
  "accessToken": "<opaque-bearer>",
  "expiresAt": 1800000000,
  "davRootUrl": "https://apic.openless.top/dav/bbabba33445566778899aabbccddeeff/",
  "tenantId": "bbabba33445566778899aabbccddeeff"
}
```

浏览器登录按下列步骤执行。

1. 客户端随机生成 43–128 字符的 PKCE verifier。对它做 SHA-256 后转为不带填充的 Base64url。向 `POST /auth/sync/pkce/start` 发送 `{"codeChallenge":"<digest>","codeChallengeMethod":"S256"}`。
2. 保存返回的 `state`，用系统浏览器打开 `authorizationUrl`。服务器另外生成 GitHub 所需的随机 verifier。登录状态 10 分钟内有效，一次使用。GitHub 回到 `GET /auth/sync/pkce/callback?code=…&state=…`。
3. 服务端验证后用 303 回到固定的 `openless://auth/sync/callback?code=…&state=…`。客户端必须核对 state。回跳中的一次性码 60 秒内有效，任何兑换尝试都会消耗它。
4. 向 `POST /auth/sync/exchange` 发送 `{"code":"<one-time-code>","verifier":"<original-verifier>"}`，返回与设备登录相同的字段。进程重启或超时后须重新开始尚未完成的登录。

以下会话接口都要求 `Authorization: Bearer <accessToken>`。

| 请求 | 结果 |
| --- | --- |
| GET /auth/sync/sessions | 200，返回 `{"sessions":[{"session_id":"…","created_at":1799999100,"expires_at":1800000000}]}`，仅含自己租户的有效会话 |
| DELETE /auth/sync/session | 204，撤销当前会话 |
| DELETE /auth/sync/sessions/{session_id} | 204，撤销指定会话。其他租户返回 403，未找到返回 404 |

凭据无效、过期或被撤销返回 401。身份提供方不可用返回 503。请求过多返回 429。自托管静态模式仅提供能力查询和直接 DAV Bearer，能力列表为 `["static"]`，无客户端 ID，TTL 为 0。轮换由管理员替换令牌并重启完成。

## WebDAV 支持范围

服务仅支持下表中的七种方法。由于未实现 `PROPPATCH`、`COPY` 和 `MOVE`，服务不声明符合 RFC 4918 Class 1。`OPTIONS` 不发送 `DAV` 响应头。

所有 `/dav/{tenant}/` 请求都带 Bearer。租户根在首次登录时已创建，禁止删除。跨租户返回 403。使用 UTF-8 路径，每段最多 255 字节，相对路径最多 1024 字节。拒绝空段、点段、控制字符、斜杠转义、反斜杠、二次转义和查询参数。目录允许末尾斜杠。

| 方法 | 约定 |
| --- | --- |
| OPTIONS | 200，返回 `Allow: OPTIONS, HEAD, GET, PUT, DELETE, MKCOL, PROPFIND` |
| MKCOL | 空请求体。201 创建，405 已存在，409 缺父目录 |
| PROPFIND | 显式设置 Depth 0 或 1，返回 207 XML。支持空请求、allprop、propname、prop 和未知属性的 404 propstat。无限深度返回 403。最多 4096 项、16 MiB 响应 |
| HEAD / GET | 200，返回长度和带引号的 SHA-256 十六进制 ETag。If-None-Match 命中返回 304 |
| PUT | 新建用 `If-None-Match: *`，成功 201。替换用 `If-Match` 和原样保存的强标签，成功 204。均返回新 ETag |
| DELETE | 文件须携带强 If-Match。只允许删除空的非根集合。成功 204 |

写入缺条件返回 428，弱标签或条件不符返回 412。遇到 412 先重读再决定如何合并。对象超过上限返回 413，租户配额不足返回 507。默认上限为每文件 16 MiB、每租户 256 MiB。不支持的方法返回 405 和相同的 `Allow` 列表。
