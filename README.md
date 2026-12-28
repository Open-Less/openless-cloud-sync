# OpenLess WebDAV

这个服务提供文件存取和独立登录。客户端负责加密、解密与合并，服务器只接收字节。官方登录使用 GitHub OAuth，登录后获得独立的短期 DAV Bearer。自托管者可以显式配置独立的静态凭据。

- [接口、状态码和客户端接入](docs/http-api.md)
- [安装、密钥、备份和恢复](docs/deployment.md)
- [代码结构和验证范围](docs/index.md)

## 本地检查

在服务目录运行，使用 Rust 2024、Python 3.10+ 和 Bash。下列命令不需要真实登录。安装了 nginx 时，脚本还会启动一个独立的回环代理。也可以用 `NGINX_BINARY` 指定其可执行文件。

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --release --locked
cargo build --release --locked
bash -n scripts/install_server.sh
python3 -m py_compile scripts/check_nginx.py scripts/smoke_local.py
python3 scripts/check_nginx.py
python3 scripts/smoke_local.py
```

构建依赖已缓存时可设置 `CARGO_NET_OFFLINE=true`。模拟 GitHub 和任何可替换的上游地址只在测试中编译。上线前另运行 `cargo audit --deny warnings` 并完成部署环境和真实客户端验证。

服务采用 [AGPL-3.0-only](LICENSE)。对外提供对应构建的源代码、许可和[依赖声明](THIRD_PARTY_NOTICES.md)。
