# OpenLess Cloud Sync

OpenLess 的加密云同步后端。客户端先用用户密码加密配置、服务 API 密钥与历史，服务器保存密文和必要元数据。身份通过现有 OpenLess GitHub OAuth App 核验，数据归属于 GitHub numeric ID。

从[文档入口](docs/index.md)查阅 `1.0-draft.1` 合同。指定账号联调的 origin、公开 OAuth Client ID 和接入顺序见[客户端接入](docs/client-integration.md#服务连接)。部署验证以目标服务的 `/revision` 和[验收步骤](docs/server-acceptance.md)为准。

## 获取与构建

官方仓库：[Open-Less/openless-cloud-sync](https://github.com/Open-Less/openless-cloud-sync)。

```bash
git clone https://github.com/Open-Less/openless-cloud-sync.git
cd openless-cloud-sync
cargo build --release --locked
```

生产部署从这个仓库检出指定提交，在服务器上测试并构建；完整步骤见 [部署](docs/deployment.md)。

## 已实现

- [V1 加密库](docs/http-api.md)提供账号隔离、短期会话、版本化读写、幂等回执和删除墓碑。
- [加密 Usage](docs/service-usage.md)使用独立快照和版本，并与 V1 库原子改密。服务端默认 `rescue` 模式暂停新的普通 Usage 写入。
- [后量子 V2](docs/encryption-protocol-v2.md)提供独立的 ML-KEM-1024 密文库和 Usage；[混合 TLS](docs/deployment.md#混合后量子-tls)可按客户端兼容要求显式启用。
- [部署与运维](docs/deployment.md)说明 HTTPS 入口、不可变发布版本和 7 天灾备清除上限。

## 开发与验证

需要 Rust ≥ 1.89、C 编译器和 CMake。[CI](.github/workflows/check.yml)在 Linux、macOS 和 Windows 上运行 Rust 与 Python 合同检查，另用 Rust `1.89.0` 检查库和二进制。Python 验证使用 [锁文件](scripts/requirements-test.lock)，CI 分别验证 Python 3.9 和 3.14。

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
python3 -m venv .venv
.venv/bin/python -m pip install --requirement scripts/requirements-test.lock
.venv/bin/python -m pip check
.venv/bin/python scripts/interop_vectors.py
.venv/bin/python scripts/check_contract.py
# Linux 和 macOS 上验证备份
.venv/bin/python -m unittest discover -s tests -p 'test_*.py'
# Linux CI 验证发布二进制及安装了 nginx 的 TLS 代理
.venv/bin/python scripts/smoke_local.py
.venv/bin/python scripts/check_nginx.py
cargo audit --deny warnings
```

Windows 使用 `.venv\Scripts\python.exe`。依赖审计需要安装 `cargo-audit`，版本见 CI。生产备份脚本使用 Python 3.9+ 标准库。测试覆盖范围及真实客户端联调条件见[验收](docs/server-acceptance.md)。

使用相同 Rust 工具链和 `cargo build --release --locked` 分别构建两个版本，然后运行 `python3 scripts/benchmark_sync.py BASELINE_BINARY target/release/openless-cloud-sync`。脚本在 macOS/Linux 上交替运行两组真实 HTTP/SQLite 流量，输出每轮吞吐、延迟和服务进程峰值 RSS。

## 开源与许可

Copyright (C) 2026 OpenLess contributors.

源码、协议、迁移、部署模板和测试以 **GNU Affero General Public License v3.0 only（AGPL-3.0-only）** 发布，完整条款见 [LICENSE](LICENSE)。本程序不提供担保，详见许可证。第三方依赖保留各自许可证，见 [许可清单](THIRD_PARTY_NOTICES.md)。

部署后的服务首页提供许可证和该运行版本的完整项目源码下载；修改后部署时，同样保留对应源码入口。`publish=false` 仅表示不发布到 crates.io，不影响 GitHub 源码公开。对所有账号开放前仍须完成需求要求的独立安全审查。
