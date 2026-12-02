# 文档索引

| 文档 | 内容 |
| --- | --- |
| [architecture.md](architecture.md) | 架构、组件、连接流程与代码目录 |
| [protocol-single-wss.md](protocol-single-wss.md) | 单条 mTLS WSS + 按需 `smux v2`、分页与单二进制大规模演进规格（Phase 1–3） |
| [deployment.md](deployment.md) | 部署：step-ca、目标主机 sshd、Agent mTLS、策略/SQLite、50k+ 调优 |
| [auth-keys.md](auth-keys.md) | Auth Key 自助注册：过期/永不过期、单次/可复用、预设策略标签与临时节点（Ephemeral） |
| [nixos.md](nixos.md) | Nix Flake 构建、开发环境与声明式 NixOS 模块（`services.osmium.*`） |
| [native-ssh.md](native-ssh.md) | 用本机 OpenSSH 客户端和 ssh-agent 连接（`osmium login` / `osmium ssh`） |
| [direct-ssh.md](direct-ssh.md) | 无 Agent 直连模式：Zero Trust SSH 证书签发、`osmium ssh-agent` 与 `ssh-config` 集成 |
| [development.md](development.md) | 构建、测试与本地开发 |
| [decisions.md](decisions.md) | 默认决定、架构方向与尚未实现的功能 |
| [design/](design/) | 原始设计交接文档（handoff v0.2）：需求、协议、授权、验收用例 |

实现约束见仓库根目录的 [AGENTS.md](../AGENTS.md)。
