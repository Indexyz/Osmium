---
"osmium": minor
---

新增基于 `flake-parts` 的 Nix Flake 软件包构建、开发环境与声明式 NixOS 模块：

- **软件包与开发工具链**：导出 `packages.<system>.{default,osmium,osmium-agent,osmium-web}`（从源码构建前端并嵌入二进制、运行 Vitest 与 Go 单测、安装 `bash`/`zsh`/`fish` 补全）、`overlays.default`、`formatter`（`nixfmt`）与 `devShells.default`。
- **声明式 NixOS 模块（`nixosModules.{default,server,agent,openssh}`）**：提供统一命名空间 `services.osmium.{server,agent,openssh}`，支持 Server 声明式策略 `SIGHUP` 热重载、`LoadCredential` / `sops-nix` / `agenix` 密钥隔离、低端口能力自动按需授予、Agent 自动适配 `sshd` 端口与 `GOMEMLIMIT`，以及对接 NixOS 原生 `authorizedPrincipals` 的目标机 `TrustedUserCAKeys` / 角色 principal / `HostCertificate` 集成（保留现有应急认证）。
- **校验与文档**：新增 `nix flake check`（覆盖构建、`osmium-agent` 体积与依赖边界、NixOS 正负向断言、Go 配置解析与真实 `sshd -t`/`sshd -T` 检查）及中文文档 `docs/nixos.md`。
