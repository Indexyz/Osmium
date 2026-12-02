# Changelog

## 0.3.0

### Minor Changes

- [`9c47cb5`](https://github.com/Indexyz/Osmium/commit/9c47cb52a4b86c0add4e1e5e4132dd2ccbf71a6b) Thanks [@5aaee9](https://github.com/5aaee9)! - 采用 coss.com/ui 设计体系与侧边栏壳层重构 Web 控制台默认界面：

  - **全新控制台壳层与主题**：引入 `Sidebar` + `SidebarInset` + `Frame` 卡片化表格布局，支持浅色（默认）、深色与跟随系统三种外观模式，并统一 Web OIDC 登录页、`/auth/cli` 与回环回调页视觉风格；
  - **设备与内嵌多标签终端**：在「设备」目录中合并展示在线 Agent 的 `smux v2` 复用流状态并支持管理员在线注册/移除设备；连接 Web SSH 时采用内嵌多标签页承载 `Ghostty` 终端，切换侧栏页面不中断活跃连接，支持收起侧栏进入专注模式；
  - **管理与安全子页**：补齐「会话」活跃连接管理、「用户」授权规则（新增 `GET /api/v1/admin/grants`）与 CLI 令牌清单/一键吊销用户，以及「设置」下的工作区、外观、访问与安全（Host CA、直连角色 `cert_roles`、审计检索）和账号页面。

- [`40df787`](https://github.com/Indexyz/Osmium/commit/40df787ba56fa8eae2dce90cf81a67a70086d25c) Thanks [@5aaee9](https://github.com/5aaee9)! - 新增基于 `flake-parts` 的 Nix Flake 软件包构建、开发环境与声明式 NixOS 模块：

  - **软件包与开发工具链**：导出 `packages.<system>.{default,osmium,osmium-agent,osmium-web}`（从源码构建前端并嵌入二进制、运行 Vitest 与 Go 单测、安装 `bash`/`zsh`/`fish` 补全）、`overlays.default`、`formatter`（`nixfmt`）与 `devShells.default`。
  - **声明式 NixOS 模块（`nixosModules.{default,server,agent,openssh}`）**：提供统一命名空间 `services.osmium.{server,agent,openssh}`，支持 Server 声明式策略 `SIGHUP` 热重载、`LoadCredential` / `sops-nix` / `agenix` 密钥隔离、低端口能力自动按需授予、Agent 自动适配 `sshd` 端口与 `GOMEMLIMIT`，以及对接 NixOS 原生 `authorizedPrincipals` 的目标机 `TrustedUserCAKeys` / 角色 principal / `HostCertificate` 集成（保留现有应急认证）。
  - **校验与文档**：新增 `nix flake check`（覆盖构建、`osmium-agent` 体积与依赖边界、NixOS 正负向断言、Go 配置解析与真实 `sshd -t`/`sshd -T` 检查）及中文文档 `docs/nixos.md`。

### Patch Changes

- [`2aa9d9f`](https://github.com/Indexyz/Osmium/commit/2aa9d9fe6f00d73574fb3443a9ce3d8b849d257a) Thanks [@5aaee9](https://github.com/5aaee9)! - 支持为 `osmium-agent` / `osmium agent` 配置自定义上游 DNS 服务器（`dns_server` 配置项、`--dns-server` 命令行参数及 NixOS 模块 `services.osmium.agent.settings.dns_server`），支持 `IP` 或 `IP:port` 格式（如策略路由场景下的本地直连 DNS `127.0.0.1:5353`）。

- [`18ce9bc`](https://github.com/Indexyz/Osmium/commit/18ce9bc594ae5435b7483e50bd4d10cb0abef1c2) Thanks [@5aaee9](https://github.com/5aaee9)! - 降低 Agent 与 Server 隧道数据路径的内存占用：WebSocket 帧改为流式读入可复用的环形缓冲，转发缓冲使用 `sync.Pool` 复用，不再逐帧分配；Agent 在承载会话时使用更保守的 GC 设置（可用 `GOGC` 环境变量覆盖），并在会话结束、smux 休眠后把内存归还操作系统。

- [`835abbc`](https://github.com/Indexyz/Osmium/commit/835abbcf61bd8b9dbe911322391ddfbf62be0f7c) Thanks [@5aaee9](https://github.com/5aaee9)! - 优化 CLI 浏览器授权与回环页面视觉体验，并在 Web 端隐藏纯直连主机：

  - 重构 `GET /auth/cli` 为与 Web 终端一致的深色零信任安全核验卡片（展示授权身份、内部 User ID、OIDC Issuer、`127.0.0.1` 回环回调端口、PKCE S256 绑定状态与 Bearer 有效期），同时统一 `400`/`401` 异常页与 `osmium login` 本机 `/callback` 页面的深色样式；
  - 在服务端分页查询（Web 会话默认 / `GET /api/v1/hosts?mode=tunnel`）与前端主机目录中剔除纯 `direct` 主机，并将 Agent 离线的双模（`both`）主机在 Web 视角归一为 `offline` 状态且不向浏览器暴露 `ssh_address`（CLI 的 Bearer 视图保持不变）。

- [`3df4e96`](https://github.com/Indexyz/Osmium/commit/3df4e962fea48ece961dc07ed397c3d74d2933b5) Thanks [@5aaee9](https://github.com/5aaee9)! - 修复仓库审查发现的四个问题：

  - 策略 `SIGHUP` 重载（**行为变更**）：配置 `state_db` 后，`SIGHUP` 默认只从 `policy_file` 同步 `admins` 与 `disabled_users`，主机、授权、证书角色与 Host CA 以数据库为准；此前的全量同步会恢复已通过管理员 API 删除的授权并清除 API 新建的对象。未配置 `state_db` 时仍全量重载。持久化失败时重载整体放弃并保持当前版本，不再只在内存生效；
  - 新增 `policy_file_reload: "declarative"`：`policy_file` 作为 `state_db` 之上的声明式层，在每次启动与 `SIGHUP` 时应用，文件声明的对象与数据库中经 API / Auth Key 创建的对象同时生效，从文件移除的声明会被删除。NixOS 模块在声明了 `services.osmium.server.policy` 时默认启用该模式；
  - 审计 S3 上传：上传积压分段期间新打开的分段不再被当作已封口而上传并删除，避免之后的事件写入已删除文件而丢失；
  - `osmium ssh-config`：生成的 `Match host <alias> exec` 改为 `Match originalhost`，别名与 `HostName` 不同时 `cert ensure`、证书文件与严格主机密钥校验配置才会生效；
  - 登录后跳转：`next` 参数拒绝所有控制字符（此前制表符可绕过校验形成跨站跳转）。

- [`efabbdd`](https://github.com/Indexyz/Osmium/commit/efabbddf1576709d392c542ece74754bd8eaef49) Thanks [@5aaee9](https://github.com/5aaee9)! - 升级前端 `ghostty-web` 至 `0.4.0-next.25.g835eb27` 并改为构建期现打 `web/dist`：

  - 修复连接 `fish 4.1+` 等发起终端设备属性查询（DA1 / DA2）的 Shell 时，因 `ghostty-web@0.4.0` 未回包导致的启动阻塞等待 10 秒超时与终端兼容性告警问题；
  - 包含单次 `write()` 多条终端响应连续读取修复及滚动行 grapheme 的 WASM 内存越界修复，同步更新 Nix `npmDepsHash`；
  - 将 `web/dist` 从 Git 仓库移除并加入 `.gitignore`，统一由 Make、CI、GoReleaser、Dockerfile 与 Nix 在构建期现场打包生成。

## 0.2.0

### Minor Changes

- [`347810f`](https://github.com/Indexyz/Osmium/commit/347810ffcf9c910c8f1b4a13f073c32052af9e96) Thanks [@5aaee9](https://github.com/5aaee9)! - 新增无 Agent 直连 Zero Trust SSH 证书签发与内置本地只读 `osmium ssh-agent`：

  - **策略、SQLite 持久化与独立 `direct_ca` 签发**：主机新增 `connection_mode`（`tunnel` / `direct` / `both`）与 `ssh_address`；新增 `cert_roles` 角色/组级多主机 principal 与 TTL/扩展策略（含 SQLite `state_db` 自动迁移与管理员增量 API `GET/PUT/DELETE /api/v1/admin/cert-roles/{role_id}`）；Server 新增独立 `direct_ca` 配置段与 `POST /api/v1/direct-certs`（仅限 CLI Bearer、临时公钥一次性防重放、签发后二次复核，并支持 `none` / `static` / `client_ip` + `trusted_proxies` 可选 `source-address` 限制）及 `GET /api/v1/host-cas`。
  - **CLI 直连工作流与原生 OpenSSH 集成**：`osmium ssh` 自动识别直连/离线回退主机（支持 `--direct` 与跨平台直连，不再依赖隧道 `ProxyCommand`）；新增 `osmium cert login|sign|ensure` 与 `osmium ssh-config`（生成 `Match exec` 或 `--use-agent` + `@cert-authority` `known_hosts`，原生支持 `ssh`/`scp`/`rsync`/VS Code Remote-SSH/Ansible）。
  - **内置常驻只读 `osmium ssh-agent`**：本地 OpenSSH Agent 守护进程，临时私钥与证书仅存内存不落盘、拒绝外部 `ssh-add`/删除/锁定、到期前自动轮换全新 Ed25519 密钥续签，探测到吊销或禁用（`401`/`403`）及进程退出时立即清零内存私钥。
  - **Web UI 与模板文档**：主机列表支持 `direct` 状态筛选与展示（仅 CLI 直连主机禁用浏览器终端连接以避免 SSRF）；补充直连 `step-ca` / `sshd` 配置模板与 [docs/direct-ssh.md](docs/direct-ssh.md)。

- [`15f4513`](https://github.com/Indexyz/Osmium/commit/15f4513c144071bb150a8cad46f062d72328fdde) Thanks [@5aaee9](https://github.com/5aaee9)! - 面向 >50,000 台设备（99% 空闲）与单二进制部署架构升级（Phase 1–3）：

  - **单条 mTLS WSS + 按需 `smux v2`（`web-ssh-tunnel.v2`）**：合并旧控制/数据双连接为单条 `/agent/v1/tunnel`，通过 `wsDemux` 分帧复用 Text 控制帧、WS 原生 Ping/Pong 保活与带 `4B mux_gen` 前缀的按需 Binary `smux v2` 帧；支持 0-RTT 激活、空闲自动休眠回收与零拷贝 `WriteBuffers`，移除 `data_ticket`。
  - **256 分片 Agent Hub 与抗惊群护栏**：按 `agent_id` 256 分片加锁、单协程无锁心跳巡检、接入令牌桶限流（超限 503），以及 Agent 断连随机抖动重连与 `GetClientCertificate` mTLS 证书无重启热重载。
  - **异步批量审计、无锁争用状态与全链路游标分页**：审计写入改为有界异步队列批量落盘；消除 `sessions`/`authn` 持锁全表扫描与锁内 I/O；调大 `step-ca` HTTP 连接池；`authz` 引入倒排标签索引与预排序主机表；`/api/v1/hosts`、`/api/v1/admin/agents`、CLI 与 Web UI 全面支持游标分页与关键字/标签/状态过滤。
  - **单二进制内嵌 SQLite (WAL)、增量管理 API 与 SSH Host CA**：可选启用纯 Go `modernc.org/sqlite`（`state_db`，严格排除在 `osmium-agent` 之外）持久化主机/策略/Host CA、Web 会话、CLI 令牌与审计索引；新增主机/授权/Host CA 管理员增量 CRUD API；Web 与原生 OpenSSH 模式均支持 SSH Host CA 校验。

All notable changes to Osmium are tracked with [Changesets](https://changesets.dev/).

## 0.1.0

### Initial Release

- Web SSH 访问系统：OIDC 登录、策略驱动授权、step-ca 短期 SSH 用户证书签发、Host Key Pinning 与结构化审计（本地 JSONL 分段 + S3 兼容存储归档）。
- 主机反向隧道 Agent：mTLS 控制通道 + `smux v2` 常驻数据通道，提供面向边缘设备的独立轻量二进制 `osmium-agent`。
- 原生 OpenSSH 客户端接入（`osmium login` / `osmium hosts` / `osmium ssh`）与限时 `ssh-agent` 集成。
- Web 终端迁移至 React + TypeScript + `ghostty-web`（WASM），本地打包嵌入二进制，移除外部 CDN 依赖。
- 安全与稳定性护栏：策略级 `disabled_users`、管理员 CLI 令牌与用户集中吊销 API、未认证 pending stream 与 CA 并发签发限流、会话空闲超时、可选 `source-address` loopback 证书模板及 `/healthz` 健康检查。
