# Nix Flake 与 NixOS 模块

本仓库使用 [`flake-parts`](https://flake.parts/)（纯原生拆分，无额外第三方插件）提供可复现的软件包构建、开发环境与声明式 NixOS 模块。

## 1. Flake 输出与目录结构

| 输出 | 说明 |
| --- | --- |
| `packages.<system>.default` / `osmium` | 完整 `osmium` 静态单二进制（内嵌从源码构建的 `osmium-web` 前端，附带 `bash`/`zsh`/`fish` 自动补全） |
| `packages.<system>.osmium-agent` | 面向边缘/受限主机的轻量独立 `osmium-agent` 静态二进制（不含前端、cobra、SQLite、OIDC 依赖） |
| `packages.<system>.osmium-web` | React + TypeScript + `ghostty-web`（WASM）前端静态产物（构建期自动运行 Vitest） |
| `nixosModules.default` | 聚合导入 `server`、`agent`、`openssh` 三个 NixOS 模块 |
| `nixosModules.server` | `services.osmium.server`：Osmium 服务端模块 |
| `nixosModules.agent` | `services.osmium.agent`：反向隧道主机 Agent 模块 |
| `nixosModules.openssh` | `services.osmium.openssh`：目标主机 `sshd` 用户证书 CA 与 `AuthorizedPrincipals` 集成模块 |
| `overlays.default` | 将本仓库的 `osmium`、`osmium-agent`、`osmium-web` 注入 `pkgs` |
| `devShells.<system>.default` | 包含 Go、Node.js、`step-ca`、`step-cli`、`rustfs`、`openssh`、`goreleaser` 的完整开发与联调环境 |
| `formatter.<system>` | `nixfmt`（RFC 166 格式） |

> **注意 `nixpkgs` 同名包冲突**：上游 `nixpkgs` 已存在一个无关的同名 unfree 包 `pkgs.osmium`。本仓库的 `nixosModules` 默认直接引用本 Flake 锁定的 `packages.<system>.osmium` / `osmium-agent`，无需设置 `allowUnfree` 也不强依赖 `overlays.default`。若希望在 `environment.systemPackages` 中使用 `pkgs.osmium`，请显式叠加 `inputs.osmium.overlays.default` 或直接使用 `inputs.osmium.packages.${pkgs.stdenv.hostPlatform.system}.osmium`。

代码组织在 `flake.nix` 与 `nix/` 目录下：

- `nix/packages/common.nix`：统一读取 `package.json` 版本号，并集中维护 `npmDepsHash`、`vendorHash` 与 Go 源码 `fileset`。
- `nix/packages/{osmium-web,osmium,osmium-agent}.nix`：按 `lib.fileset` 最小源码边界隔离，修改文档或 Nix 模块不会触发前后端重编译。
- `nix/modules/{server,agent,openssh,default}.nix`：NixOS 模块实现。
- `nix/checks.nix`：`nix flake check` 检查项（含全量短测、`osmium-agent` 体积与符号零膨胀校验、NixOS 正负向断言、Go `LoadServer`/`LoadAgent`/`LoadFile` 配置解析校验，以及真实 `sshd -t` / `sshd -T` 生效配置检查）。

## 2. 在系统 Flake 中引入

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    osmium = {
      url = "github:Indexyz/Osmium";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, osmium, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        osmium.nixosModules.default # 或按需引入 osmium.nixosModules.{server,agent,openssh}
        ./configuration.nix
      ];
    };
  };
}
```

客户端机器只需安装 CLI / 本地只读 `osmium ssh-agent` 二进制时：

```nix
environment.systemPackages = [
  inputs.osmium.packages.${pkgs.stdenv.hostPlatform.system}.osmium
];
```

## 3. 部署场景示例

### 场景 A：Osmium Server（`services.osmium.server`）

Server 的所有私钥与凭据均通过运行时文件路径读取（`*_file` / `*_key` / `*_cert`），生成的 `osmium-server.json` 可安全存放在 `/nix/store` 中而不泄露任何密钥（若私钥路径误指向 `/nix/store`，模块会在构建期发出 NixOS warning）。

```nix
{ config, ... }:
{
  services.osmium.server = {
    enable = true;
    openAgentFirewall = true;    # 自动放行 agent_listen 端口（8443）
    enableSysctlTuning = true;   # 可选：50,000+ 设备内核监听队列调优

    # 方式 1：通过 systemd LoadCredential 挂载密钥到 /run/credentials/osmium-server.service/<name>
    # 方式 2：也可直接引用 sops-nix / agenix 路径并配合 user / extraGroups 授权读取
    credentials = {
      "oidc-secret" = config.sops.secrets."osmium/oidc-client-secret".path;
      "ca-jwk" = config.sops.secrets."osmium/web-ssh.jwk".path;
      "ca-pass" = config.sops.secrets."osmium/web-ssh.password".path;
      "agent-tls.key" = config.sops.secrets."osmium/agent-listener.key".path;
    };

    # 声明式策略：写入 /etc/osmium/policy.json，nixos-rebuild switch 仅变更策略时自动触发
    # SIGHUP (ExecReload) 热重载，不会重启进程或中断在线 Agent / 活跃 SSH 会话
    # 默认启用 state_db 时，声明了 policy 即自动设 settings.policy_file_reload = "declarative"：
    # 这里声明的 hosts / grants / cert_roles / host_ca_public_keys 在每次启动与重载时生效，
    # 从这里删掉的条目会被移除；通过管理员 API 创建或 Auth Key 自助注册的对象同时保持生效。
    # 对同一 ID 以这里的声明为准。
    policy = {
      scope = "prod";
      admins = [ { group = "ssh-admins"; } ];
      host_ca_public_keys = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... prod-host-ca"
      ];
      hosts = [
        {
          id = "web-01";
          display_name = "prod-web-01";
          connection_mode = "tunnel";
          policy_labels = { env = "prod"; role = "web"; };
          allowed_login_users = [ "ops" ];
          agent = { id = "web-01"; client_cert_cn = "web-01"; };
        }
      ];
      grants = [
        {
          id = "ops-prod";
          subjects = [ { group = "ops"; } ];
          hosts.labels.env = "prod";
          logins = [ "ops" ];
        }
      ];
    };

    settings = {
      listen = "127.0.0.1:8080"; # 若直接监听 :443，模块会自动授予 CAP_NET_BIND_SERVICE
      public_url = "https://ssh.example.com";
      # state_db 默认启用在 /var/lib/osmium/osmium.db；如需纯文件模式可设 state_db = null;

      agent_listen = ":8443";
      agent_tls_cert = "/etc/osmium/pki/server.crt";
      agent_tls_key = "/run/credentials/osmium-server.service/agent-tls.key";
      agent_client_ca = "/etc/osmium/pki/agent-ca.crt";

      oidc = {
        issuer = "https://idp.example.com";
        client_id = "osmium";
        client_secret_file = "/run/credentials/osmium-server.service/oidc-secret";
        redirect_url = "https://ssh.example.com/auth/callback";
        scopes = [ "openid" "profile" "email" "groups" ];
        groups_claim = "groups";
      };

      ca = {
        url = "https://ca.internal:9000";
        root_ca_file = "/etc/osmium/pki/step-root.pem";
        provisioner_name = "web-ssh";
        jwk_file = "/run/credentials/osmium-server.service/ca-jwk";
        jwk_password_file = "/run/credentials/osmium-server.service/ca-pass";
        user_ca_public_key_file = "/etc/osmium/pki/user_ca.pub";
        required_source_address = "127.0.0.1/32,::1/128";
      };
    };
  };
}
```

### 场景 B：NAT / 内网隧道目标主机（`services.osmium.agent` + `services.osmium.openssh`）

`services.osmium.openssh` 直接对接 NixOS 原生的 `users.users.<name>.openssh.authorizedPrincipals`（生成 `/etc/ssh/authorized_principals.d/%u`），**不会关闭密码登录、root 策略或覆盖用户已有的应急 `authorizedKeys`**。

```nix
{ config, ... }:
{
  users.users.ops = {
    isNormalUser = true;
    openssh.authorizedKeys.keys = [
      # 保留带外应急公钥，与 Osmium 证书互不冲突
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... breakglass-key"
    ];
  };

  services.osmium = {
    openssh = {
      enable = true;
      scope = "prod";
      hostId = "web-01"; # 默认取 networking.hostName
      userCaPublicKeys = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... osmium-user-ca"
      ];
      # 自动为 ops 注入精确主机绑定 principal：tenant:prod:host:web-01:login:ops
      allowedUsers = [ "ops" ];
      # 可选：配置由 Host CA 签发的主机证书
      # hostCertificates = [ "/etc/ssh/ssh_host_ed25519_key-cert.pub" ];
    };

    agent = {
      enable = true;
      goMemLimit = "24MiB"; # 可选：低内存边缘节点建议开启
      extraGroups = [ "keys" ];

      settings = {
        server_url = "wss://ssh.example.com:8443";
        server_ca = "/etc/osmium-agent/agent-ca.crt";
        # 可选：指定用于解析 server_url 的自定义 DNS 服务器（IP 或 IP:port）
        # dns_server = "127.0.0.1:5353";
        # 直接使用运行时文件路径（而非 LoadCredential）可保留 osmium-agent 基于 mtime 的零重启证书热重载；
        # 若使用 Auth Key 或预置 Node Token 接入，可改设 token_file = config.sops.secrets."osmium-agent/token".path;
        client_cert = config.sops.secrets."osmium-agent/client.crt".path;
        client_key = config.sops.secrets."osmium-agent/client.key".path;
        # 可选：从运行时文件（兼容 JSON 与 key=value，重连自动重读）加载节点策略标签
        # node_labels_file = "/run/osmium-agent/labels";
        # ssh_target 默认自动跟随 services.openssh.ports 首端口（如 "127.0.0.1:22"）
        reported_labels = {
          os = "nixos";
          az = "ap-east-1a";
        };
      };
    };
  };
}
```

### 场景 C：无 Agent 直连目标主机（仅启用 `services.osmium.openssh`）

对于网络直达、无需运行 `osmium-agent` 的普通 NixOS 服务器（配合 `direct_ca` 与 `osmium ssh` / `osmium ssh-agent`）：

```nix
{
  users.users.ops.isNormalUser = true;

  services.osmium.openssh = {
    enable = true;
    scope = "prod";
    hostId = "edge-db-01";
    userCaPublicKeys = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... osmium-user-ca"
    ];
    allowedUsers = [ "ops" ]; # 允许单主机短期直连证书（osmium ssh / cert sign）
    rolePrincipals = {
      ops = [ "role:prod-ops" ]; # 同时允许角色级证书（osmium ssh-agent / cert login）
    };
    hostCertificates = [ "/etc/ssh/ssh_host_ed25519_key-cert.pub" ];
  };
}
```

## 4. 本地构建、开发环境与校验

```sh
nix build .#osmium          # 构建 Server + CLI（含内嵌前端与 shell 补全）
nix build .#osmium-agent    # 构建独立轻量 Agent
nix build .#osmium-web      # 仅构建前端静态资源并运行 Vitest
nix develop                 # 进入含 Go、Node、step-ca、rustfs、openssh 的开发 shell
nix fmt -- flake.nix nix    # 使用 nixfmt 格式化 Nix 代码
nix flake check -L          # 运行全部构建、单测、Agent 体积/依赖约束与 NixOS 模块/sshd 校验
```

### 升级依赖后更新哈希

前后端锁定哈希集中存放在 [`nix/packages/common.nix`](../nix/packages/common.nix)：

1. 更新 `web/package-lock.json` 后：运行 `nix run nixpkgs#prefetch-npm-deps -- web/package-lock.json`，填入 `npmDepsHash`。
2. 更新 `go.mod` / `go.sum` 后：将 `vendorHash` 临时设为 `lib.fakeHash`（或全 `A` 占位），运行 `nix build .#osmium.goModules` 获取新的 SHA-256 SRI 值并填回 `vendorHash`。
