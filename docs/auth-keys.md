# Auth Key（Agent 自助注册与临时节点）

除传统的逐机预签发 mTLS 客户端证书（`client_cert` + `client_key`）外，Osmium 支持通过管理员签发的 **Auth Key**（`osm_ak_...`）让 `osmium-agent`（或 `osmium agent`）将自身注册进 Osmium 控制面，适合云上弹性扩缩容、容器/CI Runner 以及批量初始化场景。

## 架构与安全边界

```
  管理员创建 Auth Key                    osmium-agent 首次启动 / 重连自愈
  POST /api/v1/admin/auth-keys           POST /agent/v1/register (TLS + Bearer osm_ak_...)
         │                                               │
         ▼                                               ▼
  仅落盘 SHA-256(auth_key) ──▶ 校验有效期 / 吊销 / 复用属性 ──▶ 签发独立节点凭据 (osm_nt_...)
  绑定预设 policy_labels        合并主机上报 SSH Host Public Key     记录 Host.auth_key_id 溯源
  + allowed_login_users        冲突主机名自动追加随机后缀防覆盖       ▼
                                                         GET /agent/v1/tunnel (WSS + smux v2)
```

- **注册凭据与隧道凭据严格分离**：
  - **Auth Key（`osm_ak_...`）**：仅用于 `POST /agent/v1/register` 注册阶段；明文只在创建时返回一次，Server 与 SQLite 仅保存其 `SHA-256` 摘要（列表仅展示如 `osm_ak_a1b2c3` 的非敏感前缀）。
  - **Node Token（`osm_nt_...`）**：每次注册成功后为该节点独立签发的隧道凭据（Server 仅保存 `Host.Agent.TokenHash`）。因此一次性 Auth Key 用完或有期 Auth Key 自然过期，**不会中断已注册的持久节点**；单独删除/禁用某台节点也不会影响同一可复用 Auth Key 注册的其他节点。
- **策略权威与节点策略标签合并优先级**：
  - 服务端静态配置或 Auth Key 预设的 `policy_labels`（如 `env=prod`）与 `allowed_login_users`（如 `["ops", "ubuntu"]`）**始终具有最高优先级，Agent 绝不能覆盖或删除服务端锁定的标签键**。
  - Agent 可通过 `node_labels` / `node_labels_file`（或命令行 `--labels-file`）从本地文件上报节点策略标签（如 `az=ap-east-1a`、`gpu=h100`），用于合并补充未锁定的 `policy_labels`；每次建连/重连自动重读文件，从文件中移除的节点标签会在重连时同步移除。诊断信息 `reported_labels` 仍保持仅展示不参与授权。
- **防劫持与 Host Key Fail-Closed**：
  - Auth Key 注册绝不覆盖已有 `host.id`；若请求的主机名已存在，Server 在锁内自动追加随机后缀（如 `worker-01-9f2a1c`）。
  - 当 Server 未配置全局 `host_ca_public_keys` 时，Agent 注册必须携带本机 OpenSSH 主机公钥（默认自动读取 `/etc/ssh/ssh_host_{ed25519,ecdsa,rsa}_key.pub` 并进行公钥解析校验，拒绝证书冒充裸公钥），确保 Web 与原生 SSH 会话继续严格校验主机身份。
- **与现有 mTLS Agent 完全兼容**：
  - `agent_listen` 采用 `tls.VerifyClientCertIfGiven`（TLS 1.2+）：携带客户端证书的 Agent 继续走原有客户端 CA 链验签与 `client_cert_cn` 绑定；无客户端证书的 Agent 在 TLS 通道内使用 `Bearer` 凭据完成注册与建连。

## 核心属性说明

| 属性 | 字段 | 语义 |
| --- | --- | --- |
| 有效期 | `ttl` / `expires_at` | 可指定有效期（如 `24h`、`720h` 或 RFC 3339 时间戳），留空则表示**永不过期**（`expires_at` 为空） |
| 复用策略 | `reusable` | `true` 为**可复用**（多台节点共用同一密钥注册）；`false` 为**一次性**（首次成功注册后状态变为 `used`，并发重复注册严格原子拒绝） |
| 预设自带策略 | `policy_labels` + `allowed_login_users` | 注册生成的节点自动继承该组可信策略标签与允许的 Linux 登录账号，立即与现有 `Grants` 标签选择器联动生效 |
| 注册来源溯源 | `Host.auth_key_id` | 后端在内存快照与 SQLite `hosts` 表中持久记录每个节点是由哪个 Auth Key（`ak-...`）注册的，并在管理端统计各 Key 的历史使用次数（`used_count`）与当前存活节点数（`active_node_count`） |
| 临时节点（Ephemeral） | `ephemeral` | 启用后，生成的节点带 `ephemeral: true` 标记（详见下节生命周期） |

## Ephemeral Node（临时节点）生命周期

当 Auth Key 启用 `ephemeral: true`（推荐配合 `reusable: true` 使用）时：

1. **不在本地落盘 `state_file`**：Agent 收到 `ephemeral: true` 响应后仅在内存中持有当次 `node_token`，不残留磁盘状态文件。
2. **WebSocket 断开即自动清理**：一旦该节点的 `/agent/v1/tunnel` WebSocket 连接断开（包括进程退出、容器销毁或心跳超时），Server 立即从策略快照与 SQLite 数据库中自动删除该节点，并写入 `agent.ephemeral_deleted` 审计事件。（同节点连接世代快速重连取代旧世代时，旧世代清理不会误删新世代；Server 重启启动时也会自动清理上次遗留的所有 `ephemeral` 节点；若注册后 30 秒内未建立隧道也会自动回收。）
3. **下次启动/重连自动重新注册**：当该节点后续重新启动或网络恢复重连时，若检测到原节点已被删除（无本地 `node_token` 或收到 `401 Unauthorized`），`osmium-agent` 会自动读取配置的 `auth_key` / `auth_key_file` 重新调用 `POST /agent/v1/register` 完成自注册并恢复在线。

## 管理员 HTTP API

所有管理接口均要求管理员身份（`is_admin: true`），浏览器 Cookie 调用写接口强制校验 `X-CSRF-Token` 与 `Origin`。

### 1. 创建 Auth Key

`POST /api/v1/admin/auth-keys`

请求示例（可复用 + 临时节点 + 30 天过期 + 自带标签与账号）：

```json
{
  "name": "prod-k8s-workers",
  "ttl": "720h",
  "reusable": true,
  "ephemeral": true,
  "policy_labels": {
    "env": "prod",
    "role": "k8s-worker"
  },
  "allowed_login_users": ["ops", "ubuntu"]
}
```

> 若不传 `ttl` 与 `expires_at`，则创建**永不过期**的 Auth Key。

响应示例（`201 Created`，`key` 明文仅此一次返回）：

```json
{
  "auth_key": {
    "id": "ak-7f3a9c12e4b08d11",
    "name": "prod-k8s-workers",
    "key_prefix": "osm_ak_9d4e1f",
    "created_by": "u-admin",
    "created_at": "2026-12-01T10:00:00Z",
    "expires_at": "2026-12-31T10:00:00Z",
    "reusable": true,
    "ephemeral": true,
    "policy_labels": {"env": "prod", "role": "k8s-worker"},
    "allowed_login_users": ["ops", "ubuntu"],
    "revoked": false,
    "used_count": 0,
    "status": "active",
    "active_node_count": 0
  },
  "key": "osm_ak_EXAMPLE_PLACEHOLDER_DO_NOT_USE"
}
```

### 2. 列出 Auth Keys

`GET /api/v1/admin/auth-keys`

返回所有 Auth Key 元数据、计算后的当前状态（`active` / `used` / `expired` / `revoked`）、累计注册次数 `used_count` 与当前存活关联节点数 `active_node_count`（绝不包含明文密钥或哈希）。

### 3. 吊销、删除与 7 天自动清理

- `POST /api/v1/admin/auth-keys/{key_id}/revoke`：立即禁止使用该 Auth Key 注册新节点（或阻止已断开的临时节点再次自注册），同时保留短期记录供节点归属溯源与审计查询。
- **7 天自动清理机制**：处于失效状态的密钥——包括 **已吊销（`revoked`）**、**一次性已被用完（`used`）** 以及 **已过有效期（`expired`）** 的 Auth Key——会在进入失效状态满 **7 天** 后由服务端自动清理删除（API 响应中的 `cleanup_at` 字段指示预计自动清理时间）；管理员也可随时调用 `DELETE /api/v1/admin/auth-keys/{key_id}` 立即手动删除（已注册持久节点上的 `auth_key_id` 字段仍保留历史 ID，其独立隧道凭据不受影响）。

### 4. 主机列表中的注册来源字段

`GET /api/v1/hosts` 返回的每个节点条目包含可选字段：
- `auth_key_id`：注册该节点的 Auth Key ID（如 `"ak-7f3a9c12e4b08d11"`；静态配置节点为空）
- `ephemeral`：是否为断开即删的临时节点
- `registered_at`：节点自助注册时间（RFC 3339）

## Agent 配置与文件读取

参见 [examples/agent-authkey.example.json](../examples/agent-authkey.example.json)。推荐通过权限为 `0600` 的独立运行时文件挂载凭据与动态节点标签：

```json
{
  "server_url": "wss://ssh.example.com:8443",
  "server_ca": "/etc/osmium-agent/agent-ca.crt",
  "server_name": "ssh.example.com",
  "token_file": "/etc/osmium-agent/token",
  "state_file": "/var/lib/osmium-agent/state.json",
  "node_labels_file": "/etc/osmium-agent/labels",
  "ssh_host_key_files": [
    "/etc/ssh/ssh_host_ed25519_key.pub"
  ],
  "ssh_target": "127.0.0.1:22",
  "reported_labels": {"os": "linux"}
}
```

也可以直接通过 `osmium-agent`（或 `osmium agent`）命令行参数指定或覆盖文件配置：

```sh
osmium-agent -c /etc/osmium-agent/agent.json \
  --token-file /run/secrets/osmium-token \
  --labels-file /run/osmium-agent/labels
```

- **通用 `token_file`（兼容 `auth_key_file`）**：每次建连/重连自动读取并根据前缀识别 `osm_ak_...`（Auth Key 自助注册）或 `osm_nt_...`（预置节点隧道凭据）。
- **持久节点（`ephemeral: false`）**：首次启动使用 `osm_ak_...` 注册后，会将分配的 `host_id`、`agent_id` 与 `node_token` 原子写入 `state_file`（权限 `0600`）。后续重启直接复用 `state_file` 建连，即使使用的是一次性 Auth Key 或后续移除了初始注册文件也能正常重连。
- **临时节点（`ephemeral: true`）**：保持 `token_file`（或 `auth_key_file`）指向一枚**可复用** Auth Key；节点每次断线被 Server 自动清理后，重新连接或重启时会自动重读该文件重新注册。
- **节点策略标签文件（`node_labels_file` / `--labels-file`）**：自动兼容 JSON 对象（`{"az":"ap-east-1a","gpu":"h100"}`）与按行 `key=value` 格式（忽略空行与 `#` 注释，支持单双引号与 Kubernetes Downward API 挂载格式），每次建连/重连重读最新文件内容，并在不覆盖服务端/Auth Key 锁定标签的前提下同步到节点的 `policy_labels`。
