---
"osmium": patch
---

支持为 `osmium-agent` / `osmium agent` 配置自定义上游 DNS 服务器（`dns_server` 配置项、`--dns-server` 命令行参数及 NixOS 模块 `services.osmium.agent.settings.dns_server`），支持 `IP` 或 `IP:port` 格式（如策略路由场景下的本地直连 DNS `127.0.0.1:5353`）。
