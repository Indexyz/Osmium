---
"osmium": patch
---

优化 CLI 浏览器授权与回环页面视觉体验，并在 Web 端隐藏纯直连主机：

- 重构 `GET /auth/cli` 为与 Web 终端一致的深色零信任安全核验卡片（展示授权身份、内部 User ID、OIDC Issuer、`127.0.0.1` 回环回调端口、PKCE S256 绑定状态与 Bearer 有效期），同时统一 `400`/`401` 异常页与 `osmium login` 本机 `/callback` 页面的深色样式；
- 在服务端分页查询（Web 会话默认 / `GET /api/v1/hosts?mode=tunnel`）与前端主机目录中剔除纯 `direct` 主机，并将 Agent 离线的双模（`both`）主机在 Web 视角归一为 `offline` 状态且不向浏览器暴露 `ssh_address`（CLI 的 Bearer 视图保持不变）。
