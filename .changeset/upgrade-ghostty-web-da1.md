---
"osmium": patch
---

升级前端 `ghostty-web` 至 `0.4.0-next.25.g835eb27` 并改为构建期现打 `web/dist`：

- 修复连接 `fish 4.1+` 等发起终端设备属性查询（DA1 / DA2）的 Shell 时，因 `ghostty-web@0.4.0` 未回包导致的启动阻塞等待 10 秒超时与终端兼容性告警问题；
- 包含单次 `write()` 多条终端响应连续读取修复及滚动行 grapheme 的 WASM 内存越界修复，同步更新 Nix `npmDepsHash`；
- 将 `web/dist` 从 Git 仓库移除并加入 `.gitignore`，统一由 Make、CI、GoReleaser、Dockerfile 与 Nix 在构建期现场打包生成。
