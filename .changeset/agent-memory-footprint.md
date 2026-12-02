---
"osmium": patch
---

降低 Agent 与 Server 隧道数据路径的内存占用：WebSocket 帧改为流式读入可复用的环形缓冲，转发缓冲使用 `sync.Pool` 复用，不再逐帧分配；Agent 在承载会话时使用更保守的 GC 设置（可用 `GOGC` 环境变量覆盖），并在会话结束、smux 休眠后把内存归还操作系统。
