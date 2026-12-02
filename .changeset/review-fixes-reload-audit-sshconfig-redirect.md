---
"osmium": patch
---

修复仓库审查发现的四个问题：

- 策略 `SIGHUP` 重载（**行为变更**）：配置 `state_db` 后，`SIGHUP` 默认只从 `policy_file` 同步 `admins` 与 `disabled_users`，主机、授权、证书角色与 Host CA 以数据库为准；此前的全量同步会恢复已通过管理员 API 删除的授权并清除 API 新建的对象。未配置 `state_db` 时仍全量重载。持久化失败时重载整体放弃并保持当前版本，不再只在内存生效；
- 新增 `policy_file_reload: "declarative"`：`policy_file` 作为 `state_db` 之上的声明式层，在每次启动与 `SIGHUP` 时应用，文件声明的对象与数据库中经 API / Auth Key 创建的对象同时生效，从文件移除的声明会被删除。NixOS 模块在声明了 `services.osmium.server.policy` 时默认启用该模式；
- 审计 S3 上传：上传积压分段期间新打开的分段不再被当作已封口而上传并删除，避免之后的事件写入已删除文件而丢失；
- `osmium ssh-config`：生成的 `Match host <alias> exec` 改为 `Match originalhost`，别名与 `HostName` 不同时 `cert ensure`、证书文件与严格主机密钥校验配置才会生效；
- 登录后跳转：`next` 参数拒绝所有控制字符（此前制表符可绕过校验形成跨站跳转）。
