import { useCallback, useEffect, useState, type FormEvent } from "react";

import {
  deleteAdminCertRole,
  fetchAdminAudit,
  fetchAdminCertRoles,
  fetchHostCAs,
  setAdminHostCAs,
  upsertAdminCertRole,
  type AuditEvent,
  type CertRoleItem,
  type MeResponse,
} from "../api";
import { PlusIcon, RefreshIcon, SearchIcon } from "./Icons";
import type { ThemeMode } from "./LoginView";

export function WorkspaceSettingsView({ me }: { me: MeResponse }) {
  const [hostCAs, setHostCAs] = useState<string[]>([]);

  useEffect(() => {
    void fetchHostCAs()
      .then(setHostCAs)
      .catch(() => undefined);
  }, []);

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">工作区概览</h1>
          <p className="page-heading__desc">
            查看当前 Osmium 服务端的策略作用域、版本修订及主机信任基线。
          </p>
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">策略与安全基线</span>
        </div>
        <div className="coss-frame__panel coss-frame__body">
          <div className="kv-grid">
            <span className="kv-label">策略作用域 (Scope)</span>
            <span className="kv-value cell-mono">{me.scope || "default"}</span>

            <span className="kv-label">当前策略修订号</span>
            <span className="kv-value cell-mono">#{me.policy_revision ?? 1}</span>

            <span className="kv-label">隧道架构</span>
            <span className="kv-value">单条 mTLS WSS + 按需唤醒 smux v2 反向字节流转发</span>

            <span className="kv-label">Web 终端签发窗口</span>
            <span className="kv-value">每连接独立临时密钥 · 约 60 秒短期 SSH 用户证书（过期不断连）</span>
          </div>
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">当前受信 SSH Host CA 公钥 ({hostCAs.length})</span>
          <span className="cell-mono">GET /api/v1/host-cas</span>
        </div>
        <div className="coss-frame__panel coss-frame__body">
          {hostCAs.length === 0 ? (
            <span className="cell-mono">暂未配置全局 SSH Host CA 公钥（仅使用单机固定 Host Key 校验）。</span>
          ) : (
            <div className="code-snippet">{hostCAs.join("\n")}</div>
          )}
        </div>
      </div>
    </section>
  );
}

export function AppearanceSettingsView({
  theme,
  onChangeTheme,
}: {
  theme: ThemeMode;
  onChangeTheme(next: ThemeMode): void;
}) {
  const options: Array<{ id: ThemeMode; title: string; desc: string }> = [
    {
      id: "light",
      title: "浅色模式 (coss Light)",
      desc: "清爽高对比度浅色界面，适合日常设备检索、授权与审计管理。",
    },
    {
      id: "dark",
      title: "深色模式 (coss Dark)",
      desc: "低眩光深色控制台，与 Ghostty Web SSH 终端无缝衔接。",
    },
    {
      id: "system",
      title: "跟随系统 (System)",
      desc: "自动跟随操作系统 prefers-color-scheme 明暗偏好切换。",
    },
  ];

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">外观与主题</h1>
          <p className="page-heading__desc">
            自定义控制台配色模式，设置会自动保存在当前浏览器本地。
          </p>
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">界面配色方案</span>
        </div>
        <div className="coss-frame__panel coss-frame__body">
          <div className="theme-cards" role="radiogroup" aria-label="界面主题">
            {options.map((opt) => (
              <button
                key={opt.id}
                type="button"
                role="radio"
                aria-checked={theme === opt.id}
                className={`theme-card ${theme === opt.id ? "theme-card--active" : ""}`}
                onClick={() => onChangeTheme(opt.id)}
              >
                <span className="theme-card__title">{opt.title}</span>
                <span className="theme-card__desc">{opt.desc}</span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}

export function AccountSettingsView({ me }: { me: MeResponse }) {
  const origin = typeof window !== "undefined" ? window.location.origin : "https://ssh.example.com";
  return (
    <section>
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">当前登录账号</h1>
          <p className="page-heading__desc">
            由组织 OIDC (issuer, subject) 映射的稳定内部身份与本机 CLI 接入方式。
          </p>
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">身份信息 (/api/v1/me)</span>
        </div>
        <div className="coss-frame__panel coss-frame__body">
          <div className="kv-grid">
            <span className="kv-label">显示名称</span>
            <span className="kv-value">{me.user.display_name || "—"}</span>

            <span className="kv-label">内部 User ID</span>
            <span className="kv-value cell-mono">{me.user.id}</span>

            <span className="kv-label">OIDC 发行方 (Issuer)</span>
            <span className="kv-value cell-mono">{me.user.issuer}</span>

            <span className="kv-label">OIDC Subject</span>
            <span className="kv-value cell-mono">{me.user.subject}</span>

            <span className="kv-label">控制台角色</span>
            <span className="kv-value">{me.is_admin ? "管理员 (Admin)" : "普通成员"}</span>

            <span className="kv-label">所属用户组 (Groups)</span>
            <div className="kv-value chip-list">
              {(me.user.groups ?? []).length > 0 ? (
                (me.user.groups ?? []).map((g) => (
                  <span className="coss-chip" key={g}>
                    {g}
                  </span>
                ))
              ) : (
                <span className="cell-mono">—</span>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">本机命令行客户端 (osmium CLI) 快速接入</span>
        </div>
        <div className="coss-frame__panel coss-frame__body">
          <div className="code-snippet">{`# 1. 通过浏览器 PKCE 授权登录本机 CLI\nosmium login --server ${origin}\n\n# 2. 通过 Agent 隧道连接受管主机\nosmium ssh <login>@<host-id>\n\n# 3. 启动本地内存只读 ssh-agent（用于无 Agent 直连角色证书）\nosmium ssh-agent --ttl 4h`}</div>
        </div>
      </div>
    </section>
  );
}

export function SecuritySettingsView({ csrfToken }: { csrfToken: string }) {
  const [hostCAs, setHostCAs] = useState<string[]>([]);
  const [roles, setRoles] = useState<CertRoleItem[]>([]);
  const [auditItems, setAuditItems] = useState<AuditEvent[]>([]);
  const [auditQuery, setAuditQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [editingCA, setEditingCA] = useState(false);
  const [caDraft, setCaDraft] = useState("");

  const [showAddRole, setShowAddRole] = useState(false);
  const [roleId, setRoleId] = useState("");
  const [roleGroup, setRoleGroup] = useState("ops");
  const [rolePrincipals, setRolePrincipals] = useState("role:prod-ops");
  const [roleMaxTTL, setRoleMaxTTL] = useState("4h");

  const loadAll = useCallback(async (q = "") => {
    setLoading(true);
    setError(null);
    try {
      const [cas, rList, aPage] = await Promise.all([
        fetchHostCAs(),
        fetchAdminCertRoles(),
        fetchAdminAudit({ query: q }),
      ]);
      setHostCAs(cas);
      setCaDraft(cas.join("\n"));
      setRoles(rList);
      setAuditItems(aPage.items);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "加载安全设置失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll("");
  }, [loadAll]);

  const handleSaveHostCAs = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const keys = caDraft
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await setAdminHostCAs(keys, csrfToken);
      setHostCAs(res.host_ca_public_keys);
      setEditingCA(false);
      setNotice("SSH Host CA 信任根公钥已更新。");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "更新 Host CA 失败");
    }
  };

  const handleSaveRole = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const principals = rolePrincipals
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await upsertAdminCertRole(
        roleId.trim(),
        {
          subjects: [{ group: roleGroup.trim() }],
          principals,
          max_ttl: roleMaxTTL.trim() || "4h",
          extensions: ["permit-pty", "permit-user-rc", "permit-port-forwarding"],
        },
        csrfToken
      );
      setShowAddRole(false);
      setRoleId("");
      setNotice("直连证书角色已保存。");
      await loadAll(auditQuery);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "保存直连角色失败");
    }
  };

  const handleDeleteRole = async (id: string) => {
    setError(null);
    try {
      await deleteAdminCertRole(id, csrfToken);
      setNotice(`已删除直连角色 ${id}。`);
      await loadAll(auditQuery);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "删除直连角色失败");
    }
  };

  return (
    <section>
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">访问与安全设置</h1>
          <p className="page-heading__desc">
            管理全局受信 SSH Host CA 公钥、无 Agent 直连证书角色（Cert Roles）与安全审计日志检索。
          </p>
        </div>
        <button
          type="button"
          className="coss-btn"
          disabled={loading}
          onClick={() => void loadAll(auditQuery)}
        >
          <RefreshIcon />
          刷新
        </button>
      </div>

      {error ? (
        <div className="banner banner--error" role="alert">
          {error}
        </div>
      ) : null}
      {notice ? (
        <div className="banner banner--ok" role="status">
          {notice}
        </div>
      ) : null}

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">SSH Host CA 信任根公钥 (host_ca_public_keys)</span>
          <button
            type="button"
            className="coss-btn coss-btn--sm"
            onClick={() => setEditingCA((v) => !v)}
          >
            {editingCA ? "取消编辑" : "更新 Host CA"}
          </button>
        </div>
        <div className="coss-frame__panel coss-frame__body">
          {editingCA ? (
            <form onSubmit={(e) => void handleSaveHostCAs(e)}>
              <textarea
                className="coss-textarea"
                placeholder="每行一条 ssh-ed25519 / ecdsa-sha2-nistp256 公钥…"
                value={caDraft}
                onChange={(e) => setCaDraft(e.target.value)}
              />
              <div className="dialog-actions" style={{ marginTop: "10px" }}>
                <button type="submit" className="coss-btn coss-btn--primary coss-btn--sm">
                  保存 Host CA
                </button>
              </div>
            </form>
          ) : hostCAs.length === 0 ? (
            <span className="cell-mono">当前未配置 SSH Host CA 公钥。</span>
          ) : (
            <div className="code-snippet">{hostCAs.join("\n")}</div>
          )}
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">无 Agent 直连证书角色 (Cert Roles · {roles.length})</span>
          <button
            type="button"
            className="coss-btn coss-btn--primary coss-btn--sm"
            onClick={() => setShowAddRole(true)}
          >
            <PlusIcon />
            新增角色
          </button>
        </div>
        <div className="coss-frame__panel">
          {roles.length === 0 ? (
            <div className="empty-box">
              暂未配置直连角色。配置角色与 Host CA 后，目标机器只需设置 AuthorizedPrincipalsFile 即可免登记直连。
            </div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>角色 ID</th>
                  <th>签发 Principals</th>
                  <th>最大有效期</th>
                  <th>允许扩展</th>
                  <th className="coss-table__right">操作</th>
                </tr>
              </thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r.id}>
                    <td className="cell-title">{r.id}</td>
                    <td className="cell-mono">{r.principals.join(", ")}</td>
                    <td className="cell-mono">{r.max_ttl || "4h"}</td>
                    <td>
                      <div className="chip-list">
                        {(r.extensions ?? []).map((ext) => (
                          <span className="coss-chip" key={ext}>
                            {ext}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="coss-table__right">
                      <button
                        type="button"
                        className="coss-btn coss-btn--danger coss-btn--sm"
                        onClick={() => void handleDeleteRole(r.id)}
                      >
                        删除
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="coss-frame">
        <form
          className="coss-frame__header"
          onSubmit={(e) => {
            e.preventDefault();
            void loadAll(auditQuery);
          }}
        >
          <span className="coss-frame__title">近期安全审计事件 (/api/v1/admin/audit)</span>
          <label className="search-box" style={{ maxWidth: "300px", height: "28px" }}>
            <SearchIcon />
            <input
              value={auditQuery}
              onChange={(e) => setAuditQuery(e.target.value)}
              placeholder="按 action / user / s-id 检索…"
            />
          </label>
        </form>
        <div className="coss-frame__panel">
          {auditItems.length === 0 ? (
            <div className="empty-box">过去 24 小时暂无匹配的审计记录。</div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>时间</th>
                  <th>事件 (Action)</th>
                  <th>操作者</th>
                  <th>目标</th>
                  <th>结果</th>
                </tr>
              </thead>
              <tbody>
                {auditItems.map((ev) => (
                  <tr key={ev.id}>
                    <td className="cell-mono">
                      {new Date(ev.time).toLocaleTimeString("zh-CN", { hour12: false })}
                    </td>
                    <td className="cell-mono">{ev.action}</td>
                    <td>{ev.user || ev.actor || "—"}</td>
                    <td className="cell-mono">{ev.target || ev.session_id || "—"}</td>
                    <td>
                      <span
                        className={`coss-badge coss-badge--${ev.result === "ok" ? "ok" : "bad"}`}
                      >
                        {ev.reason ? `${ev.result}: ${ev.reason}` : ev.result}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showAddRole ? (
        <div className="dialog-backdrop" role="dialog" aria-modal="true" aria-label="新增直连角色">
          <div className="dialog-card">
            <h2 className="dialog-title">新增无 Agent 直连角色 (Cert Role)</h2>
            <p className="dialog-desc">
              客户端通过 osmium ssh-agent 或 osmium cert login 按角色申请短期多主机证书。
            </p>
            <form onSubmit={(e) => void handleSaveRole(e)}>
              <div className="form-field">
                <label htmlFor="role-id">角色 ID</label>
                <input
                  id="role-id"
                  className="coss-input"
                  required
                  placeholder="例如 prod-ops-direct"
                  value={roleId}
                  onChange={(e) => setRoleId(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="role-group">授权 OIDC 用户组</label>
                <input
                  id="role-group"
                  className="coss-input"
                  required
                  value={roleGroup}
                  onChange={(e) => setRoleGroup(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="role-principals">签发 Principals（逗号分隔，对应目标机 AuthorizedPrincipalsFile）</label>
                <input
                  id="role-principals"
                  className="coss-input"
                  required
                  value={rolePrincipals}
                  onChange={(e) => setRolePrincipals(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="role-ttl">最大有效期 (max_ttl)</label>
                <input
                  id="role-ttl"
                  className="coss-input"
                  required
                  value={roleMaxTTL}
                  onChange={(e) => setRoleMaxTTL(e.target.value)}
                />
              </div>
              <div className="dialog-actions">
                <button type="button" className="coss-btn" onClick={() => setShowAddRole(false)}>
                  取消
                </button>
                <button type="submit" className="coss-btn coss-btn--primary">
                  保存角色
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </section>
  );
}
