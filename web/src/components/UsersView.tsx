import { useCallback, useEffect, useState, type FormEvent } from "react";

import {
  deleteAdminGrant,
  fetchAdminCLITokens,
  fetchAdminGrants,
  revokeAdminCLIToken,
  revokeAdminUser,
  upsertAdminGrant,
  type CLITokenInfo,
  type GrantItem,
  type SubjectSelector,
} from "../api";
import { PlusIcon, RefreshIcon } from "./Icons";

interface Props {
  csrfToken: string;
}

function formatSubject(s: SubjectSelector): string {
  if (s.group) return `group:${s.group}`;
  if (s.user_id) return `user:${s.user_id}`;
  if (s.issuer && s.subject) return `${s.issuer}#${s.subject}`;
  return s.subject ?? "unknown";
}

function parseKeyValueLabels(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const t of raw.trim().split(/\s+/).filter(Boolean)) {
    const eq = t.indexOf("=");
    if (eq > 0 && eq < t.length - 1) {
      out[t.slice(0, eq)] = t.slice(eq + 1);
    }
  }
  return out;
}

function formatTime(iso?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  if (d.getUTCFullYear() <= 1971) return "尚未使用";
  return d.toLocaleString("zh-CN", { hour12: false });
}

export default function UsersView({ csrfToken }: Props) {
  const [grants, setGrants] = useState<GrantItem[]>([]);
  const [tokens, setTokens] = useState<CLITokenInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [showAddGrant, setShowAddGrant] = useState(false);
  const [grantId, setGrantId] = useState("");
  const [subjectType, setSubjectType] = useState<"group" | "user_id">("group");
  const [subjectVal, setSubjectVal] = useState("");
  const [hostLabelsRaw, setHostLabelsRaw] = useState("env=prod");
  const [hostIdsRaw, setHostIdsRaw] = useState("");
  const [loginsRaw, setLoginsRaw] = useState("ops");

  const [showRevokeUser, setShowRevokeUser] = useState(false);
  const [revokeUserId, setRevokeUserId] = useState("");

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [gRes, tRes] = await Promise.all([fetchAdminGrants(), fetchAdminCLITokens()]);
      setGrants(gRes.items);
      setTokens(tRes);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "加载授权与凭证信息失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveGrant = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    try {
      const subj: SubjectSelector =
        subjectType === "group" ? { group: subjectVal.trim() } : { user_id: subjectVal.trim() };
      const ids = hostIdsRaw
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const labels = parseKeyValueLabels(hostLabelsRaw);
      const logins = loginsRaw
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      await upsertAdminGrant(
        grantId.trim(),
        {
          subjects: [subj],
          hosts: {
            ids: ids.length > 0 ? ids : undefined,
            labels: Object.keys(labels).length > 0 ? labels : undefined,
          },
          logins,
        },
        csrfToken
      );
      setShowAddGrant(false);
      setGrantId("");
      setSubjectVal("");
      setNotice("授权规则已保存并即时生效。");
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "保存授权规则失败");
    }
  };

  const handleDeleteGrant = async (id: string) => {
    setError(null);
    try {
      await deleteAdminGrant(id, csrfToken);
      setNotice(`已删除授权规则 ${id}。`);
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "删除授权规则失败");
    }
  };

  const handleRevokeToken = async (id: string) => {
    setError(null);
    try {
      await revokeAdminCLIToken(id, csrfToken);
      setNotice(`已吊销 CLI 凭证 ${id}。`);
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "吊销 CLI 凭证失败");
    }
  };

  const handleRevokeWholeUser = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await revokeAdminUser(revokeUserId.trim(), csrfToken);
      setShowRevokeUser(false);
      setRevokeUserId("");
      setNotice(
        `已吊销用户 ${res.user_id}（清除 Web 会话 ${res.revoked_web_sessions} 个、CLI 令牌 ${res.revoked_cli_tokens} 个、断开活跃 SSH 会话 ${res.closed_sessions} 条）。`
      );
      await loadAll();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "吊销用户失败");
    }
  };

  return (
    <section className="users-view">
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">用户授权与 CLI 凭证</h1>
          <p className="page-heading__desc">
            动态调整主机访问策略即时生效，无需重启目标主机 sshd；吊销用户将同步关闭其活跃隧道与登录态。
          </p>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
          <button type="button" className="coss-btn" disabled={loading} onClick={() => void loadAll()}>
            <RefreshIcon />
            刷新
          </button>
          <button
            type="button"
            className="coss-btn coss-btn--danger"
            onClick={() => setShowRevokeUser(true)}
          >
            一键吊销指定用户
          </button>
          <button
            type="button"
            className="coss-btn coss-btn--primary"
            onClick={() => setShowAddGrant(true)}
          >
            <PlusIcon />
            新增授权规则
          </button>
        </div>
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
          <span className="coss-frame__title">主机访问授权规则 (Grants · {grants.length})</span>
          <span className="cell-mono">GET / PUT / DELETE /api/v1/admin/grants</span>
        </div>
        <div className="coss-frame__panel">
          {!loading && grants.length === 0 ? (
            <div className="empty-box">当前暂无主机访问授权规则。</div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>规则 ID</th>
                  <th>授权主体 (Subjects)</th>
                  <th>匹配设备选择器</th>
                  <th>允许 Linux 账号</th>
                  <th className="coss-table__right">操作</th>
                </tr>
              </thead>
              <tbody>
                {grants.map((g) => {
                  const hostChips = [
                    ...(g.hosts.ids ?? []).map((id) => `id:${id}`),
                    ...Object.entries(g.hosts.labels ?? {}).map(([k, v]) => `${k}=${v}`),
                  ];
                  return (
                    <tr key={g.id}>
                      <td className="cell-title">{g.id}</td>
                      <td>
                        <div className="chip-list">
                          {g.subjects.map((s, idx) => (
                            <span className="coss-chip" key={idx}>
                              {formatSubject(s)}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td>
                        <div className="chip-list">
                          {hostChips.length > 0 ? (
                            hostChips.map((c) => (
                              <span className="coss-chip" key={c}>
                                {c}
                              </span>
                            ))
                          ) : (
                            <span className="cell-mono">全部设备</span>
                          )}
                        </div>
                      </td>
                      <td className="cell-mono">{g.logins.join(", ")}</td>
                      <td className="coss-table__right">
                        <button
                          type="button"
                          className="coss-btn coss-btn--danger coss-btn--sm"
                          onClick={() => void handleDeleteGrant(g.id)}
                        >
                          删除
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">
            活跃 CLI Bearer 凭证（仅展示非机密元数据 · {tokens.length}）
          </span>
          <span className="cell-mono">GET /api/v1/admin/cli-tokens</span>
        </div>
        <div className="coss-frame__panel">
          {!loading && tokens.length === 0 ? (
            <div className="empty-box">当前暂无活跃 CLI 令牌。</div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>Token ID</th>
                  <th>归属用户</th>
                  <th>签发时间</th>
                  <th>到期时间</th>
                  <th>最近使用</th>
                  <th className="coss-table__right">操作</th>
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td className="cell-mono">{t.id}</td>
                    <td>
                      <span className="cell-title">{t.display_name || t.user_id}</span>{" "}
                      <span className="cell-mono">({t.user_id})</span>
                    </td>
                    <td className="cell-mono">{formatTime(t.created_at)}</td>
                    <td className="cell-mono">{formatTime(t.expires_at)}</td>
                    <td className="cell-mono">{formatTime(t.last_used_at)}</td>
                    <td className="coss-table__right">
                      <button
                        type="button"
                        className="coss-btn coss-btn--danger coss-btn--sm"
                        onClick={() => void handleRevokeToken(t.id)}
                      >
                        吊销
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showAddGrant ? (
        <div className="dialog-backdrop" role="dialog" aria-modal="true" aria-label="新增授权规则">
          <div className="dialog-card">
            <h2 className="dialog-title">新增或更新授权规则 (Grant)</h2>
            <p className="dialog-desc">保存后立即写入策略快照，无需重启目标机器 sshd。</p>
            <form onSubmit={(e) => void handleSaveGrant(e)}>
              <div className="form-field">
                <label htmlFor="grant-id">规则 ID</label>
                <input
                  id="grant-id"
                  className="coss-input"
                  required
                  placeholder="例如 ops-prod"
                  value={grantId}
                  onChange={(e) => setGrantId(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="grant-subj-type">主体类型</label>
                <select
                  id="grant-subj-type"
                  className="coss-select"
                  style={{ width: "100%", height: "32px" }}
                  value={subjectType}
                  onChange={(e) => setSubjectType(e.target.value as "group" | "user_id")}
                >
                  <option value="group">OIDC 用户组 (group)</option>
                  <option value="user_id">内部用户 ID (u-...)</option>
                </select>
              </div>
              <div className="form-field">
                <label htmlFor="grant-subj-val">组名或用户 ID</label>
                <input
                  id="grant-subj-val"
                  className="coss-input"
                  required
                  placeholder={subjectType === "group" ? "例如 ops" : "例如 u-7k9q2m4x"}
                  value={subjectVal}
                  onChange={(e) => setSubjectVal(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="grant-labels">匹配主机标签（key=value 空格分隔，可留空）</label>
                <input
                  id="grant-labels"
                  className="coss-input"
                  placeholder="例如 env=prod role=web"
                  value={hostLabelsRaw}
                  onChange={(e) => setHostLabelsRaw(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="grant-ids">或指定主机 ID（逗号分隔，可留空）</label>
                <input
                  id="grant-ids"
                  className="coss-input"
                  placeholder="例如 host-123"
                  value={hostIdsRaw}
                  onChange={(e) => setHostIdsRaw(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="grant-logins">允许 Linux 登录账号（逗号或空格分隔）</label>
                <input
                  id="grant-logins"
                  className="coss-input"
                  required
                  value={loginsRaw}
                  onChange={(e) => setLoginsRaw(e.target.value)}
                />
              </div>
              <div className="dialog-actions">
                <button type="button" className="coss-btn" onClick={() => setShowAddGrant(false)}>
                  取消
                </button>
                <button type="submit" className="coss-btn coss-btn--primary">
                  保存规则
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {showRevokeUser ? (
        <div className="dialog-backdrop" role="dialog" aria-modal="true" aria-label="一键吊销用户">
          <div className="dialog-card">
            <h2 className="dialog-title">一键吊销指定用户全部凭证与会话</h2>
            <p className="dialog-desc">
              立即清除该用户的所有服务端 Web 会话、CLI Bearer 令牌，并强制关闭其正在进行的全部活跃 SSH 连接。
            </p>
            <form onSubmit={(e) => void handleRevokeWholeUser(e)}>
              <div className="form-field">
                <label htmlFor="revoke-uid">目标内部用户 ID (u-...)</label>
                <input
                  id="revoke-uid"
                  className="coss-input"
                  required
                  placeholder="例如 u-7k9q2m4x8p1r5v3w"
                  value={revokeUserId}
                  onChange={(e) => setRevokeUserId(e.target.value)}
                />
              </div>
              <div className="dialog-actions">
                <button type="button" className="coss-btn" onClick={() => setShowRevokeUser(false)}>
                  取消
                </button>
                <button type="submit" className="coss-btn coss-btn--danger">
                  确认立即吊销
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </section>
  );
}
