import { useState, type FormEvent } from "react";

import {
  deleteAdminHost,
  upsertAdminHost,
  type AgentInfo,
  type HostItem,
  type HostStatus,
} from "../api";
import { PlusIcon, RefreshIcon, SearchIcon } from "./Icons";

interface Props {
  hosts: HostItem[];
  agentsByHost: Record<string, AgentInfo>;
  activeTabsCount: number;
  total: number;
  pageNumber: number;
  hasPrev: boolean;
  hasNext: boolean;
  loading: boolean;
  error: string | null;
  isAdmin: boolean;
  csrfToken: string;
  filter: string;
  statusFilter: "" | HostStatus;
  onFilterChange(value: string): void;
  onStatusFilterChange(value: "" | HostStatus): void;
  onRefresh(): void;
  onPrevPage(): void;
  onNextPage(): void;
  onConnect(host: HostItem, loginUser: string): void;
}

const STATUS_BADGE_TONE: Record<HostItem["status"], "ok" | "warn" | "neutral" | "bad"> = {
  ready: "ok",
  connecting: "warn",
  offline: "neutral",
  disabled: "bad",
};

function parseKeyValueInput(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const token of raw.trim().split(/\s+/).filter(Boolean)) {
    const eq = token.indexOf("=");
    if (eq > 0 && eq < token.length - 1) {
      out[token.slice(0, eq)] = token.slice(eq + 1);
    }
  }
  return out;
}

export default function HostsView({
  hosts,
  agentsByHost,
  activeTabsCount,
  total,
  pageNumber,
  hasPrev,
  hasNext,
  loading,
  error,
  isAdmin,
  csrfToken,
  filter,
  statusFilter,
  onFilterChange,
  onStatusFilterChange,
  onRefresh,
  onPrevPage,
  onNextPage,
  onConnect,
}: Props) {
  const [selectedLogins, setSelectedLogins] = useState<Record<string, string>>({});
  const [showRegister, setShowRegister] = useState(false);
  const [hostId, setHostId] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [agentId, setAgentId] = useState("");
  const [agentCN, setAgentCN] = useState("");
  const [loginsRaw, setLoginsRaw] = useState("ops");
  const [labelsRaw, setLabelsRaw] = useState("env=prod");
  const [hostKeyRaw, setHostKeyRaw] = useState("");
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const resolveLogin = (host: HostItem): string => {
    const picked = selectedLogins[host.id];
    if (picked && host.allowed_login_users.includes(picked)) {
      return picked;
    }
    return host.allowed_login_users[0] ?? "";
  };

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault();
    onRefresh();
  };

  const handleRegisterHost = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setFormErr(null);
    try {
      const id = hostId.trim();
      const logins = loginsRaw
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const sshKeys = hostKeyRaw
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean);
      const effAgentId = agentId.trim() || id;
      const effAgentCN = agentCN.trim() || effAgentId;

      await upsertAdminHost(
        id,
        {
          display_name: displayName.trim() || id,
          connection_mode: "tunnel",
          policy_labels: parseKeyValueInput(labelsRaw),
          allowed_login_users: logins,
          ssh_host_keys: sshKeys.length > 0 ? sshKeys : undefined,
          agent: { id: effAgentId, client_cert_cn: effAgentCN },
        },
        csrfToken
      );
      setShowRegister(false);
      setHostId("");
      setDisplayName("");
      setAgentId("");
      setAgentCN("");
      setHostKeyRaw("");
      onRefresh();
    } catch (err: unknown) {
      setFormErr(err instanceof Error ? err.message : "保存设备失败");
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteHost = async (id: string) => {
    try {
      await deleteAdminHost(id, csrfToken);
      onRefresh();
    } catch (err: unknown) {
      setFormErr(err instanceof Error ? err.message : "删除设备失败");
    }
  };

  const readyOnPage = hosts.filter((h) => h.status === "ready").length;
  const nonReadyOnPage = hosts.length - readyOnPage;

  return (
    <section className="hosts-view">
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">设备目录</h1>
          <p className="page-heading__desc">
            展示当前策略授权下的纳管隧道设备，每次连接均由 step-ca 签发 60 秒单次短期 SSH 证书。
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          <button type="button" className="coss-btn" disabled={loading} onClick={onRefresh}>
            <RefreshIcon />
            {loading ? "加载中…" : "刷新"}
          </button>
          {isAdmin ? (
            <button
              type="button"
              className="coss-btn coss-btn--primary"
              onClick={() => setShowRegister(true)}
            >
              <PlusIcon />
              注册设备
            </button>
          ) : null}
        </div>
      </div>

      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-card__label">
            <span>可见隧道设备</span>
            <span className="coss-badge coss-badge--ok">
              <span className="coss-badge__dot" />
              mTLS 隧道
            </span>
          </div>
          <div className="metric-card__value">{total}</div>
          <div className="metric-card__sub">本页在线 {readyOnPage} 台</div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">
            <span>当前打开终端标签</span>
            <span className="cell-mono">Web SSH</span>
          </div>
          <div className="metric-card__value">{activeTabsCount}</div>
          <div className="metric-card__sub">支持切换侧栏而不中断终端连接</div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">
            <span>本页离线 / 禁用</span>
            <span className="coss-badge coss-badge--neutral">状态概览</span>
          </div>
          <div className="metric-card__value">{nonReadyOnPage}</div>
          <div className="metric-card__sub">纯直连主机已自动从 Web 列表隐藏</div>
        </div>
      </div>

      {error || formErr ? (
        <div className="banner banner--error" role="alert">
          {error ? `加载主机失败：${error}` : formErr}
        </div>
      ) : null}

      <div className="coss-frame">
        <form className="coss-frame__header" onSubmit={handleSubmit}>
          <label className="search-box">
            <SearchIcon />
            <input
              id="filter"
              value={filter}
              onChange={(e) => onFilterChange(e.target.value)}
              placeholder="label 过滤或关键字，例如 env=prod role=web prod-1"
              aria-label="按策略标签、标签值或主机名称过滤"
            />
            <button type="submit" className="coss-btn coss-btn--sm" style={{ height: "22px", padding: "0 7px", fontSize: "11px" }}>
              查询
            </button>
          </label>

          <div className="segmented" role="group" aria-label="按状态筛选">
            {(
              [
                ["", "全部状态"],
                ["ready", "在线"],
                ["offline", "离线"],
                ["disabled", "已禁用"],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val || "all"}
                type="button"
                className={`segmented__btn ${statusFilter === val ? "segmented__btn--active" : ""}`}
                onClick={() => onStatusFilterChange(val)}
              >
                {label}
              </button>
            ))}
          </div>
        </form>

        <div className="coss-frame__panel">
          {!loading && hosts.length === 0 && !error ? (
            <div className="empty-box">没有可见的主机。</div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>设备</th>
                  <th>隧道状态</th>
                  <th>策略标签 (Labels)</th>
                  <th>Linux 登录账号</th>
                  <th className="coss-table__right">操作</th>
                </tr>
              </thead>
              <tbody>
                {hosts.map((host) => {
                  const login = resolveLogin(host);
                  const labelEntries = Object.entries(host.policy_labels ?? {});
                  const agent = agentsByHost[host.id];
                  const tone = STATUS_BADGE_TONE[host.status] ?? "neutral";
                  return (
                    <tr key={host.id}>
                      <td>
                        <div className="cell-title" title={host.id}>
                          {host.display_name}
                        </div>
                        {host.display_name !== host.id || host.auth_key_id || host.ephemeral ? (
                          <div className="provenance-line">
                            {host.display_name !== host.id ? (
                              <span className="cell-mono">{host.id}</span>
                            ) : null}
                            {host.auth_key_id ? (
                              <span className="provenance-tag">Key: {host.auth_key_id}</span>
                            ) : null}
                            {host.ephemeral ? (
                              <span className="coss-badge coss-badge--info coss-badge--xs">
                                Ephemeral
                              </span>
                            ) : null}
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <span className={`coss-badge coss-badge--${tone}`}>
                          <span className="coss-badge__dot" aria-hidden="true" />
                          {host.status}
                        </span>
                        {agent ? (
                          <span className="cell-mono" style={{ marginLeft: "6px" }}>
                            {agent.mux_active ? `mux ${agent.streams}` : "idle"}
                          </span>
                        ) : null}
                      </td>
                      <td>
                        <div className="chip-list">
                          {labelEntries.length > 0 ? (
                            labelEntries.map(([k, v]) => (
                              <span className="coss-chip" key={k}>
                                <span className="coss-chip__k">{k}=</span>
                                {v}
                              </span>
                            ))
                          ) : (
                            <span className="cell-mono">—</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <select
                          className="coss-select"
                          aria-label={`${host.display_name} 登录账号`}
                          value={login}
                          onChange={(e) =>
                            setSelectedLogins((prev) => ({ ...prev, [host.id]: e.target.value }))
                          }
                          disabled={host.allowed_login_users.length === 0}
                        >
                          {host.allowed_login_users.map((user) => (
                            <option key={user} value={user}>
                              {user}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="coss-table__right">
                        <div style={{ display: "inline-flex", gap: "6px" }}>
                          <button
                            type="button"
                            className="coss-btn coss-btn--primary coss-btn--sm"
                            disabled={host.status !== "ready" || !login}
                            onClick={() => onConnect(host, login)}
                          >
                            连接终端
                          </button>
                          {isAdmin ? (
                            <button
                              type="button"
                              className="coss-btn coss-btn--danger coss-btn--sm"
                              title="从策略中移除该设备"
                              onClick={() => void handleDeleteHost(host.id)}
                            >
                              移除
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {total > 0 || hasPrev || hasNext ? (
          <div className="coss-frame__footer">
            <span>
              共 {total} 台匹配主机 · 第 {pageNumber} 页（本页 {hosts.length} 台）
            </span>
            <div style={{ display: "flex", gap: "6px" }}>
              <button
                type="button"
                className="coss-btn coss-btn--sm"
                disabled={loading || !hasPrev}
                onClick={onPrevPage}
              >
                上一页
              </button>
              <button
                type="button"
                className="coss-btn coss-btn--sm"
                disabled={loading || !hasNext}
                onClick={onNextPage}
              >
                下一页
              </button>
            </div>
          </div>
        ) : null}
      </div>

      {showRegister ? (
        <div className="dialog-backdrop" role="dialog" aria-modal="true" aria-label="注册隧道设备">
          <div className="dialog-card">
            <h2 className="dialog-title">注册隧道设备</h2>
            <p className="dialog-desc">
              向服务端策略新增或更新 Agent 隧道主机（若全局已配置 SSH Host CA，可留空单机 Host Key）。
            </p>
            <form onSubmit={(e) => void handleRegisterHost(e)}>
              <div className="form-field">
                <label htmlFor="reg-host-id">设备 ID (host_id)</label>
                <input
                  id="reg-host-id"
                  className="coss-input"
                  required
                  placeholder="例如 host-web-03"
                  value={hostId}
                  onChange={(e) => setHostId(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="reg-display-name">显示名称</label>
                <input
                  id="reg-display-name"
                  className="coss-input"
                  placeholder="例如 prod-web-3"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="reg-agent-cn">Agent ID / 客户端证书 CN（默认与设备 ID 相同）</label>
                <input
                  id="reg-agent-cn"
                  className="coss-input"
                  placeholder="例如 agent-web-03"
                  value={agentCN}
                  onChange={(e) => {
                    setAgentId(e.target.value);
                    setAgentCN(e.target.value);
                  }}
                />
              </div>
              <div className="form-field">
                <label htmlFor="reg-logins">允许登录的 Linux 账号（逗号或空格分隔）</label>
                <input
                  id="reg-logins"
                  className="coss-input"
                  required
                  value={loginsRaw}
                  onChange={(e) => setLoginsRaw(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="reg-labels">策略标签（key=value 空格分隔）</label>
                <input
                  id="reg-labels"
                  className="coss-input"
                  value={labelsRaw}
                  onChange={(e) => setLabelsRaw(e.target.value)}
                />
              </div>
              <div className="form-field">
                <label htmlFor="reg-hostkeys">固定 SSH Host Key（可选，每行一条 authorized_keys 公钥）</label>
                <textarea
                  id="reg-hostkeys"
                  className="coss-textarea"
                  placeholder="ssh-ed25519 AAAA..."
                  value={hostKeyRaw}
                  onChange={(e) => setHostKeyRaw(e.target.value)}
                />
              </div>
              <div className="dialog-actions">
                <button type="button" className="coss-btn" onClick={() => setShowRegister(false)}>
                  取消
                </button>
                <button type="submit" className="coss-btn coss-btn--primary" disabled={saving}>
                  {saving ? "保存中…" : "保存设备"}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </section>
  );
}
