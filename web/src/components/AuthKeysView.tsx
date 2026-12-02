import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";

import {
  createAdminAuthKey,
  deleteAdminAuthKey,
  fetchAdminAuthKeys,
  revokeAdminAuthKey,
  type AuthKeyItem,
  type CreateAuthKeyResponse,
} from "../api";
import { PlusIcon, RefreshIcon, SearchIcon } from "./Icons";

interface Props {
  csrfToken: string;
  onActiveCountChange?(count: number): void;
}

type FilterTab = "" | "active" | "ephemeral" | "inactive";

const TTL_OPTIONS: Array<{ value: string; label: string }> = [
  { value: "", label: "永不过期" },
  { value: "1h", label: "1 小时" },
  { value: "24h", label: "24 小时" },
  { value: "168h", label: "7 天" },
  { value: "720h", label: "30 天" },
  { value: "2160h", label: "90 天" },
];

function formatShortDate(iso?: string): string {
  if (!iso) {
    return "—";
  }
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(0, 10);
  }
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd}`;
}

function formatRemaining(iso?: string): string {
  if (!iso) {
    return "";
  }
  const diffMs = new Date(iso).getTime() - Date.now();
  if (Number.isNaN(diffMs) || diffMs <= 0) {
    return "即将到期";
  }
  const hours = Math.floor(diffMs / (1000 * 60 * 60));
  if (hours < 1) {
    const mins = Math.max(1, Math.ceil(diffMs / (1000 * 60)));
    return `剩余 ${mins} 分钟`;
  }
  if (hours < 48) {
    return `剩余 ${hours} 小时`;
  }
  const days = Math.ceil(hours / 24);
  return `剩余 ${days} 天`;
}

function buildAgentConfigExample(ephemeral: boolean): string {
  const host =
    typeof window !== "undefined" && window.location.hostname
      ? window.location.hostname
      : "ssh.example.internal";
  const cfg: Record<string, unknown> = {
    server_url: `wss://${host}:8443`,
    server_ca: "/etc/osmium-agent/agent-ca.crt",
    token_file: "/etc/osmium-agent/token",
  };
  if (!ephemeral) {
    cfg.state_file = "/var/lib/osmium-agent/state.json";
  }
  cfg.node_labels_file = "/etc/osmium-agent/labels";
  cfg.ssh_host_key_files = ["/etc/ssh/ssh_host_ed25519_key.pub"];
  cfg.ssh_target = "127.0.0.1:22";
  return JSON.stringify(cfg, null, 2);
}

export default function AuthKeysView({ csrfToken, onActiveCountChange }: Props) {
  const [keys, setKeys] = useState<AuthKeyItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [tab, setTab] = useState<FilterTab>("");
  const [busyId, setBusyId] = useState<string | null>(null);

  // Create modal state
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState("");
  const [reusable, setReusable] = useState(true);
  const [ttl, setTtl] = useState("720h");
  const [ephemeral, setEphemeral] = useState(false);
  const [labels, setLabels] = useState<Record<string, string>>({ env: "prod" });
  const [labelKeyInput, setLabelKeyInput] = useState("");
  const [labelValInput, setLabelValInput] = useState("");
  const [logins, setLogins] = useState<string[]>(["ops"]);
  const [loginInput, setLoginInput] = useState("");
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  // One-time issued key modal state
  const [issued, setIssued] = useState<CreateAuthKeyResponse | null>(null);
  const [issuedTtlLabel, setIssuedTtlLabel] = useState("30 天");
  const [copied, setCopied] = useState(false);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const items = await fetchAdminAuthKeys(signal);
        setKeys(items);
        const activeCount = items.filter((k) => k.status === "active").length;
        onActiveCountChange?.(activeCount);
      } catch (err: unknown) {
        if (signal?.aborted) {
          return;
        }
        setError(err instanceof Error ? err.message : "加载密钥列表失败");
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [onActiveCountChange]
  );

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const activeKeys = useMemo(() => keys.filter((k) => k.status === "active"), [keys]);
  const inactiveKeys = useMemo(() => keys.filter((k) => k.status !== "active"), [keys]);
  const ephemeralKeys = useMemo(() => keys.filter((k) => k.ephemeral), [keys]);
  const reusableActiveCount = useMemo(
    () => activeKeys.filter((k) => k.reusable).length,
    [activeKeys]
  );
  const singleActiveCount = activeKeys.length - reusableActiveCount;
  const totalActiveNodes = useMemo(
    () => keys.reduce((sum, k) => sum + (k.active_node_count || 0), 0),
    [keys]
  );
  const ephemeralActiveNodes = useMemo(
    () =>
      keys
        .filter((k) => k.ephemeral)
        .reduce((sum, k) => sum + (k.active_node_count || 0), 0),
    [keys]
  );

  const filtered = useMemo(() => {
    const words = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return keys.filter((item) => {
      if (tab === "active" && item.status !== "active") {
        return false;
      }
      if (tab === "inactive" && item.status === "active") {
        return false;
      }
      if (tab === "ephemeral" && !item.ephemeral) {
        return false;
      }
      if (words.length === 0) {
        return true;
      }
      const labelHay = Object.entries(item.policy_labels ?? {})
        .map(([k, v]) => `${k}=${v}`)
        .join(" ");
      const hay = [
        item.name,
        item.id,
        item.key_prefix,
        labelHay,
        ...(item.allowed_login_users ?? []),
        item.ephemeral ? "ephemeral 临时节点" : "",
        item.status,
      ]
        .join(" ")
        .toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }, [keys, search, tab]);

  const resetCreateForm = () => {
    setName("");
    setReusable(true);
    setTtl("720h");
    setEphemeral(false);
    setLabels({ env: "prod" });
    setLabelKeyInput("");
    setLabelValInput("");
    setLogins(["ops"]);
    setLoginInput("");
    setCreateErr(null);
  };

  const handleAddLabel = () => {
    const k = labelKeyInput.trim();
    const v = labelValInput.trim();
    if (!k || !v) {
      return;
    }
    setLabels((prev) => ({ ...prev, [k]: v }));
    setLabelKeyInput("");
    setLabelValInput("");
  };

  const handleRemoveLabel = (k: string) => {
    setLabels((prev) => {
      const next = { ...prev };
      delete next[k];
      return next;
    });
  };

  const handleAddLogin = () => {
    const tokens = loginInput
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (tokens.length === 0) {
      return;
    }
    setLogins((prev) => Array.from(new Set([...prev, ...tokens])));
    setLoginInput("");
  };

  const handleRemoveLogin = (user: string) => {
    setLogins((prev) => prev.filter((u) => u !== user));
  };

  const handleCreateSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setCreating(true);
    setCreateErr(null);
    try {
      const finalLabels = { ...labels };
      if (labelKeyInput.trim() && labelValInput.trim()) {
        finalLabels[labelKeyInput.trim()] = labelValInput.trim();
      }
      const extraLogins = loginInput
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const finalLogins = Array.from(new Set([...logins, ...extraLogins]));

      const selectedOpt = TTL_OPTIONS.find((o) => o.value === ttl);
      const res = await createAdminAuthKey(
        {
          name: name.trim(),
          ttl: ttl || undefined,
          reusable,
          ephemeral,
          policy_labels: finalLabels,
          allowed_login_users: finalLogins,
        },
        csrfToken
      );
      setIssuedTtlLabel(selectedOpt?.label ?? "永不过期");
      setIssued(res);
      setCopied(false);
      setShowCreate(false);
      resetCreateForm();
      await load();
    } catch (err: unknown) {
      setCreateErr(err instanceof Error ? err.message : "创建密钥失败");
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (id: string) => {
    setBusyId(id);
    setError(null);
    try {
      await revokeAdminAuthKey(id, csrfToken);
      await load();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "吊销密钥失败");
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (id: string) => {
    setBusyId(id);
    setError(null);
    try {
      await deleteAdminAuthKey(id, csrfToken);
      await load();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "删除密钥失败");
    } finally {
      setBusyId(null);
    }
  };

  const handleCopyKey = async () => {
    if (!issued) {
      return;
    }
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(issued.key);
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const selectedTtlLabel = TTL_OPTIONS.find((o) => o.value === ttl)?.label ?? "";

  return (
    <section className="authkeys-view">
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">密钥</h1>
          <p className="page-heading__desc">生成并管理用于设备自助接入的注册密钥。</p>
        </div>
        <div className="heading-actions">
          <button type="button" className="coss-btn" disabled={loading} onClick={() => void load()}>
            <RefreshIcon />
            {loading ? "加载中…" : "刷新"}
          </button>
          <button
            type="button"
            className="coss-btn coss-btn--primary"
            onClick={() => {
              resetCreateForm();
              setShowCreate(true);
            }}
          >
            <PlusIcon />
            创建密钥
          </button>
        </div>
      </div>

      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-card__label">
            <span>有效密钥</span>
            <span className="coss-badge coss-badge--ok">
              <span className="coss-badge__dot" aria-hidden="true" />
              可用
            </span>
          </div>
          <div className="metric-card__value">{activeKeys.length}</div>
          <div className="metric-card__sub">
            {reusableActiveCount} 个可复用 · {singleActiveCount} 个一次性
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">
            <span>关联设备</span>
            {ephemeralActiveNodes > 0 ? (
              <span className="coss-badge coss-badge--info">
                <span className="coss-badge__dot" aria-hidden="true" />
                含 {ephemeralActiveNodes} 台临时节点
              </span>
            ) : null}
          </div>
          <div className="metric-card__value">{totalActiveNodes}</div>
          <div className="metric-card__sub">当前通过密钥注册的设备</div>
        </div>

        <div className="metric-card">
          <div className="metric-card__label">
            <span>已失效</span>
          </div>
          <div className="metric-card__value">{inactiveKeys.length}</div>
          <div className="metric-card__sub">已用完、已过期或已吊销</div>
        </div>
      </div>

      {error ? (
        <div className="banner banner--error" role="alert">
          {error}
        </div>
      ) : null}

      <div className="coss-frame">
        <div className="coss-frame__header">
          <label className="search-box">
            <SearchIcon />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="按名称、ID 或标签筛选…"
              aria-label="筛选密钥"
            />
          </label>

          <div className="segmented" role="group" aria-label="按密钥状态筛选">
            {(
              [
                ["", `全部 (${keys.length})`],
                ["active", `有效 (${activeKeys.length})`],
                ["ephemeral", `临时节点 (${ephemeralKeys.length})`],
                ["inactive", `已失效 (${inactiveKeys.length})`],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val || "all"}
                type="button"
                className={`segmented__btn ${tab === val ? "segmented__btn--active" : ""}`}
                onClick={() => setTab(val)}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="coss-frame__panel">
          {!loading && filtered.length === 0 ? (
            <div className="empty-box">
              {keys.length === 0 ? "尚未创建任何密钥。" : "没有匹配的密钥。"}
            </div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>名称 / 标识</th>
                  <th>类型</th>
                  <th>预设标签与账号</th>
                  <th>有效期</th>
                  <th>关联设备</th>
                  <th className="coss-table__right">状态 / 操作</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => {
                  const labelEntries = Object.entries(item.policy_labels ?? {});
                  const loginList = item.allowed_login_users ?? [];
                  return (
                    <tr key={item.id}>
                      <td>
                        <div className="cell-title">{item.name || item.id}</div>
                        <div className="cell-mono">
                          {item.id} · {item.key_prefix}…
                        </div>
                      </td>
                      <td>
                        <div className="chip-list">
                          <span
                            className={`coss-badge ${
                              !item.reusable && item.status === "active"
                                ? "coss-badge--warn"
                                : "coss-badge--neutral"
                            }`}
                          >
                            {item.reusable ? "可复用" : "一次性"}
                          </span>
                          {item.ephemeral ? (
                            <span className="coss-badge coss-badge--info">
                              <span className="coss-badge__dot" aria-hidden="true" />
                              Ephemeral
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td>
                        {labelEntries.length > 0 || loginList.length > 0 ? (
                          <div className="chip-list">
                            {labelEntries.map(([k, v]) => (
                              <span className="coss-chip" key={k}>
                                <span className="coss-chip__k">{k}=</span>
                                {v}
                              </span>
                            ))}
                            {loginList.length > 0 ? (
                              <span className="coss-chip">
                                <span className="coss-chip__k">logins:</span> {loginList.join(", ")}
                              </span>
                            ) : null}
                          </div>
                        ) : (
                          <span className="cell-mono">—</span>
                        )}
                      </td>
                      <td>
                        {item.revoked ? (
                          <span className="cell-mono">{formatShortDate(item.revoked_at)} 已吊销</span>
                        ) : !item.expires_at ? (
                          <span className="coss-badge coss-badge--neutral">永不过期</span>
                        ) : item.status === "expired" ? (
                          <span className="cell-mono">{formatShortDate(item.expires_at)} 到期</span>
                        ) : (
                          <>
                            <div>{formatShortDate(item.expires_at)}</div>
                            <div className="cell-mono">{formatRemaining(item.expires_at)}</div>
                          </>
                        )}
                      </td>
                      <td>
                        {!item.reusable && item.used_count === 0 ? (
                          <div className="cell-mono">未使用 (0/1)</div>
                        ) : !item.reusable ? (
                          <>
                            <div className="cell-title">{item.active_node_count} 台设备</div>
                            <div className="cell-mono">已使用 1/1</div>
                          </>
                        ) : (
                          <>
                            <div className="cell-title">{item.active_node_count} 台设备</div>
                            <div className="cell-mono">累计 {item.used_count} 次</div>
                          </>
                        )}
                      </td>
                      <td className="coss-table__right">
                        <div className="row-actions">
                          {item.status === "active" ? (
                            <>
                              <span className="coss-badge coss-badge--ok">
                                <span className="coss-badge__dot" aria-hidden="true" />
                                有效
                              </span>
                              <button
                                type="button"
                                className="coss-btn coss-btn--sm"
                                disabled={busyId === item.id}
                                onClick={() => void handleRevoke(item.id)}
                              >
                                吊销
                              </button>
                            </>
                          ) : item.status === "used" ? (
                            <>
                              <span className="coss-badge coss-badge--neutral">已用完</span>
                              <button
                                type="button"
                                className="coss-btn coss-btn--sm"
                                disabled={busyId === item.id}
                                onClick={() => void handleDelete(item.id)}
                              >
                                删除
                              </button>
                            </>
                          ) : item.status === "expired" ? (
                            <>
                              <span className="coss-badge coss-badge--warn">
                                <span className="coss-badge__dot" aria-hidden="true" />
                                已过期
                              </span>
                              <button
                                type="button"
                                className="coss-btn coss-btn--sm"
                                disabled={busyId === item.id}
                                onClick={() => void handleDelete(item.id)}
                              >
                                删除
                              </button>
                            </>
                          ) : (
                            <>
                              <span className="coss-badge coss-badge--bad">
                                <span className="coss-badge__dot" aria-hidden="true" />
                                已吊销
                              </span>
                              <button
                                type="button"
                                className="coss-btn coss-btn--sm"
                                disabled={busyId === item.id}
                                onClick={() => void handleDelete(item.id)}
                              >
                                删除
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="coss-frame__footer">
          <span>
            {search.trim() || tab
              ? `筛选匹配 ${filtered.length} 个密钥`
              : `共 ${keys.length} 个密钥`}
          </span>
        </div>
      </div>

      {showCreate ? (
        <div className="dialog-backdrop" role="dialog" aria-modal="true" aria-label="创建密钥">
          <form className="coss-dialog" onSubmit={(e) => void handleCreateSubmit(e)}>
            <header className="coss-dialog__header">
              <h2 className="coss-dialog__title">创建密钥</h2>
              <p className="coss-dialog__desc">创建一个用于新设备自助注册的密钥。</p>
            </header>

            <div className="coss-dialog__body">
              {createErr ? (
                <div className="banner banner--error" role="alert">
                  {createErr}
                </div>
              ) : null}

              <div className="coss-field">
                <label className="coss-field__label" htmlFor="ak-name-input">
                  名称 / 备注
                </label>
                <input
                  id="ak-name-input"
                  className="coss-input"
                  type="text"
                  placeholder="例如 prod-k8s-workers"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>

              <div className="coss-field">
                <span className="coss-field__label">使用次数</span>
                <div className="coss-choice-grid" role="radiogroup" aria-label="使用次数">
                  <button
                    type="button"
                    role="radio"
                    aria-checked={!reusable}
                    className={`coss-choice-card ${!reusable ? "coss-choice-card--active" : ""}`}
                    onClick={() => setReusable(false)}
                  >
                    <span className="cell-title">一次性</span>
                    <span className="coss-field__hint">仅可注册 1 台设备，使用后自动失效。</span>
                  </button>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={reusable}
                    className={`coss-choice-card ${reusable ? "coss-choice-card--active" : ""}`}
                    onClick={() => setReusable(true)}
                  >
                    <span className="cell-title">可复用</span>
                    <span className="coss-field__hint">可用于注册多台设备。</span>
                  </button>
                </div>
              </div>

              <div className="coss-field">
                <span className="coss-field__label">过期时间</span>
                <div className="segmented segmented--fit" role="group" aria-label="过期时间">
                  {TTL_OPTIONS.map((opt) => (
                    <button
                      key={opt.value || "never"}
                      type="button"
                      className={`segmented__btn ${ttl === opt.value ? "segmented__btn--active" : ""}`}
                      onClick={() => setTtl(opt.value)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
                <p className="coss-field__hint">
                  {ttl
                    ? `密钥将在 ${selectedTtlLabel}后到期。`
                    : "密钥长期有效，可随时手动吊销。"}
                </p>
              </div>

              <div className="coss-switch-card">
                <div>
                  <div className="coss-switch-card__title">
                    <span className="coss-field__label">临时节点 (Ephemeral)</span>
                    <span className="coss-badge coss-badge--info coss-badge--xs">离线自动移除</span>
                  </div>
                  <p className="coss-field__hint">设备断开连接后自动从列表中移除。</p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label="临时节点 (Ephemeral)"
                  aria-checked={ephemeral}
                  className={`coss-switch ${ephemeral ? "coss-switch--on" : ""}`}
                  onClick={() => setEphemeral((v) => !v)}
                >
                  <span className="coss-switch__thumb" />
                </button>
              </div>

              <div className="coss-field">
                <span className="coss-field__label">预设标签</span>
                {Object.keys(labels).length > 0 ? (
                  <div className="chip-list">
                    {Object.entries(labels).map(([k, v]) => (
                      <span className="coss-chip chip-removable" key={k}>
                        <span>
                          <span className="coss-chip__k">{k}=</span>
                          {v}
                        </span>
                        <button
                          type="button"
                          className="chip-remove-btn"
                          aria-label={`移除标签 ${k}`}
                          onClick={() => handleRemoveLabel(k)}
                        >
                          ×
                        </button>
                      </span>
                    ))}
                  </div>
                ) : null}
                <div className="inline-add-kv">
                  <input
                    className="coss-input"
                    type="text"
                    placeholder="键，如 role"
                    value={labelKeyInput}
                    onChange={(e) => setLabelKeyInput(e.target.value)}
                  />
                  <input
                    className="coss-input"
                    type="text"
                    placeholder="值，如 k8s-worker"
                    value={labelValInput}
                    onChange={(e) => setLabelValInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddLabel();
                      }
                    }}
                  />
                  <button type="button" className="coss-btn" onClick={handleAddLabel}>
                    + 添加
                  </button>
                </div>
                <p className="coss-field__hint">使用此密钥注册的设备将自动附带以上标签。</p>
              </div>

              <div className="coss-field">
                <label className="coss-field__label" htmlFor="ak-login-input">
                  允许登录账号
                </label>
                {logins.length > 0 ? (
                  <div className="chip-list">
                    {logins.map((u) => (
                      <span className="coss-chip chip-removable" key={u}>
                        <span>{u}</span>
                        <button
                          type="button"
                          className="chip-remove-btn"
                          aria-label={`移除账号 ${u}`}
                          onClick={() => handleRemoveLogin(u)}
                        >
                          ×
                        </button>
                      </span>
                    ))}
                  </div>
                ) : null}
                <div className="inline-add-single">
                  <input
                    id="ak-login-input"
                    className="coss-input"
                    type="text"
                    placeholder="输入 Linux 用户名（如 ubuntu）…"
                    value={loginInput}
                    onChange={(e) => setLoginInput(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        handleAddLogin();
                      }
                    }}
                  />
                  <button type="button" className="coss-btn" onClick={handleAddLogin}>
                    + 添加
                  </button>
                </div>
              </div>
            </div>

            <footer className="coss-dialog__footer">
              <button
                type="button"
                className="coss-btn"
                onClick={() => setShowCreate(false)}
                disabled={creating}
              >
                取消
              </button>
              <button type="submit" className="coss-btn coss-btn--primary" disabled={creating}>
                {creating ? "创建中…" : "创建密钥"}
              </button>
            </footer>
          </form>
        </div>
      ) : null}

      {issued ? (
        <div
          className="dialog-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="请复制并保存密钥"
        >
          <div className="coss-dialog">
            <header className="coss-dialog__header">
              <div className="coss-dialog__status-row">
                <span className="coss-badge coss-badge--ok">
                  <span className="coss-badge__dot" aria-hidden="true" />
                  已生成
                </span>
                <span className="cell-mono">{issued.auth_key.id}</span>
              </div>
              <h2 className="coss-dialog__title">请复制并保存密钥</h2>
              <p className="coss-dialog__desc">
                此密钥仅在创建时显示一次，关闭窗口后将无法再次查看。
              </p>
            </header>

            <div className="coss-dialog__body">
              <div className="secret-box">
                <code className="secret-box__code">{issued.key}</code>
                <button
                  type="button"
                  className="coss-btn coss-btn--primary coss-btn--sm"
                  onClick={() => void handleCopyKey()}
                >
                  {copied ? "已复制 ✓" : "复制密钥"}
                </button>
              </div>

              <div className="chip-list">
                <span className="coss-badge coss-badge--neutral">
                  {issued.auth_key.reusable ? "可复用" : "一次性"}
                </span>
                {issued.auth_key.ephemeral ? (
                  <span className="coss-badge coss-badge--info">
                    <span className="coss-badge__dot" aria-hidden="true" />
                    临时节点
                  </span>
                ) : null}
                <span className="coss-chip">
                  <span className="coss-chip__k">有效期:</span> {issuedTtlLabel}
                </span>
                {Object.entries(issued.auth_key.policy_labels ?? {}).map(([k, v]) => (
                  <span className="coss-chip" key={k}>
                    <span className="coss-chip__k">{k}=</span>
                    {v}
                  </span>
                ))}
                {(issued.auth_key.allowed_login_users ?? []).length > 0 ? (
                  <span className="coss-chip">
                    <span className="coss-chip__k">logins:</span>{" "}
                    {issued.auth_key.allowed_login_users.join(", ")}
                  </span>
                ) : null}
              </div>

              <div className="coss-field">
                <span className="coss-field__label">Agent 配置示例</span>
                <pre className="code-preview">
                  {buildAgentConfigExample(issued.auth_key.ephemeral)}
                </pre>
                <p className="coss-field__hint">
                  将上方密钥写入目标机器的 /etc/osmium-agent/token 并启动服务即可接入。
                </p>
              </div>
            </div>

            <footer className="coss-dialog__footer">
              <button
                type="button"
                className="coss-btn coss-btn--primary"
                onClick={() => setIssued(null)}
              >
                我已保存，完成
              </button>
            </footer>
          </div>
        </div>
      ) : null}
    </section>
  );
}
