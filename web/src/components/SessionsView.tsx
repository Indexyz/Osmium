import { useCallback, useEffect, useState } from "react";

import { closeSession, fetchSessions, type HostItem, type SessionView } from "../api";
import { RefreshIcon } from "./Icons";

export interface TerminalTabItem {
  tabId: string;
  host: HostItem;
  loginUser: string;
}

interface Props {
  openTabs: TerminalTabItem[];
  csrfToken: string;
  onFocusTab(tabId: string): void;
  onCloseTab(tabId: string): void;
  onGoDevices(): void;
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso;
  }
  return d.toLocaleString("zh-CN", { hour12: false });
}

export default function SessionsView({
  openTabs,
  csrfToken,
  onFocusTab,
  onCloseTab,
  onGoDevices,
}: Props) {
  const [sessions, setSessions] = useState<SessionView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const list = await fetchSessions();
      setSessions(list);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "加载会话失败");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCloseRemote = async (id: string) => {
    try {
      await closeSession(id, csrfToken);
      await load();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "关闭会话失败");
    }
  };

  const activeServerSessions = sessions.filter(
    (s) => s.state !== "closed" && s.state !== "failed"
  );

  return (
    <section className="sessions-view">
      <div className="page-heading">
        <div>
          <h1 className="page-heading__title">活跃 SSH 会话</h1>
          <p className="page-heading__desc">
            查看并管理当前运行中的浏览器终端标签与服务端隧道会话，单会话断开仅关闭对应 smux 流。
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          <button type="button" className="coss-btn" disabled={loading} onClick={() => void load()}>
            <RefreshIcon />
            刷新列表
          </button>
          <button type="button" className="coss-btn coss-btn--primary" onClick={onGoDevices}>
            前往设备目录新建连接
          </button>
        </div>
      </div>

      {error ? (
        <div className="banner banner--error" role="alert">
          {error}
        </div>
      ) : null}

      {openTabs.length > 0 ? (
        <div className="coss-frame">
          <div className="coss-frame__header">
            <span className="coss-frame__title">当前浏览器已打开终端标签 ({openTabs.length})</span>
          </div>
          <div className="coss-frame__panel">
            <table className="coss-table">
              <thead>
                <tr>
                  <th>目标连接</th>
                  <th>设备 ID</th>
                  <th className="coss-table__right">操作</th>
                </tr>
              </thead>
              <tbody>
                {openTabs.map((tab) => (
                  <tr key={tab.tabId}>
                    <td className="cell-title">
                      {tab.loginUser}@{tab.host.display_name}
                    </td>
                    <td className="cell-mono">{tab.host.id}</td>
                    <td className="coss-table__right">
                      <div style={{ display: "inline-flex", gap: "6px" }}>
                        <button
                          type="button"
                          className="coss-btn coss-btn--primary coss-btn--sm"
                          onClick={() => onFocusTab(tab.tabId)}
                        >
                          进入终端
                        </button>
                        <button
                          type="button"
                          className="coss-btn coss-btn--danger coss-btn--sm"
                          onClick={() => onCloseTab(tab.tabId)}
                        >
                          关闭标签
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      <div className="coss-frame">
        <div className="coss-frame__header">
          <span className="coss-frame__title">
            服务端跟踪会话 ({activeServerSessions.length} 活跃 / 共 {sessions.length})
          </span>
          <span className="cell-mono">GET /api/v1/ssh-sessions</span>
        </div>

        <div className="coss-frame__panel">
          {!loading && sessions.length === 0 ? (
            <div className="empty-box">当前暂无 SSH 会话记录。</div>
          ) : (
            <table className="coss-table">
              <thead>
                <tr>
                  <th>Session ID</th>
                  <th>目标主机 / 账号</th>
                  <th>模式</th>
                  <th>状态</th>
                  <th>建立时间</th>
                  <th className="coss-table__right">操作</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((sess) => {
                  const canClose = sess.state !== "closed" && sess.state !== "failed";
                  const tone =
                    sess.state === "active"
                      ? "ok"
                      : sess.state === "failed"
                        ? "bad"
                        : sess.state === "closed"
                          ? "neutral"
                          : "warn";
                  return (
                    <tr key={sess.id}>
                      <td className="cell-mono">{sess.id}</td>
                      <td>
                        <span className="cell-title">
                          {sess.login_user}@{sess.host_id}
                        </span>
                      </td>
                      <td>
                        <span className="coss-chip">{sess.mode}</span>
                      </td>
                      <td>
                        <span className={`coss-badge coss-badge--${tone}`}>
                          <span className="coss-badge__dot" />
                          {sess.state}
                        </span>
                        {sess.end_reason ? (
                          <span className="cell-mono" style={{ marginLeft: "6px" }}>
                            ({sess.end_reason})
                          </span>
                        ) : null}
                      </td>
                      <td className="cell-mono">{formatTime(sess.created_at)}</td>
                      <td className="coss-table__right">
                        {canClose ? (
                          <button
                            type="button"
                            className="coss-btn coss-btn--danger coss-btn--sm"
                            onClick={() => void handleCloseRemote(sess.id)}
                          >
                            强制断开
                          </button>
                        ) : (
                          <span className="cell-mono">已结束</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </section>
  );
}
