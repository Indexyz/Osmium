import { useCallback, useEffect, useState } from "react";

import {
  ApiError,
  fetchAdminAgents,
  fetchAdminAuthKeys,
  fetchHostsPage,
  fetchMe,
  logout,
  type AgentInfo,
  type HostItem,
  type HostStatus,
  type MeResponse,
} from "./api";
import AuthKeysView from "./components/AuthKeysView";
import HostsView from "./components/HostsView";
import { PanelLeftIcon, PlusIcon } from "./components/Icons";
import LoginView, { type ThemeMode } from "./components/LoginView";
import SessionsView, { type TerminalTabItem } from "./components/SessionsView";
import {
  AccountSettingsView,
  AppearanceSettingsView,
  SecuritySettingsView,
  WorkspaceSettingsView,
} from "./components/SettingsViews";
import Sidebar, { type NavSection } from "./components/Sidebar";
import UsersView from "./components/UsersView";
import TerminalView from "./terminal/TerminalView";

const THEME_STORAGE_KEY = "osmium-theme";

function loadInitialTheme(): ThemeMode {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") {
      return raw;
    }
  } catch {
    // ignore storage errors
  }
  return "light";
}

const SECTION_LABELS: Record<NavSection, [string, string]> = {
  devices: ["控制台", "设备"],
  sessions: ["控制台", "会话"],
  "auth-keys": ["控制台", "密钥"],
  terminal: ["控制台", "Web SSH 终端"],
  users: ["控制台", "用户与授权"],
  "settings-workspace": ["设置", "工作区"],
  "settings-appearance": ["设置", "外观"],
  "settings-security": ["设置", "访问与安全"],
  "settings-account": ["设置", "账号"],
};

function initialSectionFromLocation(): NavSection {
  if (typeof window === "undefined") {
    return "devices";
  }
  switch (window.location.pathname) {
    case "/sessions":
      return "sessions";
    case "/keys":
    case "/auth-keys":
      return "auth-keys";
    case "/users":
      return "users";
    case "/settings":
      return "settings-workspace";
    default:
      return "devices";
  }
}

function pathForSection(section: NavSection): string {
  switch (section) {
    case "sessions":
    case "terminal":
      return "/sessions";
    case "auth-keys":
      return "/keys";
    case "users":
      return "/users";
    case "settings-workspace":
    case "settings-appearance":
    case "settings-security":
    case "settings-account":
      return "/settings";
    default:
      return "/";
  }
}

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(loadInitialTheme);
  const [authLoading, setAuthLoading] = useState(true);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const [section, setSection] = useState<NavSection>(initialSectionFromLocation);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [authKeysCount, setAuthKeysCount] = useState(0);

  const [filter, setFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState<"" | HostStatus>("");
  const [hosts, setHosts] = useState<HostItem[]>([]);
  const [agentsByHost, setAgentsByHost] = useState<Record<string, AgentInfo>>({});
  const [hostsTotal, setHostsTotal] = useState(0);
  const [cursorStack, setCursorStack] = useState<string[]>([""]);
  const [nextCursor, setNextCursor] = useState<string | undefined>(undefined);
  const [hostsLoading, setHostsLoading] = useState(false);
  const [hostsError, setHostsError] = useState<string | null>(null);

  const [tabs, setTabs] = useState<TerminalTabItem[]>([]);
  const [activeTabId, setActiveTabId] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const loadHosts = useCallback(
    async (currentFilter: string, currentStatus: "" | HostStatus, cursor = "", isAdmin = false) => {
      setHostsLoading(true);
      setHostsError(null);
      try {
        const page = await fetchHostsPage({
          filter: currentFilter,
          status: currentStatus,
          cursor: cursor || undefined,
        });
        setHosts(page.items);
        setHostsTotal(page.total);
        setNextCursor(page.next_cursor);

        if (isAdmin) {
          fetchAdminAgents()
            .then((agents) => {
              const map: Record<string, AgentInfo> = {};
              for (const a of agents) {
                map[a.host_id] = a;
              }
              setAgentsByHost(map);
            })
            .catch(() => undefined);
        }
      } catch (err: unknown) {
        if (err instanceof ApiError && err.status === 401) {
          setMe(null);
          setTabs([]);
          setActiveTabId(null);
          return;
        }
        setHostsError(err instanceof Error ? err.message : "加载主机失败");
      } finally {
        setHostsLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    const controller = new AbortController();
    async function init() {
      try {
        const info = await fetchMe(controller.signal);
        setMe(info);
        if (!info.is_admin && (section === "auth-keys" || section === "users" || section === "settings-security")) {
          setSection("devices");
        }
        if (info.is_admin) {
          fetchAdminAuthKeys(controller.signal)
            .then((items) => setAuthKeysCount(items.filter((k) => k.status === "active").length))
            .catch(() => undefined);
        }
        await loadHosts("", "", "", info.is_admin);
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        if (err instanceof ApiError && err.status === 401) {
          setMe(null);
        } else {
          setAuthError(err instanceof Error ? err.message : "加载登录状态失败");
        }
      } finally {
        if (!controller.signal.aborted) {
          setAuthLoading(false);
        }
      }
    }
    void init();
    return () => controller.abort();
  }, [loadHosts]);

  const handleRefresh = useCallback(() => {
    setCursorStack([""]);
    void loadHosts(filter, statusFilter, "", Boolean(me?.is_admin));
  }, [filter, statusFilter, loadHosts, me?.is_admin]);

  const handleStatusChange = useCallback(
    (nextStatus: "" | HostStatus) => {
      setStatusFilter(nextStatus);
      setCursorStack([""]);
      void loadHosts(filter, nextStatus, "", Boolean(me?.is_admin));
    },
    [filter, loadHosts, me?.is_admin]
  );

  const handleNextPage = useCallback(() => {
    if (!nextCursor) {
      return;
    }
    setCursorStack((prev) => [...prev, nextCursor]);
    void loadHosts(filter, statusFilter, nextCursor, Boolean(me?.is_admin));
  }, [filter, statusFilter, nextCursor, loadHosts, me?.is_admin]);

  const handlePrevPage = useCallback(() => {
    if (cursorStack.length <= 1) {
      return;
    }
    const nextStack = cursorStack.slice(0, -1);
    const prevCursor = nextStack[nextStack.length - 1] ?? "";
    setCursorStack(nextStack);
    void loadHosts(filter, statusFilter, prevCursor, Boolean(me?.is_admin));
  }, [cursorStack, filter, statusFilter, loadHosts, me?.is_admin]);

  const handleConnect = useCallback((host: HostItem, loginUser: string) => {
    const tabId = `tab-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setTabs((prev) => [...prev, { tabId, host, loginUser }]);
    setActiveTabId(tabId);
    setSection("terminal");
  }, []);

  const handleCloseTab = useCallback(
    (tabId: string) => {
      setTabs((prev) => {
        const next = prev.filter((t) => t.tabId !== tabId);
        if (activeTabId === tabId) {
          const fallback = next[next.length - 1]?.tabId ?? null;
          setActiveTabId(fallback);
          if (!fallback) {
            setSection("devices");
          }
        }
        return next;
      });
    },
    [activeTabId]
  );

  const handleLogout = useCallback(async () => {
    if (me?.csrf_token) {
      try {
        await logout(me.csrf_token);
      } catch {
        // Always clear client state on logout attempt.
      }
    }
    setTabs([]);
    setActiveTabId(null);
    setMe(null);
    window.location.reload();
  }, [me]);

  const handleToggleSidebar = useCallback(() => {
    if (typeof window !== "undefined" && window.innerWidth <= 860) {
      setMobileMenuOpen((v) => !v);
    } else {
      setSidebarCollapsed((v) => !v);
    }
  }, []);

  useEffect(() => {
    if (!me) {
      return;
    }
    const targetPath = pathForSection(section);
    if (typeof window !== "undefined" && window.location.pathname !== targetPath) {
      try {
        window.history.replaceState(null, "", targetPath);
      } catch {
        // ignore history errors
      }
    }
  }, [me, section]);

  if (authLoading) {
    return (
      <div className="login-canvas">
        <main className="login-center">
          <p style={{ color: "var(--muted)" }}>正在检查登录状态…</p>
        </main>
      </div>
    );
  }

  if (authError) {
    return (
      <div className="login-canvas">
        <main className="login-center">
          <div className="banner banner--error" role="alert">
            {authError}
          </div>
        </main>
      </div>
    );
  }

  if (!me) {
    return (
      <LoginView
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
      />
    );
  }

  const [crumbGroup, crumbTitle] = SECTION_LABELS[section];
  const showingTerminal = section === "terminal" && tabs.length > 0;

  return (
    <div className="coss-shell">
      <Sidebar
        me={me}
        active={section}
        devicesCount={hostsTotal}
        sessionsCount={tabs.length}
        authKeysCount={authKeysCount}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileMenuOpen}
        onNavigate={(next) => {
          if (next === "sessions" && tabs.length > 0 && section !== "sessions") {
            setSection("sessions");
            return;
          }
          setSection(next);
        }}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onLogout={() => void handleLogout()}
      />

      <main className={`coss-inset ${sidebarCollapsed ? "coss-inset--full" : ""}`}>
        <header className="inset-header">
          <button
            type="button"
            className="icon-btn"
            aria-label="切换侧边栏"
            title="切换侧边栏"
            onClick={handleToggleSidebar}
          >
            <PanelLeftIcon />
          </button>
          <span className="header-divider" aria-hidden="true" />

          {showingTerminal ? (
            <div className="term-tabs" role="tablist" aria-label="已打开终端会话">
              {tabs.map((tab) => {
                const isAct = tab.tabId === activeTabId;
                return (
                  <div
                    key={tab.tabId}
                    role="tab"
                    aria-selected={isAct}
                    className={`term-tab ${isAct ? "term-tab--active" : ""}`}
                    onClick={() => setActiveTabId(tab.tabId)}
                  >
                    <span className="term-tab__dot" aria-hidden="true" />
                    <span>
                      {tab.loginUser}@{tab.host.display_name}
                    </span>
                    <button
                      type="button"
                      className="term-tab__close"
                      aria-label={`关闭 ${tab.loginUser}@${tab.host.display_name}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleCloseTab(tab.tabId);
                      }}
                    >
                      ×
                    </button>
                  </div>
                );
              })}
              <button
                type="button"
                className="coss-btn coss-btn--sm"
                onClick={() => setSection("devices")}
              >
                <PlusIcon />
                新建连接
              </button>
            </div>
          ) : (
            <nav className="breadcrumb" aria-label="面包屑导航">
              <span className="breadcrumb__muted">{crumbGroup}</span>
              <span className="breadcrumb__muted">/</span>
              <span className="breadcrumb__current">{crumbTitle}</span>
            </nav>
          )}

          <div className="inset-header__right">
            {tabs.length > 0 && !showingTerminal ? (
              <button
                type="button"
                className="coss-btn coss-btn--primary coss-btn--sm"
                onClick={() => {
                  if (!activeTabId && tabs[0]) {
                    setActiveTabId(tabs[0].tabId);
                  }
                  setSection("terminal");
                }}
              >
                返回活跃终端 ({tabs.length})
              </button>
            ) : null}

            {showingTerminal ? (
              <button
                type="button"
                className="coss-btn coss-btn--sm"
                onClick={() => setSidebarCollapsed((v) => !v)}
              >
                {sidebarCollapsed ? "展开侧栏" : "收起侧栏专注"}
              </button>
            ) : null}
          </div>
        </header>

        {/* Keep open Web SSH terminal tabs mounted so switching sidebar views never drops live sessions */}
        {tabs.map((tab) => {
          const visible = showingTerminal && tab.tabId === activeTabId;
          return (
            <div
              key={tab.tabId}
              className="term-host-pane"
              style={{ display: visible ? "flex" : "none" }}
            >
              <TerminalView
                host={tab.host}
                loginUser={tab.loginUser}
                csrfToken={me.csrf_token ?? ""}
                onBack={() => handleCloseTab(tab.tabId)}
              />
            </div>
          );
        })}

        {!showingTerminal ? (
          <div className="inset-body">
            {section === "devices" ? (
              <HostsView
                hosts={hosts}
                agentsByHost={agentsByHost}
                activeTabsCount={tabs.length}
                total={hostsTotal}
                pageNumber={cursorStack.length}
                hasPrev={cursorStack.length > 1}
                hasNext={Boolean(nextCursor)}
                loading={hostsLoading}
                error={hostsError}
                isAdmin={me.is_admin}
                csrfToken={me.csrf_token ?? ""}
                filter={filter}
                statusFilter={statusFilter}
                onFilterChange={setFilter}
                onStatusFilterChange={handleStatusChange}
                onRefresh={handleRefresh}
                onPrevPage={handlePrevPage}
                onNextPage={handleNextPage}
                onConnect={handleConnect}
              />
            ) : section === "sessions" ? (
              <SessionsView
                openTabs={tabs}
                csrfToken={me.csrf_token ?? ""}
                onFocusTab={(tabId) => {
                  setActiveTabId(tabId);
                  setSection("terminal");
                }}
                onCloseTab={handleCloseTab}
                onGoDevices={() => setSection("devices")}
              />
            ) : section === "auth-keys" && me.is_admin ? (
              <AuthKeysView
                csrfToken={me.csrf_token ?? ""}
                onActiveCountChange={setAuthKeysCount}
              />
            ) : section === "users" && me.is_admin ? (
              <UsersView csrfToken={me.csrf_token ?? ""} />
            ) : section === "settings-workspace" ? (
              <WorkspaceSettingsView me={me} />
            ) : section === "settings-appearance" ? (
              <AppearanceSettingsView theme={theme} onChangeTheme={setTheme} />
            ) : section === "settings-security" && me.is_admin ? (
              <SecuritySettingsView csrfToken={me.csrf_token ?? ""} />
            ) : (
              <AccountSettingsView me={me} />
            )}
          </div>
        ) : null}
      </main>
    </div>
  );
}
