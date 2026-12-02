import { useState } from "react";

import type { MeResponse } from "../api";
import {
  AccountIcon,
  ChevronDownIcon,
  KeyIcon,
  LogOutIcon,
  MonitorIcon,
  PaletteIcon,
  SessionsIcon,
  SettingsIcon,
  UsersIcon,
  WorkspaceIcon,
} from "./Icons";

export type NavSection =
  | "devices"
  | "sessions"
  | "auth-keys"
  | "users"
  | "terminal"
  | "settings-workspace"
  | "settings-appearance"
  | "settings-security"
  | "settings-account";

interface Props {
  me: MeResponse;
  active: NavSection;
  devicesCount: number;
  sessionsCount: number;
  authKeysCount?: number;
  collapsed: boolean;
  mobileOpen: boolean;
  onNavigate(section: NavSection): void;
  onCloseMobile(): void;
  onLogout(): void;
}

function userInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return name.slice(0, 2).toUpperCase() || "OS";
}

export default function Sidebar({
  me,
  active,
  devicesCount,
  sessionsCount,
  authKeysCount = 0,
  collapsed,
  mobileOpen,
  onNavigate,
  onCloseMobile,
  onLogout,
}: Props) {
  const [settingsOpen, setSettingsOpen] = useState(true);
  const displayName = me.user.display_name || me.user.id;
  const isSettingsActive = active.startsWith("settings-");

  const go = (section: NavSection) => {
    onNavigate(section);
    onCloseMobile();
  };

  const cls = [
    "coss-sidebar",
    collapsed ? "coss-sidebar--collapsed" : "",
    !mobileOpen ? "coss-sidebar--mobile-closed" : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <>
      {mobileOpen ? (
        <div className="mobile-backdrop" onClick={onCloseMobile} aria-hidden="true" />
      ) : null}

      <aside className={cls} aria-label="控制台侧边栏">
        <div className="sidebar-brand">
          <span className="sidebar-brand__mark" aria-hidden="true">
            Os
          </span>
          <span className="sidebar-brand__name">Osmium</span>
          {me.scope ? <span className="sidebar-brand__scope">{me.scope}</span> : null}
        </div>

        <div className="sidebar-section-label">控制台</div>

        <nav className="sidebar-nav" aria-label="主导航">
          <button
            type="button"
            className={`nav-item ${active === "devices" ? "nav-item--active" : ""}`}
            onClick={() => go("devices")}
          >
            <MonitorIcon />
            <span>设备</span>
            {devicesCount > 0 ? <span className="nav-item__count">{devicesCount}</span> : null}
          </button>

          <button
            type="button"
            className={`nav-item ${active === "sessions" || active === "terminal" ? "nav-item--active" : ""}`}
            onClick={() => go("sessions")}
          >
            <SessionsIcon />
            <span>会话</span>
            {sessionsCount > 0 ? <span className="nav-item__count">{sessionsCount}</span> : null}
          </button>

          {me.is_admin ? (
            <button
              type="button"
              className={`nav-item ${active === "auth-keys" ? "nav-item--active" : ""}`}
              onClick={() => go("auth-keys")}
            >
              <KeyIcon />
              <span>密钥</span>
              {authKeysCount > 0 ? <span className="nav-item__count">{authKeysCount}</span> : null}
            </button>
          ) : null}

          {me.is_admin ? (
            <button
              type="button"
              className={`nav-item ${active === "users" ? "nav-item--active" : ""}`}
              onClick={() => go("users")}
            >
              <UsersIcon />
              <span>用户</span>
            </button>
          ) : null}

          <button
            type="button"
            className={`nav-item ${settingsOpen || isSettingsActive ? "nav-item--group-open" : ""}`}
            aria-expanded={settingsOpen}
            onClick={() => setSettingsOpen((prev) => !prev)}
          >
            <SettingsIcon />
            <span>设置</span>
            <ChevronDownIcon
              className={`nav-item__chevron ${settingsOpen ? "" : "nav-item__chevron--closed"}`}
            />
          </button>

          {settingsOpen ? (
            <div className="nav-tree">
              <button
                type="button"
                className={`nav-subitem ${active === "settings-workspace" ? "nav-subitem--active" : ""}`}
                onClick={() => go("settings-workspace")}
              >
                <WorkspaceIcon />
                <span>工作区</span>
              </button>

              <button
                type="button"
                className={`nav-subitem ${active === "settings-appearance" ? "nav-subitem--active" : ""}`}
                onClick={() => go("settings-appearance")}
              >
                <PaletteIcon />
                <span>外观</span>
              </button>

              {me.is_admin ? (
                <button
                  type="button"
                  className={`nav-subitem ${active === "settings-security" ? "nav-subitem--active" : ""}`}
                  onClick={() => go("settings-security")}
                >
                  <KeyIcon />
                  <span>访问与安全</span>
                </button>
              ) : null}

              <button
                type="button"
                className={`nav-subitem ${active === "settings-account" ? "nav-subitem--active" : ""}`}
                onClick={() => go("settings-account")}
              >
                <AccountIcon />
                <span>账号</span>
              </button>
            </div>
          ) : null}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-user">
            <span className="sidebar-user__avatar" aria-hidden="true">
              {userInitials(displayName)}
            </span>
            <div className="sidebar-user__meta">
              <span className="sidebar-user__name">{displayName}</span>
              <span className="sidebar-user__role">{me.is_admin ? "管理员" : "已认证成员"}</span>
            </div>
          </div>

          <button type="button" className="nav-item" onClick={onLogout}>
            <LogOutIcon />
            <span>退出登录</span>
          </button>
        </div>
      </aside>
    </>
  );
}
