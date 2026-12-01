import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import App from "./App";

vi.mock("ghostty-web", () => ({
  init: vi.fn(async () => undefined),
  Terminal: vi.fn(function Terminal() {
    return {
      cols: 80,
      rows: 24,
      dispose: vi.fn(),
      focus: vi.fn(),
      loadAddon: vi.fn(),
      onData: vi.fn(() => ({ dispose: vi.fn() })),
      open: vi.fn(),
      reset: vi.fn(),
      write: vi.fn(),
    };
  }),
  FitAddon: vi.fn(function FitAddon() {
    return { fit: vi.fn() };
  }),
}));

beforeEach(() => {
  vi.clearAllMocks();
  window.localStorage.clear();
});

describe("App (coss ui + Sidebar)", () => {
  it("shows coss OIDC login view when unauthenticated", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(JSON.stringify({ code: "UNAUTHENTICATED", message: "login required" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        })
      )
    );

    render(<App />);
    const link = await screen.findByRole("link", { name: "使用 OIDC 登录" });
    expect(link).toHaveAttribute("href", "/auth/login");
  });

  it("renders sidebar navigation, filters/paginates hosts, switches theme, and hides admin items for non-admins", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/me") {
        return new Response(
          JSON.stringify({
            user: { id: "u-alice", issuer: "dev", subject: "alice", display_name: "Alice" },
            is_admin: false,
            csrf_token: "csrf-tok",
            scope: "prod",
            policy_revision: 4,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("/api/v1/hosts")) {
        if (url.includes("cursor=c2")) {
          return new Response(
            JSON.stringify({
              items: [
                {
                  id: "host-456",
                  display_name: "prod-web-2",
                  status: "ready",
                  policy_labels: { env: "prod" },
                  allowed_login_users: ["ops"],
                },
              ],
              total: 2,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "host-123",
                display_name: "prod-web-1",
                connection_mode: "tunnel",
                status: "ready",
                policy_labels: { env: "prod" },
                allowed_login_users: ["ops", "deploy"],
              },
              {
                id: "host-both-offline",
                display_name: "prod-db-1",
                connection_mode: "both",
                status: "offline",
                policy_labels: { env: "prod", role: "db" },
                allowed_login_users: ["ops"],
              },
            ],
            next_cursor: "c2",
            total: 2,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    expect(await screen.findByText("prod-web-1")).toBeInTheDocument();
    expect(screen.getByText("prod-db-1")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "仅 CLI 直连" })).not.toBeInTheDocument();

    // Non-admin does not see admin-only sidebar items (用户 / 访问与安全), nor redundant Agent item.
    expect(screen.queryByRole("button", { name: "Agent" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "用户" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "访问与安全" })).not.toBeInTheDocument();
    expect(screen.getByText("Alice")).toBeInTheDocument();
    expect(screen.getByText(/共 2 台匹配主机/)).toBeInTheDocument();

    // Paginate to page 2 and back to page 1.
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    expect(await screen.findByText("prod-web-2")).toBeInTheDocument();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/hosts?mode=tunnel&cursor=c2",
        expect.anything()
      )
    );
    fireEvent.click(screen.getByRole("button", { name: "上一页" }));
    expect(await screen.findByText("prod-web-1")).toBeInTheDocument();

    // Filter by labels + keyword.
    const filterInput = screen.getByPlaceholderText(/label 过滤/);
    fireEvent.change(filterInput, { target: { value: "env=prod role=web prod-1" } });
    fireEvent.click(screen.getByRole("button", { name: "查询" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/v1/hosts?mode=tunnel&label=env%3Dprod&label=role%3Dweb&q=prod-1",
        expect.anything()
      )
    );

    // Navigate to 设置 -> 外观 and switch to dark theme.
    fireEvent.click(screen.getByRole("button", { name: "外观" }));
    expect(await screen.findByText("外观与主题")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("radio", { name: /深色模式/ }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });

  it("shows admin navigation (用户 & 访问与安全) and inline Agent mux telemetry for admins", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/v1/me") {
        return new Response(
          JSON.stringify({
            user: { id: "u-admin", issuer: "dev", subject: "admin", display_name: "Admin User" },
            is_admin: true,
            csrf_token: "csrf-admin",
            scope: "prod",
            policy_revision: 7,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("/api/v1/hosts")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "host-123",
                display_name: "prod-web-1",
                status: "ready",
                policy_labels: { env: "prod" },
                allowed_login_users: ["deploy"],
              },
            ],
            total: 1,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.startsWith("/api/v1/admin/agents")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                agent_id: "agent-123",
                host_id: "host-123",
                connection_epoch: 1,
                data_ready: true,
                mux_active: true,
                agent_version: "0.2.0",
                connected_at: "2026-12-01T00:00:00Z",
                streams: 2,
                pending_streams: 0,
              },
            ],
            total: 1,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/admin/grants") {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "ops-prod",
                subjects: [{ group: "ops" }],
                hosts: { labels: { env: "prod" } },
                logins: ["ops"],
              },
            ],
            scope: "prod",
            policy_revision: 7,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "/api/v1/admin/cli-tokens") {
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<App />);
    expect(await screen.findByText("prod-web-1")).toBeInTheDocument();
    expect(await screen.findByText("mux 2")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "用户" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "访问与安全" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "用户" }));
    expect(await screen.findByText("ops-prod")).toBeInTheDocument();
  });
});
