export interface UserInfo {
  id: string;
  issuer: string;
  subject: string;
  display_name: string;
  groups?: string[];
}

export interface MeResponse {
  user: UserInfo;
  is_admin: boolean;
  csrf_token?: string;
  scope?: string;
  policy_revision?: number;
}

export type HostStatus = "ready" | "connecting" | "offline" | "disabled";

export type HostConnectionMode = "tunnel" | "both";

export interface HostItem {
  id: string;
  display_name: string;
  connection_mode?: HostConnectionMode;
  status: HostStatus;
  policy_labels: Record<string, string>;
  allowed_login_users: string[];
  auth_key_id?: string;
  ephemeral?: boolean;
  registered_at?: string;
}

export type AuthKeyStatus = "active" | "used" | "expired" | "revoked";

export interface AuthKeyItem {
  id: string;
  name: string;
  key_prefix: string;
  created_by: string;
  created_at: string;
  expires_at?: string;
  reusable: boolean;
  ephemeral: boolean;
  policy_labels: Record<string, string>;
  allowed_login_users: string[];
  revoked: boolean;
  revoked_at?: string;
  used_count: number;
  last_used_at?: string;
  status: AuthKeyStatus;
  active_node_count: number;
  cleanup_at?: string;
}

export interface CreateAuthKeyPayload {
  name: string;
  ttl?: string;
  expires_at?: string;
  reusable: boolean;
  ephemeral: boolean;
  policy_labels: Record<string, string>;
  allowed_login_users: string[];
}

export interface CreateAuthKeyResponse {
  auth_key: AuthKeyItem;
  key: string;
}

export type BackendSessionState =
  | "created"
  | "waiting_agent"
  | "signing"
  | "ssh_authenticating"
  | "active"
  | "closing"
  | "closed"
  | "failed";

export interface SessionView {
  id: string;
  host_id: string;
  login_user: string;
  mode: string;
  state: BackendSessionState;
  created_at: string;
  terminal_path?: string;
  end_reason: string | null;
}

export interface AgentInfo {
  agent_id: string;
  host_id: string;
  connection_epoch: number;
  data_ready: boolean;
  mux_active: boolean;
  mux_gen?: number;
  agent_version: string;
  reported_labels?: Record<string, string>;
  connected_at: string;
  streams: number;
  pending_streams: number;
}

export interface SubjectSelector {
  user_id?: string;
  issuer?: string;
  subject?: string;
  group?: string;
}

export interface HostSelector {
  ids?: string[];
  labels?: Record<string, string>;
}

export interface GrantItem {
  id: string;
  subjects: SubjectSelector[];
  hosts: HostSelector;
  logins: string[];
}

export interface CLITokenInfo {
  id: string;
  user_id: string;
  display_name?: string;
  issuer?: string;
  created_at: string;
  expires_at: string;
  last_used_at?: string;
}

export interface CertRoleItem {
  id: string;
  subjects: SubjectSelector[];
  principals: string[];
  max_ttl?: string;
  extensions?: string[];
}

export interface AuditEvent {
  id: string;
  time: string;
  actor?: string;
  user?: string;
  action: string;
  result: string;
  target?: string;
  session_id?: string;
  policy_revision?: number;
  reason?: string;
}

export interface UpsertHostPayload {
  display_name?: string;
  connection_mode?: "tunnel" | "direct" | "both";
  ssh_address?: string;
  disabled?: boolean;
  policy_labels?: Record<string, string>;
  allowed_login_users: string[];
  ssh_host_keys?: string[];
  host_cert_principals?: string[];
  agent?: {
    id: string;
    client_cert_cn: string;
  };
}

export class ApiError extends Error {
  status: number;
  code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function generateIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  csrfToken?: string;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(opts.headers ?? {}),
  };
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && opts.csrfToken) {
    headers["X-CSRF-Token"] = opts.csrfToken;
  }

  const res = await fetch(path, {
    method,
    headers,
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    credentials: "same-origin",
    signal: opts.signal,
  });

  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const obj = data && typeof data === "object" ? (data as Record<string, unknown>) : null;
    const msg =
      (obj && typeof obj.message === "string" && obj.message) || res.statusText || `HTTP ${res.status}`;
    const code = obj && typeof obj.code === "string" ? obj.code : undefined;
    throw new ApiError(msg, res.status, code);
  }

  return data as T;
}

export function fetchMe(signal?: AbortSignal): Promise<MeResponse> {
  return request<MeResponse>("/api/v1/me", { signal });
}

export interface HostsPageResponse {
  items: HostItem[];
  next_cursor?: string;
  total: number;
}

export interface HostsQuery {
  filter?: string;
  status?: "" | HostStatus;
  cursor?: string;
  limit?: number;
}

export function parseHostFilterInput(raw: string): { labels: string[]; query: string } {
  const tokens = raw
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  const labels: string[] = [];
  const words: string[] = [];
  for (const t of tokens) {
    const eq = t.indexOf("=");
    if (eq > 0 && eq < t.length - 1) {
      labels.push(t);
    } else {
      words.push(t);
    }
  }
  return { labels, query: words.join(" ") };
}

export function parseLabelFilterInput(raw: string): string[] {
  return parseHostFilterInput(raw).labels;
}

export async function fetchHostsPage(
  opts: HostsQuery = {},
  signal?: AbortSignal
): Promise<HostsPageResponse> {
  const { labels, query } = parseHostFilterInput(opts.filter ?? "");
  const params: string[] = ["mode=tunnel"];
  for (const l of labels) {
    params.push(`label=${encodeURIComponent(l)}`);
  }
  if (query) {
    params.push(`q=${encodeURIComponent(query)}`);
  }
  if (opts.status) {
    params.push(`status=${encodeURIComponent(opts.status)}`);
  }
  if (opts.cursor) {
    params.push(`cursor=${encodeURIComponent(opts.cursor)}`);
  }
  if (opts.limit && opts.limit > 0) {
    params.push(`limit=${opts.limit}`);
  }
  const path = `/api/v1/hosts?${params.join("&")}`;
  const data = await request<Partial<HostsPageResponse>>(path, { signal });
  const items = data.items ?? [];
  return {
    items,
    next_cursor: data.next_cursor || undefined,
    total: typeof data.total === "number" ? data.total : items.length,
  };
}

export async function fetchHosts(labelFilter: string, signal?: AbortSignal): Promise<HostItem[]> {
  const page = await fetchHostsPage({ filter: labelFilter }, signal);
  return page.items;
}

export function createSession(
  params: { hostId: string; loginUser: string; rows: number; cols: number },
  csrfToken: string,
  signal?: AbortSignal
): Promise<SessionView> {
  return request<SessionView>("/api/v1/ssh-sessions", {
    method: "POST",
    csrfToken,
    headers: { "Idempotency-Key": generateIdempotencyKey() },
    body: {
      host_id: params.hostId,
      login_user: params.loginUser,
      terminal: { rows: params.rows, cols: params.cols },
    },
    signal,
  });
}

export async function fetchSessions(signal?: AbortSignal): Promise<SessionView[]> {
  const data = await request<{ items?: SessionView[] }>("/api/v1/ssh-sessions", { signal });
  return data.items ?? [];
}

export function closeSession(sessionId: string, csrfToken: string): Promise<SessionView> {
  return request<SessionView>(`/api/v1/ssh-sessions/${encodeURIComponent(sessionId)}/close`, {
    method: "POST",
    csrfToken,
  });
}

export async function fetchAdminAgents(signal?: AbortSignal): Promise<AgentInfo[]> {
  const data = await request<{ items?: AgentInfo[] }>("/api/v1/admin/agents?limit=500", { signal });
  return data.items ?? [];
}

export function upsertAdminHost(
  hostId: string,
  payload: UpsertHostPayload,
  csrfToken: string
): Promise<{ policy_revision: number }> {
  return request<{ policy_revision: number }>(`/api/v1/admin/hosts/${encodeURIComponent(hostId)}`, {
    method: "PUT",
    csrfToken,
    body: payload,
  });
}

export function deleteAdminHost(
  hostId: string,
  csrfToken: string
): Promise<{ deleted: string; policy_revision: number }> {
  return request<{ deleted: string; policy_revision: number }>(
    `/api/v1/admin/hosts/${encodeURIComponent(hostId)}`,
    { method: "DELETE", csrfToken }
  );
}

export async function fetchAdminGrants(
  signal?: AbortSignal
): Promise<{ items: GrantItem[]; scope: string; policy_revision: number }> {
  const data = await request<{ items?: GrantItem[]; scope?: string; policy_revision?: number }>(
    "/api/v1/admin/grants",
    { signal }
  );
  return {
    items: data.items ?? [],
    scope: data.scope ?? "",
    policy_revision: data.policy_revision ?? 0,
  };
}

export function upsertAdminGrant(
  grantId: string,
  grant: Omit<GrantItem, "id">,
  csrfToken: string
): Promise<{ policy_revision: number }> {
  return request<{ policy_revision: number }>(
    `/api/v1/admin/grants/${encodeURIComponent(grantId)}`,
    { method: "PUT", csrfToken, body: grant }
  );
}

export function deleteAdminGrant(
  grantId: string,
  csrfToken: string
): Promise<{ deleted: string; policy_revision: number }> {
  return request<{ deleted: string; policy_revision: number }>(
    `/api/v1/admin/grants/${encodeURIComponent(grantId)}`,
    { method: "DELETE", csrfToken }
  );
}

export async function fetchAdminCLITokens(signal?: AbortSignal): Promise<CLITokenInfo[]> {
  const data = await request<{ items?: CLITokenInfo[] }>("/api/v1/admin/cli-tokens", { signal });
  return data.items ?? [];
}

export function revokeAdminCLIToken(tokenId: string, csrfToken: string): Promise<void> {
  return request(`/api/v1/admin/cli-tokens/${encodeURIComponent(tokenId)}/revoke`, {
    method: "POST",
    csrfToken,
  });
}

export interface RevokeUserResponse {
  user_id: string;
  revoked_web_sessions: number;
  revoked_cli_tokens: number;
  closed_sessions: number;
}

export function revokeAdminUser(userId: string, csrfToken: string): Promise<RevokeUserResponse> {
  return request<RevokeUserResponse>(`/api/v1/admin/users/${encodeURIComponent(userId)}/revoke`, {
    method: "POST",
    csrfToken,
  });
}

export async function fetchHostCAs(signal?: AbortSignal): Promise<string[]> {
  const data = await request<{ host_ca_public_keys?: string[] }>("/api/v1/host-cas", { signal });
  return data.host_ca_public_keys ?? [];
}

export function setAdminHostCAs(
  keys: string[],
  csrfToken: string
): Promise<{ host_ca_public_keys: string[]; policy_revision: number }> {
  return request<{ host_ca_public_keys: string[]; policy_revision: number }>(
    "/api/v1/admin/host-cas",
    {
      method: "PUT",
      csrfToken,
      body: { host_ca_public_keys: keys },
    }
  );
}

export async function fetchAdminCertRoles(signal?: AbortSignal): Promise<CertRoleItem[]> {
  const data = await request<{ items?: CertRoleItem[] }>("/api/v1/admin/cert-roles", { signal });
  return data.items ?? [];
}

export function upsertAdminCertRole(
  roleId: string,
  role: Omit<CertRoleItem, "id">,
  csrfToken: string
): Promise<{ policy_revision: number }> {
  return request<{ policy_revision: number }>(
    `/api/v1/admin/cert-roles/${encodeURIComponent(roleId)}`,
    { method: "PUT", csrfToken, body: role }
  );
}

export function deleteAdminCertRole(
  roleId: string,
  csrfToken: string
): Promise<{ deleted: string; policy_revision: number }> {
  return request<{ deleted: string; policy_revision: number }>(
    `/api/v1/admin/cert-roles/${encodeURIComponent(roleId)}`,
    { method: "DELETE", csrfToken }
  );
}

export async function fetchAdminAudit(
  opts: { query?: string; cursor?: string; limit?: number } = {},
  signal?: AbortSignal
): Promise<{ items: AuditEvent[]; next_cursor?: string }> {
  const params: string[] = [`limit=${opts.limit ?? 50}`];
  const q = (opts.query ?? "").trim();
  if (q) {
    if (q.includes(".")) {
      params.push(`action=${encodeURIComponent(q)}`);
    } else if (q.startsWith("s-")) {
      params.push(`session_id=${encodeURIComponent(q)}`);
    } else {
      params.push(`user=${encodeURIComponent(q)}`);
    }
  }
  if (opts.cursor) {
    params.push(`cursor=${encodeURIComponent(opts.cursor)}`);
  }
  const data = await request<{ items?: AuditEvent[]; next_cursor?: string }>(
    `/api/v1/admin/audit?${params.join("&")}`,
    { signal }
  );
  return { items: data.items ?? [], next_cursor: data.next_cursor };
}

export async function logout(csrfToken: string): Promise<void> {
  await request<null>("/auth/logout", { method: "POST", csrfToken });
}

export async function fetchAdminAuthKeys(signal?: AbortSignal): Promise<AuthKeyItem[]> {
  const data = await request<{ items?: AuthKeyItem[] }>("/api/v1/admin/auth-keys", { signal });
  return data.items ?? [];
}

export function createAdminAuthKey(
  payload: CreateAuthKeyPayload,
  csrfToken: string
): Promise<CreateAuthKeyResponse> {
  return request<CreateAuthKeyResponse>("/api/v1/admin/auth-keys", {
    method: "POST",
    csrfToken,
    body: payload,
  });
}

export async function revokeAdminAuthKey(keyId: string, csrfToken: string): Promise<AuthKeyItem> {
  const data = await request<{ auth_key: AuthKeyItem }>(
    `/api/v1/admin/auth-keys/${encodeURIComponent(keyId)}/revoke`,
    {
      method: "POST",
      csrfToken,
    }
  );
  return data.auth_key;
}

export function deleteAdminAuthKey(
  keyId: string,
  csrfToken: string
): Promise<{ deleted: string }> {
  return request<{ deleted: string }>(
    `/api/v1/admin/auth-keys/${encodeURIComponent(keyId)}`,
    {
      method: "DELETE",
      csrfToken,
    }
  );
}
