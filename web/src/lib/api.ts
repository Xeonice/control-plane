const ACCESS_KEY = "cp_access_token";
const REFRESH_KEY = "cp_refresh_token";

export function getAccessToken(): string | null {
  return localStorage.getItem(ACCESS_KEY);
}

export function setTokens(access: string, refresh: string) {
  localStorage.setItem(ACCESS_KEY, access);
  localStorage.setItem(REFRESH_KEY, refresh);
}

export function clearTokens() {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

export class ApiRequestError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly requiredPerm?: string;
  public readonly retryAfterSecs?: number;

  constructor(
    status: number,
    code: string,
    message: string,
    requiredPerm?: string,
    retryAfterSecs?: number
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.requiredPerm = requiredPerm;
    this.retryAfterSecs = retryAfterSecs;
  }
}

async function tryRefresh(): Promise<boolean> {
  const rt = localStorage.getItem(REFRESH_KEY);
  if (!rt) return false;
  const res = await fetch("/api/v1/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: rt }),
  });
  if (!res.ok) {
    clearTokens();
    return false;
  }
  const data = await res.json();
  if (data.access_token && data.refresh_token) {
    setTokens(data.access_token, data.refresh_token);
    return true;
  }
  return false;
}

export async function apiFetch<T = any>(
  path: string,
  options: RequestInit & { skipAuth?: boolean } = {}
): Promise<T> {
  const { skipAuth, ...init } = options;
  const makeHeaders = () => {
    const h = new Headers(init.headers);
    if (!h.has("Content-Type") && init.body && typeof init.body === "string") {
      h.set("Content-Type", "application/json");
    }
    if (!skipAuth) {
      const tok = getAccessToken();
      if (tok) h.set("Authorization", `Bearer ${tok}`);
    }
    return h;
  };

  let res = await fetch(path, { ...init, headers: makeHeaders() });
  if (res.status === 401 && !skipAuth && path !== "/api/v1/auth/refresh") {
    const refreshed = await tryRefresh();
    if (refreshed) {
      res = await fetch(path, { ...init, headers: makeHeaders() });
    }
  }

  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }

  if (!res.ok) {
    const err = json?.error;
    throw new ApiRequestError(
      res.status,
      err?.code ?? "http_error",
      err?.message ?? (typeof json === "string" ? json : `HTTP ${res.status}`),
      err?.required_perm ?? undefined,
      err?.retry_after_secs ?? undefined
    );
  }
  return json as T;
}

export interface SystemMeta {
  service: string;
  version: string;
  env_label: string;
  store_mode: string;
  enabled_idps: Array<{ slug: string; display_name: string; protocol: string }>;
}

export interface Principal {
  id: string;
  kind: "human" | "service_account";
  username: string;
  email: string | null;
  display_name: string;
  status: "active" | "disabled" | "locked" | "deleted";
  primary_tenant_id: string | null;
  authz_epoch: number;
  last_login_at: string | null;
  created_at: string;
}

export interface MeContext {
  principal: Principal;
  must_change_password: boolean;
  mfa_enabled: boolean;
  is_platform_admin: boolean;
  active_tenant_id: string | null;
  tenant_perms: string[];
  project_perms: Record<string, string[]>;
}

export interface Tenant {
  id: string;
  slug: string;
  name: string;
  status: "active" | "suspended" | "archived";
  default_policy_id: string | null;
  quotas: { max_projects: number; max_sandboxes: number; monthly_budget_usd: number };
  created_at: string;
}

export interface Project {
  id: string;
  tenant_id: string;
  slug: string;
  name: string;
  description: string;
  status: "active" | "archived";
  default_policy_id: string | null;
  enabled_services: string[];
  created_at: string;
}

export interface PermissionItem {
  code: string;
  domain: string;
  risk: "L0" | "L1" | "L2";
  label: string;
}

export interface Role {
  id: string;
  tenant_id: string | null;
  slug: string;
  name: string;
  description: string;
  scope_level: "platform" | "tenant" | "project";
  is_system: boolean;
  permissions: string[];
  default_policy_id: string | null;
}

export interface PolicyProfile {
  id: string;
  tenant_id: string | null;
  name: string;
  description: string;
  version: number;
  spec: {
    bifrost: {
      allowed_providers: Array<{
        provider: string;
        weight: number;
        allowed_models: string[];
        blacklisted_models: string[];
        key_ids: string[];
      }>;
      mcp_acl: Array<{ mcp_client_name: string; tools_to_execute: string[] }>;
      budget?: { max_limit_usd: number; reset_duration: string } | null;
      rate_limit?: {
        request_max_limit?: number | null;
        request_reset_duration?: string | null;
        token_max_limit?: number | null;
        token_reset_duration?: string | null;
      } | null;
    };
    filebase_dlp: {
      allow_download: boolean;
      allow_print: boolean;
      allow_copy: boolean;
      watermark_template: string;
    };
    agent_limits: {
      max_concurrent_sandboxes: number;
      allowed_scheduling_policies: string[];
    };
  };
  updated_at: string;
}

export interface RoleBinding {
  id: string;
  principal_id: string;
  role_id: string;
  scope:
    | { scope_type: "platform" }
    | { scope_type: "tenant"; tenant_id: string }
    | { scope_type: "project"; tenant_id: string; project_id: string };
  effect: "allow" | "deny";
  policy_override_id: string | null;
  source: string;
  expires_at: string | null;
  created_at: string;
}

export interface BifrostBinding {
  id: string;
  entity_kind: string;
  tenant_id: string | null;
  project_id: string | null;
  principal_id: string | null;
  bifrost_object_id: string;
  bifrost_vk_prefix: string | null;
  is_active: boolean;
  desired_policy_hash: string;
  applied_policy_hash: string | null;
  sync_status: "pending" | "synced" | "drift" | "failed" | "revoked";
  last_error: string | null;
  last_synced_at: string | null;
}

export interface AuditRecord {
  id: string;
  occurred_at: string;
  source_service: string;
  tenant_id: string | null;
  project_id: string | null;
  actor_id: string;
  actor_kind: string;
  request_id: string;
  source_ip: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  outcome: "success" | "denied" | "error";
  before_state: unknown;
  after_state: unknown;
  details: Record<string, unknown>;
}

export interface OverviewStats {
  tenants_count: number;
  projects_count: number;
  principals_total: number;
  principals_active: number;
  principals_disabled: number;
  roles_count: number;
  policy_profiles_count: number;
  bifrost_bindings_total: number;
  bifrost_bindings_synced: number;
  bifrost_bindings_drift: number;
  outbox_pending: number;
  outbox_dead_letter: number;
  recent_audit_events: AuditRecord[];
}
