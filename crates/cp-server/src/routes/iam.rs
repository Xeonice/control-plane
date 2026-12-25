use crate::auth_extract::AuthActor;
use crate::error::ApiResult;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::Json;
use cp_app::iam::{
    CreatePolicyProfileRequest, CreatePrincipalRequest, CreateProjectRequest,
    CreateRoleBindingRequest, CreateRoleRequest, CreateTenantRequest, SimulateRbacRequest,
    UpdatePolicyProfileRequest, UpdateProjectRequest, UpdateRoleRequest, UpdateTenantRequest,
    UpsertIdpProviderRequest,
};
use cp_domain::authorization::ALL_PERMISSIONS;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct TenantFilter {
    pub tenant_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct BindingFilter {
    pub tenant_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct BifrostBindingFilter {
    pub tenant_id: Option<Uuid>,
    pub principal_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct DisablePrincipalReq {
    #[serde(default = "default_disable_reason")]
    pub reason: String,
}

fn default_disable_reason() -> String {
    "disabled_by_admin".into()
}

pub async fn overview(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.project:read")
        .await?;
    let stats = state.app.overview_stats().await?;
    Ok(Json(serde_json::to_value(stats).unwrap_or_default()))
}

pub async fn permission_catalog(_actor: AuthActor) -> Json<Value> {
    let items: Vec<Value> = ALL_PERMISSIONS
        .iter()
        .map(|(code, domain, risk, label)| {
            serde_json::json!({
                "code": code,
                "domain": domain,
                "risk": risk,
                "label": label,
            })
        })
        .collect();
    Json(serde_json::json!({ "items": items }))
}

// --- Tenants ---

pub async fn list_tenants(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    let items = if actor.is_platform_admin
        || actor
            .require_perm(&state, None, None, "cp.tenant:read")
            .await
            .is_ok()
    {
        state.app.list_tenants().await?
    } else if let Some(tid) = actor.tenant_id {
        state
            .app
            .store
            .get_tenant(tid)
            .await?
            .into_iter()
            .collect()
    } else {
        vec![]
    };
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_tenant(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreateTenantRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, None, None, "cp.tenant:manage")
        .await?;
    let tenant = state.app.create_tenant(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(tenant).unwrap_or_default()))
}

pub async fn update_tenant(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateTenantRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, Some(id), None, "cp.tenant:manage")
        .await?;
    let tenant = state.app.update_tenant(id, req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(tenant).unwrap_or_default()))
}

pub async fn suspend_tenant(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, Some(id), None, "cp.tenant:manage")
        .await?;
    let tenant = state.app.suspend_tenant(id, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(tenant).unwrap_or_default()))
}

// --- Projects ---

pub async fn list_projects(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<TenantFilter>,
) -> ApiResult<Json<Value>> {
    let tid = if actor.is_platform_admin {
        q.tenant_id
    } else {
        q.tenant_id.or(actor.tenant_id)
    };
    actor
        .require_perm(&state, tid, None, "cp.project:read")
        .await?;
    let items = state.app.list_projects(tid).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_project(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreateProjectRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, Some(req.tenant_id), None, "cp.project:manage")
        .await?;
    let proj = state.app.create_project(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(proj).unwrap_or_default()))
}

pub async fn update_project(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateProjectRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, Some(id), "cp.project:manage")
        .await?;
    let proj = state.app.update_project(id, req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(proj).unwrap_or_default()))
}

pub async fn archive_project(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, Some(id), "cp.project:manage")
        .await?;
    let proj = state.app.archive_project(id, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(proj).unwrap_or_default()))
}

// --- Principals ---

pub async fn list_principals(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<TenantFilter>,
) -> ApiResult<Json<Value>> {
    let tid = if actor.is_platform_admin {
        q.tenant_id
    } else {
        q.tenant_id.or(actor.tenant_id)
    };
    actor
        .require_perm(&state, tid, None, "cp.user:read")
        .await?;
    let items = state.app.list_principals(tid).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_principal(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreatePrincipalRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, req.primary_tenant_id.or(actor.tenant_id), None, "cp.user:manage")
        .await?;
    let p = state.app.create_principal(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(p).unwrap_or_default()))
}

pub async fn disable_principal(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
    body: Option<Json<DisablePrincipalReq>>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.user:manage")
        .await?;
    let reason = body
        .map(|b| b.0.reason)
        .unwrap_or_else(default_disable_reason);
    let p = state.app.disable_principal(id, &reason, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(p).unwrap_or_default()))
}

pub async fn enable_principal(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.user:manage")
        .await?;
    let p = state.app.enable_principal(id, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(p).unwrap_or_default()))
}

// --- Roles & Policy Profiles ---

pub async fn list_roles(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<TenantFilter>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, q.tenant_id.or(actor.tenant_id), None, "cp.role:read")
        .await?;
    let items = state.app.list_roles(q.tenant_id).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_role(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreateRoleRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, req.tenant_id.or(actor.tenant_id), None, "cp.role:manage")
        .await?;
    let r = state.app.create_role(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(r).unwrap_or_default()))
}

pub async fn update_role(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateRoleRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.role:manage")
        .await?;
    let r = state.app.update_role(id, req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(r).unwrap_or_default()))
}

pub async fn delete_role(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.role:manage")
        .await?;
    state.app.delete_role(id, &actor.ctx).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

pub async fn list_policy_profiles(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<TenantFilter>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, q.tenant_id.or(actor.tenant_id), None, "cp.role:read")
        .await?;
    let items = state.app.list_policy_profiles(q.tenant_id).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_policy_profile(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreatePolicyProfileRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, req.tenant_id.or(actor.tenant_id), None, "cp.role:manage")
        .await?;
    let p = state.app.create_policy_profile(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(p).unwrap_or_default()))
}

pub async fn update_policy_profile(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdatePolicyProfileRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.role:manage")
        .await?;
    let p = state.app.update_policy_profile(id, req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(p).unwrap_or_default()))
}

// --- Role Bindings & RBAC Simulator ---

pub async fn list_role_bindings(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<BindingFilter>,
) -> ApiResult<Json<Value>> {
    let tid = if actor.is_platform_admin {
        q.tenant_id
    } else {
        q.tenant_id.or(actor.tenant_id)
    };
    actor
        .require_perm(&state, tid, q.project_id, "cp.role:read")
        .await?;
    let items = state.app.list_role_bindings(tid, q.project_id).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_role_binding(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreateRoleBindingRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(
            &state,
            req.scope.tenant_id().or(actor.tenant_id),
            req.scope.project_id(),
            "cp.binding:manage",
        )
        .await?;
    let b = state.app.create_role_binding(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(b).unwrap_or_default()))
}

pub async fn delete_role_binding(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.binding:manage")
        .await?;
    state.app.delete_role_binding(id, &actor.ctx).await?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

pub async fn simulate_rbac(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<SimulateRbacRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, req.tenant_id.or(actor.tenant_id), req.project_id, "cp.role:read")
        .await?;
    let result = state.app.simulate_rbac(req).await?;
    Ok(Json(serde_json::to_value(result).unwrap_or_default()))
}

// --- IdPs ---

pub async fn list_idps(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor.require_perm(&state, None, None, "cp.idp:read").await?;
    let items = state.app.list_idp_providers().await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn upsert_idp(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<UpsertIdpProviderRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, None, None, "cp.idp:manage")
        .await?;
    let idp = state.app.upsert_idp_provider(req, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(idp).unwrap_or_default()))
}

// --- Bifrost Governance & Outbox ---

pub async fn list_bifrost_bindings(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<BifrostBindingFilter>,
) -> ApiResult<Json<Value>> {
    let tid = if actor.is_platform_admin {
        q.tenant_id
    } else {
        q.tenant_id.or(actor.tenant_id)
    };
    actor
        .require_perm(&state, tid, None, "bifrost.vk:manage")
        .await?;
    let items = state.app.list_bifrost_bindings(tid, q.principal_id).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn trigger_bifrost_reconcile(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "bifrost.vk:manage")
        .await?;
    let summary = state.worker.reconcile_bifrost_drift().await?;
    Ok(Json(serde_json::to_value(summary).unwrap_or_default()))
}

pub async fn sync_all_projects(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.project:manage")
        .await?;
    let summary = state.worker.sync_all_projects().await?;
    Ok(Json(serde_json::to_value(summary).unwrap_or_default()))
}

pub async fn list_outbox(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.audit:read")
        .await?;
    let items = state.app.store.list_outbox_events(100).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn get_my_vk(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "bifrost.vk:read_self")
        .await?;
    let vk = state
        .app
        .get_or_rotate_my_cli_vk(actor.principal_id, actor.tenant_id, false, &actor.ctx)
        .await?;
    Ok(Json(serde_json::to_value(vk).unwrap_or_default()))
}

pub async fn rotate_my_vk(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "bifrost.vk:rotate_self")
        .await?;
    let vk = state
        .app
        .get_or_rotate_my_cli_vk(actor.principal_id, actor.tenant_id, true, &actor.ctx)
        .await?;
    Ok(Json(serde_json::to_value(vk).unwrap_or_default()))
}

#[derive(Deserialize, Default)]
pub struct InitiateMcpOauthReq {
    /// Optional existing Bifrost MCP session row ID when re-authenticating (`POST /api/mcp/sessions/{id}/reauth`).
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Consensus B: Returns current user's personal MCP Virtual Key (`vk_user_mcp`) binding
/// and per_user_oauth status for Notion / Vercel / Cloudflare.
pub async fn mcp_oauth_status(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm_any_project(&state, actor.tenant_id, "bifrost.mcp:use")
        .await?;
    let mcp_binding = state
        .app
        .store
        .get_bifrost_binding_by_target(
            cp_domain::governance_sync::BifrostEntityKind::VkUserMcp,
            actor.tenant_id,
            None,
            Some(actor.principal_id),
        )
        .await?;
    let upstream_clients = state
        .app
        .bifrost
        .proxy_admin_request("GET", "/api/mcp/clients", None, None)
        .await
        .ok()
        .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok());
    let upstream_sessions = state
        .app
        .bifrost
        .proxy_admin_request("GET", "/api/mcp/sessions", None, None)
        .await
        .ok()
        .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok());
    Ok(Json(serde_json::json!({
        "mcp_vk_binding": mcp_binding,
        "oauth_mode": "per_user_oauth",
        "saas_clients": ["Notion", "Vercel", "Cloudflare"],
        "upstream_clients": upstream_clients,
        "upstream_sessions": upstream_sessions,
    })))
}

/// Initiates or re-authenticates per-user SaaS MCP OAuth against real Bifrost OSS v2.9.1 endpoints:
/// - New connection: `POST /api/mcp/sessions/connect`
/// - Re-authentication: `POST /api/mcp/sessions/{id}/reauth`
/// - Browser flow start: `GET /api/v1/bifrost-admin/api/oauth/per-user/flows/{flow_id}/start`
pub async fn initiate_mcp_oauth(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(client_name): Path<String>,
    body: Option<Json<InitiateMcpOauthReq>>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm_any_project(&state, actor.tenant_id, "bifrost.mcp:use")
        .await?;
    let mcp_binding = state
        .app
        .store
        .get_bifrost_binding_by_target(
            cp_domain::governance_sync::BifrostEntityKind::VkUserMcp,
            actor.tenant_id,
            None,
            Some(actor.principal_id),
        )
        .await?;
    let vk_id = mcp_binding
        .as_ref()
        .map(|b| b.bifrost_object_id.clone())
        .unwrap_or_else(|| "pending_sync".into());

    let req_opt = body.map(|b| b.0).unwrap_or_default();
    let (upstream_path, req_body) = if let Some(session_id) = req_opt
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (
            format!(
                "/api/mcp/sessions/{}/reauth",
                urlencoding::encode(session_id)
            ),
            serde_json::to_vec(&serde_json::json!({ "virtual_key_id": vk_id })).ok(),
        )
    } else {
        // Resolve Bifrost MCP client ID from GET /api/mcp/clients when caller passes client name (e.g. "Notion")
        let mut resolved_client_id = client_name.clone();
        if let Ok(clients_resp) = state
            .app
            .bifrost
            .proxy_admin_request("GET", "/api/mcp/clients", None, None)
            .await
        {
            if let Ok(json) = serde_json::from_slice::<Value>(&clients_resp.body) {
                let arr = json
                    .get("clients")
                    .and_then(|v| v.as_array())
                    .or_else(|| json.as_array());
                if let Some(items) = arr {
                    for c in items {
                        let cid = c.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        let cname = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        if cid.eq_ignore_ascii_case(&client_name)
                            || cname.eq_ignore_ascii_case(&client_name)
                        {
                            if !cid.is_empty() {
                                resolved_client_id = cid.to_string();
                            }
                            break;
                        }
                    }
                }
            }
        }
        (
            "/api/mcp/sessions/connect".to_string(),
            serde_json::to_vec(&serde_json::json!({
                "mcp_client_id": resolved_client_id,
                "mcp_client_name": client_name,
                "virtual_key_id": vk_id,
            }))
            .ok(),
        )
    };

    let upstream = state
        .app
        .bifrost
        .proxy_admin_request("POST", &upstream_path, req_body, Some("application/json"))
        .await?;
    let body_json: Value = serde_json::from_slice(&upstream.body)
        .unwrap_or_else(|_| serde_json::json!({ "status": upstream.status }));
    let flow_start_url = body_json
        .get("flow_id")
        .or_else(|| body_json.get("id"))
        .and_then(|v| v.as_str())
        .map(|fid| {
            format!(
                "/api/v1/bifrost-admin/api/oauth/per-user/flows/{}/start",
                urlencoding::encode(fid)
            )
        });
    Ok(Json(serde_json::json!({
        "client": client_name,
        "virtual_key_id": vk_id,
        "upstream_endpoint": upstream_path,
        "upstream_status": upstream.status,
        "flow_start_url": flow_start_url,
        "oauth": body_json,
    })))
}
