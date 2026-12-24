use crate::auth_extract::AuthActor;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use cp_domain::audit::AuditOutcome;
use cp_domain::error::DomainError;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

/// Bifrost `:15000` Admin Plane RBAC Takeover Proxy.
/// 1. Enforces granular Control Plane RBAC (`bifrost.provider:*`, `bifrost.mcp_server:*`, `bifrost.routing:manage`, `bifrost.logs:read`).
/// 2. Blocks direct writes to `/api/governance/*` so Control Plane PolicyProfile stays SSOT.
/// 3. Row-filters `/api/logs*` for non-platform-admins to only return records matching their tenant's managed Bifrost VKs/customers!
/// 4. Injects Basic Auth + `X-CP-Bifrost-Bridge` secret upstream (never exposed to browser).
/// 5. Records redacted audit trail on every admin mutation.
pub async fn proxy_bifrost_admin(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    method: Method,
    Path(subpath): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let clean_path = format!("/{}", subpath.trim_start_matches('/'));
    let is_read = matches!(method, Method::GET | Method::HEAD);

    // Prevent bypassing Control Plane SSOT via direct governance mutation
    if clean_path.starts_with("/api/governance") && !is_read {
        return Err(ApiError(DomainError::forbidden(
            "Direct mutation of Bifrost governance objects is blocked; manage Tenants/Projects/PolicyProfiles in Control Plane instead",
            Some("bifrost.vk:manage"),
        )));
    }

    // Map Bifrost admin path to exact RBAC permission
    let required_perm = resolve_bifrost_admin_perm(&clean_path, is_read);
    if required_perm == "bifrost.mcp:use" {
        actor
            .require_perm_any_project(&state, actor.tenant_id, required_perm)
            .await?;
    } else {
        let perm_tenant = if required_perm.starts_with("bifrost.provider")
            || required_perm.starts_with("bifrost.mcp_server")
            || required_perm == "bifrost.routing:manage"
        {
            None
        } else {
            actor.tenant_id
        };
        actor
            .require_perm(&state, perm_tenant, None, required_perm)
            .await?;
    }

    let path_and_query = match uri.query() {
        Some(q) => format!("{clean_path}?{q}"),
        None => clean_path.clone(),
    };
    let req_ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let body_vec = if body.is_empty() {
        None
    } else {
        Some(body.to_vec())
    };
    let parsed_req_json = body_vec
        .as_deref()
        .and_then(|b| serde_json::from_slice::<Value>(b).ok());

    let upstream = state
        .app
        .bifrost
        .proxy_admin_request(method.as_str(), &path_and_query, body_vec, req_ct)
        .await?;

    // Row-level tenant isolation on Bifrost logs for non-platform-admins
    let mut final_body = upstream.body;
    if is_read && clean_path.starts_with("/api/logs") && !actor.is_platform_admin {
        if let Some(tid) = actor.tenant_id {
            let tenant_bindings = state.app.list_bifrost_bindings(Some(tid), None).await?;
            let allowed_ids: HashSet<String> = tenant_bindings
                .into_iter()
                .map(|b| b.bifrost_object_id)
                .collect();
            if let Ok(mut json) = serde_json::from_slice::<Value>(&final_body) {
                filter_bifrost_logs_by_tenant(&mut json, &allowed_ids);
                if let Ok(serialized) = serde_json::to_vec(&json) {
                    final_body = serialized;
                }
            }
        }
    }

    // Audit every write/mutation performed through Bifrost Admin Proxy
    if !is_read {
        let outcome = if upstream.status < 400 {
            AuditOutcome::Success
        } else {
            AuditOutcome::Error
        };
        state
            .app
            .record_audit(
                &actor.ctx,
                actor.tenant_id,
                None,
                format!("bifrost.admin.{}", method.as_str().to_ascii_lowercase()),
                "bifrost_admin",
                clean_path,
                outcome,
                None,
                parsed_req_json,
                serde_json::json!({
                    "upstream_status": upstream.status,
                    "required_perm": required_perm,
                }),
            )
            .await;
    }

    let status = StatusCode::from_u16(upstream.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp = (status, final_body).into_response();
    if let Ok(hv) = HeaderValue::from_str(&upstream.content_type) {
        resp.headers_mut()
            .insert(axum::http::header::CONTENT_TYPE, hv);
    }
    Ok(resp)
}

fn resolve_bifrost_admin_perm(path: &str, is_read: bool) -> &'static str {
    if path.starts_with("/api/oauth/per-user/") || path.starts_with("/api/mcp/sessions") {
        // User-level per-user OAuth flows & MCP session connect/reauth require only `bifrost.mcp:use`
        "bifrost.mcp:use"
    } else if path.starts_with("/api/providers") {
        if is_read {
            "bifrost.provider:read"
        } else {
            "bifrost.provider:manage"
        }
    } else if path.starts_with("/api/mcp") {
        if is_read {
            "bifrost.mcp_server:read"
        } else {
            "bifrost.mcp_server:manage"
        }
    } else if path.starts_with("/api/logs") || path.starts_with("/api/analytics") {
        "bifrost.logs:read"
    } else if path.starts_with("/api/governance") {
        "bifrost.vk:manage"
    } else {
        "bifrost.routing:manage"
    }
}

fn filter_bifrost_logs_by_tenant(val: &mut Value, allowed_ids: &HashSet<String>) {
    let keep = |item: &Value| -> bool {
        let vk = item
            .get("virtual_key_id")
            .and_then(|v| v.as_str())
            .map(|id| allowed_ids.contains(id))
            .unwrap_or(false);
        let cust = item
            .get("customer_id")
            .and_then(|v| v.as_str())
            .map(|id| allowed_ids.contains(id))
            .unwrap_or(false);
        let team = item
            .get("team_id")
            .and_then(|v| v.as_str())
            .map(|id| allowed_ids.contains(id))
            .unwrap_or(false);
        vk || cust || team
    };

    if let Some(arr) = val.get_mut("logs").and_then(|v| v.as_array_mut()) {
        arr.retain(keep);
    } else if let Some(arr) = val.as_array_mut() {
        arr.retain(keep);
    }
}
