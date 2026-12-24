use crate::auth_extract::AuthActor;
use crate::error::ApiResult;
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::Json;
use cp_domain::audit::AuditQuery;
use serde_json::Value;
use std::sync::Arc;

pub async fn query_audit(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(mut q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    if !actor.is_platform_admin {
        q.tenant_id = actor.tenant_id;
    }
    actor
        .require_perm(&state, q.tenant_id, None, "cp.audit:read")
        .await?;
    let items = state.app.query_audit(&q).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}
