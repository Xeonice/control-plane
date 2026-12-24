use crate::auth_extract::AuthActor;
use crate::error::ApiResult;
use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use cp_app::tokens::{MintFilebaseTokenRequest, MintMemoryTokenRequest};
use serde_json::Value;
use std::sync::Arc;

pub async fn jwks(State(state): State<Arc<AppState>>) -> ApiResult<Json<Value>> {
    let doc = state.app.jwks_document().await?;
    Ok(Json(serde_json::to_value(doc).unwrap_or_default()))
}

pub async fn rotate_signing_key(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, None, None, "cp.tenant:manage")
        .await?;
    let key = state.app.rotate_signing_key(&actor.ctx).await?;
    Ok(Json(serde_json::to_value(key).unwrap_or_default()))
}

pub async fn mint_filebase(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<MintFilebaseTokenRequest>,
) -> ApiResult<Json<Value>> {
    let minted = state
        .app
        .mint_filebase_token(actor.principal_id, req, &actor.ctx)
        .await?;
    Ok(Json(serde_json::to_value(minted).unwrap_or_default()))
}

pub async fn mint_memory(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<MintMemoryTokenRequest>,
) -> ApiResult<Json<Value>> {
    let minted = state
        .app
        .mint_memory_token(actor.principal_id, req, &actor.ctx)
        .await?;
    Ok(Json(serde_json::to_value(minted).unwrap_or_default()))
}
