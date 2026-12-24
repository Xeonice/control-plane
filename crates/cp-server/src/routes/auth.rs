use crate::auth_extract::{build_request_context, AuthActor};
use crate::error::ApiResult;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::Json;
use cp_app::auth::{CreatePatRequest, LoginLocalRequest};
use cp_domain::audit::ActorKind;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct RefreshReq {
    pub refresh_token: String,
    pub tenant_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct LogoutReq {
    pub refresh_token: String,
}

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
pub struct EnableMfaReq {
    pub totp_code: String,
}

#[derive(Deserialize)]
pub struct MeQuery {
    pub tenant_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct SsoAuthQuery {
    pub redirect_uri: String,
}

#[derive(Deserialize)]
pub struct SsoCallbackReq {
    pub code: String,
    pub redirect_uri: String,
}

#[derive(Deserialize)]
pub struct LdapLoginReq {
    pub username: String,
    pub password: String,
}

pub async fn login_local(
    State(state): State<Arc<AppState>>,
    parts: Parts,
    Json(req): Json<LoginLocalRequest>,
) -> ApiResult<Json<Value>> {
    let ctx = build_request_context(&parts, &req.username, ActorKind::Human);
    let resp = state.app.login_local(req, &ctx).await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

pub async fn refresh(
    State(state): State<Arc<AppState>>,
    parts: Parts,
    Json(req): Json<RefreshReq>,
) -> ApiResult<Json<Value>> {
    let ctx = build_request_context(&parts, "refresh", ActorKind::Human);
    let resp = state
        .app
        .refresh_session(&req.refresh_token, req.tenant_id, &ctx)
        .await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

pub async fn logout(
    State(state): State<Arc<AppState>>,
    parts: Parts,
    Json(req): Json<LogoutReq>,
) -> ApiResult<Json<Value>> {
    let ctx = build_request_context(&parts, "logout", ActorKind::Human);
    state.app.logout(&req.refresh_token, &ctx).await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn me(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Query(q): Query<MeQuery>,
) -> ApiResult<Json<Value>> {
    let resp = state
        .app
        .get_me_context(actor.principal_id, q.tenant_id.or(actor.tenant_id))
        .await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

pub async fn change_password(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<ChangePasswordReq>,
) -> ApiResult<Json<Value>> {
    state
        .app
        .change_password(
            actor.principal_id,
            &req.current_password,
            &req.new_password,
            &actor.ctx,
        )
        .await?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn setup_mfa(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    let resp = state.app.setup_mfa(actor.principal_id, &actor.ctx).await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

pub async fn enable_mfa(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<EnableMfaReq>,
) -> ApiResult<Json<Value>> {
    let resp = state
        .app
        .enable_mfa(actor.principal_id, &req.totp_code, &actor.ctx)
        .await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

pub async fn list_pats(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
) -> ApiResult<Json<Value>> {
    let items = state.app.list_pats(actor.principal_id).await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

pub async fn create_pat(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Json(req): Json<CreatePatRequest>,
) -> ApiResult<Json<Value>> {
    actor
        .require_perm(&state, actor.tenant_id, None, "cp.token:manage_self")
        .await?;
    let (raw, token) = state
        .app
        .create_pat(actor.principal_id, req, &actor.ctx)
        .await?;
    Ok(Json(serde_json::json!({
        "token_once": raw,
        "record": token,
    })))
}

pub async fn revoke_pat(
    State(state): State<Arc<AppState>>,
    actor: AuthActor,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let is_admin = actor
        .require_perm(&state, actor.tenant_id, None, "cp.token:revoke_any")
        .await
        .is_ok();
    let revoked = state
        .app
        .revoke_pat(actor.principal_id, id, is_admin, &actor.ctx)
        .await?;
    Ok(Json(serde_json::json!({ "revoked": revoked })))
}

pub async fn sso_authorize(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    Query(q): Query<SsoAuthQuery>,
) -> ApiResult<Json<Value>> {
    let (url, state_tok, nonce) = state
        .app
        .start_oidc_login(&slug, &q.redirect_uri)
        .await?;
    Ok(Json(serde_json::json!({
        "authorize_url": url,
        "state": state_tok,
        "nonce": nonce,
    })))
}

pub async fn sso_callback(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    parts: Parts,
    Json(req): Json<SsoCallbackReq>,
) -> ApiResult<Json<Value>> {
    let ctx = build_request_context(&parts, &format!("sso:{slug}"), ActorKind::Human);
    let resp = state
        .app
        .complete_oidc_callback(&slug, &req.code, &req.redirect_uri, &ctx)
        .await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

pub async fn ldap_login(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    parts: Parts,
    Json(req): Json<LdapLoginReq>,
) -> ApiResult<Json<Value>> {
    let ctx = build_request_context(&parts, &req.username, ActorKind::Human);
    let resp = state
        .app
        .login_ldap(&slug, &req.username, &req.password, &ctx)
        .await?;
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}
