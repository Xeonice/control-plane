use crate::auth_extract::InternalServiceAuth;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use cp_crypto::jws::{verify_jwt_with_jwks, Ed25519PublicJwk};
use cp_domain::audit::{ActorKind, AuditOutcome, AuditRecord};
use cp_domain::error::DomainError;
use cp_domain::token_issuance::{MintSandboxBundleRequest, SandboxTokenClaims};
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Deserialize)]
pub struct ForceRevokeReq {
    pub principal_id: Uuid,
    #[serde(default)]
    pub project_id: Option<Uuid>,
    #[serde(default = "default_true")]
    pub pause_sandboxes: bool,
    #[serde(default = "default_reason")]
    pub reason: String,
}

fn default_true() -> bool {
    true
}
fn default_reason() -> String {
    "internal_force_revoke".into()
}

/// Flexible v1.1 wire event accepting both `HANDOFF.md §1.4` (`{ source_service, events }`)
/// and direct `AuditRecord` batches (`{ records }`).
#[derive(Deserialize)]
pub struct WireAuditEvent {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub occurred_at: Option<String>,
    #[serde(default)]
    pub source_service: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    pub actor_id: String,
    #[serde(default)]
    pub actor_kind: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub source_ip: Option<String>,
    pub action: String,
    #[serde(default)]
    pub resource_type: Option<String>,
    #[serde(default)]
    pub resource_id: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub before_state: Option<Value>,
    #[serde(default)]
    pub after_state: Option<Value>,
    #[serde(default)]
    pub details: Option<Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum IngestAuditReq {
    V1Batch {
        source_service: String,
        events: Vec<WireAuditEvent>,
    },
    RecordsBatch {
        records: Vec<AuditRecord>,
    },
}

fn parse_actor_kind(raw: Option<&str>) -> ActorKind {
    match raw.unwrap_or("human").to_ascii_lowercase().as_str() {
        "service_account" | "service" => ActorKind::ServiceAccount,
        "agent_runtime" | "agent" | "sandbox" => ActorKind::AgentRuntime,
        "system" => ActorKind::System,
        _ => ActorKind::Human,
    }
}

fn parse_outcome(raw: Option<&str>) -> AuditOutcome {
    match raw.unwrap_or("success").to_ascii_lowercase().as_str() {
        "denied" | "forbidden" => AuditOutcome::Denied,
        "error" | "failed" => AuditOutcome::Error,
        // Accept both canonical "success" and legacy downstream "allowed"
        _ => AuditOutcome::Success,
    }
}

pub async fn mint_sandbox_bundle(
    State(state): State<Arc<AppState>>,
    auth: InternalServiceAuth,
    Json(req): Json<MintSandboxBundleRequest>,
) -> ApiResult<Json<Value>> {
    let bundle = state.app.mint_sandbox_bundle(req, &auth.ctx).await?;
    Ok(Json(serde_json::to_value(bundle).unwrap_or_default()))
}

pub async fn force_revoke(
    State(state): State<Arc<AppState>>,
    auth: InternalServiceAuth,
    Json(req): Json<ForceRevokeReq>,
) -> ApiResult<Json<Value>> {
    let epoch = state
        .app
        .force_revoke_principal_tokens(
            req.principal_id,
            req.project_id,
            req.pause_sandboxes,
            &req.reason,
            &auth.ctx,
        )
        .await?;
    Ok(Json(serde_json::json!({ "authz_epoch": epoch })))
}

pub async fn ingest_audit(
    State(state): State<Arc<AppState>>,
    auth: InternalServiceAuth,
    Json(req): Json<IngestAuditReq>,
) -> ApiResult<Json<Value>> {
    let records = match req {
        IngestAuditReq::RecordsBatch { records } => records,
        IngestAuditReq::V1Batch {
            source_service,
            events,
        } => events
            .into_iter()
            .map(|ev| {
                let parsed_id = ev
                    .id
                    .as_deref()
                    .and_then(|s| Uuid::parse_str(s).ok())
                    .unwrap_or_else(Uuid::new_v4);
                let occurred_at = ev
                    .occurred_at
                    .as_deref()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(Utc::now);
                let mut details = ev.details.unwrap_or_else(|| serde_json::json!({}));
                if let Some(orig_id) = ev.id {
                    if Uuid::parse_str(&orig_id).is_err() {
                        if let Some(obj) = details.as_object_mut() {
                            obj.insert("original_event_id".into(), Value::String(orig_id));
                        }
                    }
                }
                AuditRecord {
                    id: parsed_id,
                    occurred_at,
                    source_service: ev.source_service.unwrap_or_else(|| source_service.clone()),
                    tenant_id: ev.tenant_id.as_deref().and_then(|s| Uuid::parse_str(s).ok()),
                    project_id: ev
                        .project_id
                        .as_deref()
                        .and_then(|s| Uuid::parse_str(s).ok()),
                    actor_id: ev.actor_id,
                    actor_kind: parse_actor_kind(ev.actor_kind.as_deref()),
                    request_id: ev
                        .request_id
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| auth.ctx.request_id.clone()),
                    source_ip: ev.source_ip,
                    action: ev.action,
                    resource_type: ev.resource_type.unwrap_or_else(|| "downstream".into()),
                    resource_id: ev.resource_id.unwrap_or_else(|| "-".into()),
                    outcome: parse_outcome(ev.outcome.as_deref()),
                    before_state: ev.before_state,
                    after_state: ev.after_state,
                    details,
                }
            })
            .collect(),
    };
    let inserted = state.app.ingest_downstream_audit(records).await?;
    Ok(Json(serde_json::json!({ "inserted": inserted })))
}

/// Zero-Secret Sandbox Phase 2 Caddy `forward_auth` resolver (`GET /internal/v1/egress/resolve`).
/// Accepts `SANDBOX_JWT` via `Authorization: Bearer <jwt>` OR Anthropic `x-api-key: <jwt>`,
/// inspects `X-Original-Uri`, and returns response headers copied directly upstream by Caddy
/// (`Authorization`, `x-api-key`, `X-Tenant-Id`, `X-Actor-Id`, `X-Session-Id`, `X-Request-Id`).
pub async fn resolve_egress(
    State(state): State<Arc<AppState>>,
    auth: InternalServiceAuth,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let raw_jwt = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(DomainError::Unauthorized(
                "missing Bearer or x-api-key SANDBOX_JWT for egress resolve".into(),
            ))
        })?;

    let jwks_doc = state.app.jwks_document().await?;
    let pub_jwks: Vec<Ed25519PublicJwk> = jwks_doc
        .keys
        .into_iter()
        .map(|k| Ed25519PublicJwk {
            kty: k.kty,
            crv: k.crv,
            alg: k.alg,
            key_use: k.key_use,
            kid: k.kid,
            x: k.x,
        })
        .collect();
    let (_, sb_claims) = verify_jwt_with_jwks::<SandboxTokenClaims>(
        raw_jwt,
        &pub_jwks,
        Some(&state.app.config.issuer),
    )
    .map_err(|e| ApiError(DomainError::Unauthorized(format!("invalid sandbox jwt: {e}"))))?;

    if state
        .app
        .revocation_cache
        .is_jti_revoked(&sb_claims.jti)
        .await?
    {
        return Err(ApiError(DomainError::Unauthorized(
            "sandbox jwt jti revoked".into(),
        )));
    }

    let original_uri = headers
        .get("x-original-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/v1/messages");

    let resolved = state
        .app
        .resolve_egress_headers(&sb_claims, original_uri, &auth.ctx)
        .await?;

    let mut resp = StatusCode::OK.into_response();
    let hdrs = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&resolved.authorization) {
        hdrs.insert(axum::http::header::AUTHORIZATION, v);
    }
    if let Some(ref api_key) = resolved.x_api_key {
        if let Ok(v) = HeaderValue::from_str(api_key) {
            hdrs.insert("x-api-key", v);
        }
    }
    if let Ok(v) = HeaderValue::from_str(&resolved.tenant_id) {
        hdrs.insert("X-Tenant-Id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&resolved.actor_id) {
        hdrs.insert("X-Actor-Id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&resolved.session_id) {
        hdrs.insert("X-Session-Id", v);
    }
    if let Ok(v) = HeaderValue::from_str(&auth.ctx.request_id) {
        hdrs.insert("X-Request-Id", v);
    }
    Ok(resp)
}

pub async fn drain_outbox(
    State(state): State<Arc<AppState>>,
    _auth: InternalServiceAuth,
) -> ApiResult<Json<Value>> {
    let processed = state.worker.drain_outbox(100).await;
    Ok(Json(serde_json::json!({ "processed": processed })))
}
