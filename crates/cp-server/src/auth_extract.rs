use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use cp_app::RequestContext;
use cp_crypto::jws::{verify_jwt_with_jwks, Ed25519PublicJwk};
use cp_domain::audit::ActorKind;
use cp_domain::error::DomainError;
use cp_domain::identity::PrincipalKind;
use cp_domain::token_issuance::AccessTokenClaims;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AuthActor {
    pub principal_id: Uuid,
    pub username: String,
    pub actor_kind: ActorKind,
    pub tenant_id: Option<Uuid>,
    pub is_platform_admin: bool,
    pub scoped_perms: Option<Vec<String>>,
    pub ctx: RequestContext,
}

impl AuthActor {
    pub async fn require_perm(
        &self,
        state: &AppState,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        perm: &str,
    ) -> Result<(), ApiError> {
        if let Some(scoped) = &self.scoped_perms {
            if !scoped.iter().any(|p| p == perm) {
                return Err(ApiError(DomainError::forbidden(
                    format!("PAT is not scoped for permission '{perm}'"),
                    Some(perm),
                )));
            }
        }
        state
            .app
            .require_permission(
                self.principal_id,
                tenant_id.or(self.tenant_id),
                project_id,
                perm,
            )
            .await
            .map(|_| ())
            .map_err(ApiError)
    }

    /// Checks whether the actor holds `perm` at platform/tenant level OR in at least one active
    /// project within their tenant (used for personal self-service flows like per-user MCP OAuth).
    pub async fn require_perm_any_project(
        &self,
        state: &AppState,
        tenant_id: Option<Uuid>,
        perm: &str,
    ) -> Result<(), ApiError> {
        if self.require_perm(state, tenant_id, None, perm).await.is_ok() {
            return Ok(());
        }
        if let Some(tid) = tenant_id.or(self.tenant_id) {
            if let Ok(projects) = state.app.list_projects(Some(tid)).await {
                for proj in projects {
                    if self
                        .require_perm(state, Some(tid), Some(proj.id), perm)
                        .await
                        .is_ok()
                    {
                        return Ok(());
                    }
                }
            }
        }
        Err(ApiError(DomainError::forbidden(
            format!("missing required permission '{perm}'"),
            Some(perm),
        )))
    }
}

pub fn build_request_context(parts: &Parts, actor_id: &str, kind: ActorKind) -> RequestContext {
    let request_id = parts
        .headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let source_ip = parts
        .headers
        .get("x-forwarded-for")
        .or_else(|| parts.headers.get("x-real-ip"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or(s).trim().to_string());
    let user_agent = parts
        .headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    RequestContext {
        actor_id: actor_id.to_string(),
        actor_kind: kind,
        request_id,
        source_ip,
        user_agent,
    }
}

impl FromRequestParts<Arc<AppState>> for AuthActor {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let raw_token = extract_bearer_or_cookie(parts).ok_or_else(|| {
            ApiError(DomainError::Unauthorized(
                "missing Bearer token or session cookie".into(),
            ))
        })?;

        // 1. PAT / Service Account opaque token
        if raw_token.starts_with("cp_pat_") || raw_token.starts_with("cp_sa_") {
            let (principal, pat) = state.app.authenticate_pat(&raw_token).await?;
            let eff = state
                .app
                .evaluate_principal_authz(principal.id, pat.tenant_id.or(principal.primary_tenant_id), None)
                .await?;
            let kind = match principal.kind {
                PrincipalKind::Human => ActorKind::Human,
                PrincipalKind::ServiceAccount => ActorKind::ServiceAccount,
            };
            let ctx = build_request_context(parts, &principal.id.to_string(), kind);
            return Ok(AuthActor {
                principal_id: principal.id,
                username: principal.username,
                actor_kind: kind,
                tenant_id: pat.tenant_id.or(principal.primary_tenant_id),
                is_platform_admin: eff.is_platform_admin && pat.scoped_perms.is_none(),
                scoped_perms: pat.scoped_perms,
                ctx,
            });
        }

        // 2. Ed25519 JWT (`cp.access`)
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
        let (_, claims) = verify_jwt_with_jwks::<AccessTokenClaims>(
            &raw_token,
            &pub_jwks,
            Some(&state.app.config.issuer),
        )
        .map_err(|e| ApiError(DomainError::Unauthorized(format!("invalid access token: {e}"))))?;

        let principal_id = Uuid::parse_str(&claims.sub)
            .map_err(|_| ApiError(DomainError::Unauthorized("invalid sub uuid".into())))?;

        // Check revocation cache & live authz_epoch
        if state.app.revocation_cache.is_jti_revoked(&claims.jti).await? {
            return Err(ApiError(DomainError::Unauthorized("token jti revoked".into())));
        }
        if let Some(current_epoch) = state
            .app
            .revocation_cache
            .get_authz_epoch(principal_id)
            .await?
        {
            if claims.authz_epoch < current_epoch {
                return Err(ApiError(DomainError::Unauthorized(
                    "token authz_epoch superseded (revoked)".into(),
                )));
            }
        }
        // Double-check principal active status & authz_epoch (revoked/disabled returns 401 per HANDOFF §1.4)
        let principal = state
            .app
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| ApiError(DomainError::Unauthorized("principal not found".into())))?;
        if claims.authz_epoch < principal.authz_epoch {
            return Err(ApiError(DomainError::Unauthorized(
                "token authz_epoch superseded".into(),
            )));
        }
        if principal.status != cp_domain::identity::PrincipalStatus::Active {
            return Err(ApiError(DomainError::Unauthorized(format!(
                "principal account is {}",
                principal.status.as_str()
            ))));
        }

        let kind = match principal.kind {
            PrincipalKind::Human => ActorKind::Human,
            PrincipalKind::ServiceAccount => ActorKind::ServiceAccount,
        };
        let tenant_id = claims
            .tenant_id
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
            .or(principal.primary_tenant_id);
        let ctx = build_request_context(parts, &principal_id.to_string(), kind);

        Ok(AuthActor {
            principal_id,
            username: claims.username,
            actor_kind: kind,
            tenant_id,
            is_platform_admin: claims.is_platform_admin,
            scoped_perms: None,
            ctx,
        })
    }
}

fn extract_bearer_or_cookie(parts: &Parts) -> Option<String> {
    if let Some(auth) = parts.headers.get(axum::http::header::AUTHORIZATION) {
        if let Ok(s) = auth.to_str() {
            if let Some(raw) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
                return Some(raw.trim().to_string());
            }
        }
    }
    if let Some(cookie_hdr) = parts.headers.get(axum::http::header::COOKIE) {
        if let Ok(raw) = cookie_hdr.to_str() {
            for pair in raw.split(';') {
                let mut kv = pair.trim().splitn(2, '=');
                if kv.next() == Some("cp_access_token") {
                    if let Some(val) = kv.next() {
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extractor for service-to-service `/internal/*` endpoints protected by `X-Service-Key`.
pub struct InternalServiceAuth {
    pub caller_service: String,
    pub ctx: RequestContext,
}

impl FromRequestParts<Arc<AppState>> for InternalServiceAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let provided = parts
            .headers
            .get("x-service-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if provided.is_empty() {
            return Err(ApiError(DomainError::Unauthorized(
                "missing X-Service-Key".into(),
            )));
        }

        // First match per-service isolated keys (`CP_SERVICE_KEYS`), then fallback global key
        let matched_service = state
            .config
            .service_keys
            .iter()
            .find(|(_, k)| k.as_str() == provided)
            .map(|(svc, _)| svc.clone());

        let caller = if let Some(svc) = matched_service {
            svc
        } else if !state.internal_service_key.is_empty() && provided == state.internal_service_key {
            parts
                .headers
                .get("x-caller-service")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("internal-service")
                .to_string()
        } else {
            return Err(ApiError(DomainError::Unauthorized(
                "invalid X-Service-Key".into(),
            )));
        };

        let ctx = build_request_context(parts, &caller, ActorKind::System);
        Ok(Self {
            caller_service: caller,
            ctx,
        })
    }
}
