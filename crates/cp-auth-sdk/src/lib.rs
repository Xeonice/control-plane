use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Utc;
use cp_crypto::jws::{decode_jwt_header, verify_jwt_with_jwks, Ed25519PublicJwk};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::RwLock;

#[cfg(feature = "redis-revocation")]
use redis::AsyncCommands;

const DEFAULT_REVOKE_TTL_SECS: u64 = 86_400;

/// Downstream auth cutover mode aligned with HANDOFF v1.1 (`CP_AUTH_MODE=standalone|dual|jwks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CpAuthMode {
    #[serde(alias = "legacy")]
    Standalone,
    Dual,
    #[serde(alias = "cp_only")]
    Jwks,
}

impl Default for CpAuthMode {
    fn default() -> Self {
        Self::Jwks
    }
}

#[derive(Debug, Clone)]
pub struct CpAuthConfig {
    pub jwks_url: Option<String>,
    pub static_jwks: Vec<Ed25519PublicJwk>,
    pub expected_issuer: String,
    pub expected_audience: Option<String>,
    pub mode: CpAuthMode,
    pub legacy_hs256_secret: Option<String>,
    pub trusted_service_key: Option<String>,
    /// Shared lightweight Redis URL (Consensus C: `revoke:jti:*`, `revoke:actor:*`, `revoke:proj:*`).
    /// Leave `None` only for local dev or unit tests (in-memory fallback).
    pub redis_url: Option<String>,
    pub jwks_cache_ttl: Duration,
}

impl Default for CpAuthConfig {
    fn default() -> Self {
        Self {
            jwks_url: None,
            static_jwks: Vec::new(),
            expected_issuer: "control-plane".into(),
            expected_audience: None,
            mode: CpAuthMode::Jwks,
            legacy_hs256_secret: None,
            trusted_service_key: None,
            redis_url: None,
            jwks_cache_ttl: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Error)]
pub enum CpAuthError {
    #[error("missing credentials")]
    MissingCredentials,
    #[error("invalid token: {0}")]
    InvalidToken(String),
    #[error("token revoked: {0}")]
    Revoked(String),
    #[error("forbidden (missing {required_perm}): {message}")]
    Forbidden {
        required_perm: String,
        message: String,
    },
    #[error("jwks fetch failed: {0}")]
    JwksFetch(String),
}

impl IntoResponse for CpAuthError {
    fn into_response(self) -> Response {
        let (status, code, required_perm) = match &self {
            Self::MissingCredentials => (StatusCode::UNAUTHORIZED, "unauthorized", None),
            Self::InvalidToken(_) => (StatusCode::UNAUTHORIZED, "invalid_token", None),
            Self::Revoked(_) => (StatusCode::UNAUTHORIZED, "token_revoked", None),
            Self::Forbidden { required_perm, .. } => (
                StatusCode::FORBIDDEN,
                "forbidden",
                Some(required_perm.clone()),
            ),
            Self::JwksFetch(_) => (StatusCode::SERVICE_UNAVAILABLE, "jwks_unavailable", None),
        };
        let body = serde_json::json!({
            "error": {
                "code": code,
                "message": self.to_string(),
                "required_perm": required_perm,
            }
        });
        (status, Json(body)).into_response()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedPrincipal {
    pub token_type: String,
    pub jti: Option<String>,
    pub sub: String,
    pub actor_type: String,
    pub username: Option<String>,
    pub display_name: Option<String>,
    pub tenant_id: Option<String>,
    pub project_id: Option<String>,
    pub authz_epoch: i64,
    pub is_platform_admin: bool,
    pub tenant_perms: Vec<String>,
    pub project_perms: BTreeMap<String, Vec<String>>,
    pub allowed_projects: Vec<String>,
    pub caps: Vec<String>,
    pub iat: i64,
    pub raw_claims: Value,
}

impl VerifiedPrincipal {
    pub fn has_perm(&self, perm: &str, project_id: Option<&str>) -> bool {
        if self.is_platform_admin {
            return true;
        }
        if self.tenant_perms.iter().any(|p| p == perm || p == "*") {
            return true;
        }
        if let Some(pid) = project_id {
            if let Some(perms) = self.project_perms.get(pid) {
                if perms.iter().any(|p| p == perm || p == "*") {
                    return true;
                }
            }
        }
        if let Some(arr) = self.raw_claims.get("perms").and_then(|v| v.as_array()) {
            if arr.iter().any(|v| v.as_str() == Some(perm)) {
                return true;
            }
        }
        false
    }

    pub fn require_perm(&self, perm: &str, project_id: Option<&str>) -> Result<(), CpAuthError> {
        if self.has_perm(perm, project_id) {
            Ok(())
        } else {
            Err(CpAuthError::Forbidden {
                required_perm: perm.to_string(),
                message: format!("principal '{}' lacks permission '{perm}'", self.sub),
            })
        }
    }

    pub fn has_cap(&self, cap: &str) -> bool {
        self.is_platform_admin || self.caps.iter().any(|c| c == cap)
    }

    pub fn can_access_project(&self, project_id: &str) -> bool {
        self.is_platform_admin
            || self.allowed_projects.iter().any(|p| p == project_id)
            || self.project_perms.contains_key(project_id)
    }
}

// ============================================================================
// Consensus C Shared Redis + InMemory Revocation Store
// Keys: `revoke:jti:{jti}`, `revoke:actor:{tenant}:{actor}`, `revoke:proj:{tenant}:{actor}:{proj}`
// ============================================================================

pub fn key_jti(jti: &str) -> String {
    format!("revoke:jti:{jti}")
}

pub fn key_actor(tenant_id: &str, actor_id: &str) -> String {
    format!("revoke:actor:{tenant_id}:{actor_id}")
}

pub fn key_proj(tenant_id: &str, actor_id: &str, project_id: &str) -> String {
    format!("revoke:proj:{tenant_id}:{actor_id}:{project_id}")
}

pub fn key_epoch(tenant_id: &str, actor_id: &str) -> String {
    format!("revoke:epoch:{tenant_id}:{actor_id}")
}

pub fn key_cp_authz_epoch(actor_id: &str) -> String {
    format!("cp:authz_epoch:{actor_id}")
}

pub struct RevocationState {
    #[cfg(feature = "redis-revocation")]
    redis: Option<redis::aio::ConnectionManager>,
    revoked_before: RwLock<HashMap<String, i64>>,
    revoked_jtis: RwLock<HashMap<String, i64>>,
    min_epochs: RwLock<HashMap<String, i64>>,
}

impl Default for RevocationState {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationState {
    pub fn new() -> Self {
        Self {
            #[cfg(feature = "redis-revocation")]
            redis: None,
            revoked_before: RwLock::new(HashMap::new()),
            revoked_jtis: RwLock::new(HashMap::new()),
            min_epochs: RwLock::new(HashMap::new()),
        }
    }

    #[cfg(feature = "redis-revocation")]
    pub async fn connect_redis(redis_url: &str) -> Result<Self, String> {
        let client = redis::Client::open(redis_url).map_err(|e| format!("invalid REDIS_URL: {e}"))?;
        let conn = redis::aio::ConnectionManager::new(client)
            .await
            .map_err(|e| format!("redis connect failed: {e}"))?;
        Ok(Self {
            redis: Some(conn),
            revoked_before: RwLock::new(HashMap::new()),
            revoked_jtis: RwLock::new(HashMap::new()),
            min_epochs: RwLock::new(HashMap::new()),
        })
    }

    pub fn backend_name(&self) -> &'static str {
        #[cfg(feature = "redis-revocation")]
        if self.redis.is_some() {
            return "redis";
        }
        "in_memory"
    }

    /// Applies an incoming `/internal/auth/revoke` or `/internal/tokens/revoke` webhook payload
    /// into shared Redis (when configured) and local epoch/fallback state.
    pub async fn apply_scoped_revocation(
        &self,
        tenant_id: Option<&str>,
        actor_id: &str,
        project_id: Option<&str>,
        min_authz_epoch: Option<i64>,
        revoke_before: i64,
        jti: Option<&str>,
    ) {
        let tid = tenant_id.filter(|s| !s.trim().is_empty()).unwrap_or("_");
        if let Some(epoch) = min_authz_epoch {
            if project_id.is_none() {
                self.set_min_epoch(actor_id, epoch).await;
            }
        }
        let target_key = match project_id.filter(|s| !s.trim().is_empty()) {
            Some(pid) => key_proj(tid, actor_id, pid),
            None => key_actor(tid, actor_id),
        };

        // Write into local map (used when Redis isn't configured or for project-scoped revocations)
        if min_authz_epoch.is_none() || project_id.is_some() {
            let mut map = self.revoked_before.write().await;
            let entry = map.entry(target_key.clone()).or_insert(0);
            if revoke_before > *entry {
                *entry = revoke_before;
            }
        }
        if let Some(j) = jti.filter(|s| !s.trim().is_empty()) {
            self.revoked_jtis
                .write()
                .await
                .insert(key_jti(j), Utc::now().timestamp() + DEFAULT_REVOKE_TTL_SECS as i64);
        }

        // Persist into shared Redis (Consensus C)
        #[cfg(feature = "redis-revocation")]
        if let Some(conn) = &self.redis {
            let mut c = conn.clone();
            if let Some(j) = jti.filter(|s| !s.trim().is_empty()) {
                let _: Result<(), _> = c.set_ex(key_jti(j), "1", DEFAULT_REVOKE_TTL_SECS).await;
            }
            if let Some(epoch) = min_authz_epoch {
                if project_id.is_none() {
                    let ek = key_epoch(tid, actor_id);
                    let prev_ep: Option<i64> = c.get(&ek).await.ok().flatten();
                    let eff_ep = prev_ep.map_or(epoch, |p| p.max(epoch));
                    let _: Result<(), _> = c.set_ex(&ek, eff_ep, DEFAULT_REVOKE_TTL_SECS).await;
                }
            }
            let existing: Option<i64> = c.get(&target_key).await.ok().flatten();
            let eff = existing.map_or(revoke_before, |p| p.max(revoke_before));
            let _: Result<(), _> = c.set_ex(&target_key, eff, DEFAULT_REVOKE_TTL_SECS).await;
        }
    }

    pub async fn apply_revocation_notice(
        &self,
        actor_id: &str,
        min_authz_epoch: Option<i64>,
        revoke_before: i64,
        jti: Option<&str>,
    ) {
        self.apply_scoped_revocation(None, actor_id, None, min_authz_epoch, revoke_before, jti)
            .await;
    }

    pub async fn record_revocation(&self, actor_id: &str, revoke_before: i64, jti: Option<&str>) {
        self.apply_scoped_revocation(None, actor_id, None, None, revoke_before, jti)
            .await;
    }

    pub async fn set_min_epoch(&self, actor_id: &str, epoch: i64) {
        let mut map = self.min_epochs.write().await;
        let entry = map.entry(actor_id.to_string()).or_insert(0);
        if epoch > *entry {
            *entry = epoch;
        }
    }

    pub async fn is_project_revoked(
        &self,
        tenant_id: Option<&str>,
        actor_id: &str,
        project_id: &str,
        iat: i64,
    ) -> bool {
        let tid = tenant_id.filter(|s| !s.trim().is_empty()).unwrap_or("_");
        let pk = key_proj(tid, actor_id, project_id);

        #[cfg(feature = "redis-revocation")]
        if let Some(conn) = &self.redis {
            let mut c = conn.clone();
            if let Ok(Some(cutoff)) = c.get::<_, Option<i64>>(&pk).await {
                if iat < cutoff {
                    return true;
                }
            }
        }

        if let Some(&cutoff) = self.revoked_before.read().await.get(&pk) {
            if iat < cutoff {
                return true;
            }
        }
        false
    }

    pub async fn check_revoked(
        &self,
        tenant_id: Option<&str>,
        actor_id: &str,
        project_id: Option<&str>,
        iat: i64,
        authz_epoch: i64,
        jti: Option<&str>,
    ) -> Result<(), CpAuthError> {
        let tid = tenant_id.filter(|s| !s.trim().is_empty()).unwrap_or("_");

        // 1. Check Redis shared keys (Consensus C + cp:authz_epoch)
        #[cfg(feature = "redis-revocation")]
        if let Some(conn) = &self.redis {
            let mut c = conn.clone();
            if let Some(j) = jti.filter(|s| !s.is_empty()) {
                if let Ok(Some(_)) = c.get::<_, Option<String>>(key_jti(j)).await {
                    return Err(CpAuthError::Revoked(format!("jti {j} revoked in redis")));
                }
            }
            if let Ok(Some(min_ep)) = c.get::<_, Option<i64>>(key_cp_authz_epoch(actor_id)).await {
                if authz_epoch < min_ep {
                    return Err(CpAuthError::Revoked(format!(
                        "actor {actor_id} authz_epoch {authz_epoch} < cp:authz_epoch {min_ep} in redis"
                    )));
                }
            }
            for t in [tid, "_"] {
                if let Ok(Some(min_ep)) = c.get::<_, Option<i64>>(key_epoch(t, actor_id)).await {
                    if authz_epoch < min_ep {
                        return Err(CpAuthError::Revoked(format!(
                            "actor {actor_id} authz_epoch {authz_epoch} < revoke:epoch {min_ep} in redis"
                        )));
                    }
                }
                if let Ok(Some(cutoff)) = c.get::<_, Option<i64>>(key_actor(t, actor_id)).await {
                    if iat < cutoff {
                        return Err(CpAuthError::Revoked(format!(
                            "actor {actor_id} revoked in redis (< {cutoff})"
                        )));
                    }
                }
            }
            if let Some(pid) = project_id.filter(|s| !s.is_empty()) {
                if let Ok(Some(cutoff)) = c.get::<_, Option<i64>>(key_proj(tid, actor_id, pid)).await {
                    if iat < cutoff {
                        return Err(CpAuthError::Revoked(format!(
                            "actor {actor_id} revoked on project {pid} in redis"
                        )));
                    }
                }
            }
        }

        // 2. Check local state (jti, min_epoch, actor cutoff, project cutoff)
        if let Some(j) = jti {
            if self.revoked_jtis.read().await.contains_key(&key_jti(j)) {
                return Err(CpAuthError::Revoked(format!("jti {j} revoked")));
            }
        }
        if let Some(&min_ep) = self.min_epochs.read().await.get(actor_id) {
            if authz_epoch < min_ep {
                return Err(CpAuthError::Revoked(format!(
                    "actor {actor_id} authz_epoch {authz_epoch} < {min_ep}"
                )));
            }
        }
        let map = self.revoked_before.read().await;
        for t in [tid, "_"] {
            if let Some(&cutoff) = map.get(&key_actor(t, actor_id)) {
                if iat <= cutoff {
                    return Err(CpAuthError::Revoked(format!(
                        "actor {actor_id} tokens issued <= {cutoff} revoked"
                    )));
                }
            }
        }
        if let Some(pid) = project_id.filter(|s| !s.is_empty()) {
            if let Some(&cutoff) = map.get(&key_proj(tid, actor_id, pid)) {
                if iat < cutoff {
                    return Err(CpAuthError::Revoked(format!(
                        "actor {actor_id} revoked on project {pid}"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct JwksWire {
    keys: Vec<Ed25519PublicJwk>,
}

struct JwksCache {
    keys: Vec<Ed25519PublicJwk>,
    fetched_at: Option<Instant>,
}

pub struct CpVerifier {
    config: CpAuthConfig,
    http: reqwest::Client,
    jwks_cache: RwLock<JwksCache>,
    pub revocations: Arc<RevocationState>,
}

impl CpVerifier {
    pub fn new(config: CpAuthConfig) -> Self {
        let initial = config.static_jwks.clone();
        Self {
            config,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("reqwest client"),
            jwks_cache: RwLock::new(JwksCache {
                keys: initial,
                fetched_at: None,
            }),
            revocations: Arc::new(RevocationState::new()),
        }
    }

    /// Production constructor: connects to shared Redis when `config.redis_url` is configured.
    pub async fn connect(config: CpAuthConfig) -> Result<Self, String> {
        #[cfg(feature = "redis-revocation")]
        let revocations = match config.redis_url.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(url) => Arc::new(RevocationState::connect_redis(url).await?),
            None => Arc::new(RevocationState::new()),
        };
        #[cfg(not(feature = "redis-revocation"))]
        let revocations = Arc::new(RevocationState::new());

        let initial = config.static_jwks.clone();
        Ok(Self {
            config,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("reqwest client"),
            jwks_cache: RwLock::new(JwksCache {
                keys: initial,
                fetched_at: None,
            }),
            revocations,
        })
    }

    pub async fn refresh_jwks(&self) -> Result<Vec<Ed25519PublicJwk>, CpAuthError> {
        let Some(url) = &self.config.jwks_url else {
            return Ok(self.config.static_jwks.clone());
        };
        let doc: JwksWire = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| CpAuthError::JwksFetch(e.to_string()))?
            .json()
            .await
            .map_err(|e| CpAuthError::JwksFetch(e.to_string()))?;

        let mut combined = self.config.static_jwks.clone();
        for k in doc.keys {
            if !combined.iter().any(|existing| existing.kid == k.kid) {
                combined.push(k);
            }
        }
        let mut cache = self.jwks_cache.write().await;
        cache.keys = combined.clone();
        cache.fetched_at = Some(Instant::now());
        Ok(combined)
    }

    async fn get_jwks_for_kid(&self, kid: &str) -> Result<Vec<Ed25519PublicJwk>, CpAuthError> {
        let needs_refresh = {
            let cache = self.jwks_cache.read().await;
            let has_kid = cache.keys.iter().any(|k| k.kid == kid);
            let expired = cache
                .fetched_at
                .map(|t| t.elapsed() >= self.config.jwks_cache_ttl)
                .unwrap_or(true);
            (!has_kid || expired) && self.config.jwks_url.is_some()
        };
        if needs_refresh {
            self.refresh_jwks().await
        } else {
            Ok(self.jwks_cache.read().await.keys.clone())
        }
    }

    pub async fn verify_bearer(&self, raw_jwt: &str) -> Result<VerifiedPrincipal, CpAuthError> {
        let token = raw_jwt.trim();
        let hdr = decode_jwt_header(token).map_err(|e| CpAuthError::InvalidToken(e.to_string()))?;

        if hdr.alg == "HS256" && matches!(self.config.mode, CpAuthMode::Dual | CpAuthMode::Standalone)
        {
            return self.verify_legacy_hs256(token).await;
        }
        if self.config.mode == CpAuthMode::Standalone {
            return Err(CpAuthError::InvalidToken(
                "standalone mode only accepts local HS256 tokens".into(),
            ));
        }

        let keys = self.get_jwks_for_kid(&hdr.kid).await?;
        let (_, claims) = verify_jwt_with_jwks::<Value>(
            token,
            &keys,
            Some(self.config.expected_issuer.as_str()),
        )
        .map_err(|e| CpAuthError::InvalidToken(e.to_string()))?;

        if let Some(req_aud) = &self.config.expected_audience {
            let aud_ok = match claims.get("aud") {
                Some(Value::String(s)) => s == req_aud,
                Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(req_aud.as_str())),
                _ => false,
            };
            if !aud_ok {
                return Err(CpAuthError::InvalidToken(format!(
                    "audience mismatch, expected '{req_aud}'"
                )));
            }
        }

        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CpAuthError::InvalidToken("missing sub claim".into()))?
            .to_string();
        let iat = claims.get("iat").and_then(|v| v.as_i64()).unwrap_or(0);
        let authz_epoch = claims
            .get("authz_epoch")
            .and_then(|v| v.as_i64())
            .unwrap_or(1);
        let jti = claims
            .get("jti")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let tenant_id = claims
            .get("tenant_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let project_id = claims
            .get("project_id")
            .or_else(|| claims.get("workspace_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        self.revocations
            .check_revoked(
                tenant_id.as_deref(),
                &sub,
                project_id.as_deref(),
                iat,
                authz_epoch,
                jti.as_deref(),
            )
            .await?;

        Ok(build_verified_principal(sub, jti, authz_epoch, iat, claims))
    }

    async fn verify_legacy_hs256(&self, token: &str) -> Result<VerifiedPrincipal, CpAuthError> {
        let secret = self
            .config
            .legacy_hs256_secret
            .as_deref()
            .ok_or_else(|| CpAuthError::InvalidToken("legacy HS256 secret not configured".into()))?;
        let mut val = Validation::new(Algorithm::HS256);
        val.validate_aud = false;
        let td = jsonwebtoken::decode::<Value>(
            token,
            &DecodingKey::from_secret(secret.as_bytes()),
            &val,
        )
        .map_err(|e| CpAuthError::InvalidToken(format!("legacy hs256: {e}")))?;

        let claims = td.claims;
        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .unwrap_or("legacy")
            .to_string();
        let iat = claims.get("iat").and_then(|v| v.as_i64()).unwrap_or(0);
        let tid = claims.get("tenant_id").and_then(|v| v.as_str());
        self.revocations
            .check_revoked(tid, &sub, None, iat, 1, None)
            .await?;

        let mut vp = build_verified_principal(sub, None, 1, iat, claims);
        vp.token_type = "legacy.hs256".into();
        Ok(vp)
    }

    pub async fn verify_headers(
        &self,
        headers: &HeaderMap,
    ) -> Result<VerifiedPrincipal, CpAuthError> {
        if let Some(auth) = headers.get(http::header::AUTHORIZATION) {
            if let Ok(s) = auth.to_str() {
                if let Some(raw) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
                    return self.verify_bearer(raw).await;
                }
            }
        }

        if let Some(expected_key) = &self.config.trusted_service_key {
            let provided = headers
                .get("x-service-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !expected_key.is_empty() && provided == expected_key {
                let actor_id = headers
                    .get("x-actor-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("system")
                    .to_string();
                let tenant_id = headers
                    .get("x-tenant-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let actor_type = headers
                    .get("x-actor-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("system")
                    .to_string();
                return Ok(VerifiedPrincipal {
                    token_type: "trusted_service_header".into(),
                    jti: None,
                    sub: actor_id,
                    actor_type,
                    username: None,
                    display_name: Some("Internal Service".into()),
                    tenant_id,
                    project_id: None,
                    authz_epoch: 1,
                    is_platform_admin: true,
                    tenant_perms: vec![],
                    project_perms: BTreeMap::new(),
                    allowed_projects: vec![],
                    caps: vec![],
                    iat: Utc::now().timestamp(),
                    raw_claims: serde_json::json!({ "trusted_header": true }),
                });
            }
        }

        Err(CpAuthError::MissingCredentials)
    }
}

fn build_verified_principal(
    sub: String,
    jti: Option<String>,
    authz_epoch: i64,
    iat: i64,
    claims: Value,
) -> VerifiedPrincipal {
    let token_type = claims
        .get("typ")
        .and_then(|v| v.as_str())
        .unwrap_or("cp.access")
        .to_string();
    let actor_type = claims
        .get("actor_type")
        .and_then(|v| v.as_str())
        .unwrap_or("human")
        .to_string();
    let username = claims
        .get("username")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let display_name = claims
        .get("display_name")
        .or_else(|| claims.get("actor_display_name"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let tenant_id = claims
        .get("tenant_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let project_id = claims
        .get("project_id")
        .or_else(|| claims.get("workspace_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let is_platform_admin = claims
        .get("is_platform_admin")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tenant_perms = extract_str_vec(claims.get("tenant_perms"));
    let allowed_projects = extract_str_vec(claims.get("allowed_projects"));
    let caps = extract_str_vec(claims.get("caps"));

    let mut project_perms = BTreeMap::new();
    if let Some(obj) = claims.get("project_perms").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            project_perms.insert(k.clone(), extract_str_vec(Some(v)));
        }
    }

    VerifiedPrincipal {
        token_type,
        jti,
        sub,
        actor_type,
        username,
        display_name,
        tenant_id,
        project_id,
        authz_epoch,
        is_platform_admin,
        tenant_perms,
        project_perms,
        allowed_projects,
        caps,
        iat,
        raw_claims: claims,
    }
}

fn extract_str_vec(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

// ============================================================================
// Axum Extractor (`CpAuth`)
// ============================================================================

pub trait HasCpVerifier {
    fn cp_verifier(&self) -> &CpVerifier;
}

impl HasCpVerifier for CpVerifier {
    fn cp_verifier(&self) -> &CpVerifier {
        self
    }
}

impl<T: HasCpVerifier> HasCpVerifier for Arc<T> {
    fn cp_verifier(&self) -> &CpVerifier {
        self.as_ref().cp_verifier()
    }
}

pub struct CpAuth(pub VerifiedPrincipal);

impl<S> FromRequestParts<S> for CpAuth
where
    S: HasCpVerifier + Send + Sync,
{
    type Rejection = CpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let verified = state.cp_verifier().verify_headers(&parts.headers).await?;
        Ok(CpAuth(verified))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cp_crypto::jws::Ed25519Keypair;

    #[tokio::test]
    async fn verifies_eddsa_enforces_project_and_actor_revocation() {
        let kp = Ed25519Keypair::generate("cp-ed25519-sdk-1");
        let verifier = CpVerifier::new(CpAuthConfig {
            static_jwks: vec![kp.public_jwk()],
            expected_issuer: "control-plane".into(),
            expected_audience: Some("filebase".into()),
            trusted_service_key: Some("svc-secret".into()),
            ..Default::default()
        });

        let now = Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": "control-plane",
            "aud": "filebase",
            "typ": "cp.cap.filebase",
            "jti": "fb_123",
            "sub": "u_zhangsan",
            "actor_type": "human",
            "tenant_id": "t_acme",
            "project_id": "p_alpha",
            "authz_epoch": 2,
            "allowed_projects": ["p_alpha"],
            "caps": ["read", "preview"],
            "iat": now,
            "exp": now + 300,
        });
        let jwt = kp.sign_jwt(&claims).unwrap();

        let vp = verifier.verify_bearer(&jwt).await.unwrap();
        assert_eq!(vp.sub, "u_zhangsan");
        assert!(vp.has_cap("read"));
        assert!(!vp.has_cap("download"));

        // Project-scoped revocation on p_beta MUST NOT affect p_alpha!
        verifier
            .revocations
            .apply_scoped_revocation(Some("t_acme"), "u_zhangsan", Some("p_beta"), None, now + 1, None)
            .await;
        assert!(verifier.verify_bearer(&jwt).await.is_ok());

        // Project-scoped revocation on p_alpha MUST block p_alpha immediately!
        verifier
            .revocations
            .apply_scoped_revocation(Some("t_acme"), "u_zhangsan", Some("p_alpha"), None, now + 1, None)
            .await;
        let err = verifier.verify_bearer(&jwt).await.unwrap_err();
        assert!(matches!(err, CpAuthError::Revoked(_)));

        // Trusted headers still work for internal sync
        let mut headers = HeaderMap::new();
        headers.insert("x-service-key", "svc-secret".parse().unwrap());
        headers.insert("x-actor-id", "u_admin".parse().unwrap());
        headers.insert("x-tenant-id", "t_acme".parse().unwrap());
        let trusted = verifier.verify_headers(&headers).await.unwrap();
        assert_eq!(trusted.token_type, "trusted_service_header");
        assert!(trusted.is_platform_admin);
    }
}
