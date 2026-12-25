pub mod assets;
pub mod audit;
pub mod auth;
pub mod bifrost_proxy;
pub mod iam;
pub mod internal;
pub mod tokens;

use crate::state::AppState;
use axum::extract::State;
use axum::http::{HeaderValue, Method};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::Value;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = if state.config.cors_origins.is_empty() {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers(Any)
    } else {
        let origins: Vec<HeaderValue> = state
            .config
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
                Method::OPTIONS,
            ])
            .allow_headers(Any)
    };

    Router::new()
        // Health, Well-Known JWKS, OpenAPI, System Meta
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/.well-known/jwks.json", get(tokens::jwks))
        .route("/openapi.json", get(openapi_spec))
        .route("/api/v1/system/meta", get(system_meta))
        // AuthN
        .route("/api/v1/auth/login", post(auth::login_local))
        .route("/api/v1/auth/refresh", post(auth::refresh))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/change-password", post(auth::change_password))
        .route("/api/v1/auth/mfa/setup", post(auth::setup_mfa))
        .route("/api/v1/auth/mfa/enable", post(auth::enable_mfa))
        .route("/api/v1/auth/pats", get(auth::list_pats).post(auth::create_pat))
        .route("/api/v1/auth/pats/{id}", delete(auth::revoke_pat))
        .route("/api/v1/auth/sso/{slug}/authorize", get(auth::sso_authorize))
        .route("/api/v1/auth/sso/{slug}/callback", post(auth::sso_callback))
        .route("/api/v1/auth/ldap/{slug}/login", post(auth::ldap_login))
        // IAM
        .route("/api/v1/iam/overview", get(iam::overview))
        .route("/api/v1/iam/permissions", get(iam::permission_catalog))
        .route("/api/v1/iam/tenants", get(iam::list_tenants).post(iam::create_tenant))
        .route("/api/v1/iam/tenants/{id}", patch(iam::update_tenant))
        .route("/api/v1/iam/tenants/{id}/suspend", post(iam::suspend_tenant))
        .route("/api/v1/iam/projects", get(iam::list_projects).post(iam::create_project))
        .route("/api/v1/iam/projects/{id}", patch(iam::update_project))
        .route("/api/v1/iam/projects/{id}/archive", post(iam::archive_project))
        .route("/api/v1/iam/principals", get(iam::list_principals).post(iam::create_principal))
        .route("/api/v1/iam/principals/{id}/disable", post(iam::disable_principal))
        .route("/api/v1/iam/principals/{id}/enable", post(iam::enable_principal))
        .route("/api/v1/iam/roles", get(iam::list_roles).post(iam::create_role))
        .route("/api/v1/iam/roles/{id}", patch(iam::update_role).delete(iam::delete_role))
        .route(
            "/api/v1/iam/policy-profiles",
            get(iam::list_policy_profiles).post(iam::create_policy_profile),
        )
        .route("/api/v1/iam/policy-profiles/{id}", patch(iam::update_policy_profile))
        .route(
            "/api/v1/iam/role-bindings",
            get(iam::list_role_bindings).post(iam::create_role_binding),
        )
        .route("/api/v1/iam/role-bindings/{id}", delete(iam::delete_role_binding))
        .route("/api/v1/iam/rbac/simulate", post(iam::simulate_rbac))
        .route("/api/v1/iam/idps", get(iam::list_idps).post(iam::upsert_idp))
        .route("/api/v1/iam/bifrost/bindings", get(iam::list_bifrost_bindings))
        .route("/api/v1/iam/bifrost/reconcile", post(iam::trigger_bifrost_reconcile))
        .route("/api/v1/iam/outbox", get(iam::list_outbox))
        .route("/api/v1/iam/signing-keys/rotate", post(tokens::rotate_signing_key))
        .route(
            "/api/v1/iam/signing-keys/{kid}/retire",
            post(tokens::retire_signing_key),
        )
        .route("/api/v1/iam/projects/sync-all", post(iam::sync_all_projects))
        // Tokens & Self-Service Bifrost VK + per_user_oauth MCP
        .route("/api/v1/tokens/filebase", post(tokens::mint_filebase))
        .route("/api/v1/tokens/memory", post(tokens::mint_memory))
        .route("/api/v1/bifrost/my-vk", get(iam::get_my_vk))
        .route("/api/v1/bifrost/my-vk/rotate", post(iam::rotate_my_vk))
        .route("/api/v1/bifrost/mcp-oauth/status", get(iam::mcp_oauth_status))
        .route(
            "/api/v1/bifrost/mcp-oauth/{client}/authorize",
            post(iam::initiate_mcp_oauth),
        )
        // Bifrost Admin Plane RBAC Proxy (:15000 takeover)
        .route(
            "/api/v1/bifrost-admin/{*path}",
            axum::routing::any(bifrost_proxy::proxy_bifrost_admin),
        )
        // Unified Audit
        .route("/api/v1/audit/events", get(audit::query_audit))
        // Internal Service-to-Service (v1.1 canonical `/internal/v1/*` + legacy `/internal/*` aliases)
        .route(
            "/internal/v1/tokens/mint-sandbox-bundle",
            post(internal::mint_sandbox_bundle),
        )
        .route(
            "/internal/v1/revocations",
            post(internal::force_revoke),
        )
        .route(
            "/internal/v1/audit/ingest",
            post(internal::ingest_audit),
        )
        .route(
            "/internal/v1/egress/resolve",
            get(internal::resolve_egress).post(internal::resolve_egress),
        )
        .route(
            "/internal/v1/worker/drain",
            post(internal::drain_outbox),
        )
        .route(
            "/internal/tokens/mint-sandbox-bundle",
            post(internal::mint_sandbox_bundle),
        )
        .route("/internal/revocations", post(internal::force_revoke))
        .route("/internal/audit/ingest", post(internal::ingest_audit))
        .route("/internal/worker/drain", post(internal::drain_outbox))
        // Embedded React SPA Fallback
        .fallback(assets::serve_spa)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn healthz() -> Json<Value> {
    Json(serde_json::json!({ "status": "ok", "service": "control-plane" }))
}

async fn readyz(State(state): State<Arc<AppState>>) -> Json<Value> {
    let has_key = state.app.store.get_active_signing_key().await.ok().flatten().is_some();
    let bifrost_ok = state.app.bifrost.health_check().await;
    Json(serde_json::json!({
        "status": if has_key { "ready" } else { "initializing" },
        "signing_key_ready": has_key,
        "bifrost_reachable": bifrost_ok,
        "store_mode": state.config.store_mode,
    }))
}

async fn system_meta(State(state): State<Arc<AppState>>) -> Json<Value> {
    let idps = state.app.list_idp_providers().await.unwrap_or_default();
    let enabled_idps: Vec<Value> = idps
        .into_iter()
        .filter(|i| i.enabled)
        .map(|i| {
            serde_json::json!({
                "slug": i.slug,
                "display_name": i.display_name,
                "protocol": i.protocol,
            })
        })
        .collect();
    Json(serde_json::json!({
        "service": "control-plane",
        "version": env!("CARGO_PKG_VERSION"),
        "env_label": state.env_label,
        "store_mode": state.config.store_mode,
        "enabled_idps": enabled_idps,
    }))
}

async fn openapi_spec() -> Json<Value> {
    Json(serde_json::json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Unified User Control Plane API",
            "version": "1.1.0",
            "description": "Baseline User Control Plane (HANDOFF v1.1) governing identity, 3-layer RBAC, Ed25519 JWKS, 6h sandbox bundle + dual LLM/MCP VKs, Zero-Secret egress forward_auth, Bifrost dual-plane takeover, and unified audit across agent-hub, filebase, mem0 and bifrost."
        },
        "paths": {
            "/.well-known/jwks.json": { "get": { "summary": "Ed25519 RFC 8037 Public JWKS" } },
            "/api/v1/auth/login": { "post": { "summary": "Local Argon2id + TOTP MFA Login" } },
            "/api/v1/auth/refresh": { "post": { "summary": "Refresh Token Rotation with Reuse Detection" } },
            "/api/v1/auth/me": { "get": { "summary": "Current Principal & Effective Permissions" } },
            "/api/v1/iam/tenants": { "get": { "summary": "List Tenants" }, "post": { "summary": "Create Tenant" } },
            "/api/v1/iam/projects": { "get": { "summary": "List Projects" }, "post": { "summary": "Create Unified Project/Workspace" } },
            "/api/v1/iam/principals": { "get": { "summary": "List Principals" }, "post": { "summary": "Create User or Service Account" } },
            "/api/v1/iam/principals/{id}/disable": { "post": { "summary": "Freeze Principal (<1s 4-Way Revocation)" } },
            "/api/v1/iam/roles": { "get": { "summary": "List System & Custom Roles" }, "post": { "summary": "Create Custom Role" } },
            "/api/v1/iam/policy-profiles": { "get": { "summary": "List Policy Profiles" }, "post": { "summary": "Create Policy Profile" } },
            "/api/v1/iam/role-bindings": { "get": { "summary": "List Role Bindings" }, "post": { "summary": "Grant or Explicit Deny Role Binding" } },
            "/api/v1/iam/rbac/simulate": { "post": { "summary": "5-Step RBAC Simulator with Explain Trace" } },
            "/api/v1/tokens/filebase": { "post": { "summary": "Mint Filebase Capability + DLP JWT" } },
            "/api/v1/tokens/memory": { "post": { "summary": "Mint Mem0 Scope Capability JWT" } },
            "/api/v1/bifrost-admin/{path}": { "get": { "summary": "RBAC-Protected Bifrost :15000 Admin Proxy" } },
            "/api/v1/audit/events": { "get": { "summary": "Query Unified Append-Only Audit Trail" } },
            "/api/v1/bifrost/mcp-oauth/status": { "get": { "summary": "Per-User SaaS MCP OAuth Status (vk_user_mcp)" } },
            "/internal/v1/tokens/mint-sandbox-bundle": { "post": { "summary": "Mint Attenuated 6h Sandbox Bundle (LLM + MCP Dual VKs)" } },
            "/internal/v1/egress/resolve": { "get": { "summary": "Zero-Secret Phase 2 Caddy forward_auth Credential Resolver" } },
            "/internal/v1/audit/ingest": { "post": { "summary": "Ingest Downstream Audit Batch ({ source_service, events })" } },
            "/internal/v1/revocations": { "post": { "summary": "Trigger Emergency Revocation Cascade" } }
        }
    }))
}
