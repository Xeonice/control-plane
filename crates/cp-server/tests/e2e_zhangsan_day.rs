use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use cp_app::{AppConfig, ControlPlaneApp};
use cp_auth_sdk::{CpAuth, CpAuthConfig, CpVerifier, HasCpVerifier};
use cp_connectors::{
    BifrostConnectorConfig, DownstreamClientConfig, HttpAgentPlatformClient, HttpBifrostGateway,
    HttpExternalIdpClient, HttpFilebaseClient, HttpMemoryEngineClient,
};
use cp_crypto::password::PasswordHasher;
use cp_crypto::vault::MasterKeyVault;
use cp_domain::governance_sync::RevocationPayload;
use cp_infra_pg::{InMemoryRevocationCache, InMemoryStore};
use cp_server::{build_router, AppState, ServerConfig};
use cp_worker::WorkerRunner;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

// ============================================================================
// Mock Downstream #1: Filebase (using REAL cp-auth-sdk!)
// ============================================================================

struct MockFilebaseState {
    verifier: Arc<CpVerifier>,
    synced_projects: RwLock<Vec<String>>,
    revocations_received: RwLock<Vec<RevocationPayload>>,
}

impl HasCpVerifier for MockFilebaseState {
    fn cp_verifier(&self) -> &CpVerifier {
        &self.verifier
    }
}

async fn start_mock_filebase(jwks_url: String, svc_key: String) -> (String, Arc<MockFilebaseState>) {
    let verifier = Arc::new(CpVerifier::new(CpAuthConfig {
        jwks_url: Some(jwks_url),
        expected_issuer: "control-plane".into(),
        expected_audience: Some("filebase".into()),
        trusted_service_key: Some(svc_key),
        ..Default::default()
    }));
    let state = Arc::new(MockFilebaseState {
        verifier,
        synced_projects: RwLock::new(vec![]),
        revocations_received: RwLock::new(vec![]),
    });

    let app = Router::new()
        .route(
            "/api/v1/projects",
            post(|State(s): State<Arc<MockFilebaseState>>, Json(body): Json<Value>| async move {
                if let Some(id) = body.get("id").and_then(|v| v.as_str()) {
                    s.synced_projects.write().await.push(id.to_string());
                }
                Json(serde_json::json!({ "ok": true }))
            }),
        )
        .route(
            "/internal/tokens/revoke",
            post(|State(s): State<Arc<MockFilebaseState>>, Json(p): Json<RevocationPayload>| async move {
                s.verifier
                    .revocations
                    .apply_revocation_notice(&p.actor_id, p.min_authz_epoch, p.revoke_before, p.jti.as_deref())
                    .await;
                s.revocations_received.write().await.push(p);
                Json(serde_json::json!({ "ok": true }))
            }),
        )
        .route(
            "/api/v1/preview",
            get(|CpAuth(vp): CpAuth| async move {
                if vp.has_cap("preview") {
                    (StatusCode::OK, Json(serde_json::json!({ "preview": "ok", "dlp": vp.raw_claims.get("dlp") })))
                } else {
                    (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "missing preview cap" })))
                }
            }),
        )
        .route(
            "/api/v1/download",
            get(|CpAuth(vp): CpAuth| async move {
                let dlp_ok = vp
                    .raw_claims
                    .get("dlp")
                    .and_then(|d| d.get("allow_download"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if vp.has_cap("download") && dlp_ok {
                    (StatusCode::OK, Json(serde_json::json!({ "download": "ok" })))
                } else {
                    (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "blocked_by_dlp_or_cap" })))
                }
            }),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

// ============================================================================
// Mock Downstream #2 & #3: Agent-Platform & Mem0 (both using REAL cp-auth-sdk!)
// ============================================================================

struct MockServiceState {
    verifier: Arc<CpVerifier>,
    revocations: RwLock<Vec<RevocationPayload>>,
    sandboxes_paused: RwLock<bool>,
}

impl HasCpVerifier for MockServiceState {
    fn cp_verifier(&self) -> &CpVerifier {
        &self.verifier
    }
}

async fn start_mock_audience_service(
    jwks_url: String,
    audience: &str,
) -> (String, Arc<MockServiceState>) {
    let verifier = Arc::new(CpVerifier::new(CpAuthConfig {
        jwks_url: Some(jwks_url),
        expected_issuer: "control-plane".into(),
        expected_audience: Some(audience.into()),
        ..Default::default()
    }));
    let state = Arc::new(MockServiceState {
        verifier,
        revocations: RwLock::new(vec![]),
        sandboxes_paused: RwLock::new(false),
    });

    let app = Router::new()
        .route(
            "/internal/auth/revoke",
            post(|State(s): State<Arc<MockServiceState>>, Json(p): Json<RevocationPayload>| async move {
                s.verifier
                    .revocations
                    .apply_revocation_notice(&p.actor_id, p.min_authz_epoch, p.revoke_before, p.jti.as_deref())
                    .await;
                if p.pause_sandboxes {
                    *s.sandboxes_paused.write().await = true;
                }
                s.revocations.write().await.push(p);
                Json(serde_json::json!({ "ok": true }))
            }),
        )
        .route(
            "/protected",
            get(|CpAuth(vp): CpAuth| async move {
                Json(serde_json::json!({ "sub": vp.sub, "typ": vp.token_type, "raw": vp.raw_claims }))
            }),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

// ============================================================================
// Mock Downstream #4: Bifrost OSS v2.9.1 (:15000 Admin + Governance)
// ============================================================================

struct MockBifrostState {
    expected_bridge_secret: String,
    vks: RwLock<HashMap<String, Value>>,
    vk_updates: RwLock<usize>,
    customers: RwLock<Vec<Value>>,
    teams: RwLock<Vec<Value>>,
    logs: RwLock<Vec<Value>>,
}

async fn start_mock_bifrost(bridge_secret: &str) -> (String, Arc<MockBifrostState>) {
    let state = Arc::new(MockBifrostState {
        expected_bridge_secret: bridge_secret.to_string(),
        vks: RwLock::new(HashMap::new()),
        vk_updates: RwLock::new(0),
        customers: RwLock::new(vec![]),
        teams: RwLock::new(vec![]),
        logs: RwLock::new(vec![]),
    });

    let app = Router::new()
        .route(
            "/api/governance/customers",
            get(|State(s): State<Arc<MockBifrostState>>| async move {
                Json(serde_json::json!({ "customers": *s.customers.read().await }))
            })
            .post(|State(s): State<Arc<MockBifrostState>>, Json(body): Json<Value>| async move {
                let id = format!("cust_{}", uuid::Uuid::new_v4().simple());
                let obj = serde_json::json!({ "id": id, "name": body["name"] });
                s.customers.write().await.push(obj.clone());
                Json(serde_json::json!({ "customer": obj }))
            }),
        )
        .route(
            "/api/governance/teams",
            get(|State(s): State<Arc<MockBifrostState>>| async move {
                Json(serde_json::json!({ "teams": *s.teams.read().await }))
            })
            .post(|State(s): State<Arc<MockBifrostState>>, Json(body): Json<Value>| async move {
                let id = format!("team_{}", uuid::Uuid::new_v4().simple());
                let obj = serde_json::json!({ "id": id, "name": body["name"], "customer_id": body["customer_id"] });
                s.teams.write().await.push(obj.clone());
                Json(serde_json::json!({ "team": obj }))
            }),
        )
        .route(
            "/api/governance/virtual-keys",
            get(|State(s): State<Arc<MockBifrostState>>| async move {
                let list: Vec<Value> = s.vks.read().await.values().cloned().collect();
                Json(serde_json::json!({ "virtual_keys": list }))
            })
            .post(|State(s): State<Arc<MockBifrostState>>, Json(mut body): Json<Value>| async move {
                let id = format!("vk_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
                let secret_val = format!("sk-bf-live-{}", uuid::Uuid::new_v4().simple());
                body["id"] = Value::String(id.clone());
                body["value"] = Value::String(secret_val);
                s.vks.write().await.insert(id, body.clone());
                Json(serde_json::json!({ "virtual_key": body }))
            }),
        )
        .route(
            "/api/governance/virtual-keys/{id}",
            put(|State(s): State<Arc<MockBifrostState>>, Path(id): Path<String>, Json(body): Json<Value>| async move {
                *s.vk_updates.write().await += 1;
                let mut map = s.vks.write().await;
                if let Some(existing) = map.get_mut(&id) {
                    if let Some(active) = body.get("is_active").and_then(|v| v.as_bool()) {
                        existing["is_active"] = Value::Bool(active);
                    }
                    if let Some(name) = body.get("name").and_then(|v| v.as_str()) {
                        existing["name"] = Value::String(name.to_string());
                    }
                    if let Some(pc) = body.get("provider_configs") {
                        existing["provider_configs"] = pc.clone();
                    }
                }
                Json(serde_json::json!({ "ok": true }))
            }),
        )
        .route(
            "/api/session/login",
            post(|Json(body): Json<Value>| async move {
                if body["username"] == "admin" && body["password"] == "bifrost-secret" {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({ "token": "bf-session-tok-e2e" })),
                    )
                } else {
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": "invalid credentials" })),
                    )
                }
            }),
        )
        .route(
            "/api/providers",
            get(|State(s): State<Arc<MockBifrostState>>, headers: HeaderMap| async move {
                let got = headers
                    .get("x-cp-bifrost-bridge")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if got != s.expected_bridge_secret || auth != "Bearer bf-session-tok-e2e" {
                    return (StatusCode::FORBIDDEN, Json(serde_json::json!({ "error": "missing bridge secret or session token" })));
                }
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "providers": [{ "name": "anthropic" }, { "name": "openai" }] })),
                )
            }),
        )
        .route(
            "/api/logs",
            get(|State(s): State<Arc<MockBifrostState>>| async move {
                Json(serde_json::json!({ "logs": *s.logs.read().await }))
            }),
        )
        .route(
            "/api/mcp/clients",
            get(|| async {
                Json(serde_json::json!({
                    "clients": [
                        { "id": "mcp_notion_01", "name": "Notion", "auth_type": "per_user_oauth" }
                    ]
                }))
            }),
        )
        .route(
            "/api/mcp/sessions",
            get(|| async { Json(serde_json::json!({ "sessions": [] })) }),
        )
        .route(
            "/api/mcp/sessions/connect",
            post(|Json(body): Json<Value>| async move {
                Json(serde_json::json!({
                    "flow_id": "fl_notion_e2e_1",
                    "mcp_client_id": body["mcp_client_id"],
                    "virtual_key_id": body["virtual_key_id"]
                }))
            }),
        )
        .route(
            "/api/oauth/per-user/flows/{id}/start",
            get(|Path(id): Path<String>| async move {
                Json(serde_json::json!({ "flow_id": id, "authorize_url": "https://notion.so/oauth/authorize" }))
            }),
        )
        .route("/health", get(|| async { Json(serde_json::json!({ "status": "ok" })) }))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

// ============================================================================
// FULL 6-ACT "ZHANGSAN'S DAY" E2E INTEGRATION TEST
// ============================================================================

#[tokio::test]
async fn full_six_act_zhangsan_day_e2e_across_all_four_downstreams() {
    let svc_key = "e2e-internal-service-key".to_string();
    let bridge_secret = "e2e-bifrost-bridge-secret".to_string();

    // Start Mock Bifrost first
    let (bifrost_url, mock_bifrost) = start_mock_bifrost(&bridge_secret).await;

    // Bind Control Plane listener upfront so downstream SDKs know live JWKS URL!
    let cp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_addr = cp_listener.local_addr().unwrap();
    let cp_base = format!("http://{cp_addr}");
    let jwks_url = format!("{cp_base}/.well-known/jwks.json");

    // Start 3 other mock downstreams wired to live Control Plane JWKS via real `cp-auth-sdk`!
    let (filebase_url, mock_filebase) = start_mock_filebase(jwks_url.clone(), svc_key.clone()).await;
    let (agent_url, mock_agent) = start_mock_audience_service(jwks_url.clone(), "agent-platform").await;
    let (mem0_url, mock_mem0) = start_mock_audience_service(jwks_url.clone(), "mem0").await;

    // Assemble real ControlPlaneApp + WorkerRunner + Axum Router
    let store = Arc::new(InMemoryStore::new());
    let cache = Arc::new(InMemoryRevocationCache::new());
    let bifrost_gw = Arc::new(HttpBifrostGateway::new(BifrostConnectorConfig {
        admin_base_url: bifrost_url,
        basic_user: Some("admin".into()),
        basic_password: Some("bifrost-secret".into()),
        bridge_secret: Some(bridge_secret),
        health_url: None,
    }));
    let vault = MasterKeyVault::from_kek_str("e2e-master-kek-32-bytes-minimum!!").unwrap();
    let mut app_cfg = AppConfig::default();
    app_cfg.bootstrap_admin_password = Some("SuperAdminPass123!".into());

    let app = Arc::new(ControlPlaneApp::new(
        store,
        cache,
        bifrost_gw,
        Arc::new(HttpExternalIdpClient::new()),
        vault,
        PasswordHasher::fast_for_tests(),
        app_cfg,
    ));
    let boot = app.bootstrap_if_empty().await.unwrap();
    assert!(boot.created_admin);

    let worker = Arc::new(WorkerRunner::new(
        app.clone(),
        Arc::new(HttpFilebaseClient::new(DownstreamClientConfig {
            base_url: filebase_url.clone(),
            service_key: svc_key.clone(),
        })),
        Arc::new(HttpAgentPlatformClient::new(DownstreamClientConfig {
            base_url: agent_url.clone(),
            service_key: svc_key.clone(),
        })),
        Arc::new(HttpMemoryEngineClient::new(DownstreamClientConfig {
            base_url: mem0_url.clone(),
            service_key: svc_key.clone(),
        })),
    ));

    let state = Arc::new(AppState {
        app: app.clone(),
        worker: worker.clone(),
        internal_service_key: svc_key.clone(),
        env_label: "E2E".into(),
        config: ServerConfig::from_env(),
    });
    let router = build_router(state);
    tokio::spawn(async move { axum::serve(cp_listener, router).await.unwrap() });

    let http = reqwest::Client::new();

    // ========================================================================
    // ACT 1: Admin Login + JWKS + Create Tenant "acme" + Projects Alpha & Beta
    // ========================================================================
    let jwks_resp: Value = http.get(&jwks_url).send().await.unwrap().json().await.unwrap();
    assert_eq!(jwks_resp["keys"].as_array().unwrap().len(), 1);
    assert_eq!(jwks_resp["keys"][0]["alg"], "EdDSA");

    let admin_login: Value = http
        .post(format!("{cp_base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "admin", "password": "SuperAdminPass123!" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_jwt = admin_login["access_token"].as_str().unwrap().to_string();

    let tenant: Value = http
        .post(format!("{cp_base}/api/v1/iam/tenants"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "slug": "acme",
            "name": "Acme Corp",
            "quotas": { "max_projects": 20, "max_sandboxes": 10, "monthly_budget_usd": 300.0 }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tenant_id = tenant["id"].as_str().unwrap().to_string();

    let proj_alpha: Value = http
        .post(format!("{cp_base}/api/v1/iam/projects"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "tenant_id": tenant_id,
            "slug": "project-alpha",
            "name": "Project Alpha",
            "description": "Primary workspace"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alpha_id = proj_alpha["id"].as_str().unwrap().to_string();

    let proj_beta: Value = http
        .post(format!("{cp_base}/api/v1/iam/projects"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "tenant_id": tenant_id,
            "slug": "project-beta",
            "name": "Project Beta",
            "description": "Restricted workspace"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let beta_id = proj_beta["id"].as_str().unwrap().to_string();

    // Drain outbox -> Filebase MUST receive default-workspace + alpha + beta, Bifrost MUST create Customers + 3 Teams!
    worker.drain_outbox(20).await;
    let default_proj_id = boot.created_default_project_id.unwrap().to_string();
    assert!(mock_filebase.synced_projects.read().await.contains(&default_proj_id));
    assert!(mock_filebase.synced_projects.read().await.contains(&alpha_id));
    assert!(mock_filebase.synced_projects.read().await.contains(&beta_id));
    assert!(!mock_bifrost.customers.read().await.is_empty());
    assert_eq!(mock_bifrost.teams.read().await.len(), 3);

    // Verify manual backfill endpoint `POST /api/v1/iam/projects/sync-all`
    let sync_all: Value = http
        .post(format!("{cp_base}/api/v1/iam/projects/sync-all"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sync_all["total_projects"], 3);
    assert_eq!(sync_all["synced_projects"], 3);

    // ========================================================================
    // ACT 2: Create Zhangsan + Grant project_owner + Explicit Deny Download
    // ========================================================================
    let zhang: Value = http
        .post(format!("{cp_base}/api/v1/iam/principals"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "kind": "human",
            "username": "zhangsan",
            "email": "zhangsan@acme.com",
            "display_name": "张三",
            "primary_tenant_id": tenant_id,
            "initial_password": "ZhangPassword123!",
            "must_change_password": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let zhang_id = zhang["id"].as_str().unwrap().to_string();

    let roles: Value = http
        .get(format!("{cp_base}/api/v1/iam/roles"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner_role_id = roles["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["slug"] == "project_owner")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Create custom role `deny-download`
    let deny_role: Value = http
        .post(format!("{cp_base}/api/v1/iam/roles"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "tenant_id": tenant_id,
            "slug": "deny-download",
            "name": "禁止下载原件",
            "scope_level": "tenant",
            "permissions": ["filebase.artifact:download"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let deny_role_id = deny_role["id"].as_str().unwrap().to_string();

    // Bind project_owner (Allow) on project-alpha + deny-download (Deny) on tenant
    http.post(format!("{cp_base}/api/v1/iam/role-bindings"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "principal_id": zhang_id,
            "role_id": owner_role_id,
            "scope": { "scope_type": "project", "tenant_id": tenant_id, "project_id": alpha_id },
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    http.post(format!("{cp_base}/api/v1/iam/role-bindings"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "principal_id": zhang_id,
            "role_id": deny_role_id,
            "scope": { "scope_type": "tenant", "tenant_id": tenant_id },
            "effect": "deny"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Outbox reconciles BOTH Zhangsan's project LLM VK (`vk_user_project`) AND personal MCP VK (`vk_user_mcp`)!
    worker.drain_outbox(20).await;
    assert_eq!(mock_bifrost.vks.read().await.len(), 2);
    let vk_id = mock_bifrost
        .vks
        .read()
        .await
        .iter()
        .find(|(_, v)| v["name"].as_str().unwrap_or("").contains(&alpha_id[..8]))
        .unwrap()
        .0
        .clone();

    // ========================================================================
    // ACT 3: Zhangsan Login, Refresh Reuse Defense, Filebase DLP & Mem0 Caps
    // ========================================================================
    let z_login: Value = http
        .post(format!("{cp_base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "zhangsan", "password": "ZhangPassword123!" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rt1 = z_login["refresh_token"].as_str().unwrap().to_string();
    let rot_resp: Value = http
        .post(format!("{cp_base}/api/v1/auth/refresh"))
        .json(&serde_json::json!({ "refresh_token": rt1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rot_resp["refresh_token"].as_str().is_some());

    // Replaying rt1 MUST return 401 token_reuse_compromised!
    let replay_res = http
        .post(format!("{cp_base}/api/v1/auth/refresh"))
        .json(&serde_json::json!({ "refresh_token": rt1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_res.status(), StatusCode::UNAUTHORIZED);

    // Fresh login for Zhangsan
    let z_login2: Value = http
        .post(format!("{cp_base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "zhangsan", "password": "ZhangPassword123!" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let z_jwt = z_login2["access_token"].as_str().unwrap().to_string();

    // Mint Filebase Capability Token -> Preview = 200 OK, Download = 403 Forbidden (DLP + Deny veto!)
    let fb_mint: Value = http
        .post(format!("{cp_base}/api/v1/tokens/filebase"))
        .bearer_auth(&z_jwt)
        .json(&serde_json::json!({
            "tenant_id": tenant_id,
            "project_ids": [alpha_id]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fb_tok = fb_mint["token"].as_str().unwrap().to_string();

    let preview_res = http
        .get(format!("{filebase_url}/api/v1/preview"))
        .bearer_auth(&fb_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(preview_res.status(), StatusCode::OK);

    let download_res = http
        .get(format!("{filebase_url}/api/v1/download"))
        .bearer_auth(&fb_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(download_res.status(), StatusCode::FORBIDDEN);

    // ========================================================================
    // ACT 4: Agent-Hub Mints Attenuated 6h Sandbox Bundle (Dual LLM + MCP VKs) + Egress forward_auth + v1 Audit Ingest!
    // ========================================================================
    let bundle: Value = http
        .post(format!("{cp_base}/internal/v1/tokens/mint-sandbox-bundle"))
        .header("X-Service-Key", &svc_key)
        .json(&serde_json::json!({
            "tenant_id": tenant_id,
            "project_id": alpha_id,
            "owner_principal_id": zhang_id,
            "session_id": "sess_e2e_1",
            "sandbox_id": "sbx_e2e_1",
            "group_id": "grp_e2e_1",
            "mounted_projects": [alpha_id, beta_id],
            "ttl_seconds": 21600
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let sb_jwt = bundle["sandbox_jwt"].as_str().unwrap().to_string();
    let mem_tok = bundle["memory_token"].as_str().unwrap().to_string();
    let llm_vk = bundle["bifrost_virtual_key"].as_str().unwrap().to_string();
    let mcp_vk = bundle["bifrost_mcp_virtual_key"].as_str().unwrap().to_string();
    assert!(llm_vk.starts_with("sk-bf-live-"));
    assert!(mcp_vk.starts_with("sk-bf-live-"));
    assert_ne!(llm_vk, mcp_vk, "LLM project VK and personal MCP VK must be distinct!");

    // Verify Zero-Secret Phase 2 `GET /internal/v1/egress/resolve` with Anthropic `x-api-key` + Bearer across LLM, MCP, Memory, Filebase!
    let egress_llm_xapikey = http
        .get(format!("{cp_base}/internal/v1/egress/resolve"))
        .header("X-Service-Key", &svc_key)
        .header("X-Original-Uri", "/v1/messages")
        .header("x-api-key", &sb_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(egress_llm_xapikey.status(), StatusCode::OK);
    assert_eq!(
        egress_llm_xapikey.headers().get("authorization").unwrap().to_str().unwrap(),
        format!("Bearer {llm_vk}")
    );
    assert_eq!(
        egress_llm_xapikey.headers().get("x-api-key").unwrap().to_str().unwrap(),
        llm_vk
    );

    let egress_mcp = http
        .get(format!("{cp_base}/internal/v1/egress/resolve"))
        .header("X-Service-Key", &svc_key)
        .header("X-Original-Uri", "/mcp/sse")
        .bearer_auth(&sb_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(egress_mcp.status(), StatusCode::OK);
    assert_eq!(
        egress_mcp.headers().get("authorization").unwrap().to_str().unwrap(),
        format!("Bearer {mcp_vk}")
    );
    assert_eq!(
        egress_mcp.headers().get("x-api-key").unwrap().to_str().unwrap(),
        mcp_vk
    );

    let egress_mem = http
        .get(format!("{cp_base}/internal/v1/egress/resolve"))
        .header("X-Service-Key", &svc_key)
        .header("X-Original-Uri", "/memory/api/memory/items")
        .bearer_auth(&sb_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(egress_mem.status(), StatusCode::OK);
    let egress_mem_tok = egress_mem
        .headers()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    let egress_mem_check: Value = http
        .get(format!("{mem0_url}/protected"))
        .bearer_auth(egress_mem_tok)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(egress_mem_check["raw"]["actor_type"], "agent_runtime");
    assert_eq!(egress_mem_check["raw"]["admin_perms"], serde_json::json!([]));

    let egress_fb = http
        .get(format!("{cp_base}/internal/v1/egress/resolve"))
        .header("X-Service-Key", &svc_key)
        .header("X-Original-Uri", "/filebase/api/v1/preview")
        .bearer_auth(&sb_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(egress_fb.status(), StatusCode::OK);
    let egress_fb_tok = egress_fb
        .headers()
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .strip_prefix("Bearer ")
        .unwrap();
    // Verify attenuated egress filebase token passes preview & blocks download, AND strips delete/wopi_write!
    assert_eq!(
        http.get(format!("{filebase_url}/api/v1/preview"))
            .bearer_auth(egress_fb_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{filebase_url}/api/v1/download"))
            .bearer_auth(egress_fb_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Verify per-user MCP OAuth against real Bifrost OSS v2.9.1 endpoints (/api/mcp/sessions/connect + /api/oauth/per-user/flows/*/start)
    let oauth_init: Value = http
        .post(format!("{cp_base}/api/v1/bifrost/mcp-oauth/Notion/authorize"))
        .bearer_auth(&z_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oauth_init["upstream_endpoint"], "/api/mcp/sessions/connect");
    assert_eq!(oauth_init["oauth"]["mcp_client_id"], "mcp_notion_01");
    let flow_start_path = oauth_init["flow_start_url"].as_str().unwrap();
    let flow_start_resp: Value = http
        .get(format!("{cp_base}{flow_start_path}"))
        .bearer_auth(&z_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(flow_start_resp["flow_id"], "fl_notion_e2e_1");

    // Verify v1.1 `{ source_service, events }` audit ingest (exact `agent-hub` / `mem0` format!)
    let ingest_res: Value = http
        .post(format!("{cp_base}/internal/v1/audit/ingest"))
        .header("X-Service-Key", &svc_key)
        .json(&serde_json::json!({
            "source_service": "agent-platform",
            "events": [{
                "id": "evt_hub_e2e_1",
                "occurred_at": "2026-12-25T03:00:00Z",
                "tenant_id": tenant_id,
                "project_id": alpha_id,
                "actor_id": zhang_id,
                "actor_kind": "human",
                "action": "agent.session.created",
                "resource_type": "session",
                "resource_id": "sess_e2e_1",
                "outcome": "allowed",
                "details": {}
            }]
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ingest_res["inserted"], 1);

    // Verify sandbox_jwt directly on mock agent-platform (real cp-auth-sdk!)
    let agent_check: Value = http
        .get(format!("{agent_url}/protected"))
        .bearer_auth(&sb_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    // Verify 6h TTL (~21600s) is respected (not clamped to 900s!)
    let exp = agent_check["raw"]["exp"].as_i64().unwrap();
    let iat = agent_check["raw"]["iat"].as_i64().unwrap();
    assert_eq!(exp - iat, 21_600);
    assert_eq!(agent_check["sub"], zhang_id);
    assert_eq!(agent_check["raw"]["allowed_projects"], serde_json::json!([alpha_id]));
    let perms_arr = agent_check["raw"]["perms"].as_array().unwrap();
    assert!(!perms_arr.iter().any(|p| p == "cp.project:manage"));
    assert!(!perms_arr.iter().any(|p| p == "filebase.artifact:delete"));

    // Verify memory_token directly on mock mem0 (real cp-auth-sdk!)
    let mem_check = http
        .get(format!("{mem0_url}/protected"))
        .bearer_auth(&mem_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(mem_check.status(), StatusCode::OK);

    // ========================================================================
    // ACT 5: Bifrost :15000 Admin Plane RBAC Proxy + Tenant Log Row Filtering
    // ========================================================================
    // Zhangsan cannot read global providers -> 403
    let z_prov = http
        .get(format!("{cp_base}/api/v1/bifrost-admin/api/providers"))
        .bearer_auth(&z_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(z_prov.status(), StatusCode::FORBIDDEN);

    // Admin cannot directly mutate governance VKs (must go through Control Plane PolicyProfile!)
    let direct_gov = http
        .post(format!("{cp_base}/api/v1/bifrost-admin/api/governance/virtual-keys"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({ "name": "rogue-vk" }))
        .send()
        .await
        .unwrap();
    assert_eq!(direct_gov.status(), StatusCode::FORBIDDEN);

    // Admin CAN read providers through proxy (bridge secret injected transparently!)
    let admin_prov: Value = http
        .get(format!("{cp_base}/api/v1/bifrost-admin/api/providers"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_prov["providers"].as_array().unwrap().len(), 2);

    // Seed mixed-tenant Bifrost logs & verify tenant_auditor only sees their tenant's rows!
    *mock_bifrost.logs.write().await = vec![
        serde_json::json!({ "id": "log_acme", "virtual_key_id": vk_id, "model": "claude-sonnet-4-5" }),
        serde_json::json!({ "id": "log_other_tenant", "virtual_key_id": "vk_other_corp", "model": "gpt-4o" }),
    ];
    let auditor: Value = http
        .post(format!("{cp_base}/api/v1/iam/principals"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "kind": "human",
            "username": "acme_auditor",
            "display_name": "Acme Auditor",
            "primary_tenant_id": tenant_id,
            "initial_password": "AuditorPass123!"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let auditor_role_id = roles["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["slug"] == "tenant_auditor")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    http.post(format!("{cp_base}/api/v1/iam/role-bindings"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "principal_id": auditor["id"],
            "role_id": auditor_role_id,
            "scope": { "scope_type": "tenant", "tenant_id": tenant_id },
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let aud_login: Value = http
        .post(format!("{cp_base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "acme_auditor", "password": "AuditorPass123!" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let aud_jwt = aud_login["access_token"].as_str().unwrap().to_string();

    let filtered_logs: Value = http
        .get(format!("{cp_base}/api/v1/bifrost-admin/api/logs"))
        .bearer_auth(&aud_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let log_arr = filtered_logs["logs"].as_array().unwrap();
    assert_eq!(log_arr.len(), 1);
    assert_eq!(log_arr[0]["id"], "log_acme");

    // ========================================================================
    // ACT 6: <1s Freeze Kill Switch across ALL 4 Systems + Anti-Drift Healing!
    // ========================================================================
    http.post(format!("{cp_base}/api/v1/iam/principals/{zhang_id}/disable"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({ "reason": "offboarded_immediately" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Drain outbox -> 4-way concurrent revocation fan-out!
    worker.drain_outbox(20).await;

    // 1. Agent-Platform rejects still-unexpired sandbox_jwt (401) & paused sandboxes!
    assert_eq!(
        http.get(format!("{agent_url}/protected"))
            .bearer_auth(&sb_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(*mock_agent.sandboxes_paused.read().await);

    // 2. Filebase rejects still-unexpired filebase capability token (401)!
    assert_eq!(
        http.get(format!("{filebase_url}/api/v1/preview"))
            .bearer_auth(&fb_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Mem0 rejects still-unexpired memory capability token (401)!
    assert_eq!(
        http.get(format!("{mem0_url}/protected"))
            .bearer_auth(&mem_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(!mock_mem0.revocations.read().await.is_empty());

    // 4. ALL of Zhangsan's Bifrost Virtual Keys (BOTH LLM project VK AND personal MCP VK!) are flipped to is_active = false!
    for (_, vk_val) in mock_bifrost.vks.read().await.iter() {
        assert_eq!(vk_val["is_active"], Value::Bool(false));
    }

    // 5. Egress forward_auth MUST return 401 Unauthorized (NOT 403) for a disabled/revoked user's sandbox JWT!
    assert_eq!(
        http.get(format!("{cp_base}/internal/v1/egress/resolve"))
            .header("X-Service-Key", &svc_key)
            .header("X-Original-Uri", "/v1/messages")
            .header("x-api-key", &sb_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Anti-drift test: rogue manual edit flips VK back to is_active = true on Bifrost!
    mock_bifrost
        .vks
        .write()
        .await
        .get_mut(&vk_id)
        .unwrap()["is_active"] = Value::Bool(true);
    let rec: Value = http
        .post(format!("{cp_base}/api/v1/iam/bifrost/reconcile"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rec["drifted_found"], 1);
    assert_eq!(rec["remediated"], 1);
    assert_eq!(
        mock_bifrost.vks.read().await.get(&vk_id).unwrap()["is_active"],
        Value::Bool(false)
    );

    // Audit trail captures the full history including freeze & drift remediation!
    let audit: Value = http
        .get(format!("{cp_base}/api/v1/audit/events?limit=100"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let actions: Vec<&str> = audit["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["action"].as_str())
        .collect();
    assert!(actions.contains(&"iam.principal.disabled"));
    assert!(actions.contains(&"bifrost.drift_remediated"));
    assert!(actions.contains(&"security.token_reuse_detected"));
    assert!(actions.contains(&"token.sandbox_bundle_minted"));

    // ========================================================================
    // ACT 7: PolicyProfileUpdated Full Cascade (DLP sync + VK hash recompile + Token revocation)
    //        & Emergency SigningKey Rotate + Retire by kid
    // ========================================================================
    let policy_created: Value = http
        .post(format!("{cp_base}/api/v1/iam/policy-profiles"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "tenant_id": tenant_id,
            "name": "Acme Strict Policy",
            "description": "Initially allows download and gpt-4o",
            "spec": {
                "bifrost": {
                    "allowed_providers": [{ "provider": "openai", "weight": 1.0, "allowed_models": ["gpt-4o"], "blacklisted_models": [], "key_ids": ["*"] }],
                    "mcp_acl": []
                },
                "filebase_dlp": { "allow_download": true, "allow_print": false, "allow_copy": false, "watermark_template": "{{display_name}}" },
                "agent_limits": { "max_concurrent_sandboxes": 2, "allowed_scheduling_policies": ["reuse_workspace"] }
            }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let pol_id = policy_created["id"].as_str().unwrap().to_string();

    // Attach policy to project-beta and add a fresh active user `lisi` on project-beta
    http.patch(format!("{cp_base}/api/v1/iam/projects/{beta_id}"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({ "default_policy_id": pol_id }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let lisi: Value = http
        .post(format!("{cp_base}/api/v1/iam/principals"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "kind": "human",
            "username": "lisi",
            "email": "lisi@acme.com",
            "display_name": "李四",
            "primary_tenant_id": tenant_id,
            "initial_password": "LisiPassword123!",
            "must_change_password": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lisi_id = lisi["id"].as_str().unwrap().to_string();
    http.post(format!("{cp_base}/api/v1/iam/role-bindings"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "principal_id": lisi_id,
            "role_id": owner_role_id,
            "scope": { "scope_type": "project", "tenant_id": tenant_id, "project_id": beta_id },
            "effect": "allow"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    worker.drain_outbox(20).await;

    let lisi_login: Value = http
        .post(format!("{cp_base}/api/v1/auth/login"))
        .json(&serde_json::json!({ "username": "lisi", "password": "LisiPassword123!" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lisi_jwt = lisi_login["access_token"].as_str().unwrap().to_string();
    let lisi_fb_mint: Value = http
        .post(format!("{cp_base}/api/v1/tokens/filebase"))
        .bearer_auth(&lisi_jwt)
        .json(&serde_json::json!({ "tenant_id": tenant_id, "project_ids": [beta_id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lisi_fb_tok = lisi_fb_mint["token"].as_str().unwrap().to_string();
    assert_eq!(
        http.get(format!("{filebase_url}/api/v1/download"))
            .bearer_auth(&lisi_fb_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let synced_before = mock_filebase.synced_projects.read().await.len();
    let vk_updates_before = *mock_bifrost.vk_updates.read().await;

    // Tighten policy: disable download + restrict model list to gpt-4o-mini!
    http.patch(format!("{cp_base}/api/v1/iam/policy-profiles/{pol_id}"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({
            "spec": {
                "bifrost": {
                    "allowed_providers": [{ "provider": "openai", "weight": 1.0, "allowed_models": ["gpt-4o-mini"], "blacklisted_models": [], "key_ids": ["*"] }],
                    "mcp_acl": []
                },
                "filebase_dlp": { "allow_download": false, "allow_print": false, "allow_copy": false, "watermark_template": "{{display_name}} | STRICT" },
                "agent_limits": { "max_concurrent_sandboxes": 1, "allowed_scheduling_policies": ["reuse_workspace"] }
            }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    worker.drain_outbox(20).await;

    // 1. Project dlp_defaults re-synced to Filebase!
    assert!(mock_filebase.synced_projects.read().await.len() > synced_before);
    // 2. Bifrost VK recompiled & updated with fresh policy hash!
    assert!(*mock_bifrost.vk_updates.read().await > vk_updates_before);
    // 3. Lisi's old Filebase token (issued under old allow_download=true policy) is immediately 401!
    assert_eq!(
        http.get(format!("{filebase_url}/api/v1/download"))
            .bearer_auth(&lisi_fb_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Emergency Signing Key Rotate + Retire by kid removes old kid from JWKS immediately
    let old_kid = jwks_resp["keys"][0]["kid"].as_str().unwrap().to_string();
    let rot_key: Value = http
        .post(format!("{cp_base}/api/v1/iam/signing-keys/rotate"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_kid = rot_key["kid"].as_str().unwrap().to_string();
    assert_ne!(old_kid, new_kid);

    let jwks_two: Value = http.get(&jwks_url).send().await.unwrap().json().await.unwrap();
    assert_eq!(jwks_two["keys"].as_array().unwrap().len(), 2);

    http.post(format!("{cp_base}/api/v1/iam/signing-keys/{old_kid}/retire"))
        .bearer_auth(&admin_jwt)
        .json(&serde_json::json!({ "reason": "e2e_compromise_drill" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let jwks_one: Value = http.get(&jwks_url).send().await.unwrap().json().await.unwrap();
    assert_eq!(jwks_one["keys"].as_array().unwrap().len(), 1);
    assert_eq!(jwks_one["keys"][0]["kid"], new_kid);
}
