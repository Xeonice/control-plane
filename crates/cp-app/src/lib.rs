pub mod audit_ops;
pub mod auth;
pub mod bootstrap;
pub mod iam;
pub mod tokens;

use chrono::Utc;
use cp_crypto::jws::Ed25519Keypair;
use cp_crypto::password::PasswordHasher;
use cp_crypto::redact::redact_sensitive_json;
use cp_crypto::vault::MasterKeyVault;
use cp_domain::audit::{ActorKind, AuditOutcome, AuditRecord};
use cp_domain::authorization::{AuthorizationEvaluator, EffectiveAuthorization, PolicyProfile, Role};
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::events::DomainEvent;
use cp_domain::governance_sync::OutboxMessage;
use cp_domain::ports::{
    BifrostGatewayPort, ControlPlaneStore, ExternalIdpPort, RevocationCachePort,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub issuer: String,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_days: i64,
    pub default_capability_ttl_secs: i64,
    pub max_capability_ttl_secs: i64,
    pub default_sandbox_ttl_secs: i64,
    pub max_sandbox_ttl_secs: i64,
    pub bootstrap_admin_username: String,
    pub bootstrap_admin_password: Option<String>,
    pub totp_issuer: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            issuer: "control-plane".into(),
            access_token_ttl_secs: 900,       // 15 minutes
            refresh_token_ttl_days: 7,        // 7 days
            default_capability_ttl_secs: 300, // 5 minutes (human short cap)
            max_capability_ttl_secs: 900,     // 15 minutes (human short cap max)
            default_sandbox_ttl_secs: 21_600, // 6 hours (v1.1 Consensus A sandbox alignment)
            max_sandbox_ttl_secs: 21_600,     // 6 hours max for agent_runtime bundle
            bootstrap_admin_username: "admin".into(),
            bootstrap_admin_password: None,
            totp_issuer: "ControlPlane".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestContext {
    pub actor_id: String,
    pub actor_kind: ActorKind,
    pub request_id: String,
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
}

impl RequestContext {
    pub fn system(request_id: impl Into<String>) -> Self {
        Self {
            actor_id: "system".into(),
            actor_kind: ActorKind::System,
            request_id: request_id.into(),
            source_ip: None,
            user_agent: None,
        }
    }

    pub fn human(principal_id: Uuid, request_id: impl Into<String>) -> Self {
        Self {
            actor_id: principal_id.to_string(),
            actor_kind: ActorKind::Human,
            request_id: request_id.into(),
            source_ip: None,
            user_agent: None,
        }
    }

    pub fn actor_uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.actor_id).ok()
    }
}

pub struct ControlPlaneApp {
    pub store: Arc<dyn ControlPlaneStore>,
    pub revocation_cache: Arc<dyn RevocationCachePort>,
    pub bifrost: Arc<dyn BifrostGatewayPort>,
    pub idp_client: Arc<dyn ExternalIdpPort>,
    pub vault: MasterKeyVault,
    pub password_hasher: PasswordHasher,
    pub config: AppConfig,
}

impl ControlPlaneApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Arc<dyn ControlPlaneStore>,
        revocation_cache: Arc<dyn RevocationCachePort>,
        bifrost: Arc<dyn BifrostGatewayPort>,
        idp_client: Arc<dyn ExternalIdpPort>,
        vault: MasterKeyVault,
        password_hasher: PasswordHasher,
        config: AppConfig,
    ) -> Self {
        Self {
            store,
            revocation_cache,
            bifrost,
            idp_client,
            vault,
            password_hasher,
            config,
        }
    }

    pub async fn record_audit(
        &self,
        ctx: &RequestContext,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        action: impl Into<String>,
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
        outcome: AuditOutcome,
        before_state: Option<serde_json::Value>,
        after_state: Option<serde_json::Value>,
        details: serde_json::Value,
    ) {
        let record = AuditRecord {
            id: Uuid::new_v4(),
            occurred_at: Utc::now(),
            source_service: "control-plane".into(),
            tenant_id,
            project_id,
            actor_id: ctx.actor_id.clone(),
            actor_kind: ctx.actor_kind,
            request_id: ctx.request_id.clone(),
            source_ip: ctx.source_ip.clone(),
            action: action.into(),
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            outcome,
            before_state: before_state.as_ref().map(redact_sensitive_json),
            after_state: after_state.as_ref().map(redact_sensitive_json),
            details: redact_sensitive_json(&details),
        };
        if let Err(err) = self.store.append_audit(&record).await {
            tracing::error!(error = %err, "failed to append audit record");
        }
    }

    pub async fn enqueue_event(&self, event: &DomainEvent) -> DomainResult<Uuid> {
        let payload = serde_json::to_value(event)
            .map_err(|e| DomainError::Internal(format!("serialize domain event: {e}")))?;
        let msg = OutboxMessage::new(event.event_type(), event.aggregate_key(), payload);
        let id = msg.id;
        self.store.enqueue_outbox(&msg).await?;
        Ok(id)
    }

    pub async fn load_active_signer(&self) -> DomainResult<Ed25519Keypair> {
        let active = self
            .store
            .get_active_signing_key()
            .await?
            .ok_or_else(|| DomainError::Internal("no active Ed25519 signing key".into()))?;
        let seed = self
            .vault
            .decrypt(&active.private_key_enc)
            .map_err(|e| DomainError::Internal(format!("decrypt signing key: {e}")))?;
        Ed25519Keypair::from_seed_bytes(active.kid, &seed)
            .map_err(|e| DomainError::Internal(format!("load signing keypair: {e}")))
    }

    pub async fn evaluate_principal_authz(
        &self,
        principal_id: Uuid,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> DomainResult<EffectiveAuthorization> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("principal {principal_id} not found")))?;

        let tenant = match tenant_id {
            Some(tid) => Some(
                self.store
                    .get_tenant(tid)
                    .await?
                    .ok_or_else(|| DomainError::NotFound(format!("tenant {tid} not found")))?,
            ),
            None => None,
        };

        let project = match project_id {
            Some(pid) => Some(
                self.store
                    .get_project(pid)
                    .await?
                    .ok_or_else(|| DomainError::NotFound(format!("project {pid} not found")))?,
            ),
            None => None,
        };

        let bindings = self
            .store
            .list_role_bindings_for_principal(principal_id)
            .await?;
        let roles = self.store.list_roles(None).await?;
        let mut roles_by_id: BTreeMap<Uuid, Role> =
            roles.into_iter().map(|r| (r.id, r)).collect();
        if let Some(tid) = tenant_id {
            for r in self.store.list_roles(Some(tid)).await? {
                roles_by_id.insert(r.id, r);
            }
        }

        let profiles = self.store.list_policy_profiles(None).await?;
        let mut policies_by_id: BTreeMap<Uuid, PolicyProfile> =
            profiles.into_iter().map(|p| (p.id, p)).collect();
        if let Some(tid) = tenant_id {
            for p in self.store.list_policy_profiles(Some(tid)).await? {
                policies_by_id.insert(p.id, p);
            }
        }

        let project_default_policy = project
            .as_ref()
            .and_then(|p| p.default_policy_id)
            .and_then(|pid| policies_by_id.get(&pid))
            .or_else(|| {
                tenant
                    .as_ref()
                    .and_then(|t| t.default_policy_id)
                    .and_then(|pid| policies_by_id.get(&pid))
            });

        AuthorizationEvaluator::evaluate(
            &principal,
            tenant.as_ref(),
            project_id,
            project_default_policy,
            &bindings,
            &roles_by_id,
            &policies_by_id,
            Utc::now(),
        )
    }

    pub async fn require_permission(
        &self,
        principal_id: Uuid,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        perm: &str,
    ) -> DomainResult<EffectiveAuthorization> {
        let eff = self
            .evaluate_principal_authz(principal_id, tenant_id, project_id)
            .await?;
        if eff.is_platform_admin || eff.effective_permissions.contains(perm) {
            Ok(eff)
        } else {
            Err(DomainError::forbidden(
                format!("missing required permission '{perm}'"),
                Some(perm),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{CreatePatRequest, LoginLocalRequest};
    use crate::iam::{
        CreatePrincipalRequest, CreateProjectRequest, CreateRoleBindingRequest,
        CreateTenantRequest, SimulateRbacRequest,
    };
    use async_trait::async_trait;
    use cp_domain::authorization::{BindingEffect, ScopeRef};
    use cp_domain::governance_sync::CompiledBifrostVkPayload;
    use cp_domain::identity::{IdpProvider, PrincipalKind};
    use cp_domain::organization::TenantQuotas;
    use cp_domain::ports::{BifrostProxyResponse, BifrostRemoteVk, ExternalIdentityProfile};
    use cp_domain::token_issuance::MintSandboxBundleRequest;
    use cp_infra_pg::{InMemoryRevocationCache, InMemoryStore};

    struct DummyBifrost;
    #[async_trait]
    impl BifrostGatewayPort for DummyBifrost {
        async fn ensure_customer(&self, name: &str, _budget: f64) -> DomainResult<String> {
            Ok(format!("cust_{name}"))
        }
        async fn ensure_team(
            &self,
            name: &str,
            _cust: &str,
            _budget: Option<f64>,
        ) -> DomainResult<String> {
            Ok(format!("team_{name}"))
        }
        async fn create_virtual_key(
            &self,
            p: &CompiledBifrostVkPayload,
        ) -> DomainResult<BifrostRemoteVk> {
            Ok(BifrostRemoteVk {
                id: "vk_1".into(),
                name: p.name.clone(),
                value: Some("sk-bf-dummy-1234567890".into()),
                is_active: p.is_active,
                team_id: p.team_id.clone(),
                customer_id: p.customer_id.clone(),
            })
        }
        async fn update_virtual_key(
            &self,
            _id: &str,
            _p: &CompiledBifrostVkPayload,
        ) -> DomainResult<()> {
            Ok(())
        }
        async fn set_virtual_key_active(&self, _id: &str, _active: bool) -> DomainResult<()> {
            Ok(())
        }
        async fn list_virtual_keys(&self) -> DomainResult<Vec<BifrostRemoteVk>> {
            Ok(vec![])
        }
        async fn proxy_admin_request(
            &self,
            _m: &str,
            _p: &str,
            _b: Option<Vec<u8>>,
            _ct: Option<&str>,
        ) -> DomainResult<BifrostProxyResponse> {
            Ok(BifrostProxyResponse {
                status: 200,
                content_type: "application/json".into(),
                body: b"{}".to_vec(),
            })
        }
        async fn health_check(&self) -> bool {
            true
        }
    }

    struct DummyIdp;
    #[async_trait]
    impl ExternalIdpPort for DummyIdp {
        async fn build_oidc_authorize_url(
            &self,
            _p: &IdpProvider,
            _r: &str,
            _s: &str,
            _n: &str,
        ) -> DomainResult<String> {
            Ok("https://idp.example.com/authorize".into())
        }
        async fn exchange_oidc_code(
            &self,
            _p: &IdpProvider,
            _sec: &serde_json::Value,
            _c: &str,
            _r: &str,
        ) -> DomainResult<ExternalIdentityProfile> {
            Ok(ExternalIdentityProfile {
                external_sub: "ext-sub-1".into(),
                username: "sso_alice".into(),
                email: Some("alice@acme.com".into()),
                display_name: "Alice SSO".into(),
                groups: vec!["dev-team".into()],
            })
        }
        async fn authenticate_ldap(
            &self,
            _p: &IdpProvider,
            _sec: &serde_json::Value,
            u: &str,
            _pw: &str,
        ) -> DomainResult<ExternalIdentityProfile> {
            Ok(ExternalIdentityProfile {
                external_sub: format!("uid={u},ou=users"),
                username: u.into(),
                email: Some(format!("{u}@acme.com")),
                display_name: u.into(),
                groups: vec![],
            })
        }
    }

    fn build_test_app() -> ControlPlaneApp {
        let store = Arc::new(InMemoryStore::new());
        let cache = Arc::new(InMemoryRevocationCache::new());
        let vault = MasterKeyVault::from_kek_str("unit-test-master-kek-32-bytes-ok").unwrap();
        let mut cfg = AppConfig::default();
        cfg.bootstrap_admin_password = Some("AdminPass123!".into());
        ControlPlaneApp::new(
            store,
            cache,
            Arc::new(DummyBifrost),
            Arc::new(DummyIdp),
            vault,
            PasswordHasher::fast_for_tests(),
            cfg,
        )
    }

    #[tokio::test]
    async fn bootstrap_lockout_refresh_reuse_and_last_admin_guard() {
        let app = build_test_app();
        let boot = app.bootstrap_if_empty().await.unwrap();
        assert!(boot.created_admin);
        let admin_id = boot.admin_principal_id.unwrap();
        let ctx = RequestContext::human(admin_id, "req-1");

        // 1. LastSuperAdminGuard blocks disabling sole super admin
        let err = app.disable_principal(admin_id, "mistake", &ctx).await.unwrap_err();
        assert!(matches!(err, DomainError::InvariantViolation(_)));

        // 2. Login + Refresh Rotation + Replay Theft Detection
        let login = app
            .login_local(
                LoginLocalRequest {
                    username: "admin".into(),
                    password: "AdminPass123!".into(),
                    totp_code: None,
                    tenant_id: None,
                },
                &ctx,
            )
            .await
            .unwrap();
        let rt1 = login.refresh_token.unwrap();
        let rotated = app.refresh_session(&rt1, None, &ctx).await.unwrap();
        assert!(rotated.refresh_token != rt1);

        // Replaying old rt1 MUST compromise entire family and revoke rt2 too!
        let reuse = app.refresh_session(&rt1, None, &ctx).await.unwrap_err();
        assert!(matches!(reuse, DomainError::TokenReuseCompromised));
        let rt2_after = app.refresh_session(&rotated.refresh_token, None, &ctx).await;
        assert!(rt2_after.is_err());

        // 3. 5x password failure lockout
        let zhang = app
            .create_principal(
                CreatePrincipalRequest {
                    kind: PrincipalKind::Human,
                    username: "zhangsan".into(),
                    email: Some("zhangsan@acme.com".into()),
                    display_name: "张三".into(),
                    primary_tenant_id: None,
                    initial_password: Some("ZhangPass123!".into()),
                    must_change_password: false,
                },
                &ctx,
            )
            .await
            .unwrap();

        for i in 1..=5 {
            let res = app
                .login_local(
                    LoginLocalRequest {
                        username: "zhangsan".into(),
                        password: "WrongPassword!".into(),
                        totp_code: None,
                        tenant_id: None,
                    },
                    &ctx,
                )
                .await;
            if i < 5 {
                assert!(matches!(res, Err(DomainError::Unauthorized(_))));
            } else {
                assert!(matches!(res, Err(DomainError::AccountLocked { .. })));
            }
        }
        // Even correct password is locked for 15 minutes
        let locked_err = app
            .login_local(
                LoginLocalRequest {
                    username: "zhangsan".into(),
                    password: "ZhangPass123!".into(),
                    totp_code: None,
                    tenant_id: None,
                },
                &ctx,
            )
            .await
            .unwrap_err();
        assert!(matches!(locked_err, DomainError::AccountLocked { .. }));
        assert_eq!(zhang.username, "zhangsan");
    }

    #[tokio::test]
    async fn rbac_simulator_and_sandbox_bundle_attenuation_and_pat() {
        let app = build_test_app();
        let boot = app.bootstrap_if_empty().await.unwrap();
        let admin_id = boot.admin_principal_id.unwrap();
        let ctx = RequestContext::human(admin_id, "req-2");

        let tenant = app
            .create_tenant(
                CreateTenantRequest {
                    slug: "acme".into(),
                    name: "Acme Corp".into(),
                    quotas: TenantQuotas::default(),
                    default_policy_id: None,
                },
                &ctx,
            )
            .await
            .unwrap();
        let proj_a = app
            .create_project(
                CreateProjectRequest {
                    tenant_id: tenant.id,
                    slug: "alpha".into(),
                    name: "Project Alpha".into(),
                    description: "Core".into(),
                    enabled_services: None,
                    default_policy_id: None,
                },
                &ctx,
            )
            .await
            .unwrap();
        let proj_b = app
            .create_project(
                CreateProjectRequest {
                    tenant_id: tenant.id,
                    slug: "beta".into(),
                    name: "Project Beta".into(),
                    description: "Secret".into(),
                    enabled_services: None,
                    default_policy_id: None,
                },
                &ctx,
            )
            .await
            .unwrap();

        let zhang = app
            .create_principal(
                CreatePrincipalRequest {
                    kind: PrincipalKind::Human,
                    username: "zhangsan".into(),
                    email: Some("zhangsan@acme.com".into()),
                    display_name: "张三".into(),
                    primary_tenant_id: Some(tenant.id),
                    initial_password: Some("ZhangPass123!".into()),
                    must_change_password: false,
                },
                &ctx,
            )
            .await
            .unwrap();

        let owner_role = app
            .store
            .get_role_by_slug(None, "project_owner")
            .await
            .unwrap()
            .unwrap();
        app.create_role_binding(
            CreateRoleBindingRequest {
                principal_id: zhang.id,
                role_id: owner_role.id,
                scope: ScopeRef::Project {
                    tenant_id: tenant.id,
                    project_id: proj_a.id,
                },
                effect: BindingEffect::Allow,
                policy_override_id: None,
                source: Some("manual".into()),
                expires_at: None,
            },
            &ctx,
        )
        .await
        .unwrap();

        // Simulate RBAC
        let sim = app
            .simulate_rbac(SimulateRbacRequest {
                principal_id: zhang.id,
                tenant_id: Some(tenant.id),
                project_id: Some(proj_a.id),
            })
            .await
            .unwrap();
        assert!(sim.effective_permissions.contains("filebase.artifact:delete"));
        assert!(sim.effective_permissions.contains("cp.project:manage"));

        // Mint Sandbox Bundle requesting both proj_a and unauthorized proj_b!
        let bundle = app
            .mint_sandbox_bundle(
                MintSandboxBundleRequest {
                    tenant_id: tenant.id,
                    project_id: proj_a.id,
                    owner_principal_id: zhang.id,
                    session_id: "sess_1".into(),
                    sandbox_id: "sbx_1".into(),
                    group_id: "grp_1".into(),
                    mounted_projects: vec![proj_a.id, proj_b.id],
                    ttl_seconds: Some(300),
                },
                &ctx,
            )
            .await
            .unwrap();

        let jwks = app.jwks_document().await.unwrap();
        let pub_jwks: Vec<cp_crypto::jws::Ed25519PublicJwk> = jwks
            .keys
            .into_iter()
            .map(|k| cp_crypto::jws::Ed25519PublicJwk {
                kty: k.kty,
                crv: k.crv,
                alg: k.alg,
                key_use: k.key_use,
                kid: k.kid,
                x: k.x,
            })
            .collect();
        let (_, sb_claims) = cp_crypto::jws::verify_jwt_with_jwks::<
            cp_domain::token_issuance::SandboxTokenClaims,
        >(&bundle.sandbox_jwt, &pub_jwks, Some("control-plane"))
        .unwrap();
        assert_eq!(sb_claims.sub, zhang.id.to_string());
        assert_eq!(sb_claims.allowed_projects, vec![proj_a.id.to_string()]);
        assert!(!sb_claims.perms.contains(&"cp.project:manage".to_string()));
        assert!(!sb_claims.perms.contains(&"filebase.artifact:delete".to_string()));

        // PAT lifecycle
        let (pat_raw, pat_rec) = app
            .create_pat(
                zhang.id,
                CreatePatRequest {
                    name: "cli-laptop".into(),
                    tenant_id: Some(tenant.id),
                    allowed_projects: Some(vec![proj_a.id]),
                    scoped_perms: Some(vec!["agent.session:read".into()]),
                    expires_in_days: Some(30),
                },
                &ctx,
            )
            .await
            .unwrap();
        let (authed_p, _) = app.authenticate_pat(&pat_raw).await.unwrap();
        assert_eq!(authed_p.id, zhang.id);
        app.revoke_pat(zhang.id, pat_rec.id, false, &ctx)
            .await
            .unwrap();
        assert!(app.authenticate_pat(&pat_raw).await.is_err());
    }

    #[tokio::test]
    async fn resolve_egress_enforces_adr005_attenuation_even_for_super_admin() {
        let app = build_test_app();
        let boot = app.bootstrap_if_empty().await.unwrap();
        let admin_id = boot.admin_principal_id.unwrap();
        let tenant_id = boot.created_default_tenant_id.unwrap();
        let project_id = boot.created_default_project_id.unwrap();
        let ctx = RequestContext::human(admin_id, "req-egress-adr005");

        let bundle = app
            .mint_sandbox_bundle(
                MintSandboxBundleRequest {
                    tenant_id,
                    project_id,
                    owner_principal_id: admin_id,
                    session_id: "sess_admin".into(),
                    sandbox_id: "sbx_admin".into(),
                    group_id: "grp_admin".into(),
                    mounted_projects: vec![project_id],
                    ttl_seconds: Some(21_600),
                },
                &ctx,
            )
            .await
            .unwrap();

        let jwks = app.jwks_document().await.unwrap();
        let pub_jwks: Vec<cp_crypto::jws::Ed25519PublicJwk> = jwks
            .keys
            .into_iter()
            .map(|k| cp_crypto::jws::Ed25519PublicJwk {
                kty: k.kty,
                crv: k.crv,
                alg: k.alg,
                key_use: k.key_use,
                kid: k.kid,
                x: k.x,
            })
            .collect();
        let (_, sb_claims) = cp_crypto::jws::verify_jwt_with_jwks::<
            cp_domain::token_issuance::SandboxTokenClaims,
        >(&bundle.sandbox_jwt, &pub_jwks, Some("control-plane"))
        .unwrap();

        // 1. Egress `/memory/*` MUST attenuate even a platform_super_admin!
        let mem_egress = app
            .resolve_egress_headers(&sb_claims, "/memory/api/memory/items", &ctx)
            .await
            .unwrap();
        let mem_jwt = mem_egress.authorization.strip_prefix("Bearer ").unwrap();
        let (_, mem_claims) = cp_crypto::jws::verify_jwt_with_jwks::<
            cp_domain::token_issuance::MemoryCapabilityClaims,
        >(mem_jwt, &pub_jwks, Some("control-plane"))
        .unwrap();
        assert_eq!(mem_claims.actor_type, "agent_runtime");
        assert!(mem_claims.admin_perms.is_empty());
        assert!(!mem_claims.scope_rights.team.contains(&"write".to_string()));
        assert!(!mem_claims.scope_rights.team.contains(&"delete".to_string()));

        // 2. Egress `/filebase/*` MUST attenuate delete & wopi_write!
        let fb_egress = app
            .resolve_egress_headers(&sb_claims, "/filebase/api/v1/artifacts", &ctx)
            .await
            .unwrap();
        let fb_jwt = fb_egress.authorization.strip_prefix("Bearer ").unwrap();
        let (_, fb_claims) = cp_crypto::jws::verify_jwt_with_jwks::<
            cp_domain::token_issuance::FilebaseCapabilityClaims,
        >(fb_jwt, &pub_jwks, Some("control-plane"))
        .unwrap();
        assert_eq!(fb_claims.actor_type, "agent_runtime");
        assert!(!fb_claims.caps.contains(&"delete".to_string()));
        assert!(!fb_claims.caps.contains(&"wopi_write".to_string()));
    }

    #[tokio::test]
    async fn project_policy_override_agent_limits_and_egress_401_on_disabled_owner() {
        let app = build_test_app();
        let boot = app.bootstrap_if_empty().await.unwrap();
        let admin_id = boot.admin_principal_id.unwrap();
        let tenant_id = boot.created_default_tenant_id.unwrap();
        let project_id = boot.created_default_project_id.unwrap();
        let ctx = RequestContext::human(admin_id, "req-proj-limits");

        // Create a second project where user will only be a viewer (no agent.session:write)
        let proj_view = app
            .create_project(
                CreateProjectRequest {
                    tenant_id,
                    slug: "readonly-proj".into(),
                    name: "Readonly Project".into(),
                    description: "Viewer only".into(),
                    enabled_services: None,
                    default_policy_id: None,
                },
                &ctx,
            )
            .await
            .unwrap();

        // Create restricted policy profile: max_concurrent_sandboxes=1, [reuse_workspace]
        let mut restricted_spec = cp_domain::authorization::PolicySpec::default();
        restricted_spec.agent_limits = cp_domain::authorization::AgentLimitsSpec {
            max_concurrent_sandboxes: 1,
            allowed_scheduling_policies: vec!["reuse_workspace".into()],
        };
        let policy = app
            .create_policy_profile(
                crate::iam::CreatePolicyProfileRequest {
                    tenant_id: Some(tenant_id),
                    name: "Strict Single Sandbox".into(),
                    description: "Restricts sandbox concurrency to 1 and reuse_workspace only"
                        .into(),
                    spec: restricted_spec,
                },
                &ctx,
            )
            .await
            .unwrap();

        let dev = app
            .create_principal(
                CreatePrincipalRequest {
                    kind: PrincipalKind::Human,
                    username: "dev_limits".into(),
                    email: Some("dev_limits@acme.com".into()),
                    display_name: "Dev Limits".into(),
                    primary_tenant_id: Some(tenant_id),
                    initial_password: Some("DevLimits123!".into()),
                    must_change_password: false,
                },
                &ctx,
            )
            .await
            .unwrap();

        let member_role = app
            .store
            .get_role_by_slug(None, "project_member")
            .await
            .unwrap()
            .unwrap();
        let viewer_role = app
            .store
            .get_role_by_slug(None, "project_viewer")
            .await
            .unwrap()
            .unwrap();

        app.create_role_binding(
            CreateRoleBindingRequest {
                principal_id: dev.id,
                role_id: member_role.id,
                scope: ScopeRef::Project {
                    tenant_id,
                    project_id,
                },
                effect: BindingEffect::Allow,
                policy_override_id: Some(policy.id),
                source: Some("manual".into()),
                expires_at: None,
            },
            &ctx,
        )
        .await
        .unwrap();
        app.create_role_binding(
            CreateRoleBindingRequest {
                principal_id: dev.id,
                role_id: viewer_role.id,
                scope: ScopeRef::Project {
                    tenant_id,
                    project_id: proj_view.id,
                },
                effect: BindingEffect::Allow,
                policy_override_id: None,
                source: Some("manual".into()),
                expires_at: None,
            },
            &ctx,
        )
        .await
        .unwrap();

        let login = app
            .login_local(
                LoginLocalRequest {
                    username: "dev_limits".into(),
                    password: "DevLimits123!".into(),
                    totp_code: None,
                    tenant_id: Some(tenant_id),
                },
                &ctx,
            )
            .await
            .unwrap();

        let jwks = app.jwks_document().await.unwrap();
        let pub_jwks: Vec<cp_crypto::jws::Ed25519PublicJwk> = jwks
            .keys
            .into_iter()
            .map(|k| cp_crypto::jws::Ed25519PublicJwk {
                kty: k.kty,
                crv: k.crv,
                alg: k.alg,
                key_use: k.key_use,
                kid: k.kid,
                x: k.x,
            })
            .collect();
        let (_, access_claims) = cp_crypto::jws::verify_jwt_with_jwks::<
            cp_domain::token_issuance::AccessTokenClaims,
        >(login.access_token.as_deref().unwrap(), &pub_jwks, Some("control-plane"))
        .unwrap();

        // Top-level agent_limits AND project_agent_limits[project_id] MUST reflect the override!
        assert_eq!(access_claims.agent_limits.max_concurrent_sandboxes, 1);
        assert_eq!(
            access_claims.agent_limits.allowed_scheduling_policies,
            vec!["reuse_workspace".to_string()]
        );
        let proj_limits = access_claims
            .project_agent_limits
            .get(&project_id.to_string())
            .expect("project_agent_limits entry");
        assert_eq!(proj_limits.max_concurrent_sandboxes, 1);
        assert_eq!(
            proj_limits.allowed_scheduling_policies,
            vec!["reuse_workspace".to_string()]
        );

        // Mint sandbox bundle, then disable user -> resolve_egress_headers MUST return 401 Unauthorized
        let bundle = app
            .mint_sandbox_bundle(
                MintSandboxBundleRequest {
                    tenant_id,
                    project_id,
                    owner_principal_id: dev.id,
                    session_id: "sess_dev".into(),
                    sandbox_id: "sbx_dev".into(),
                    group_id: "grp_dev".into(),
                    mounted_projects: vec![project_id],
                    ttl_seconds: Some(3600),
                },
                &ctx,
            )
            .await
            .unwrap();
        let (_, sb_claims) = cp_crypto::jws::verify_jwt_with_jwks::<
            cp_domain::token_issuance::SandboxTokenClaims,
        >(&bundle.sandbox_jwt, &pub_jwks, Some("control-plane"))
        .unwrap();

        app.disable_principal(dev.id, "offboarded", &ctx)
            .await
            .unwrap();
        let egress_err = app
            .resolve_egress_headers(&sb_claims, "/memory/v1/memories", &ctx)
            .await
            .unwrap_err();
        assert!(
            matches!(egress_err, DomainError::Unauthorized(_)),
            "expected 401 Unauthorized after disable, got {egress_err:?}"
        );
    }

    #[tokio::test]
    async fn signing_key_rotation_emergency_retire_expiry_sweep_and_bootstrap_outbox() {
        let app = build_test_app();
        let boot = app.bootstrap_if_empty().await.unwrap();
        let admin_id = boot.admin_principal_id.unwrap();
        let ctx = RequestContext::human(admin_id, "req-key-lifecycle");

        // 1. Bootstrap MUST enqueue tenant.created + project.created for default workspace
        let outbox = app.store.list_outbox_events(20).await.unwrap();
        assert!(outbox.iter().any(|m| m.event_type == "tenant.created"));
        assert!(outbox.iter().any(|m| m.event_type == "project.created"));

        // 2. Retiring the active signing key directly MUST fail (rotate first invariant)
        let active1 = app.store.get_active_signing_key().await.unwrap().unwrap();
        let err = app
            .retire_signing_key(&active1.kid, "oops", &ctx)
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::InvariantViolation(_)));

        // 3. Rotate -> 2 keys in JWKS; emergency retire old kid -> immediately drops from JWKS!
        let active2 = app.rotate_signing_key(&ctx).await.unwrap();
        assert_ne!(active1.kid, active2.kid);
        assert_eq!(app.jwks_document().await.unwrap().keys.len(), 2);

        let retired = app
            .retire_signing_key(&active1.kid, "key_compromised", &ctx)
            .await
            .unwrap();
        assert_eq!(
            retired.status,
            cp_domain::token_issuance::SigningKeyStatus::Retired
        );
        let jwks_after = app.jwks_document().await.unwrap();
        assert_eq!(jwks_after.keys.len(), 1);
        assert_eq!(jwks_after.keys[0].kid, active2.kid);

        // 4. Expired verify_only key (retire_after <= now) is excluded immediately & swept to Retired
        let active3 = app.rotate_signing_key(&ctx).await.unwrap();
        let mut old2 = app.store.get_signing_key(&active2.kid).await.unwrap().unwrap();
        old2.retire_after = Some(Utc::now() - chrono::Duration::seconds(5));
        app.store.save_signing_key(&old2).await.unwrap();

        let jwks_filtered = app.jwks_document().await.unwrap();
        assert_eq!(jwks_filtered.keys.len(), 1);
        assert_eq!(jwks_filtered.keys[0].kid, active3.kid);

        let swept = app.retire_expired_signing_keys().await.unwrap();
        assert_eq!(swept, 1);
        let old2_after = app.store.get_signing_key(&active2.kid).await.unwrap().unwrap();
        assert_eq!(
            old2_after.status,
            cp_domain::token_issuance::SigningKeyStatus::Retired
        );
    }
}
