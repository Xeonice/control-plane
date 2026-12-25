use crate::{ControlPlaneApp, RequestContext};
use chrono::Utc;
use cp_crypto::jws::Ed25519Keypair;
use cp_domain::audit::AuditOutcome;
use cp_domain::authorization::{
    builtin_system_roles, AgentLimitsSpec, BifrostBudgetSpec, BifrostMcpAclRule,
    BifrostPolicySpec, BifrostProviderAllowRule, BifrostRateLimitSpec, BindingEffect,
    FilebaseDlpPolicy, PolicyProfile, PolicySpec, RoleBinding, ScopeRef,
};
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::identity::{LocalCredential, Principal, PrincipalKind};
use cp_domain::organization::{Project, Tenant, TenantQuotas};
use cp_domain::token_issuance::{PublicJwk, SigningKey, SigningKeyStatus};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapReport {
    pub seeded_roles: usize,
    pub seeded_policies: usize,
    pub created_signing_key: Option<String>,
    pub created_default_tenant_id: Option<Uuid>,
    pub created_default_project_id: Option<Uuid>,
    pub created_admin: bool,
    pub admin_principal_id: Option<Uuid>,
    pub admin_username: String,
    pub generated_once_password: Option<String>,
}

impl ControlPlaneApp {
    /// Idempotent cold-start bootstrapper:
    /// 1. Ensures audit monthly partitions exist.
    /// 2. Seeds 7 built-in immutable RBAC system roles.
    /// 3. Seeds 2 default PolicyProfile templates (Standard Dev & Strict Confidential DLP).
    /// 4. Ensures an active Ed25519 JWKS signing keypair exists.
    /// 5. Creates default Tenant & Project on cold start.
    /// 6. Creates initial `admin` platform_super_admin if none exist.
    pub async fn bootstrap_if_empty(&self) -> DomainResult<BootstrapReport> {
        self.store.ensure_audit_partitions().await?;

        let ctx = RequestContext::system("bootstrap");
        let mut report = BootstrapReport {
            seeded_roles: 0,
            seeded_policies: 0,
            created_signing_key: None,
            created_default_tenant_id: None,
            created_default_project_id: None,
            created_admin: false,
            admin_principal_id: None,
            admin_username: self.config.bootstrap_admin_username.clone(),
            generated_once_password: None,
        };

        // 1. Seed 7 system roles
        let mut super_admin_role = None;
        for role in builtin_system_roles() {
            if let Some(existing) = self.store.get_role_by_slug(None, &role.slug).await? {
                if existing.slug == "platform_super_admin" {
                    super_admin_role = Some(existing);
                }
            } else {
                if role.slug == "platform_super_admin" {
                    super_admin_role = Some(role.clone());
                }
                self.store.upsert_role(&role).await?;
                report.seeded_roles += 1;
            }
        }
        let super_admin_role = super_admin_role
            .ok_or_else(|| DomainError::Internal("platform_super_admin role missing".into()))?;

        // 2. Seed 2 default policy profiles
        let existing_profiles = self.store.list_policy_profiles(None).await?;
        let mut default_standard_policy_id = existing_profiles
            .iter()
            .find(|p| p.name == "default-standard-dev")
            .map(|p| p.id);

        if default_standard_policy_id.is_none() {
            let standard = PolicyProfile::new(
                None,
                "default-standard-dev",
                "标准研发配额与策略：允许主流推理模型、context7 文档 MCP、月预算 $100、允许带水印预览与下载",
                PolicySpec {
                    bifrost: BifrostPolicySpec {
                        allowed_providers: vec![
                            BifrostProviderAllowRule {
                                provider: "anthropic".into(),
                                weight: 1.0,
                                allowed_models: vec![
                                    "claude-sonnet-4-5".into(),
                                    "claude-3-7-sonnet".into(),
                                ],
                                blacklisted_models: vec![],
                                key_ids: vec!["*".into()],
                            },
                            BifrostProviderAllowRule {
                                provider: "openai".into(),
                                weight: 1.0,
                                allowed_models: vec!["gpt-4o".into(), "gpt-4o-mini".into()],
                                blacklisted_models: vec![],
                                key_ids: vec!["*".into()],
                            },
                        ],
                        mcp_acl: vec![BifrostMcpAclRule {
                            mcp_client_name: "context7".into(),
                            tools_to_execute: vec!["*".into()],
                        }],
                        budget: Some(BifrostBudgetSpec {
                            max_limit_usd: 100.0,
                            reset_duration: "1M".into(),
                        }),
                        rate_limit: Some(BifrostRateLimitSpec {
                            request_max_limit: Some(120),
                            request_reset_duration: Some("1m".into()),
                            token_max_limit: Some(500_000),
                            token_reset_duration: Some("1h".into()),
                        }),
                    },
                    filebase_dlp: FilebaseDlpPolicy {
                        allow_download: true,
                        allow_print: false,
                        allow_copy: true,
                        watermark_template: "{{display_name}} | {{date}}".into(),
                    },
                    agent_limits: AgentLimitsSpec {
                        max_concurrent_sandboxes: 3,
                        allowed_scheduling_policies: vec![
                            "busy_fork".into(),
                            "reuse_workspace".into(),
                        ],
                    },
                },
                None,
            )?;
            default_standard_policy_id = Some(standard.id);
            self.store.upsert_policy_profile(&standard).await?;
            report.seeded_policies += 1;
        }

        if !existing_profiles
            .iter()
            .any(|p| p.name == "strict-confidential-dlp")
        {
            let strict = PolicyProfile::new(
                None,
                "strict-confidential-dlp",
                "高密级防泄密策略：禁止原文件下载/打印/复制，强制全屏个人水印，限制低成本模型与 $30 月预算",
                PolicySpec {
                    bifrost: BifrostPolicySpec {
                        allowed_providers: vec![BifrostProviderAllowRule {
                            provider: "openai".into(),
                            weight: 1.0,
                            allowed_models: vec!["gpt-4o-mini".into()],
                            blacklisted_models: vec![],
                            key_ids: vec!["*".into()],
                        }],
                        mcp_acl: vec![],
                        budget: Some(BifrostBudgetSpec {
                            max_limit_usd: 30.0,
                            reset_duration: "1M".into(),
                        }),
                        rate_limit: Some(BifrostRateLimitSpec {
                            request_max_limit: Some(30),
                            request_reset_duration: Some("1m".into()),
                            token_max_limit: Some(100_000),
                            token_reset_duration: Some("1h".into()),
                        }),
                    },
                    filebase_dlp: FilebaseDlpPolicy {
                        allow_download: false,
                        allow_print: false,
                        allow_copy: false,
                        watermark_template: "CONFIDENTIAL | {{display_name}} | {{email}} | {{date}}"
                            .into(),
                    },
                    agent_limits: AgentLimitsSpec {
                        max_concurrent_sandboxes: 1,
                        allowed_scheduling_policies: vec!["reuse_workspace".into()],
                    },
                },
                None,
            )?;
            self.store.upsert_policy_profile(&strict).await?;
            report.seeded_policies += 1;
        }

        // 3. Active Ed25519 SigningKey
        if self.store.get_active_signing_key().await?.is_none() {
            let now = Utc::now();
            let kid = format!("cp-ed25519-{}-01", now.format("%Y%m"));
            let kp = Ed25519Keypair::generate(&kid);
            let jwk = kp.public_jwk();
            let enc_seed = self
                .vault
                .encrypt(kp.seed_bytes())
                .map_err(|e| DomainError::Internal(format!("encrypt signing key: {e}")))?;
            let sk = SigningKey {
                kid: kid.clone(),
                algorithm: "EdDSA".into(),
                public_jwk: PublicJwk {
                    kty: jwk.kty,
                    crv: jwk.crv,
                    alg: jwk.alg,
                    key_use: jwk.key_use,
                    kid: jwk.kid,
                    x: jwk.x,
                },
                private_key_enc: enc_seed,
                status: SigningKeyStatus::Active,
                activated_at: now,
                retire_after: None,
                created_at: now,
            };
            self.store.save_signing_key(&sk).await?;
            report.created_signing_key = Some(kid);
        }

        // 4. Default Tenant & Project (only on completely empty DB)
        let mut default_tenant_id = None;
        if self.store.list_tenants().await?.is_empty() {
            let mut tenant = Tenant::new(
                "default",
                "Default Organization",
                TenantQuotas::default(),
                None,
            )?;
            tenant.default_policy_id = default_standard_policy_id;
            self.store.create_tenant(&tenant).await?;
            default_tenant_id = Some(tenant.id);
            report.created_default_tenant_id = Some(tenant.id);
            self.enqueue_event(&cp_domain::events::DomainEvent::TenantCreated {
                tenant_id: tenant.id,
                slug: tenant.slug.clone(),
            })
            .await?;

            let project = Project::new(
                tenant.id,
                "default-workspace",
                "Default Workspace",
                "Initial unified workspace across agent-platform, filebase, mem0 and bifrost",
                None,
                default_standard_policy_id,
                None,
            )?;
            self.store.create_project(&project).await?;
            report.created_default_project_id = Some(project.id);
            self.enqueue_event(&cp_domain::events::DomainEvent::ProjectCreated {
                tenant_id: tenant.id,
                project_id: project.id,
                name: project.name.clone(),
            })
            .await?;
        }

        // 5. Initial platform_super_admin
        let active_admins = self.store.list_active_super_admin_ids().await?;
        if active_admins.is_empty() {
            let (raw_pw, must_change, generated_once) =
                match &self.config.bootstrap_admin_password {
                    Some(pw) if !pw.trim().is_empty() => (pw.clone(), false, None),
                    _ => {
                        let gen = cp_crypto::generate_bootstrap_password();
                        (gen.clone(), true, Some(gen))
                    }
                };
            let principal = match self
                .store
                .get_principal_by_username(&self.config.bootstrap_admin_username)
                .await?
            {
                Some(p) => p,
                None => {
                    let p = Principal::new(
                        PrincipalKind::Human,
                        &self.config.bootstrap_admin_username,
                        Some("admin@control-plane.local".into()),
                        "Platform Super Admin",
                        default_tenant_id,
                    )?;
                    self.store.create_principal(&p).await?;
                    p
                }
            };

            let hash = self
                .password_hasher
                .hash_password(&raw_pw)
                .map_err(|e| DomainError::Internal(format!("hash bootstrap password: {e}")))?;
            let cred = LocalCredential::new(principal.id, hash, must_change);
            self.store.upsert_local_credential(&cred).await?;

            let binding = RoleBinding::new(
                principal.id,
                &super_admin_role,
                ScopeRef::Platform,
                BindingEffect::Allow,
                None,
                "system",
                None,
                None,
            )?;
            self.store.create_role_binding(&binding).await?;
            self.revocation_cache
                .set_authz_epoch(principal.id, principal.authz_epoch)
                .await?;

            self.record_audit(
                &ctx,
                default_tenant_id,
                None,
                "system.bootstrap_admin_created",
                "principal",
                principal.id.to_string(),
                AuditOutcome::Success,
                None,
                Some(serde_json::json!({
                    "username": principal.username,
                    "role": "platform_super_admin",
                    "must_change_password": must_change,
                })),
                serde_json::json!({}),
            )
            .await;

            report.created_admin = true;
            report.admin_principal_id = Some(principal.id);
            report.generated_once_password = generated_once;
        } else {
            report.admin_principal_id = active_admins.first().copied();
        }

        Ok(report)
    }
}
