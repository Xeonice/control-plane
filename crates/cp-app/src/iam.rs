use crate::{ControlPlaneApp, RequestContext};
use chrono::{DateTime, Utc};
use cp_domain::audit::AuditOutcome;
use cp_domain::authorization::{
    BindingEffect, EffectiveAuthorization, LastSuperAdminGuard, PolicyProfile, PolicySpec, Role,
    RoleBinding, ScopeLevel, ScopeRef,
};
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::events::DomainEvent;
use cp_domain::governance_sync::{BifrostBinding, BifrostEntityKind, BifrostPolicyCompiler, SyncStatus};
use cp_domain::identity::{
    GroupRoleMapping, IdpProtocol, IdpProvider, LocalCredential, Principal, PrincipalKind,
};
use cp_domain::organization::{Project, Tenant, TenantQuotas};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ============================================================================
// Request / Response DTOs
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct CreateTenantRequest {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub quotas: TenantQuotas,
    #[serde(default)]
    pub default_policy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateTenantRequest {
    pub name: Option<String>,
    pub quotas: Option<TenantQuotas>,
    pub default_policy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateProjectRequest {
    pub tenant_id: Uuid,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub enabled_services: Option<Vec<String>>,
    #[serde(default)]
    pub default_policy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateProjectRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub default_policy_id: Option<Uuid>,
    pub enabled_services: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreatePrincipalRequest {
    pub kind: PrincipalKind,
    pub username: String,
    #[serde(default)]
    pub email: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub primary_tenant_id: Option<Uuid>,
    #[serde(default)]
    pub initial_password: Option<String>,
    #[serde(default)]
    pub must_change_password: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateRoleRequest {
    pub tenant_id: Option<Uuid>,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub scope_level: ScopeLevel,
    pub permissions: Vec<String>,
    #[serde(default)]
    pub default_policy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateRoleRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub permissions: Option<Vec<String>>,
    pub default_policy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreatePolicyProfileRequest {
    pub tenant_id: Option<Uuid>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub spec: PolicySpec,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdatePolicyProfileRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub spec: PolicySpec,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateRoleBindingRequest {
    pub principal_id: Uuid,
    pub role_id: Uuid,
    pub scope: ScopeRef,
    #[serde(default = "default_allow")]
    pub effect: BindingEffect,
    #[serde(default)]
    pub policy_override_id: Option<Uuid>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

fn default_allow() -> BindingEffect {
    BindingEffect::Allow
}

#[derive(Debug, Clone, Deserialize)]
pub struct SimulateRbacRequest {
    pub principal_id: Uuid,
    pub tenant_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertIdpProviderRequest {
    pub id: Option<Uuid>,
    pub slug: String,
    pub display_name: String,
    pub protocol: IdpProtocol,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub config_json: serde_json::Value,
    #[serde(default)]
    pub secrets_json: Option<serde_json::Value>,
    #[serde(default = "default_true")]
    pub jit_provisioning: bool,
    #[serde(default)]
    pub default_tenant_id: Option<Uuid>,
    #[serde(default)]
    pub group_role_mappings: Vec<GroupRoleMapping>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize)]
pub struct PersonalBifrostVkResponse {
    pub binding_id: Uuid,
    pub bifrost_object_id: String,
    pub prefix: Option<String>,
    pub is_active: bool,
    pub sync_status: SyncStatus,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub plaintext_once: Option<String>,
}

// ============================================================================
// IAM Application Use Cases
// ============================================================================

impl ControlPlaneApp {
    // --- Tenants ---

    pub async fn create_tenant(
        &self,
        req: CreateTenantRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Tenant> {
        let mut tenant = Tenant::new(req.slug, req.name, req.quotas, ctx.actor_uuid())?;
        tenant.default_policy_id = req.default_policy_id;
        self.store.create_tenant(&tenant).await?;

        self.enqueue_event(&DomainEvent::TenantCreated {
            tenant_id: tenant.id,
            slug: tenant.slug.clone(),
        })
        .await?;

        self.record_audit(
            ctx,
            Some(tenant.id),
            None,
            "iam.tenant.created",
            "tenant",
            tenant.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::to_value(&tenant).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(tenant)
    }

    pub async fn list_tenants(&self) -> DomainResult<Vec<Tenant>> {
        self.store.list_tenants().await
    }

    pub async fn update_tenant(
        &self,
        tenant_id: Uuid,
        req: UpdateTenantRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Tenant> {
        let mut tenant = self
            .store
            .get_tenant(tenant_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("tenant not found".into()))?;
        let before = serde_json::to_value(&tenant).unwrap_or_default();
        if let Some(name) = req.name {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(DomainError::Validation("tenant name cannot be empty".into()));
            }
            tenant.name = trimmed.to_string();
        }
        if let Some(q) = req.quotas {
            q.validate()?;
            tenant.quotas = q;
        }
        if req.default_policy_id.is_some() {
            tenant.default_policy_id = req.default_policy_id;
        }
        tenant.updated_at = Utc::now();
        self.store.update_tenant(&tenant).await?;

        self.record_audit(
            ctx,
            Some(tenant.id),
            None,
            "iam.tenant.updated",
            "tenant",
            tenant.id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&tenant).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(tenant)
    }

    pub async fn suspend_tenant(
        &self,
        tenant_id: Uuid,
        ctx: &RequestContext,
    ) -> DomainResult<Tenant> {
        let mut tenant = self
            .store
            .get_tenant(tenant_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("tenant not found".into()))?;
        let before = serde_json::to_value(&tenant).unwrap_or_default();
        tenant.suspend();
        self.store.update_tenant(&tenant).await?;

        self.enqueue_event(&DomainEvent::TenantSuspended { tenant_id })
            .await?;

        self.record_audit(
            ctx,
            Some(tenant.id),
            None,
            "iam.tenant.suspended",
            "tenant",
            tenant.id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&tenant).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(tenant)
    }

    // --- Projects ---

    pub async fn create_project(
        &self,
        req: CreateProjectRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Project> {
        let tenant = self
            .store
            .get_tenant(req.tenant_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("tenant not found".into()))?;
        tenant.ensure_active()?;

        let project = Project::new(
            req.tenant_id,
            req.slug,
            req.name,
            req.description,
            req.enabled_services,
            req.default_policy_id.or(tenant.default_policy_id),
            ctx.actor_uuid(),
        )?;
        self.store.create_project(&project).await?;

        self.enqueue_event(&DomainEvent::ProjectCreated {
            tenant_id: project.tenant_id,
            project_id: project.id,
            name: project.name.clone(),
        })
        .await?;

        self.record_audit(
            ctx,
            Some(project.tenant_id),
            Some(project.id),
            "iam.project.created",
            "project",
            project.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::to_value(&project).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(project)
    }

    pub async fn list_projects(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Project>> {
        self.store.list_projects(tenant_id).await
    }

    pub async fn update_project(
        &self,
        project_id: Uuid,
        req: UpdateProjectRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Project> {
        let mut proj = self
            .store
            .get_project(project_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("project not found".into()))?;
        let before = serde_json::to_value(&proj).unwrap_or_default();
        if let Some(name) = req.name {
            proj.name = name.trim().to_string();
        }
        if let Some(desc) = req.description {
            proj.description = desc;
        }
        if req.default_policy_id.is_some() {
            proj.default_policy_id = req.default_policy_id;
        }
        if let Some(svcs) = req.enabled_services {
            proj.enabled_services = svcs;
        }
        proj.updated_at = Utc::now();
        self.store.update_project(&proj).await?;

        self.enqueue_event(&DomainEvent::ProjectUpdated {
            tenant_id: proj.tenant_id,
            project_id: proj.id,
            archived: false,
        })
        .await?;

        self.record_audit(
            ctx,
            Some(proj.tenant_id),
            Some(proj.id),
            "iam.project.updated",
            "project",
            proj.id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&proj).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(proj)
    }

    pub async fn archive_project(
        &self,
        project_id: Uuid,
        ctx: &RequestContext,
    ) -> DomainResult<Project> {
        let mut proj = self
            .store
            .get_project(project_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("project not found".into()))?;
        let before = serde_json::to_value(&proj).unwrap_or_default();
        proj.archive();
        self.store.update_project(&proj).await?;

        self.enqueue_event(&DomainEvent::ProjectUpdated {
            tenant_id: proj.tenant_id,
            project_id: proj.id,
            archived: true,
        })
        .await?;

        self.record_audit(
            ctx,
            Some(proj.tenant_id),
            Some(proj.id),
            "iam.project.archived",
            "project",
            proj.id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&proj).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(proj)
    }

    // --- Principals ---

    pub async fn create_principal(
        &self,
        req: CreatePrincipalRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Principal> {
        let principal = Principal::new(
            req.kind,
            req.username,
            req.email,
            req.display_name,
            req.primary_tenant_id,
        )?;
        if req.initial_password.is_some() {
            principal.ensure_can_have_password()?;
        }
        self.store.create_principal(&principal).await?;

        if let Some(raw_pw) = req.initial_password {
            let hash = self
                .password_hasher
                .hash_password(&raw_pw)
                .map_err(|e| DomainError::Validation(e.to_string()))?;
            let cred = LocalCredential::new(principal.id, hash, req.must_change_password);
            self.store.upsert_local_credential(&cred).await?;
        }
        self.revocation_cache
            .set_authz_epoch(principal.id, principal.authz_epoch)
            .await?;

        self.enqueue_event(&DomainEvent::PrincipalCreated {
            principal_id: principal.id,
            username: principal.username.clone(),
        })
        .await?;

        self.record_audit(
            ctx,
            principal.primary_tenant_id,
            None,
            "iam.principal.created",
            "principal",
            principal.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::to_value(&principal).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(principal)
    }

    pub async fn list_principals(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Principal>> {
        self.store.list_principals(tenant_id).await
    }

    pub async fn disable_principal(
        &self,
        target_id: Uuid,
        reason: &str,
        ctx: &RequestContext,
    ) -> DomainResult<Principal> {
        // Invariant: NEVER lock out the last active platform_super_admin!
        let active_admins = self.store.list_active_super_admin_ids().await?;
        LastSuperAdminGuard::ensure_not_last(&active_admins, target_id)?;

        let mut principal = self
            .store
            .get_principal(target_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        let before = serde_json::to_value(&principal).unwrap_or_default();
        let new_epoch = principal.disable();
        self.store.update_principal(&principal).await?;

        // Immediate revocation cascade: epoch cache + Consensus C shared Redis keys + sessions + PATs + 4-way Outbox
        let revoke_before = Utc::now().timestamp() + 1;
        self.revocation_cache
            .set_authz_epoch(target_id, new_epoch)
            .await?;
        self.revocation_cache
            .write_shared_revocation(principal.primary_tenant_id, target_id, None, None, revoke_before)
            .await?;
        let revoked_sessions = self
            .store
            .revoke_all_principal_sessions(target_id, reason)
            .await?;
        let revoked_tokens = self.store.revoke_all_principal_tokens(target_id).await?;

        self.enqueue_event(&DomainEvent::PrincipalRevoked {
            tenant_id: principal.primary_tenant_id,
            principal_id: target_id,
            project_id: None,
            authz_epoch: new_epoch,
            revoke_before,
            pause_sandboxes: true,
            reason: reason.to_string(),
        })
        .await?;

        self.record_audit(
            ctx,
            principal.primary_tenant_id,
            None,
            "iam.principal.disabled",
            "principal",
            target_id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&principal).unwrap_or_default()),
            serde_json::json!({
                "reason": reason,
                "revoked_sessions": revoked_sessions,
                "revoked_tokens": revoked_tokens,
            }),
        )
        .await;
        Ok(principal)
    }

    pub async fn enable_principal(
        &self,
        target_id: Uuid,
        ctx: &RequestContext,
    ) -> DomainResult<Principal> {
        let mut principal = self
            .store
            .get_principal(target_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        let before = serde_json::to_value(&principal).unwrap_or_default();
        principal.enable();
        self.store.update_principal(&principal).await?;

        self.enqueue_event(&DomainEvent::BindingChanged {
            tenant_id: principal.primary_tenant_id,
            project_id: None,
            principal_id: target_id,
            authz_epoch: principal.authz_epoch,
            reason: "principal_re_enabled".into(),
            revoke_before: Utc::now().timestamp(),
        })
        .await?;

        self.record_audit(
            ctx,
            principal.primary_tenant_id,
            None,
            "iam.principal.enabled",
            "principal",
            target_id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&principal).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(principal)
    }

    // --- Roles & PolicyProfiles ---

    pub async fn list_roles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Role>> {
        self.store.list_roles(tenant_id).await
    }

    pub async fn create_role(
        &self,
        req: CreateRoleRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Role> {
        let role = Role::new_custom(
            req.tenant_id,
            req.slug,
            req.name,
            req.description,
            req.scope_level,
            req.permissions,
            req.default_policy_id,
        )?;
        self.store.upsert_role(&role).await?;
        self.record_audit(
            ctx,
            role.tenant_id,
            None,
            "iam.role.created",
            "role",
            role.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::to_value(&role).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(role)
    }

    pub async fn update_role(
        &self,
        role_id: Uuid,
        req: UpdateRoleRequest,
        ctx: &RequestContext,
    ) -> DomainResult<Role> {
        let mut role = self
            .store
            .get_role(role_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("role not found".into()))?;
        if role.is_system {
            return Err(DomainError::InvariantViolation(
                "cannot modify built-in system role permissions".into(),
            ));
        }
        let before = serde_json::to_value(&role).unwrap_or_default();
        if let Some(name) = req.name {
            role.name = name;
        }
        if let Some(desc) = req.description {
            role.description = desc;
        }
        if let Some(perms) = req.permissions {
            role.update_permissions(perms)?;
        }
        if req.default_policy_id.is_some() {
            role.default_policy_id = req.default_policy_id;
        }
        self.store.upsert_role(&role).await?;
        self.record_audit(
            ctx,
            role.tenant_id,
            None,
            "iam.role.updated",
            "role",
            role.id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&role).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(role)
    }

    pub async fn delete_role(&self, role_id: Uuid, ctx: &RequestContext) -> DomainResult<()> {
        let role = self
            .store
            .get_role(role_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("role not found".into()))?;
        role.ensure_deletable()?;
        let before = serde_json::to_value(&role).unwrap_or_default();
        self.store.delete_role(role_id).await?;
        self.record_audit(
            ctx,
            role.tenant_id,
            None,
            "iam.role.deleted",
            "role",
            role_id.to_string(),
            AuditOutcome::Success,
            Some(before),
            None,
            serde_json::json!({}),
        )
        .await;
        Ok(())
    }

    pub async fn list_policy_profiles(
        &self,
        tenant_id: Option<Uuid>,
    ) -> DomainResult<Vec<PolicyProfile>> {
        self.store.list_policy_profiles(tenant_id).await
    }

    pub async fn create_policy_profile(
        &self,
        req: CreatePolicyProfileRequest,
        ctx: &RequestContext,
    ) -> DomainResult<PolicyProfile> {
        let profile = PolicyProfile::new(
            req.tenant_id,
            req.name,
            req.description,
            req.spec,
            ctx.actor_uuid(),
        )?;
        self.store.upsert_policy_profile(&profile).await?;
        self.record_audit(
            ctx,
            profile.tenant_id,
            None,
            "iam.policy_profile.created",
            "policy_profile",
            profile.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::to_value(&profile).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(profile)
    }

    pub async fn update_policy_profile(
        &self,
        profile_id: Uuid,
        req: UpdatePolicyProfileRequest,
        ctx: &RequestContext,
    ) -> DomainResult<PolicyProfile> {
        let mut profile = self
            .store
            .get_policy_profile(profile_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("policy profile not found".into()))?;
        let before = serde_json::to_value(&profile).unwrap_or_default();
        if let Some(name) = req.name {
            profile.name = name;
        }
        if let Some(desc) = req.description {
            profile.description = desc;
        }
        let hash = profile.update_spec(req.spec)?;
        self.store.upsert_policy_profile(&profile).await?;

        self.enqueue_event(&DomainEvent::PolicyProfileUpdated {
            profile_id: profile.id,
            tenant_id: profile.tenant_id,
            version: profile.version,
            occurred_at: Utc::now(),
        })
        .await?;

        self.record_audit(
            ctx,
            profile.tenant_id,
            None,
            "iam.policy_profile.updated",
            "policy_profile",
            profile.id.to_string(),
            AuditOutcome::Success,
            Some(before),
            Some(serde_json::to_value(&profile).unwrap_or_default()),
            serde_json::json!({ "canonical_hash": hash }),
        )
        .await;
        Ok(profile)
    }

    // --- RoleBindings ---

    pub async fn list_role_bindings(
        &self,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> DomainResult<Vec<RoleBinding>> {
        self.store.list_all_role_bindings(tenant_id, project_id).await
    }

    pub async fn create_role_binding(
        &self,
        req: CreateRoleBindingRequest,
        ctx: &RequestContext,
    ) -> DomainResult<RoleBinding> {
        let mut principal = self
            .store
            .get_principal(req.principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        let role = self
            .store
            .get_role(req.role_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("role not found".into()))?;
        if let ScopeRef::Project {
            tenant_id,
            project_id,
        } = req.scope
        {
            let proj = self
                .store
                .get_project(project_id)
                .await?
                .ok_or_else(|| DomainError::NotFound("project not found".into()))?;
            if proj.tenant_id != tenant_id {
                return Err(DomainError::InvariantViolation(
                    "project does not belong to specified tenant".into(),
                ));
            }
        }

        let binding = RoleBinding::new(
            req.principal_id,
            &role,
            req.scope,
            req.effect,
            req.policy_override_id,
            req.source.unwrap_or_else(|| "manual".into()),
            req.expires_at,
            ctx.actor_uuid(),
        )?;
        self.store.create_role_binding(&binding).await?;

        let new_epoch = principal.bump_authz_epoch();
        self.store.update_principal(&principal).await?;
        self.revocation_cache
            .set_authz_epoch(principal.id, new_epoch)
            .await?;

        let revoke_before = if req.effect == BindingEffect::Deny {
            let cutoff = Utc::now().timestamp() + 1;
            self.revocation_cache
                .write_shared_revocation(
                    req.scope.tenant_id().or(principal.primary_tenant_id),
                    principal.id,
                    req.scope.project_id(),
                    None,
                    cutoff,
                )
                .await?;
            cutoff
        } else {
            Utc::now().timestamp()
        };

        self.enqueue_event(&DomainEvent::BindingChanged {
            tenant_id: req.scope.tenant_id(),
            project_id: req.scope.project_id(),
            principal_id: principal.id,
            authz_epoch: new_epoch,
            reason: format!("binding_created:{}:{}", role.slug, req.effect.as_str()),
            revoke_before,
        })
        .await?;

        self.record_audit(
            ctx,
            req.scope.tenant_id(),
            req.scope.project_id(),
            "iam.role_binding.created",
            "role_binding",
            binding.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::to_value(&binding).unwrap_or_default()),
            serde_json::json!({ "role_slug": role.slug }),
        )
        .await;
        Ok(binding)
    }

    pub async fn delete_role_binding(
        &self,
        binding_id: Uuid,
        ctx: &RequestContext,
    ) -> DomainResult<()> {
        let binding = self
            .store
            .get_role_binding(binding_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("role binding not found".into()))?;
        if let Some(role) = self.store.get_role(binding.role_id).await? {
            if role.slug == "platform_super_admin" && binding.effect == BindingEffect::Allow {
                let admins = self.store.list_active_super_admin_ids().await?;
                LastSuperAdminGuard::ensure_not_last(&admins, binding.principal_id)?;
            }
        }
        let before = serde_json::to_value(&binding).unwrap_or_default();
        self.store.delete_role_binding(binding_id).await?;

        let revoke_before = Utc::now().timestamp() + 1;
        let mut next_epoch = 1i64;
        if let Some(mut principal) = self.store.get_principal(binding.principal_id).await? {
            let new_epoch = principal.bump_authz_epoch();
            next_epoch = new_epoch;
            self.store.update_principal(&principal).await?;
            self.revocation_cache
                .set_authz_epoch(principal.id, new_epoch)
                .await?;
            self.revocation_cache
                .write_shared_revocation(
                    binding.scope.tenant_id().or(principal.primary_tenant_id),
                    principal.id,
                    binding.scope.project_id(),
                    None,
                    revoke_before,
                )
                .await?;
        }

        self.enqueue_event(&DomainEvent::BindingChanged {
            tenant_id: binding.scope.tenant_id(),
            project_id: binding.scope.project_id(),
            principal_id: binding.principal_id,
            authz_epoch: next_epoch,
            reason: "binding_deleted".into(),
            revoke_before,
        })
        .await?;

        self.record_audit(
            ctx,
            binding.scope.tenant_id(),
            binding.scope.project_id(),
            "iam.role_binding.deleted",
            "role_binding",
            binding_id.to_string(),
            AuditOutcome::Success,
            Some(before),
            None,
            serde_json::json!({}),
        )
        .await;
        Ok(())
    }

    // --- RBAC Simulator ---

    pub async fn simulate_rbac(
        &self,
        req: SimulateRbacRequest,
    ) -> DomainResult<EffectiveAuthorization> {
        self.evaluate_principal_authz(req.principal_id, req.tenant_id, req.project_id)
            .await
    }

    // --- Enterprise IdP Providers ---

    pub async fn list_idp_providers(&self) -> DomainResult<Vec<IdpProvider>> {
        self.store.list_idp_providers().await
    }

    pub async fn upsert_idp_provider(
        &self,
        req: UpsertIdpProviderRequest,
        ctx: &RequestContext,
    ) -> DomainResult<IdpProvider> {
        let slug = cp_domain::organization::validate_slug(&req.slug)?;
        let existing = self.store.get_idp_provider_by_slug(&slug).await?;
        let before = existing
            .as_ref()
            .and_then(|e| serde_json::to_value(e).ok());

        let secrets_enc = match req.secrets_json {
            Some(val) => {
                let raw = serde_json::to_string(&val)
                    .map_err(|e| DomainError::Internal(e.to_string()))?;
                Some(
                    self.vault
                        .encrypt_str(&raw)
                        .map_err(|e| DomainError::Internal(e.to_string()))?,
                )
            }
            None => existing.as_ref().and_then(|e| e.secrets_enc.clone()),
        };

        let now = Utc::now();
        let idp = IdpProvider {
            id: req
                .id
                .or_else(|| existing.as_ref().map(|e| e.id))
                .unwrap_or_else(Uuid::new_v4),
            slug,
            display_name: req.display_name,
            protocol: req.protocol,
            enabled: req.enabled,
            config_json: req.config_json,
            secrets_enc,
            jit_provisioning: req.jit_provisioning,
            default_tenant_id: req.default_tenant_id,
            group_role_mappings: req.group_role_mappings,
            created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now),
            updated_at: now,
        };
        self.store.upsert_idp_provider(&idp).await?;

        self.record_audit(
            ctx,
            idp.default_tenant_id,
            None,
            "iam.idp.upserted",
            "idp_provider",
            idp.id.to_string(),
            AuditOutcome::Success,
            before,
            Some(serde_json::to_value(&idp).unwrap_or_default()),
            serde_json::json!({}),
        )
        .await;
        Ok(idp)
    }

    // --- Bifrost Governance & Personal CLI VK Self-Service ---

    pub async fn list_bifrost_bindings(
        &self,
        tenant_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Vec<BifrostBinding>> {
        self.store
            .list_bifrost_bindings(tenant_id, principal_id)
            .await
    }

    pub async fn get_or_rotate_my_cli_vk(
        &self,
        principal_id: Uuid,
        tenant_id: Option<Uuid>,
        rotate: bool,
        ctx: &RequestContext,
    ) -> DomainResult<PersonalBifrostVkResponse> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        let eff = self
            .evaluate_principal_authz(principal_id, tenant_id.or(principal.primary_tenant_id), None)
            .await?;

        let existing = self
            .store
            .get_bifrost_binding_by_target(
                BifrostEntityKind::VkUserCli,
                tenant_id.or(principal.primary_tenant_id),
                None,
                Some(principal_id),
            )
            .await?;

        if let Some(b) = existing {
            if !rotate {
                return Ok(PersonalBifrostVkResponse {
                    binding_id: b.id,
                    bifrost_object_id: b.bifrost_object_id,
                    prefix: b.bifrost_vk_prefix,
                    is_active: b.is_active,
                    sync_status: b.sync_status,
                    last_synced_at: b.last_synced_at,
                    plaintext_once: None,
                });
            }
            // Disable old VK on Bifrost before creating rotated replacement
            let _ = self
                .bifrost
                .set_virtual_key_active(&b.bifrost_object_id, false)
                .await;
        }

        let name = format!("cp:cli:{}:{}", principal.username, &Uuid::new_v4().to_string()[..6]);
        let (payload, desired_hash) = BifrostPolicyCompiler::compile_vk(
            name,
            format!("Managed personal CLI VK for {}", principal.username),
            None,
            None,
            true,
            &eff.bifrost_policy,
        );
        let remote = self.bifrost.create_virtual_key(&payload).await?;
        let plaintext = remote.value.clone();
        let (enc, prefix) = match &plaintext {
            Some(v) => {
                let pfx = v.chars().take(12).collect::<String>();
                let c = self
                    .vault
                    .encrypt_str(v)
                    .map_err(|e| DomainError::Internal(e.to_string()))?;
                (Some(c), Some(pfx))
            }
            None => (None, None),
        };
        let now = Utc::now();
        let binding = BifrostBinding {
            id: Uuid::new_v4(),
            entity_kind: BifrostEntityKind::VkUserCli,
            tenant_id: tenant_id.or(principal.primary_tenant_id),
            project_id: None,
            principal_id: Some(principal_id),
            bifrost_object_id: remote.id.clone(),
            bifrost_vk_value_enc: enc,
            bifrost_vk_prefix: prefix.clone(),
            is_active: true,
            desired_policy_hash: desired_hash.clone(),
            applied_policy_hash: Some(desired_hash),
            sync_status: SyncStatus::Synced,
            last_error: None,
            last_synced_at: Some(now),
            rotated_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        self.store.upsert_bifrost_binding(&binding).await?;

        self.record_audit(
            ctx,
            binding.tenant_id,
            None,
            if rotate {
                "bifrost.cli_vk.rotated"
            } else {
                "bifrost.cli_vk.provisioned"
            },
            "bifrost_binding",
            binding.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "bifrost_object_id": binding.bifrost_object_id,
                "prefix": binding.bifrost_vk_prefix,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(PersonalBifrostVkResponse {
            binding_id: binding.id,
            bifrost_object_id: binding.bifrost_object_id,
            prefix,
            is_active: binding.is_active,
            sync_status: binding.sync_status,
            last_synced_at: binding.last_synced_at,
            plaintext_once: plaintext,
        })
    }
}
