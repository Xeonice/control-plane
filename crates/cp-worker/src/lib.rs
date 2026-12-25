use chrono::Utc;
use cp_app::{ControlPlaneApp, RequestContext};
use cp_domain::audit::AuditOutcome;
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::events::DomainEvent;
use cp_domain::governance_sync::{
    BifrostBinding, BifrostEntityKind, BifrostPolicyCompiler, RevocationPayload, SyncStatus,
};
use cp_domain::organization::Project;
use cp_domain::ports::{AgentPlatformPort, FilebaseEnginePort, MemoryEnginePort};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
pub struct ReconcileSummary {
    pub checked_bindings: usize,
    pub drifted_found: usize,
    pub remediated: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectSyncSummary {
    pub total_projects: usize,
    pub synced_projects: usize,
    pub errors: Vec<String>,
}

pub struct WorkerRunner {
    pub app: Arc<ControlPlaneApp>,
    pub filebase: Arc<dyn FilebaseEnginePort>,
    pub agent_platform: Arc<dyn AgentPlatformPort>,
    pub memory: Arc<dyn MemoryEnginePort>,
}

impl WorkerRunner {
    pub fn new(
        app: Arc<ControlPlaneApp>,
        filebase: Arc<dyn FilebaseEnginePort>,
        agent_platform: Arc<dyn AgentPlatformPort>,
        memory: Arc<dyn MemoryEnginePort>,
    ) -> Self {
        Self {
            app,
            filebase,
            agent_platform,
            memory,
        }
    }

    /// Processes up to `max_items` pending outbox events sequentially (safe for deterministic tests).
    pub async fn drain_outbox(&self, max_items: usize) -> usize {
        let mut count = 0;
        while count < max_items {
            match self.process_one().await {
                Ok(true) => count += 1,
                Ok(false) => break,
                Err(err) => {
                    tracing::warn!(error = %err, "outbox processing cycle error");
                    break;
                }
            }
        }
        count
    }

    pub async fn process_one(&self) -> DomainResult<bool> {
        let now = Utc::now();
        let Some(mut msg) = self.app.store.claim_next_outbox(now).await? else {
            return Ok(false);
        };

        let event: Result<DomainEvent, _> = serde_json::from_value(msg.payload.clone());
        let outcome = match event {
            Ok(ev) => self.handle_event(ev).await,
            Err(e) => Err(DomainError::Internal(format!("invalid outbox payload: {e}"))),
        };

        match outcome {
            Ok(()) => {
                self.app.store.mark_outbox_done(msg.id, Utc::now()).await?;
            }
            Err(err) => {
                tracing::warn!(
                    outbox_id = %msg.id,
                    event_type = %msg.event_type,
                    attempt = msg.attempts,
                    error = %err,
                    "outbox delivery failed; scheduling retry"
                );
                msg.schedule_retry_or_dead_letter(err.to_string(), Utc::now());
                self.app.store.mark_outbox_retry(&msg).await?;
            }
        }
        Ok(true)
    }

    async fn handle_event(&self, event: DomainEvent) -> DomainResult<()> {
        match event {
            DomainEvent::PrincipalCreated { .. } => Ok(()),

            DomainEvent::PrincipalRevoked {
                tenant_id,
                principal_id,
                project_id,
                authz_epoch,
                revoke_before,
                pause_sandboxes,
                reason,
            } => {
                let payload = RevocationPayload {
                    tenant_id: tenant_id.map(|id| id.to_string()),
                    actor_id: principal_id.to_string(),
                    project_id: project_id.map(|id| id.to_string()),
                    jti: None,
                    min_authz_epoch: Some(authz_epoch),
                    revoke_before,
                    pause_sandboxes,
                    reason,
                };
                self.fanout_revocation(principal_id, &payload).await
            }

            DomainEvent::TenantCreated { tenant_id, .. } => {
                self.ensure_bifrost_customer(tenant_id).await?;
                Ok(())
            }

            DomainEvent::TenantSuspended { tenant_id } => {
                // Disable all Bifrost bindings under this tenant
                let bindings = self
                    .app
                    .store
                    .list_bifrost_bindings(Some(tenant_id), None)
                    .await?;
                for mut b in bindings {
                    if matches!(
                        b.entity_kind,
                        BifrostEntityKind::VkUserCli
                            | BifrostEntityKind::VkUserProject
                            | BifrostEntityKind::VkUserMcp
                            | BifrostEntityKind::VkService
                    ) && b.is_active
                    {
                        self.app
                            .bifrost
                            .set_virtual_key_active(&b.bifrost_object_id, false)
                            .await?;
                        b.is_active = false;
                        b.sync_status = SyncStatus::Revoked;
                        b.updated_at = Utc::now();
                        self.app.store.upsert_bifrost_binding(&b).await?;
                    }
                }
                Ok(())
            }

            DomainEvent::ProjectCreated { project_id, .. }
            | DomainEvent::ProjectUpdated { project_id, .. } => {
                if let Some(proj) = self.app.store.get_project(project_id).await? {
                    self.sync_single_project(&proj).await?;
                }
                Ok(())
            }

            DomainEvent::BindingChanged {
                tenant_id,
                project_id,
                principal_id,
                authz_epoch,
                reason,
                revoke_before,
            } => {
                // 1. Reconcile principal's Bifrost VK for the impacted scope
                if let Some(tid) = tenant_id {
                    self.reconcile_principal_vk(principal_id, tid, project_id)
                        .await?;
                }
                // 2. Push immediate revocation cache refresh downstream (without killing sandboxes on role grant)
                let rev = RevocationPayload {
                    tenant_id: tenant_id.map(|id| id.to_string()),
                    actor_id: principal_id.to_string(),
                    project_id: project_id.map(|id| id.to_string()),
                    jti: None,
                    min_authz_epoch: Some(authz_epoch),
                    revoke_before,
                    pause_sandboxes: reason.contains("deleted") || reason.contains(":deny"),
                    reason,
                };
                let (r1, r2, r3) = tokio::join!(
                    self.agent_platform.revoke_auth(&rev),
                    self.filebase.revoke_tokens(&rev),
                    self.memory.revoke_auth(&rev),
                );
                r1.and(r2).and(r3)?;
                Ok(())
            }

            DomainEvent::PolicyProfileUpdated {
                profile_id,
                tenant_id,
                ..
            } => {
                self.handle_policy_profile_updated(profile_id, tenant_id)
                    .await
            }

            DomainEvent::BifrostSyncNeeded { .. } => {
                let _ = self.reconcile_bifrost_drift().await?;
                Ok(())
            }
        }
    }

    async fn fanout_revocation(
        &self,
        principal_id: Uuid,
        payload: &RevocationPayload,
    ) -> DomainResult<()> {
        let bifrost_fut = async {
            let bindings = self
                .app
                .store
                .list_bifrost_bindings(None, Some(principal_id))
                .await?;
            for mut b in bindings {
                if matches!(
                    b.entity_kind,
                    BifrostEntityKind::VkUserCli
                        | BifrostEntityKind::VkUserProject
                        | BifrostEntityKind::VkUserMcp
                        | BifrostEntityKind::VkService
                ) {
                    self.app
                        .bifrost
                        .set_virtual_key_active(&b.bifrost_object_id, false)
                        .await?;
                    b.is_active = false;
                    b.sync_status = SyncStatus::Revoked;
                    b.last_synced_at = Some(Utc::now());
                    b.updated_at = Utc::now();
                    self.app.store.upsert_bifrost_binding(&b).await?;
                }
            }
            Ok::<(), DomainError>(())
        };

        let (r_agent, r_fb, r_mem, r_bf) = tokio::join!(
            self.agent_platform.revoke_auth(payload),
            self.filebase.revoke_tokens(payload),
            self.memory.revoke_auth(payload),
            bifrost_fut,
        );

        let mut errs = Vec::new();
        if let Err(e) = r_agent {
            errs.push(format!("agent-platform: {e}"));
        }
        if let Err(e) = r_fb {
            errs.push(format!("filebase: {e}"));
        }
        if let Err(e) = r_mem {
            errs.push(format!("mem0: {e}"));
        }
        if let Err(e) = r_bf {
            errs.push(format!("bifrost: {e}"));
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(DomainError::ServiceUnavailable(errs.join("; ")))
        }
    }

    async fn ensure_bifrost_customer(&self, tenant_id: Uuid) -> DomainResult<String> {
        if let Some(existing) = self
            .app
            .store
            .get_bifrost_binding_by_target(BifrostEntityKind::Customer, Some(tenant_id), None, None)
            .await?
        {
            return Ok(existing.bifrost_object_id);
        }
        let tenant = self
            .app
            .store
            .get_tenant(tenant_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("tenant not found".into()))?;
        let name = format!("cp:tenant:{}", tenant.slug);
        let cust_id = self
            .app
            .bifrost
            .ensure_customer(&name, tenant.quotas.monthly_budget_usd)
            .await?;
        let now = Utc::now();
        let cust_hash = cp_crypto::sha256_hex(&format!("cust:{name}:{}", tenant.quotas.monthly_budget_usd));
        let binding = BifrostBinding {
            id: Uuid::new_v4(),
            entity_kind: BifrostEntityKind::Customer,
            tenant_id: Some(tenant_id),
            project_id: None,
            principal_id: None,
            bifrost_object_id: cust_id.clone(),
            bifrost_vk_value_enc: None,
            bifrost_vk_prefix: None,
            is_active: true,
            desired_policy_hash: cust_hash.clone(),
            applied_policy_hash: Some(cust_hash),
            sync_status: SyncStatus::Synced,
            last_error: None,
            last_synced_at: Some(now),
            rotated_at: None,
            created_at: now,
            updated_at: now,
        };
        self.app.store.upsert_bifrost_binding(&binding).await?;
        Ok(cust_id)
    }

    async fn ensure_bifrost_team(
        &self,
        tenant_id: Uuid,
        project_id: Uuid,
    ) -> DomainResult<(String, String)> {
        let cust_id = self.ensure_bifrost_customer(tenant_id).await?;
        if let Some(existing) = self
            .app
            .store
            .get_bifrost_binding_by_target(
                BifrostEntityKind::Team,
                Some(tenant_id),
                Some(project_id),
                None,
            )
            .await?
        {
            return Ok((cust_id, existing.bifrost_object_id));
        }
        let proj = self
            .app
            .store
            .get_project(project_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("project not found".into()))?;
        let team_name = format!("cp:project:{}:{}", proj.slug, &proj.id.to_string()[..8]);
        let team_id = self
            .app
            .bifrost
            .ensure_team(&team_name, &cust_id, None)
            .await?;
        let now = Utc::now();
        let team_hash = cp_crypto::sha256_hex(&format!("team:{team_name}"));
        let binding = BifrostBinding {
            id: Uuid::new_v4(),
            entity_kind: BifrostEntityKind::Team,
            tenant_id: Some(tenant_id),
            project_id: Some(project_id),
            principal_id: None,
            bifrost_object_id: team_id.clone(),
            bifrost_vk_value_enc: None,
            bifrost_vk_prefix: None,
            is_active: true,
            desired_policy_hash: team_hash.clone(),
            applied_policy_hash: Some(team_hash),
            sync_status: SyncStatus::Synced,
            last_error: None,
            last_synced_at: Some(now),
            rotated_at: None,
            created_at: now,
            updated_at: now,
        };
        self.app.store.upsert_bifrost_binding(&binding).await?;
        Ok((cust_id, team_id))
    }

    async fn reconcile_principal_vk(
        &self,
        principal_id: Uuid,
        tenant_id: Uuid,
        project_id: Option<Uuid>,
    ) -> DomainResult<()> {
        let Some(principal) = self.app.store.get_principal(principal_id).await? else {
            return Ok(());
        };
        let (kind, cust_id, team_id) = match project_id {
            Some(pid) => {
                let (c, t) = self.ensure_bifrost_team(tenant_id, pid).await?;
                (BifrostEntityKind::VkUserProject, Some(c), Some(t))
            }
            None => {
                let c = self.ensure_bifrost_customer(tenant_id).await?;
                (BifrostEntityKind::VkUserCli, Some(c), None)
            }
        };

        let eval = self
            .app
            .evaluate_principal_authz(principal_id, Some(tenant_id), project_id)
            .await;

        let (is_active, policy) = match eval {
            Ok(eff) => {
                let can_use = eff.is_platform_admin
                    || eff.effective_permissions.contains("bifrost.inference:use")
                    || eff.effective_permissions.contains("bifrost.mcp:use");
                (can_use, eff.bifrost_policy)
            }
            Err(_) => (false, Default::default()),
        };

        let vk_name = match project_id {
            Some(pid) => format!("cp:vk:{}:{}", principal.username, &pid.to_string()[..8]),
            None => format!("cp:vk:{}:cli", principal.username),
        };
        let (compiled, desired_hash) = BifrostPolicyCompiler::compile_vk(
            vk_name,
            format!("Managed by Control Plane for {}", principal.username),
            team_id,
            cust_id,
            is_active,
            &policy,
        );

        let existing = self
            .app
            .store
            .get_bifrost_binding_by_target(kind, Some(tenant_id), project_id, Some(principal_id))
            .await?;

        let now = Utc::now();
        match existing {
            Some(mut b) => {
                if b.applied_policy_hash.as_deref() != Some(desired_hash.as_str())
                    || b.is_active != is_active
                    || b.sync_status != SyncStatus::Synced
                {
                    self.app
                        .bifrost
                        .update_virtual_key(&b.bifrost_object_id, &compiled)
                        .await?;
                    b.is_active = is_active;
                    b.desired_policy_hash = desired_hash.clone();
                    b.mark_synced(desired_hash, now);
                    self.app.store.upsert_bifrost_binding(&b).await?;
                }
            }
            None if is_active => {
                let remote = self.app.bifrost.create_virtual_key(&compiled).await?;
                let (enc, prefix) = match &remote.value {
                    Some(v) => {
                        let pfx = v.chars().take(12).collect::<String>();
                        let c = self
                            .app
                            .vault
                            .encrypt_str(v)
                            .map_err(|e| DomainError::Internal(e.to_string()))?;
                        (Some(c), Some(pfx))
                    }
                    None => (None, None),
                };
                let b = BifrostBinding {
                    id: Uuid::new_v4(),
                    entity_kind: kind,
                    tenant_id: Some(tenant_id),
                    project_id,
                    principal_id: Some(principal_id),
                    bifrost_object_id: remote.id,
                    bifrost_vk_value_enc: enc,
                    bifrost_vk_prefix: prefix,
                    is_active: true,
                    desired_policy_hash: desired_hash.clone(),
                    applied_policy_hash: Some(desired_hash),
                    sync_status: SyncStatus::Synced,
                    last_error: None,
                    last_synced_at: Some(now),
                    rotated_at: None,
                    created_at: now,
                    updated_at: now,
                };
                self.app.store.upsert_bifrost_binding(&b).await?;
            }
            None => {}
        }
        // Also ensure personal cross-sandbox MCP VK (`vk_user_mcp`, Consensus B) so
        // `Notion`/`Vercel`/`Cloudflare` per_user_oauth is authorized once and shared across all sandboxes!
        if project_id.is_some() && is_active {
            let cust_for_mcp = self.ensure_bifrost_customer(tenant_id).await?;
            let (mcp_compiled, mcp_hash) = BifrostPolicyCompiler::compile_vk(
                format!("cp:vk:{}:mcp", principal.username),
                format!(
                    "Managed personal MCP VK (per_user_oauth) for {}",
                    principal.username
                ),
                None,
                Some(cust_for_mcp),
                true,
                &policy,
            );
            let existing_mcp = self
                .app
                .store
                .get_bifrost_binding_by_target(
                    BifrostEntityKind::VkUserMcp,
                    Some(tenant_id),
                    None,
                    Some(principal_id),
                )
                .await?;
            match existing_mcp {
                Some(mut mb) => {
                    if mb.applied_policy_hash.as_deref() != Some(mcp_hash.as_str())
                        || !mb.is_active
                        || mb.sync_status != SyncStatus::Synced
                    {
                        self.app
                            .bifrost
                            .update_virtual_key(&mb.bifrost_object_id, &mcp_compiled)
                            .await?;
                        mb.is_active = true;
                        mb.desired_policy_hash = mcp_hash.clone();
                        mb.mark_synced(mcp_hash, now);
                        self.app.store.upsert_bifrost_binding(&mb).await?;
                    }
                }
                None => {
                    let remote = self.app.bifrost.create_virtual_key(&mcp_compiled).await?;
                    let (enc, prefix) = match &remote.value {
                        Some(v) => {
                            let pfx = v.chars().take(12).collect::<String>();
                            let c = self
                                .app
                                .vault
                                .encrypt_str(v)
                                .map_err(|e| DomainError::Internal(e.to_string()))?;
                            (Some(c), Some(pfx))
                        }
                        None => (None, None),
                    };
                    let mb = BifrostBinding {
                        id: Uuid::new_v4(),
                        entity_kind: BifrostEntityKind::VkUserMcp,
                        tenant_id: Some(tenant_id),
                        project_id: None,
                        principal_id: Some(principal_id),
                        bifrost_object_id: remote.id,
                        bifrost_vk_value_enc: enc,
                        bifrost_vk_prefix: prefix,
                        is_active: true,
                        desired_policy_hash: mcp_hash.clone(),
                        applied_policy_hash: Some(mcp_hash),
                        sync_status: SyncStatus::Synced,
                        last_error: None,
                        last_synced_at: Some(now),
                        rotated_at: None,
                        created_at: now,
                        updated_at: now,
                    };
                    self.app.store.upsert_bifrost_binding(&mb).await?;
                }
            }
        }
        Ok(())
    }

    async fn sync_single_project(&self, proj: &Project) -> DomainResult<()> {
        let effective_policy_id = match proj.default_policy_id {
            Some(pid) => Some(pid),
            None => self
                .app
                .store
                .get_tenant(proj.tenant_id)
                .await?
                .and_then(|t| t.default_policy_id),
        };
        let dlp_defaults = if let Some(pid) = effective_policy_id {
            self.app
                .store
                .get_policy_profile(pid)
                .await?
                .map(|p| serde_json::to_value(p.spec.filebase_dlp).unwrap_or_default())
                .unwrap_or_else(|| serde_json::json!({}))
        } else {
            serde_json::json!({})
        };
        let actor = proj.created_by.unwrap_or_else(Uuid::nil);
        let archived = proj.status == cp_domain::organization::ProjectStatus::Archived;
        self.filebase
            .sync_project(
                proj.tenant_id,
                actor,
                proj.id,
                &proj.name,
                &proj.description,
                &dlp_defaults,
                archived,
            )
            .await?;

        self.ensure_bifrost_team(proj.tenant_id, proj.id).await?;
        Ok(())
    }

    /// Idempotently backfill-syncs every project in PostgreSQL to Filebase and Bifrost Teams.
    /// Useful after staged rollout when `FILEBASE_URL` is configured after projects were created.
    pub async fn sync_all_projects(&self) -> DomainResult<ProjectSyncSummary> {
        let projects = self.app.store.list_projects(None).await?;
        let mut summary = ProjectSyncSummary {
            total_projects: projects.len(),
            synced_projects: 0,
            errors: Vec::new(),
        };
        for proj in &projects {
            match self.sync_single_project(proj).await {
                Ok(()) => summary.synced_projects += 1,
                Err(e) => summary
                    .errors
                    .push(format!("{} ({}): {e}", proj.slug, proj.id)),
            }
        }
        Ok(summary)
    }

    /// Full cascade when a `PolicyProfile` is updated:
    /// 1. Re-sync `dlp_defaults` to Filebase for all projects referencing this policy (or inheriting via tenant default).
    /// 2. Bump `authz_epoch` + write Consensus C Redis revocation + push lightweight revocation (`pause_sandboxes: false`)
    ///    to all affected principals so stale DLP / agent_limits tokens cannot survive up to 15m/6h.
    /// 3. Recompile and update Bifrost Virtual Keys (both `VkUserProject`/`VkUserCli` and `VkUserMcp`) with fresh hashes.
    async fn handle_policy_profile_updated(
        &self,
        profile_id: Uuid,
        tenant_id: Option<Uuid>,
    ) -> DomainResult<()> {
        let tenants = self.app.store.list_tenants().await?;
        let impacted_tenant_ids: BTreeSet<Uuid> = tenants
            .iter()
            .filter(|t| tenant_id.map(|tid| t.id == tid).unwrap_or(true))
            .filter(|t| t.default_policy_id == Some(profile_id))
            .map(|t| t.id)
            .collect();

        let projects = self.app.store.list_projects(tenant_id).await?;
        let mut impacted_projects = Vec::new();
        let mut impacted_project_ids = BTreeSet::new();
        for proj in projects {
            if proj.default_policy_id == Some(profile_id)
                || (proj.default_policy_id.is_none()
                    && impacted_tenant_ids.contains(&proj.tenant_id))
            {
                impacted_project_ids.insert(proj.id);
                impacted_projects.push(proj);
            }
        }

        // 1. Re-sync Filebase project dlp_defaults & Bifrost teams
        for proj in &impacted_projects {
            self.sync_single_project(proj).await?;
        }

        // 2. Collect roles and bindings impacted by this policy profile
        let mut roles = self.app.store.list_roles(None).await?;
        if let Some(tid) = tenant_id {
            roles.extend(self.app.store.list_roles(Some(tid)).await?);
        }
        let impacted_role_ids: BTreeSet<Uuid> = roles
            .into_iter()
            .filter(|r| r.default_policy_id == Some(profile_id))
            .map(|r| r.id)
            .collect();

        let bindings = self.app.store.list_all_role_bindings(tenant_id, None).await?;
        let mut affected_principals: BTreeMap<Uuid, Option<Uuid>> = BTreeMap::new();
        let mut affected_vk_scopes: BTreeSet<(Uuid, Uuid, Option<Uuid>)> = BTreeSet::new();

        for b in &bindings {
            let matches_policy = b.policy_override_id == Some(profile_id)
                || impacted_role_ids.contains(&b.role_id)
                || b.scope
                    .project_id()
                    .is_some_and(|pid| impacted_project_ids.contains(&pid))
                || b.scope
                    .tenant_id()
                    .is_some_and(|tid| impacted_tenant_ids.contains(&tid));
            if !matches_policy {
                continue;
            }
            affected_principals
                .entry(b.principal_id)
                .or_insert_with(|| b.scope.tenant_id());
            if let Some(tid) = b.scope.tenant_id() {
                affected_vk_scopes.insert((b.principal_id, tid, b.scope.project_id()));
            }
        }

        // 3. Recompile affected Bifrost VKs with fresh desired policy hashes
        for (pid, tid, proj_id) in &affected_vk_scopes {
            self.reconcile_principal_vk(*pid, *tid, *proj_id).await?;
        }

        // 4. Bump authz_epoch + shared Redis + lightweight downstream revocation for affected principals
        let revoke_before = Utc::now().timestamp() + 1;
        for (principal_id, scope_tid) in affected_principals {
            let Some(mut principal) = self.app.store.get_principal(principal_id).await? else {
                continue;
            };
            let new_epoch = principal.bump_authz_epoch();
            self.app.store.update_principal(&principal).await?;
            self.app
                .revocation_cache
                .set_authz_epoch(principal_id, new_epoch)
                .await?;
            let eff_tid = scope_tid.or(principal.primary_tenant_id);
            self.app
                .revocation_cache
                .write_shared_revocation(eff_tid, principal_id, None, None, revoke_before)
                .await?;
            let rev = RevocationPayload {
                tenant_id: eff_tid.map(|id| id.to_string()),
                actor_id: principal_id.to_string(),
                project_id: None,
                jti: None,
                min_authz_epoch: Some(new_epoch),
                revoke_before,
                pause_sandboxes: false,
                reason: format!("policy_profile_updated:{profile_id}"),
            };
            let (r1, r2, r3) = tokio::join!(
                self.agent_platform.revoke_auth(&rev),
                self.filebase.revoke_tokens(&rev),
                self.memory.revoke_auth(&rev),
            );
            r1.and(r2).and(r3)?;
        }

        let _ = self.reconcile_bifrost_drift().await?;
        Ok(())
    }

    async fn compute_live_vk_desired_state(
        &self,
        binding: &BifrostBinding,
    ) -> DomainResult<Option<(bool, String)>> {
        let (Some(principal_id), Some(tenant_id)) = (binding.principal_id, binding.tenant_id)
        else {
            return Ok(None);
        };
        if !matches!(
            binding.entity_kind,
            BifrostEntityKind::VkUserCli | BifrostEntityKind::VkUserProject
        ) {
            return Ok(None);
        }
        let Some(principal) = self.app.store.get_principal(principal_id).await? else {
            return Ok(Some((false, binding.desired_policy_hash.clone())));
        };
        let (cust_id, team_id) = match binding.project_id {
            Some(pid) => {
                let (c, t) = self.ensure_bifrost_team(tenant_id, pid).await?;
                (Some(c), Some(t))
            }
            None => (Some(self.ensure_bifrost_customer(tenant_id).await?), None),
        };
        let eval = self
            .app
            .evaluate_principal_authz(principal_id, Some(tenant_id), binding.project_id)
            .await;
        let (is_active, policy) = match eval {
            Ok(eff) => {
                let can_use = eff.is_platform_admin
                    || eff.effective_permissions.contains("bifrost.inference:use")
                    || eff.effective_permissions.contains("bifrost.mcp:use");
                (can_use, eff.bifrost_policy)
            }
            Err(_) => (false, Default::default()),
        };
        let vk_name = match binding.project_id {
            Some(pid) => format!("cp:vk:{}:{}", principal.username, &pid.to_string()[..8]),
            None => format!("cp:vk:{}:cli", principal.username),
        };
        let (_, desired_hash) = BifrostPolicyCompiler::compile_vk(
            vk_name,
            format!("Managed by Control Plane for {}", principal.username),
            team_id,
            cust_id,
            is_active,
            &policy,
        );
        Ok(Some((is_active, desired_hash)))
    }

    /// Periodic 5-minute anti-drift reconciler: compares desired Control Plane policy & active state
    /// against live Bifrost `/api/governance/virtual-keys`, heals any manual tampering or stale policy hash, and audits it!
    pub async fn reconcile_bifrost_drift(&self) -> DomainResult<ReconcileSummary> {
        let remote_vks = self.app.bifrost.list_virtual_keys().await?;
        let remote_map: HashMap<String, _> = remote_vks
            .into_iter()
            .map(|vk| (vk.id.clone(), vk))
            .collect();

        let bindings = self.app.store.list_bifrost_bindings(None, None).await?;
        let ctx = RequestContext::system("bifrost-reconciler");
        let mut summary = ReconcileSummary {
            checked_bindings: 0,
            drifted_found: 0,
            remediated: 0,
            errors: Vec::new(),
        };

        for mut b in bindings {
            if !matches!(
                b.entity_kind,
                BifrostEntityKind::VkUserCli
                    | BifrostEntityKind::VkUserProject
                    | BifrostEntityKind::VkUserMcp
                    | BifrostEntityKind::VkService
            ) {
                continue;
            }
            summary.checked_bindings += 1;

            // Recompute live desired policy hash for managed user VKs so policy profile edits never go undetected!
            if let Ok(Some((live_active, live_hash))) = self.compute_live_vk_desired_state(&b).await
            {
                if live_hash != b.desired_policy_hash || live_active != b.is_active {
                    b.desired_policy_hash = live_hash;
                    b.is_active = live_active;
                }
            }

            let remote = remote_map.get(&b.bifrost_object_id);
            let active_drift = remote.map(|r| r.is_active != b.is_active).unwrap_or(true);
            let hash_drift = b.needs_sync();

            if active_drift || hash_drift {
                summary.drifted_found += 1;
                let before_active = remote.map(|r| r.is_active);
                b.mark_drift(
                    format!(
                        "remote_active={before_active:?}, desired_active={}, needs_sync={hash_drift}",
                        b.is_active
                    ),
                    Utc::now(),
                );
                let _ = self.app.store.upsert_bifrost_binding(&b).await;

                let heal_res = if let (Some(pid), Some(tid)) = (b.principal_id, b.tenant_id) {
                    if b.entity_kind == BifrostEntityKind::VkUserMcp {
                        self.app
                            .bifrost
                            .set_virtual_key_active(&b.bifrost_object_id, b.is_active)
                            .await
                    } else if remote.is_some() {
                        // Force sync via set_active + full policy compile
                        let r1 = self
                            .app
                            .bifrost
                            .set_virtual_key_active(&b.bifrost_object_id, b.is_active)
                            .await;
                        let r2 = self.reconcile_principal_vk(pid, tid, b.project_id).await;
                        r1.and(r2)
                    } else {
                        self.reconcile_principal_vk(pid, tid, b.project_id).await
                    }
                } else {
                    self.app
                        .bifrost
                        .set_virtual_key_active(&b.bifrost_object_id, b.is_active)
                        .await
                };

                match heal_res {
                    Ok(()) => {
                        summary.remediated += 1;
                        self.app
                            .record_audit(
                                &ctx,
                                b.tenant_id,
                                b.project_id,
                                "bifrost.drift_remediated",
                                "bifrost_binding",
                                b.id.to_string(),
                                AuditOutcome::Success,
                                Some(serde_json::json!({ "remote_is_active": before_active })),
                                Some(serde_json::json!({ "desired_is_active": b.is_active })),
                                serde_json::json!({ "bifrost_object_id": b.bifrost_object_id }),
                            )
                            .await;
                    }
                    Err(e) => {
                        summary
                            .errors
                            .push(format!("{}: {e}", b.bifrost_object_id));
                    }
                }
            }
        }

        Ok(summary)
    }

    pub async fn run_forever(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut outbox_tick = tokio::time::interval(Duration::from_millis(500));
        let mut reconcile_tick = tokio::time::interval(Duration::from_secs(300));
        let mut partition_tick = tokio::time::interval(Duration::from_secs(86_400));

        // Avoid immediate first-tick double work on reconcile
        reconcile_tick.tick().await;
        partition_tick.tick().await;

        tracing::info!("cp-worker loops started (outbox=500ms, reconcile=5m)");
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        tracing::info!("cp-worker shutting down cleanly");
                        break;
                    }
                }
                _ = outbox_tick.tick() => {
                    let processed = self.drain_outbox(50).await;
                    if processed > 0 {
                        tracing::debug!(processed, "drained outbox messages");
                    }
                }
                _ = reconcile_tick.tick() => {
                    match self.app.retire_expired_signing_keys().await {
                        Ok(retired) if retired > 0 => {
                            tracing::info!(retired, "retired expired verify_only Ed25519 signing keys");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(error = %err, "failed to sweep expired signing keys");
                        }
                    }
                    match self.reconcile_bifrost_drift().await {
                        Ok(s) if s.drifted_found > 0 => {
                            tracing::warn!(?s, "bifrost drift detected and remediated");
                        }
                        Ok(s) => {
                            tracing::debug!(checked = s.checked_bindings, "bifrost drift check clean");
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "bifrost drift check failed");
                        }
                    }
                }
                _ = partition_tick.tick() => {
                    if let Err(err) = self.app.store.ensure_audit_partitions().await {
                        tracing::warn!(error = %err, "audit partition maintenance failed");
                    }
                }
            }
        }
    }
}
