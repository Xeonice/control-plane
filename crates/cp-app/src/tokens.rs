use crate::{ControlPlaneApp, RequestContext};
use chrono::{Duration, Utc};
use cp_crypto::jws::Ed25519Keypair;
use cp_domain::audit::AuditOutcome;
use cp_domain::authorization::AgentPrivilegeAttenuator;
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::events::DomainEvent;
use cp_domain::governance_sync::BifrostEntityKind;
use cp_domain::identity::Principal;
use cp_domain::token_issuance::{
    AccessTokenClaims, FilebaseCapabilityClaims, FilebaseDlpClaim, JwksDocument,
    MemoryCapabilityClaims, MintSandboxBundleRequest, PublicJwk, SandboxTokenBundle,
    SandboxTokenClaims, SigningKey, SigningKeyStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct MintFilebaseTokenRequest {
    pub tenant_id: Uuid,
    pub project_ids: Vec<Uuid>,
    #[serde(default)]
    pub dsh_session_id: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MintMemoryTokenRequest {
    pub tenant_id: Uuid,
    pub workspace_id: Uuid,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MintedCapabilityToken {
    pub token: String,
    pub expires_at: chrono::DateTime<Utc>,
    pub jti: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedEgressHeaders {
    pub authorization: String,
    pub x_api_key: Option<String>,
    pub tenant_id: String,
    pub actor_id: String,
    pub session_id: String,
}

impl ControlPlaneApp {
    pub async fn jwks_document(&self) -> DomainResult<JwksDocument> {
        let keys = self.store.list_verifiable_signing_keys().await?;
        Ok(JwksDocument {
            keys: keys.into_iter().map(|k| k.public_jwk).collect(),
        })
    }

    pub async fn rotate_signing_key(&self, ctx: &RequestContext) -> DomainResult<SigningKey> {
        let now = Utc::now();
        if let Some(mut old) = self.store.get_active_signing_key().await? {
            old.status = SigningKeyStatus::VerifyOnly;
            old.retire_after = Some(now + Duration::hours(24));
            self.store.save_signing_key(&old).await?;
        }

        let kid = format!(
            "cp-ed25519-{}-{}",
            now.format("%Y%m%d%H%M"),
            &Uuid::new_v4().to_string()[..4]
        );
        let kp = Ed25519Keypair::generate(&kid);
        let jwk = kp.public_jwk();
        let enc_seed = self
            .vault
            .encrypt(kp.seed_bytes())
            .map_err(|e| DomainError::Internal(format!("encrypt rotated signing key: {e}")))?;
        let next = SigningKey {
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
        self.store.save_signing_key(&next).await?;

        self.record_audit(
            ctx,
            None,
            None,
            "system.signing_key.rotated",
            "signing_key",
            kid,
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({ "kid": next.kid, "status": "active" })),
            serde_json::json!({}),
        )
        .await;
        Ok(next)
    }

    /// Immediately retires a `verify_only` (or already retired) signing key by `kid`, removing it
    /// from `/.well-known/jwks.json` and rejecting any token signed with it on next JWKS refresh.
    /// Active signing keys must be rotated first so the cluster is never left without a signer.
    pub async fn retire_signing_key(
        &self,
        kid: &str,
        reason: &str,
        ctx: &RequestContext,
    ) -> DomainResult<SigningKey> {
        let mut key = self
            .store
            .get_signing_key(kid)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("signing key '{kid}' not found")))?;
        if key.status == SigningKeyStatus::Active {
            return Err(DomainError::InvariantViolation(
                "cannot retire the currently active signing key; call rotate first".into(),
            ));
        }
        let now = Utc::now();
        let before_status = key.status.as_str().to_string();
        key.status = SigningKeyStatus::Retired;
        key.retire_after = Some(now);
        self.store.save_signing_key(&key).await?;

        self.record_audit(
            ctx,
            None,
            None,
            "system.signing_key.retired",
            "signing_key",
            kid.to_string(),
            AuditOutcome::Success,
            Some(serde_json::json!({ "kid": kid, "status": before_status })),
            Some(serde_json::json!({ "kid": kid, "status": "retired" })),
            serde_json::json!({ "reason": reason }),
        )
        .await;
        Ok(key)
    }

    pub async fn retire_expired_signing_keys(&self) -> DomainResult<u64> {
        self.store.retire_expired_signing_keys(Utc::now()).await
    }

    pub async fn mint_access_jwt(
        &self,
        principal: &Principal,
        active_tenant_id: Option<Uuid>,
        scoped_perms_filter: Option<&[String]>,
    ) -> DomainResult<String> {
        let eff = self
            .evaluate_principal_authz(principal.id, active_tenant_id, None)
            .await?;

        let filter_set = |perms: Vec<String>| -> Vec<String> {
            match scoped_perms_filter {
                Some(allowed) => perms
                    .into_iter()
                    .filter(|p| allowed.iter().any(|a| a == p))
                    .collect(),
                None => perms,
            }
        };

        let mut project_perms: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut project_agent_limits: BTreeMap<String, cp_domain::authorization::AgentLimitsSpec> =
            BTreeMap::new();
        if let Some(tid) = active_tenant_id {
            for proj in self.store.list_projects(Some(tid)).await? {
                if let Ok(peff) = self
                    .evaluate_principal_authz(principal.id, Some(tid), Some(proj.id))
                    .await
                {
                    let filtered =
                        filter_set(peff.effective_permissions.into_iter().collect());
                    if !filtered.is_empty() {
                        let pid_str = proj.id.to_string();
                        project_perms.insert(pid_str.clone(), filtered);
                        project_agent_limits.insert(pid_str, peff.agent_limits);
                    }
                }
            }
        }

        // If the principal has no platform/tenant-level sandbox write permission (only project-level
        // bindings grant sandbox access), surface the project-level `policy_override` `agent_limits`
        // on the top-level claim too (strictest intersection across sandbox-writable projects, or all
        // authorized projects if none have write), while keeping the full per-project map.
        let effective_agent_limits = if !eff.is_platform_admin
            && !eff.effective_permissions.contains("agent.session:write")
            && !project_agent_limits.is_empty()
        {
            let writable_limits: Vec<&cp_domain::authorization::AgentLimitsSpec> = project_perms
                .iter()
                .filter(|(_, perms)| perms.iter().any(|p| p == "agent.session:write"))
                .filter_map(|(pid, _)| project_agent_limits.get(pid))
                .collect();
            let source: Vec<&cp_domain::authorization::AgentLimitsSpec> =
                if !writable_limits.is_empty() {
                    writable_limits
                } else {
                    project_agent_limits.values().collect()
                };
            let mut iter = source.into_iter();
            let first = iter.next().cloned().unwrap_or_default();
            iter.fold(first, |mut acc, next| {
                acc.max_concurrent_sandboxes =
                    acc.max_concurrent_sandboxes.min(next.max_concurrent_sandboxes);
                acc.allowed_scheduling_policies
                    .retain(|p| next.allowed_scheduling_policies.contains(p));
                acc
            })
        } else {
            eff.agent_limits
        };

        let now = Utc::now().timestamp();
        let claims = AccessTokenClaims {
            iss: self.config.issuer.clone(),
            aud: vec![
                "control-plane".into(),
                "agent-platform".into(),
                "filebase".into(),
                "mem0".into(),
            ],
            typ: "cp.access".into(),
            jti: format!("at_{}", Uuid::new_v4().simple()),
            sub: principal.id.to_string(),
            username: principal.username.clone(),
            display_name: principal.display_name.clone(),
            actor_type: principal.kind.as_str().to_string(),
            tenant_id: active_tenant_id.map(|id| id.to_string()),
            authz_epoch: principal.authz_epoch,
            is_platform_admin: eff.is_platform_admin && scoped_perms_filter.is_none(),
            tenant_perms: filter_set(eff.effective_permissions.into_iter().collect()),
            project_perms,
            agent_limits: effective_agent_limits,
            project_agent_limits,
            iat: now,
            exp: now + self.config.access_token_ttl_secs,
        };

        let signer = self.load_active_signer().await?;
        signer
            .sign_jwt(&claims)
            .map_err(|e| DomainError::Internal(format!("sign access jwt: {e}")))
    }

    pub async fn mint_filebase_token(
        &self,
        principal_id: Uuid,
        req: MintFilebaseTokenRequest,
        ctx: &RequestContext,
    ) -> DomainResult<MintedCapabilityToken> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        principal.ensure_active()?;

        if req.project_ids.is_empty() {
            return Err(DomainError::Validation(
                "at least one project_id is required".into(),
            ));
        }

        let mut allowed_projects = Vec::new();
        let mut combined_caps = std::collections::BTreeSet::new();
        let mut strictest_dlp: Option<cp_domain::authorization::FilebaseDlpPolicy> = None;

        for pid in &req.project_ids {
            let eff = self
                .evaluate_principal_authz(principal_id, Some(req.tenant_id), Some(*pid))
                .await?;
            if !eff.filebase_caps.is_empty() {
                allowed_projects.push(pid.to_string());
                for cap in eff.filebase_caps {
                    combined_caps.insert(cap);
                }
                strictest_dlp = Some(match strictest_dlp {
                    Some(prev) => prev.merge_strictest(&eff.filebase_dlp),
                    None => eff.filebase_dlp,
                });
            }
        }

        if allowed_projects.is_empty() {
            return Err(DomainError::forbidden(
                "no filebase access on requested project(s)",
                Some("filebase.artifact:read"),
            ));
        }

        let dlp = strictest_dlp.unwrap_or_default();
        if !dlp.allow_download {
            combined_caps.remove("download");
        }
        let now = Utc::now();
        let ttl = req
            .ttl_seconds
            .unwrap_or(self.config.default_capability_ttl_secs)
            .clamp(30, self.config.max_capability_ttl_secs);
        let jti = format!("fb_{}", Uuid::new_v4().simple());
        let date_str = now.format("%Y-%m-%d").to_string();

        let claims = FilebaseCapabilityClaims {
            iss: self.config.issuer.clone(),
            aud: "filebase".into(),
            typ: "cp.cap.filebase".into(),
            jti: jti.clone(),
            sub: principal.id.to_string(),
            actor_id: principal.id.to_string(),
            actor_display_name: principal.display_name.clone(),
            actor_type: principal.kind.as_str().to_string(),
            tenant_id: req.tenant_id.to_string(),
            authz_epoch: principal.authz_epoch,
            dsh_session_id: req.dsh_session_id,
            allowed_projects,
            caps: combined_caps.into_iter().collect(),
            dlp: FilebaseDlpClaim {
                allow_download: dlp.allow_download,
                allow_print: dlp.allow_print,
                allow_copy: dlp.allow_copy,
                watermark: dlp.render_watermark(
                    &principal.display_name,
                    principal.email.as_deref(),
                    &date_str,
                ),
            },
            iat: now.timestamp(),
            exp: now.timestamp() + ttl,
        };

        let signer = self.load_active_signer().await?;
        let token = signer
            .sign_jwt(&claims)
            .map_err(|e| DomainError::Internal(format!("sign filebase cap: {e}")))?;

        self.record_audit(
            ctx,
            Some(req.tenant_id),
            req.project_ids.first().copied(),
            "token.filebase_minted",
            "capability_token",
            jti.clone(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "caps": claims.caps,
                "allow_download": claims.dlp.allow_download,
                "allowed_projects": claims.allowed_projects,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(MintedCapabilityToken {
            token,
            expires_at: now + Duration::seconds(ttl),
            jti,
        })
    }

    pub async fn mint_memory_token(
        &self,
        principal_id: Uuid,
        req: MintMemoryTokenRequest,
        ctx: &RequestContext,
    ) -> DomainResult<MintedCapabilityToken> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        principal.ensure_active()?;

        let eff = self
            .evaluate_principal_authz(principal_id, Some(req.tenant_id), Some(req.workspace_id))
            .await?;

        let now = Utc::now();
        let ttl = req
            .ttl_seconds
            .unwrap_or(self.config.default_capability_ttl_secs)
            .clamp(30, self.config.max_capability_ttl_secs);
        let jti = format!("mem_{}", Uuid::new_v4().simple());

        let claims = MemoryCapabilityClaims {
            iss: self.config.issuer.clone(),
            aud: "mem0".into(),
            typ: "cp.cap.memory".into(),
            jti: jti.clone(),
            sub: principal.id.to_string(),
            actor_type: principal.kind.as_str().to_string(),
            tenant_id: req.tenant_id.to_string(),
            workspace_id: req.workspace_id.to_string(),
            session_id: req.session_id,
            authz_epoch: principal.authz_epoch,
            scope_rights: eff.memory_scopes,
            admin_perms: eff.memory_admin_perms,
            iat: now.timestamp(),
            exp: now.timestamp() + ttl,
        };

        let signer = self.load_active_signer().await?;
        let token = signer
            .sign_jwt(&claims)
            .map_err(|e| DomainError::Internal(format!("sign memory cap: {e}")))?;

        self.record_audit(
            ctx,
            Some(req.tenant_id),
            Some(req.workspace_id),
            "token.memory_minted",
            "capability_token",
            jti.clone(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "scope_rights": claims.scope_rights,
                "admin_perms": claims.admin_perms,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(MintedCapabilityToken {
            token,
            expires_at: now + Duration::seconds(ttl),
            jti,
        })
    }

    /// Mints the complete 4-credential bundle for an `agent-platform` Sandbox under strict
    /// Agent Privilege Attenuation:
    /// `effective_agent_caps = owner_caps ∩ mounted_projects ∩ non-management`
    pub async fn mint_sandbox_bundle(
        &self,
        req: MintSandboxBundleRequest,
        ctx: &RequestContext,
    ) -> DomainResult<SandboxTokenBundle> {
        let owner = self
            .store
            .get_principal(req.owner_principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("owner principal not found".into()))?;
        owner.ensure_active()?;

        let owner_authz = self
            .evaluate_principal_authz(
                req.owner_principal_id,
                Some(req.tenant_id),
                Some(req.project_id),
            )
            .await?;

        if !owner_authz.is_platform_admin
            && !owner_authz
                .effective_permissions
                .contains("agent.session:write")
        {
            return Err(DomainError::forbidden(
                "owner lacks agent.session:write permission in project",
                Some("agent.session:write"),
            ));
        }

        // Compute which projects in this tenant the owner is actually authorized to read/mount
        let mut requested_mounts = req.mounted_projects.clone();
        if !requested_mounts.contains(&req.project_id) {
            requested_mounts.insert(0, req.project_id);
        }

        let mut owner_authorized_projects = Vec::new();
        for pid in &requested_mounts {
            if let Ok(peff) = self
                .evaluate_principal_authz(owner.id, Some(req.tenant_id), Some(*pid))
                .await
            {
                if !peff.effective_permissions.is_empty() {
                    owner_authorized_projects.push(*pid);
                }
            }
        }

        let attenuated = AgentPrivilegeAttenuator::attenuate(
            &owner_authz,
            req.tenant_id,
            &owner_authorized_projects,
            &requested_mounts,
        )?;

        let now = Utc::now();
        let ttl = req
            .ttl_seconds
            .unwrap_or(self.config.default_sandbox_ttl_secs)
            .clamp(60, self.config.max_sandbox_ttl_secs);
        let exp = now.timestamp() + ttl;
        let date_str = now.format("%Y-%m-%d").to_string();
        let allowed_proj_strs: Vec<String> = attenuated
            .allowed_projects
            .iter()
            .map(|id| id.to_string())
            .collect();

        let signer = self.load_active_signer().await?;

        // 1. Sandbox JWT (`cp.sandbox`) — sub is real owner_principal_id!
        let sb_claims = SandboxTokenClaims {
            iss: self.config.issuer.clone(),
            aud: "agent-platform".into(),
            typ: "cp.sandbox".into(),
            jti: format!("sbx_{}", Uuid::new_v4().simple()),
            sub: owner.id.to_string(),
            actor_type: "agent_runtime".into(),
            tenant_id: req.tenant_id.to_string(),
            project_id: req.project_id.to_string(),
            workspace_id: req.project_id.to_string(),
            session_id: req.session_id.clone(),
            group_id: req.group_id.clone(),
            sandbox_id: req.sandbox_id.clone(),
            authz_epoch: owner.authz_epoch,
            allowed_projects: allowed_proj_strs.clone(),
            perms: attenuated.effective_permissions.iter().cloned().collect(),
            iat: now.timestamp(),
            exp,
        };
        let sandbox_jwt = signer
            .sign_jwt(&sb_claims)
            .map_err(|e| DomainError::Internal(format!("sign sandbox jwt: {e}")))?;

        // 2. Attenuated Memory Capability JWT (`cp.cap.memory`)
        let mem_claims = MemoryCapabilityClaims {
            iss: self.config.issuer.clone(),
            aud: "mem0".into(),
            typ: "cp.cap.memory".into(),
            jti: format!("mem_{}", Uuid::new_v4().simple()),
            sub: owner.id.to_string(),
            actor_type: "agent_runtime".into(),
            tenant_id: req.tenant_id.to_string(),
            workspace_id: req.project_id.to_string(),
            session_id: Some(req.session_id.clone()),
            authz_epoch: owner.authz_epoch,
            scope_rights: attenuated.memory_scopes,
            admin_perms: vec![], // Agent runtime NEVER gets memory admin perms
            iat: now.timestamp(),
            exp,
        };
        let memory_token = signer
            .sign_jwt(&mem_claims)
            .map_err(|e| DomainError::Internal(format!("sign sandbox memory cap: {e}")))?;

        // 3. Attenuated Filebase Capability JWT (`cp.cap.filebase`)
        let fb_claims = FilebaseCapabilityClaims {
            iss: self.config.issuer.clone(),
            aud: "filebase".into(),
            typ: "cp.cap.filebase".into(),
            jti: format!("fb_{}", Uuid::new_v4().simple()),
            sub: owner.id.to_string(),
            actor_id: owner.id.to_string(),
            actor_display_name: owner.display_name.clone(),
            actor_type: "agent_runtime".into(),
            tenant_id: req.tenant_id.to_string(),
            authz_epoch: owner.authz_epoch,
            dsh_session_id: Some(req.session_id.clone()),
            allowed_projects: allowed_proj_strs,
            caps: attenuated.filebase_caps,
            dlp: FilebaseDlpClaim {
                allow_download: attenuated.filebase_dlp.allow_download,
                allow_print: attenuated.filebase_dlp.allow_print,
                allow_copy: attenuated.filebase_dlp.allow_copy,
                watermark: attenuated.filebase_dlp.render_watermark(
                    &owner.display_name,
                    owner.email.as_deref(),
                    &date_str,
                ),
            },
            iat: now.timestamp(),
            exp,
        };
        let filebase_token = signer
            .sign_jwt(&fb_claims)
            .map_err(|e| DomainError::Internal(format!("sign sandbox filebase cap: {e}")))?;

        // 4a. Isolated LLM Project Bifrost Virtual Key (`vk_user_project`)
        let mut bifrost_virtual_key = None;
        if let Some(binding) = self
            .store
            .get_bifrost_binding_by_target(
                BifrostEntityKind::VkUserProject,
                Some(req.tenant_id),
                Some(req.project_id),
                Some(owner.id),
            )
            .await?
        {
            if binding.is_active {
                if let Some(enc) = &binding.bifrost_vk_value_enc {
                    bifrost_virtual_key = self.vault.decrypt_str(enc).ok();
                }
            }
        }

        // 4b. Personal Cross-Sandbox MCP Bifrost Virtual Key (`vk_user_mcp`, fallback `vk_user_cli`)
        // Ensures `per_user_oauth` (Notion / Vercel / Cloudflare) is authorized once per user!
        let mut bifrost_mcp_virtual_key = None;
        for kind in [BifrostEntityKind::VkUserMcp, BifrostEntityKind::VkUserCli] {
            if let Some(binding) = self
                .store
                .get_bifrost_binding_by_target(kind, Some(req.tenant_id), None, Some(owner.id))
                .await?
            {
                if binding.is_active {
                    if let Some(enc) = &binding.bifrost_vk_value_enc {
                        bifrost_mcp_virtual_key = self.vault.decrypt_str(enc).ok();
                        if bifrost_mcp_virtual_key.is_some() {
                            break;
                        }
                    }
                }
            }
        }

        self.record_audit(
            ctx,
            Some(req.tenant_id),
            Some(req.project_id),
            "token.sandbox_bundle_minted",
            "sandbox_bundle",
            req.sandbox_id,
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "owner_principal_id": owner.id,
                "session_id": req.session_id,
                "allowed_projects": sb_claims.allowed_projects,
                "attenuated_perms_count": sb_claims.perms.len(),
                "has_bifrost_vk": bifrost_virtual_key.is_some(),
                "has_bifrost_mcp_vk": bifrost_mcp_virtual_key.is_some(),
                "ttl_seconds": ttl,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(SandboxTokenBundle {
            sandbox_jwt,
            memory_token,
            filebase_token,
            bifrost_virtual_key,
            bifrost_mcp_virtual_key,
            expires_at: now + Duration::seconds(ttl),
        })
    }

    /// Resolves Zero-Secret Phase 2 Caddy `forward_auth` egress headers for a verified `SANDBOX_JWT`.
    /// Enforces ADR-005 `AgentPrivilegeAttenuator` strictly on `/memory/*` and `/filebase/*`
    /// (`actor_type = "agent_runtime"`, `admin_perms = []`, no management/delete/wopi_write/team:write),
    /// and emits BOTH `Authorization: Bearer <vk>` and `x-api-key: <vk>` for LLM/MCP routes so
    /// Anthropic SDK clients (`x-api-key`) work seamlessly without leaking `SANDBOX_JWT` upstream.
    pub async fn resolve_egress_headers(
        &self,
        sb: &SandboxTokenClaims,
        original_uri: &str,
        ctx: &RequestContext,
    ) -> DomainResult<ResolvedEgressHeaders> {
        let owner_id = Uuid::parse_str(&sb.sub)
            .map_err(|_| DomainError::Unauthorized("invalid sandbox sub uuid".into()))?;
        let tenant_id = Uuid::parse_str(&sb.tenant_id)
            .map_err(|_| DomainError::Unauthorized("invalid sandbox tenant_id uuid".into()))?;
        let project_id = Uuid::parse_str(&sb.project_id)
            .map_err(|_| DomainError::Unauthorized("invalid sandbox project_id uuid".into()))?;

        // Ensure authz_epoch not superseded and owner is still active -> ALWAYS 401 Unauthorized on revoked/disabled!
        let owner = self
            .store
            .get_principal(owner_id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("sandbox owner not found".into()))?;
        if sb.authz_epoch < owner.authz_epoch {
            return Err(DomainError::Unauthorized(
                "sandbox token authz_epoch revoked".into(),
            ));
        }
        if owner.status != cp_domain::identity::PrincipalStatus::Active {
            return Err(DomainError::Unauthorized(format!(
                "sandbox owner account is {}",
                owner.status.as_str()
            )));
        }

        let uri = original_uri.trim();
        if uri.starts_with("/mcp") || uri.starts_with("/a2a") {
            let mut mcp_vk = None;
            for kind in [BifrostEntityKind::VkUserMcp, BifrostEntityKind::VkUserCli] {
                if let Some(b) = self
                    .store
                    .get_bifrost_binding_by_target(kind, Some(tenant_id), None, Some(owner_id))
                    .await?
                {
                    if b.is_active {
                        if let Some(enc) = &b.bifrost_vk_value_enc {
                            mcp_vk = self.vault.decrypt_str(enc).ok();
                            if mcp_vk.is_some() {
                                break;
                            }
                        }
                    }
                }
            }
            let vk = mcp_vk.ok_or_else(|| {
                DomainError::forbidden(
                    "no active personal MCP Virtual Key for owner",
                    Some("bifrost.mcp:use"),
                )
            })?;
            return Ok(ResolvedEgressHeaders {
                authorization: format!("Bearer {vk}"),
                x_api_key: Some(vk),
                tenant_id: sb.tenant_id.clone(),
                actor_id: sb.sub.clone(),
                session_id: sb.session_id.clone(),
            });
        }

        if uri.starts_with("/memory") || uri.starts_with("/filebase") {
            // ADR-005 MANDATORY ATTENUATION: never reuse human mint_memory_token / mint_filebase_token!
            let owner_authz = self
                .evaluate_principal_authz(owner_id, Some(tenant_id), Some(project_id))
                .await?;
            let mut requested_mounts: Vec<Uuid> = sb
                .allowed_projects
                .iter()
                .filter_map(|s| Uuid::parse_str(s).ok())
                .collect();
            if !requested_mounts.contains(&project_id) {
                requested_mounts.insert(0, project_id);
            }
            let mut owner_authorized_projects = Vec::new();
            for pid in &requested_mounts {
                if let Ok(peff) = self
                    .evaluate_principal_authz(owner_id, Some(tenant_id), Some(*pid))
                    .await
                {
                    if !peff.effective_permissions.is_empty() {
                        owner_authorized_projects.push(*pid);
                    }
                }
            }
            let attenuated = AgentPrivilegeAttenuator::attenuate(
                &owner_authz,
                tenant_id,
                &owner_authorized_projects,
                &requested_mounts,
            )?;

            let now = Utc::now();
            let ttl = 900i64; // 15-minute short-lived Phase 2 Zero-Secret token
            let exp = now.timestamp() + ttl;
            let signer = self.load_active_signer().await?;

            let token = if uri.starts_with("/memory") {
                let jti = format!("mem_{}", Uuid::new_v4().simple());
                let mem_claims = MemoryCapabilityClaims {
                    iss: self.config.issuer.clone(),
                    aud: "mem0".into(),
                    typ: "cp.cap.memory".into(),
                    jti: jti.clone(),
                    sub: owner.id.to_string(),
                    actor_type: "agent_runtime".into(),
                    tenant_id: tenant_id.to_string(),
                    workspace_id: project_id.to_string(),
                    session_id: Some(sb.session_id.clone()),
                    authz_epoch: owner.authz_epoch,
                    scope_rights: attenuated.memory_scopes,
                    admin_perms: vec![], // ADR-005: agent_runtime NEVER receives memory admin perms
                    iat: now.timestamp(),
                    exp,
                };
                self.record_audit(
                    ctx,
                    Some(tenant_id),
                    Some(project_id),
                    "egress.memory_token_minted",
                    "capability_token",
                    jti,
                    AuditOutcome::Success,
                    None,
                    Some(serde_json::json!({
                        "actor_type": "agent_runtime",
                        "sandbox_id": sb.sandbox_id,
                        "scope_rights": mem_claims.scope_rights,
                    })),
                    serde_json::json!({}),
                )
                .await;
                signer
                    .sign_jwt(&mem_claims)
                    .map_err(|e| DomainError::Internal(format!("sign egress memory cap: {e}")))?
            } else {
                let allowed_proj_strs: Vec<String> = attenuated
                    .allowed_projects
                    .iter()
                    .map(|id| id.to_string())
                    .collect();
                let date_str = now.format("%Y-%m-%d").to_string();
                let jti = format!("fb_{}", Uuid::new_v4().simple());
                let fb_claims = FilebaseCapabilityClaims {
                    iss: self.config.issuer.clone(),
                    aud: "filebase".into(),
                    typ: "cp.cap.filebase".into(),
                    jti: jti.clone(),
                    sub: owner.id.to_string(),
                    actor_id: owner.id.to_string(),
                    actor_display_name: owner.display_name.clone(),
                    actor_type: "agent_runtime".into(),
                    tenant_id: tenant_id.to_string(),
                    authz_epoch: owner.authz_epoch,
                    dsh_session_id: Some(sb.session_id.clone()),
                    allowed_projects: allowed_proj_strs,
                    caps: attenuated.filebase_caps,
                    dlp: FilebaseDlpClaim {
                        allow_download: attenuated.filebase_dlp.allow_download,
                        allow_print: attenuated.filebase_dlp.allow_print,
                        allow_copy: attenuated.filebase_dlp.allow_copy,
                        watermark: attenuated.filebase_dlp.render_watermark(
                            &owner.display_name,
                            owner.email.as_deref(),
                            &date_str,
                        ),
                    },
                    iat: now.timestamp(),
                    exp,
                };
                self.record_audit(
                    ctx,
                    Some(tenant_id),
                    Some(project_id),
                    "egress.filebase_token_minted",
                    "capability_token",
                    jti,
                    AuditOutcome::Success,
                    None,
                    Some(serde_json::json!({
                        "actor_type": "agent_runtime",
                        "sandbox_id": sb.sandbox_id,
                        "caps": fb_claims.caps,
                        "allowed_projects": fb_claims.allowed_projects,
                    })),
                    serde_json::json!({}),
                )
                .await;
                signer
                    .sign_jwt(&fb_claims)
                    .map_err(|e| DomainError::Internal(format!("sign egress filebase cap: {e}")))?
            };

            return Ok(ResolvedEgressHeaders {
                authorization: format!("Bearer {token}"),
                x_api_key: None,
                tenant_id: sb.tenant_id.clone(),
                actor_id: sb.sub.clone(),
                session_id: sb.session_id.clone(),
            });
        }

        // Default LLM inference routes (/v1/*, /anthropic/*, /openai/*) -> project LLM VK
        let binding = self
            .store
            .get_bifrost_binding_by_target(
                BifrostEntityKind::VkUserProject,
                Some(tenant_id),
                Some(project_id),
                Some(owner_id),
            )
            .await?
            .filter(|b| b.is_active)
            .ok_or_else(|| {
                DomainError::forbidden(
                    "no active project LLM Virtual Key for owner",
                    Some("bifrost.inference:use"),
                )
            })?;
        let enc = binding
            .bifrost_vk_value_enc
            .as_ref()
            .ok_or_else(|| DomainError::Internal("bifrost vk ciphertext missing".into()))?;
        let vk = self
            .vault
            .decrypt_str(enc)
            .map_err(|e| DomainError::Internal(format!("decrypt vk: {e}")))?;
        Ok(ResolvedEgressHeaders {
            authorization: format!("Bearer {vk}"),
            x_api_key: Some(vk),
            tenant_id: sb.tenant_id.clone(),
            actor_id: sb.sub.clone(),
            session_id: sb.session_id.clone(),
        })
    }

    pub async fn force_revoke_principal_tokens(
        &self,
        principal_id: Uuid,
        project_id: Option<Uuid>,
        pause_sandboxes: bool,
        reason: &str,
        ctx: &RequestContext,
    ) -> DomainResult<i64> {
        let mut p = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        let epoch = p.bump_authz_epoch();
        self.store.update_principal(&p).await?;
        self.revocation_cache
            .set_authz_epoch(principal_id, epoch)
            .await?;
        let revoke_before = Utc::now().timestamp() + 1;
        self.revocation_cache
            .write_shared_revocation(p.primary_tenant_id, principal_id, project_id, None, revoke_before)
            .await?;

        self.enqueue_event(&DomainEvent::PrincipalRevoked {
            tenant_id: p.primary_tenant_id,
            principal_id,
            project_id,
            authz_epoch: epoch,
            revoke_before,
            pause_sandboxes,
            reason: reason.to_string(),
        })
        .await?;

        self.record_audit(
            ctx,
            p.primary_tenant_id,
            project_id,
            "token.force_revoked",
            "principal",
            principal_id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "authz_epoch": epoch,
                "pause_sandboxes": pause_sandboxes,
                "reason": reason,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(epoch)
    }
}
