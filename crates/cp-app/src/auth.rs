use crate::{ControlPlaneApp, RequestContext};
use chrono::{Duration, Utc};
use cp_crypto::totp::{build_otpauth_uri, generate_totp_secret, verify_totp_code};
use cp_crypto::{generate_opaque_token, sha256_hex};
use cp_domain::audit::AuditOutcome;
use cp_domain::authorization::{BindingEffect, RoleBinding, ScopeRef};
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::events::DomainEvent;
use cp_domain::identity::{
    AccessToken, AuthSession, IdpLink, IdpProtocol, Principal, PrincipalKind,
};
use cp_domain::ports::ExternalIdentityProfile;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct LoginLocalRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoginResponse {
    pub mfa_required: bool,
    pub must_change_password: bool,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub expires_in: i64,
    pub principal: Principal,
}

#[derive(Debug, Clone, Serialize)]
pub struct RefreshResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MfaSetupResponse {
    pub secret_base32: String,
    pub otpauth_uri: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MfaEnableResponse {
    pub mfa_enabled: bool,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreatePatRequest {
    pub name: String,
    pub tenant_id: Option<Uuid>,
    pub allowed_projects: Option<Vec<Uuid>>,
    pub scoped_perms: Option<Vec<String>>,
    pub expires_in_days: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MeContextResponse {
    pub principal: Principal,
    pub must_change_password: bool,
    pub mfa_enabled: bool,
    pub is_platform_admin: bool,
    pub active_tenant_id: Option<Uuid>,
    pub tenant_perms: Vec<String>,
    pub project_perms: BTreeMap<String, Vec<String>>,
}

impl ControlPlaneApp {
    pub async fn login_local(
        &self,
        req: LoginLocalRequest,
        ctx: &RequestContext,
    ) -> DomainResult<LoginResponse> {
        let now = Utc::now();
        let username = req.username.trim().to_ascii_lowercase();
        let mut principal = self
            .store
            .get_principal_by_username(&username)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid username or password".into()))?;
        principal.ensure_active()?;
        principal.ensure_can_have_password()?;

        let mut cred = self
            .store
            .get_local_credential(principal.id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("local login not enabled for account".into()))?;
        cred.check_not_locked(now)?;

        let password_ok = self
            .password_hasher
            .verify_password(&req.password, &cred.password_hash)
            .unwrap_or(false);
        if !password_ok {
            let locked_now = cred.record_password_failure(now);
            self.store.upsert_local_credential(&cred).await?;
            self.record_audit(
                ctx,
                principal.primary_tenant_id,
                None,
                "auth.login_failed",
                "principal",
                principal.id.to_string(),
                AuditOutcome::Denied,
                None,
                None,
                serde_json::json!({
                    "username": username,
                    "failed_attempts": cred.failed_attempts,
                    "locked": locked_now,
                }),
            )
            .await;
            if locked_now {
                cred.check_not_locked(now)?;
            }
            return Err(DomainError::Unauthorized("invalid username or password".into()));
        }

        // MFA verification
        if cred.mfa_enabled {
            let Some(code) = req.totp_code.as_deref().filter(|c| !c.trim().is_empty()) else {
                return Ok(LoginResponse {
                    mfa_required: true,
                    must_change_password: cred.must_change_password,
                    access_token: None,
                    refresh_token: None,
                    expires_in: 0,
                    principal,
                });
            };
            let secret_enc = cred
                .mfa_totp_secret_enc
                .as_ref()
                .ok_or_else(|| DomainError::Internal("mfa enabled without secret".into()))?;
            let secret = self
                .vault
                .decrypt_str(secret_enc)
                .map_err(|e| DomainError::Internal(format!("decrypt totp secret: {e}")))?;

            let totp_ok = verify_totp_code(&secret, code, now.timestamp() as u64).unwrap_or(false);
            let mut used_recovery = false;
            if !totp_ok {
                let code_hash = sha256_hex(code.trim());
                if let Some(pos) = cred.mfa_recovery_hashes.iter().position(|h| h == &code_hash) {
                    cred.mfa_recovery_hashes.remove(pos);
                    used_recovery = true;
                } else {
                    return Err(DomainError::Unauthorized("invalid MFA verification code".into()));
                }
            }
            if used_recovery {
                tracing::info!(principal_id = %principal.id, "MFA recovery code consumed");
            }
        }

        cred.record_login_success(now);
        self.store.upsert_local_credential(&cred).await?;

        principal.last_login_at = Some(now);
        principal.updated_at = now;
        self.store.update_principal(&principal).await?;

        let (raw_refresh, _, refresh_hash) = generate_opaque_token("cp_rt_");
        let session = AuthSession::new(
            principal.id,
            refresh_hash,
            if cred.mfa_enabled {
                "local_password_mfa"
            } else {
                "local_password"
            },
            ctx.source_ip.clone(),
            ctx.user_agent.clone(),
            self.config.refresh_token_ttl_days,
        );
        self.store.create_auth_session(&session).await?;

        let target_tenant = req.tenant_id.or(principal.primary_tenant_id);
        let access_token = self.mint_access_jwt(&principal, target_tenant, None).await?;

        let mut audit_ctx = ctx.clone();
        audit_ctx.actor_id = principal.id.to_string();
        self.record_audit(
            &audit_ctx,
            target_tenant,
            None,
            "auth.login_success",
            "auth_session",
            session.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "username": principal.username,
                "auth_method": session.auth_method,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(LoginResponse {
            mfa_required: false,
            must_change_password: cred.must_change_password,
            access_token: Some(access_token),
            refresh_token: Some(raw_refresh),
            expires_in: self.config.access_token_ttl_secs,
            principal,
        })
    }

    pub async fn change_password(
        &self,
        principal_id: Uuid,
        current_password: &str,
        new_password: &str,
        ctx: &RequestContext,
    ) -> DomainResult<()> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        principal.ensure_active()?;
        principal.ensure_can_have_password()?;

        let mut cred = self
            .store
            .get_local_credential(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("local credential not found".into()))?;
        let ok = self
            .password_hasher
            .verify_password(current_password, &cred.password_hash)
            .unwrap_or(false);
        if !ok {
            return Err(DomainError::Unauthorized(
                "current password is incorrect".into(),
            ));
        }

        let new_hash = self
            .password_hasher
            .hash_password(new_password)
            .map_err(|e| DomainError::Validation(e.to_string()))?;
        let now = Utc::now();
        cred.password_hash = new_hash;
        cred.password_updated_at = now;
        cred.must_change_password = false;
        cred.updated_at = now;
        self.store.upsert_local_credential(&cred).await?;

        self.record_audit(
            ctx,
            principal.primary_tenant_id,
            None,
            "auth.password_changed",
            "principal",
            principal_id.to_string(),
            AuditOutcome::Success,
            None,
            None,
            serde_json::json!({}),
        )
        .await;
        Ok(())
    }

    pub async fn setup_mfa(
        &self,
        principal_id: Uuid,
        ctx: &RequestContext,
    ) -> DomainResult<MfaSetupResponse> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        principal.ensure_can_have_password()?;
        let mut cred = self
            .store
            .get_local_credential(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("local credential not found".into()))?;

        let secret = generate_totp_secret();
        let enc = self
            .vault
            .encrypt_str(&secret)
            .map_err(|e| DomainError::Internal(format!("encrypt totp secret: {e}")))?;
        cred.mfa_totp_secret_enc = Some(enc);
        cred.updated_at = Utc::now();
        self.store.upsert_local_credential(&cred).await?;

        let uri = build_otpauth_uri(&self.config.totp_issuer, &principal.username, &secret);
        self.record_audit(
            ctx,
            principal.primary_tenant_id,
            None,
            "auth.mfa_setup_initiated",
            "principal",
            principal_id.to_string(),
            AuditOutcome::Success,
            None,
            None,
            serde_json::json!({}),
        )
        .await;

        Ok(MfaSetupResponse {
            secret_base32: secret,
            otpauth_uri: uri,
        })
    }

    pub async fn enable_mfa(
        &self,
        principal_id: Uuid,
        totp_code: &str,
        ctx: &RequestContext,
    ) -> DomainResult<MfaEnableResponse> {
        let mut cred = self
            .store
            .get_local_credential(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("local credential not found".into()))?;
        let enc = cred
            .mfa_totp_secret_enc
            .as_ref()
            .ok_or_else(|| DomainError::Validation("call setup_mfa first".into()))?;
        let secret = self
            .vault
            .decrypt_str(enc)
            .map_err(|e| DomainError::Internal(e.to_string()))?;

        let valid = verify_totp_code(&secret, totp_code, Utc::now().timestamp() as u64)
            .unwrap_or(false);
        if !valid {
            return Err(DomainError::Unauthorized("invalid TOTP code".into()));
        }

        let mut recovery_plain = Vec::with_capacity(8);
        let mut recovery_hashes = Vec::with_capacity(8);
        for _ in 0..8 {
            let code = cp_crypto::generate_bootstrap_password()[..10].to_string();
            recovery_hashes.push(sha256_hex(&code));
            recovery_plain.push(code);
        }

        cred.mfa_enabled = true;
        cred.mfa_recovery_hashes = recovery_hashes;
        cred.updated_at = Utc::now();
        self.store.upsert_local_credential(&cred).await?;

        self.record_audit(
            ctx,
            None,
            None,
            "auth.mfa_enabled",
            "principal",
            principal_id.to_string(),
            AuditOutcome::Success,
            Some(serde_json::json!({ "mfa_enabled": false })),
            Some(serde_json::json!({ "mfa_enabled": true })),
            serde_json::json!({}),
        )
        .await;

        Ok(MfaEnableResponse {
            mfa_enabled: true,
            recovery_codes: recovery_plain,
        })
    }

    pub async fn refresh_session(
        &self,
        raw_refresh_token: &str,
        tenant_id: Option<Uuid>,
        ctx: &RequestContext,
    ) -> DomainResult<RefreshResponse> {
        let now = Utc::now();
        let hash = sha256_hex(raw_refresh_token.trim());
        let mut session = self
            .store
            .get_auth_session_by_hash(&hash)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid refresh token".into()))?;

        let (new_raw_refresh, _, new_hash) = generate_opaque_token("cp_rt_");
        match session.rotate(new_hash, now, self.config.refresh_token_ttl_days) {
            Ok(child) => {
                let principal = self
                    .store
                    .get_principal(session.principal_id)
                    .await?
                    .ok_or_else(|| DomainError::Unauthorized("principal not found".into()))?;
                principal.ensure_active()?;

                self.store.update_auth_session(&session).await?;
                self.store.create_auth_session(&child).await?;

                let target_tenant = tenant_id.or(principal.primary_tenant_id);
                let access_token = self.mint_access_jwt(&principal, target_tenant, None).await?;
                Ok(RefreshResponse {
                    access_token,
                    refresh_token: new_raw_refresh,
                    expires_in: self.config.access_token_ttl_secs,
                })
            }
            Err(DomainError::TokenReuseCompromised) => {
                // Critical defense: revoke entire session family + bump authz_epoch + notify downstream!
                self.store
                    .revoke_session_family(session.token_family_id, "token_reuse_detected")
                    .await?;
                if let Some(mut p) = self.store.get_principal(session.principal_id).await? {
                    let epoch = p.bump_authz_epoch();
                    let revoke_before = now.timestamp() + 1;
                    self.store.update_principal(&p).await?;
                    self.revocation_cache.set_authz_epoch(p.id, epoch).await?;
                    self.revocation_cache
                        .write_shared_revocation(p.primary_tenant_id, p.id, None, None, revoke_before)
                        .await?;
                    self.enqueue_event(&DomainEvent::PrincipalRevoked {
                        tenant_id: p.primary_tenant_id,
                        principal_id: p.id,
                        project_id: None,
                        authz_epoch: epoch,
                        revoke_before,
                        pause_sandboxes: false,
                        reason: "refresh_token_reuse_detected".into(),
                    })
                    .await?;
                }
                self.record_audit(
                    ctx,
                    None,
                    None,
                    "security.token_reuse_detected",
                    "auth_session",
                    session.token_family_id.to_string(),
                    AuditOutcome::Denied,
                    None,
                    None,
                    serde_json::json!({
                        "principal_id": session.principal_id,
                        "token_family_id": session.token_family_id,
                    }),
                )
                .await;
                Err(DomainError::TokenReuseCompromised)
            }
            Err(other) => Err(other),
        }
    }

    pub async fn logout(&self, raw_refresh_token: &str, ctx: &RequestContext) -> DomainResult<()> {
        let hash = sha256_hex(raw_refresh_token.trim());
        if let Some(mut s) = self.store.get_auth_session_by_hash(&hash).await? {
            if s.revoked_at.is_none() {
                s.revoked_at = Some(Utc::now());
                s.revoke_reason = Some("logout".into());
                self.store.update_auth_session(&s).await?;
                self.record_audit(
                    ctx,
                    None,
                    None,
                    "auth.logout",
                    "auth_session",
                    s.id.to_string(),
                    AuditOutcome::Success,
                    None,
                    None,
                    serde_json::json!({ "principal_id": s.principal_id }),
                )
                .await;
            }
        }
        Ok(())
    }

    pub async fn create_pat(
        &self,
        principal_id: Uuid,
        req: CreatePatRequest,
        ctx: &RequestContext,
    ) -> DomainResult<(String, AccessToken)> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        principal.ensure_active()?;

        let prefix = match principal.kind {
            PrincipalKind::Human => "cp_pat_",
            PrincipalKind::ServiceAccount => "cp_sa_",
        };
        let (raw, display_prefix, hash) = generate_opaque_token(prefix);
        let now = Utc::now();
        let expires_at = req.expires_in_days.map(|d| now + Duration::days(d.max(1)));
        let token = AccessToken {
            id: Uuid::new_v4(),
            principal_id,
            name: req.name.trim().to_string(),
            token_prefix: display_prefix,
            token_hash: hash,
            tenant_id: req.tenant_id.or(principal.primary_tenant_id),
            allowed_projects: req.allowed_projects,
            scoped_perms: req.scoped_perms,
            expires_at,
            revoked_at: None,
            last_used_at: None,
            created_at: now,
        };
        self.store.create_access_token(&token).await?;

        self.record_audit(
            ctx,
            token.tenant_id,
            None,
            "auth.pat_created",
            "access_token",
            token.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "name": token.name,
                "token_prefix": token.token_prefix,
                "expires_at": token.expires_at,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok((raw, token))
    }

    pub async fn authenticate_pat(&self, raw_token: &str) -> DomainResult<(Principal, AccessToken)> {
        let hash = sha256_hex(raw_token.trim());
        let tok = self
            .store
            .get_access_token_by_hash(&hash)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("invalid access token".into()))?;
        if !tok.is_valid(Utc::now()) {
            return Err(DomainError::Unauthorized(
                "access token expired or revoked".into(),
            ));
        }
        let principal = self
            .store
            .get_principal(tok.principal_id)
            .await?
            .ok_or_else(|| DomainError::Unauthorized("principal not found".into()))?;
        principal.ensure_active()?;
        Ok((principal, tok))
    }

    pub async fn list_pats(&self, principal_id: Uuid) -> DomainResult<Vec<AccessToken>> {
        self.store.list_access_tokens(principal_id).await
    }

    pub async fn revoke_pat(
        &self,
        actor_principal_id: Uuid,
        token_id: Uuid,
        is_admin_override: bool,
        ctx: &RequestContext,
    ) -> DomainResult<bool> {
        let owner_filter = if is_admin_override {
            None
        } else {
            Some(actor_principal_id)
        };
        let revoked = self
            .store
            .revoke_access_token(token_id, owner_filter)
            .await?;
        if revoked {
            self.record_audit(
                ctx,
                None,
                None,
                "auth.pat_revoked",
                "access_token",
                token_id.to_string(),
                AuditOutcome::Success,
                None,
                None,
                serde_json::json!({ "admin_override": is_admin_override }),
            )
            .await;
        }
        Ok(revoked)
    }

    pub async fn get_me_context(
        &self,
        principal_id: Uuid,
        tenant_id: Option<Uuid>,
    ) -> DomainResult<MeContextResponse> {
        let principal = self
            .store
            .get_principal(principal_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("principal not found".into()))?;
        let cred = self.store.get_local_credential(principal_id).await?;
        let active_tenant_id = tenant_id.or(principal.primary_tenant_id);
        let eff = self
            .evaluate_principal_authz(principal_id, active_tenant_id, None)
            .await?;

        let mut project_perms: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if let Some(tid) = active_tenant_id {
            for proj in self.store.list_projects(Some(tid)).await? {
                if let Ok(peff) = self
                    .evaluate_principal_authz(principal_id, Some(tid), Some(proj.id))
                    .await
                {
                    if !peff.effective_permissions.is_empty() {
                        project_perms.insert(
                            proj.id.to_string(),
                            peff.effective_permissions.into_iter().collect(),
                        );
                    }
                }
            }
        }

        Ok(MeContextResponse {
            principal,
            must_change_password: cred.as_ref().map(|c| c.must_change_password).unwrap_or(false),
            mfa_enabled: cred.as_ref().map(|c| c.mfa_enabled).unwrap_or(false),
            is_platform_admin: eff.is_platform_admin,
            active_tenant_id,
            tenant_perms: eff.effective_permissions.into_iter().collect(),
            project_perms,
        })
    }

    // --- Federated Enterprise SSO (OIDC / OAuth2 / LDAP) + JIT Provisioning ---

    pub async fn start_oidc_login(
        &self,
        idp_slug: &str,
        redirect_uri: &str,
    ) -> DomainResult<(String, String, String)> {
        let provider = self
            .store
            .get_idp_provider_by_slug(idp_slug)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("idp '{idp_slug}' not found")))?;
        if !provider.enabled {
            return Err(DomainError::forbidden("identity provider is disabled", None));
        }
        let state = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();
        let url = self
            .idp_client
            .build_oidc_authorize_url(&provider, redirect_uri, &state, &nonce)
            .await?;
        Ok((url, state, nonce))
    }

    pub async fn complete_oidc_callback(
        &self,
        idp_slug: &str,
        code: &str,
        redirect_uri: &str,
        ctx: &RequestContext,
    ) -> DomainResult<LoginResponse> {
        let provider = self
            .store
            .get_idp_provider_by_slug(idp_slug)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("idp '{idp_slug}' not found")))?;
        if !provider.enabled {
            return Err(DomainError::forbidden("identity provider is disabled", None));
        }
        let secrets = self.decrypt_idp_secrets(provider.secrets_enc.as_deref())?;
        let profile = self
            .idp_client
            .exchange_oidc_code(&provider, &secrets, code, redirect_uri)
            .await?;
        self.finalize_federated_login(&provider, profile, "oidc", ctx)
            .await
    }

    pub async fn login_ldap(
        &self,
        idp_slug: &str,
        username: &str,
        password: &str,
        ctx: &RequestContext,
    ) -> DomainResult<LoginResponse> {
        let provider = self
            .store
            .get_idp_provider_by_slug(idp_slug)
            .await?
            .ok_or_else(|| DomainError::NotFound(format!("idp '{idp_slug}' not found")))?;
        if !provider.enabled || provider.protocol != IdpProtocol::Ldap {
            return Err(DomainError::forbidden("LDAP provider unavailable", None));
        }
        let secrets = self.decrypt_idp_secrets(provider.secrets_enc.as_deref())?;
        let profile = self
            .idp_client
            .authenticate_ldap(&provider, &secrets, username, password)
            .await?;
        self.finalize_federated_login(&provider, profile, "ldap", ctx)
            .await
    }

    fn decrypt_idp_secrets(&self, enc: Option<&[u8]>) -> DomainResult<serde_json::Value> {
        match enc {
            None => Ok(serde_json::json!({})),
            Some(bytes) => {
                let raw = self
                    .vault
                    .decrypt_str(bytes)
                    .map_err(|e| DomainError::Internal(format!("decrypt idp secrets: {e}")))?;
                serde_json::from_str(&raw)
                    .map_err(|e| DomainError::Internal(format!("parse idp secrets json: {e}")))
            }
        }
    }

    async fn finalize_federated_login(
        &self,
        provider: &cp_domain::identity::IdpProvider,
        profile: ExternalIdentityProfile,
        auth_method: &str,
        ctx: &RequestContext,
    ) -> DomainResult<LoginResponse> {
        let now = Utc::now();
        let mut principal = match self
            .store
            .get_idp_link(provider.id, &profile.external_sub)
            .await?
        {
            Some(link) => self
                .store
                .get_principal(link.principal_id)
                .await?
                .ok_or_else(|| DomainError::NotFound("linked principal missing".into()))?,
            None => {
                if !provider.jit_provisioning {
                    return Err(DomainError::forbidden(
                        "JIT provisioning disabled for this identity provider",
                        None,
                    ));
                }
                let p = Principal::new(
                    PrincipalKind::Human,
                    &profile.username,
                    profile.email.clone(),
                    &profile.display_name,
                    provider.default_tenant_id,
                )?;
                self.store.create_principal(&p).await?;
                p
            }
        };
        principal.ensure_active()?;
        principal.last_login_at = Some(now);
        principal.updated_at = now;
        self.store.update_principal(&principal).await?;

        let link = IdpLink {
            id: Uuid::new_v4(),
            idp_provider_id: provider.id,
            external_sub: profile.external_sub.clone(),
            principal_id: principal.id,
            external_email: profile.email.clone(),
            external_groups: profile.groups.clone(),
            last_synced_at: now,
            created_at: now,
        };
        self.store.upsert_idp_link(&link).await?;

        // Apply IdP group_role_mappings
        let existing_bindings = self
            .store
            .list_role_bindings_for_principal(principal.id)
            .await?;
        for mapping in &provider.group_role_mappings {
            if !profile.groups.iter().any(|g| g == &mapping.external_group) {
                continue;
            }
            if let Some(role) = self
                .store
                .get_role_by_slug(mapping.tenant_id, &mapping.role_slug)
                .await?
                .or(self.store.get_role_by_slug(None, &mapping.role_slug).await?)
            {
                if let Ok(scope) = ScopeRef::from_parts(
                    &mapping.scope_type,
                    mapping.tenant_id,
                    mapping.project_id,
                ) {
                    let already = existing_bindings
                        .iter()
                        .any(|b| b.role_id == role.id && b.scope == scope);
                    if !already {
                        if let Ok(binding) = RoleBinding::new(
                            principal.id,
                            &role,
                            scope,
                            BindingEffect::Allow,
                            None,
                            "idp_sync",
                            None,
                            None,
                        ) {
                            let _ = self.store.create_role_binding(&binding).await;
                        }
                    }
                }
            }
        }

        let (raw_refresh, _, refresh_hash) = generate_opaque_token("cp_rt_");
        let session = AuthSession::new(
            principal.id,
            refresh_hash,
            format!("{auth_method}:{}", provider.slug),
            ctx.source_ip.clone(),
            ctx.user_agent.clone(),
            self.config.refresh_token_ttl_days,
        );
        self.store.create_auth_session(&session).await?;
        let access_token = self
            .mint_access_jwt(&principal, principal.primary_tenant_id, None)
            .await?;

        self.record_audit(
            ctx,
            principal.primary_tenant_id,
            None,
            "auth.sso_login_success",
            "principal",
            principal.id.to_string(),
            AuditOutcome::Success,
            None,
            Some(serde_json::json!({
                "idp_slug": provider.slug,
                "groups": profile.groups,
            })),
            serde_json::json!({}),
        )
        .await;

        Ok(LoginResponse {
            mfa_required: false,
            must_change_password: false,
            access_token: Some(access_token),
            refresh_token: Some(raw_refresh),
            expires_in: self.config.access_token_ttl_secs,
            principal,
        })
    }
}
