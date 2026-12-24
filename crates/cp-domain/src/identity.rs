use crate::error::{DomainError, DomainResult};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_PASSWORD_FAILURES: i32 = 5;
pub const LOCKOUT_DURATION_MINUTES: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    ServiceAccount,
}

impl PrincipalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::ServiceAccount => "service_account",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "human" => Ok(Self::Human),
            "service_account" => Ok(Self::ServiceAccount),
            other => Err(DomainError::Validation(format!(
                "invalid principal kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalStatus {
    Active,
    Disabled,
    Locked,
    Deleted,
}

impl PrincipalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Locked => "locked",
            Self::Deleted => "deleted",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            "locked" => Ok(Self::Locked),
            "deleted" => Ok(Self::Deleted),
            other => Err(DomainError::Validation(format!(
                "invalid principal status: {other}"
            ))),
        }
    }
}

/// BC-1 Aggregate Root #1: Principal (Human User or Service Account)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    pub id: Uuid,
    pub kind: PrincipalKind,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub status: PrincipalStatus,
    pub primary_tenant_id: Option<Uuid>,
    pub authz_epoch: i64,
    pub metadata: serde_json::Value,
    pub last_login_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Principal {
    pub fn new(
        kind: PrincipalKind,
        username: impl Into<String>,
        email: Option<String>,
        display_name: impl Into<String>,
        primary_tenant_id: Option<Uuid>,
    ) -> DomainResult<Self> {
        let username = username.into().trim().to_ascii_lowercase();
        if username.len() < 2 || username.len() > 64 {
            return Err(DomainError::Validation(
                "username must be 2..=64 chars".into(),
            ));
        }
        if !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            return Err(DomainError::Validation(
                "username may only contain [a-z0-9_.-]".into(),
            ));
        }
        let display_name = display_name.into().trim().to_string();
        if display_name.is_empty() {
            return Err(DomainError::Validation(
                "display_name cannot be empty".into(),
            ));
        }
        let now = Utc::now();
        Ok(Self {
            id: Uuid::new_v4(),
            kind,
            username,
            email: email.map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty()),
            display_name,
            status: PrincipalStatus::Active,
            primary_tenant_id,
            authz_epoch: 1,
            metadata: serde_json::json!({}),
            last_login_at: None,
            created_at: now,
            updated_at: now,
        })
    }

    pub fn ensure_active(&self) -> DomainResult<()> {
        match self.status {
            PrincipalStatus::Active => Ok(()),
            PrincipalStatus::Disabled => {
                Err(DomainError::forbidden("principal account is disabled", None))
            }
            PrincipalStatus::Locked => {
                Err(DomainError::forbidden("principal account is locked", None))
            }
            PrincipalStatus::Deleted => {
                Err(DomainError::forbidden("principal account is deleted", None))
            }
        }
    }

    /// Invariant: ServiceAccount can never attach password credentials or browser login.
    pub fn ensure_can_have_password(&self) -> DomainResult<()> {
        if self.kind == PrincipalKind::ServiceAccount {
            return Err(DomainError::InvariantViolation(
                "service_account cannot have local password credentials".into(),
            ));
        }
        Ok(())
    }

    /// Invariant: disabling always bumps authz_epoch + 1 for instant revocation.
    pub fn disable(&mut self) -> i64 {
        self.status = PrincipalStatus::Disabled;
        self.bump_authz_epoch()
    }

    pub fn enable(&mut self) {
        if self.status != PrincipalStatus::Deleted {
            self.status = PrincipalStatus::Active;
            self.updated_at = Utc::now();
        }
    }

    pub fn bump_authz_epoch(&mut self) -> i64 {
        self.authz_epoch += 1;
        self.updated_at = Utc::now();
        self.authz_epoch
    }
}

/// Entity strongly composed inside Principal (0..1)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCredential {
    pub principal_id: Uuid,
    pub password_hash: String,
    pub password_updated_at: DateTime<Utc>,
    pub must_change_password: bool,
    pub mfa_enabled: bool,
    #[serde(skip_serializing)]
    pub mfa_totp_secret_enc: Option<Vec<u8>>,
    #[serde(skip_serializing)]
    pub mfa_recovery_hashes: Vec<String>,
    pub failed_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl LocalCredential {
    pub fn new(principal_id: Uuid, password_hash: String, must_change_password: bool) -> Self {
        let now = Utc::now();
        Self {
            principal_id,
            password_hash,
            password_updated_at: now,
            must_change_password,
            mfa_enabled: false,
            mfa_totp_secret_enc: None,
            mfa_recovery_hashes: Vec::new(),
            failed_attempts: 0,
            locked_until: None,
            updated_at: now,
        }
    }

    pub fn check_not_locked(&self, now: DateTime<Utc>) -> DomainResult<()> {
        if let Some(until) = self.locked_until {
            if until > now {
                let remaining = (until - now).num_seconds().max(1);
                return Err(DomainError::AccountLocked {
                    message: "too many failed password attempts".into(),
                    retry_after_secs: remaining,
                });
            }
        }
        Ok(())
    }

    /// Invariant: 5 consecutive password submission failures lock for 15 minutes.
    pub fn record_password_failure(&mut self, now: DateTime<Utc>) -> bool {
        self.failed_attempts += 1;
        self.updated_at = now;
        if self.failed_attempts >= MAX_PASSWORD_FAILURES {
            self.locked_until = Some(now + Duration::minutes(LOCKOUT_DURATION_MINUTES));
            true
        } else {
            false
        }
    }

    pub fn record_login_success(&mut self, now: DateTime<Utc>) {
        self.failed_attempts = 0;
        self.locked_until = None;
        self.updated_at = now;
    }
}

/// BC-1 Aggregate Root #4: External Enterprise IdP Provider (OIDC / OAuth2 / LDAP)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpProtocol {
    Oidc,
    Oauth2,
    Ldap,
}

impl IdpProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Oauth2 => "oauth2",
            Self::Ldap => "ldap",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "oidc" => Ok(Self::Oidc),
            "oauth2" => Ok(Self::Oauth2),
            "ldap" => Ok(Self::Ldap),
            other => Err(DomainError::Validation(format!(
                "invalid idp protocol: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupRoleMapping {
    pub external_group: String,
    pub role_slug: String,
    pub scope_type: String,
    pub tenant_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdpProvider {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub protocol: IdpProtocol,
    pub enabled: bool,
    pub config_json: serde_json::Value,
    #[serde(skip_serializing)]
    pub secrets_enc: Option<Vec<u8>>,
    pub jit_provisioning: bool,
    pub default_tenant_id: Option<Uuid>,
    pub group_role_mappings: Vec<GroupRoleMapping>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Entity strongly composed inside Principal (0..*)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdpLink {
    pub id: Uuid,
    pub idp_provider_id: Uuid,
    pub external_sub: String,
    pub principal_id: Uuid,
    pub external_email: Option<String>,
    pub external_groups: Vec<String>,
    pub last_synced_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// BC-1 Aggregate Root #2: Browser AuthSession (Refresh Token Rotation & Reuse Detection)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub id: Uuid,
    pub principal_id: Uuid,
    pub token_family_id: Uuid,
    #[serde(skip_serializing)]
    pub refresh_token_hash: String,
    pub auth_method: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoke_reason: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
}

impl AuthSession {
    pub fn new(
        principal_id: Uuid,
        refresh_token_hash: String,
        auth_method: impl Into<String>,
        ip_address: Option<String>,
        user_agent: Option<String>,
        ttl_days: i64,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            principal_id,
            token_family_id: Uuid::new_v4(),
            refresh_token_hash,
            auth_method: auth_method.into(),
            ip_address,
            user_agent,
            expires_at: now + Duration::days(ttl_days),
            revoked_at: None,
            revoke_reason: None,
            created_at: now,
            last_used_at: now,
        }
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }

    /// Creates rotated child session in the same token family and revokes current session.
    pub fn rotate(
        &mut self,
        new_refresh_token_hash: String,
        now: DateTime<Utc>,
        ttl_days: i64,
    ) -> DomainResult<Self> {
        if self.revoked_at.is_some() {
            // Reusing an already-rotated or revoked refresh token indicates theft!
            return Err(DomainError::TokenReuseCompromised);
        }
        if self.expires_at <= now {
            return Err(DomainError::Unauthorized("refresh session expired".into()));
        }
        self.revoked_at = Some(now);
        self.revoke_reason = Some("rotated".into());
        self.last_used_at = now;
        Ok(Self {
            id: Uuid::new_v4(),
            principal_id: self.principal_id,
            token_family_id: self.token_family_id,
            refresh_token_hash: new_refresh_token_hash,
            auth_method: self.auth_method.clone(),
            ip_address: self.ip_address.clone(),
            user_agent: self.user_agent.clone(),
            expires_at: now + Duration::days(ttl_days),
            revoked_at: None,
            revoke_reason: None,
            created_at: now,
            last_used_at: now,
        })
    }
}

/// BC-1 Aggregate Root #3: Personal Access Token (PAT) or Service Account Key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessToken {
    pub id: Uuid,
    pub principal_id: Uuid,
    pub name: String,
    pub token_prefix: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    pub tenant_id: Option<Uuid>,
    pub allowed_projects: Option<Vec<Uuid>>,
    pub scoped_perms: Option<Vec<String>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl AccessToken {
    pub fn is_valid(&self, now: DateTime<Utc>) -> bool {
        if self.revoked_at.is_some() {
            return false;
        }
        if let Some(exp) = self.expires_at {
            if exp <= now {
                return false;
            }
        }
        true
    }

    pub fn revoke(&mut self, now: DateTime<Utc>) {
        if self.revoked_at.is_none() {
            self.revoked_at = Some(now);
        }
    }
}
