use crate::audit::{AuditQuery, AuditRecord};
use crate::authorization::{PolicyProfile, Role, RoleBinding};
use crate::error::DomainResult;
use crate::governance_sync::{
    BifrostBinding, BifrostEntityKind, CompiledBifrostVkPayload, OutboxMessage, RevocationPayload,
};
use crate::identity::{AccessToken, AuthSession, IdpLink, IdpProvider, LocalCredential, Principal};
use crate::organization::{Project, Tenant};
use crate::token_issuance::SigningKey;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unified Persistence Port implemented by PostgreSQL 16 (production) & InMemory (tests/dev).
#[async_trait]
pub trait ControlPlaneStore: Send + Sync {
    // --- BC-1: identity ---
    async fn create_principal(&self, p: &Principal) -> DomainResult<()>;
    async fn update_principal(&self, p: &Principal) -> DomainResult<()>;
    async fn get_principal(&self, id: Uuid) -> DomainResult<Option<Principal>>;
    async fn get_principal_by_username(&self, username: &str) -> DomainResult<Option<Principal>>;
    async fn list_principals(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Principal>>;

    async fn upsert_local_credential(&self, cred: &LocalCredential) -> DomainResult<()>;
    async fn get_local_credential(&self, principal_id: Uuid)
        -> DomainResult<Option<LocalCredential>>;

    async fn upsert_idp_provider(&self, idp: &IdpProvider) -> DomainResult<()>;
    async fn get_idp_provider_by_slug(&self, slug: &str) -> DomainResult<Option<IdpProvider>>;
    async fn list_idp_providers(&self) -> DomainResult<Vec<IdpProvider>>;

    async fn upsert_idp_link(&self, link: &IdpLink) -> DomainResult<()>;
    async fn get_idp_link(
        &self,
        idp_provider_id: Uuid,
        external_sub: &str,
    ) -> DomainResult<Option<IdpLink>>;

    async fn create_auth_session(&self, s: &AuthSession) -> DomainResult<()>;
    async fn update_auth_session(&self, s: &AuthSession) -> DomainResult<()>;
    async fn get_auth_session_by_hash(&self, hash: &str) -> DomainResult<Option<AuthSession>>;
    async fn revoke_session_family(&self, family_id: Uuid, reason: &str) -> DomainResult<u64>;
    async fn revoke_all_principal_sessions(
        &self,
        principal_id: Uuid,
        reason: &str,
    ) -> DomainResult<u64>;

    async fn create_access_token(&self, t: &AccessToken) -> DomainResult<()>;
    async fn get_access_token_by_hash(&self, hash: &str) -> DomainResult<Option<AccessToken>>;
    async fn list_access_tokens(&self, principal_id: Uuid) -> DomainResult<Vec<AccessToken>>;
    async fn revoke_access_token(&self, token_id: Uuid, principal_id: Option<Uuid>)
        -> DomainResult<bool>;
    async fn revoke_all_principal_tokens(&self, principal_id: Uuid) -> DomainResult<u64>;

    // --- BC-2: organization ---
    async fn create_tenant(&self, t: &Tenant) -> DomainResult<()>;
    async fn update_tenant(&self, t: &Tenant) -> DomainResult<()>;
    async fn get_tenant(&self, id: Uuid) -> DomainResult<Option<Tenant>>;
    async fn get_tenant_by_slug(&self, slug: &str) -> DomainResult<Option<Tenant>>;
    async fn list_tenants(&self) -> DomainResult<Vec<Tenant>>;

    async fn create_project(&self, p: &Project) -> DomainResult<()>;
    async fn update_project(&self, p: &Project) -> DomainResult<()>;
    async fn get_project(&self, id: Uuid) -> DomainResult<Option<Project>>;
    async fn list_projects(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Project>>;

    // --- BC-3: authorization ---
    async fn upsert_role(&self, r: &Role) -> DomainResult<()>;
    async fn get_role(&self, id: Uuid) -> DomainResult<Option<Role>>;
    async fn get_role_by_slug(&self, tenant_id: Option<Uuid>, slug: &str)
        -> DomainResult<Option<Role>>;
    async fn list_roles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Role>>;
    async fn delete_role(&self, id: Uuid) -> DomainResult<bool>;

    async fn upsert_policy_profile(&self, p: &PolicyProfile) -> DomainResult<()>;
    async fn get_policy_profile(&self, id: Uuid) -> DomainResult<Option<PolicyProfile>>;
    async fn list_policy_profiles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<PolicyProfile>>;

    async fn create_role_binding(&self, b: &RoleBinding) -> DomainResult<()>;
    async fn get_role_binding(&self, id: Uuid) -> DomainResult<Option<RoleBinding>>;
    async fn delete_role_binding(&self, id: Uuid) -> DomainResult<bool>;
    async fn list_role_bindings_for_principal(&self, principal_id: Uuid)
        -> DomainResult<Vec<RoleBinding>>;
    async fn list_all_role_bindings(
        &self,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> DomainResult<Vec<RoleBinding>>;
    async fn list_active_super_admin_ids(&self) -> DomainResult<Vec<Uuid>>;

    // --- BC-4: token_issuance ---
    async fn save_signing_key(&self, key: &SigningKey) -> DomainResult<()>;
    async fn get_signing_key(&self, kid: &str) -> DomainResult<Option<SigningKey>>;
    async fn get_active_signing_key(&self) -> DomainResult<Option<SigningKey>>;
    async fn list_verifiable_signing_keys(&self) -> DomainResult<Vec<SigningKey>>;
    async fn retire_expired_signing_keys(&self, now: DateTime<Utc>) -> DomainResult<u64>;

    // --- BC-5: governance_sync ---
    async fn upsert_bifrost_binding(&self, b: &BifrostBinding) -> DomainResult<()>;
    async fn get_bifrost_binding_by_target(
        &self,
        kind: BifrostEntityKind,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Option<BifrostBinding>>;
    async fn list_bifrost_bindings(
        &self,
        tenant_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Vec<BifrostBinding>>;

    async fn enqueue_outbox(&self, msg: &OutboxMessage) -> DomainResult<()>;
    async fn claim_next_outbox(&self, now: DateTime<Utc>) -> DomainResult<Option<OutboxMessage>>;
    async fn mark_outbox_done(&self, id: Uuid, now: DateTime<Utc>) -> DomainResult<()>;
    async fn mark_outbox_retry(&self, msg: &OutboxMessage) -> DomainResult<()>;
    async fn list_outbox_events(&self, limit: i64) -> DomainResult<Vec<OutboxMessage>>;

    // --- BC-6: audit (STRICTLY APPEND-ONLY!) ---
    async fn append_audit(&self, record: &AuditRecord) -> DomainResult<()>;
    async fn append_audit_batch(&self, records: &[AuditRecord]) -> DomainResult<usize>;
    async fn query_audit(&self, query: &AuditQuery) -> DomainResult<Vec<AuditRecord>>;
    async fn ensure_audit_partitions(&self) -> DomainResult<()>;
}

/// Fast epoch/revocation cache port (Redis 7 in production, in-memory fallback for tests).
/// Writes BOTH Control Plane epoch keys (`cp:authz_epoch:*`) AND Consensus C shared Redis
/// revocation keys (`revoke:jti:*`, `revoke:actor:{tenant}:{actor}`, `revoke:proj:{tenant}:{actor}:{proj}`).
#[async_trait]
pub trait RevocationCachePort: Send + Sync {
    async fn set_authz_epoch(&self, principal_id: Uuid, epoch: i64) -> DomainResult<()>;
    async fn get_authz_epoch(&self, principal_id: Uuid) -> DomainResult<Option<i64>>;
    async fn revoke_jti(&self, jti: &str, ttl_secs: u64) -> DomainResult<()>;
    async fn is_jti_revoked(&self, jti: &str) -> DomainResult<bool>;
    async fn write_shared_revocation(
        &self,
        tenant_id: Option<Uuid>,
        actor_id: Uuid,
        project_id: Option<Uuid>,
        jti: Option<&str>,
        revoke_before: i64,
    ) -> DomainResult<()>;
}

// ============================================================================
// Downstream Anti-Corruption Layer (ACL) Ports (BC-5)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BifrostRemoteVk {
    pub id: String,
    pub name: String,
    pub value: Option<String>,
    pub is_active: bool,
    pub team_id: Option<String>,
    pub customer_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BifrostProxyResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

#[async_trait]
pub trait BifrostGatewayPort: Send + Sync {
    async fn ensure_customer(&self, name: &str, budget_usd: f64) -> DomainResult<String>;
    async fn ensure_team(
        &self,
        name: &str,
        customer_id: &str,
        budget_usd: Option<f64>,
    ) -> DomainResult<String>;
    async fn create_virtual_key(
        &self,
        payload: &CompiledBifrostVkPayload,
    ) -> DomainResult<BifrostRemoteVk>;
    async fn update_virtual_key(
        &self,
        vk_id: &str,
        payload: &CompiledBifrostVkPayload,
    ) -> DomainResult<()>;
    async fn set_virtual_key_active(&self, vk_id: &str, is_active: bool) -> DomainResult<()>;
    async fn list_virtual_keys(&self) -> DomainResult<Vec<BifrostRemoteVk>>;
    async fn proxy_admin_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> DomainResult<BifrostProxyResponse>;
    async fn health_check(&self) -> bool;
}

#[async_trait]
pub trait FilebaseEnginePort: Send + Sync {
    async fn sync_project(
        &self,
        tenant_id: Uuid,
        actor_id: Uuid,
        project_id: Uuid,
        name: &str,
        description: &str,
        dlp_defaults: &serde_json::Value,
        archived: bool,
    ) -> DomainResult<()>;
    async fn revoke_tokens(&self, payload: &RevocationPayload) -> DomainResult<()>;
    async fn health_check(&self) -> bool;
}

#[async_trait]
pub trait AgentPlatformPort: Send + Sync {
    async fn revoke_auth(&self, payload: &RevocationPayload) -> DomainResult<()>;
    async fn health_check(&self) -> bool;
}

#[async_trait]
pub trait MemoryEnginePort: Send + Sync {
    async fn revoke_auth(&self, payload: &RevocationPayload) -> DomainResult<()>;
    async fn health_check(&self) -> bool;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalIdentityProfile {
    pub external_sub: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub groups: Vec<String>,
}

#[async_trait]
pub trait ExternalIdpPort: Send + Sync {
    async fn build_oidc_authorize_url(
        &self,
        provider: &IdpProvider,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
    ) -> DomainResult<String>;
    async fn exchange_oidc_code(
        &self,
        provider: &IdpProvider,
        secrets_json: &serde_json::Value,
        code: &str,
        redirect_uri: &str,
    ) -> DomainResult<ExternalIdentityProfile>;
    async fn authenticate_ldap(
        &self,
        provider: &IdpProvider,
        secrets_json: &serde_json::Value,
        username: &str,
        password: &str,
    ) -> DomainResult<ExternalIdentityProfile>;
}
