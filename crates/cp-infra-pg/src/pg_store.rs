use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_domain::{
    audit::{ActorKind, AuditOutcome, AuditQuery, AuditRecord},
    authorization::{
        BindingEffect, PolicyProfile, PolicySpec, Role, RoleBinding, ScopeLevel, ScopeRef,
    },
    error::{DomainError, DomainResult},
    governance_sync::{BifrostBinding, BifrostEntityKind, OutboxMessage, OutboxStatus, SyncStatus},
    identity::{
        AccessToken, AuthSession, GroupRoleMapping, IdpLink, IdpProtocol, IdpProvider,
        LocalCredential, Principal, PrincipalKind, PrincipalStatus,
    },
    organization::{Project, ProjectStatus, Tenant, TenantQuotas, TenantStatus},
    ports::ControlPlaneStore,
    token_issuance::{PublicJwk, SigningKey, SigningKeyStatus},
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub const INIT_SQL: &str = include_str!("../../../migrations/0001_init.sql");

/// Runs idempotent PostgreSQL 16 schema migration (`0001_init.sql` — 15 core tables).
pub async fn run_migrations(pool: &PgPool) -> DomainResult<()> {
    sqlx::raw_sql(INIT_SQL)
        .execute(pool)
        .await
        .map_err(|e| DomainError::Internal(format!("migration failed: {e}")))?;
    Ok(())
}

#[derive(Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

fn map_pg_err(err: sqlx::Error) -> DomainError {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err.code().as_deref() == Some("23505") {
            return DomainError::Conflict(db_err.message().to_string());
        }
    }
    DomainError::Internal(format!("postgres error: {err}"))
}

fn row_to_principal(row: &sqlx::postgres::PgRow) -> DomainResult<Principal> {
    Ok(Principal {
        id: row.try_get("id").map_err(map_pg_err)?,
        kind: PrincipalKind::parse(row.try_get::<String, _>("kind").map_err(map_pg_err)?.as_str())?,
        username: row.try_get("username").map_err(map_pg_err)?,
        email: row.try_get("email").map_err(map_pg_err)?,
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        status: PrincipalStatus::parse(
            row.try_get::<String, _>("status").map_err(map_pg_err)?.as_str(),
        )?,
        primary_tenant_id: row.try_get("primary_tenant_id").map_err(map_pg_err)?,
        authz_epoch: row.try_get("authz_epoch").map_err(map_pg_err)?,
        metadata: row.try_get("metadata").map_err(map_pg_err)?,
        last_login_at: row.try_get("last_login_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_tenant(row: &sqlx::postgres::PgRow) -> DomainResult<Tenant> {
    let q_val: serde_json::Value = row.try_get("quotas_json").map_err(map_pg_err)?;
    let quotas: TenantQuotas = serde_json::from_value(q_val).unwrap_or_default();
    Ok(Tenant {
        id: row.try_get("id").map_err(map_pg_err)?,
        slug: row.try_get("slug").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        status: TenantStatus::parse(row.try_get::<String, _>("status").map_err(map_pg_err)?.as_str())?,
        default_policy_id: row.try_get("default_policy_id").map_err(map_pg_err)?,
        quotas,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_project(row: &sqlx::postgres::PgRow) -> DomainResult<Project> {
    Ok(Project {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        slug: row.try_get("slug").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        status: ProjectStatus::parse(
            row.try_get::<String, _>("status").map_err(map_pg_err)?.as_str(),
        )?,
        default_policy_id: row.try_get("default_policy_id").map_err(map_pg_err)?,
        enabled_services: row.try_get("enabled_services").map_err(map_pg_err)?,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_role(row: &sqlx::postgres::PgRow) -> DomainResult<Role> {
    Ok(Role {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        slug: row.try_get("slug").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        scope_level: ScopeLevel::parse(
            row.try_get::<String, _>("scope_level")
                .map_err(map_pg_err)?
                .as_str(),
        )?,
        is_system: row.try_get("is_system").map_err(map_pg_err)?,
        permissions: row.try_get("permissions").map_err(map_pg_err)?,
        default_policy_id: row.try_get("default_policy_id").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_binding(row: &sqlx::postgres::PgRow) -> DomainResult<RoleBinding> {
    let scope_type: String = row.try_get("scope_type").map_err(map_pg_err)?;
    let tenant_id: Option<Uuid> = row.try_get("tenant_id").map_err(map_pg_err)?;
    let project_id: Option<Uuid> = row.try_get("project_id").map_err(map_pg_err)?;
    Ok(RoleBinding {
        id: row.try_get("id").map_err(map_pg_err)?,
        principal_id: row.try_get("principal_id").map_err(map_pg_err)?,
        role_id: row.try_get("role_id").map_err(map_pg_err)?,
        scope: ScopeRef::from_parts(&scope_type, tenant_id, project_id)?,
        effect: BindingEffect::parse(
            row.try_get::<String, _>("effect").map_err(map_pg_err)?.as_str(),
        )?,
        policy_override_id: row.try_get("policy_override_id").map_err(map_pg_err)?,
        source: row.try_get("source").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        granted_by: row.try_get("granted_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

fn row_to_policy_profile(row: &sqlx::postgres::PgRow) -> DomainResult<PolicyProfile> {
    let spec_val: serde_json::Value = row.try_get("spec_json").map_err(map_pg_err)?;
    let spec: PolicySpec = serde_json::from_value(spec_val).unwrap_or_default();
    Ok(PolicyProfile {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
        description: row.try_get("description").map_err(map_pg_err)?,
        spec,
        version: row.try_get("version").map_err(map_pg_err)?,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_signing_key(row: &sqlx::postgres::PgRow) -> DomainResult<SigningKey> {
    let jwk_val: serde_json::Value = row.try_get("public_jwk").map_err(map_pg_err)?;
    let public_jwk: PublicJwk = serde_json::from_value(jwk_val)
        .map_err(|e| DomainError::Internal(format!("invalid public_jwk json: {e}")))?;
    Ok(SigningKey {
        kid: row.try_get("kid").map_err(map_pg_err)?,
        algorithm: row.try_get("algorithm").map_err(map_pg_err)?,
        public_jwk,
        private_key_enc: row.try_get("private_key_enc").map_err(map_pg_err)?,
        status: SigningKeyStatus::parse(
            row.try_get::<String, _>("status").map_err(map_pg_err)?.as_str(),
        )?,
        activated_at: row.try_get("activated_at").map_err(map_pg_err)?,
        retire_after: row.try_get("retire_after").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}

fn row_to_bifrost_binding(row: &sqlx::postgres::PgRow) -> DomainResult<BifrostBinding> {
    Ok(BifrostBinding {
        id: row.try_get("id").map_err(map_pg_err)?,
        entity_kind: BifrostEntityKind::parse(
            row.try_get::<String, _>("entity_kind")
                .map_err(map_pg_err)?
                .as_str(),
        )?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        project_id: row.try_get("project_id").map_err(map_pg_err)?,
        principal_id: row.try_get("principal_id").map_err(map_pg_err)?,
        bifrost_object_id: row.try_get("bifrost_object_id").map_err(map_pg_err)?,
        bifrost_vk_value_enc: row.try_get("bifrost_vk_value_enc").map_err(map_pg_err)?,
        bifrost_vk_prefix: row.try_get("bifrost_vk_prefix").map_err(map_pg_err)?,
        is_active: row.try_get("is_active").map_err(map_pg_err)?,
        desired_policy_hash: row.try_get::<String, _>("desired_policy_hash").map_err(map_pg_err)?.trim().to_string(),
        applied_policy_hash: row.try_get::<Option<String>, _>("applied_policy_hash").map_err(map_pg_err)?.map(|s| s.trim().to_string()),
        sync_status: SyncStatus::parse(
            row.try_get::<String, _>("sync_status")
                .map_err(map_pg_err)?
                .as_str(),
        )?,
        last_error: row.try_get("last_error").map_err(map_pg_err)?,
        last_synced_at: row.try_get("last_synced_at").map_err(map_pg_err)?,
        rotated_at: row.try_get("rotated_at").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        updated_at: row.try_get("updated_at").map_err(map_pg_err)?,
    })
}

fn row_to_outbox(row: &sqlx::postgres::PgRow) -> DomainResult<OutboxMessage> {
    Ok(OutboxMessage {
        id: row.try_get("id").map_err(map_pg_err)?,
        event_type: row.try_get("event_type").map_err(map_pg_err)?,
        aggregate_key: row.try_get("aggregate_key").map_err(map_pg_err)?,
        payload: row.try_get("payload").map_err(map_pg_err)?,
        status: OutboxStatus::parse(
            row.try_get::<String, _>("status").map_err(map_pg_err)?.as_str(),
        )?,
        attempts: row.try_get("attempts").map_err(map_pg_err)?,
        next_retry_at: row.try_get("next_retry_at").map_err(map_pg_err)?,
        last_error: row.try_get("last_error").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        processed_at: row.try_get("processed_at").map_err(map_pg_err)?,
    })
}

fn row_to_audit(row: &sqlx::postgres::PgRow) -> DomainResult<AuditRecord> {
    let kind_s: String = row.try_get("actor_kind").map_err(map_pg_err)?;
    let actor_kind = match kind_s.as_str() {
        "human" => ActorKind::Human,
        "service_account" => ActorKind::ServiceAccount,
        "agent_runtime" => ActorKind::AgentRuntime,
        _ => ActorKind::System,
    };
    let out_s: String = row.try_get("outcome").map_err(map_pg_err)?;
    let outcome = match out_s.as_str() {
        "success" => AuditOutcome::Success,
        "denied" => AuditOutcome::Denied,
        _ => AuditOutcome::Error,
    };
    Ok(AuditRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        occurred_at: row.try_get("occurred_at").map_err(map_pg_err)?,
        source_service: row.try_get("source_service").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        project_id: row.try_get("project_id").map_err(map_pg_err)?,
        actor_id: row.try_get("actor_id").map_err(map_pg_err)?,
        actor_kind,
        request_id: row.try_get("request_id").map_err(map_pg_err)?,
        source_ip: row.try_get("source_ip").map_err(map_pg_err)?,
        action: row.try_get("action").map_err(map_pg_err)?,
        resource_type: row.try_get("resource_type").map_err(map_pg_err)?,
        resource_id: row.try_get("resource_id").map_err(map_pg_err)?,
        outcome,
        before_state: row.try_get("before_state").map_err(map_pg_err)?,
        after_state: row.try_get("after_state").map_err(map_pg_err)?,
        details: row.try_get("details").map_err(map_pg_err)?,
    })
}

#[async_trait]
impl ControlPlaneStore for PgStore {
    async fn create_principal(&self, p: &Principal) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO principals (id, kind, username, email, display_name, status, primary_tenant_id, authz_epoch, metadata, last_login_at, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(p.id)
        .bind(p.kind.as_str())
        .bind(&p.username)
        .bind(&p.email)
        .bind(&p.display_name)
        .bind(p.status.as_str())
        .bind(p.primary_tenant_id)
        .bind(p.authz_epoch)
        .bind(&p.metadata)
        .bind(p.last_login_at)
        .bind(p.created_at)
        .bind(p.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn update_principal(&self, p: &Principal) -> DomainResult<()> {
        sqlx::query(
            "UPDATE principals SET email=$2, display_name=$3, status=$4, primary_tenant_id=$5, authz_epoch=$6, metadata=$7, last_login_at=$8, updated_at=$9 WHERE id=$1",
        )
        .bind(p.id)
        .bind(&p.email)
        .bind(&p.display_name)
        .bind(p.status.as_str())
        .bind(p.primary_tenant_id)
        .bind(p.authz_epoch)
        .bind(&p.metadata)
        .bind(p.last_login_at)
        .bind(p.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_principal(&self, id: Uuid) -> DomainResult<Option<Principal>> {
        let row = sqlx::query("SELECT * FROM principals WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_principal).transpose()
    }

    async fn get_principal_by_username(&self, username: &str) -> DomainResult<Option<Principal>> {
        let needle = username.trim().to_ascii_lowercase();
        let row = sqlx::query("SELECT * FROM principals WHERE username = $1 OR email = $1")
            .bind(&needle)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_principal).transpose()
    }

    async fn list_principals(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Principal>> {
        let rows = if let Some(tid) = tenant_id {
            sqlx::query(
                "SELECT DISTINCT p.* FROM principals p
                 LEFT JOIN role_bindings rb ON rb.principal_id = p.id
                 WHERE p.status != 'deleted' AND (p.primary_tenant_id = $1 OR rb.tenant_id = $1)
                 ORDER BY p.created_at ASC",
            )
            .bind(tid)
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query("SELECT * FROM principals WHERE status != 'deleted' ORDER BY created_at ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(map_pg_err)?
        };
        rows.iter().map(row_to_principal).collect()
    }

    async fn upsert_local_credential(&self, c: &LocalCredential) -> DomainResult<()> {
        let recovery_json = serde_json::to_value(&c.mfa_recovery_hashes).unwrap_or_default();
        sqlx::query(
            "INSERT INTO local_credentials (principal_id, password_hash, password_updated_at, must_change_password, mfa_enabled, mfa_totp_secret_enc, mfa_recovery_hashes, failed_attempts, locked_until, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT (principal_id) DO UPDATE SET
               password_hash=EXCLUDED.password_hash, password_updated_at=EXCLUDED.password_updated_at,
               must_change_password=EXCLUDED.must_change_password, mfa_enabled=EXCLUDED.mfa_enabled,
               mfa_totp_secret_enc=EXCLUDED.mfa_totp_secret_enc, mfa_recovery_hashes=EXCLUDED.mfa_recovery_hashes,
               failed_attempts=EXCLUDED.failed_attempts, locked_until=EXCLUDED.locked_until, updated_at=EXCLUDED.updated_at",
        )
        .bind(c.principal_id)
        .bind(&c.password_hash)
        .bind(c.password_updated_at)
        .bind(c.must_change_password)
        .bind(c.mfa_enabled)
        .bind(&c.mfa_totp_secret_enc)
        .bind(recovery_json)
        .bind(c.failed_attempts)
        .bind(c.locked_until)
        .bind(c.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_local_credential(
        &self,
        principal_id: Uuid,
    ) -> DomainResult<Option<LocalCredential>> {
        let row = sqlx::query("SELECT * FROM local_credentials WHERE principal_id = $1")
            .bind(principal_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        let Some(r) = row else { return Ok(None) };
        let rec_val: serde_json::Value = r.try_get("mfa_recovery_hashes").map_err(map_pg_err)?;
        Ok(Some(LocalCredential {
            principal_id: r.try_get("principal_id").map_err(map_pg_err)?,
            password_hash: r.try_get("password_hash").map_err(map_pg_err)?,
            password_updated_at: r.try_get("password_updated_at").map_err(map_pg_err)?,
            must_change_password: r.try_get("must_change_password").map_err(map_pg_err)?,
            mfa_enabled: r.try_get("mfa_enabled").map_err(map_pg_err)?,
            mfa_totp_secret_enc: r.try_get("mfa_totp_secret_enc").map_err(map_pg_err)?,
            mfa_recovery_hashes: serde_json::from_value(rec_val).unwrap_or_default(),
            failed_attempts: r.try_get("failed_attempts").map_err(map_pg_err)?,
            locked_until: r.try_get("locked_until").map_err(map_pg_err)?,
            updated_at: r.try_get("updated_at").map_err(map_pg_err)?,
        }))
    }

    async fn upsert_idp_provider(&self, idp: &IdpProvider) -> DomainResult<()> {
        let maps = serde_json::to_value(&idp.group_role_mappings).unwrap_or_default();
        sqlx::query(
            "INSERT INTO idp_providers (id, slug, display_name, protocol, enabled, config_json, secrets_enc, jit_provisioning, default_tenant_id, group_role_mappings, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
             ON CONFLICT (slug) DO UPDATE SET
               display_name=EXCLUDED.display_name, protocol=EXCLUDED.protocol, enabled=EXCLUDED.enabled,
               config_json=EXCLUDED.config_json, secrets_enc=COALESCE(EXCLUDED.secrets_enc, idp_providers.secrets_enc),
               jit_provisioning=EXCLUDED.jit_provisioning, default_tenant_id=EXCLUDED.default_tenant_id,
               group_role_mappings=EXCLUDED.group_role_mappings, updated_at=EXCLUDED.updated_at",
        )
        .bind(idp.id)
        .bind(&idp.slug)
        .bind(&idp.display_name)
        .bind(idp.protocol.as_str())
        .bind(idp.enabled)
        .bind(&idp.config_json)
        .bind(&idp.secrets_enc)
        .bind(idp.jit_provisioning)
        .bind(idp.default_tenant_id)
        .bind(maps)
        .bind(idp.created_at)
        .bind(idp.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_idp_provider_by_slug(&self, slug: &str) -> DomainResult<Option<IdpProvider>> {
        let row = sqlx::query("SELECT * FROM idp_providers WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        let Some(r) = row else { return Ok(None) };
        let maps: serde_json::Value = r.try_get("group_role_mappings").map_err(map_pg_err)?;
        Ok(Some(IdpProvider {
            id: r.try_get("id").map_err(map_pg_err)?,
            slug: r.try_get("slug").map_err(map_pg_err)?,
            display_name: r.try_get("display_name").map_err(map_pg_err)?,
            protocol: IdpProtocol::parse(
                r.try_get::<String, _>("protocol").map_err(map_pg_err)?.as_str(),
            )?,
            enabled: r.try_get("enabled").map_err(map_pg_err)?,
            config_json: r.try_get("config_json").map_err(map_pg_err)?,
            secrets_enc: r.try_get("secrets_enc").map_err(map_pg_err)?,
            jit_provisioning: r.try_get("jit_provisioning").map_err(map_pg_err)?,
            default_tenant_id: r.try_get("default_tenant_id").map_err(map_pg_err)?,
            group_role_mappings: serde_json::from_value::<Vec<GroupRoleMapping>>(maps)
                .unwrap_or_default(),
            created_at: r.try_get("created_at").map_err(map_pg_err)?,
            updated_at: r.try_get("updated_at").map_err(map_pg_err)?,
        }))
    }

    async fn list_idp_providers(&self) -> DomainResult<Vec<IdpProvider>> {
        let rows = sqlx::query("SELECT * FROM idp_providers ORDER BY slug ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let maps: serde_json::Value = r.try_get("group_role_mappings").map_err(map_pg_err)?;
            out.push(IdpProvider {
                id: r.try_get("id").map_err(map_pg_err)?,
                slug: r.try_get("slug").map_err(map_pg_err)?,
                display_name: r.try_get("display_name").map_err(map_pg_err)?,
                protocol: IdpProtocol::parse(
                    r.try_get::<String, _>("protocol").map_err(map_pg_err)?.as_str(),
                )?,
                enabled: r.try_get("enabled").map_err(map_pg_err)?,
                config_json: r.try_get("config_json").map_err(map_pg_err)?,
                secrets_enc: r.try_get("secrets_enc").map_err(map_pg_err)?,
                jit_provisioning: r.try_get("jit_provisioning").map_err(map_pg_err)?,
                default_tenant_id: r.try_get("default_tenant_id").map_err(map_pg_err)?,
                group_role_mappings: serde_json::from_value(maps).unwrap_or_default(),
                created_at: r.try_get("created_at").map_err(map_pg_err)?,
                updated_at: r.try_get("updated_at").map_err(map_pg_err)?,
            });
        }
        Ok(out)
    }

    async fn upsert_idp_link(&self, l: &IdpLink) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO idp_links (id, idp_provider_id, external_sub, principal_id, external_email, external_groups, last_synced_at, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT (idp_provider_id, external_sub) DO UPDATE SET
               external_email=EXCLUDED.external_email, external_groups=EXCLUDED.external_groups, last_synced_at=EXCLUDED.last_synced_at",
        )
        .bind(l.id)
        .bind(l.idp_provider_id)
        .bind(&l.external_sub)
        .bind(l.principal_id)
        .bind(&l.external_email)
        .bind(&l.external_groups)
        .bind(l.last_synced_at)
        .bind(l.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_idp_link(
        &self,
        idp_provider_id: Uuid,
        external_sub: &str,
    ) -> DomainResult<Option<IdpLink>> {
        let row = sqlx::query(
            "SELECT * FROM idp_links WHERE idp_provider_id = $1 AND external_sub = $2",
        )
        .bind(idp_provider_id)
        .bind(external_sub)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(IdpLink {
            id: r.try_get("id").map_err(map_pg_err)?,
            idp_provider_id: r.try_get("idp_provider_id").map_err(map_pg_err)?,
            external_sub: r.try_get("external_sub").map_err(map_pg_err)?,
            principal_id: r.try_get("principal_id").map_err(map_pg_err)?,
            external_email: r.try_get("external_email").map_err(map_pg_err)?,
            external_groups: r.try_get("external_groups").map_err(map_pg_err)?,
            last_synced_at: r.try_get("last_synced_at").map_err(map_pg_err)?,
            created_at: r.try_get("created_at").map_err(map_pg_err)?,
        }))
    }

    async fn create_auth_session(&self, s: &AuthSession) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO auth_sessions (id, principal_id, token_family_id, refresh_token_hash, auth_method, ip_address, user_agent, expires_at, revoked_at, revoke_reason, created_at, last_used_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(s.id)
        .bind(s.principal_id)
        .bind(s.token_family_id)
        .bind(&s.refresh_token_hash)
        .bind(&s.auth_method)
        .bind(&s.ip_address)
        .bind(&s.user_agent)
        .bind(s.expires_at)
        .bind(s.revoked_at)
        .bind(&s.revoke_reason)
        .bind(s.created_at)
        .bind(s.last_used_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn update_auth_session(&self, s: &AuthSession) -> DomainResult<()> {
        sqlx::query(
            "UPDATE auth_sessions SET revoked_at=$2, revoke_reason=$3, last_used_at=$4 WHERE id=$1",
        )
        .bind(s.id)
        .bind(s.revoked_at)
        .bind(&s.revoke_reason)
        .bind(s.last_used_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_auth_session_by_hash(&self, hash: &str) -> DomainResult<Option<AuthSession>> {
        let row = sqlx::query("SELECT * FROM auth_sessions WHERE refresh_token_hash = $1")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(AuthSession {
            id: r.try_get("id").map_err(map_pg_err)?,
            principal_id: r.try_get("principal_id").map_err(map_pg_err)?,
            token_family_id: r.try_get("token_family_id").map_err(map_pg_err)?,
            refresh_token_hash: r.try_get::<String, _>("refresh_token_hash").map_err(map_pg_err)?.trim().to_string(),
            auth_method: r.try_get("auth_method").map_err(map_pg_err)?,
            ip_address: r.try_get("ip_address").map_err(map_pg_err)?,
            user_agent: r.try_get("user_agent").map_err(map_pg_err)?,
            expires_at: r.try_get("expires_at").map_err(map_pg_err)?,
            revoked_at: r.try_get("revoked_at").map_err(map_pg_err)?,
            revoke_reason: r.try_get("revoke_reason").map_err(map_pg_err)?,
            created_at: r.try_get("created_at").map_err(map_pg_err)?,
            last_used_at: r.try_get("last_used_at").map_err(map_pg_err)?,
        }))
    }

    async fn revoke_session_family(&self, family_id: Uuid, reason: &str) -> DomainResult<u64> {
        let res = sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now(), revoke_reason = $2 WHERE token_family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    async fn revoke_all_principal_sessions(
        &self,
        principal_id: Uuid,
        reason: &str,
    ) -> DomainResult<u64> {
        let res = sqlx::query(
            "UPDATE auth_sessions SET revoked_at = now(), revoke_reason = $2 WHERE principal_id = $1 AND revoked_at IS NULL",
        )
        .bind(principal_id)
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    async fn create_access_token(&self, t: &AccessToken) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO access_tokens (id, principal_id, name, token_prefix, token_hash, tenant_id, allowed_projects, scoped_perms, expires_at, revoked_at, last_used_at, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(t.id)
        .bind(t.principal_id)
        .bind(&t.name)
        .bind(&t.token_prefix)
        .bind(&t.token_hash)
        .bind(t.tenant_id)
        .bind(&t.allowed_projects)
        .bind(&t.scoped_perms)
        .bind(t.expires_at)
        .bind(t.revoked_at)
        .bind(t.last_used_at)
        .bind(t.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_access_token_by_hash(&self, hash: &str) -> DomainResult<Option<AccessToken>> {
        let row = sqlx::query("SELECT * FROM access_tokens WHERE token_hash = $1")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(AccessToken {
            id: r.try_get("id").map_err(map_pg_err)?,
            principal_id: r.try_get("principal_id").map_err(map_pg_err)?,
            name: r.try_get("name").map_err(map_pg_err)?,
            token_prefix: r.try_get("token_prefix").map_err(map_pg_err)?,
            token_hash: r.try_get::<String, _>("token_hash").map_err(map_pg_err)?.trim().to_string(),
            tenant_id: r.try_get("tenant_id").map_err(map_pg_err)?,
            allowed_projects: r.try_get("allowed_projects").map_err(map_pg_err)?,
            scoped_perms: r.try_get("scoped_perms").map_err(map_pg_err)?,
            expires_at: r.try_get("expires_at").map_err(map_pg_err)?,
            revoked_at: r.try_get("revoked_at").map_err(map_pg_err)?,
            last_used_at: r.try_get("last_used_at").map_err(map_pg_err)?,
            created_at: r.try_get("created_at").map_err(map_pg_err)?,
        }))
    }

    async fn list_access_tokens(&self, principal_id: Uuid) -> DomainResult<Vec<AccessToken>> {
        let rows = sqlx::query(
            "SELECT * FROM access_tokens WHERE principal_id = $1 ORDER BY created_at DESC",
        )
        .bind(principal_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AccessToken {
                id: r.try_get("id").map_err(map_pg_err)?,
                principal_id: r.try_get("principal_id").map_err(map_pg_err)?,
                name: r.try_get("name").map_err(map_pg_err)?,
                token_prefix: r.try_get("token_prefix").map_err(map_pg_err)?,
                token_hash: r.try_get::<String, _>("token_hash").map_err(map_pg_err)?.trim().to_string(),
                tenant_id: r.try_get("tenant_id").map_err(map_pg_err)?,
                allowed_projects: r.try_get("allowed_projects").map_err(map_pg_err)?,
                scoped_perms: r.try_get("scoped_perms").map_err(map_pg_err)?,
                expires_at: r.try_get("expires_at").map_err(map_pg_err)?,
                revoked_at: r.try_get("revoked_at").map_err(map_pg_err)?,
                last_used_at: r.try_get("last_used_at").map_err(map_pg_err)?,
                created_at: r.try_get("created_at").map_err(map_pg_err)?,
            });
        }
        Ok(out)
    }

    async fn revoke_access_token(
        &self,
        token_id: Uuid,
        principal_id: Option<Uuid>,
    ) -> DomainResult<bool> {
        let res = if let Some(pid) = principal_id {
            sqlx::query(
                "UPDATE access_tokens SET revoked_at = now() WHERE id = $1 AND principal_id = $2 AND revoked_at IS NULL",
            )
            .bind(token_id)
            .bind(pid)
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query(
                "UPDATE access_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
            )
            .bind(token_id)
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?
        };
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_all_principal_tokens(&self, principal_id: Uuid) -> DomainResult<u64> {
        let res = sqlx::query(
            "UPDATE access_tokens SET revoked_at = now() WHERE principal_id = $1 AND revoked_at IS NULL",
        )
        .bind(principal_id)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    async fn create_tenant(&self, t: &Tenant) -> DomainResult<()> {
        let quotas = serde_json::to_value(&t.quotas).unwrap_or_default();
        sqlx::query(
            "INSERT INTO tenants (id, slug, name, status, default_policy_id, quotas_json, created_by, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(t.id)
        .bind(&t.slug)
        .bind(&t.name)
        .bind(t.status.as_str())
        .bind(t.default_policy_id)
        .bind(quotas)
        .bind(t.created_by)
        .bind(t.created_at)
        .bind(t.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn update_tenant(&self, t: &Tenant) -> DomainResult<()> {
        let quotas = serde_json::to_value(&t.quotas).unwrap_or_default();
        sqlx::query(
            "UPDATE tenants SET name=$2, status=$3, default_policy_id=$4, quotas_json=$5, updated_at=$6 WHERE id=$1",
        )
        .bind(t.id)
        .bind(&t.name)
        .bind(t.status.as_str())
        .bind(t.default_policy_id)
        .bind(quotas)
        .bind(t.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_tenant(&self, id: Uuid) -> DomainResult<Option<Tenant>> {
        let row = sqlx::query("SELECT * FROM tenants WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_tenant).transpose()
    }

    async fn get_tenant_by_slug(&self, slug: &str) -> DomainResult<Option<Tenant>> {
        let row = sqlx::query("SELECT * FROM tenants WHERE slug = $1")
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_tenant).transpose()
    }

    async fn list_tenants(&self) -> DomainResult<Vec<Tenant>> {
        let rows = sqlx::query("SELECT * FROM tenants ORDER BY created_at ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_tenant).collect()
    }

    async fn create_project(&self, p: &Project) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO projects (id, tenant_id, slug, name, description, status, default_policy_id, enabled_services, created_by, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(p.id)
        .bind(p.tenant_id)
        .bind(&p.slug)
        .bind(&p.name)
        .bind(&p.description)
        .bind(p.status.as_str())
        .bind(p.default_policy_id)
        .bind(&p.enabled_services)
        .bind(p.created_by)
        .bind(p.created_at)
        .bind(p.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn update_project(&self, p: &Project) -> DomainResult<()> {
        sqlx::query(
            "UPDATE projects SET name=$2, description=$3, status=$4, default_policy_id=$5, enabled_services=$6, updated_at=$7 WHERE id=$1",
        )
        .bind(p.id)
        .bind(&p.name)
        .bind(&p.description)
        .bind(p.status.as_str())
        .bind(p.default_policy_id)
        .bind(&p.enabled_services)
        .bind(p.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_project(&self, id: Uuid) -> DomainResult<Option<Project>> {
        let row = sqlx::query("SELECT * FROM projects WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_project).transpose()
    }

    async fn list_projects(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Project>> {
        let rows = if let Some(tid) = tenant_id {
            sqlx::query("SELECT * FROM projects WHERE tenant_id = $1 ORDER BY created_at ASC")
                .bind(tid)
                .fetch_all(&self.pool)
                .await
                .map_err(map_pg_err)?
        } else {
            sqlx::query("SELECT * FROM projects ORDER BY created_at ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(map_pg_err)?
        };
        rows.iter().map(row_to_project).collect()
    }

    async fn upsert_role(&self, r: &Role) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO roles (id, tenant_id, slug, name, description, scope_level, is_system, permissions, default_policy_id, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
             ON CONFLICT (id) DO UPDATE SET
               name=EXCLUDED.name, description=EXCLUDED.description, permissions=EXCLUDED.permissions,
               default_policy_id=EXCLUDED.default_policy_id, updated_at=EXCLUDED.updated_at",
        )
        .bind(r.id)
        .bind(r.tenant_id)
        .bind(&r.slug)
        .bind(&r.name)
        .bind(&r.description)
        .bind(r.scope_level.as_str())
        .bind(r.is_system)
        .bind(&r.permissions)
        .bind(r.default_policy_id)
        .bind(r.created_at)
        .bind(r.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_role(&self, id: Uuid) -> DomainResult<Option<Role>> {
        let row = sqlx::query("SELECT * FROM roles WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_role).transpose()
    }

    async fn get_role_by_slug(
        &self,
        tenant_id: Option<Uuid>,
        slug: &str,
    ) -> DomainResult<Option<Role>> {
        let row = if let Some(tid) = tenant_id {
            sqlx::query("SELECT * FROM roles WHERE tenant_id = $1 AND slug = $2")
                .bind(tid)
                .bind(slug)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_pg_err)?
        } else {
            sqlx::query("SELECT * FROM roles WHERE tenant_id IS NULL AND slug = $1")
                .bind(slug)
                .fetch_optional(&self.pool)
                .await
                .map_err(map_pg_err)?
        };
        row.as_ref().map(row_to_role).transpose()
    }

    async fn list_roles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Role>> {
        let rows = if let Some(tid) = tenant_id {
            sqlx::query(
                "SELECT * FROM roles WHERE tenant_id IS NULL OR tenant_id = $1 ORDER BY is_system DESC, slug ASC",
            )
            .bind(tid)
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query("SELECT * FROM roles ORDER BY is_system DESC, slug ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(map_pg_err)?
        };
        rows.iter().map(row_to_role).collect()
    }

    async fn delete_role(&self, id: Uuid) -> DomainResult<bool> {
        let res = sqlx::query("DELETE FROM roles WHERE id = $1 AND is_system = false")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn upsert_policy_profile(&self, p: &PolicyProfile) -> DomainResult<()> {
        let spec = serde_json::to_value(&p.spec).unwrap_or_default();
        sqlx::query(
            "INSERT INTO policy_profiles (id, tenant_id, name, description, spec_json, version, created_by, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT (id) DO UPDATE SET
               name=EXCLUDED.name, description=EXCLUDED.description, spec_json=EXCLUDED.spec_json,
               version=EXCLUDED.version, updated_at=EXCLUDED.updated_at",
        )
        .bind(p.id)
        .bind(p.tenant_id)
        .bind(&p.name)
        .bind(&p.description)
        .bind(spec)
        .bind(p.version)
        .bind(p.created_by)
        .bind(p.created_at)
        .bind(p.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_policy_profile(&self, id: Uuid) -> DomainResult<Option<PolicyProfile>> {
        let row = sqlx::query("SELECT * FROM policy_profiles WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_policy_profile).transpose()
    }

    async fn list_policy_profiles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<PolicyProfile>> {
        let rows = if let Some(tid) = tenant_id {
            sqlx::query(
                "SELECT * FROM policy_profiles WHERE tenant_id IS NULL OR tenant_id = $1 ORDER BY created_at ASC",
            )
            .bind(tid)
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_err)?
        } else {
            sqlx::query("SELECT * FROM policy_profiles ORDER BY created_at ASC")
                .fetch_all(&self.pool)
                .await
                .map_err(map_pg_err)?
        };
        rows.iter().map(row_to_policy_profile).collect()
    }

    async fn create_role_binding(&self, b: &RoleBinding) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO role_bindings (id, principal_id, role_id, scope_type, tenant_id, project_id, effect, policy_override_id, source, expires_at, granted_by, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        )
        .bind(b.id)
        .bind(b.principal_id)
        .bind(b.role_id)
        .bind(b.scope.level().as_str())
        .bind(b.scope.tenant_id())
        .bind(b.scope.project_id())
        .bind(b.effect.as_str())
        .bind(b.policy_override_id)
        .bind(&b.source)
        .bind(b.expires_at)
        .bind(b.granted_by)
        .bind(b.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_role_binding(&self, id: Uuid) -> DomainResult<Option<RoleBinding>> {
        let row = sqlx::query("SELECT * FROM role_bindings WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_binding).transpose()
    }

    async fn delete_role_binding(&self, id: Uuid) -> DomainResult<bool> {
        let res = sqlx::query("DELETE FROM role_bindings WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn list_role_bindings_for_principal(
        &self,
        principal_id: Uuid,
    ) -> DomainResult<Vec<RoleBinding>> {
        let rows = sqlx::query(
            "SELECT * FROM role_bindings WHERE principal_id = $1 ORDER BY created_at ASC",
        )
        .bind(principal_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter().map(row_to_binding).collect()
    }

    async fn list_all_role_bindings(
        &self,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> DomainResult<Vec<RoleBinding>> {
        let rows = sqlx::query(
            "SELECT * FROM role_bindings
             WHERE ($1::uuid IS NULL OR tenant_id = $1 OR tenant_id IS NULL)
               AND ($2::uuid IS NULL OR project_id = $2)
             ORDER BY created_at DESC",
        )
        .bind(tenant_id)
        .bind(project_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter().map(row_to_binding).collect()
    }

    async fn list_active_super_admin_ids(&self) -> DomainResult<Vec<Uuid>> {
        let rows = sqlx::query(
            "SELECT DISTINCT rb.principal_id
             FROM role_bindings rb
             JOIN roles r ON r.id = rb.role_id
             JOIN principals p ON p.id = rb.principal_id
             WHERE r.tenant_id IS NULL
               AND r.slug = 'platform_super_admin'
               AND rb.effect = 'allow'
               AND (rb.expires_at IS NULL OR rb.expires_at > now())
               AND p.status = 'active'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter()
            .map(|r| r.try_get("principal_id").map_err(map_pg_err))
            .collect()
    }

    async fn save_signing_key(&self, key: &SigningKey) -> DomainResult<()> {
        let jwk = serde_json::to_value(&key.public_jwk).unwrap_or_default();
        sqlx::query(
            "INSERT INTO signing_keys (kid, algorithm, public_jwk, private_key_enc, status, activated_at, retire_after, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT (kid) DO UPDATE SET status=EXCLUDED.status, retire_after=EXCLUDED.retire_after",
        )
        .bind(&key.kid)
        .bind(&key.algorithm)
        .bind(jwk)
        .bind(&key.private_key_enc)
        .bind(key.status.as_str())
        .bind(key.activated_at)
        .bind(key.retire_after)
        .bind(key.created_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_signing_key(&self, kid: &str) -> DomainResult<Option<SigningKey>> {
        let row = sqlx::query("SELECT * FROM signing_keys WHERE kid = $1")
            .bind(kid)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_signing_key).transpose()
    }

    async fn get_active_signing_key(&self) -> DomainResult<Option<SigningKey>> {
        let row = sqlx::query("SELECT * FROM signing_keys WHERE status = 'active' LIMIT 1")
            .fetch_optional(&self.pool)
            .await
            .map_err(map_pg_err)?;
        row.as_ref().map(row_to_signing_key).transpose()
    }

    async fn list_verifiable_signing_keys(&self) -> DomainResult<Vec<SigningKey>> {
        let rows = sqlx::query(
            "SELECT * FROM signing_keys
             WHERE status = 'active'
                OR (status = 'verify_only' AND (retire_after IS NULL OR retire_after > NOW()))
             ORDER BY activated_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter().map(row_to_signing_key).collect()
    }

    async fn retire_expired_signing_keys(&self, now: DateTime<Utc>) -> DomainResult<u64> {
        let res = sqlx::query(
            "UPDATE signing_keys
             SET status = 'retired'
             WHERE status = 'verify_only' AND retire_after IS NOT NULL AND retire_after <= $1",
        )
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(res.rows_affected())
    }

    async fn upsert_bifrost_binding(&self, b: &BifrostBinding) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO bifrost_bindings (id, entity_kind, tenant_id, project_id, principal_id, bifrost_object_id, bifrost_vk_value_enc, bifrost_vk_prefix, is_active, desired_policy_hash, applied_policy_hash, sync_status, last_error, last_synced_at, rotated_at, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
             ON CONFLICT (id) DO UPDATE SET
               bifrost_object_id=EXCLUDED.bifrost_object_id,
               bifrost_vk_value_enc=COALESCE(EXCLUDED.bifrost_vk_value_enc, bifrost_bindings.bifrost_vk_value_enc),
               bifrost_vk_prefix=COALESCE(EXCLUDED.bifrost_vk_prefix, bifrost_bindings.bifrost_vk_prefix),
               is_active=EXCLUDED.is_active, desired_policy_hash=EXCLUDED.desired_policy_hash,
               applied_policy_hash=EXCLUDED.applied_policy_hash, sync_status=EXCLUDED.sync_status,
               last_error=EXCLUDED.last_error, last_synced_at=EXCLUDED.last_synced_at,
               rotated_at=EXCLUDED.rotated_at, updated_at=EXCLUDED.updated_at",
        )
        .bind(b.id)
        .bind(b.entity_kind.as_str())
        .bind(b.tenant_id)
        .bind(b.project_id)
        .bind(b.principal_id)
        .bind(&b.bifrost_object_id)
        .bind(&b.bifrost_vk_value_enc)
        .bind(&b.bifrost_vk_prefix)
        .bind(b.is_active)
        .bind(&b.desired_policy_hash)
        .bind(&b.applied_policy_hash)
        .bind(b.sync_status.as_str())
        .bind(&b.last_error)
        .bind(b.last_synced_at)
        .bind(b.rotated_at)
        .bind(b.created_at)
        .bind(b.updated_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn get_bifrost_binding_by_target(
        &self,
        kind: BifrostEntityKind,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Option<BifrostBinding>> {
        let row = sqlx::query(
            "SELECT * FROM bifrost_bindings
             WHERE entity_kind = $1
               AND COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($2, '00000000-0000-0000-0000-000000000000'::uuid)
               AND COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($3, '00000000-0000-0000-0000-000000000000'::uuid)
               AND COALESCE(principal_id, '00000000-0000-0000-0000-000000000000'::uuid) = COALESCE($4, '00000000-0000-0000-0000-000000000000'::uuid)
             LIMIT 1",
        )
        .bind(kind.as_str())
        .bind(tenant_id)
        .bind(project_id)
        .bind(principal_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.as_ref().map(row_to_bifrost_binding).transpose()
    }

    async fn list_bifrost_bindings(
        &self,
        tenant_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Vec<BifrostBinding>> {
        let rows = sqlx::query(
            "SELECT * FROM bifrost_bindings
             WHERE ($1::uuid IS NULL OR tenant_id = $1)
               AND ($2::uuid IS NULL OR principal_id = $2)
             ORDER BY updated_at DESC",
        )
        .bind(tenant_id)
        .bind(principal_id)
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter().map(row_to_bifrost_binding).collect()
    }

    async fn enqueue_outbox(&self, m: &OutboxMessage) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO outbox_events (id, event_type, aggregate_key, payload, status, attempts, next_retry_at, last_error, created_at, processed_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(m.id)
        .bind(&m.event_type)
        .bind(&m.aggregate_key)
        .bind(&m.payload)
        .bind(m.status.as_str())
        .bind(m.attempts)
        .bind(m.next_retry_at)
        .bind(&m.last_error)
        .bind(m.created_at)
        .bind(m.processed_at)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    /// Serial per-aggregate_key claiming with `FOR UPDATE SKIP LOCKED` (multi-replica safe!).
    async fn claim_next_outbox(&self, now: DateTime<Utc>) -> DomainResult<Option<OutboxMessage>> {
        let row = sqlx::query(
            "WITH next_job AS (
               SELECT o.id FROM outbox_events o
               WHERE o.status = 'pending'
                 AND o.next_retry_at <= $1
                 AND NOT EXISTS (
                   SELECT 1 FROM outbox_events p
                   WHERE p.aggregate_key = o.aggregate_key AND p.status = 'processing'
                 )
               ORDER BY o.created_at ASC
               FOR UPDATE SKIP LOCKED
               LIMIT 1
             )
             UPDATE outbox_events m
             SET status = 'processing', attempts = m.attempts + 1
             FROM next_job
             WHERE m.id = next_job.id
             RETURNING m.*",
        )
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_pg_err)?;
        row.as_ref().map(row_to_outbox).transpose()
    }

    async fn mark_outbox_done(&self, id: Uuid, now: DateTime<Utc>) -> DomainResult<()> {
        sqlx::query(
            "UPDATE outbox_events SET status = 'done', processed_at = $2, last_error = NULL WHERE id = $1",
        )
        .bind(id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn mark_outbox_retry(&self, m: &OutboxMessage) -> DomainResult<()> {
        sqlx::query(
            "UPDATE outbox_events SET status = $2, next_retry_at = $3, last_error = $4 WHERE id = $1",
        )
        .bind(m.id)
        .bind(m.status.as_str())
        .bind(m.next_retry_at)
        .bind(&m.last_error)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn list_outbox_events(&self, limit: i64) -> DomainResult<Vec<OutboxMessage>> {
        let rows = sqlx::query("SELECT * FROM outbox_events ORDER BY created_at DESC LIMIT $1")
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await
            .map_err(map_pg_err)?;
        rows.iter().map(row_to_outbox).collect()
    }

    async fn append_audit(&self, a: &AuditRecord) -> DomainResult<()> {
        sqlx::query(
            "INSERT INTO audit_events (id, occurred_at, source_service, tenant_id, project_id, actor_id, actor_kind, request_id, source_ip, action, resource_type, resource_id, outcome, before_state, after_state, details)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
             ON CONFLICT (id, occurred_at) DO NOTHING",
        )
        .bind(a.id)
        .bind(a.occurred_at)
        .bind(&a.source_service)
        .bind(a.tenant_id)
        .bind(a.project_id)
        .bind(&a.actor_id)
        .bind(a.actor_kind.as_str())
        .bind(&a.request_id)
        .bind(&a.source_ip)
        .bind(&a.action)
        .bind(&a.resource_type)
        .bind(&a.resource_id)
        .bind(a.outcome.as_str())
        .bind(&a.before_state)
        .bind(&a.after_state)
        .bind(&a.details)
        .execute(&self.pool)
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }

    async fn append_audit_batch(&self, records: &[AuditRecord]) -> DomainResult<usize> {
        let mut count = 0;
        for r in records {
            self.append_audit(r).await?;
            count += 1;
        }
        Ok(count)
    }

    async fn query_audit(&self, q: &AuditQuery) -> DomainResult<Vec<AuditRecord>> {
        let rows = sqlx::query(
            "SELECT * FROM audit_events
             WHERE ($1::uuid IS NULL OR tenant_id = $1)
               AND ($2::text IS NULL OR actor_id ILIKE '%' || $2 || '%')
               AND ($3::text IS NULL OR action ILIKE '%' || $3 || '%')
               AND ($4::text IS NULL OR source_service = $4)
               AND ($5::text IS NULL OR outcome = $5)
             ORDER BY occurred_at DESC
             LIMIT $6 OFFSET $7",
        )
        .bind(q.tenant_id)
        .bind(&q.actor_id)
        .bind(&q.action)
        .bind(&q.source_service)
        .bind(&q.outcome)
        .bind(q.limit.unwrap_or(50).clamp(1, 500))
        .bind(q.offset.unwrap_or(0).max(0))
        .fetch_all(&self.pool)
        .await
        .map_err(map_pg_err)?;
        rows.iter().map(row_to_audit).collect()
    }

    async fn ensure_audit_partitions(&self) -> DomainResult<()> {
        sqlx::query("SELECT ensure_audit_partition(now())")
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?;
        sqlx::query("SELECT ensure_audit_partition(now() + INTERVAL '1 month')")
            .execute(&self.pool)
            .await
            .map_err(map_pg_err)?;
        Ok(())
    }
}
