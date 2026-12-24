use crate::authorization::BifrostPolicySpec;
use crate::error::{DomainError, DomainResult};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BifrostEntityKind {
    Customer,
    Team,
    VkUserCli,
    VkUserProject,
    VkUserMcp,
    VkService,
}

impl BifrostEntityKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Customer => "customer",
            Self::Team => "team",
            Self::VkUserCli => "vk_user_cli",
            Self::VkUserProject => "vk_user_project",
            Self::VkUserMcp => "vk_user_mcp",
            Self::VkService => "vk_service",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "customer" => Ok(Self::Customer),
            "team" => Ok(Self::Team),
            "vk_user_cli" => Ok(Self::VkUserCli),
            "vk_user_project" => Ok(Self::VkUserProject),
            "vk_user_mcp" => Ok(Self::VkUserMcp),
            "vk_service" => Ok(Self::VkService),
            other => Err(DomainError::Validation(format!(
                "invalid bifrost entity_kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    Pending,
    Synced,
    Drift,
    Failed,
    Revoked,
}

impl SyncStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Synced => "synced",
            Self::Drift => "drift",
            Self::Failed => "failed",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "synced" => Ok(Self::Synced),
            "drift" => Ok(Self::Drift),
            "failed" => Ok(Self::Failed),
            "revoked" => Ok(Self::Revoked),
            other => Err(DomainError::Validation(format!(
                "invalid sync_status: {other}"
            ))),
        }
    }
}

/// BC-5 Aggregate Root #11: BifrostBinding (Control Plane <-> Bifrost OSS Governance mapping)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BifrostBinding {
    pub id: Uuid,
    pub entity_kind: BifrostEntityKind,
    pub tenant_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub principal_id: Option<Uuid>,
    pub bifrost_object_id: String,
    #[serde(skip_serializing)]
    pub bifrost_vk_value_enc: Option<Vec<u8>>,
    pub bifrost_vk_prefix: Option<String>,
    pub is_active: bool,
    pub desired_policy_hash: String,
    pub applied_policy_hash: Option<String>,
    pub sync_status: SyncStatus,
    pub last_error: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl BifrostBinding {
    pub fn needs_sync(&self) -> bool {
        let in_expected_status = if self.is_active {
            self.sync_status == SyncStatus::Synced
        } else {
            self.sync_status == SyncStatus::Revoked
        };
        !in_expected_status
            || self.applied_policy_hash.as_deref() != Some(self.desired_policy_hash.as_str())
    }

    pub fn mark_synced(&mut self, applied_hash: String, now: DateTime<Utc>) {
        self.applied_policy_hash = Some(applied_hash);
        self.sync_status = if self.is_active {
            SyncStatus::Synced
        } else {
            SyncStatus::Revoked
        };
        self.last_error = None;
        self.last_synced_at = Some(now);
        self.updated_at = now;
    }

    pub fn mark_drift(&mut self, reason: String, now: DateTime<Utc>) {
        self.sync_status = SyncStatus::Drift;
        self.last_error = Some(reason);
        self.updated_at = now;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboxStatus {
    Pending,
    Processing,
    Done,
    DeadLetter,
}

impl OutboxStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Done => "done",
            Self::DeadLetter => "dead_letter",
        }
    }

    pub fn parse(s: &str) -> DomainResult<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "processing" => Ok(Self::Processing),
            "done" => Ok(Self::Done),
            "dead_letter" => Ok(Self::DeadLetter),
            other => Err(DomainError::Validation(format!(
                "invalid outbox status: {other}"
            ))),
        }
    }
}

pub const OUTBOX_MAX_ATTEMPTS: i32 = 5;

/// BC-5 Aggregate Root #12: OutboxMessage (Transactional Outbox for reliable fan-out)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxMessage {
    pub id: Uuid,
    pub event_type: String,
    pub aggregate_key: String,
    pub payload: serde_json::Value,
    pub status: OutboxStatus,
    pub attempts: i32,
    pub next_retry_at: DateTime<Utc>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub processed_at: Option<DateTime<Utc>>,
}

impl OutboxMessage {
    pub fn new(
        event_type: impl Into<String>,
        aggregate_key: impl Into<String>,
        payload: serde_json::Value,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            event_type: event_type.into(),
            aggregate_key: aggregate_key.into(),
            payload,
            status: OutboxStatus::Pending,
            attempts: 0,
            next_retry_at: now,
            last_error: None,
            created_at: now,
            processed_at: None,
        }
    }

    pub fn schedule_retry_or_dead_letter(&mut self, err: String, now: DateTime<Utc>) {
        self.last_error = Some(err);
        if self.attempts >= OUTBOX_MAX_ATTEMPTS {
            self.status = OutboxStatus::DeadLetter;
        } else {
            self.status = OutboxStatus::Pending;
            let backoff_secs = match self.attempts {
                1 => 5,
                2 => 15,
                3 => 60,
                _ => 180,
            };
            self.next_retry_at = now + Duration::seconds(backoff_secs);
        }
    }
}

/// Deterministic compiler from Control Plane BifrostPolicySpec -> Bifrost OSS v2.9.1 VK payload + hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledBifrostVkPayload {
    pub name: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_id: Option<String>,
    pub is_active: bool,
    pub provider_configs: Vec<serde_json::Value>,
    pub mcp_configs: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budgets: Option<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<serde_json::Value>,
    pub metadata: serde_json::Value,
}

pub struct BifrostPolicyCompiler;

impl BifrostPolicyCompiler {
    pub fn compile_vk(
        name: String,
        description: String,
        team_id: Option<String>,
        customer_id: Option<String>,
        is_active: bool,
        policy: &BifrostPolicySpec,
    ) -> (CompiledBifrostVkPayload, String) {
        let mut providers = policy.allowed_providers.clone();
        providers.sort_by(|a, b| a.provider.cmp(&b.provider));
        let provider_configs: Vec<serde_json::Value> = providers
            .into_iter()
            .map(|mut p| {
                p.allowed_models.sort();
                p.blacklisted_models.sort();
                p.key_ids.sort();
                serde_json::json!({
                    "provider": p.provider,
                    "weight": p.weight,
                    "allowed_models": p.allowed_models,
                    "blacklisted_models": p.blacklisted_models,
                    "key_ids": p.key_ids,
                })
            })
            .collect();

        let mut mcps = policy.mcp_acl.clone();
        mcps.sort_by(|a, b| a.mcp_client_name.cmp(&b.mcp_client_name));
        let mcp_configs: Vec<serde_json::Value> = mcps
            .into_iter()
            .map(|mut m| {
                m.tools_to_execute.sort();
                serde_json::json!({
                    "mcp_client_name": m.mcp_client_name,
                    "tools_to_execute": m.tools_to_execute,
                })
            })
            .collect();

        let budgets = policy.budget.as_ref().map(|b| {
            vec![serde_json::json!({
                "max_limit": b.max_limit_usd,
                "reset_duration": b.reset_duration,
            })]
        });

        let rate_limit = policy.rate_limit.as_ref().map(|rl| {
            serde_json::json!({
                "request_max_limit": rl.request_max_limit,
                "request_reset_duration": rl.request_reset_duration,
                "token_max_limit": rl.token_max_limit,
                "token_reset_duration": rl.token_reset_duration,
            })
        });

        let payload = CompiledBifrostVkPayload {
            name,
            description,
            team_id,
            customer_id,
            is_active,
            provider_configs,
            mcp_configs,
            budgets,
            rate_limit,
            metadata: serde_json::json!({ "managed_by": "control-plane" }),
        };
        let hash = hex::encode(Sha256::digest(
            serde_json::to_vec(&payload).unwrap_or_default(),
        ));
        (payload, hash)
    }
}

/// Unified downstream revocation payload (shared contract v1.0).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationPayload {
    pub tenant_id: Option<String>,
    pub actor_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_authz_epoch: Option<i64>,
    pub revoke_before: i64,
    pub pause_sandboxes: bool,
    pub reason: String,
}
