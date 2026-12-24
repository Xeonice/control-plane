use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", content = "payload")]
pub enum DomainEvent {
    #[serde(rename = "principal.created")]
    PrincipalCreated {
        principal_id: Uuid,
        username: String,
    },
    #[serde(rename = "principal.revoked")]
    PrincipalRevoked {
        tenant_id: Option<Uuid>,
        principal_id: Uuid,
        project_id: Option<Uuid>,
        authz_epoch: i64,
        revoke_before: i64,
        pause_sandboxes: bool,
        reason: String,
    },
    #[serde(rename = "tenant.created")]
    TenantCreated { tenant_id: Uuid, slug: String },
    #[serde(rename = "tenant.suspended")]
    TenantSuspended { tenant_id: Uuid },
    #[serde(rename = "project.created")]
    ProjectCreated {
        tenant_id: Uuid,
        project_id: Uuid,
        name: String,
    },
    #[serde(rename = "project.updated")]
    ProjectUpdated {
        tenant_id: Uuid,
        project_id: Uuid,
        archived: bool,
    },
    #[serde(rename = "binding.changed")]
    BindingChanged {
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        principal_id: Uuid,
        authz_epoch: i64,
        reason: String,
        revoke_before: i64,
    },
    #[serde(rename = "policy_profile.updated")]
    PolicyProfileUpdated {
        profile_id: Uuid,
        tenant_id: Option<Uuid>,
        version: i32,
        occurred_at: DateTime<Utc>,
    },
    #[serde(rename = "bifrost.sync_needed")]
    BifrostSyncNeeded {
        binding_id: Uuid,
        entity_kind: String,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    },
}

impl DomainEvent {
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::PrincipalCreated { .. } => "principal.created",
            Self::PrincipalRevoked { .. } => "principal.revoked",
            Self::TenantCreated { .. } => "tenant.created",
            Self::TenantSuspended { .. } => "tenant.suspended",
            Self::ProjectCreated { .. } => "project.created",
            Self::ProjectUpdated { .. } => "project.updated",
            Self::BindingChanged { .. } => "binding.changed",
            Self::PolicyProfileUpdated { .. } => "policy_profile.updated",
            Self::BifrostSyncNeeded { .. } => "bifrost.sync_needed",
        }
    }

    pub fn aggregate_key(&self) -> String {
        match self {
            Self::PrincipalCreated { principal_id, .. }
            | Self::PrincipalRevoked { principal_id, .. }
            | Self::BindingChanged { principal_id, .. } => format!("principal:{principal_id}"),
            Self::TenantCreated { tenant_id, .. } | Self::TenantSuspended { tenant_id } => {
                format!("tenant:{tenant_id}")
            }
            Self::ProjectCreated { project_id, .. } | Self::ProjectUpdated { project_id, .. } => {
                format!("project:{project_id}")
            }
            Self::PolicyProfileUpdated { profile_id, .. } => format!("policy:{profile_id}"),
            Self::BifrostSyncNeeded { binding_id, .. } => format!("bifrost:{binding_id}"),
        }
    }
}
