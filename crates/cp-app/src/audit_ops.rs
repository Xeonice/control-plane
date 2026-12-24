use crate::ControlPlaneApp;
use cp_crypto::redact::redact_sensitive_json;
use cp_domain::audit::{AuditQuery, AuditRecord};
use cp_domain::error::DomainResult;
use cp_domain::governance_sync::{OutboxStatus, SyncStatus};
use cp_domain::identity::PrincipalStatus;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct OverviewStats {
    pub tenants_count: usize,
    pub projects_count: usize,
    pub principals_total: usize,
    pub principals_active: usize,
    pub principals_disabled: usize,
    pub roles_count: usize,
    pub policy_profiles_count: usize,
    pub bifrost_bindings_total: usize,
    pub bifrost_bindings_synced: usize,
    pub bifrost_bindings_drift: usize,
    pub outbox_pending: usize,
    pub outbox_dead_letter: usize,
    pub recent_audit_events: Vec<AuditRecord>,
}

impl ControlPlaneApp {
    pub async fn query_audit(&self, query: &AuditQuery) -> DomainResult<Vec<AuditRecord>> {
        self.store.query_audit(query).await
    }

    pub async fn ingest_downstream_audit(
        &self,
        mut records: Vec<AuditRecord>,
    ) -> DomainResult<usize> {
        for r in &mut records {
            r.before_state = r.before_state.as_ref().map(redact_sensitive_json);
            r.after_state = r.after_state.as_ref().map(redact_sensitive_json);
            r.details = redact_sensitive_json(&r.details);
        }
        self.store.append_audit_batch(&records).await
    }

    pub async fn overview_stats(&self) -> DomainResult<OverviewStats> {
        let tenants = self.store.list_tenants().await?;
        let projects = self.store.list_projects(None).await?;
        let principals = self.store.list_principals(None).await?;
        let roles = self.store.list_roles(None).await?;
        let policies = self.store.list_policy_profiles(None).await?;
        let bindings = self.store.list_bifrost_bindings(None, None).await?;
        let outbox = self.store.list_outbox_events(200).await?;
        let recent_audit = self
            .store
            .query_audit(&AuditQuery {
                limit: Some(12),
                ..Default::default()
            })
            .await?;

        Ok(OverviewStats {
            tenants_count: tenants.len(),
            projects_count: projects.len(),
            principals_total: principals.len(),
            principals_active: principals
                .iter()
                .filter(|p| p.status == PrincipalStatus::Active)
                .count(),
            principals_disabled: principals
                .iter()
                .filter(|p| p.status != PrincipalStatus::Active)
                .count(),
            roles_count: roles.len(),
            policy_profiles_count: policies.len(),
            bifrost_bindings_total: bindings.len(),
            bifrost_bindings_synced: bindings
                .iter()
                .filter(|b| b.sync_status == SyncStatus::Synced)
                .count(),
            bifrost_bindings_drift: bindings
                .iter()
                .filter(|b| matches!(b.sync_status, SyncStatus::Drift | SyncStatus::Failed))
                .count(),
            outbox_pending: outbox
                .iter()
                .filter(|m| matches!(m.status, OutboxStatus::Pending | OutboxStatus::Processing))
                .count(),
            outbox_dead_letter: outbox
                .iter()
                .filter(|m| m.status == OutboxStatus::DeadLetter)
                .count(),
            recent_audit_events: recent_audit,
        })
    }
}
